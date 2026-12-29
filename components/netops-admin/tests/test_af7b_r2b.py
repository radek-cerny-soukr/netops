"""AF7b-r2b: remaining one-shot guards, name aliases, stack ports and the real transport boundary."""

from dataclasses import replace
from pathlib import Path
import re

import pytest

from enrollment_helpers import certify
from netops_admin import execute, mcp_server, oneshot, profiles
from netops_admin.access import AccessError
from netops_admin.errors import Rejected
from netops_core.plugins.cs.plan import ios
from test_af7b_guards import approved_hash, assert_refused, protect, request_for
from test_af7b_ports import approved, mutation_blocks
from test_fortios_oneshot import Interrupted
from test_mcp_server import call


ACTIONS = ("port-bounce", "poe-cycle")


def alias(platform, key):
    """Another spelling of the same port: abbreviation, letter case or a logical unit of the port."""
    if platform == "eos":
        return "et" + key[len("Ethernet"):]
    if platform in ("ios", "iosxe"):
        name = re.match(r"[A-Za-z-]+", key)[0]
        return (dict(ios.SHORT_NAMES)[name] + key[len(name):]).lower()
    if platform == "junos":
        return key.upper() + ".0"
    return key.lower()


INVENTORY = [(platform, variant) for platform in ("eos", "ios", "iosxe", "exos", "junos", "fortios")
             for variant in ("exact", "alias") if (platform, variant) != ("exos", "alias")]


@pytest.mark.parametrize("action", ACTIONS)
@pytest.mark.parametrize("platform,variant", INVENTORY, ids=["-".join(case) for case in INVENTORY])
def test_inventory_protected_port_is_refused_before_any_write(tmp_path, monkeypatch, platform, action, variant):
    # ExtremeXOS ports are plain numbers (slot:port); they have neither abbreviations nor letter case.
    device, runtime, request = request_for(tmp_path, monkeypatch, platform, action)
    plan_hash = approved_hash(request)
    name, key = request["device"], request["key"]
    table = "ports" if platform == "exos" else "interface"
    config = runtime.config.devices[name]
    names = [*config.protected.get(table, ()), key if variant == "exact" else alias(platform, key)]
    runtime.config.devices[name] = replace(config, protected={**config.protected, table: names})
    certify(runtime, device, name)
    assert_refused(device, runtime, request, plan_hash, "port_protected")


@pytest.mark.parametrize("action", ACTIONS)
@pytest.mark.parametrize("platform", ("eos", "ios", "iosxe", "junos", "fortios"))
def test_audit_policy_alias_protects_the_port(tmp_path, monkeypatch, platform, action):
    device, runtime, request = request_for(tmp_path, monkeypatch, platform, action)
    plan_hash = approved_hash(request)
    protect(device, runtime, request["device"], alias(platform, request["key"]), tmp_path / "policy.json")
    assert_refused(device, runtime, request, plan_hash, "port_protected")


@pytest.mark.parametrize("action", ACTIONS)
def test_junos_virtual_chassis_port_is_refused(tmp_path, monkeypatch, action):
    # A network port converted to a VC port leaves the interface list and appears as vcp-255/<pic>/<port>.
    device, runtime, request = request_for(tmp_path, monkeypatch, "junos", action)
    plan_hash = approved_hash(request)
    key = request["key"]
    query = device.query

    def converted(command):
        answer = query(command)
        if command != "show interfaces terse":
            return answer
        rows = [row for row in answer.splitlines() if row.split()[:1] != [key]]
        return "\n".join(rows + ["%-24s%-6s%s" % ("vcp-255/0/" + key.rsplit("/", 1)[1], "up", "up")]) + "\n"

    monkeypatch.setattr(device, "query", converted)
    assert_refused(device, runtime, request, plan_hash, "port_usage_unreadable")


@pytest.mark.parametrize("action", ACTIONS)
def test_iosxe_stackwise_virtual_link_is_refused(tmp_path, monkeypatch, action):
    device, runtime, request = request_for(tmp_path, monkeypatch, "iosxe", action)
    plan_hash = approved_hash(request)
    device._set(request["key"], re.compile("^stackwise-virtual "), "stackwise-virtual link 1")
    device.saved = list(device.lines)
    assert_refused(device, runtime, request, plan_hash, "port_protected")


# ---- the mutation boundary through the production DeviceAccess ----

def _session(platform, key, action):
    """Commands of the off step and the prompts of a session that answers every line."""
    from netops_admin import plugin_host
    exec_ios = plugin_host.cisco_layer("adapter.exec_ios")
    exec_junos = plugin_host.family_layer("junos", "adapter.exec_junos")
    exec_exos = plugin_host.xt_layer("adapter.exec_exos")

    table = {"ios": action, "exos": action, "junos": "inline-power" if action == "poe-cycle" else action}[platform]
    profile = profiles.load_profiles()[platform, table]
    adapter = oneshot.action_adapter(platform)
    commands = adapter.oneshot_plan(profile, key, {"mode": "auto"})["steps"][0]["commands"]
    if platform == "ios":
        spec, login, prompt = exec_ios.prompt_spec("sw1"), b"sw1#", "\r\nsw1(config)#"
    elif platform == "exos":
        spec, login, prompt = exec_exos.prompt_spec("sw-lab"), b"\r\nsw-lab.1 # ", "\r\nsw-lab.2 # "
    else:
        spec, login, prompt = exec_junos.prompt_spec("sw"), b"admin@sw> ", "\r\n\r\n[edit]\r\nadmin@sw# "
    # The rows Junos must answer for its line to count as accepted (junos.cli_error, test_junos.py).
    rows = {"set cli screen-width 1024": "\r\nScreen width set to 1024\r\n\r\nadmin@sw> ",
            "configure exclusive": "\r\nEntering configuration mode" + prompt,
            "exit configuration-mode": "\r\nExiting configuration mode\r\n\r\nadmin@sw> "}

    def answer(command):
        if platform != "junos":
            return command + prompt
        if command.startswith("commit "):
            return command + "\r\ncommit complete" + prompt
        return command + rows.get(command, prompt)

    answers = [login] + [answer(command).encode() for command in commands]
    return oneshot.driver_for({"platform": platform}), commands, spec, answers


BOUNDARY = {"ios": 2, "exos": 0, "junos": None}


@pytest.mark.parametrize("action", ACTIONS)
@pytest.mark.parametrize("platform,key", [("ios", "GigabitEthernet1/3"), ("exos", "10"), ("junos", "ge-0/0/9")])
@pytest.mark.parametrize("stop", ("guard", "login", "before", "on", "after"))
def test_real_device_access_classifies_the_mutation_boundary(platform, key, action, stop):
    from test_access import Shell, device_access

    driver, commands, spec, answers = _session(platform, key, action)
    mutation = BOUNDARY[platform] if BOUNDARY[platform] is not None else len(commands) - 2
    if platform == "junos":
        assert commands[mutation].startswith("commit ") and commands[mutation - 2].startswith(("set ", "delete "))
    else:
        assert any(word in commands[mutation] for word in ("shutdown", "never", "disable "))
    if stop == "before" and mutation == 0:
        # A single-line off step has no earlier line: the boundary is the line itself.
        stop = "on"
    # The answer of line n is answers[n]; the session stops before the answer of the line `last`.
    last = {"guard": None, "login": None, "before": mutation - 1, "on": mutation, "after": len(commands) - 1}[stop]
    if stop == "login":
        answers = [b"login banner without a prompt"]
    elif last is not None:
        answers = answers[:last + 1]
    shell = Shell(answers)
    access = device_access(shell)
    access.device.platform = platform
    original_guard = (lambda: False) if stop == "guard" else (lambda: True)
    access.line_guard = original_guard
    not_sent = stop in ("guard", "login", "before")
    with pytest.raises(oneshot.NotSent if not_sent else AccessError):
        driver.oneshot_send(access, commands, spec)
    sent = {"guard": 0, "login": 0}.get(stop, (last or 0) + 1)
    assert shell.sent == commands[:sent]
    assert access.line_guard is original_guard


def test_junos_pending_commit_confirmed_stops_before_the_commit():
    """Someone else's pending commit confirmed, announced after the empty compare, refuses before the commit line."""
    from test_access import Shell, device_access

    driver, commands, spec, answers = _session("junos", "ge-0/0/9", "port-bounce")
    assert commands[2] == "show | compare | no-more"
    answers[3] = answers[3].replace(b"\r\n\r\n[edit]", b"\r\n# commit confirmed will be rolled back in 3 minutes"
                                                        b"\r\n\r\n[edit]")
    shell = Shell(answers)
    access = device_access(shell)
    access.device.platform = "junos"
    with pytest.raises(oneshot.NotSent):
        driver.oneshot_send(access, commands, spec)
    assert shell.sent == commands[:3]


def test_real_device_access_sends_the_whole_off_step_once():
    from test_access import Shell, device_access

    for platform, key in (("ios", "GigabitEthernet1/3"), ("exos", "10"), ("junos", "ge-0/0/9")):
        for action in ACTIONS:
            driver, commands, spec, answers = _session(platform, key, action)
            shell = Shell(answers)
            access = device_access(shell)
            access.device.platform = platform
            driver.oneshot_send(access, commands, spec)
            assert shell.sent == commands


# ---- the Junos recovery instruction restores the port ----

@pytest.mark.parametrize("action", ACTIONS)
def test_junos_recovery_instruction_names_the_on_step_that_restores_the_port(tmp_path, monkeypatch, action):
    from netops_admin import plugin_host
    exec_junos = plugin_host.family_layer("junos", "adapter.exec_junos")

    device, runtime, wanted, shown = approved(tmp_path, monkeypatch, "junos", action)
    step = execute._step

    def interrupted(runtime, record, name, detail=None):
        step(runtime, record, name, detail)
        if name == "off_sent":
            raise Interrupted

    with monkeypatch.context() as fault:
        fault.setattr(execute, "_step", interrupted)
        with pytest.raises(Interrupted):
            mcp_server.admin_apply(**wanted, expected_plan_sha256=shown["plan_sha256"])
    record, = execute.recover(runtime, wanted["device"])
    assert record["result"] == "unknown" and record["device_blocked"]
    key = wanted["key"]
    assert record["reason"] == (f"Port {key}. On the console, delete the interface or PoE disable statement as shown "
                                "in the on step, then commit. Verify with admin_unblock_preview.")
    on = shown["oneshot"]["steps"][-1]["commands"]
    statement = f"delete poe interface {key} disable" if action == "poe-cycle" else f"delete interfaces {key} disable"
    assert statement in on
    assert any(line.startswith("commit ") for line in on[on.index(statement):])
    with pytest.raises(Rejected) as err:
        execute.preview_unblock(runtime, wanted["device"])
    assert err.value.reason_codes == ["unblock_state_unverified"]
    written = len(mutation_blocks(device))
    device.apply(on, exec_junos.prompt_spec(device.hostname))
    assert len(mutation_blocks(device)) == written + 1
    free = execute.preview_unblock(runtime, wanted["device"], issue=True)
    assert free["observed"] == "after"
    execute.unblock_observed(runtime, wanted["device"], "verified console restoration", free["unblock_sha256"])
    assert runtime.store.blocked(wanted["device"]) is None


# ---- live evidence through the preview path ----

@pytest.mark.parametrize("platform", ("eos", "ios", "iosxe", "exos", "junos"))
def test_preview_and_doctor_show_no_qualification_for_any_model(tmp_path, monkeypatch, platform):
    from netops_admin import engine, readiness

    device, runtime, wanted, shown = approved(tmp_path, monkeypatch, platform, "port-bounce")
    firmware = shown["firmware"]
    fixtures = Path(__file__).parent / "fixtures"
    responses = {}
    query = device.query
    model = {"ios": "IOSvL2", "iosxe": "IOL-L2 XE", "exos": "X440G2-12p-10G4",
             "junos": "vJunos-switch", "eos": "cEOSLab"}[platform]
    if platform == "exos":
        firmware = device.firmware = "33.7.1.6-patch1-11"
        name = wanted["device"]
        runtime.config.devices[name] = replace(runtime.config.devices[name], firmware=firmware)
        certify(runtime, device, name)
        golden = Path(__file__).parent / "golden" / "exos" / firmware
        switch = golden / model / "show-switch" / "X440-G2-12p-10G4__normal.conf"
        responses["show switch"] = re.sub(r"(?m)^SysName:.*$", f"SysName: {device.hostname}", switch.read_text())
        responses["show version"] = (golden / model / "show-version" / switch.name).read_text()
    if platform == "junos":
        responses["show version"] = (fixtures / "junos_junos_config" / "version_admin.out").read_text()
    monkeypatch.setattr(device, "query", lambda command: responses[command] if command in responses else query(command))

    if platform == "ios":
        # The shipped IOS profile has no positive apply evidence. Exercise the model path with a test-only entry.
        profile = engine.find_profile(platform, "port-bounce", firmware)
        entry = profiles.Evidence(version=firmware, platform=model, date="2026-11-28", operations=("apply",))
        qualified = replace(profile, measured_evidence=(entry,))
        base = engine.find_profile
        monkeypatch.setattr(engine, "find_profile", lambda p, t, v: qualified if (p, t) == (platform, "port-bounce") else base(p, t, v))
        base_profiles = readiness.load_profiles
        monkeypatch.setattr(readiness, "load_profiles", lambda: {**base_profiles(), (platform, "port-bounce"): qualified})

    def verify(_expected, request_id):
        # The observed model and the live evidence no longer change the preview or doctor; no qualification notice.
        preview = call("admin_preview", dict(wanted, request_id=request_id))
        assert preview["result"] == "ready", preview
        assert not any(f"firmware {firmware}:" in check or "automated tests only" in check
                       or "live verification" in check for check in preview["prechecks"])
        doctor = call("admin_doctor", {"device": wanted["device"]})
        assert doctor["operations"]["port-bounce"] == "port-bounce (one-shot, without a safeguard)"

    verify("live verification", f"af7b-model-{platform}-match")
    if platform == "eos":
        snapshot = device.snapshot
        monkeypatch.setattr(device, "snapshot", lambda: snapshot().replace("cEOSLab", "another-model", 1))
    elif platform == "exos":
        responses["show switch"] = responses["show switch"].replace(model, "X435-8P-4S")
    elif platform == "junos":
        responses["show version"] = responses["show version"].replace("Model: ex9214", "Model: ex9208")
    elif platform == "ios":
        responses["show version"] = query("show version").replace("vios_l2", "VIOS")
    else:
        responses["show version"] = query("show version").replace("X86_64BI_LINUX_L2-", "X86_64BI_LINUX-")
    verify("automated tests only", f"af7b-model-{platform}-other")


@pytest.mark.parametrize("variant", ("base", "patch", "patch-as-base", "letter", "hotfix", "unknown",
                                     "missing-model", "duplicate-model"))
def test_exos_bounce_is_ready_for_every_build_and_model(tmp_path, monkeypatch, variant):
    from netops_admin import engine, readiness

    device, runtime, wanted, _ = approved(tmp_path, monkeypatch, "exos", "port-bounce")
    base, patch, model = "33.7.1.6", "33.7.1.6-patch1-11", "X440G2-12p-10G4"
    golden = Path(__file__).parent / "golden" / "exos" / patch / model
    filename = "X440-G2-12p-10G4__normal.conf"
    switch = (golden / "show-switch" / filename).read_text()
    switch = re.sub(r"(?m)^SysName:.*$", f"SysName: {device.hostname}", switch)
    version = (golden / "show-version" / filename).read_text()
    build_token = {"base": "", "letter": " " + patch + "a", "hotfix": " " + patch + "-hotfix",
                   "unknown": " vendor-build"}.get(variant, " " + patch)
    version = version.replace(" " + patch, build_token)
    if variant == "missing-model":
        switch = re.sub(r"(?m)^System Type:.*\n", "", switch)
    if variant == "duplicate-model":
        switch += f"\nSystem Type: {model}\n"
    firmware = patch if variant in ("patch", "missing-model", "duplicate-model") else base
    device.firmware = firmware
    name = wanted["device"]
    runtime.config.devices[name] = replace(runtime.config.devices[name], firmware=firmware)
    certify(runtime, device, name)
    # Give the base release test-only apply evidence so falling back to it would qualify an unknown build.
    profile = engine.find_profile("exos", "port-bounce", firmware)
    entry = replace(profile.measured_evidence[0], version=base)
    qualified = replace(profile, measured_evidence=(*profile.measured_evidence, entry))
    find, load = engine.find_profile, readiness.load_profiles
    monkeypatch.setattr(engine, "find_profile",
                        lambda p, t, v: qualified if (p, t) == ("exos", "port-bounce") else find(p, t, v))
    monkeypatch.setattr(readiness, "load_profiles", lambda: {**load(), ("exos", "port-bounce"): qualified})
    query = device.query
    answers = {"show version": version, "show switch": switch}
    monkeypatch.setattr(device, "query", lambda command: answers[command] if command in answers else query(command))

    if variant in ("letter", "hotfix", "unknown"):
        runtime.config.devices[name] = replace(runtime.config.devices[name], firmware=patch)
        doctor = call("admin_doctor", {"device": name})
        assert doctor["operations"]["port-bounce"] == "port-bounce (one-shot, without a safeguard)"
        runtime.config.devices[name] = replace(runtime.config.devices[name], firmware=firmware)
    preview = call("admin_preview", dict(wanted, request_id=f"exos-build-{variant}"))
    assert preview["result"] == "ready", preview
    assert not any(f"firmware {firmware}:" in check for check in preview["prechecks"])
    doctor = call("admin_doctor", {"device": name})
    assert doctor["operations"]["port-bounce"] == "port-bounce (one-shot, without a safeguard)"


# ---- the whole one-shot action is bounded by its planned phase limits ----

@pytest.mark.parametrize("action", ACTIONS)
@pytest.mark.parametrize("platform", ("eos", "ios", "iosxe", "exos", "junos"))
def test_action_never_waits_longer_than_its_phase_limits(tmp_path, monkeypatch, platform, action):
    device, runtime, wanted, shown = approved(tmp_path, monkeypatch, platform, action)
    criteria = shown["oneshot"]["criteria"]
    assert criteria["off_seconds"] == 10 and 0 < criteria["pause_seconds"] <= 10 and 0 < criteria["on_seconds"] <= 60
    if platform == "exos":
        # EXOS builds a fresh driver for apply. Keep the check account one write behind in both phases.
        key = wanted["key"]
        command = (f"show ports {key} configuration no-refresh" if action == "port-bounce"
                   else f"show inline-power info detail ports {key}")
        check = device.check_query

        def delay_readback(switch, steps):
            previous = check(command)
            monkeypatch.setattr(switch, "check_query", lambda query: previous if query == command else check(query))

        device.on_apply = delay_readback
    elif platform == "junos":
        # Apply builds a new driver. Change the two observations it binds for this operation.
        from netops_core.plugins.ju.adapter import junos_cycle

        monkeypatch.setattr(junos_cycle, "_action_off", lambda *_args: False)
        monkeypatch.setattr(junos_cycle, "_action_restored", lambda *_args: False)
    else:
        driver = oneshot.driver_for({"platform": platform})
        if platform in ("ios", "iosxe"):
            # Each lookup wraps the same OffOn instance. Its wait loop reads off and on from that instance.
            driver = driver._target
        monkeypatch.setattr(driver, "off", lambda *_args: False)
        monkeypatch.setattr(driver, "on", lambda *_args: False)
    sending, send = [], device.apply

    def timed(*args, **kwargs):
        started = device.uptime
        try:
            return send(*args, **kwargs)
        finally:
            sending.append(device.uptime - started)

    monkeypatch.setattr(device, "apply", timed)
    start = device.uptime
    result = call("admin_apply", dict(wanted, expected_plan_sha256=shown["plan_sha256"]))
    elapsed = device.uptime - start
    assert result["result"] == "unknown" and result["reason_codes"] == ["action_up_failed"], result
    assert "off_observed" not in result["steps"] and "on_observed" not in result["steps"]
    limit = criteria["off_seconds"] + criteria["pause_seconds"] + criteria["on_seconds"]
    # Each wait ends at its own deadline (a last pause of at least 1 s); the reads of the fakes take no time. The
    # two sends are bounded by the line timeouts of the transport only (the Junos fake commits in 60 s each; Junos
    # also probes the configuration right with an empty session before the action).
    assert len(mutation_blocks(device)) == 2 and len(sending) == (3 if platform == "junos" else 2)
    assert limit - 2 <= elapsed - sum(sending) <= limit + 5, (elapsed, sending, limit)



@pytest.mark.parametrize(("platform", "key", "guarded", "protected"), [
    ("ios", "GigabitEthernet1/0/10", "Gi1/0/1", False),
    ("iosxe", "GigabitEthernet1/3", "gig1/3.100", True),
    ("iosxe", "GigabitEthernet2/0/3", "Gi1/0/1 - 1/0/4", False),
    ("eos", "Ethernet12", "eth12.20", True),
    ("eos", "Ethernet12", "e12", True),
    ("eos", "Ethernet10", "Et1-4", False),
    ("eos", "Ethernet4", "Et1-4", True),
    ("junos", "ge-0/0/10", "ge-0/0/1.0", False),
    ("fortios", "S000000000000001:port5", "S000000000000002:port5", False),
])
def test_inventory_compares_whole_physical_port_names(platform, key, guarded, protected):
    assert oneshot.port_protected(platform, key, [guarded]) is protected
