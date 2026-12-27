"""One-shot admission, writes and recovery against the existing capture-backed switches."""
from concurrent.futures import ThreadPoolExecutor
from threading import Event

import pytest

from fake_eos import FakeEos
from fake_exos import FakeExos
from fake_junos import FakeJunos
from netops_admin import execute, mcp_server, plugin_host, profiles
from netops_admin.errors import Rejected
from test_eos import make_runtime as eos_runtime
from test_eos_eos_port_maintenance import PORT as EOS_PORT
from test_exos_port_admin_poe import poe_runtime as exos_runtime
from test_fortios_oneshot import Interrupted
from test_ios import make_runtime as ios_runtime
from test_ios_ios_port_maintenance import PORT as IOS_PORT, device_with
from test_ios_xe_port_maintenance import Switch as XeSwitch
from test_junos import NAME as JUNOS_NAME, make_runtime as junos_runtime
from test_junos_junos_port_maintenance import PORT as JUNOS_PORT
from test_mcp_server import call

eos_cycle = plugin_host.family_layer("eos", "adapter.eos_cycle")


PLATFORMS = ("eos", "ios", "iosxe", "exos", "junos")


def target(tmp_path, platform, action):
    poe = action == "poe-cycle"
    if platform == "eos":
        device = FakeEos()
        device.link = "notconnect"
        if poe:
            device.poe_ports[EOS_PORT] = "powered"
        return device, eos_runtime(tmp_path, device), "lab-ceos", EOS_PORT
    if platform == "ios":
        device = device_with("switchport mode access", link=False, poe={"device": True} if poe else None)
        return device, ios_runtime(tmp_path, device), "lab-ios", IOS_PORT
    if platform == "iosxe":
        device = XeSwitch(link=False, poe=poe)
        return device, ios_runtime(tmp_path, device, seconds=300), "lab-ios", device.port
    if platform == "exos":
        device = FakeExos()
        if poe:
            device.powered_devices.add("10")
        return device, exos_runtime(tmp_path, device, safeguard_seconds=120), "sw", "10"
    device = FakeJunos()
    if poe:
        device.poe_capable, device.powered = True, {JUNOS_PORT}
    return device, junos_runtime(tmp_path, device), JUNOS_NAME, JUNOS_PORT


def approved(tmp_path, monkeypatch, platform, action):
    device, runtime, name, port = target(tmp_path, platform, action)
    monkeypatch.setattr(mcp_server, "configured_runtime", lambda: runtime)
    wanted = dict(device=name, table="inline-power" if action == "poe-cycle" and platform in ("eos", "junos") else action,
                  key=port, op="update", changes={"admin-state": "disabled"}, reason="test outage",
                  user_request="restart the selected endpoint", request_id=f"af7b-{platform}-{action}")
    if action == "poe-cycle":
        unwanted = call("admin_preview", wanted)
        assert unwanted["reason_codes"] == ["endpoint_impact_required"], unwanted
        wanted["endpoint_impact"] = port
    shown = call("admin_preview", wanted)
    assert shown["result"] == "ready", shown
    assert shown["inverse_commands"] == 0 and shown["safeguard_seconds"] is None
    assert shown["oneshot"]["primitive"] == "off-on"
    return device, runtime, wanted, shown


def mutation_blocks(device):
    return [block for block in device.applied_blocks if any(
        (line.lstrip().startswith(("set interfaces ", "delete interfaces ", "set poe ", "delete poe ",
                                   "disable ", "enable ", "commit ", "power inline ", "poe ", "no poe "))
         or line.strip() in ("shutdown", "no shutdown"))
        for line in block if isinstance(line, str))]


@pytest.mark.parametrize("platform", PLATFORMS)
@pytest.mark.parametrize("action", ("port-bounce", "poe-cycle"))
def test_action_round_trip_and_replay(tmp_path, monkeypatch, platform, action):
    device, runtime, wanted, shown = approved(tmp_path, monkeypatch, platform, action)
    before = device.snapshot()
    assert call("admin_apply", wanted)["reason_codes"] == ["plan_changed"]
    assert not mutation_blocks(device)
    request = dict(wanted, expected_plan_sha256=shown["plan_sha256"])
    result = call("admin_apply", request)
    assert result["result"] == "confirmed", result
    assert result["safeguard"] is None
    steps = result["steps"]
    journal = ["off_sending", "off_sent", "off_observed", "on_sending", "on_sent", "on_observed", "postcheck_passed"]
    assert [step for step in steps if step in journal] == journal
    assert device.snapshot() == before
    assert mutation_blocks(device) == [phase["commands"] for phase in shown["oneshot"]["steps"]]
    assert call("admin_apply", request)["change_id"] == result["change_id"]
    assert len(mutation_blocks(device)) == 2
    with pytest.raises(Rejected) as err:
        execute.preview_undo(runtime, result["change_id"], "return endpoint")
    assert err.value.reason_codes == ["undo_not_applicable"]


@pytest.mark.parametrize("platform", PLATFORMS)
@pytest.mark.parametrize("action", ("port-bounce", "poe-cycle"))
@pytest.mark.parametrize("boundary,result", [
    ("change_start", "rejected"), ("off_sent", "unknown"), ("off_observed", "unknown"),
    ("on_sent", "unknown"), ("on_observed", "confirmed"),
])
def test_recovery_journal_boundaries(tmp_path, monkeypatch, platform, action, boundary, result):
    device, runtime, wanted, shown = approved(tmp_path, monkeypatch, platform, action)
    step = execute._step

    def interrupted(runtime, record, name, detail=None):
        step(runtime, record, name, detail)
        if name == boundary:
            raise Interrupted

    with monkeypatch.context() as fault:
        fault.setattr(execute, "_step", interrupted)
        with pytest.raises(Interrupted):
            mcp_server.admin_apply(**wanted, expected_plan_sha256=shown["plan_sha256"])
    written = mutation_blocks(device)
    record, = execute.recover(runtime, wanted["device"])
    assert record["result"] == result, record
    assert mutation_blocks(device) == written
    if result == "unknown":
        assert runtime.store.blocked(wanted["device"])["change_id"] == record["change_id"]
        assert record["reason_codes"] == ["action_interrupted"]
    else:
        assert runtime.store.blocked(wanted["device"]) is None


@pytest.mark.parametrize("platform", PLATFORMS)
def test_unreadable_observation_blocks_even_if_on_was_sent(tmp_path, monkeypatch, platform):
    device, runtime, wanted, shown = approved(tmp_path, monkeypatch, platform, "port-bounce")
    check = device.check_query

    def unreadable(command):
        if mutation_blocks(device):
            raise TimeoutError("simulated check-account read failure")
        return check(command)

    monkeypatch.setattr(device, "check_query", unreadable)
    result = call("admin_apply", dict(wanted, expected_plan_sha256=shown["plan_sha256"]))
    assert result["result"] == "unknown" and result["device_blocked"], result
    assert result["readback"]["current"] == {"admin": None, "link": None, "poe": None}
    assert len(mutation_blocks(device)) == 2


def test_parallel_apply_is_refused_while_the_device_lock_is_held(tmp_path):
    device, runtime, name, key = target(tmp_path, "eos", "port-bounce")
    requests = [eos_cycle.request("port-bounce", name, key, "test", "restart", f"af7b-lock-{n}") for n in range(2)]
    previews = [eos_cycle.preview(runtime, name, "port-bounce", request) for request in requests]
    entered, release, attempted = Event(), Event(), Event()

    def hold_mutation(_device, commands):
        if not entered.is_set() and "shutdown" in commands:
            entered.set()
            assert release.wait(15)

    device.on_apply = hold_mutation

    def apply(n):
        if n == 1:
            attempted.set()
        return eos_cycle.apply(runtime, name, "port-bounce", requests[n],
                               expected_plan_sha256=previews[n]["plan_sha256"])

    with ThreadPoolExecutor(2) as pool:
        first = pool.submit(apply, 0)
        try:
            assert entered.wait(15)
            second = pool.submit(apply, 1)
            assert attempted.wait(15)
            with pytest.raises(Rejected, match="device lock"):
                second.result(timeout=15)
            assert len(runtime.store.records()) == 1
        finally:
            release.set()
        assert first.result(timeout=15)["result"] == "confirmed"
        assert apply(1)["result"] == "confirmed"
    shutdowns = ["shutdown" if "shutdown" in block else "no shutdown" for block in mutation_blocks(device)]
    assert shutdowns == ["shutdown", "no shutdown", "shutdown", "no shutdown"]


def test_shipped_poe_action_and_persistent_profiles():
    registry = profiles.load_profiles()
    for platform, table in (("eos", "inline-power"), ("ios", "poe-cycle"), ("iosxe", "poe-cycle"),
                            ("junos", "inline-power")):
        profile = registry[platform, table]
        assert profile.action == "poe-cycle" and not profile.measured
    for platform in ("exos", "fortios"):
        profile = registry[platform, "poe-cycle"]
        assert profile.action == "poe-cycle" and profile.measured
    for platform, table in (("ios", "inline-power"), ("iosxe", "inline-power"), ("junos", "poe")):
        assert registry[platform, table].action is None and not registry[platform, table].measured
    assert registry["exos", "inline-power"].action is None and registry["exos", "inline-power"].measured


@pytest.mark.parametrize("action", ("port-bounce", "poe-cycle"))
def test_topology_change_after_preview_prevents_off(tmp_path, monkeypatch, action):
    device, runtime, wanted, shown = approved(tmp_path, monkeypatch, "eos", action)
    device.lldp_extra.append("Et12")
    result = call("admin_apply", dict(wanted, expected_plan_sha256=shown["plan_sha256"]))
    assert result["reason_codes"] == ["port_lldp_neighbor"], result
    assert not mutation_blocks(device) and runtime.store.records() == []


def test_new_action_is_blocked_until_port_is_manually_restored(tmp_path, monkeypatch):
    device, runtime, wanted, shown = approved(tmp_path, monkeypatch, "eos", "port-bounce")
    step = execute._step

    def interrupted(runtime, record, name, detail=None):
        step(runtime, record, name, detail)
        if name == "off_sent":
            raise Interrupted

    with monkeypatch.context() as fault:
        fault.setattr(execute, "_step", interrupted)
        with pytest.raises(Interrupted):
            mcp_server.admin_apply(**wanted, expected_plan_sha256=shown["plan_sha256"])
    change = dict(wanted, request_id="af7b-second-while-blocked")
    assert call("admin_preview", change)["reason_codes"] == ["operation_unfinished"]
    record, = execute.recover(runtime, wanted["device"])
    assert record["cycle"]["current"] == {"status": "disabled"}
    assert call("admin_preview", change)["reason_codes"] == ["device_blocked"]
    with pytest.raises(Rejected) as err:
        execute.preview_unblock(runtime, wanted["device"])
    assert err.value.reason_codes == ["unblock_state_unverified"]
    exec_eos = plugin_host.family_layer("eos", "adapter.exec_eos")
    device.apply(shown["oneshot"]["steps"][-1]["commands"], exec_eos.prompt_spec(device.hostname))
    free = execute.preview_unblock(runtime, wanted["device"], issue=True)
    assert free["observed"] == "after"
    execute.unblock_observed(runtime, wanted["device"], "verified console restoration", free["unblock_sha256"])
    assert runtime.store.blocked(wanted["device"]) is None
    assert runtime.store.operation(record["change_id"])["result"] == "unknown"


def test_finished_one_shot_counts_against_the_change_budget(tmp_path, monkeypatch):
    device, runtime, wanted, shown = approved(tmp_path, monkeypatch, "eos", "port-bounce")
    runtime.config.limits["changes_per_device_per_hour"] = 1
    result = call("admin_apply", dict(wanted, expected_plan_sha256=shown["plan_sha256"]))
    assert result["result"] == "confirmed", result
    following = call("admin_preview", dict(wanted, request_id="af7b-budget-next"))
    assert following["reason_codes"] == ["budget_exhausted"], following
    assert len(mutation_blocks(device)) == 2


def test_off_read_timeout_is_bounded_and_still_attempts_on(tmp_path, monkeypatch):
    device, _runtime, wanted, shown = approved(tmp_path, monkeypatch, "eos", "port-bounce")
    device.read_seconds = 60
    check = device.check_query

    def delayed(command):
        if "shutdown" in device.interface(EOS_PORT):
            assert 0 < device.read_seconds <= 10
            device.advance(device.read_seconds + 1)
        return check(command)

    monkeypatch.setattr(device, "check_query", delayed)
    result = call("admin_apply", dict(wanted, expected_plan_sha256=shown["plan_sha256"]))
    assert result["reason_codes"] == ["action_effect_unverified"]
    assert "on_observed" in result["steps"] and "off_observed" not in result["steps"]
    assert device.read_seconds == 60


def test_exos_requires_a_readable_path_for_the_separate_check_address(tmp_path, monkeypatch):
    from dataclasses import replace

    from enrollment_helpers import certify
    from netops_admin.access import AccessError

    device, runtime, name, port = target(tmp_path, "exos", "port-bounce")
    runtime.config.devices[name] = replace(runtime.config.devices[name], check_address="192.0.2.22")
    certify(runtime, device, name)
    checked = device.check_query

    def no_sessions(command):
        if command == "show session":
            raise AccessError("the check account cannot read its SSH session")
        return checked(command)

    monkeypatch.setattr(device, "check_query", no_sessions)
    monkeypatch.setattr(mcp_server, "configured_runtime", lambda: runtime)
    result = call("admin_preview", dict(device=name, table="port-bounce", key=port, op="update",
                                        changes={"admin-state": "disabled"}, endpoint_impact=port,
                                        reason="test a path", user_request="cycle one port",
                                        request_id="af7b-exos-separate-check-address"))
    assert result["reason_codes"] == ["port_management_interface"], result
    assert not mutation_blocks(device)
