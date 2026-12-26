import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from netops_core.plugins.xt.identity import fabric_engine as fe
from netops_core.plugins.xt.identity.fabric_engine_ssh import Result
from netops_core.firmware_warnings import firmware_result
from netops_core.session import SessionError
from netops_core.vault import Credential
from netops_auditor import cli, collect, engine, platforms
from netops_auditor.plugin_host import xt_layer

capture = xt_layer("audit.fabric_engine_collect")
l1 = xt_layer("audit.l1_fabric_engine")

FIXTURES = Path(__file__).parent / "fixtures"
LIVE = FIXTURES / "fabric-engine"
FABRIC3_VIST = json.loads((LIVE / "fabric3-vist-9.3.1.json").read_text())
CORE = Path(__file__).resolve().parents[2] / "netops-core/tests/fixtures/fabric-engine-9.3.1.0"
TENANT = DEVICE = "example"
RULES = engine.load_catalog("fabric-engine")
INTENT = {
    "ntp_auth_required": True, "ntp_synchronization_required": True, "routing_required": True,
    "management_prefixes": ["192.0.2.0/24"], "login_role": "ro", "vist_required": True, "minimum_lockout_seconds": 300,
    "ports": {"1/1": {"role": "unused", "native_vlan": 10}}, "mlt_members": {"5": ["1/1", "1/2"]},
    "static_routes": [{"vrf": "example", "prefix": "192.0.2.0/24", "next_hop": "198.51.100.1"}],
}
POLICY = {"protected_ports": ["1/1"], "management_vlans": [10]}


@pytest.mark.parametrize("rule", RULES, ids=lambda rule: rule.id)
@pytest.mark.parametrize("variant", ["positive", "negative", "not-evaluated"])
def test_rule_fixtures(rule, variant):
    tree = l1.parse((FIXTURES / "rules" / rule.id / f"{variant}.conf").read_text(), verified=True)
    identity = {"role": "rwa" if variant == "positive" and rule.id.endswith("login-role") else "ro"}
    ntp = "ntp-down.txt" if variant == "positive" else "ntp-up-derived.txt"
    vist = ((LIVE / "vist-empty.txt").read_text() if variant == "positive"
            else FABRIC3_VIST["vist-corrected"]["node-1"]["show virtual-ist"])
    access = "access-policy-disabled.txt" if variant == "positive" else "access-policy-allowlist-derived.txt"
    metadata = platforms.SnapshotMetadata("fabric_engine", auxiliary={
        "access policy": l1.access_policy((LIVE / access).read_text()),
        "identity": identity,
        "ntp status": l1.operational_state("ntp status", (LIVE / ntp).read_text()),
        "vIST status": l1.operational_state("vIST status", vist),
    })
    context = platforms.AuditContext(INTENT, metadata, False, POLICY)
    hits, statuses = engine.evaluate(tree, TENANT, DEVICE, (rule,), context=context)
    assert bool(hits) == (variant == "positive")
    assert statuses[rule.id][0] == ("not-evaluated" if variant == "not-evaluated" else "evaluated")


def _responses(admin=False):
    return {
        fe.SYS_INFO: (CORE / "sys-info.txt").read_bytes(),
        fe.SOFTWARE: (CORE / "software.txt").read_bytes(),
        fe.CLI_INFO: (CORE / "cli-info.txt").read_bytes(),
        fe.BOOT_FLAGS: (CORE / "boot-flags.txt").read_bytes(),
        fe.account_query("example-user"): b"example-user " + (b"rwa" if admin else b"ro") + b"\n",
        capture.RUNNING: (LIVE / "running-defaults.conf").read_bytes(),
        capture.VERBOSE: (LIVE / "running-verbose.conf").read_bytes(),
        capture.NTP: (LIVE / "ntp-down.txt").read_bytes(),
        capture.VIST: (LIVE / "vist-empty.txt").read_bytes(),
        capture.ACCESS_POLICY: (LIVE / "access-policy-disabled.txt").read_bytes(),
    }


def _fake_transport(monkeypatch, replies, *, login="example-user", key="pinned-fixture"):
    calls = []

    class Shell:
        prompt = SimpleNamespace(mode="user_exec")

        def __enter__(self):
            return self

        def __exit__(self, *exc):
            pass

        def enable(self):
            calls.append("enable")
            self.prompt = SimpleNamespace(mode="privileged_exec")
            return self.prompt

        def run(self, command):
            calls.append(command)
            answer = replies[command]
            if isinstance(answer, SessionError):
                raise answer
            if isinstance(answer, Result):
                return answer
            return Result(0, answer, b"", "", "")

    def open_session(target, credential, **options):
        assert target.host_key == key
        assert credential.login == login
        calls.append("open")
        return Shell()

    monkeypatch.setattr(capture.fabric_engine_ssh, "open_session", open_session)
    return calls


def _collect(**options):
    credential = Credential("example", "password", "synthetic-only", "example-user")
    return collect.collect_ssh(DEVICE, "fabric-engine", "host.example.com", 22, credential, "pin",
                               inventory_platform="fabric_engine", host_key="pinned-fixture", **options)


@pytest.mark.parametrize("required", [False, True])
def test_three_member_auto_sense_fabric_audit(monkeypatch, required):
    replies = _responses()
    replies[capture.RUNNING] = (LIVE / "running-fabric-auto-sense.conf").read_bytes()
    replies[capture.VIST] = (LIVE / "vist-fabric-auto-sense.txt").read_bytes()
    calls = _fake_transport(monkeypatch, replies)
    snapshot, _ = _collect()
    rules = tuple(rule for rule in RULES if rule.id.startswith("fabric-engine.fabric."))
    context = platforms.AuditContext({"vist_required": required}, snapshot.metadata, True, {})
    hits, statuses = cli._audit("fabric-engine", snapshot.text, TENANT, DEVICE, rules, context=context)
    assert snapshot.metadata.auxiliary["vIST status"] == "absent"
    assert capture.RUNNING in calls and capture.VIST in calls
    assert {hit.rule_id for hit in hits} == ({"fabric-engine.fabric.vist-down"} if required else set())
    assert statuses["fabric-engine.fabric.spbm-bvid"][0] == "evaluated"
    assert statuses["fabric-engine.fabric.vist-smlt"][0] == "evaluated"
    # The auto-created onboarding VLAN has a binding but no static declaration.
    assert statuses["fabric-engine.fabric.isid-binding"][0] == "not-evaluated"


@pytest.mark.parametrize("node", ["node-1", "node-2"])
@pytest.mark.parametrize(("phase", "state"), [
    ("vist-outage", "up"),
    ("vist-fault", "down"),
    ("vist-corrected", "up"),
])
def test_three_member_live_vist_audit(monkeypatch, phase, node, state):
    evidence = FABRIC3_VIST[phase][node]
    replies = _responses()
    replies[capture.RUNNING] = evidence["running excerpt"].encode()
    replies[capture.VIST] = evidence["show virtual-ist"].encode()
    calls = _fake_transport(monkeypatch, replies)

    snapshot, _ = _collect()
    rules = tuple(rule for rule in RULES if rule.id.startswith("fabric-engine.fabric."))
    context = platforms.AuditContext({"vist_required": True}, snapshot.metadata, True, {})
    hits, statuses = cli._audit("fabric-engine", snapshot.text, TENANT, DEVICE, rules, context=context)

    assert snapshot.metadata.auxiliary["vIST status"] == state
    assert capture.RUNNING in calls and capture.VIST in calls
    assert {hit.rule_id for hit in hits} == ({"fabric-engine.fabric.vist-down"} if state == "down" else set())
    for name in ("spbm-bvid", "vist-smlt", "vist-down"):
        assert statuses[f"fabric-engine.fabric.{name}"][0] == "evaluated"


def _evaluate_acl(monkeypatch, rule_id, body, *, policy=POLICY):
    replies = _responses()
    base = replies[capture.RUNNING]
    preamble = base[:base.index(b"config terminal\n") + len(b"config terminal\n")]
    replies[capture.RUNNING] = preamble + body.encode() + b"\nend\n"
    _fake_transport(monkeypatch, replies)
    snapshot, _ = _collect()
    rule, = (rule for rule in RULES if rule.id == "fabric-engine." + rule_id)
    context = platforms.AuditContext(INTENT, snapshot.metadata, True, policy)
    hits, statuses = cli._audit("fabric-engine", snapshot.text, TENANT, DEVICE, (rule,), context=context)
    return hits, cli._rule_status("fabric-engine", (rule,), statuses, policy, context)[rule.id]


@pytest.mark.parametrize(("heading", "unknown", "invalidated"), [
    ("# PORT CONFIGURATION - PHASE II", 'snmp-server host "truncated-token', {"ports", "snmp"}),
    ("# SNMP V3 CONFIGURATION", 'snmp-server host "truncated-token', {"snmp"}),
    ("# UNMAPPED CONFIGURATION - PHASE II", "unsupported-command option", l1.SECTIONS),
    ("# CONFIGURATION", "unsupported-command option", l1.SECTIONS),
])
def test_unparsed_rows_invalidate_correct_sections(monkeypatch, heading, unknown, invalidated):
    body = "# BOOT CONFIGURATION\n# SNMP CONFIGURATION\n" + heading + "\n" + unknown
    hits, status = _evaluate_acl(monkeypatch, "snmp.v1v2c-community", body)
    assert not hits and status["status"] == "not-evaluated"
    tree = l1.parse("config terminal\n" + body + "\nend\n", verified=True, defaults=l1.VM_DEFAULTS)
    assert tree.incomplete_sections == invalidated
    assert tree.default("boot config", ("flags", "telnetd")) == ((None, 0) if "management" in invalidated else (False, 0))


def test_heading_outside_the_configuration_does_not_prove_presence():
    tree = l1.parse("# NTP CONFIGURATION\nconfig terminal\nend\n# SNMP CONFIGURATION\n", verified=True)
    assert not tree.complete("ntp") and not tree.complete("snmp")


@pytest.mark.parametrize(("other", "expected"), [
    ("192.0.2.3 v3 noAuthNoPriv other-user", "v3-target-without-auth-privacy"),
    ("192.0.2.3 port 163 v3 authNoPriv example-user", "v3-target-without-auth-privacy"),
    ("192.0.2.3 v3 authNoPriv example-user inform timeout 1500 retries 3", "v3-target-without-auth-privacy"),
    ("192.0.2.3 v2c placeholder-community", "not-evaluated"),
    ("192.0.2.4 unsupported v3 authPriv example-user", "not-evaluated"),
])
def test_snmp_keeps_distinct_targets_and_validates_their_syntax(monkeypatch, other, expected):
    body = ("# SNMP CONFIGURATION\nsnmp-server host " + other
            + "\nsnmp-server host 192.0.2.3 v3 authPriv example-user")
    hits, status = _evaluate_acl(monkeypatch, "snmp.v3-auth-priv", body)
    assert (dict(hits[0].evidence)["code"] if hits else status["status"]) == expected


@pytest.mark.parametrize(("rule", "commands", "expected"), [
    ("time.no-ntp-source", "ntp server host.example.com enable\nno ntp server host.example.com enable", "no-ntp-server"),
    ("time.ntp-auth", "ntp server host.example.com auth-enable authentication-key 5\n"
     "no ntp server host.example.com auth-enable", "ntp-authentication-key-disabled"),
    ("time.ntp-auth", "ntp server host.example.com auth-enable\n"
     "ntp server host.example.com authentication-key 5", "evaluated"),
    ("time.ntp-auth", "ntp server host.example.com auth-enable authentication-key 5\n"
     "no ntp server host.example.com unknown-option", "not-evaluated"),
])
def test_ntp_server_attributes_follow_acli_order(monkeypatch, rule, commands, expected):
    hits, status = _evaluate_acl(monkeypatch, rule, "# NTP CONFIGURATION\nntp\n" + commands)
    assert (dict(hits[0].evidence)["code"] if hits else status["status"]) == expected


@pytest.mark.parametrize("vlan", [
    "", "vlan create 10 type unknown-type", "vlan create 10", "vlan create 10 type port-mstprstp unknown",
])
def test_vist_requires_evidence_of_the_vlan_type(monkeypatch, vlan):
    body = ("# VLAN CONFIGURATION\n" + vlan + "\n# MLT CONFIGURATION\n"
            "# VIRTUAL IST CONFIGURATION\nvirtual-ist peer-ip 192.0.2.1 vlan 10")
    hits, status = _evaluate_acl(monkeypatch, "fabric.vist-smlt", body)
    assert not hits and status["status"] == "not-evaluated"


@pytest.mark.parametrize(("smlt", "code"), [
    ("smlt", "smlt-without-vist"),
    ("smlt\n no smlt", None),
])
def test_smlt_without_vist_uses_mlt_interface_context(monkeypatch, smlt, code):
    empty = (LIVE / "mlt-empty.txt").read_text().split("config terminal\n", 1)[1]
    body = empty.rsplit("end", 1)[0].replace(
        "# MLT INTERFACE CONFIGURATION\n", "# MLT INTERFACE CONFIGURATION\ninterface mlt 5\n " + smlt + "\nexit\n")
    hits, status = _evaluate_acl(monkeypatch, "fabric.vist-smlt", body)
    assert status["status"] == "evaluated"
    assert [dict(hit.evidence)["code"] for hit in hits] == ([code] if code else [])


def test_vist_removal_can_be_audited_from_the_complete_configuration():
    rule, = (rule for rule in RULES if rule.id == "fabric-engine.fabric.vist-smlt")
    text = (LIVE / "mlt-empty.txt").read_text()
    context = platforms.AuditContext()
    _, statuses = engine.evaluate(l1.parse(text, verified=True), TENANT, DEVICE, (rule,), context=context)
    assert statuses[rule.id][0] == "evaluated"
    partial = text.replace("# VIRTUAL IST CONFIGURATION\n", "")
    _, statuses = engine.evaluate(l1.parse(partial, verified=True), TENANT, DEVICE, (rule,), context=context)
    assert statuses[rule.id][0] == "not-evaluated"


@pytest.mark.parametrize(("rule", "body"), [
    ("l2.mlt-membership", "# MLT CONFIGURATION\nmlt 5 member 1/1,1/2\nmlt 5 members 1/3"),
    ("l2.mlt-membership", "# MLT CONFIGURATION\nmlt 5 member 1/1,1/2\nmlt 5 member 1/3-1/4"),
    ("l2.mlt-membership", "# MLT CONFIGURATION\nmlt 5 member 1/1,1/2\nunknown-mlt-command"),
    ("l3.static-route-disabled", "# VRF CONFIGURATION\nrouter vrf example\n"
     " ip route 192.0.2.0 255.255.255.0 198.51.100.1 enable\n"
     " ip route 192.0.2.0 255.255.255.0 198.51.100.1 weight 2 disable\nexit"),
    ("l3.static-route-disabled", "# VRF CONFIGURATION\nrouter vrf example\n"
     " ip route 192.0.2.0 255.255.255.0 198.51.100.1 enable\n unknown-route-command\nexit"),
    ("fabric.isid-binding", "# VLAN CONFIGURATION\nvlan i-sid example 10100"),
])
def test_unsupported_acli_operands_cannot_produce_a_pass(monkeypatch, rule, body):
    hits, status = _evaluate_acl(monkeypatch, rule, body)
    assert not hits and status["status"] == "not-evaluated"


def test_management_vlan_without_policy_is_optional(monkeypatch):
    body = "# BOOT CONFIGURATION\nmgmt vlan 10\n enable\nexit"
    hits, status = _evaluate_acl(monkeypatch, "mgmt.management-vlan", body, policy=None)
    assert not hits
    assert status == {"status": "not-evaluated", "reason": "policy-not-configured", "required": False}


def test_management_vlan_rule_keeps_bare_context_separate_from_numbered_vlans(monkeypatch):
    body = "# BOOT CONFIGURATION\nmgmt vlan\n enable\nexit\nmgmt vlan 10\n no enable\nexit"
    hits, status = _evaluate_acl(monkeypatch, "mgmt.management-vlan", body)
    assert not hits and status["status"] == "not-evaluated"
    tree = l1.parse(f"config terminal\n{body}\nend", verified=True)
    assert l1.switch(tree, "management", "enable", path=(l1.Context("management", "vlan"),))[0] is True
    assert l1.switch(tree, "management", "enable", path=(l1.Context("management", "10"),))[0] is False


@pytest.mark.parametrize("second", ["no enable", "enable"])
def test_management_vlan_policy_keeps_numbered_contexts_separate(monkeypatch, second):
    body = f"# BOOT CONFIGURATION\nmgmt vlan 10\n enable\nexit\nmgmt vlan 20\n {second}\nexit"
    hits, status = _evaluate_acl(monkeypatch, "mgmt.management-vlan", body)
    assert status["status"] == "evaluated"
    assert bool(hits) == (second == "enable")
    tree = l1.parse(f"config terminal\n{body}\nend", verified=True)
    assert l1.switch(tree, "management", "enable", path=(l1.Context("management", "10"),))[0] is True
    assert l1.switch(tree, "management", "enable", path=(l1.Context("management", "20"),))[0] == (second == "enable")


def test_inconclusive_spbm_instance_preserves_an_independent_finding(monkeypatch):
    body = ("# VLAN CONFIGURATION\nvlan create 10 type port-mstprstp 0\n"
            "# ISIS CONFIGURATION\nrouter isis\n spbm 1 b-vid 10\n spbm 2 b-vid 20\nexit")
    hits, _ = _evaluate_acl(monkeypatch, "fabric.spbm-bvid", body)
    assert [(hit.object_key, dict(hit.evidence)["code"]) for hit in hits] == [
        ("instance-1", "invalid-bvid-primary-or-type")]


def test_spbm_isis_disabled_is_proven_even_with_incomplete_vlan_section(monkeypatch):
    body = ("# VLAN CONFIGURATION\nunknown vlan option\n"
            "# ISIS CONFIGURATION\nno router isis enable\nrouter isis\n spbm 1 b-vid 10\nexit")
    hits, status = _evaluate_acl(monkeypatch, "fabric.spbm-bvid", body)
    assert [dict(hit.evidence)["code"] for hit in hits] == ["isis-disabled-with-static-spbm"]
    assert status["status"] == "evaluated"


@pytest.mark.parametrize("bad_route,proven", [
    ("ip route unreadable", True),
    ("ip route 203.0.113.0/24 unreadable", True),
    ("ip route 192.0.2.0/24 unreadable", False),
])
def test_static_route_only_ignores_unknown_rows_outside_expected_scope(monkeypatch, bad_route, proven):
    required = "ip route 192.0.2.0/24 198.51.100.1 disable"
    if bad_route == "ip route unreadable":
        body = f"# IP CONFIGURATION\n{bad_route}\n# VRF CONFIGURATION\nrouter vrf example\n {required}\nexit"
    else:
        body = f"# VRF CONFIGURATION\nrouter vrf example\n {required}\n {bad_route}\nexit"
    hits, status = _evaluate_acl(monkeypatch, "l3.static-route-disabled", body)
    assert bool(hits) is proven
    assert status["status"] == ("evaluated" if proven else "not-evaluated")


def test_pinned_collection_runs_acl_plan_and_uses_measured_defaults(monkeypatch):
    calls = _fake_transport(monkeypatch, _responses())
    snapshot, events = _collect(before_open=lambda: calls.append("authorized"), delegated=True)
    assert calls[:5] == ["authorized", "open", fe.SYS_INFO, fe.SOFTWARE, "enable"]
    assert calls[-5:] == [capture.RUNNING, capture.VERBOSE, capture.NTP, capture.VIST, capture.ACCESS_POLICY]
    assert len(events) == len(calls) - 2
    assert snapshot.metadata.complete
    assert snapshot.metadata.inventory_platform == "fabric_engine"
    assert snapshot.metadata.auxiliary["identity"]["role"] == "ro"
    assert snapshot.metadata.auxiliary["identity"]["security_mode"] == "classic"
    assert snapshot.metadata.tree.management_vlans[0][0] == 10
    assert l1.switch(snapshot.metadata.tree, "management", "boot config", suffix=("flags", "telnetd")) == (False, 0)
    assert l1.scalar(snapshot.metadata.tree, "accounts", "cli", ("timeout",)) == (900, 0)
    assert snapshot.metadata.auxiliary["ntp status"] == "down"
    assert snapshot.metadata.auxiliary["vIST status"] == "absent"


@pytest.mark.parametrize("build", ["FEGNS3.9.3.1.0.GA", "FEGNS3.9.3.1.0.PATCH"])
def test_collection_observes_firmware_from_the_existing_software_read(monkeypatch, build):
    replies = _responses()
    verified = "FEGNS3.9.3.1.0.GA"
    replies[fe.SOFTWARE] = replies[fe.SOFTWARE].replace(verified.encode(), build.encode())
    calls = _fake_transport(monkeypatch, replies)

    with firmware_result() as finish:
        snapshot, _ = _collect()
        result = finish({})
    assert calls[:4] == ["open", fe.SYS_INFO, fe.SOFTWARE, "enable"]
    assert calls.count(fe.SOFTWARE) == 1
    assert snapshot.metadata.auxiliary["identity"]["build"] == build
    if build == verified:
        assert "warnings" not in result
    else:
        [warning] = result["warnings"]
        assert (warning["target"], warning["code"], warning["device_version"]) == (
            DEVICE, "firmware_untested", build,
        )


def test_restricted_config_and_optional_timeout_are_distinct(monkeypatch):
    replies = _responses()
    replies[capture.RUNNING] = Result(1, b"Permission denied\n", b"", "", "",
                                     refusal="device_cli_error", complete=False)
    calls = _fake_transport(monkeypatch, replies)
    snap, events = _collect()
    assert snap.metadata.integrity_reason == "permission-denied"
    assert snap.metadata.visibility("snapshot").state == "hidden"
    assert not snap.text and events[-1].outcome == "failed"
    assert calls[-1] == capture.RUNNING

    replies[capture.RUNNING] = (LIVE / "running-defaults.conf").read_bytes()
    replies[capture.NTP] = SessionError("diagnostic body is private", code="idle_timeout")
    snap, events = _collect()
    assert snap.metadata.complete
    assert snap.metadata.visibility("ntp status").reason == "timeout"
    assert snap.metadata.auxiliary["vIST status"] == "absent"


def test_config_content_does_not_count_as_permission_diagnostic(monkeypatch):
    replies = _responses()
    replies[capture.RUNNING] = replies[capture.RUNNING].replace(
        b"\nend\n", b'\nbanner motd "Maintenance notice\naccess denied during the window\n"\nend\n')
    replies[capture.RUNNING] = Result(1, replies[capture.RUNNING], b"", "", "",
                                     refusal="device_cli_error", complete=False)
    _fake_transport(monkeypatch, replies)
    snapshot, _ = _collect()
    assert snapshot.metadata.integrity_reason == "command-rejected"


def test_partial_or_wrong_platform_stops_collection(monkeypatch):
    replies = _responses()
    replies[capture.RUNNING] = b"config terminal\nboot config flags telnetd\n"
    calls = _fake_transport(monkeypatch, replies)
    snap, events = _collect()
    assert not snap.metadata.complete
    assert snap.metadata.integrity_reason == "truncated"
    assert calls[-1] == capture.RUNNING
    replies[fe.SYS_INFO] = b"SysDescr : Switch Engine (9.3.1.0)\n"
    calls.clear()
    with pytest.raises(collect.CollectError, match="identity-mismatch"):
        _collect()
    assert calls == ["open", fe.SYS_INFO]


def test_delegation_refuses_classic_write_role_before_snapshot(monkeypatch):
    calls = _fake_transport(monkeypatch, _responses(admin=True))
    with pytest.raises(collect.CollectError, match="verified ro role"):
        _collect(delegated=True)
    assert capture.RUNNING not in calls


def test_file_format_does_not_infer_defaults_and_cli_sarif_redacts(tmp_path, capsys):
    snapshot = tmp_path / "example.conf"
    snapshot.write_text("config terminal\n# BOOT CONFIGURATION\n"
                        "boot config flags telnetd\nsnmp-server community SYNTHETIC-CANARY\nend\n")
    args = ["run", "--platform", "fabric_engine", "--config", str(snapshot),
            "--tenant", TENANT, "--device", DEVICE]
    assert cli.main(args + ["--json"]) == cli.EXIT_INCOMPLETE
    output = capsys.readouterr().out
    report = json.loads(output)
    assert report["rule_status"]["fabric-engine.mgmt.idle-timeout"]["status"] == "not-evaluated"
    assert {"fabric-engine.mgmt.telnet-enabled", "fabric-engine.snmp.v1v2c-community"} <= {
        row["rule_id"] for row in report["findings"]}
    assert "SYNTHETIC-CANARY" not in output
    assert cli.main(args + ["--sarif"]) == cli.EXIT_INCOMPLETE
    output = capsys.readouterr().out
    assert "fabric-engine.mgmt.telnet-enabled" in output and "SYNTHETIC-CANARY" not in output


def test_dynamic_bvid_and_pvid_are_not_inferred():
    text = (
        "config terminal\n# ISIS CONFIGURATION\nrouter isis\n spbm 1 b-vid 10,20 primary 10\nexit\n"
        "vlan create 10 type spbm-bvlan\n"
        "interface GigabitEthernet 1/1\n auto-sense enable\n default-vlan-id 20\nexit\nend\n"
    )
    tree = l1.parse(text, verified=True)
    tested = tuple(rule for rule in RULES if rule.id.endswith(("spbm-bvid", "static-pvid")))
    hits, statuses = engine.evaluate(tree, TENANT, DEVICE, tested, context=platforms.AuditContext(INTENT))
    assert not hits
    assert {state for state, _ in statuses.values()} == {"not-evaluated"}


def test_incomplete_vist_table_does_not_confirm_absence():
    text = (LIVE / "vist-empty.txt").read_text()
    assert l1.operational_state("vIST status", text.split("NEGOTIATED", 1)[0]) is None


HW = Path(__file__).resolve().parents[2] / "netops-core/tests/fixtures/fabric-engine-9.3.3.0"


def test_hardware_ro_account_reads_security_mode_from_the_verbose_configuration(monkeypatch):
    replies = _responses()
    replies[fe.SYS_INFO] = (HW / "sys-info.txt").read_bytes()
    replies[fe.SOFTWARE] = (HW / "software.txt").read_bytes()
    replies[fe.BOOT_FLAGS] = Result(1, (CORE / "refused.txt").read_bytes(), b"", "", "",
                                    refusal="device_cli_error", complete=False)
    replies[capture.VERBOSE] = (LIVE / "running-verbose-5320-fe9330.conf").read_bytes()
    calls = _fake_transport(monkeypatch, replies)
    snapshot, _ = _collect()
    identity = snapshot.metadata.auxiliary["identity"]
    assert (identity["model"], identity["build"], identity["role"], identity["security_mode"]) == (
        "5320-48T-8XE", "9.3.3.0.GA", "ro", "classic")
    assert identity["firmware_support"]["status"] == "tested"
    assert snapshot.metadata.visibility("security mode").state == "visible"
    assert snapshot.metadata.visibility("defaults").state == "visible"
    # The verbose read serves the security mode and the defaults once.
    assert calls.count(capture.VERBOSE) == 1
    assert calls.index(fe.BOOT_FLAGS) < calls.index(capture.VERBOSE) < calls.index(capture.RUNNING)
    context = platforms.AuditContext({}, snapshot.metadata, True, {})
    _, statuses = cli._audit("fabric-engine", snapshot.text, TENANT, DEVICE, RULES, context=context)
    for rule in ("fabric-engine.mgmt.http-enabled", "fabric-engine.mgmt.telnet-enabled",
                 "fabric-engine.mgmt.idle-timeout", "fabric-engine.logging.no-syslog-target"):
        assert statuses[rule][0] == "evaluated", (rule, statuses[rule])

    # Without the verbose flag line the mode stays unknown and nothing is assumed.
    replies[capture.VERBOSE] = (LIVE / "running-verbose.conf").read_bytes()
    snapshot, _ = _collect()
    assert snapshot.metadata.auxiliary["identity"]["security_mode"] == "unknown"
    _, statuses = cli._audit("fabric-engine", snapshot.text, TENANT, DEVICE, RULES,
                             context=platforms.AuditContext({}, snapshot.metadata, True, {}))
    assert statuses["fabric-engine.mgmt.idle-timeout"][0] == "not-evaluated"


def test_hardware_4220_ro_account_uses_the_measured_defaults(monkeypatch):
    replies = _responses()
    replies[fe.SYS_INFO] = (HW / "sys-info-4220.txt").read_bytes()
    replies[fe.SOFTWARE] = (HW / "software-4220.txt").read_bytes()
    replies[fe.BOOT_FLAGS] = Result(1, (CORE / "refused.txt").read_bytes(), b"", "", "",
                                    refusal="device_cli_error", complete=False)
    replies[capture.VERBOSE] = (LIVE / "running-verbose-4220-fe9330.conf").read_bytes()
    _fake_transport(monkeypatch, replies)
    snapshot, _ = _collect()
    identity = snapshot.metadata.auxiliary["identity"]
    assert (identity["model"], identity["build"], identity["role"], identity["security_mode"]) == (
        "4220-12P-4X", "9.3.3.0.GA", "ro", "classic")
    assert identity["firmware_support"]["status"] == "tested"
    assert snapshot.metadata.visibility("defaults").state == "visible"
    context = platforms.AuditContext({}, snapshot.metadata, True, {})
    _, statuses = cli._audit("fabric-engine", snapshot.text, TENANT, DEVICE, RULES, context=context)
    for rule in ("fabric-engine.mgmt.http-enabled", "fabric-engine.mgmt.telnet-enabled",
                 "fabric-engine.mgmt.idle-timeout", "fabric-engine.logging.no-syslog-target"):
        assert statuses[rule][0] == "evaluated", (rule, statuses[rule])


def test_incomplete_snapshot_without_active_build(monkeypatch):
    replies = _responses()
    replies[fe.SOFTWARE] = b""
    replies[capture.RUNNING] = Result(1, b"Permission denied\n", b"", "", "",
                                     refusal="device_cli_error", complete=False)
    _fake_transport(monkeypatch, replies)
    snapshot, events = _collect()
    assert not snapshot.metadata.complete and events[-1].outcome == "failed"
    assert snapshot.metadata.integrity_reason == "permission-denied"
    assert snapshot.metadata.identity.build is None
    assert snapshot.metadata.auxiliary["identity"]["firmware_support"]["status"] == "unknown"


@pytest.mark.parametrize(("failure", "expected"), [
    ("open", "login: authentication-failed"),
    ("sys-info", r"identity unverified \(timeout\)"),
    ("identity", "identity-mismatch"),
    ("enable", None),
])
def test_failure_before_or_at_the_first_snapshot_never_escapes_as_an_unbound_identity(monkeypatch, failure, expected):
    """Every failure up to the first snapshot() keeps the 1.0.22 outcome: before the software read the collection
    ends with CollectError, the refused enable of the same session gives an incomplete snapshot."""
    replies = _responses()
    if failure == "sys-info":
        replies[fe.SYS_INFO] = SessionError("diagnostic body is private", code="idle_timeout")
    elif failure == "identity":
        replies[fe.SYS_INFO] = b"SysDescr : Switch Engine (9.3.1.0)\n"
    calls = _fake_transport(monkeypatch, replies)
    opened = capture.fabric_engine_ssh.open_session

    def open_session(target, credential, **options):
        if failure == "open":
            raise SessionError("diagnostic body is private", code="auth")
        shell = opened(target, credential, **options)
        if failure == "enable":
            def refused():
                raise SessionError("diagnostic body is private", code="enable_refused")
            shell.enable = refused
        return shell

    monkeypatch.setattr(capture.fabric_engine_ssh, "open_session", open_session)
    if expected is not None:
        with pytest.raises(collect.CollectError, match=expected):
            _collect()
        assert fe.SOFTWARE not in calls and capture.RUNNING not in calls
        return
    snapshot, events = _collect()
    assert calls == ["open", fe.SYS_INFO, fe.SOFTWARE]
    assert not snapshot.metadata.complete and not snapshot.text and events[-1].outcome == "failed"
    assert snapshot.metadata.integrity_reason == "command-rejected"
    assert snapshot.metadata.identity.os == "fabric_engine"
    assert snapshot.metadata.identity.build == snapshot.metadata.auxiliary["identity"]["build"]


@pytest.mark.parametrize("command", [fe.SYS_INFO, fe.SOFTWARE, fe.CLI_INFO, fe.BOOT_FLAGS, fe.account_query("example-user"),
                                     capture.RUNNING, capture.VERBOSE, capture.NTP, capture.VIST, capture.ACCESS_POLICY])
@pytest.mark.parametrize("code", ["idle_timeout", "auth"])
def test_every_failing_read_ends_in_a_snapshot_or_collect_error(monkeypatch, command, code):
    replies = _responses()
    replies[command] = SessionError("diagnostic body is private", code=code)
    _fake_transport(monkeypatch, replies)
    try:
        snapshot, _ = _collect()
    except collect.CollectError:
        assert command == fe.SYS_INFO
        return
    assert snapshot.metadata.identity is not None and snapshot.metadata.identity.os == "fabric_engine"


REDISTRIBUTED = (CORE / "running-ip-redistribute.txt").read_bytes()
APPLIED = REDISTRIBUTED[REDISTRIBUTED.index(b"end\n"):]


def _fabric_audit(monkeypatch, running):
    replies = _responses()
    replies[capture.RUNNING] = running
    replies[capture.VIST] = (LIVE / "vist-fabric-auto-sense.txt").read_bytes()
    _fake_transport(monkeypatch, replies)
    snapshot, _ = _collect()
    context = platforms.AuditContext({"vist_required": False}, snapshot.metadata, True, {})
    return cli._audit("fabric-engine", snapshot.text, TENANT, DEVICE, RULES, context=context)


def test_redistribution_applied_after_the_end_does_not_change_the_audit(monkeypatch):
    base = (LIVE / "running-fabric-auto-sense.conf").read_bytes()
    assert base.count(b"end\n") == 1 and b"isis apply redistribute direct" in APPLIED
    expected = _fabric_audit(monkeypatch, base)
    hits, statuses = _fabric_audit(monkeypatch, base.replace(b"end\n", APPLIED))
    assert statuses == expected[1] and {hit.rule_id for hit in hits} == {hit.rule_id for hit in expected[0]}
    assert statuses["fabric-engine.fabric.spbm-bvid"][0] == "evaluated"
    cut = _fabric_audit(monkeypatch, base.replace(b"end\n", APPLIED.replace(b"direct", b"dir")))[1]
    assert {status[0] for status in cut.values()} == {"not-evaluated"}


def test_the_isis_source_address_does_not_change_the_audit(monkeypatch):
    base = (LIVE / "running-fabric-auto-sense.conf").read_bytes()
    row = b"ip-source-address 203.0.113.2\n"
    assert row in (CORE / "running-isis-source-address.txt").read_bytes()
    expected = _fabric_audit(monkeypatch, base)[1]
    assert expected["fabric-engine.fabric.spbm-bvid"][0] == "evaluated"
    statuses = _fabric_audit(monkeypatch, base.replace(b"router isis\nexit\n", b"router isis\n" + row + b"exit\n", 1))[1]
    assert statuses == expected


VERBOSE_LAYOUT = (LIVE / "running-verbose-layout.conf").read_text()
DEFAULT_RULES = {
    "no boot config flags telnetd": "mgmt.telnet-enabled",
    # Either web server line alone is enough for its rule, see the test of both.
    "no web-server enable": None, "web-server secure-only": None, "cli timeout 900": "mgmt.idle-timeout",
    "syslog enable": "logging.no-syslog-target", "ip routing": "l3.routing-disabled",
}


RULES_ON_DEFAULTS = (*filter(None, DEFAULT_RULES.values()), "mgmt.http-enabled")


def _unverified_audit(monkeypatch, verbose, *, running=lambda text: text):
    """The audit of a build without a measured default profile: only its own verbose read supplies the defaults."""
    replies = _responses()
    replies[fe.SOFTWARE] = replies[fe.SOFTWARE].replace(b"FEGNS3.9.3.1.0.GA", b"FEGNS3.9.3.1.0.PATCH")
    normal = replies[capture.RUNNING].decode().replace("# NTP CONFIGURATION\n", "# IP CONFIGURATION\n# NTP CONFIGURATION\n")
    replies[capture.RUNNING] = running(normal).encode()
    replies[capture.VERBOSE] = verbose.encode()
    _fake_transport(monkeypatch, replies)
    snapshot, _ = _collect()
    identity = snapshot.metadata.auxiliary["identity"]
    assert (identity["model"], identity["build"]) not in l1.DEFAULT_BUILDS and identity["security_mode"] == "classic"
    context = platforms.AuditContext(INTENT, snapshot.metadata, True, POLICY)
    hits, statuses = cli._audit("fabric-engine", snapshot.text, TENANT, DEVICE, RULES, context=context)
    return snapshot.metadata, {hit.rule_id for hit in hits}, statuses


def test_the_layout_of_a_complete_verbose_read_gives_the_defaults_of_an_unverified_build(monkeypatch):
    metadata, hits, statuses = _unverified_audit(monkeypatch, VERBOSE_LAYOUT)
    assert metadata.visibility("defaults").state == "visible"
    assert {key: metadata.tree.default(*key) for key in l1.DEFAULT_HEADINGS} == l1.VM_DEFAULTS
    for rule in RULES_ON_DEFAULTS:
        assert statuses["fabric-engine." + rule][0] == "evaluated", (rule, statuses["fabric-engine." + rule])
    assert not hits & {"fabric-engine.mgmt.telnet-enabled", "fabric-engine.l3.routing-disabled"}
    # The configuration parser, shared with Admin, still refuses the layout that only the verbose output has.
    issues = l1.parse(VERBOSE_LAYOUT, origin="running-verbose").snapshot.issues
    assert {issue.partition(":")[0] for issue in issues} == {"unexpected_context", "invalid_framing"}


@pytest.mark.parametrize("line", DEFAULT_RULES)
@pytest.mark.parametrize("change", ["missing", "another heading", "a VRF section"])
def test_a_default_that_the_switch_does_not_print_in_its_section_is_not_assumed(monkeypatch, line, change):
    assert VERBOSE_LAYOUT.count("\n" + line + "\n") == 1
    verbose = VERBOSE_LAYOUT.replace("\n" + line + "\n", "\n")
    if change != "missing":
        heading = "# ES CONFIGURATION\n" if change == "another heading" else "# IP CONFIGURATION -  VRF\n"
        verbose = verbose.replace("# ISIS CONFIGURATION\n", heading + line + "\n# ISIS CONFIGURATION\n")
    metadata, hits, statuses = _unverified_audit(monkeypatch, verbose)
    unknown = [key for key in l1.DEFAULT_HEADINGS if metadata.tree.default(*key)[0] is None]
    assert [" ".join((verb, *suffix)) for verb, suffix in unknown] == [line.removeprefix("no ").removesuffix(" 900")]
    if rule := DEFAULT_RULES[line]:
        assert statuses["fabric-engine." + rule][0] == "not-evaluated" and "fabric-engine." + rule not in hits


def test_the_web_server_without_any_printed_value_is_not_evaluated(monkeypatch):
    verbose = VERBOSE_LAYOUT.replace("no web-server enable\nweb-server secure-only\n", "")
    metadata, hits, statuses = _unverified_audit(monkeypatch, verbose)
    assert metadata.visibility("defaults").state == "visible"
    assert statuses["fabric-engine.mgmt.http-enabled"][0] == "not-evaluated"
    assert "fabric-engine.mgmt.http-enabled" not in hits


@pytest.mark.parametrize("cut", [
    lambda text: text.removesuffix("end\n"), lambda text: text[:text.index("# WEB CONFIGURATION")],
    lambda text: text.replace("config terminal\n", "", 1).replace("configure terminal\n", ""),
])
def test_a_verbose_read_without_its_start_or_end_stays_truncated(monkeypatch, cut):
    metadata, _, statuses = _unverified_audit(monkeypatch, cut(VERBOSE_LAYOUT))
    assert metadata.visibility("defaults").state == "incomplete"
    assert {metadata.tree.default(*key)[0] for key in l1.DEFAULT_HEADINGS} == {None}
    for rule in RULES_ON_DEFAULTS:
        assert statuses["fabric-engine." + rule][0] == "not-evaluated"


def test_only_lines_inside_the_configuration_are_defaults():
    tree = l1.parse("config terminal\n# WEB CONFIGURATION\nend\n", verified=True)
    text = "# WEB CONFIGURATION\nweb-server enable\nconfig terminal\nend\n# WEB CONFIGURATION\nweb-server enable\n"
    assert l1.with_defaults(tree, text).defaults == {}


def test_an_explicit_setting_wins_over_the_verbose_value(monkeypatch):
    metadata, hits, statuses = _unverified_audit(
        monkeypatch, VERBOSE_LAYOUT, running=lambda text: text.replace(
            "# WEB CONFIGURATION\n", "# WEB CONFIGURATION\nweb-server enable\nno web-server secure-only\n").replace(
            "# CLI CONFIGURATION\n", "# CLI CONFIGURATION\ncli timeout 0\n"))
    value, line = l1.switch(metadata.tree, "management", "web-server", suffix=("enable",))
    assert value is True and line > 0
    assert l1.scalar(metadata.tree, "accounts", "cli", ("timeout",))[0] == 0
    assert {"fabric-engine.mgmt.http-enabled", "fabric-engine.mgmt.idle-timeout"} <= hits
