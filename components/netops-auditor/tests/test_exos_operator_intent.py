import asyncio
import json
from contextlib import contextmanager
from pathlib import Path
from subprocess import CompletedProcess

import pytest

from netops_auditor import cli, collect, mcp_server
from netops_auditor.store import Store
from test_channel_events_on_failure import DEVICE, HOST, LOGIN, TENANT, stored, write_inventory, write_vault
from test_multiplatform_collect import (
    EXOS_DUMP, EXOS_SHOW, EXOS_SWITCH, EXOS_VERSION, VM_DUMP, VM_VERSION,
    X435_DUMP, X435_SWITCH, X435_VERSION, Transport,
)


FIXTURES = Path(__file__).parent / "fixtures" / "rules"
SAVED = "exos.mgmt.unsaved-configuration"
POE = "exos.ports.poe-admin-state"
LAG = "exos.l2.lag-membership"
BPDU = "exos.l2.bpdu-guard"
# the counted comparison (netops_core.exos_config.counted_comparison_command, Total lines: N)
COMPARE = "show configuration difference primary context 256 | count"
X440_EXEC = (Path(__file__).parents[2] / "netops-admin" / "tests" / "fixtures" / "exos_live_1018"
             / "x440g2-33.7.1.6__difference-exec.txt")


def counted(diff):
    """The | count answer of a comparison: its lines and Total lines: N."""
    return diff + b"Total lines: %d\n" % len(diff.decode().splitlines())
POWER = "show inline-power info detail ports 8"
POWER_INTENT = {"ports": {"8": {"poe_enabled": True}}}
LAG_INTENT = {"lag_members": {"10": ["10", "8"]}}
X440_READ_ONLY = Path(__file__).parent / "fixtures" / "exos-taxonomy" / "x440-read-only"


@pytest.fixture(autouse=True)
def ssh_readback_sessions(monkeypatch):
    sessions = []

    class FakeSession:
        def __init__(self):
            self.channels = 0
            self.closed = False

        def options(self, *_):
            self.channels += 1
            return []

    @contextmanager
    def command_session(**_):
        session = FakeSession()
        sessions.append(session)
        try:
            yield session
        finally:
            session.closed = True

    monkeypatch.setattr(collect.ssh, "command_session", command_session)
    return sessions


def fixture(rule, scenario):
    return (FIXTURES / rule / (scenario + ".conf")).read_bytes()


def collect_report(tmp_path, monkeypatch, capsys, transport, intent):
    transport.install(monkeypatch)
    inventory = write_inventory(tmp_path)
    document = json.loads(inventory.read_text())
    document["devices"][0]["platform"] = "exos"
    document["devices"][0]["auditor"]["required_sections"] = ["vlan"]
    inventory.write_text(json.dumps(document))
    policy = tmp_path / "policy.json"
    policy.write_text(json.dumps({"audit_intent": intent}))
    database = tmp_path / "audit.sqlite"
    rc = cli.main(["collect", "--inventory", str(inventory), "--vault", str(write_vault(tmp_path)),
                   "--device", DEVICE, "--tenant", TENANT, "--store", str(database), "--policy", str(policy), "--json"])
    output = capsys.readouterr()
    return rc, output, database


def assert_rule(report, rule_id, state, evidence):
    status = report["rule_status"][rule_id]
    assert status["required"] and status["status"] == state
    findings = [item["evidence"]["state"] for item in report["findings"] if item["rule_id"] == rule_id]
    assert findings == ([] if evidence is None else [evidence])


@pytest.mark.parametrize("scenario, state, evidence, outcome", [
    ("positive", "evaluated", "running-differs-from-saved", "ok"),
    ("negative", "evaluated", None, "ok"),
    ("not-evaluated", "not-evaluated", None, "failed"),
])
def test_compare_saved_from_operator_policy(tmp_path, monkeypatch, capsys, scenario, state, evidence, outcome):
    diff = counted(b"" if scenario == "negative" else fixture(SAVED, scenario))
    transport = Transport(EXOS_SHOW, VM_DUMP, {EXOS_VERSION: VM_VERSION, EXOS_SWITCH: fixture(SAVED, "negative"),
                                               COMPARE: diff})
    _, output, database = collect_report(tmp_path, monkeypatch, capsys, transport, {"compare_saved": True})
    assert not output.err and "create vlan" not in output.out
    assert_rule(json.loads(output.out), SAVED, state, evidence)
    assert transport.commands == [EXOS_SHOW, EXOS_VERSION, EXOS_SWITCH, COMPARE]
    runs, events = stored(database)
    assert events[-1] == (f"{LOGIN}@{HOST} {COMPARE}", outcome, runs[-1])


def test_readback_session_failure_keeps_the_collected_snapshot(tmp_path, monkeypatch, capsys):
    def unavailable(**_):
        raise OSError("no space for the SSH control socket")

    monkeypatch.setattr(collect.ssh, "command_session", unavailable)
    transport = Transport(EXOS_SHOW, VM_DUMP, {EXOS_VERSION: VM_VERSION, EXOS_SWITCH: fixture(SAVED, "negative")})
    rc, output, database = collect_report(tmp_path, monkeypatch, capsys, transport, {"compare_saved": True})

    assert rc == cli.EXIT_INCOMPLETE and not output.err
    report = json.loads(output.out)
    assert_rule(report, SAVED, "not-evaluated", None)
    assert report["snapshot_sha256"]
    assert transport.commands == [EXOS_SHOW, EXOS_VERSION, EXOS_SWITCH]
    runs, events = stored(database)
    assert events[-1] == (f"{LOGIN}@{HOST} {COMPARE}", "failed", runs[-1])


@pytest.mark.parametrize("case", ["order", "binding", "outside-ssh"])
def test_compare_saved_distinguishes_ssh_key_order_from_a_binding_change(tmp_path, monkeypatch, capsys, case):
    fixture_path = Path(__file__).parents[2] / "netops-core/tests/fixtures/exos-ssh-key-order/saved-diff.txt"
    diff = fixture_path.read_bytes().replace(b"startup.cfg", b"primary.cfg")
    if case == "binding":
        diff = diff.replace(b"+configure sshd2 user-key example-key01 add user operator01",
                            b"+configure sshd2 user-key example-key01 add user operator04")
    if case == "outside-ssh":
        diff = diff.replace(b"# Module exsshd configuration.", b"# Module upm configuration.")
    diff = counted(diff)
    transport = Transport(EXOS_SHOW, VM_DUMP, {EXOS_VERSION: VM_VERSION, EXOS_SWITCH: fixture(SAVED, "negative"),
                                               COMPARE: diff})
    _, output, _ = collect_report(tmp_path, monkeypatch, capsys, transport, {"compare_saved": True})

    assert_rule(json.loads(output.out), SAVED, "evaluated", None if case == "order" else "running-differs-from-saved")
    assert "example-key01" not in output.out and "operator04" not in output.out
    assert transport.commands == [EXOS_SHOW, EXOS_VERSION, EXOS_SWITCH, COMPARE]


def test_comparison_never_executes_an_unverified_filename():
    switch = fixture(SAVED, "negative").replace(b"primary.cfg", b"primary;show version.cfg", 1)
    transport = Transport(EXOS_SHOW, VM_DUMP, {EXOS_VERSION: VM_VERSION, EXOS_SWITCH: switch})
    snapshot, _ = transport.collect("exos", exos_intent={"compare_saved": True})
    assert snapshot.metadata.visibility("saved configuration").state == "incomplete"
    assert transport.commands == [EXOS_SHOW, EXOS_VERSION, EXOS_SWITCH]


def test_optional_switch_read_failure_keeps_primary_snapshot_and_model(tmp_path, monkeypatch, capsys):
    version = VM_VERSION + b"\nSystem Type: EXOS-VM\n"
    answers = {EXOS_VERSION: version, EXOS_SWITCH: None}
    baseline = Transport(EXOS_SHOW, VM_DUMP, answers)
    expected, _ = baseline.collect("exos")
    assert baseline.commands == [EXOS_SHOW, EXOS_VERSION]

    transport = Transport(EXOS_SHOW, VM_DUMP, answers)
    snapshot, events = transport.collect("exos", exos_intent={"compare_saved": True})
    assert snapshot.metadata.complete and snapshot.metadata.visibility("vlan") == expected.metadata.visibility("vlan")
    assert snapshot.sha256 == expected.sha256
    assert snapshot.metadata.visibility("saved configuration").reason == "timeout"
    assert transport.commands == [EXOS_SHOW, EXOS_VERSION, EXOS_SWITCH]
    assert events[-1].outcome == collect.OUTCOME_FAILED

    transport = Transport(EXOS_SHOW, VM_DUMP, answers)
    _, output, database = collect_report(tmp_path, monkeypatch, capsys, transport, {"compare_saved": True})
    assert_rule(json.loads(output.out), SAVED, "not-evaluated", None)
    runs, events = stored(database)
    assert events[-1] == (f"{LOGIN}@{HOST} {EXOS_SWITCH}", "failed", runs[-1])


@pytest.mark.parametrize("stderr, reason", [
    (b"Permission denied\n", "permission-denied"),
    (b"Error: saved configuration file is missing\n", "transport-error"),
])
def test_comparison_with_empty_stdout_and_device_stderr_stays_unproven(
    tmp_path, monkeypatch, capsys, stderr, reason,
):
    class RefusedComparison(Transport):
        def run(self, command, **kwargs):
            result = super().run(command, **kwargs)
            if command[-1] == COMPARE:
                return CompletedProcess(command, 0, b"", stderr)
            return result

    transport = RefusedComparison(EXOS_SHOW, VM_DUMP, {EXOS_VERSION: VM_VERSION,
                                                       EXOS_SWITCH: fixture(SAVED, "negative")})
    snapshot, events = transport.collect("exos", exos_intent={"compare_saved": True})
    assert snapshot.metadata.complete
    assert snapshot.metadata.visibility("saved configuration").reason == reason
    assert events[-1].outcome == collect.OUTCOME_FAILED

    transport = RefusedComparison(EXOS_SHOW, VM_DUMP, {EXOS_VERSION: VM_VERSION,
                                                       EXOS_SWITCH: fixture(SAVED, "negative")})
    _, output, database = collect_report(tmp_path, monkeypatch, capsys, transport, {"compare_saved": True})
    assert not output.err
    assert_rule(json.loads(output.out), SAVED, "not-evaluated", None)
    runs, events = stored(database)
    assert events[-1] == (f"{LOGIN}@{HOST} {COMPARE}", "failed", runs[-1])


@pytest.mark.parametrize("scenario, state, evidence", [
    ("positive", "evaluated", "disabled-against-intent"),
    ("negative", "evaluated", None),
    ("indented", "evaluated", "disabled-against-intent"),
    ("not-evaluated", "not-evaluated", None),
])
def test_poe_compares_configured_state(tmp_path, monkeypatch, capsys, scenario, state, evidence):
    if scenario == "indented":
        answer = b"\n".join(b"    " + line if b":" in line else line
                            for line in fixture(POE, "positive").split(b"\n"))
    else:
        answer = fixture(POE, scenario)
    transport = Transport(EXOS_SHOW, X435_DUMP, {EXOS_VERSION: X435_VERSION, EXOS_SWITCH: X435_SWITCH,
                                                 POWER: answer})
    _, output, _ = collect_report(tmp_path, monkeypatch, capsys, transport, POWER_INTENT)
    assert not output.err
    report = json.loads(output.out)
    assert_rule(report, POE, state, evidence)
    assert report["rule_status"]["exos.l2.bpdu-guard"]["required"] is False
    assert transport.commands[-1] == POWER


def test_saved_comparison_without_intent_is_not_evaluated(tmp_path, monkeypatch, capsys):
    # without compare_saved nothing is read; the rule was reported pass and scored.
    answer = fixture(POE, "negative")
    transport = Transport(EXOS_SHOW, X435_DUMP, {EXOS_VERSION: X435_VERSION, EXOS_SWITCH: X435_SWITCH,
                                                 POWER: answer})
    rc, output, _ = collect_report(tmp_path, monkeypatch, capsys, transport, POWER_INTENT)
    report = json.loads(output.out)
    assert rc == 0 and not output.err
    assert report["rule_status"][SAVED] == {"status": "not-evaluated", "reason": "policy-not-configured",
                                            "required": False}
    assert report["coverage"]["rule_outcomes"][SAVED] == "not_evaluated"
    assert report["coverage"]["complete"] is True
    assert COMPARE not in transport.commands
    assert [item for item in report["findings"] if item["rule_id"] == SAVED] == []


class SnapshotFailureTransport(Transport):
    def __init__(self, rc, stdout, answers=None):
        super().__init__(EXOS_SHOW, stdout, answers)
        self.snapshot_rc = rc

    def run(self, command, **kwargs):
        result = super().run(command, **kwargs)
        if command[-1] == EXOS_SHOW:
            return CompletedProcess(command, self.snapshot_rc, result.stdout, b"Authorized users only.\n")
        return result


@pytest.mark.parametrize("expected, poe_finding, saved_finding", [
    (True, None, None),
    (False, "enabled-against-intent", None),
    (True, None, "running-differs-from-saved"),
])
def test_x440_read_only_account_audits_independent_readbacks(
    tmp_path, monkeypatch, capsys, expected, poe_finding, saved_finding,
):
    power = "show inline-power info detail ports 5"
    diff = counted(fixture(SAVED, "positive") if saved_finding else b"")
    transport = SnapshotFailureTransport(
        254, (X440_READ_ONLY / "configuration-denied.txt").read_bytes(),
        {EXOS_SWITCH: fixture(SAVED, "negative"), COMPARE: diff,
         power: (X440_READ_ONLY / "poe-port.txt").read_bytes()},
    )
    intent = {"compare_saved": True,
              "ports": {"5": {"poe_enabled": expected, "role": "edge"}},
              "lag_members": {"5": ["5", "11"]}}
    rc, output, database = collect_report(tmp_path, monkeypatch, capsys, transport, intent)
    assert rc == cli.EXIT_INCOMPLETE and not output.err
    report = json.loads(output.out)
    assert_rule(report, SAVED, "evaluated", saved_finding)
    assert_rule(report, POE, "evaluated", poe_finding)
    assert_rule(report, LAG, "not-evaluated", None)
    assert_rule(report, BPDU, "not-evaluated", None)
    assert any(item["rule_id"] == "exos.snapshot.incomplete"
               and item["evidence"]["reason"] == "permission-denied" for item in report["findings"])
    assert transport.commands == [EXOS_SHOW, EXOS_SWITCH, COMPARE, power]
    _, events = stored(database)
    assert [event[1] for event in events] == ["failed", "ok", "ok", "ok"]


@pytest.mark.parametrize("snapshot_rc, other_reply, intent", [
    (254, b"Unexpected device error.\n", {"compare_saved": True}),
    (1, None, POWER_INTENT),
    (254, None, LAG_INTENT),
])
def test_exos_snapshot_failure_keeps_collect_error(tmp_path, monkeypatch, capsys, snapshot_rc, other_reply, intent):
    reply = (X440_READ_ONLY / "configuration-denied.txt").read_bytes() if other_reply is None else other_reply
    transport = SnapshotFailureTransport(snapshot_rc, reply)
    rc, output, database = collect_report(tmp_path, monkeypatch, capsys, transport, intent)
    assert rc == cli.EXIT_ERROR and not output.out
    assert f"ended with exit status {snapshot_rc}" in output.err
    assert transport.commands == [EXOS_SHOW]
    runs, events = stored(database)
    assert not runs
    assert events == [(f"{LOGIN}@{HOST} {EXOS_SHOW}", "failed", None)]


def test_missing_poe_port_keeps_proven_finding(tmp_path, monkeypatch, capsys, ssh_readback_sessions):
    port9 = "show inline-power info detail ports 9"
    transport = Transport(EXOS_SHOW, X435_DUMP, {EXOS_VERSION: X435_VERSION, EXOS_SWITCH: X435_SWITCH,
                                                 POWER: fixture(POE, "positive"), port9: None})
    intent = {"ports": {**POWER_INTENT["ports"], "9": {"poe_enabled": False}}}
    _, output, database = collect_report(tmp_path, monkeypatch, capsys, transport, intent)
    assert not output.err
    assert_rule(json.loads(output.out), POE, "not-evaluated", "disabled-against-intent")
    assert [(session.channels, session.closed) for session in ssh_readback_sessions] == [(2, True)]
    runs, events = stored(database)
    assert events[-1] == (f"{LOGIN}@{HOST} {port9}", "failed", runs[-1])


@pytest.mark.parametrize("scenario, cut, state, evidence", [
    ("positive", False, "evaluated", "members-differ-from-intent"),
    ("negative", False, "evaluated", None),
    ("not-evaluated", True, "not-evaluated", None),
])
def test_lag_audits_offline_configuration(tmp_path, capsys, scenario, cut, state, evidence):
    header = b"# Module vlan configuration.\n"
    capture = EXOS_DUMP.replace(header, fixture(LAG, scenario), 1)
    if cut:
        capture = capture.split(header)[0] + header
    config = tmp_path / "exos.conf"
    config.write_bytes(capture)
    policy = tmp_path / "policy.json"
    policy.write_text(json.dumps({"audit_intent": LAG_INTENT}))
    cli.main(["run", "--platform", "exos", "--device", DEVICE, "--tenant", TENANT, "--config", str(config),
              "--policy", str(policy), "--json"])
    output = capsys.readouterr()
    assert not output.err
    assert_rule(json.loads(output.out), LAG, state, evidence)


def test_auditor_mcp_lists_new_rules_from_existing_catalog(tmp_path, monkeypatch):
    monkeypatch.setattr(mcp_server, "_CONFIGURATION", None)
    database = tmp_path / "audit.sqlite"
    Store(database).close()
    mcp_server.configure({mcp_server.STORE_VARIABLE: str(database), mcp_server.TENANT_VARIABLE: TENANT,
                          mcp_server.CATALOG_VARIABLE: "exos"})
    result = asyncio.run(mcp_server.mcp.call_tool("list_rules", {}))
    assert {SAVED, POE, LAG} <= {rule["id"] for rule in result.structured_content["result"]}
    assert "collect" not in mcp_server.TOOL_NAMES


@pytest.mark.parametrize("answer, state, evidence, outcome", [
    # the measured X440-G2 one-shot answer without the filter: 0 bytes although 2 or 20 lines differed
    (b"", "not-evaluated", None, "failed"),
    # the complete comparison without its Total lines (a firmware without the filter) or a cut one
    ("positive", "not-evaluated", None, "failed"),
    ("cut", "not-evaluated", None, "failed"),
    # the measured counted answer with no difference: Total lines: 0 (15 bytes)
    (b"Total lines: 0\n", "evaluated", None, "ok"),
], ids=["x440-empty-exec-answer", "uncounted", "count-mismatch", "x440-counted-no-difference"])
def test_compare_saved_needs_the_counted_comparison(tmp_path, monkeypatch, capsys, answer, state, evidence, outcome):
    # before: an empty answer was evaluated as no difference (no finding), the X440 answer above about 8 KB
    if answer == "positive":
        answer = fixture(SAVED, "positive")
    elif answer == "cut":
        whole = fixture(SAVED, "positive")
        answer = whole.rsplit(b"\n", 2)[0] + b"\nTotal lines: %d\n" % len(whole.decode().splitlines())
    transport = Transport(EXOS_SHOW, VM_DUMP, {EXOS_VERSION: VM_VERSION, EXOS_SWITCH: fixture(SAVED, "negative"),
                                               COMPARE: answer})
    _, output, database = collect_report(tmp_path, monkeypatch, capsys, transport, {"compare_saved": True})
    assert_rule(json.loads(output.out), SAVED, state, evidence)
    assert transport.commands == [EXOS_SHOW, EXOS_VERSION, EXOS_SWITCH, COMPARE]
    runs, events = stored(database)
    assert events[-1] == (f"{LOGIN}@{HOST} {COMPARE}", outcome, runs[-1])


def test_the_measured_x440_exec_answers_need_the_count():
    rows = []
    for line in X440_EXEC.read_text().splitlines():
        if line and not line.startswith("#"):
            name, context, pipe, size, changed = line.split()
            rows.append((name, context, pipe == "count", int(size), int(changed)))
    assert any(not filtered and size == 0 and changed for _n, _c, filtered, size, changed in rows)
    assert all(size for _n, _c, filtered, size, _x in rows if filtered)
    assert ("site-a", "256", True, len(b"Total lines: 0\n"), 0) in rows
