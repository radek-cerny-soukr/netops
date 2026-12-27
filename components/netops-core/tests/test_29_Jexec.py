"""Junos execution at the Core boundary without device access."""

import subprocess
import sys
from types import SimpleNamespace
from unittest.mock import Mock, call

import pytest

from netops_core import api
from netops_core.domain import Role
from netops_core.host import converting_errors
from netops_core.plugins.ju.adapter import exec_junos as adapter, family_junos_change as flow
from netops_core.plugins.ju.plan import junos
from netops_core.transport_access import SSHConnectionRefused


def test_isolated_import():
    script = """
import sys
from netops_core import plugins
from netops_core.plugins.ju.adapter import exec_junos
assert exec_junos.TIMER_WATCH and exec_junos.FIRING_SLACK_SECONDS == 900
assert not {"netops_admin", "netops_helper", "netops_auditor"}.intersection(sys.modules)
assert {m.split(".")[2] for m in sys.modules if m.startswith("netops_core.plugins.")} == {"ju"}
assert "PACKAGES" not in vars(plugins) and "PLUGINS" not in vars(plugins) and not plugins._ROLES
"""
    subprocess.run([sys.executable, "-B", "-c", script], check=True, timeout=120)


@pytest.fixture
def host():
    services = SimpleNamespace(
        execute=SimpleNamespace(as_api=Mock(side_effect=lambda access: access), PromptSpec=SimpleNamespace, sleep=Mock()),
        access=SimpleNamespace(fresh_ssh_readback=Mock()),
        engine=SimpleNamespace(verify=Mock(return_value={"result": "match"})),
    )
    with converting_errors(lambda error: error, role=Role.ADMIN, host=lambda: services):
        yield services


def test_prompt_and_timer_budgets(host):
    spec = adapter.prompt_spec("first", ["first", "second"])
    assert (spec.anchor, spec.anchors, spec.ends) == (b"@first", (b"@second",), (b"> ", b"# "))
    assert spec.error is junos.cli_error
    assert (spec.seconds(junos.CHANGE_COMMIT), spec.seconds(junos.ENTER)) == (420, 90)
    assert (adapter.SAFEGUARD_SECONDS, adapter.ENROLLMENT_SECONDS, adapter.REVERT_NOW_SECONDS) == (600, 120, 240)
    assert adapter.timer_seconds(SimpleNamespace(safeguard_seconds=600)) == pytest.approx(588)
    assert not adapter.line_guard_for([junos.CHANGE_COMMIT], lambda: 179)()
    guard = adapter.line_guard_for([junos.CHANGE_COMMIT, junos.LEAVE], iter([180, 0]).__next__)
    assert guard() and guard()


def test_refusals_keep_codes_and_hide_dynamic_command():
    access = SimpleNamespace(query=lambda command: "error: private reply")
    with pytest.raises(api.Rejected) as refused:
        adapter._read(access, "show private target")
    assert refused.value.reasons == ["the device refused the read command"]
    assert refused.value.reason_codes == [api.ANSWER_UNREADABLE]
    with pytest.raises(api.Rejected) as refused:
        adapter.admin_profile_read_failure(SSHConnectionRefused())
    assert refused.value.reason_codes == ["ssh_connection_refused"]


def test_batch_read_uses_host_profile_without_changing_the_plan(host):
    snapshot = SimpleNamespace(firmware="test", entries=Mock(return_value={"port": "entry"}))
    host.profiles = SimpleNamespace(find_profile=Mock(return_value="profile"))
    host.engine.find_entry = Mock(return_value="entry")
    host.engine.entry_state = Mock(return_value=({"description": "present"}, []))
    plan = {"table": "interface", "key": "port", "predicted": {"before": {}, "after": None}}
    step = adapter.batch_step_for_read(plan, snapshot, "before")
    assert step["predicted"] == {"before": {"description": "present"}, "after": None}
    assert plan["predicted"] == {"before": {}, "after": None}
    host.profiles.find_profile.assert_called_once_with("junos", "interface", "test")
    host.engine.find_entry.assert_called_once_with({"port": "entry"}, "port")
    host.engine.entry_state.assert_called_once_with(snapshot, "profile", "entry")


def test_vrrp_retries_use_host_time(host):
    access = SimpleNamespace(check_query=Mock(side_effect=[""] * 4 + [adapter.VRRP_EMPTY]))
    plan = {"table": junos.VRRP_TABLE, "key": "irb.1:1", "predicted": {"after": None}}
    assert adapter.observe(access, plan, operational=True) is None
    assert access.check_query.call_args_list == [call(adapter.VRRP_QUERY)] * 5
    assert host.execute.sleep.call_args_list == [call(1)] * 4


def test_endpoint_is_confirmed_on_the_selected_port(host):
    port = "ge-0/0/1"
    detail = "LLDP Neighbor Information:\nLocal Interface : ge-0/0/1.0\nNeighbor Information:\nChassis ID : peer\n"
    query = Mock(side_effect=["Local Interface\nge-0/0/1.0\n", detail])

    def confirm(read, command, parse, key, code):
        assert (key, code) == (port, "port_lldp_neighbor")
        assert parse(detail.replace(port, "ge-0/0/2")) is None
        return parse(read(command))

    host.endpoint_neighbors = SimpleNamespace(read_confirmed=confirm, field=Mock(return_value="peer"),
                                             lldp_identity=Mock(return_value={"name": "peer"}))
    assert adapter.port_neighbors(query, port) == (1, [{"name": "peer"}])
    assert query.call_args_list == [call("show lldp neighbors"), call("show lldp neighbors interface ge-0/0/1 | no-more")]
    host.endpoint_neighbors.lldp_identity.assert_called_once_with("\nChassis ID : peer\n", "Enabled")


CHANGE = "abcdefghijklmnop"
LABEL = "netops-abcdefghijkl"
BANNER = "# commit confirmed will be rolled back in 10 minutes"


def history(*comments, pending=True):
    rows = []
    for index, comment in enumerate(comments):
        when = len(comments) - index
        timer = " commit confirmed, rollback in 10mins" if index or pending else ""
        rows.append(f"{index} 2025-01-01 00:0{when}:00 UTC by operator via cli{timer}\n    {comment}\n")
        if not index and pending:
            rows.append("    rollback pending\n")
    return "".join(rows)


@pytest.fixture
def armed(host):
    access = SimpleNamespace(credential=SimpleNamespace(login="operator"), query=Mock(return_value=history(LABEL)),
                             apply=Mock())
    plan = {"commands": [junos.CHANGE_COMMIT], "table": "interface"}
    record = {"change_id": CHANGE, "safeguard": {}, "plan": plan}
    assert adapter.install_safeguard(access, record, plan, None, "prompt") == []
    access.apply.assert_called_once_with([junos.SCREEN, junos.ENTER, junos.COMPARE_EMPTY,
                                          f'commit confirmed 10 comment "{LABEL}"', junos.LEAVE], "prompt")
    access.apply.reset_mock()
    assert record["safeguard"]["verified"] and access.line_answered is None
    return access, record


def test_restarted_timer_and_confirmation(armed):
    access, record = armed
    changed = history(junos.CHANGE_COMMENT, LABEL)
    access.query.return_value = changed
    assert adapter.safeguard_rearmed(access, record) == []
    assert record["safeguard"]["restart_offset_seconds"] == pytest.approx(59 * 0.98)
    access.query.side_effect = [changed, history(LABEL + "-ok", junos.CHANGE_COMMENT, LABEL, pending=False)]
    assert adapter.remove_safeguard(access, record, "prompt")
    access.apply.assert_called_once_with([junos.SCREEN, junos.ENTER, junos.COMPARE_EMPTY,
                                          f'commit comment "{LABEL}-ok"', junos.LEAVE], "prompt")


def test_foreign_commit_by_same_account_is_never_confirmed_or_reverted(armed):
    access, record = armed
    access.query.return_value = history("foreign", LABEL)
    assert not adapter.adopt_change_head(access, record)
    assert not adapter.remove_safeguard(access, record, "prompt")
    assert not adapter.revert_now(access, record, "prompt")
    access.apply.assert_not_called()


def test_adopt_then_revert_with_one_plain_commit(armed, host, monkeypatch):
    access, record = armed
    aaa = SimpleNamespace(TARGETS=())
    monkeypatch.setitem(vars(junos), "admin_management", SimpleNamespace(junos_aaa=aaa))
    inverse = junos._session(["delete interfaces ge-0/0/1 description"])
    record["plan"]["inverse"] = inverse
    changed = history(junos.CHANGE_COMMENT, LABEL)
    access.query.side_effect = [changed, changed, history(LABEL + "-revert", junos.CHANGE_COMMENT, LABEL, pending=False)]
    assert adapter.adopt_change_head(access, record)
    assert adapter.revert_now(access, record, "prompt")
    access.apply.assert_called_once_with([*inverse[:-2], f'commit comment "{LABEL}-revert"', junos.LEAVE], "prompt")
    host.access.fresh_ssh_readback.assert_called_once_with(access)
    assert record["safeguard"]["head"]["comment"] == LABEL + "-revert"


@pytest.mark.parametrize("failure", [None, "foreign", "step", "commit"])
def test_one_batch_session_and_journal_order(host, failure):
    steps = [{"commands": junos._session([f"set interfaces ge-0/0/{i} description test"])} for i in (1, 2)]
    plan = {"batch_steps": steps, "commands": junos.batch_commands(steps, "commands")}
    record = {"change_id": CHANGE, "safeguard": {}, "batch_results": [{}, {}]}
    events = list(flow.install_steps(True))
    baseline = "set system host-name first\n"
    sent = []

    def apply(lines, spec):
        events.append("apply_batch")
        for number, line in enumerate(lines, 1):
            sent.append(line)
            if (failure == "step" and number == 5) or (failure == "commit" and number == len(lines) - 1):
                raise api.AccessError("session lost")
            answer = {junos.BATCH_BASELINE: BANNER if failure == "foreign" else baseline,
                      junos.BATCH_COMPARE: "+ description test"}.get(line, "")
            access.line_answered(number, line + "\n" + answer)

    access = SimpleNamespace(apply=apply, query=Mock(return_value=history(LABEL, pending=failure != "step")),
                             snapshot=lambda: baseline)
    result = flow.install_batch(SimpleNamespace(monotonic=lambda: 42), adapter, access, record, plan, "prompt", 10,
                                events.append, None, started_batch_steps=lambda journal: {1, 2})
    host.execute.as_api.assert_any_call(access)
    assert events == ["change_start", "apply_batch"] + ([] if failure == "foreign" else [1, 2])
    assert access.line_sent is access.line_answered is None and access.last_answers == ()
    assert plan["commands"][-2] == junos.CHANGE_COMMIT
    if failure == "foreign":
        assert result == (["a foreign commit confirmed is pending"], 10, None)
        assert sent == plan["commands"][:3] and record["safeguard"]["install"] == "refused"
        host.engine.verify.assert_not_called()
        return
    host.engine.verify.assert_any_call(plan, baseline.encode(), "before")
    if failure == "step":
        assert result == (["the Junos candidate was discarded"], 10, 2)
        assert record["batch_results"] == [{}, {"result": "failed"}]
        assert sent == plan["commands"][:5] and record["safeguard"]["install"] == "candidate-discarded"
        return
    commit = f'commit confirmed 10 comment "{LABEL}"'
    assert sent == [*plan["commands"][:-2], commit] + ([] if failure else [junos.LEAVE])
    if failure == "commit":
        assert result == (["the Junos batch commit was not proven"], 42, None)
        access.query.assert_not_called()
    else:
        assert result == ([], 42, None)
        assert record["safeguard"]["verified"] is True
        access.query.assert_called_once_with(adapter.QUERY_COMMITS)
