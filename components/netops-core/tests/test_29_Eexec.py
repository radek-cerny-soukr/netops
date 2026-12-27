"""EOS execution through the Core host contract without device access."""

import importlib.util
import json
import subprocess
import sys
from types import SimpleNamespace
from unittest.mock import Mock, call

import pytest

from netops_core import api
from netops_core.domain import Role
from netops_core.host import ConvertingObject
from netops_core.plugins.ar import plan
from netops_core.plugins.ar.adapter import exec_eos, family_eos_change


LABEL = "netops-123456789012"
START = "configure session " + LABEL
DELETE = "no configure session " + LABEL
LOG = "show logging last 60 minutes | include " + LABEL
TIMEOUT = "CONFIG_SESSION_COMMIT_TIMER_TIMEDOUT session " + LABEL
REVERT = "CONFIG_SESSION_COMMIT_REVERTED session " + LABEL
COMPLETED = "CONFIG_SESSION_COMMIT_TIMER_COMPLETED session " + LABEL
SESSIONS = "show configuration sessions detail | json"
EMPTY = json.dumps({"sessions": {}})
PENDING = json.dumps({"sessions": {LABEL: {"state": "pending"}}})
COMMITTED = json.dumps({"sessions": {LABEL: {"state": "committed"}}})


def active(expire=60):
    return json.dumps({**json.loads(COMMITTED), "commitTimerSessionName": LABEL, "commitTimerExpireTime": expire})


def test_adapter_alone_in_a_clean_process():
    script = """
import sys
from netops_core import plugins
from netops_core.plugins.ar.adapter import family_eos_dispatch
adapter = family_eos_dispatch.adapters()["eos"]
assert adapter.safeguard_label("12345678901234") == "netops-123456789012"
assert not {"PACKAGES", "PLUGINS"}.intersection(vars(plugins)) and not plugins._ROLES
assert not {"netops_admin", "netops_helper", "netops_auditor"}.intersection(sys.modules)
assert all(name.split(".")[2] == "ar" for name in sys.modules if name.startswith("netops_core.plugins."))
"""
    result = subprocess.run([sys.executable, "-B", "-c", script], capture_output=True, text=True, timeout=120)
    assert result.returncode == 0, result.stderr


@pytest.fixture
def record():
    return {"change_id": "123456789012345", "safeguard": {"fire_at": "1970-01-01 00:01:00"}}


@pytest.fixture
def host():
    return SimpleNamespace(execute=SimpleNamespace(as_api=Mock(side_effect=lambda access: access)),
                           endpoint_neighbors=Mock(), engine=Mock(), port_guard=Mock(), reset=Mock())


@pytest.fixture
def adapter(host):
    # Each test owns its host callbacks and lazy batch table index.
    module = importlib.util.module_from_spec(exec_eos.__spec__)
    exec_eos.__spec__.loader.exec_module(module)
    module.bind_execution(prompt_type=SimpleNamespace, fresh_readback=host.reset)
    return ConvertingObject(module, lambda exc: exc, host=lambda: host, role=Role.ADMIN)


@pytest.fixture
def tables(monkeypatch):
    monkeypatch.setattr(plan, "eos_routing", SimpleNamespace(TABLES={"ip-prefix-list"}), raising=False)
    monkeypatch.setattr(plan, "eos_bgp", SimpleNamespace(TABLE="bgp-neighbor"), raising=False)


def test_prompt_and_access_error_conversion(adapter, host):
    prompt = adapter.prompt_spec("leaf")
    assert (prompt.anchor, prompt.ends, prompt.continuation) == (b"\nleaf", (b"#", b">"), None)
    assert prompt.error("command\n% Invalid input") == "% Invalid input"
    raw, access = object(), Mock()
    host.execute.as_api.side_effect = lambda value: access if value is raw else value
    access.query.side_effect = api.AccessError("unavailable")
    with pytest.raises(api.Rejected) as refused:
        adapter.clear_device_prechecks(raw, None, "")
    assert refused.value.reason_codes == ["clear_readback_unreadable"]
    assert refused.value.reasons == ["the EOS privilege level or version could not be read before the clear"]
    access.query.assert_called_once_with("show privilege")


def test_leftovers_are_consumed_once_through_access_proxy(adapter, host):
    device = SimpleNamespace(firmware="4.36.1F")
    calls = Mock(side_effect=[EMPTY, "Current privilege level is 15", "Software image version: 4.36.1F", ""])
    raw = SimpleNamespace(query=calls)

    class Proxy:
        def __getattr__(self, name):
            return getattr(raw, name)

        def __setattr__(self, name, value):
            setattr(raw, name, value)

        def __delattr__(self, name):
            delattr(raw, name)

    host.execute.as_api.side_effect = lambda access: Proxy()
    assert adapter.leftovers(raw) == []
    assert adapter.prechecks(raw, device, "", None) == []
    assert not hasattr(raw, "eos_session_list")
    assert calls.call_args_list == [call(SESSIONS), call("show privilege"), call("show version"),
                                    call("show running-config diffs")]


@pytest.mark.parametrize("table, staged, expire, valid", [
    ("interface", False, 70, True), ("interface", False, 71, False),
    ("ip-prefix-list", True, 50, True), ("ip-prefix-list", True, 49, False),
    ("bgp-neighbor", True, 75, True), ("bgp-neighbor", True, 76, False),
])
def test_install_timer_and_staged_order(adapter, tables, record, table, staged, expire, valid):
    access = Mock()
    access.query.side_effect = [active(expire), '{"utcTime": 5}']
    commands = ["first", "second"]
    change = {"table": table, "commands": commands.copy()}
    problems = adapter.install_safeguard(access, record, change, SimpleNamespace(safeguard_seconds=60), "prompt")
    assert problems == ([] if valid else ["safeguard commit timer expires at another time than planned"])
    lines = [START, *(commands if staged else []), "commit timer 00:01:00"]
    assert access.method_calls == [call.apply(lines, "prompt"), call.query(SESSIONS)] + (
        [call.query("show clock | json")] if staged else [])
    assert record["safeguard"]["fire_at"] == "1970-01-01 00:%02d:%02d" % divmod(expire, 60)
    assert change == {"table": table, "commands": commands}


def test_batch_refuses_staged_tables_without_reading(adapter, tables):
    access = Mock()
    assert adapter.BATCH_REFUSED_TABLES == {"ip-prefix-list", "bgp-neighbor"}
    with pytest.raises(api.Rejected) as refused:
        adapter.batch_prechecks(access, None, {"table": "bgp-neighbor", "key": "peer"}, "", [])
    assert refused.value.reason_codes == ["action_unsupported"]
    assert access.method_calls == []


@pytest.mark.parametrize("state, lines", [
    (active(), [START + " commit", DELETE]), (PENDING, [START + " abort"]), (COMMITTED, [DELETE]), (EMPTY, []),
])
def test_cleanup_rechecks_absence(adapter, record, state, lines):
    access = Mock()
    access.query.side_effect = [state, EMPTY]
    assert adapter.remove_safeguard(access, record, "prompt")
    writes = [call.apply(lines, "prompt")] if lines else []
    assert access.method_calls == [call.query(SESSIONS), *writes, call.query(SESSIONS)]


@pytest.mark.parametrize("answer, absent, disarmed", [
    (active(), False, False), (PENDING, False, True), (COMMITTED, False, True), (EMPTY, True, True),
    ("unreadable", False, False),
])
def test_absence_and_disarm_are_distinct(adapter, record, answer, absent, disarmed):
    access = Mock()
    access.query.return_value = answer
    assert adapter.safeguard_absent(access, record) is absent
    assert adapter.safeguard_disarmed(access, record) is disarmed


@pytest.mark.parametrize("answer, message", [
    ("invalid", "the configuration session answer is not JSON"),
    ('{"sessions": {}, "commitTimerSessionName": "unknown"}', "the configuration session list is not readable"),
])
def test_unreadable_sessions(adapter, answer, message):
    access = Mock()
    access.query.return_value = answer
    with pytest.raises(api.Rejected) as refused:
        adapter.sessions(access)
    assert refused.value.reasons == [message]
    assert refused.value.reason_codes == ["config_session_unreadable"]


@pytest.mark.parametrize("log, aborted, confirmed, fired", [
    (COMPLETED, False, True, False), (COMPLETED + "0", False, False, False),
    (TIMEOUT, False, False, False), (REVERT, False, False, False),
    (TIMEOUT + "\n" + REVERT, False, False, True), (REVERT, True, False, True),
])
def test_log_evidence_matches_the_session(adapter, record, log, aborted, confirmed, fired):
    access = Mock()
    access.query.side_effect = [log, EMPTY, log]
    if aborted:
        record["steps"] = [{"step": "revert_now_start"}]
    assert adapter.safeguard_confirmed(access, record) is confirmed
    assert adapter.safeguard_fired(access, record) is fired
    assert access.method_calls == [call.query(LOG), call.query(SESSIONS), call.query(LOG)]


@pytest.mark.parametrize("log, returned", [(REVERT, True), (TIMEOUT, False)])
def test_lost_abort_answer_needs_fresh_readback_and_logged_revert(adapter, host, record, log, returned):
    access = Mock()
    access.attach_mock(host.reset, "reset")
    access.query.side_effect = [active(), EMPTY, log]
    access.apply.side_effect = api.AccessError("lost answer")
    assert adapter.revert_now(access, record, "prompt") is returned
    assert access.method_calls == [call.query(SESSIONS), call.apply([START + " abort"], "prompt"),
                                   call.reset(access), call.query(SESSIONS), call.query(LOG)]


@pytest.mark.parametrize("initial, remaining, snapshot, returned", [
    (PENDING, EMPTY, "original", True), (active(), EMPTY, "changed", False), (PENDING, PENDING, "original", False),
])
def test_staging_failure_requires_discard_and_original_snapshot(adapter, record, tables, initial, remaining,
                                                               snapshot, returned):
    access = Mock()
    access.apply.side_effect = [api.AccessError("staging failed"), None]
    access.query.side_effect = [initial, remaining]
    access.snapshot.return_value = snapshot
    change = {"table": "ip-prefix-list", "commands": ["stage"]}
    with pytest.raises(api.AccessError):
        adapter.install_safeguard(access, record, change, SimpleNamespace(safeguard_seconds=60), "prompt")
    check = Mock(side_effect=lambda plan, raw: raw == b"original")
    assert family_eos_change.session_returned(True, adapter, access, record, change, "prompt",
                                              check_returned=check) is returned
    assert access.method_calls == [
        call.apply([START, "stage", "commit timer 00:01:00"], "prompt"),
        call.query(SESSIONS), call.apply([START + " abort"], "prompt"), call.query(SESSIONS),
    ] + ([call.snapshot()] if remaining == EMPTY else [])
    assert check.call_args_list == ([call(change, snapshot.encode())] if remaining == EMPTY else [])


def test_oneshot_lldp_identity_and_age(adapter, host):
    key = "Ethernet1"
    command = "show lldp neighbors ethernet 1 detail"
    detail = "Interface Et1 detected 1 LLDP neighbor:\n  Neighbor peer, age 12 seconds\n    System Name: peer\n"
    query = Mock(side_effect=["Port Neighbor Device ID Neighbor Port ID TTL\nEt1 peer Et2 120", detail])
    neighbors = host.endpoint_neighbors
    neighbors.lldp_identity.return_value = {"name": "peer"}
    neighbors.read_confirmed.side_effect = lambda read, cmd, parse, port, code: parse(read(cmd))
    assert adapter.port_neighbors(query, key) == (1, [{"name": "peer"}])
    assert query.call_args_list == [call("show lldp neighbors"), call(command)]
    assert neighbors.read_confirmed.call_args.args[3:] == (key, "port_lldp_neighbor")
    assert adapter.port_neighbor_ages({command: detail}, key) == [12]
