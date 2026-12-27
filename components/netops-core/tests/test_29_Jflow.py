"""Junos Admin flow at the plugin boundary, independently of registration."""

import subprocess
import sys
from types import SimpleNamespace

import pytest

from netops_core import api
from netops_core.domain import Role
from netops_core.host import ConvertingObject
from netops_core.plugins.ju.adapter import (
    family_junos_build_document as document,
    family_junos_build_input as inputs,
    family_junos_change as change,
    family_junos_device_access as device_access,
    family_junos_operations as operations,
    family_junos_prepare as prepare,
    family_junos_return as safeguard,
    family_junos_stored as stored,
    family_junos_undo as undo,
)


def test_flow_imports_only_its_family_and_needs_no_registry():
    script = """
import importlib
import sys
from netops_core import plugins

parts = ('apply build_commands build_document build_input build_state change clear cli device_access dispatch '
         'operations prepare profile_rules readiness recover return state stored undo verify')
for part in parts.split():
    importlib.import_module('netops_core.plugins.ju.adapter.family_junos_' + part)
assert not {'netops_helper', 'netops_admin', 'netops_auditor'}.intersection(sys.modules)
assert {name.split('.')[2] for name in sys.modules if name.startswith('netops_core.plugins.')} == {'ju'}
assert 'PACKAGES' not in vars(plugins) and 'PLUGINS' not in vars(plugins) and not plugins._ROLES
"""
    result = subprocess.run([sys.executable, "-B", "-c", script], capture_output=True, text=True, timeout=120)
    assert result.returncode == 0, result.stderr


def test_dispatch_compares_the_same_adapter_as_the_host():
    adapter = ConvertingObject(SimpleNamespace(), lambda exc: exc)
    execute = SimpleNamespace(adapters=lambda: {"junos": adapter})
    host = SimpleNamespace(execute=execute)

    def layer(module):
        return ConvertingObject(module, lambda exc: exc, role=Role.ADMIN, host=lambda: host)

    flow = layer(change)
    assert flow.commits_batch(adapter, {"batch_steps": []})
    assert not flow.commits_batch(adapter, {})
    assert not flow.commits_batch(object(), {"batch_steps": []})
    assert flow.refuses_foreign_commit(adapter)
    assert flow.observe_arguments(adapter) == {"operational": True}
    assert layer(prepare).batch_options(adapter, "before") == {"baseline_text": "before"}
    assert layer(prepare).batch_options(object(), "before") == {}


@pytest.mark.parametrize("problems, commit, failed, install, expected", [
    ([], 7, None, None, None),
    (["unread"], None, None, None, 1),
    (["refused"], None, None, "refused", None),
    (["failed"], 7, 2, None, 2),
])
def test_one_atomic_batch(problems, commit, failed, install, expected):
    events = list(change.install_steps(True))
    assert change.install_steps(False) == ()
    access = SimpleNamespace(line_sent=None)
    runtime = SimpleNamespace(monotonic=lambda: 7)
    record = {"safeguard": {"install": install}, "batch_results": [{"index": 1}, {"index": 2}]}
    plan = {"batch_steps": [{}, {}]}

    def apply_batch(channel, journal, batch, spec, begin_step, now):
        assert channel is access and journal is record and batch is plan
        assert spec == "spec" and now is runtime.monotonic
        events.append("apply_batch")
        if failed:
            begin_step(2)
            channel.line_sent(1)
        return problems, commit, failed

    result = change.install_batch(runtime, SimpleNamespace(apply_batch=apply_batch), access, record, plan,
                                  "spec", 3, events.append, lambda line: events.append(("sent", line)),
                                  started_batch_steps=lambda journal: set())
    assert events == ["change_start", "apply_batch"] + ([2, ("sent", 1)] if failed else [])
    assert result == (problems, 3 if commit is None else commit, expected)
    assert result[0] is problems and access.line_sent is None
    assert [r["index"] for r in record["batch_results"] if r.get("result") == "failed"] == (
        [] if expected is None else [expected])


def test_batch_failure_keeps_details_and_clears_the_line_hook():
    failure = api.Rejected(["unreadable"], reason_codes=[api.STATE_UNREADABLE], reason_details=[{"index": 1}])

    def fail(*args):
        raise failure

    access = SimpleNamespace()
    with pytest.raises(api.Rejected) as caught:
        change.install_batch(SimpleNamespace(monotonic=None), SimpleNamespace(apply_batch=fail), access,
                             {}, {}, None, 0, None, object(), started_batch_steps=None)
    assert access.line_sent is None and caught.value is failure
    assert failure.reason_codes[0] is api.STATE_UNREADABLE and failure.reason_details == [{"index": 1}]


def test_discard_marks_only_started_steps():
    record = {"safeguard": {"install": "candidate-discarded"}, "batch_results": [{"index": 1}, {"index": 2}]}
    assert change.candidate_discarded(True, record, started_batch_steps=lambda journal: {"1"})
    assert record["batch_results"] == [{"index": 1, "rollback": "candidate-discarded"}, {"index": 2}]


def test_stored_batch_requires_two_distinct_digests():
    plan = {"platform": "junos", "batch_steps": [], "batch_snapshots": {"before": "a" * 64, "after": "b" * 64}}
    stored.check_batch_snapshots(plan)
    plan["batch_snapshots"]["after"] = "a" * 64
    with pytest.raises(api.Rejected) as caught:
        stored.check_batch_snapshots(plan)
    assert caught.value.reasons == ["plan holds invalid Junos batch snapshots"]
    assert caught.value.reason_codes[0] is api.STATE_UNREADABLE


def test_plan_document_and_interface_protection():
    state = SimpleNamespace(platform="junos", profile=SimpleNamespace(table="interface"),
                            key="port", protected={"interface": ["PORT.0"]}, lag_capacity=None,
                            rstp_root={"before": "empty", "after": "configured"})
    plan = {}
    document.finish_document(state, plan)
    assert plan == {"junos_rstp_root": state.rstp_root}
    with pytest.raises(api.Rejected) as caught:
        inputs.check_interface(state)
    assert caught.value.reason_codes == ["port_protected"]
    assert caught.value.reasons == ["interface 'port' is protected"]
    state.platform = "iosxe"
    inputs.check_interface(state)
    assert operations.check_batch_undo("iosxe", {"batch_steps": []}, b"", verify=None) is None


def test_failover_cannot_be_undone():
    with pytest.raises(api.Rejected) as caught:
        undo.refuse_failover({"kind": "group"}, failover_kind="group")
    assert caught.value.reason_codes == ["undo_not_applicable"]
    assert caught.value.reasons == ["Review the redundancy group and reset its manual override through dedicated management."]


def test_scope_of_answer_redaction_and_connection_budget():
    command = "show configuration system radius-server"
    line = "set system radius-server example secret value"
    masked = "set system radius-server example secret <redacted>"
    assert device_access.public_answer(command, line, line) == (masked, masked)
    assert device_access.public_answer(device_access.JUNOS_SNAPSHOT, line, "") == (line, "")
    access = SimpleNamespace(_ssh_replacements_left=device_access.JUNOS_SSH_REPLACEMENTS)
    assert [device_access.replace_ssh_connection(access) for _ in range(4)] == [True, True, True, False]


def test_return_budget_uses_the_host_clock():
    runtime = SimpleNamespace(monotonic=lambda: 3)
    adapter = SimpleNamespace(adopt_change_head=object())
    assert safeguard.adopts_change_head(runtime, adapter, 2, 5)
    assert not safeguard.adopts_change_head(runtime, adapter, 2, 4)
