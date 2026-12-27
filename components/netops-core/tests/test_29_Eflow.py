"""EOS adapter steps in isolation, without an Admin process or a device."""

import hashlib
import subprocess
import sys
from contextlib import nullcontext
from types import SimpleNamespace
from unittest.mock import Mock, call

import pytest

from netops_core import api, session
from netops_core.domain import Role
from netops_core.host import ConvertingObject
from netops_core.plugins.ar import adapter, plan
from netops_core.plugins.ar.adapter import (
    family_eos_apply as apply,
    family_eos_build_state as state,
    family_eos_change as change,
    family_eos_clear as clear,
    family_eos_device_access as device_access,
    family_eos_operations as operations,
    family_eos_prepare as prepare,
    family_eos_recover as recover,
)


def test_all_steps_import_without_registration_or_other_families():
    script = """
import importlib
import sys
from netops_core import plugins

for suffix in (
    "apply", "build_commands", "build_document", "build_input", "build_state", "change", "clear", "cli",
    "device_access", "dispatch", "operations", "prepare", "profile_rules", "recover", "state", "stored",
    "undo", "verify",
):
    importlib.import_module("netops_core.plugins.ar.adapter.family_eos_" + suffix)
assert not {"PACKAGES", "PLUGINS"}.intersection(vars(plugins))
assert not plugins._ROLES
assert not {"netops_admin", "netops_helper", "netops_auditor"}.intersection(sys.modules)
assert all(name.split(".")[2] == "ar" for name in sys.modules if name.startswith("netops_core.plugins."))
"""
    result = subprocess.run([sys.executable, "-B", "-c", script], capture_output=True, text=True, timeout=120)
    assert result.returncode == 0, result.stderr


@pytest.mark.parametrize("platform, expected", [("eos", True), ("ios", False)])
def test_membership_and_enrollment(platform, expected):
    device = SimpleNamespace(platform=platform, name="switch", profile=SimpleNamespace(table="vlan-membership"))
    assert state.missing_port(device) is expected
    assert state.skips_unchanged(device) is expected
    document = Mock(return_value={})
    check = Mock(return_value=True)
    assert apply.keeps_baseline(device, baseline_document=document, eos_1_0_15_baseline=check) is expected
    assert document.call_args_list == ([call(device.name)] if expected else [])
    assert check.call_args_list == ([call(device, document.return_value)] if expected else [])


def test_snapshot_envelope_and_save_digests():
    command = device_access.EOS_SNAPSHOT
    header = "! Command: " + command
    body = header + "\n!\nend\n"
    query = Mock(return_value="\n> " + command + "\n" + header + " at line 1\n!\nend\n")
    access = SimpleNamespace(_query=query, credential=object())
    assert device_access.snapshot(access) == body
    query.assert_called_once_with(access.credential, command)
    assert device_access.exec_answer("eos", command, body.replace("\n", "\r\n").encode()) == (0, body.encode())
    with pytest.raises(session.SessionError, match="the running configuration is not complete"):
        device_access.exec_answer("eos", command, header.encode())
    digest = hashlib.sha256(body.encode()).hexdigest()
    assert clear.save_digest(body) == operations.save_digest("eos", body, None) == digest


def test_restore_budget_expires_before_the_next_line():
    shell = Mock()
    shell.expect.return_value = (0, b"#")
    access = SimpleNamespace(device=SimpleNamespace(platform="eos"), _session=lambda: nullcontext(shell), _login=Mock())
    spec = SimpleNamespace(anchor=b"#", ends=(b"#",), error=lambda text: None)
    label = "netops-restore-123456abcdef"
    with pytest.raises(api.AccessError, match="EOS restore transfer timed out"):
        device_access.eos_stage_restore(access, label, "first\nsecond", spec, error=api.AccessError,
                                        transfer_seconds=2, monotonic=iter([10, 11, 12]).__next__)
    access._login.assert_called_once_with(shell, spec)
    assert shell.send.call_args_list == [
        call("terminal length 0"), call("configure session " + label), call("rollback clean-config"),
        call("copy terminal: session-config"), call("first"),
    ]
    shell.end_input.assert_not_called()


def test_session_return_checks_the_snapshot_only_after_discard():
    events = Mock()
    events.snapshot.return_value = "state"
    events.check.return_value = True
    args = (events, events, {}, {"table": "interface"}, None)
    assert change.session_returned(False, *args, check_returned=events.check) is None
    assert not events.mock_calls
    events.discard_routing_session.return_value = True
    assert change.session_returned(True, *args, check_returned=events.check) is True
    assert events.mock_calls == [
        call.discard_routing_session(events, {}, None), call.snapshot(), call.check(args[3], b"state"),
    ]
    events.reset_mock()
    events.discard_routing_session.side_effect = api.AccessError("unavailable")
    assert change.session_returned(True, *args, check_returned=events.check) is False
    events.snapshot.assert_not_called()


def test_prepare_refuses_a_changeset_and_returns_the_original_save_refusal(monkeypatch):
    with pytest.raises(api.Rejected) as rejected:
        prepare.refuse_changeset(True, True)
    assert rejected.value.reasons == ["EOS maintenance requires an individual operation"]
    assert rejected.value.reason_codes == ["changeset_step_not_returnable"]

    failure = api.Rejected(["unreadable"], reason_codes=[api.ANSWER_UNREADABLE], reason_details=[{"step": 1}])
    compare = Mock(side_effect=failure)
    monkeypatch.setattr(adapter, "eos_save", SimpleNamespace(compare_check=compare), raising=False)
    execution = object()
    host = SimpleNamespace(execute=SimpleNamespace(adapters=lambda: {"eos": execution}))
    layer = ConvertingObject(prepare, lambda exc: exc, role=Role.ADMIN, host=lambda: host)
    assert layer.save_refusal(object(), None, {}) is None
    assert layer.save_refusal(execution, None, {}) is failure
    compare.assert_called_once_with(None, {})
    assert failure.reason_codes[0] is api.ANSWER_UNREADABLE
    assert failure.reason_details == [{"step": 1}]


def test_recovery_checks_stored_plan_and_blocks_on_access_loss(monkeypatch):
    events = Mock()
    events.operation.side_effect = nullcontext
    events.recover_boot.side_effect = api.AccessError("lost")
    maintenance = SimpleNamespace(BOOT_KIND="boot", RESTORE_KIND="restore",
                                  recover_boot=events.recover_boot, recover_restore=Mock())
    monkeypatch.setattr(adapter, "eos_maintenance", maintenance, raising=False)
    monkeypatch.setattr(plan, "eos_snmp_user", SimpleNamespace(KIND="user", recover=Mock()), raising=False)
    host = SimpleNamespace(access=events, execute=events)
    layer = ConvertingObject(recover, lambda exc: exc, role=Role.ADMIN, host=lambda: host)
    runtime = SimpleNamespace(access_factory=events.open)
    record = {"kind": "boot", "plan": {"rollback_evidence": "unknown boot state"}}
    assert layer.recover_individual(runtime, "switch", record) is events.finish.return_value
    assert events.mock_calls == [
        call.stored_plan(runtime, record), call.open("switch"), call.operation(events.open.return_value),
        call.as_api(events.open.return_value), call.recover_boot(runtime, events.as_api.return_value, record),
        call.finish(runtime, record, "unknown", "unknown boot state", block=True),
    ]


def test_bgp_clear_reads_again_before_taking_the_final_snapshot(monkeypatch):
    events = Mock()
    events.observe_clear.side_effect = ["first", "second"]
    events.readback.side_effect = [(False, "waiting"), (True, "complete")]
    events.monotonic.side_effect = [11, 13]
    events.now.side_effect = [102, 104]
    events.snapshot.return_value = "state"
    events.config_digest.return_value = "digest"
    rules = SimpleNamespace(BGP="bgp", BGP_READBACK_ATTEMPTS=2, BGP_READBACK_WAIT_SECONDS=2,
                            readback=events.readback, config_digest=events.config_digest)
    monkeypatch.setattr(adapter, "eos_clear", rules, raising=False)
    monkeypatch.setattr(adapter, "exec_eos", events, raising=False)
    record = {"plan": {"table": "bgp"}, "created_at_epoch": 100}
    result = clear.read_back_clear(events, events, record, "peer", spec=None, sent=10, before=None, now=events.now)
    assert result == (True, "digest")
    assert record["readback"] == "complete"
    assert events.mock_calls == [
        call.observe_clear(events, "bgp", "peer"), call.monotonic(), call.now(),
        call.readback(record["plan"], "first", 2, since_send=1), call.sleep(2),
        call.observe_clear(events, "bgp", "peer"), call.monotonic(), call.now(),
        call.readback(record["plan"], "second", 4, since_send=3), call.snapshot(), call.config_digest("state"),
    ]


def test_individual_plan_returns_the_restore_pair_unchanged(monkeypatch):
    events = Mock()
    events.inventory.return_value = ["account"]
    events.prepare_restore.return_value = ({"table": "restore"}, "predicted")
    maintenance = SimpleNamespace(BOOT_TABLE="boot", RESTORE_TABLE="restore", prepare_restore=events.prepare_restore)
    monkeypatch.setattr(adapter, "eos_maintenance", maintenance, raising=False)
    monkeypatch.setattr(plan, "eos_snmp_user", SimpleNamespace(), raising=False)
    asked = SimpleNamespace(table="restore")
    result = prepare.individual_plan(None, None, "switch", asked, "before", {}, inventory=events.inventory)
    assert result is events.prepare_restore.return_value
    assert events.mock_calls == [
        call.inventory("switch", {}), call.prepare_restore(None, "switch", asked, "before", ["account"]),
    ]
