"""The refusals of the common Admin steps name what the operator does next instead of the generic code.

A helper that has no code of its own for the platform leaves the choice to the shared vocabulary; the code of a check
that has one stays."""

import json
from types import SimpleNamespace

import pytest
from conftest import request_bytes
from fake_fortios import FakeFortiOS
from test_execute import make_runtime
from test_execute import request as change_request
from test_exos import plan as exos_plan
from test_fortios import plan as fortios_plan

from netops_admin import enrollment, engine, execute, secret_object
from netops_admin.config import load_config
from netops_admin.errors import Rejected, without_own_code
from netops_admin.jsontext import loads
from netops_admin.privileges import _refusal
from netops_admin.request import parse_request
from netops_admin.state import Store


def refusal(call, *arguments, **options):
    with pytest.raises(Rejected) as caught:
        call(*arguments, **options)
    return caught.value


# The helpers of the platforms that may name no code -------------------------------------------

def test_the_delete_of_a_referenced_object_names_the_dependency(fortios_snapshot, exos_snapshot):
    for refused in (refusal(fortios_plan, fortios_snapshot, op="delete", key="srv-web", changes={}),
                    refusal(exos_plan, exos_snapshot, op="delete", key="DATA", changes={})):
        assert "is referenced in the configuration" in refused.reasons[0]
        assert refused.reason_codes == ["object_in_use"] and without_own_code(refused)


def test_a_protected_object_that_is_no_port_is_protected(fortios_snapshot, exos_snapshot):
    for refused in (refusal(fortios_plan, fortios_snapshot, protected={"firewall address": ["spare-host"]},
                            op="delete", key="spare-host", changes={}),
                    refusal(exos_plan, exos_snapshot, op="delete", key="mgmt", changes={})):
        assert refused.reasons[0].endswith("is protected")
        assert refused.reason_codes == ["port_protected"] and without_own_code(refused)


def test_a_check_account_that_sees_foreign_configuration_is_outside_the_profile(fortios_snapshot):
    plan = fortios_plan(fortios_snapshot, op="update", key="spare-host", changes={"comment": "seen"})
    refused = refusal(engine.observed_state, plan, {"subnet": "192.0.2.21 255.255.255.255", "sub-type": "sdn"})
    assert refused.reasons == ["the check account sees configuration outside the profile: sub-type"]
    assert refused.reason_codes == ["configuration_outside_profile"] and without_own_code(refused)


# The predicted audit findings of a platform without its own code are the case "predicted findings" in
# test_execute_notify_and_budget.py; Switch Engine keeps exos_audit_findings (test_exos_live_fixes_1018.py).


# The state before and after -------------------------------------------------------------------

@pytest.mark.parametrize("fields, code", [
    ({"key": "VR-Default"}, "vlan_in_use"),  # the own code of a VLAN name stays
    ({"op": "delete", "key": "absent", "changes": {}}, "object_missing"),
    ({"op": "update", "key": "absent", "changes": {"description": "x"}}, "object_missing"),
    ({"op": "update", "key": "spare", "changes": {"description": "unused"}}, "object_exists"),
    ({"op": "update", "key": "spare", "changes": {"tag": 3001}}, "attribute_unsupported"),
    ({"op": "update", "key": "spare", "changes": {}}, "value_invalid"),
    ({"op": "delete", "key": "spare", "changes": {"tag": 3990}}, "action_unsupported"),
    ({"op": "delete", "key": "notag", "changes": {}}, "configuration_outside_profile"),
    ({"key": "1guest"}, "value_invalid"),
    ({"changes": {"tag": 3000, "colour": "red"}}, "attribute_unsupported"),
])
def test_a_vlan_plan_refusal_names_the_next_step(exos_snapshot, fields, code):
    assert refusal(exos_plan, exos_snapshot, **fields).reason_codes == [code]


def test_an_unknown_attribute_is_unsupported_and_a_wrong_value_keeps_its_code(fortios_snapshot, exos_snapshot):
    for refused, codes in (
            (refusal(fortios_plan, fortios_snapshot, changes={"subnet": "192.0.2.30/32", "color": 3}), 1),
            (refusal(fortios_plan, fortios_snapshot, changes={"subnet": "192.0.2.30", "color": 3}), 2),
            (refusal(exos_plan, exos_snapshot, changes={"tag": 3000, "colour": "red"}), 1),
            (refusal(exos_plan, exos_snapshot, changes={"tag": "many", "colour": "red"}), 2)):
        assert any("is not in the profile" in reason for reason in refused.reasons)
        assert refused.reason_codes == ["attribute_unsupported", "value_invalid"][:codes], refused.reasons


def test_an_attribute_that_cannot_be_removed_is_unsupported(fortios_snapshot, exos_snapshot):
    for refused, codes in (
            (refusal(fortios_plan, fortios_snapshot, op="update", key="spare-host", changes={"subnet": None}), 1),
            (refusal(fortios_plan, fortios_snapshot, changes={"subnet": None, "comment": "line\nbreak"}), 2),
            (refusal(exos_plan, exos_snapshot, changes={"tag": None}), 1),
            (refusal(exos_plan, exos_snapshot, changes={"tag": None, "description": "line\nbreak"}), 2)):
        assert any("cannot be removed" in reason for reason in refused.reasons), refused.reasons
        assert refused.reason_codes == ["attribute_unsupported", "value_invalid"][:codes], refused.reasons


def test_a_used_name_that_is_no_vlan_exists(fortios_snapshot):
    refused = refusal(fortios_plan, fortios_snapshot, key="servers")
    assert "already used in the configuration" in refused.reasons[0] and refused.reason_codes == ["object_exists"]


def test_each_kind_of_an_update_refusal_has_its_code_once(fortios_snapshot):
    snapshot = fortios_snapshot.replace(
        b"config firewall policy\n", b"config firewall local-in-policy\n    edit 1\n"
        b'        set srcaddr "grouped-host"\n    next\nend\nconfig firewall policy\n', 1)
    refused = refusal(fortios_plan, snapshot, op="update", key="grouped-host", changes={"subnet": "192.0.2.40/32"})
    assert "cannot change on a referenced object" in refused.reasons[0]
    assert refused.reason_codes == ["object_in_use"]


# Codes chosen by hand -------------------------------------------------------------------------

def test_a_broken_local_file_is_the_configuration_and_a_broken_request_a_value(tmp_path):
    from netops_admin import cli

    broken = tmp_path / "broken.json"
    broken.write_text("{not json")
    absent = tmp_path / "absent.json"
    for call in (lambda: load_config(broken), lambda: load_config(absent), lambda: cli._policy(broken),
                 lambda: cli._policy(absent)):
        assert refusal(call).reason_codes == ["admin_configuration_invalid"]
    for call in (lambda: loads(b"{not json", "request"), lambda: parse_request(b"{not json"),
                 lambda: cli._json(broken, "plan")):
        assert refusal(call).reason_codes == ["value_invalid"]


@pytest.mark.parametrize("record", [None, {"status": "finished", "result": "reverted"}])
def test_an_operation_that_was_not_confirmed_has_no_undo(record):
    for call in (lambda: execute.undo_request(record, "return"), lambda: secret_object._original(None, record)):
        refused = refusal(call)
        assert refused.reasons == ["only a confirmed operation can be undone"]
        assert refused.reason_codes == ["undo_not_applicable"]


def test_an_unverified_enrollment_leads_to_the_block_it_leaves(tmp_path, monkeypatch):
    runtime = make_runtime(tmp_path, FakeFortiOS())
    runtime.notifier = None
    monkeypatch.setattr(execute, "_snapshot", lambda *_arguments: (_ for _ in ()).throw(OSError("read failed")))
    plan = {"platform": "fortios", "table": "firewall address", "op": "create"}
    record = {"status": "finished", "result": "reverted", "reason": "enrollment self-test",
              "notification": "not-required", "change_id": "a" * 32, "plan": plan}
    monkeypatch.setattr(execute, "_adapter", lambda *_arguments: SimpleNamespace())
    refused = refusal(enrollment.complete, runtime, runtime.config.devices["lab"], None, record)
    assert refused.reasons == ["the enrollment result could not be verified; the device is blocked"]
    assert refused.reason_codes == ["device_blocked"]
    assert runtime.store.blocked("lab")["reason"] == "enrollment verification"


def test_a_missing_administrator_entry_is_a_missing_object():
    command = 'show system admin "netops-check"'
    refused = refusal(_refusal, command, "entry not found in datasource", True)
    assert refused.reason_codes == ["object_missing"]
    assert refusal(_refusal, command, "Permission denied", True).reason_codes == ["account_rights_unreadable"]


def test_a_name_that_is_no_device_is_a_wrong_value_and_an_unknown_device_is_missing(tmp_path):
    store = Store(tmp_path / "state")
    for call in (lambda: store.lock("../lab"), lambda: store._preview_path("lab", "unknown")):
        assert refusal(call).reason_codes == ["value_invalid"]
    runtime = make_runtime(tmp_path / "runtime", FakeFortiOS())
    assert refusal(execute.unblock, runtime, "ghost", "checked").reason_codes == ["object_missing"]


def test_the_codes_are_plain_text_in_the_answer_of_a_preview(tmp_path):
    answer = execute.preview(make_runtime(tmp_path, FakeFortiOS()), "lab",
                             change_request(op="delete", key="absent", changes={}))
    assert json.loads(json.dumps(answer))["reason_codes"] == ["object_missing"], answer


def test_a_request_with_a_wrong_field_is_a_wrong_value():
    for raw in (b"[]", b"{}", request_bytes(op="replace"), request_bytes(changes=[]), request_bytes(device=7)):
        assert refusal(parse_request, raw).reason_codes == ["value_invalid"]
