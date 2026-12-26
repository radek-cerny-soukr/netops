"""Shared reason codes of the refusals of a schema transaction, a stored plan, a snapshot and a busy device."""
import pytest

from netops_admin import engine, errors, plugin_host, state
from netops_core import api
from netops_core.plugins.ft.plan import schema_plan, schema_runtime
from test_schema_plan import TEXT, build, fixture, op
from test_schema_runtime import request, setup

TWO = TEXT.replace('set comment "source text"\n   next', 'set comment "source text"\n   next\n   edit "last"\n   next')
FQDN = TEXT.replace("set subnet 192.0.2.0 255.255.255.0", 'set type "fqdn"\n    set fqdn "example.invalid"')
REPEATED = TEXT.replace('set comment "source text"', 'set comment "source text"\n    set comment "again"')
HOSTNAME = TEXT.replace('set hostname "fixture"', 'set hostname "source"')
VRF = "router bgp vrf"
LEAK = "router bgp vrf leak-target"


@pytest.mark.parametrize("operations,options,reason,code", [
    pytest.param([], {}, "operation count is invalid", api.VALUE_INVALID, id="no-operation"),
    pytest.param([{"path": "firewall address"}], {}, "fields are invalid", api.VALUE_INVALID, id="fields"),
    pytest.param([op("firewall unknown")], {}, "path is not measured", api.OUTSIDE_PROFILE, id="path"),
    pytest.param([op(mode="rename")], {}, "operation is invalid", api.VALUE_INVALID, id="operation"),
    pytest.param([op(owners=["source\nnext"])], {}, "owner keys are invalid", api.VALUE_INVALID, id="owner"),
    pytest.param([op(scope="%%date%%")], {}, "VDOM is invalid", api.VALUE_INVALID, id="vdom-name"),
    pytest.param([op(scope=None)], {}, "scope or availability", api.VALUE_INVALID, id="wrong-scope"),
    pytest.param([op(LEAK, ["parent"])], {}, "every table owner key", api.VALUE_INVALID, id="owner-count"),
    pytest.param([op(LEAK, ["parent", "100"])], {}, "key cannot be validated", api.VALUE_INVALID, id="owner-value"),
    pytest.param([op("router bgp", [], "delete", {})], {}, "sections allow update only", api.ACTION_UNSUPPORTED,
                 id="section-delete"),
    pytest.param([op(mode="delete")], {}, "delete accepts no attribute", api.VALUE_INVALID, id="delete-changes"),
    pytest.param([op(changes={"name": "renamed"})], {}, "identity is selected", api.ATTRIBUTE_UNSUPPORTED,
                 id="identity"),
    pytest.param([op(scope="missing")], {}, "lacks the selected VDOM", api.OBJECT_MISSING, id="vdom-missing"),
    pytest.param([op("router bgp", [], changes={"as": 1}, scope="VD1")], {}, "configuration container",
                 api.ANSWER_UNREADABLE, id="container-missing"),
    pytest.param([op(LEAK, ["missing", "1"])], {}, "parent table entry", api.OBJECT_MISSING, id="parent-missing"),
    pytest.param([op(owners=["missing"])], {}, "requires an existing object", api.OBJECT_MISSING, id="object-missing"),
    pytest.param([op(owners=["Source"], mode="create")], {}, "unused key", api.OBJECT_EXISTS, id="object-exists"),
    pytest.param([op(changes={"comment": "source text"})], {}, "changes nothing", api.OBJECT_EXISTS, id="no-change"),
    pytest.param([op(changes={"comment": "x" * 101})], {}, "values cannot be validated", api.VALUE_INVALID,
                 id="value"),
    pytest.param([op(VRF, ["parent"], "delete", {})], {}, "populated nested object", api.OBJECT_IN_USE, id="nested"),
    pytest.param([op(mode="delete", changes={})], {"text": HOSTNAME}, "incoming reference", api.OBJECT_IN_USE,
                 id="referenced"),
    pytest.param([op(mode="delete", changes={})], {"text": TWO}, "tail entry", api.OUTSIDE_PROFILE, id="order"),
    pytest.param([op("firewall addrgrp", ["group"], "create", {"member": ["missing"]})], {}, "unresolved reference",
                 api.OBJECT_MISSING, id="reference"),
    pytest.param([op()], {"protected": {"firewall address": ["source"]}}, "protected object", api.OBJECT_PROTECTED,
                 id="protected"),
    pytest.param([op()], {"protected": {"other table": ["192.0.2.0"]}}, "protected name", api.OBJECT_PROTECTED,
                 id="protected-reference"),
    pytest.param([op()], {"text": REPEATED}, "incomplete or malformed", api.ANSWER_UNREADABLE,
                 id="repeated-attribute"),
    pytest.param([op(changes={"fqdn": "example.invalid"})], {}, "cannot be ordered", api.ATTRIBUTE_UNSUPPORTED,
                 id="hidden-attribute"),
    pytest.param([op(changes={"type": "ipmask"})], {"text": FQDN}, "would hide", api.OUTSIDE_PROFILE,
                 id="hides-attribute"),
    pytest.param([op()], {"text": TEXT.replace("source text", "%%date%%")}, "cannot be safely restored",
                 api.OUTSIDE_PROFILE, id="placeholder"),
])
def test_a_refused_schema_transaction_says_what_to_do(operations, options, reason, code):
    with pytest.raises(api.Rejected, match=reason) as caught:
        build(operations, **options)
    assert caught.value.reason_codes == [code]


def test_the_command_limit_of_a_schema_transaction_has_the_code_of_a_plan_limit(monkeypatch):
    monkeypatch.setattr(schema_plan, "MAX_COMMANDS", 2)
    with pytest.raises(api.Rejected, match="command count exceeds") as caught:
        build([op()])
    assert caught.value.reason_codes == ["plan_commands"]


@pytest.mark.parametrize("change,expect,reason,code", [
    ({}, "later", "expectation is invalid", api.VALUE_INVALID),
    ({"schema_sha256": "0" * 64}, "after", "exact measured library", api.STATE_UNREADABLE),
    ({"commands": []}, "after", "digest is invalid", api.STATE_UNREADABLE),
])
def test_a_refused_schema_verification_tells_the_plan_from_the_request(change, expect, reason, code):
    library = fixture()[0]
    plan = dict(build([op()]), **change)
    with pytest.raises(api.Rejected, match=reason) as caught:
        schema_plan.verify(library, plan, TEXT, expect, host=plugin_host.host())
    assert caught.value.reason_codes == [code]


def test_a_changed_identity_of_a_created_object_is_a_change_on_the_device():
    plan = {"generated_bindings": {"0": {"uuid": "a"}}}
    with pytest.raises(api.Rejected, match="bindings cannot change") as caught:
        schema_runtime.bind_generated(plan, {"0": {"uuid": "b"}})
    assert caught.value.reason_codes == [api.DEVICE_STATE_CHANGED]


def test_a_tampered_stored_plan_is_unreadable_state(tmp_path):
    _, device = setup(tmp_path)
    plan = schema_runtime.build(device, request([op()]), TEXT, host=plugin_host.host())
    with pytest.raises(errors.Rejected, match="budget count is invalid") as caught:
        engine.verify(dict(plan, budget_changes=2), TEXT.encode(), "before")
    assert caught.value.reason_codes == [errors.STATE_UNREADABLE]


@pytest.mark.parametrize("category,code", [
    (errors.SNAPSHOT_INCOMPLETE, errors.ANSWER_UNREADABLE), (errors.SNAPSHOT_UNREADABLE, errors.ANSWER_UNREADABLE),
    (errors.SNAPSHOT_SCOPE_UNSUPPORTED, errors.OUTSIDE_PROFILE),
    (errors.SNAPSHOT_FIRMWARE_MISMATCH, errors.ADMIN_CONFIGURATION_INVALID),
])
def test_an_admin_snapshot_refusal_names_the_same_code_as_the_plugin(category, code):
    error = errors.SnapshotRejected(["snapshot"], category)
    assert error.reason_codes == [code] and errors.without_own_code(error)
    assert api.SnapshotRejected(["snapshot"], category).reason_codes == error.reason_codes


def test_a_held_device_lock_is_a_running_operation(tmp_path):
    path = tmp_path / "device.lock"
    with state.DeviceLock(path), pytest.raises(errors.DeviceBusy, match="holds the device lock") as caught:
        state.DeviceLock(path).__enter__()
    assert caught.value.reason_codes == [errors.OPERATION_RUNNING]
    assert errors.without_own_code(caught.value)    # a changeset still replaces it by changeset_running
