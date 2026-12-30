"""Native Cisco plan reading, with only the missing layers supplied by the test."""

from importlib import import_module
import subprocess
import sys
from types import SimpleNamespace
from unittest.mock import Mock, call

import pytest

from netops_core import host, plugins, registry
from netops_core.api import Family
from netops_core.domain import Role


NAMES = """
engine___adapters engine___batch_platforms engine___batch_rollback engine___impact_platforms engine___plan_ops
engine_operations___clear_tables engine_operations__build_batch engine_operations__build_clear_plan
engine_operations__build_save_plan engine_read___optional_plan_fields engine_read___read_plan
engine_read___read_secret_fields engine_state__canonical_changes engine_state__check_view engine_state__normalize
engine_values__BATCH_UNSUPPORTED engine_verify___verify engine_verify__verify state__Store_save_baseline
state___baseline_valid state___cisco_inventory_valid state___cisco_transition_valid state___operation_valid
""".split()


def _isolated():
    layer = registry.layer(Family.CISCO, "plan.aread")
    assert all(callable(getattr(layer, name)) for name in NAMES)
    assert layer.engine___batch_platforms() == ("nxos", ("ios", "iosxe"))
    assert not {"netops_admin", "netops_helper", "netops_auditor"}.intersection(sys.modules)
    assert not {"PACKAGES", "PLUGINS"}.intersection(vars(plugins)) and not plugins._ROLES
    assert {name for name in sys.modules if name.startswith("netops_core.plugins.")} == {
        "netops_core.plugins.cs", "netops_core.plugins.cs.plan", "netops_core.plugins.cs.plan.aread"}
    actions = {"first": "a", "second": "b"}
    admin = SimpleNamespace(profiles=SimpleNamespace(CISCO_EXEC_ACTIONS=actions))
    with host.converting_errors(lambda error: error, host=lambda: admin, role=Role.ADMIN):
        assert layer.engine___plan_ops() is actions
        verify = Mock()
        sys.modules["netops_core.plugins.cs.adapter.family_cisco_verify"] = verify
        routing = Mock()
        sys.modules["netops_core.plugins.cs.plan.cisco_routing"] = routing
        plan = {"op": "update"}
        layer.engine_verify__verify(plan, b"raw", "before", offline=True, trusthost_key="key")
        verify.require_verifiable.assert_called_once_with(plan)
        checks = layer.engine_verify___verify(plan, b"raw", "before", trusthost_key="key")
        assert checks.exec_actions is actions
        snapshot, adapter = Mock(), Mock()
        args = ("ios", snapshot, "table", "key")
        assert checks.entries(*args, adapter) is routing.entries.return_value
        routing.entries.assert_called_once_with(*args, adapter.Entry)
        verify.owns_entries.assert_not_called()
        routing.registered.return_value = False
        assert checks.entries(*args, adapter) is verify.entries.return_value
        verify.entries.assert_called_once_with(*args, adapter.Entry)
        verify.owns_entries.return_value = False
        assert checks.entries(*args, adapter) is snapshot.entries.return_value
        snapshot.entries.assert_called_once_with("table")
        checks.batch_text("text")
        checks.set_platform(snapshot)
        checks.effective_states({}, None)
        checks.acl_sequence("profile", {}, None, "before")
        checks.nat_vfr_differences(snapshot, "key", "before")
        checks.nat_rest_digest(snapshot, "profile", "key")
        checks.expected_rest("profile", "before")
        assert verify.mock_calls[-7:] == [
            call.batch_text(plan, "text"), call.set_platform(plan, snapshot), call.effective_states(plan, {}, None),
            call.acl_sequence(plan, "profile", {}, None, "before"),
            call.nat_vfr_differences(plan, snapshot, "key", "before"),
            call.nat_rest_digest(plan, snapshot, "profile", "key"), call.expected_rest(plan, "profile", "before")]
    assert "cs" in plugins.PACKAGE_NAMES and not plugins._ROLES
    assert not {"netops_admin", "netops_helper", "netops_auditor"}.intersection(sys.modules)
    assert all(name.startswith("netops_core.plugins.cs") for name in sys.modules if name.startswith("netops_core.plugins."))


def test_isolated_layer():
    subprocess.run([sys.executable, "-B", __file__], check=True, timeout=60)


@pytest.fixture
def layer(monkeypatch):
    def supply(name, value):
        parent, member = ("netops_core.plugins.cs." + name).rsplit(".", 1)
        monkeypatch.setitem(sys.modules, parent + "." + member, value)
        monkeypatch.setattr(import_module(parent), member, value, raising=False)

    services = Mock()
    services.ios.PLATFORMS = ("ios", "iosxe")
    supply("plan.ios", services.ios)
    supply("plan.nxos", services.nxos)
    for name in ("operations", "stored", "state", "verify"):
        supply("adapter.family_cisco_" + name, getattr(services, name))
    return services


def test_catalogue_and_batch_message(layer):
    from netops_admin import engine

    layer.state.BATCH_NXOS = "NX-OS"
    layer.state.BATCH_IOS = ("IOS", "IOS XE")
    assert engine.BATCH_UNSUPPORTED.startswith("profile batches are available on NX-OS, ")
    assert engine.BATCH_UNSUPPORTED.endswith(", IOS and IOS XE")
    assert engine._batch_platforms() == ("nxos", "eos", "junos", "fortios", "ios", "iosxe")
    assert engine._impact_platforms() == ("ios", "iosxe", "eos", "junos", "nxos")
    assert tuple(engine._batch_rollback()) == ("nxos", "eos", "junos", "ios", "iosxe")
    adapters = engine._adapters.__wrapped__()
    assert list(adapters) == ["fortios", "eos", "ios", "iosxe", "fortiadc", "nxos", "junos", "ruckus", "exos"]
    assert adapters["ios"] is adapters["iosxe"] is layer.ios and adapters["nxos"] is layer.nxos


def test_batch_and_save_arguments(layer):
    read = registry.layer(Family.CISCO, "plan.aread")
    ops = layer.operations
    ops.PLATFORMS = ("ios", "nxos")
    batch = read.engine_operations__build_batch("ios", b"raw", "request", "fw", "protected", device="device")
    batch.batch_text("start")
    batch.check_change("change")
    assert batch.one_step is ops.BATCH_ONE_STEP
    batch.check_scope("change")
    batch.mark_step("step")
    batch.batch_text("after")
    assert batch.step_fields is ops.STEP_FIELDS
    assert ops.mock_calls == [
        call.batch_text("ios", "start", "fw"), call.check_batch_change("ios", "change"),
        call.check_batch_scope("ios", "change", "protected"), call.mark_batch_step("ios", "step"),
        call.batch_text("ios", "after", "fw")]
    for platform, expected in (("nxos", ops), ("eos", None)):
        device = SimpleNamespace(platform=platform)
        assert read.engine_operations__build_save_plan(device, "text", "request", {}) is expected
    assert read.engine_operations___clear_tables("ios") is ops.clear_tables.return_value
    ops.clear_tables.assert_called_once_with()


def test_clear_order_and_first_decision(layer, monkeypatch):
    from netops_admin import engine, plugin_host

    ops = layer.operations
    layer.fortios.clear.return_value = None
    ops.clear.return_value = ({}, [], ["command"], "fw", "support", "digest", [], "rollback")
    monkeypatch.setattr(plugin_host, "family_layer", lambda platform, name: getattr(layer, platform))
    monkeypatch.setattr(engine, "plan_digest", layer.digest)
    device = SimpleNamespace(platform="ios", name="device")
    request = SimpleNamespace(table="table", op="clear", request_id="id", fingerprint=lambda: "fp",
                              reason="reason", user_request="request")
    target = SimpleNamespace(key="key")
    args = (device, "text", request, target, {})
    plan = engine.build_clear_plan(*args, firmware="fw", model="model", checksum="sum")
    assert plan["commands"] == ["command"]
    assert layer.mock_calls == [
        call.fortios.clear(*args, firmware="fw", model="model", checksum="sum"), call.operations.clear(*args, "fw"),
        call.operations.refresh_impact(device, request, plan), call.junos.complete_clear(device, request, target, plan),
        call.operations.clear_impact(device, request, target, plan), call.digest(plan)]


def test_shared_reader_order_and_save_platforms(layer, monkeypatch):
    import netops_admin
    from netops_admin import engine, engine_read, plugin_host
    # Load the real audit catalogues before substituting the stored-plan checks.
    import_module("netops_admin.oneshot")

    stored = layer.stored
    stored.OPTIONAL_FIELDS = {"extra"}
    stored.SAVE_PLATFORMS = ("nxos", "ios", "iosxe")
    stored.invalid_startup_save.return_value = False
    assert "extra" in engine._optional_plan_fields()
    assert not stored.mock_calls
    layer.fortios.is_schema_plan.return_value = False
    layer.fortios.PLATFORMS = ()
    layer.fortios.check_adc_credentials.return_value = False
    for family in (layer.eos, layer.junos, layer.fortios, layer.extreme):
        family.state_schemas.return_value = {}
    layer.junos.engine_read__read_plan.return_value = (lambda *args: False, lambda: False)
    layer.save_check.return_value = False
    layer.eos.engine_read__read_plan.return_value = (lambda: False, layer.save_check, layer.acl)
    monkeypatch.setattr(plugin_host, "family_layer", lambda platform, name: getattr(layer, platform))
    monkeypatch.setattr(plugin_host, "xt_layer", lambda name: layer.extreme)
    monkeypatch.setattr(plugin_host, "ru_layer", lambda name: layer.ruckus)
    monkeypatch.setattr(engine_read, "_typed", lambda plan: True)
    monkeypatch.setattr(engine_read, "_optional_plan_fields", set)
    monkeypatch.setattr(engine, "plan_digest", lambda plan: "digest")
    plan = dict.fromkeys(engine.PLAN_FIELDS)
    plan.update(admin_version=netops_admin.__version__, format=engine.PLAN_FORMAT, platform="ios", op="update",
                table="table", key="key", predicted={"before": {}, "after": {}}, plan_sha256="digest")
    assert engine._read_plan(plan) is plan
    expected = [
        call.stored.check_notify_binding(plan), call.ruckus.check_fields(plan), call.stored.check_link_state(plan),
        call.stored.check_batch_step(plan), call.eos.check_operations(plan), call.stored.check_accounts(plan),
        call.junos.check_batch_snapshots(plan), call.stored.check_exec_actions(plan), call.fortios.check_station_command(plan),
        call.stored.check_wireless_clear(plan), call.stored.invalid_startup_save(plan), call.stored.check_maintenance(plan),
        call.extreme.check_save(plan), call.save_check(stored.SAVE_PLATFORMS), call.stored.check_clear_entries(plan),
        call.acl(), call.junos.check_layout(plan), call.stored.check_member_state(plan)]
    assert [entry for entry in layer.mock_calls if entry[0].startswith("stored.") or entry in expected] == expected


def test_secret_checks_and_short_circuit(layer, monkeypatch):
    from netops_admin import engine, plugin_host
    from netops_admin.slots import SECRET_REMOVE

    layer.fortios.read_secret_fields.return_value = False
    monkeypatch.setattr(plugin_host, "family_layer", lambda *args: layer.fortios)
    plan = dict(op="delete", secret_operation=SECRET_REMOVE, inverse=[], safeguard_id=None)
    engine._read_secret_fields(plan)
    assert layer.stored.mock_calls == [call.has_secret_object(plan), call.secret_names(), call.valid_secret_remove(plan)]
    layer.stored.reset_mock()
    layer.fortios.read_secret_fields.return_value = True
    engine._read_secret_fields(plan)
    assert not layer.stored.mock_calls


def test_read_only_and_canonical_order(layer, monkeypatch):
    from netops_admin import engine, plugin_host

    layer.fortios.PLATFORMS = ()
    layer.fortios.is_schema_plan.return_value = False
    layer.extreme.is_policy_content.return_value = False
    layer.extreme.requested_value.return_value = "adjusted"
    layer.state.restores_idle_timeout.side_effect = [True, False]
    layer.state.view_oids.return_value = "canonical"
    monkeypatch.setattr(plugin_host, "family_layer", lambda platform, name: getattr(layer, platform))
    monkeypatch.setattr(plugin_host, "xt_layer", lambda name: layer.extreme)
    profile = SimpleNamespace(platform="ios", volatile={}, fixed={}, attributes=dict.fromkeys("ab", SimpleNamespace(type="text")))
    assert engine.normalize(profile, {"other": 1}) == ({"other": 1}, [])
    layer.junos.read_only_state.assert_not_called()
    assert engine.canonical_changes(profile, {"b": "requested", "a": "0"}, undo=True) == {"a": "0", "b": "canonical"}
    assert layer.state.mock_calls == [
        call.read_only_state(profile, "other"), call.restores_idle_timeout(profile, "a", "0", undo=True),
        call.restores_idle_timeout(profile, "b", "requested", undo=True), call.is_view_mode(profile, "b"),
        call.view_oids("adjusted", undo=True)]
    engine.check_view({}, {"field": 1})
    assert [entry[0] for entry in layer.mock_calls if entry[0].endswith(".check_view")] == [
        "state.check_view", "eos.check_view", "junos.check_view", "fortios.check_view", "extreme.check_view"]


def test_state_validation_and_write_order(monkeypatch, tmp_path):
    from netops_admin import state

    digest = "a" * 64
    inventory = dict(names=["a", "b"], configured=[], enrolled_accounts=digest)
    write = Mock()
    monkeypatch.setattr(state, "write_atomic", write)
    store = SimpleNamespace(baselines=tmp_path)
    state.Store.save_baseline(store, "device", digest, digest, pending="1" * 32, cisco_inventory=inventory)
    document = write.call_args.args[1]
    assert list(document) == ["device", "accounts", "trust", "fp_version", "pending_trust_change", "cisco_inventory"]
    layer = registry.layer(Family.CISCO, "plan.aread")
    assert state._baseline_valid(document) and layer.state___cisco_inventory_valid(document["cisco_inventory"])
    assert not state._baseline_valid(dict(document, cisco_inventory=dict(inventory, names=["b", "a"])))
    before = dict(accounts=digest, names=["user"], configured=[])
    after = dict(accounts=digest, names=["user"], target=digest)
    op = dict(device="device", change_id="id", request_id="request", status="running", cisco_before=before, cisco_after=after)
    assert state._operation_valid(op, "id") and layer.state___cisco_transition_valid(op["cisco_before"], before=True)
    assert not state._operation_valid(dict(op, cisco_after=before), "id")
    assert not state._operation_valid(dict(op, cisco_before=after), "id")


if __name__ == "__main__":
    _isolated()
