"""The Fortinet, Extreme and Ruckus branches of execute_prepare live in the prepare modules of their plugins; the shared
steps ask them at the place of each former branch."""

import ast
from pathlib import Path
from types import SimpleNamespace

import pytest

from netops_admin import errors, execute, execute_prepare, gate, plugin_host
from netops_admin.fortinet_execution import exec_fortios

SOURCE = Path(execute_prepare.__file__)


@pytest.fixture
def ft():
    return plugin_host.family_layer("fortios", "adapter.prepare_fortinet")


@pytest.fixture
def xt():
    return plugin_host.xt_layer("adapter.prepare_extreme")


@pytest.fixture
def ru():
    return plugin_host.ru_layer("adapter.prepare_ruckus")


def test_the_shared_steps_hold_no_rule_of_a_plugin_family():
    tree = ast.parse(SOURCE.read_text(encoding="utf-8"))
    exports = {node.args[0].value for node in ast.walk(tree) if isinstance(node, ast.Call)
               and isinstance(node.func, ast.Attribute) and node.func.attr == "exports"}
    layers = {node.args[0].value for node in ast.walk(tree) if isinstance(node, ast.Call)
              and isinstance(node.func, ast.Attribute) and node.func.attr in ("xt_layer", "ru_layer")}
    assert exports == {"actions"}
    assert layers == {"adapter.prepare_extreme", "adapter.prepare_ruckus"}
    compared = {ast.unparse(node) for node in ast.walk(tree) if isinstance(node, ast.Compare)}
    assert not [text for text in compared if "adapter_key ==" in text or "'fortios'" in text or "'exos'" in text
                or "'ruckus'" in text or "'fortiadc'" in text]


@pytest.mark.parametrize("module", ["family_cisco_prepare", "family_eos_prepare", "family_junos_prepare"])
def test_every_adapter_belongs_to_one_family(module):
    family_cisco_prepare = plugin_host.cisco_layer("adapter.family_cisco_prepare")
    family_eos_prepare = plugin_host.family_layer("eos", "adapter.family_eos_prepare")
    family_junos_prepare = plugin_host.family_layer("junos", "adapter.family_junos_prepare")

    families = {"family_cisco_prepare": family_cisco_prepare, "family_eos_prepare": family_eos_prepare,
                "family_junos_prepare": family_junos_prepare}
    owned = {platform for platform, adapter in execute._adapters().items() if families[module].owns(adapter)}
    assert owned == {"family_cisco_prepare": {"ios", "iosxe", "nxos"}, "family_eos_prepare": {"eos"},
                     "family_junos_prepare": {"junos"}}[module]


def test_a_clear_target_comes_from_the_family_of_the_platform():
    request = SimpleNamespace(table="fdb", op="clear", key="all", changes={})
    for platform in ("fortios", "fortiadc", "exos", "junos"):
        with pytest.raises(errors.Rejected):
            execute_prepare._clear_target(platform, request)
    with pytest.raises(KeyError):
        execute_prepare._clear_target("ruckus", request)


def test_a_runtime_action_is_refused_in_a_changeset(ft):
    request = SimpleNamespace(table=next(iter(plugin_host.exports("fortios_scoped_actions").TABLES)))
    assert ft.is_runtime_action("fortios", request, False)
    assert not ft.is_runtime_action("fortios", request, True) and not ft.is_runtime_action("exos", request, False)
    ft.refuse_shared_action(False, True)
    with pytest.raises(errors.Rejected) as refused:
        ft.refuse_shared_action(True, True)
    assert refused.value.reason_codes == ["action_unsupported"]


@pytest.mark.parametrize("identities,checksums,code", [
    ((("m", "v", "h"), ("m", "v", "other")), ("a", "a"), "clear_scope_unverified"),
    ((("m", "v", "h"),) * 2, ("a", "b"), "clear_scope_unverified"),
    ((("m", "v", "h"),) * 2, ("a", "a"), None),
])
def test_both_accounts_see_the_scope_of_a_clear(ft, identities, checksums, code):
    execution = SimpleNamespace(clear_identity=lambda access, check=False: identities[check],
                                clear_checksum=lambda access, check=False: checksums[check],
                                clear_query=lambda access, command: command)
    assert ft.clear_scope(False, execution, None) is None
    if code is None:
        assert ft.clear_scope(True, execution, None) == (identities[0], "a", "show system accprofile")
        return
    with pytest.raises(errors.Rejected) as refused:
        ft.clear_scope(True, execution, None)
    assert refused.value.reason_codes == [code]


def test_the_api_administrator_undo_needs_the_checksums_of_the_original(ft):
    plan = {"table": "system api-user", "api_checksum": "now"}
    with pytest.raises(errors.Rejected) as refused:
        ft.bind_api_return(True, plan, {})
    assert refused.value.reason_codes == ["undo_not_applicable"]
    ft.bind_api_return(False, plan, {})
    assert not ft.returns_api_checksum(plan)
    ft.bind_api_return(True, plan, {"api_checksum": "start"})
    assert ft.returns_api_checksum(plan) and plan["api_return_checksum"] == "start"
    for original, code in ((None, "undo_not_applicable"), ({"api_after_checksum": "other"}, "plan_changed")):
        with pytest.raises(errors.Rejected) as refused:
            ft.require_api_checksum(plan, original)
        assert refused.value.reason_codes == [code]
    ft.require_api_checksum(plan, {"api_after_checksum": "now"})


def test_the_early_approval_binds_the_ha_role(ft):
    from netops_admin import engine

    plan = {"platform": "fortiadc", "device": "adc", "firmware": "8.0.3", "table": "x", "op": "update", "key": "k",
            "commands": [], "inverse": [], "predicted": {"before": {}, "after": {}}}
    ft.require_early_approval(False, plan, "primary", "0" * 64)
    ft.require_early_approval(True, plan, "primary", None)
    with pytest.raises(errors.Rejected) as refused:
        ft.require_early_approval(True, plan, "primary", "0" * 64)
    actual = engine.plan_digest({**plan, "fortiadc_ha_role": "primary"})
    assert refused.value.reasons == [execute.PLAN_CHANGED]
    assert refused.value.reason_details == [{"code": "plan_changed", "expected": "0" * 64, "actual": actual}]
    ft.require_early_approval(True, plan, "primary", actual)


def test_a_clear_names_its_unevaluated_rule(ft):
    entry = ("fortiadc.session-clear", "not-evaluated", "why")

    def rule(table="x", **facts):
        return ft.unevaluated_audit({"table": table}, clear_rule=entry, **{
            "unaudited_clear": False, "scoped": False, "adc_clear": False, **facts})

    assert rule() is None
    assert rule(unaudited_clear=True)[0] == "fortios.session-clear"
    assert rule(unaudited_clear=True, scoped=True)[0] == "fortios.runtime-action"
    assert rule(adc_clear=True) == entry
    for name in ("fortiadc_ha_action", "fortiadc_maintenance", "fortiadc_counter_actions"):
        for table in plugin_host.exports(name, "fortiadc").TABLES:
            assert rule(table, adc_clear=True)[:2] == ("fortiadc.operational-action", "not-evaluated")


def test_the_gate_takes_the_kind_and_support_of_a_transaction(ft):
    facts = dict(undo=False, enrolling=False, batch=False, action=None)
    assert execute._gate_kind({"op": "update"}, transaction=True, scoped=False, **facts) == gate.SCHEMA
    assert execute._gate_kind({"op": "create"}, transaction=False, scoped=True, **facts) == gate.CLEAR
    assert execute._gate_support({"firmware": "v"}, gate.SCHEMA) == {
        "status": "untested", "device_version": "v", "tested_versions": []}
    assert execute._gate_support({"firmware_support": "own"}, gate.CHANGE) == "own"


def test_an_oneshot_proof_belongs_to_fortios(ft):
    assert exec_fortios is execute._adapter("fortios")
    assert ft.proves_oneshot(True, {"oneshot": {"steps": []}})
    assert not ft.proves_oneshot(False, {"oneshot": {"steps": []}}) and not ft.proves_oneshot(True, {})


def test_the_switch_engine_marks_its_plan(xt):
    plan = {"op": "update", "table": "ports"}
    xt.mark_plan("eos", plan, "poe-cycle", True)
    assert plan == {"op": "update", "table": "ports"}
    xt.mark_plan("exos", plan, "poe-cycle", True)
    assert plan["cycle_action"] == "poe-cycle" and plan[execute.EXOS_SAVE_MODE] == execute.EXOS_SAVED
    running = {"op": "update", "table": sorted(execute._adapters()["exos"].RUNNING_ONLY)[0]}
    xt.mark_plan("exos", running, None, False)
    assert running[execute.EXOS_SAVE_MODE] == execute.EXOS_RUNNING_ONLY and "cycle_action" not in running
    saved = {"op": "save", "table": "startup-config"}
    xt.mark_plan("exos", saved, None, False)
    assert set(saved) == {"op", "table"}


def test_the_switch_engine_refusals_leave_as_admin_errors(xt):
    vlan = SimpleNamespace(table="vlan")
    refused = xt.vlan_read_refusal("exec_exos", vlan, True)
    assert type(refused) is errors.StateUnreadable
    assert xt.vlan_read_refusal("exec_exos", vlan, False) is None and xt.vlan_read_refusal("eos", vlan, True) is None
    with pytest.raises(errors.Rejected) as changed:
        xt.refuse_earlier_save("a" * 64, "a" * 64)
    assert changed.value.reason_codes == ["redaction_version_changed"]
    xt.refuse_earlier_save(None, None)
    xt.refuse_earlier_save("a" * 64, "b" * 64)
    xt.require_same_file(None, {"exos_acl_file_sha256": "a"})
    xt.require_same_file({"exos_acl_file_sha256": "a"}, {"exos_acl_file_sha256": "a"})
    with pytest.raises(errors.Rejected):
        xt.require_same_file({"exos_acl_file_sha256": "b"}, {"exos_acl_file_sha256": "a"})


def test_the_ruckus_undo_compares_what_the_original_journaled(ru):
    plan, undo = {"platform": "ruckus", "table": "wlan"}, {"op": "update"}
    observed = {"ssid": "x", "authentication": "open", "encryption": "none"}
    assert ru.undo_view(undo, plan, {"ssid": "x"}, observed) == {"ssid": "x"}
    assert ru.undo_view(undo, plan, {"ssid": "x", "encryption": "none"}, observed) is observed
    assert ru.undo_view(None, plan, {"ssid": "x"}, observed) is observed
    with pytest.raises(errors.Rejected) as refused:
        ru.refuse_earlier_approval(True)
    assert refused.value.reason_codes == ["redaction_version_changed"]
    ru.refuse_earlier_approval(False)
