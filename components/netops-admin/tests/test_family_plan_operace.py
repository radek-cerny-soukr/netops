"""The planned operations by vendor: the plugins and the family_* files decide, the shared step keeps the order."""

import ast
from pathlib import Path
from types import SimpleNamespace

import pytest

import netops_admin
from netops_admin import engine, engine_operations, errors, plugin_host, prediction
from netops_core import registry
from netops_core.api import Family
from netops_core.plugins.cs.plan import ios
from test_ios import FakeIos, baseline
from test_junos import BASELINE, FIRMWARE

junos = plugin_host.family_layer("junos", "plan.junos")

SOURCE = Path(netops_admin.__file__).parent
# The shared functions and the steps that they ask of each vendor.
STEPS = {
    "cisco": {"batch_text", "check_batch_change", "check_batch_scope", "mark_batch_step", "build_cisco_action_plan",
              "refresh_impact", "clear_impact", "_ios_clear_prediction", "clear_tables", "clear", "save_module",
              "save_digest", "saved"},
    "eos": {"save_module", "save_digest", "saved", "clear", "clear_tables"},
    "junos": {"check_batch_undo", "check_batch_change", "batch_commands", "batch_snapshots", "clear",
              "complete_clear", "clear_tables"},
    "fortinet": {"batch_input", "check_batch_request", "batch_volatile", "complete_batch_step", "check_batch",
                 "batch_firmware", "batch_step_restored", "snapshot_after", "build_fortios_runtime_plan", "clear",
                 "clear_tables"},
    "extreme": {"fabric_engine_plan", "clear", "_exos_clear_prediction", "clear_tables", "audited", "snapshot_after"},
}
MOVED = {
    "fabric_engine_plan": "extreme", "_exos_clear_prediction": "extreme", "build_fortios_runtime_plan": "fortinet",
    "build_cisco_action_plan": "cisco", "_ios_clear_prediction": "cisco",
}

# The kept names hand over a service of the role; these had only a caller of one family.
GONE = {"_exos_clear_prediction", "build_cisco_action_plan", "_ios_clear_prediction"}


def module(name):
    if name in ("eos", "junos"):
        return plugin_host.family_layer(name, f"adapter.family_{name}_operations")
    if name == "cisco":
        return plugin_host.cisco_layer("adapter.family_cisco_operations")
    return registry.layer(Family[name.upper()], "plan.operations_" + name)


def functions(name):
    tree = ast.parse((SOURCE / name).read_text(encoding="utf-8"))
    return {node.name: node for node in tree.body if isinstance(node, ast.FunctionDef)}


def refusal(call):
    with pytest.raises(errors.Rejected) as refused:
        call()
    assert type(refused.value) is errors.Rejected
    return refused.value.reasons, refused.value.reason_codes


@pytest.mark.parametrize("name", STEPS)
def test_the_steps_of_a_vendor_are_in_its_module(name):
    found = module(name)
    assert all(getattr(found, step).__module__ == found.__name__ for step in STEPS[name])


@pytest.mark.parametrize("name", ["engine_operations.py", "prediction.py"])
def test_the_shared_steps_compare_no_moved_platform(name):
    platforms = {"fortios", "fortiadc", "exos", "fabric_engine"}
    if name == "engine_operations.py":
        platforms |= set(engine._adapters())
    compared = {constant.value for function in functions(name).values() for node in ast.walk(function)
                if isinstance(node, ast.Compare) for constant in ast.walk(node) if isinstance(constant, ast.Constant)}
    assert not compared & platforms


@pytest.mark.parametrize("name", MOVED)
def test_the_role_keeps_only_a_call_of_a_moved_symbol(name):
    if name in GONE:
        assert callable(getattr(module(MOVED[name]), name))
        assert not hasattr(engine, name) and not hasattr(engine_operations, name)
        return
    body = functions("engine_operations.py")[name].body
    assert not any(isinstance(node, (ast.If, ast.Raise, ast.Assign)) for part in body for node in ast.walk(part))
    assert getattr(module(MOVED[name]), name) is not getattr(engine_operations, name)
    assert getattr(engine, name) is getattr(engine_operations, name)


def test_the_clear_tables_of_each_platform():
    tables = engine._clear_tables()
    assert set(tables) == {"exos", "fortios", "fortiadc", "junos", "nxos", "eos", "ios", "iosxe"}
    assert engine._clear_tables() == tables
    # a reader of one family does not need the Fortinet plugin
    assert set(engine._clear_tables("eos")) == set(tables) - {"fortios", "fortiadc"}
    assert engine._clear_tables("fortiadc") == tables


def test_a_junos_reboot_is_no_batch_step():
    batch = SimpleNamespace(changes=[SimpleNamespace(op="reboot", table="reboot", key="device")])
    assert refusal(lambda: engine.build_batch("junos", BASELINE.encode(), batch, FIRMWARE)) == (
        ["Junos reboot requires an individual operation"], ["action_unsupported"])


def test_cisco_routing_is_no_batch_step():
    device = FakeIos("iosv")
    batch = SimpleNamespace(changes=[SimpleNamespace(op="update", table="bgp-neighbor", key="192.0.2.1")])
    reasons, codes = refusal(lambda: engine.build_batch("ios", baseline("iosv").encode(), batch, device.firmware))
    assert reasons == ["Cisco routing dependencies are applied and undone as separately approved changes"]
    assert codes == ["cisco_routing_scope"]


def test_a_junos_batch_undo_needs_the_state_that_the_batch_left(monkeypatch):
    monkeypatch.setattr(engine, "verify", lambda plan, raw, side: {"result": "mismatch"})
    batch = SimpleNamespace(changes=[])
    assert refusal(lambda: engine.build_batch("junos", BASELINE.encode(), batch, FIRMWARE,
                                              undo_plan={"batch_steps": []})) == (
        ["the configuration differs from the state the undo was planned against"], ["plan_changed"])


def test_the_configuration_digests_of_a_junos_batch():
    family = module("junos")
    changed = BASELINE + "set vlans D30 vlan-id 30\n"
    assert refusal(lambda: family.batch_snapshots("junos", {}, BASELINE, BASELINE, FIRMWARE, None)) == (
        ["the Junos batch does not change the configuration"], ["action_unsupported"])
    other = {"batch_snapshots": {"before": "0" * 64}}
    assert refusal(lambda: family.batch_snapshots("junos", {}, BASELINE, changed, FIRMWARE, other)) == (
        ["the predicted undo does not restore the original configuration"], ["plan_changed"])
    plan = {}
    family.batch_snapshots("junos", plan, BASELINE, changed, FIRMWARE, None)
    assert plan["batch_snapshots"] == {side: junos.batch_snapshot_digest(junos.load(text, FIRMWARE))
                                       for side, text in (("before", BASELINE), ("after", changed))}
    untouched = {}
    family.batch_snapshots("eos", untouched, BASELINE, BASELINE, None, None)
    assert untouched == {}


@pytest.mark.parametrize(("table", "entries", "reasons", "codes"), [
    (ios.WIRELESS_CLIENT, [], ["the selected wireless client is absent"], ["clear_no_entry"]),
    ("arp", [{"dynamic": True}, {"dynamic": True}], ["the selected IOS address matches multiple entries"],
     ["clear_ambiguous_entry"]),
])
def test_an_ios_clear_needs_one_entry(table, entries, reasons, codes):
    target = SimpleNamespace(table=table, key="192.0.2.1", port=None, vrf=None)
    assert refusal(lambda: module("cisco")._ios_clear_prediction(target, {"entries": entries})) == (reasons, codes)


@pytest.mark.parametrize("impact", [None, "all"])
def test_a_cisco_action_plan_names_the_impact_only_when_the_request_does(impact):
    request = SimpleNamespace(op="checkpoint", table="checkpoint", key="lab", request_id="1", reason="test",
                              user_request="test", endpoint_impact=impact, fingerprint=lambda: "0" * 64)
    device = SimpleNamespace(platform="iosxe", name="lab")
    plan = module("cisco").build_cisco_action_plan(device, "17.1", request, {}, {}, ["check"], ["command"], "1" * 64)
    assert ("endpoint_impact" in plan) is (impact is not None)
    assert plan["plan_sha256"] == engine.plan_digest({k: v for k, v in plan.items() if k != "plan_sha256"})


def test_a_fabric_engine_plan_has_a_command_limit(monkeypatch):
    original, change = plugin_host.xt_layer, SimpleNamespace(commands=["command"] * 32)
    admin = SimpleNamespace(admin_plan=lambda *args, **options: change)
    monkeypatch.setattr(plugin_host, "xt_layer",
                        lambda name: admin if name == "plan.fabric_engine_admin" else original(name))
    arguments = (None,) * 6
    assert engine.fabric_engine_plan(*arguments) is change
    change.commands.append("command")
    assert refusal(lambda: engine.fabric_engine_plan(*arguments)) == (
        ["The Fabric Engine profile exceeds the command limit"], ["plan_commands"])


def test_an_exos_clear_refusal_leaves_the_plugin_as_the_admin_error():
    request, target = SimpleNamespace(table="fdb"), SimpleNamespace(scope="mac", key="k")
    assert refusal(lambda: plugin_host.xt_layer("plan.operations_extreme")._exos_clear_prediction(
        request, target, {"entries": []}, adapters=engine._adapters())) == (
        ["the selected scope has no learned entry to clear"], ["clear_no_entry"])


def test_a_plan_without_ports_keeps_the_audited_text():
    assert prediction.audited("text", {"table": "ports"}) == "text"
    assert prediction.snapshot_after("text", {"oneshot": True}) == "text"
