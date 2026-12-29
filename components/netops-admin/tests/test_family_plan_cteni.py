"""The checks of a stored plan that belong to one vendor are in its plugin or family module; the reader asks each family
at the same place as before."""

import ast
import inspect
import subprocess
import sys

import pytest

from netops_admin import engine, engine_read, errors, plugin_host
from netops_core import registry
from netops_core.api import Family
from test_ios import FakeIos, baseline, request as ios_request
from test_junos import BASELINE, FIRMWARE, request as junos_request
from test_port_inventory import FACTORY, TWELVE, plan as exos_plan

VENDOR = ("fortios", "fortiadc", "ruckus", "exos", "ios", "iosxe", "nxos", "eos", "junos")
PLUGINS = {"stored_fortinet": "fortios", "stored_ruckus": "ruckus", "stored_extreme": "exos"}
FAMILIES = ("cisco", "eos", "junos")
STORED = {"cisco": "netops_core.plugins.cs.adapter.family_cisco_stored",
          "eos": "netops_core.plugins.ar.adapter.family_eos_stored",
          "junos": "netops_core.plugins.ju.adapter.family_junos_stored"}
SHA = "a" * 64
# Fields that only one family knows, with a value that no family accepts, in the order in which the reader refuses them.
REFUSALS = (
    ("target_model", "", "plan holds an invalid target model"),
    ("snmp_generated_notify", "x", "plan holds an invalid IOS XE generated notification binding"),
    ("ruckus_rest_bound", False, "plan holds an invalid Ruckus rest digest marker"),
    ("ruckus_smart_roam_bound", False, "plan holds an invalid SmartRoam transition marker"),
    ("ruckus_community_tag", "x", "plan holds an invalid Ruckus community tag"),
    ("ruckus_user_password_tag", "x", "plan holds an invalid Ruckus user password tag"),
    ("ruckus_user_login", "x", "plan holds an invalid Ruckus user login proof requirement"),
    ("cisco_link_was_up", "x", "plan holds an invalid Cisco link state"),
    ("vdom", "root", "the plan has an invalid FortiOS VDOM scope"),
    ("wireless_impact", {}, "plan holds invalid FortiAP profile impact"),
    ("host_key_fingerprint", "x", "plan holds an invalid SSH host key fingerprint"),
    ("exos_acl_file_sha256", "x", "plan holds an invalid Switch Engine ACL file digest"),
    ("exos_secret", "x", "plan holds an invalid Switch Engine secret binding"),
    ("exos_aaa_rest_sha256", "x", "plan holds an invalid Switch Engine secret object module digest"),
    ("ios_batch_step", False, "plan holds an invalid IOS batch step"),
    ("endpoint_impact", "x", "plan holds an invalid endpoint impact confirmation"),
    ("port_impact", {}, "plan holds invalid port impact"),
    ("cycle_action", "x", "plan holds an invalid Switch Engine cycle action"),
    ("batch_snapshots", {}, "plan holds invalid Junos batch snapshots"),
    ("junos_aaa", {}, "plan holds invalid Junos AAA state"),
    ("junos_aaa_authorization", {}, "plan holds invalid Junos AAA authorization"),
    ("junos_reboot_return_seconds", 0, "plan holds an invalid Junos reboot operation"),
    ("state_schema", -1, "plan holds an unsupported interface state schema"),
    ("lag_members", [], "plan holds an invalid link aggregation member list"),
    ("link_before", "x", "plan holds an invalid link state before speed removal"),
    ("ports", "x", "plan holds an invalid port list"),
    ("cycle_state", {}, "plan holds invalid cycle state"),
    ("acl_attachment_links", [], "plan holds invalid EOS ACL attachment state"),
    ("junos_lag_capacity", {}, "plan holds invalid Junos LAG capacity"),
    ("junos_rstp_root", {}, "plan holds invalid Junos RSTP configuration hierarchy"),
    ("member_digests", {}, "plan holds invalid EtherChannel digests"),
    ("ios_nat_vfr", {}, "plan holds invalid IOS NAT virtual reassembly state"),
    ("secret_operation", "x", "plan holds an invalid operation of an object with a secret"),
    ("plan_sha256", SHA, "plan content does not match its plan_sha256"),
)


@pytest.fixture(params=["junos", "exos", "ios"])
def plan(request):
    if request.param == "exos":
        return exos_plan(FACTORY, "vlan-membership", "5", {"tagged": ["guest"]}, TWELVE)
    if request.param == "ios":
        device = FakeIos("iosv")
        return engine.build_plan("ios", baseline("iosv").encode(), ios_request(device), firmware=device.firmware)
    return engine.build_plan("junos", BASELINE.encode(), junos_request(), firmware=FIRMWARE)


def _reader():
    return ast.parse(inspect.getsource(engine_read))


def cisco_hook(tree, layer, name, owner, binding=None):
    """Follow a single role call to the planning hook and its imported family module."""
    call, = [node for node in ast.walk(tree) if isinstance(node, ast.Call)
             and ast.unparse(node.func) == f"plugin_host.cisco_layer('{layer}').{name}"]
    if binding:
        assignment, = [node for node in ast.walk(tree) if isinstance(node, ast.Assign)
                       and call in ast.walk(node.value)]
        assert ast.unparse(assignment.targets[0]) == binding
    source = ast.parse(inspect.getsource(registry.layer(Family.CISCO, layer)))
    hook, = [node for node in source.body if isinstance(node, ast.FunctionDef) and node.name == name]
    imported, = [alias for node in ast.walk(hook) if isinstance(node, ast.ImportFrom) for alias in node.names]
    assert imported.name == owner
    return hook


def member_calls(tree, owner):
    calls = [node for node in ast.walk(tree) if isinstance(node, ast.Call)
             and isinstance(node.func, ast.Attribute) and getattr(node.func.value, "id", None) == owner]
    return [node.func.attr for node in sorted(calls, key=lambda node: (node.lineno, node.col_offset))]


def planning_calls(tree, name, owner, binding):
    """Expand only the callbacks actually invoked by the role, in source order."""
    hook = cisco_hook(tree, "plan.aplan", name, owner, binding)
    callbacks = {node.name: node for node in hook.body if isinstance(node, ast.FunctionDef)}
    returned = {field.arg: field.value for field in hook.body[-1].value.keywords}
    steps = []
    for method in member_calls(tree, binding):
        value = returned[method]
        if isinstance(value, ast.Name):
            steps.extend(member_calls(callbacks[value.id], "cisco"))
        else:
            assert ast.unparse(value.func) == "partial" and ast.unparse(value.args[0]) == "cisco." + method
            steps.append(method)
    return steps


def test_the_reader_compares_no_platform_itself():
    tree = _reader()
    looked_up = {id(argument) for node in ast.walk(tree) if isinstance(node, ast.Call)
                 and getattr(node.func, "attr", None) == "family_layer" for argument in node.args}
    named = [(node.value, node.lineno) for node in ast.walk(tree)
             if isinstance(node, ast.Constant) and node.value in VENDOR and id(node) not in looked_up]
    assert named == []


def test_the_reader_takes_vendor_modules_only_as_stored_plan_checks():
    prefixes = tuple(name + "_" for name in (*VENDOR, "cisco", "family"))
    names = {alias.name for node in ast.walk(_reader()) if isinstance(node, ast.ImportFrom) for alias in node.names}
    names.update(node.args[1].value.removeprefix("adapter.") for node in ast.walk(_reader())
                 if isinstance(node, ast.Call) and getattr(node.func, "attr", None) == "family_layer"
                 and isinstance(node.args[1], ast.Constant))
    for step in ("_optional_plan_fields", "_read_plan", "_read_secret_fields"):
        reader = next(node for node in _reader().body if getattr(node, "name", None) == step)
        binding = None if step == "_optional_plan_fields" else "checks"
        hook = cisco_hook(reader, "plan.aread", "engine_read__" + step, "family_cisco_stored", binding)
        names.update(alias.name for node in ast.walk(hook) if isinstance(node, ast.ImportFrom) for alias in node.names)
        if binding:
            used = {node.attr for node in ast.walk(reader) if isinstance(node, ast.Attribute)
                    and getattr(node.value, "id", None) == binding}
            assert used == {field.arg for field in hook.body[-1].value.keywords}
        else:
            assert ast.unparse(hook.body[-1].value) == "stored.OPTIONAL_FIELDS"
    assert {name for name in names if name in VENDOR or name.startswith(prefixes)} == {
        "family_%s_stored" % family for family in FAMILIES}


def test_the_foreign_fortinet_check_is_in_the_plugin(plan):
    module = plugin_host.family_layer("fortios", "plan.stored_fortinet")
    with pytest.raises(errors.Rejected) as refused:
        module._reject_foreign_fortinet_fields(dict(plan, vdom="root"), rest_scope="rest_scope")
    assert refused.value.reason_codes == ["fortios_vdom_scope"]
    assert not hasattr(engine_read, "_reject_foreign_fortinet_fields")


def test_each_optional_field_has_one_owner():
    import importlib

    owners = [importlib.import_module(STORED[family]) for family in FAMILIES]
    owners += [plugin_host.family_layer(platform, "plan." + name) for name, platform in PLUGINS.items()]
    fields = [name for owner in owners for name in owner.OPTIONAL_FIELDS]
    assert all(owner.OPTIONAL_FIELDS for owner in owners)
    assert len(fields) == len(set(fields)) == 44
    assert set(fields) < engine._optional_plan_fields()
    assert len(engine._optional_plan_fields()) == 63


@pytest.mark.parametrize("family", FAMILIES)
def test_a_family_module_can_be_imported_first(family):
    subprocess.run([sys.executable, "-B", "-c", "import " + STORED[family]], check=True, timeout=60)


def test_the_families_refuse_in_the_order_of_the_reader(plan):
    """A plan with a wrong value of every family is refused for the first one; without it for the next one."""
    original = {name: plan[name] for name, _, _ in REFUSALS if name in plan}
    assert engine._read_plan(dict(plan)) == plan
    current = {**plan, **{name: value for name, value, _ in REFUSALS}}
    seen = []
    for name, _, _ in REFUSALS:
        with pytest.raises(errors.Rejected) as refused:
            engine._read_plan(dict(current))
        seen.append(refused.value.reasons)
        del current[name]
        if name in original:
            current[name] = original[name]
    assert seen == [[reason] for _, _, reason in REFUSALS]
    assert engine._read_plan(current) == plan
