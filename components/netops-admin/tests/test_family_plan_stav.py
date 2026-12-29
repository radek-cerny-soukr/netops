"""The plan state by vendor: normalization, the view of the check account, references and the digest."""

import ast
from pathlib import Path
from types import SimpleNamespace

import pytest

import netops_admin
from netops_admin import engine, engine_digest, engine_state, engine_values, errors, plugin_host
from netops_core import registry
from netops_core.api import Family
from test_family_plan_cteni import cisco_hook, planning_calls

SOURCE = Path(netops_admin.__file__).parent
CISCO = {"read_only_state", "check_view", "restores_idle_timeout", "is_view_mode", "view_oids", "bind_members",
         "bind_batch_step", "binds_object", "bind_profile", "is_refresh", "bind_refresh", "is_capture", "bind_capture",
         "volatile_counters", "is_ios_clear", "bind_ios_clear", "stable_rows", "bind_exec_action", "bind_removal"}
STEPS = {
    "cisco": CISCO,
    "eos": {"check_view", "binds_object", "bind_maintenance", "stable_rows"},
    "junos": {"preserves_default", "read_only_state", "check_view", "renames_vlan", "renamed_ports", "always_linked",
              "bind_profile", "is_reboot", "bind_reboot", "is_own", "bind_stable"},
    "fortinet": {"is_schema_plan", "normalize", "check_view", "registered_table", "observed_scope", "is_move",
                 "moved_attributes", "opaque_state", "observe_uuid", "readback_codes",
                 "tracks_registered_fortios_uuid", "without_secret_attrs", "_entry_state", "default_restorations",
                 "canonical_changes", "secret_reference", "_protected_references", "secrets_platform",
                 "_fortios_change_secrets", "_fortios_target_secrets", "_fortios_rule_7"},
    "extreme": {"check_view", "observed_whole", "is_policy_content", "policy_content", "requested_value", "linked",
                "binds_object", "bind_save", "bind_secrets", "bind_policy_file", "bind_save_mode"},
    "ruckus": {"read_only_state", "bind_digest"},
}
# asked by the build steps or inside the plugin, not by the state or the digest
CALLED_ELSEWHERE = {"tracks_registered_fortios_uuid", "_fortios_change_secrets", "_fortios_target_secrets",
                    "_fortios_rule_7"}
UUID = "0a1b2c3d-0000-51ee-8000-0123456789ab"


def module(name):
    if name in ("eos", "junos"):
        return plugin_host.family_layer(name, f"adapter.family_{name}_state")
    if name == "cisco":
        return registry.layer(Family.CISCO, "adapter.family_cisco_state")
    return registry.layer(Family[name.upper()], "plan.state_" + name)


def tree(name):
    return ast.parse((SOURCE / (name + ".py")).read_text(encoding="utf-8"))


@pytest.mark.parametrize("name", STEPS)
def test_the_steps_of_a_vendor_are_in_its_module_and_the_role_asks_for_each(name):
    found = module(name)
    asked = {node.attr for part in ("engine_state", "engine_digest") for node in ast.walk(tree(part))
             if isinstance(node, ast.Attribute)}
    if name == "cisco":
        state = tree("engine_state")
        calls = []
        for step, binding in (("normalize", "read_only"), ("check_view", "state"), ("canonical_changes", "checks")):
            function = next(node for node in state.body if getattr(node, "name", None) == step)
            hook = cisco_hook(function, "plan.aread", "engine_state__" + step, "family_cisco_state", binding)
            result = hook.body[-1].value
            methods = result.elts if isinstance(result, ast.Tuple) else [result]
            calls.extend(method.args[0].attr if ast.unparse(method.func) == "partial" else method.func.attr
                         for method in methods)
            callbacks = [binding] if step == "normalize" else []
            if step == "canonical_changes":
                unpack, = [node for node in function.body if isinstance(node, ast.Assign)
                           and ast.unparse(node.value) == "map(plugin_host.converting(), checks)"]
                callbacks = [node.id for node in unpack.targets[0].elts]
                assert callbacks == ["restores_timeout", "is_view_mode", "view_oids"]
            used = sorted((node.lineno, node.func.id) for node in ast.walk(function)
                          if isinstance(node, ast.Call) and getattr(node.func, "id", None) in callbacks)
            assert [method for _, method in used] == callbacks
        assert calls == ["read_only_state", "check_view", "restores_idle_timeout", "is_view_mode", "view_oids"]
        digest = planning_calls(tree("engine_digest"), "engine_digest__plan_digest", "family_cisco_state", "bindings")
        assert digest == [
            "bind_members", "bind_batch_step", "binds_object", "bind_profile", "is_refresh", "bind_refresh",
            "is_capture", "bind_capture", "volatile_counters", "is_ios_clear", "bind_ios_clear", "stable_rows",
            "bind_exec_action", "bind_removal"]
        asked = set(calls + digest)
    assert STEPS[name] - CALLED_ELSEWHERE <= asked
    assert all(getattr(found, step).__module__ == found.__name__ for step in STEPS[name])


@pytest.mark.parametrize("part", ["engine_state", "engine_digest"])
def test_the_shared_functions_compare_no_platform(part):
    compared = {constant.value for node in ast.walk(tree(part)) if isinstance(node, ast.Compare)
                for constant in ast.walk(node) if isinstance(constant, ast.Constant)}
    assert not compared & set(engine._adapters())


@pytest.mark.parametrize("name", ["tracks_registered_fortios_uuid", "_fortios_change_secrets",
                                  "_fortios_target_secrets", "_fortios_rule_7"])
def test_the_role_keeps_no_name_of_a_moved_symbol(name):
    assert callable(getattr(module("fortinet"), name))
    assert not hasattr(engine, name) and not hasattr(engine_state, name)


def test_the_constants_come_from_the_families():
    fortinet = module("fortinet")
    assert fortinet.REST_SCOPE == "rest_scope"
    assert not {"REST_SCOPE", "JUNOS_IMPACT_TABLES"} & (vars(engine).keys() | vars(engine_values).keys())
    assert engine_values.FORTINET == fortinet.PLATFORMS
    assert engine.UNMEASURED_FIELDS == {("eos", "interface"): {"poe"},
                                        ("junos", "interface"): {"speed", "auto-negotiation"}}
    assert engine.unmeasured_key("junos", "static-route", "2001:db8::/32") is True
    assert engine.unmeasured_key("junos", "static-route", "192.0.2.0/24") is False
    assert engine.BATCH_UNSUPPORTED == (
        "profile batches are available on NX-OS, EOS, Junos, FortiOS, IOS and IOS XE")


def attribute(kind, default=None):
    return SimpleNamespace(type=kind, default=default, unset=False)


def profile(platform, table, **attributes):
    return SimpleNamespace(platform=platform, table=table, volatile=("age",), fixed={"role": "lan"},
                           attributes=attributes, reserved_values={})


def test_normalize_drops_volatile_and_fixed_values_and_folds_lists():
    shape = profile("eos", "interface", members=attribute("name-list"), mac=attribute("mac-address"),
                    macs=attribute("mac-address-list"), mtu=attribute("integer", "1500"))
    state = {"age": "4", "role": "lan", "members": "b a", "mac": "00:00:5E:00:53:01", "macs": "00:00:5E:00:53:02",
             "mtu": "1500"}
    assert engine.normalize(shape, state) == (
        {"members": "a b", "mac": "00:00:5e:00:53:01", "macs": "00:00:5e:00:53:02"}, [])
    assert engine.normalize(shape, {"role": "wan"}) == ({}, ["role wan"])


@pytest.mark.parametrize(("platform", "table", "name", "kept"), [
    ("iosxe", "snmp-group", "notify-view", None), ("junos", "vlan", "l3-interface", True),
    ("eos", "vlan", "l3-interface", False), ("ruckus", "wlan", "passphrase", None), ("eos", "wlan", "passphrase", False),
])
def test_read_only_state_belongs_to_one_platform(platform, table, name, kept):
    from netops_core.plugins.cs.plan import cisco_snmp_vacm
    from netops_admin import family_ruckus

    if platform == "iosxe":
        table, name, kept = cisco_snmp_vacm.GROUP, cisco_snmp_vacm.GENERATED_NOTIFY, True
    elif platform == "ruckus":
        name, kept = sorted(family_ruckus.planning().SECURITY_FIELDS)[0], True
    assert engine.normalize(profile(platform, table), {name: "x"}) == (({name: "x"}, []) if kept else ({}, [name]))


def test_only_a_junos_access_vlan_keeps_its_default():
    for platform, expected in (("junos", {"access-vlan": "1"}), ("eos", {})):
        shape = profile(platform, "vlan-membership", **{"access-vlan": attribute("integer", "1")})
        assert engine.normalize(shape, {"access-vlan": "1"}) == (expected, [])


def test_the_view_of_the_check_account_by_platform():
    from netops_core.plugins.cs.plan import ios, nxos
    eos = plugin_host.family_layer("eos", "plan.eos")
    junos = plugin_host.family_layer("junos", "plan.junos")

    def view(platform, table, state, **fields):
        return engine.check_view({"platform": platform, "table": table, **fields}, state)

    fortios = engine.fortios
    assert view("ios", "vrrp", {"priority": "110"}) == {"preempt": "enabled", "priority": "110"}
    assert view("iosxe", ios.POE_TABLES[0], {"mode": "auto", "max-milliwatts": "15400"}) == {"mode": "auto"}
    assert view("exos", plugin_host.xt_layer("plan.exos_g44").ELRP, {"interval": "1"}) == {"action": "L", "interval": "1"}
    port = {**dict.fromkeys(fortios.SWITCH_BASE_FIELDS, "a"), "other": "b"}
    assert view("fortios", fortios.SWITCH_BOUNCE, port) == dict.fromkeys(fortios.SWITCH_BASE_FIELDS, "a")
    assert view("fortios", fortios.SWITCH_PORT, port) == dict.fromkeys(fortios.SWITCH_BASE_FIELDS, "a")
    assert view("fortios", fortios.SWITCH_PORT, port, state_schema="1") is port
    cycle = {**dict.fromkeys(fortios.SWITCH_CYCLE_FIELDS, "a"), "other": "b"}
    assert view("fortios", fortios.SWITCH_POE_CYCLE, cycle) == dict.fromkeys(fortios.SWITCH_CYCLE_FIELDS, "a")
    state = {"description": "desk"}
    assert view("eos", "interface", state) == eos.check_view("interface", state)
    assert view("junos", "interface", state) == junos.check_view("interface", state)
    link = sorted(nxos.LINK_TABLES)[0]
    assert view("nxos", link, state) == nxos.link_check_view(link, state)
    assert view("ruckus", "wlan", state) is state and view("eos", "interface", None) is None


@pytest.mark.parametrize(("uuid", "expected"), [(UUID.upper(), {"uuid": UUID}), ("none", {})])
def test_only_a_valid_policy_uuid_is_compared(monkeypatch, uuid, expected):
    shape = SimpleNamespace(**{**vars(profile("fortios", "firewall policy")), "volatile": ("uuid",),
                               "isolated_update": False})
    monkeypatch.setattr(engine, "find_profile", lambda *arguments: shape)
    plan = {"platform": "fortios", "table": "firewall policy", "firmware": "7.6.7", "op": "create",
            "policy_order": {}, "policy_uuid_generated": UUID, "predicted": {"before": None, "after": {}}}
    assert engine.observed_state(plan, {"uuid": uuid}) == expected


def test_the_secret_attributes_of_another_platform_stay():
    attributes = {"community": "x"}
    assert engine.without_secret_attrs(profile("eos", "snmp"), attributes) is attributes


def test_requested_values_of_one_platform():
    shape = profile("exos", "port-flood-limit", qosprofile=attribute("text"))
    assert module("extreme").requested_value(shape, "qosprofile", "QP3") == "qp3"
    shape.platform = "eos"
    assert module("extreme").requested_value(shape, "qosprofile", "QP3") == "QP3"


def test_a_refusal_of_a_plugin_leaves_as_the_admin_error():
    from netops_admin import profiles

    policy = profiles.find_profile("exos", plugin_host.xt_layer("plan.exos_acl").POLICY, None)
    with pytest.raises(errors.Rejected) as refused:
        engine.canonical_changes(policy, {plugin_host.xt_layer("plan.exos_acl").CONTENT: "\x00"})
    assert type(refused.value) is errors.Rejected


def bound(monkeypatch, platform, table, op="update", before=None, after=None, **fields):
    """The fields that the digest of a plan binds beyond the ones every plan binds."""
    monkeypatch.setattr(engine_digest, "_digest", lambda value: value)
    plan = {"device": "d", "platform": platform, "firmware": "1", "commands": [], "inverse": [], "table": table,
            "op": op, "key": "k", "rest_sha256": "rest", "request_sha256": "request", "snapshot_sha256": "snapshot",
            "predicted": {"before": before or {}, "after": after or {}}, **fields}
    found = engine.plan_digest(plan)
    return {name: value for name, value in found.items()
            if name not in ("device", "platform", "firmware", "commands", "inverse")
            and not (name in ("before", "after") and not value)}


OBJECT = {"key": "k", "rest_sha256": "rest"}
ACTION = {"key": "k", "request_sha256": "request"}


def test_the_digest_binds_the_fields_of_each_platform(monkeypatch):
    from netops_core.plugins.cs.plan import cisco_routing, cisco_snmp_profile, nxos
    eos_maintenance = plugin_host.family_layer("eos", "adapter.eos_maintenance")
    junos_g140 = plugin_host.family_layer("junos", "plan.junos_g140")

    tables = {"junos": sorted(junos_g140.TABLES)[0], "nxos": sorted(nxos.LINK_TABLES)[0],
              "exos": sorted(plugin_host.xt_layer("plan.exos_g44").TABLES)[0]}
    for platform, table in tables.items():
        assert bound(monkeypatch, platform, table) == {"table": table, **OBJECT}
    assert cisco_routing.registered("ios", "vrrp")
    assert bound(monkeypatch, "ios", "vrrp") == {"table": "vrrp", **OBJECT}
    assert bound(monkeypatch, "linux", "other") == {}
    assert bound(monkeypatch, "ruckus", "wlan", ruckus_rest_bound=True, ruckus_community_tag="t", snapshot_input="s",
                 secret_digest="d") == {"table": "wlan", **OBJECT, "ruckus_community_tag": "t", "snapshot_input": "s"}
    assert bound(monkeypatch, "linux", "other", snapshot_input="s") == {"snapshot_input": "s", "secret_digest": None}
    table = sorted(eos_maintenance.TABLES)[0]
    assert bound(monkeypatch, "eos", table) == {
        "table": table, "op": "update", **ACTION, "snapshot_sha256": "snapshot", "endpoint_impact": None}
    assert bound(monkeypatch, "exos", "x", exos_secret="s", exos_aaa_rest_sha256="r", exos_acl_file_sha256="f",
                 exos_save_mode="m") == {"exos_secret": "s", "exos_aaa_rest_sha256": "r", "exos_acl_file_sha256": "f",
                                         "exos_save_mode": "m"}
    removal = {"secret_operation": "secret-remove", "request_id": "id"}
    for table, more in ((cisco_snmp_profile.USER, {"snapshot_sha256": "snapshot"}), ("other", {})):
        found = bound(monkeypatch, "linux", table, "delete", **removal)
        assert found == {"table": table, "op": "delete", **OBJECT, **removal, **more}


@pytest.mark.parametrize("window", [{}, {"host_key_fingerprint": "SHA256:x"}])
def test_the_digest_binds_the_fields_of_an_action(monkeypatch, window):
    from netops_core.plugins.cs.plan import cisco_bgp_profiles, cisco_capture_profiles

    def action(op, table):
        return {"table": table, "op": op, "snapshot_sha256": "snapshot"}

    assert bound(monkeypatch, "eos", "system", "reboot", **window) == {**action("reboot", "system"), **ACTION, **window}
    table = cisco_bgp_profiles.REFRESH
    state = {"peer": "p", "refresh-sent": 1}
    for platform in ("ios", "nxos"):
        found = bound(monkeypatch, platform, table, "clear", state, state)
        assert found["before"] == found["after"] == {"peer": "p"}
    table = cisco_capture_profiles.EPC
    assert bound(monkeypatch, "iosxe", table, "execute") == {**action("execute", table), **ACTION}
    counters = {"link": "up", "counters": {"in": 1}, "last_clearing": "never"}
    assert bound(monkeypatch, "ios", "port-counters", "clear", counters)["before"] == {"link": "up"}
    found = bound(monkeypatch, "exos", "port-counters", "clear", counters)
    assert found["before"] == {"link": "up", "last_clearing": "never"}
    assert bound(monkeypatch, "exos", "config", "save") == {**action("save", "config"), **ACTION, "rest_sha256": "rest"}
    assert bound(monkeypatch, "eos", "config", "save") == {**action("save", "config"), "request_sha256": "request"}
