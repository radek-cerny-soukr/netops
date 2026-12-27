"""Profiles, inventory and request by vendor: the plugin or the family file has the rule, the shared step keeps the
order of the checks and names no Fortinet, Extreme or Ruckus platform in a condition."""

from __future__ import annotations

import ast
import importlib
import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from netops_admin import config, plugin_host, profiles, request
from netops_admin.errors import Rejected
from netops_core import registry
from netops_core.api import Family

SOURCE = Path(profiles.__file__).resolve().parent
PLUGINS = {"fortinet": Family.FORTINET, "extreme": Family.EXTREME, "ruckus": Family.RUCKUS}
SERVED = {
    "fortinet": {"fortios", "fortiadc"}, "extreme": {"exos", "fabric_engine"}, "ruckus": {"ruckus", "ruckus_zoneflex"},
    "cisco": {"ios", "iosxe", "nxos"}, "eos": {"eos"}, "junos": {"junos"},
}
RULES = {
    "fortinet": ("opt_in_platforms", "profile_vdom", "fortiadc_maintenance", "_trusthost_fields",
                 "_fortios_maintenance", "snmp_user_slots", "secret_writes", "check_secret_writes",
                 "check_registered_secrets", "check_isolated_update", "undo_policy", "restored_changes",
                 "undo_position", "undo_explicit_default", "group_members_text", "list_items", "canonical_name_list",
                 "quoted_member", "network_text"),
    "extreme": ("profile_directory", "check_secret_writes", "fabric_engine_domains", "fabric_engine_domain",
                "fabric_engine_restore_request", "canonical_address", "canonical_name_list"),
    "ruckus": ("check_contract",),
    "cisco": ("snmp_user_slots",), "eos": ("snmp_user_slots",), "junos": ("aaa_target",),
}
STEPS = {
    "config.py": ("lab_device_enabled", "_device"),
    "profiles.py": ("_evidence_version", "_evidence", "parse_profile", "profile_sources", "check_secret_profiles",
                    "load_profiles", "support"),
    "request.py": ("profile_undo_request", "list_items", "canonical_value"),
}
PIN = "SHA256:" + "A" * 43


def rules(family):
    if family in PLUGINS:
        return registry.layer(PLUGINS[family], f"plan.profile_rules_{family}")
    if family in ("eos", "junos"):
        return plugin_host.family_layer(family, f"adapter.family_{family}_profile_rules")
    return importlib.import_module(f"netops_admin.family_{family}_profile_rules")


def device(platform, **fields):
    return {"platform": platform, "address": "192.0.2.10", "host_key_fingerprint": PIN, "vault": "/vault.json",
            "credential": "writer", "check_credential": "checker", "firmware": "1.0", "accounts": ["operator"],
            **fields}


def refused(platform, **fields):
    with pytest.raises(Rejected) as error:
        config._device("sw1", device(platform, **fields))
    return error.value.reasons[0], error.value.diagnostic


def attribute(name, kind="name-list"):
    return SimpleNamespace(name=name, type=kind)


@pytest.mark.parametrize(("family", "rule"), [(family, rule) for family, names in RULES.items() for rule in names])
def test_the_family_has_its_rule(family, rule):
    found = getattr(rules(family), rule)
    assert callable(found) and found.__module__ == rules(family).__name__


@pytest.mark.parametrize("family", SERVED)
def test_a_platform_has_the_rules_of_one_family(family):
    assert rules(family).PLATFORMS == SERVED[family]
    assert [name for name in SERVED if rules(name).PLATFORMS & SERVED[family]] == [family]


def test_the_moved_names_left_the_role():
    for module, names in ((config, ("_fortios_maintenance",)), (profiles, ("EXOS_EVIDENCE_BUILD",)),
                          (request, ("FORTIOS_GROUP_MEMBER", "FORTIOS_POLICY_LIST_FIELDS", "FORTIOS_PORT_VLAN_LISTS",
                                     "FORTIOS_VLAN_NAME"))):
        assert not [name for name in names if hasattr(module, name)]


@pytest.mark.parametrize(("module", "function"), [(module, name) for module, names in STEPS.items() for name in names])
def test_the_shared_step_compares_no_plugin_platform(module, function):
    found = [node for node in ast.walk(ast.parse((SOURCE / module).read_text(encoding="utf-8")))
             if isinstance(node, ast.FunctionDef) and node.name == function]
    assert len(found) == 1
    compared = {item.value for node in ast.walk(found[0]) if isinstance(node, ast.Compare)
                for item in ast.walk(node) if isinstance(item, ast.Constant) and isinstance(item.value, str)}
    assert not compared & set().union(*(SERVED[family] for family in PLUGINS))


# The inventory -----------------------------------------------------------------------------

@pytest.mark.parametrize(("platform", "fields", "reason", "diagnostic"), [
    ("fabric_engine", {}, "device sw1: Fabric Engine requires the enrolled SSH host public key",
     ("config.devices[].host_key", "required")),
    ("ruckus_zoneflex", {}, "device sw1: ZoneFlex requires the enrolled SSH host public key",
     ("config.devices[].host_key", "required")),
    ("exos", {"fabric_engine_isolated": {}}, "fabric_engine_isolated must map Fabric Engine resource types to "
     "distinct keys", ("config.devices[].fabric_engine_isolated", "protected")),
    ("exos", {"opt_in": ["ipsec-tunnel"]}, "device sw1: ipsec-tunnel is a FortiOS or Cisco IOS or Cisco IOS XE table",
     ("config.devices[].opt_in", "opt-in")),
    ("fortios", {"opt_in": ["system snmp user/lifecycle"]},
     "device sw1: system snmp user/lifecycle is a FortiADC table", ("config.devices[].opt_in", "opt-in")),
    ("exos", {"opt_in": ["system dns"]}, "device sw1: system dns is a FortiOS or FortiADC table",
     ("config.devices[].opt_in", "opt-in")),
    ("fortiadc", {"opt_in": ["firewall policy"]}, "device sw1: firewall policy is a FortiOS table",
     ("config.devices[].opt_in", "opt-in")),
    ("fabric_engine", {"managed_accounts": ["helpdesk"], "host_key": None}, None, None),
    ("eos", {"managed_accounts": ["helpdesk"]},
     "device sw1: managed_accounts is an Extreme Switch Engine (EXOS) field",
     ("config.devices[].managed_accounts", "managed-accounts")),
    ("exos", {"wlans": ["office"]}, "device sw1: wlans is a Ruckus Unleashed field",
     ("config.devices[].wlans", "wlans")),
    ("ruckus", {}, "device sw1: Ruckus Unleashed needs the WLANs Admin may write (wlans)",
     ("config.devices[].wlans", "required")),
    ("exos", {"vdom": "root"}, "vdom must name one FortiOS profile VDOM", ("config.devices[].vdom", "vdom")),
    ("fortiadc", {"schema": {}}, "schema binding fields are invalid", ("config.devices[].schema", "schema")),
    ("fortios", {"fortiadc_https_port": 443}, "FortiADC certificate management requires a lowercase SHA-256 HTTPS "
     "certificate pin", ("config.devices[].fortiadc_https_sha256", "digest")),
    ("fortios", {"fortiadc_maintenance": {}}, "FortiADC maintenance requires backup and console evidence paths",
     ("config.devices[].fortiadc_maintenance", "invalid")),
    ("fortiadc", {"fortiadc_maintenance": {"backup_file": "a", "console_check_file": "a"}},
     "must be an absolute path", None),
    ("exos", {"management_sources": {}}, "management_sources requires FortiOS and ipv4 and ipv6 lists",
     ("config.devices[].management_sources", "invalid")),
    ("exos", {"fortios_maintenance": {}}, "fortios_maintenance requires FortiOS and known maintenance fields",
     ("config.devices[].fortios_maintenance", "invalid")),
    ("fortios", {"fortios_maintenance": {"ha_peer": "sw1"}}, "ha_peer must name the other inventory member",
     ("config.devices[].fortios_maintenance.ha_peer", "invalid")),
])
def test_the_inventory_refuses_with_the_same_text_and_field(platform, fields, reason, diagnostic):
    text, found = refused(platform, **fields)
    if reason is not None:
        assert text.startswith("configuration: ") and reason in text
    if diagnostic is not None:
        assert found == diagnostic


def test_the_inventory_accepts_the_fields_of_its_family():
    fortios = config._device("fw1", device("fortios", vdom="root", fortios_maintenance={
        "backup": "/backup", "ha_peer": "fw2", "allow_restart": True}))
    assert fortios.vdom == "root" and fortios.fortios_maintenance == {
        "allow_failover": False, "allow_restart": True, "allow_firmware": False, "allow_restore": False,
        "backup": "/backup", "ha_peer": "fw2"}
    paths = {"backup_file": "/backup", "console_check_file": "/console"}
    adc = config._device("adc1", device("fortiadc", fortiadc_https_sha256="a" * 64, fortiadc_maintenance=paths))
    assert adc.fortiadc_maintenance == paths and adc.fortiadc_https_sha256 == "a" * 64
    assert config._device("sw1", device("exos", managed_accounts=["helpdesk"])).managed_accounts == ("helpdesk",)
    tunnel = device("iosxe", opt_in=["ipsec-tunnel"], protected={"interface": ["Gi1"]})
    assert config._device("r1", tunnel).opt_in == ("ipsec-tunnel",)


@pytest.mark.parametrize(("platform", "enabled"), [("fortios", True), ("fortiadc", False), ("exos", False)])
def test_only_fortios_has_a_lab_measurement(platform, enabled):
    lab = SimpleNamespace(platform=platform, protected_device=False, name="fw1", host_key_fingerprint=PIN)
    assert config.lab_device_enabled({"fw1": PIN}, lab) is enabled


# The profiles ------------------------------------------------------------------------------

@pytest.mark.parametrize(("platform", "found"), [("exos", "33.7.1.6"), ("fabric_engine", None), ("eos", None),
                                                 ("linux", None)])
def test_only_a_patch_build_of_switch_engine_extends_a_version(platform, found):
    assert profiles._evidence_version("33.7.1.6-patch1-11", ("33.7.1.6",), platform) == found
    assert profiles._evidence_version("33.7.1.6", ("33.7.1.6",), platform) == "33.7.1.6"


@pytest.mark.parametrize(("platform", "table", "message"), [
    ("exos", "vlan", "exos_aaa declares none"),
    ("fortiadc", "system snmp user/lifecycle", "FortiADC SNMPv3 users require both secret slots"),
    ("nxos", "snmpv3-user", "Cisco SNMPv3 users require both secret slots"),
    ("eos", "snmpv3-user", "EOS SNMPv3 users require both secret slots"),
    ("fabric_engine", "vlan", "a secret-ref attribute needs a registered FortiOS table"),
    ("linux", "vlan", "a secret-ref attribute needs a registered FortiOS table"),
    ("fortios", "no such table", "a secret-ref attribute needs a registered FortiOS table"),
])
def test_a_wrong_set_of_secret_slots_is_refused(platform, table, message):
    secret = SimpleNamespace(type="secret-ref", writes="other")
    profile = SimpleNamespace(platform=platform, table=table, attributes={"other-ref": secret})
    with pytest.raises(plugin_host.exports("fortios_tables").RegistryError, match=message):
        profiles.check_secret_profiles({(platform, table): profile})


def test_the_catalogue_keeps_the_layers_of_the_fabric_engine_domains():
    domains = tuple(profiles.fabric_engine_domains())
    assert domains == tuple(plugin_host.xt_layer("plan.fabric_engine_" + name)
                            for name in ("l2", "l3", "fabric", "services", "accounts"))
    assert profiles.fabric_engine_domain("vlan") is domains[0]
    assert profiles.fabric_engine_domain("no such table") is None


def test_two_domains_of_one_table_are_the_error_of_the_role(monkeypatch):
    twin = SimpleNamespace(ADMIN_PROFILES=("vlan",))
    monkeypatch.setattr(profiles, "_extreme_layer", lambda name: twin)
    with pytest.raises(profiles.ProfileError, match="^multiple Fabric Engine domain adapters for vlan$"):
        profiles.fabric_engine_domain("vlan")


@pytest.mark.parametrize(("os", "model"), [("exos", "X440G2"), ("fabric_engine", None), ("cisco_ios", None)])
def test_only_switch_engine_selects_the_evidence_by_model(monkeypatch, os, model):
    seen = {}
    monkeypatch.setattr(profiles, "firmware_support", lambda *_args, **named: seen.update(named))
    profiles.ProfileOperation(None, "update", "1", SimpleNamespace(os=os, model="X440G2")).support()
    assert seen["model"] == model


def test_a_ruckus_profile_that_differs_from_its_adapter_is_the_error_of_the_role(monkeypatch):
    real = profiles.parse_profile

    def parse(document):
        parsed = real(document)
        if parsed.platform == "ruckus" and parsed.table in profiles.family_ruckus.RUCKUS_PROFILE_CONTRACTS:
            return SimpleNamespace(**{**vars(parsed), "ops": ("move",)})
        return parsed

    monkeypatch.setattr(profiles, "parse_profile", parse)
    with pytest.raises(profiles.ProfileError, match=": Ruckus profile and adapter disagree$"):
        REAL_LOADER()


def test_a_registered_fortios_table_with_an_isolated_update_is_the_error_of_the_role(monkeypatch):
    real = profiles.parse_profile
    tables = plugin_host.exports("fortios_tables")

    def parse(document):
        parsed = real(document)
        if parsed.platform == "fortios" and tables.hooks(parsed.table) is not None:
            return SimpleNamespace(**{**vars(parsed), "isolated_update": ("status",)})
        return parsed

    monkeypatch.setattr(profiles, "parse_profile", parse)
    with pytest.raises(profiles.ProfileError, match=r"\.json: profile fortios .* uses isolated_update"):
        REAL_LOADER()


# The request -------------------------------------------------------------------------------

@pytest.mark.parametrize(("platform", "name", "value", "text"), [
    ("fortios", "member", ["West LAN", "East"], 'East "West LAN"'),
    ("fortios", "allowed-vlans", ["b lan", "a"], 'a "b lan"'),
    ("fortiadc", "member", ["b", "a"], "a b"),
    ("exos", "tagged-ports", ["2:1", "1"], "1 2:1"),
    ("fabric_engine", "members", ["b", "a"], "a b"),
])
def test_a_name_list_in_the_syntax_of_its_family(platform, name, value, text):
    assert request.canonical_value(attribute(name), value, platform) == text


@pytest.mark.parametrize(("platform", "name", "value", "reason"), [
    ("fortios", "allowed-vlans", ["LAN", "lan"], "attribute allowed-vlans must be a list of distinct FortiLink VLAN "
     "interface names"),
    ("fortios", "member", ["a", "a"], "attribute member must be a list of distinct object names"),
    ("fortiadc", "member", ["West LAN"], "attribute member must be a list of distinct object names"),
    ("exos", "ports", ["port1"], "attribute ports must be a list of distinct port numbers or slot:port values"),
])
def test_a_wrong_name_list_is_the_refusal_of_the_role(platform, name, value, reason):
    with pytest.raises(Rejected) as error:
        request.canonical_value(attribute(name), value, platform)
    assert type(error.value) is Rejected and error.value.reasons == [reason]
    assert error.value.reason_codes == ["value_invalid"]


def test_an_address_and_a_network_in_the_form_of_the_family():
    assert request.canonical_value(attribute("gateway", "text"), "192.0.2.1", "exos") == "192.0.2.1"
    with pytest.raises(Rejected):
        request.canonical_value(attribute("gateway", "text"), "no address", "exos")
    network = attribute("subnet", "ipv4-network")
    assert request.canonical_value(network, "192.0.2.0/24", "fortiadc") == "192.0.2.0/24"
    assert request.canonical_value(network, "192.0.2.0/24", "fortios") == "192.0.2.0 255.255.255.0"


@pytest.mark.parametrize(("platform", "name", "items"), [
    ("fortios", "member", ["West LAN", "East"]), ("fortios", "other", ['"West', 'LAN"', "East"]),
    ("fortiadc", "member", ['"West', 'LAN"', "East"]), ("exos", "member", ['"West', 'LAN"', "East"]),
])
def test_the_items_of_a_stored_list(platform, name, items):
    assert request.list_items(attribute(name), '"West LAN" East', platform) == items


def test_the_undo_of_a_policy_move_keeps_its_position():
    undo = dict(before={}, device="fw1", impact=None, change_id="a" * 32, reason="undo")
    policy = SimpleNamespace(platform="fortios", table="firewall policy", attributes={}, value_requires=None)
    assert request.profile_undo_request(policy, "move", "7", {"before": "3"}, **undo).changes == {"before": "3"}
    other = SimpleNamespace(platform="fortiadc", table="firewall policy", attributes={}, value_requires=None)
    with pytest.raises(Rejected, match="outside the profile"):
        request.profile_undo_request(other, "move", "7", {"before": "3"}, **undo)


def test_the_restore_request_is_parsed_by_the_role():
    parsed = request.fabric_engine_restore_request("sw1", "/intflash/a.cfg", "restore", "restore it", "request-1")
    assert (parsed.device, parsed.table, parsed.op, parsed.key, parsed.changes) == (
        "sw1", "fabric-engine-restore", "update", "/intflash/a.cfg", {})
    with pytest.raises(Rejected, match="request_id must match"):
        request.fabric_engine_restore_request("sw1", "/intflash/a.cfg", "restore", "restore it", "?")


def test_the_shipped_extreme_profiles_come_from_the_plugin():
    directories = {entry.parent for _name, platform, _table, entry in profiles.profile_sources()
                   if platform is None and json.loads(entry.read_text(encoding="utf-8"))["platform"] == "exos"}
    assert {path.parts[-3:] for path in directories} == {("xt", "plan", "profiles")}


REAL_LOADER = profiles.load_profiles
