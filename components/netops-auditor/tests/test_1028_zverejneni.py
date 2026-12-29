"""Disclosure and inventory of the plugin families: the shared order in the role, the vendors in the audit layer of a plugin."""
import ast
import base64
import hashlib
import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from netops_auditor import disclosure, inventory, platforms, plugin_host
from netops_core.disclosure_strict import markers
from netops_core.disclosure_strict.projection import default_layer

DISCLOSURE = "audit.disclosure_role"
INVENTORY = "audit.inventory_role"
FAMILIES = {"exos": "xt", "fabric-engine": "xt", "fortiadc": "ft", "fortios": "ft", "fortiswitch": "ft", "linux": "lx",
            "ruckus": "ru"}
DISCLOSURE_MODULES = {name: f"netops_core.plugins.{family}.{DISCLOSURE}" for name, family in FAMILIES.items()}
DISCLOSURE_MODULES.update({
    "arista-eos": "netops_core.plugins.ar.audit.uaudit",
    "cisco-ios": "netops_core.plugins.cs.audit.uaudit",
    "cisco-nxos": "netops_core.plugins.cs.audit.uaudit",
    "juniper-junos": "netops_core.plugins.ju.audit.uaudit",
})
MOVED = {
    ("fortios", DISCLOSURE): (
        "SCHEMA_REFERENCE", "DANGLING_REFERENCE", "RULE_CLASSES", "FORTI_FIELDS", "FORTI_TABLES", "FORTI_FIRMWARE",
        "EVIDENCE_CLASSES", "_forti_field", "_forti_line", "_forti_value", "_key_parts", "_reference_key",
        "evidence_class", "config_value"),
    ("fortios", INVENTORY): (
        "FORTILINK_FIELDS", "FORTISWITCH", "FORTISWITCH_SERIAL", "INHERITED_FIELDS", "FortiLink", "_shape",
        "_checked_fortilink", "_controller", "_switches", "pin_channel", "check_links", "resolved"),
    ("exos", DISCLOSURE): ("EVIDENCE_CLASSES",),
    ("linux", DISCLOSURE): ("EVIDENCE_CLASSES", "evidence_class"),
    ("ruckus", DISCLOSURE): ("EVIDENCE_CLASSES", "config_value"),
}
KEY = b"\0\0\0\x0bssh-ed25519\0\0\0 " + bytes(32)
HOST_KEY = "ssh-ed25519 " + base64.b64encode(KEY).decode()
KEY_PIN = "SHA256:" + base64.b64encode(hashlib.sha256(KEY).digest()).decode().rstrip("=")
SERIALS = "S108EN0000000001", "S108EN0000000002"


def _tree(module):
    return ast.parse(Path(module.__file__).read_text(encoding="utf-8"))


@pytest.mark.parametrize("platform, layer", MOVED)
def test_the_plugin_module_has_the_vendor_part(platform, layer):
    module = plugin_host.family_layer(platform, layer)
    assert [name for name in MOVED[platform, layer] if not hasattr(module, name)] == []


@pytest.mark.parametrize("platform, layer", MOVED)
def test_the_plugin_module_imports_no_role_and_no_other_plugin(platform, layer):
    for node in ast.walk(_tree(plugin_host.family_layer(platform, layer))):
        names = [node.module or ""] if isinstance(node, ast.ImportFrom) else (
            [item.name for item in node.names] if isinstance(node, ast.Import) else [])
        assert not [name for name in names if name.startswith(
            ("netops_auditor", "netops_helper", "netops_admin", "netops_core.plugins"))]
        assert not isinstance(node, ast.ImportFrom) or node.level <= 2


def test_the_role_defines_no_moved_function_or_class():
    for module, layer in ((disclosure, DISCLOSURE), (inventory, INVENTORY)):
        own = {node.name for node in _tree(module).body if isinstance(node, (ast.FunctionDef, ast.ClassDef))}
        shared = {"evidence_class", "resolved"}
        assert not own & set(MOVED["fortios", layer]) - shared


def test_every_platform_asks_the_plugin_of_its_family():
    asked = {platform: module and module.__name__ for platform, module in disclosure.DISCLOSURE_ROLE.items()}
    assert asked == {name: DISCLOSURE_MODULES.get(name) for name in platforms.PLATFORMS}


def test_the_class_table_keeps_its_order_and_takes_the_rows_of_the_plugins():
    assert list(disclosure.EVIDENCE_CLASSES) == [
        "arista-eos", "cisco-ios", "cisco-nxos", "exos", "fabric-engine", "fortiadc", "fortios", "fortiswitch",
        "juniper-junos", "linux", "ruckus"]
    for platform in DISCLOSURE_MODULES:
        rows = plugin_host.family_layer(platform, DISCLOSURE).EVIDENCE_CLASSES
        assert disclosure.EVIDENCE_CLASSES[platform] is rows[platform]


@pytest.mark.parametrize("platform, rule, field, expected", [
    ("linux", "linux.any", "content", disclosure.OPAQUE),
    ("linux", "linux.any", "state", disclosure.FACTS),
    ("cisco-ios", "cisco-ios.any", "content", None),
    ("fortios", "fortios.schema.reference", "vdom", disclosure.FACTS),
    ("fortios", "fortios.schema.reference", "value", disclosure.CONFIG),
    # A schema rule has only its own fields, never those of the platform table.
    ("fortios", "fortios.schema.reference", "policy", None),
    ("fortios", "fortios.any", "policy", disclosure.FACTS),
    ("fortiadc", "fortios.schema.reference", "attribute", None),
    ("fortios", "fortios.av.detection-disabled", "setting", disclosure.FACTS),
    ("fortios", "fortios.crypto.strong-crypto-disabled", "setting", disclosure.CONFIG),
    ("unknown", "unknown.any", "state", None),
])
def test_the_class_of_a_field(platform, rule, field, expected):
    assert disclosure.evidence_class(platform, rule, field) == expected


def _shown(platform, rule, field, value, **finding):
    return disclosure.project_value(platform, dict(rule_id=rule, evidence={field: value}, **finding), field, value)


def test_a_scoped_object_key_names_the_field_without_its_vdom():
    rule, section = "fortios.mgmt.gui-display-hostname", "system global"
    for key in ("hostname", json.dumps(["root", "hostname"])):
        assert _shown("fortios", rule, "value", "fw", section=section, object_key=key).text == "fw"
    hidden = _shown("fortios", rule, "value", "fw", section=section, object_key=json.dumps(["root", "a", "hostname"]))
    assert hidden.text == markers.FORTI_UNCLASSIFIED


def test_a_fortinet_platform_without_field_tables_uses_the_shared_grammar():
    assert "fortiswitch" not in disclosure.DISCLOSURE_ROLE["fortios"].FORTI_FIRMWARE
    assert _shown("fortiswitch", "fortiswitch.any", "body", "config x").text == markers.OPAQUE_LINE


def test_the_field_tables_are_those_of_the_strict_layer():
    tables = plugin_host.family_layer("fortios", DISCLOSURE).FORTI_TABLES
    assert list(tables) == ["fortios", "fortiadc"]
    for platform, table in tables.items():
        assert table is default_layer().grammars[platform].tables["policy"]


def test_a_reference_key_is_projected_with_its_value():
    rule = "fortios.ref.dangling"
    finding = dict(rule_id=rule, section="firewall policy", object_key="firewall policy/7/unlisted/partner",
                   evidence=dict(policy="7", attribute="unlisted", value="partner"))
    coverages = []
    entry = disclosure.compare_entry(finding, {"object_key": finding["object_key"]}, coverages)
    assert entry == {"object_key": "firewall policy/7/unlisted/" + markers.FORTI_UNCLASSIFIED}
    assert coverages == ["allowlist"]
    other = {"object_key": "kept"}
    assert disclosure.compare_entry({"rule_id": "fortios.schema.reference"}, other, coverages) is other


def _device(name, platform, **fields):
    section = dict(channel="ssh", source=None, required_sections=["x"], tls_fingerprint=None)
    section.update(fields.pop("section", {}))
    return dict(dict(name=name, platform=platform, address="192.0.2.1", port=22, role="lab", credential="ro",
                     host_key_fingerprint=KEY_PIN, host_key=HOST_KEY, legacy_ssh=None, helper=None,
                     auditor=section), **fields)


def _switch(name, serial, **section):
    return _device(name, "fortiswitch", address=None, port=None, host_key_fingerprint=None, host_key=None,
                   section=dict(fortilink=dict(controller="fgt", serial=serial), **section))


def _entry(**record):
    return SimpleNamespace(**record)


def test_the_section_checks_of_fortinet():
    adc = _device("adc", "fortiadc", section=dict(tls_fingerprint="0" * 64))
    assert inventory.section(_entry(**adc)).tls_fingerprint == "0" * 64
    with pytest.raises(inventory.InventoryError, match="tls_fingerprint"):
        inventory.section(_entry(**_device("fgt", "fortios", section=dict(tls_fingerprint="0" * 64))))
    link = dict(controller="fgt", serial=SERIALS[0])
    for platform in ("fortios", "linux"):
        with pytest.raises(inventory.InventoryError, match="fortilink belongs only to a device of platform fortiswitch"):
            inventory.section(_entry(**_device("other", platform, section=dict(fortilink=link))))


@pytest.mark.parametrize("devices, message, index", [
    # The section of every device comes first, in the order of the file; the links follow.
    ([_switch("a", SERIALS[0]), _device("b", "linux", section=dict(channel="wrong"))], "channel", 1),
    ([_switch("a", SERIALS[0]), _device("fgt", "linux")], "must name a fortios device", 0),
    ([_device("fgt", "fortios"), _switch("a", SERIALS[0]), _switch("b", SERIALS[0])], "is already the switch a", 2),
])
def test_load_checks_the_sections_and_then_the_links(monkeypatch, devices, message, index):
    entries = tuple(_entry(**item) for item in devices)
    monkeypatch.setattr(inventory.core, "load", lambda path: entries)
    with pytest.raises(inventory.InventoryError, match=message) as caught:
        inventory.load("inventory.json")
    assert caught.value.diagnostic_index == index


def test_a_switch_takes_the_target_of_its_controller(tmp_path):
    path = tmp_path / "inventory.json"
    path.write_text(json.dumps(dict(version=2, devices=[
        _device("fgt", "fortios"), _switch("a", SERIALS[0]), _switch("b", SERIALS[1])])))
    devices = inventory.load(path)
    target, section = inventory.resolved(devices, devices[1])
    assert (target.name, target.address, target.host_key) == ("a", "192.0.2.1", HOST_KEY)
    assert section.fortilink == inventory.FortiLink("fgt", SERIALS[0], (SERIALS[1],))
    assert inventory.resolved(devices, devices[0]) == (devices[0], inventory.section(devices[0]))
