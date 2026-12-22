"""The audit policy check moved from the Auditor's management module to Core (tests moved with it).

The facts stand for what a role reads from its registry: the FortiOS management rules, the FortiADC certificate
field and the FortiSwitch serial pattern of the Fortinet plugin.
"""
import json
import re

import pytest

from netops_core.config import audit_policy
from netops_core.config.policy import PolicyError, policy_digest
from netops_core.platforms import AUDITOR_CATALOGS

FACTS = audit_policy.PolicyFacts(
    frozenset(AUDITOR_CATALOGS), {"fortios": ("address-policy", "group-empty"), "exos": audit_policy.EXOS_RULES},
    "certificate_expiry_warning_days", 3650, re.compile(r"S[0-9A-Z]{11,15}"),
)
WITHOUT_SWITCH = audit_policy.PolicyFacts(*[getattr(FACTS, name) for name in (
    "platforms", "rules", "certificate_field", "max_certificate_days")], None)


@pytest.mark.parametrize("invalid", [
    {"unknown": True}, {"external_aaa_required": 1}, {"syslog_severity": "unknown"},
    {"management_prefixes": ["192.0.2.5/24"]},
    {"ports": {"Ethernet1/1": {"native_vlan": 10}}},
    {"ports": {"Ethernet1/1": {"role": "trunk", "native_vlan": True}}},
    {"account_lockout_required": ["example"]},
])
def test_intent_is_strict(invalid):
    with pytest.raises(PolicyError):
        audit_policy.validate_intent(invalid, "cisco-ios", FACTS)


def test_audit_intent_excluded_from_legacy_policy(tmp_path):
    path = tmp_path / "policy.json"
    baseline = {"platform": "fortios", "version": 1, "required_rules": ["address-policy"],
                "address_networks": ["192.0.2.0/24"]}
    path.write_text(json.dumps({**baseline, "audit_intent": {"external_aaa_required": True}}))
    policy, intent = audit_policy.load_audit_policy(path, "fortios", FACTS)
    assert policy == baseline
    assert intent == {"external_aaa_required": True}
    assert policy_digest(policy) == policy_digest(baseline)


@pytest.mark.parametrize("platform", ["eos", "ios", "iosxe", "nxos", "junos"])
def test_load_admin_port_protection_policy(tmp_path, platform):
    path = tmp_path / "policy.json"
    port = "ge-0/0/4" if platform == "junos" else "Ethernet1/4"
    vlans = [40, "MGMT"] if platform == "junos" else [40, "0041"]
    expected = ["40", "mgmt"] if platform == "junos" else ["40", "41"]
    data = {"version": 1, "platform": platform, "protected_ports": [port], "management_vlans": vlans}
    path.write_text(json.dumps(data))

    assert audit_policy.load_policy(path, platform, FACTS) == {**data, "management_vlans": expected}
    for invalid in ({"required_rules": ["port-policy"]}, {"management_vlans": [True]},
                    {"management_vlans": [4095]}, {"management_vlans": [40, "0040"]},
                    {"protected_ports": ["bad port"]}, {"port_vlans": {}}):
        path.write_text(json.dumps({**data, **invalid}))
        with pytest.raises(PolicyError):
            audit_policy.load_policy(path, platform, FACTS)


def test_load_fortios_port_protection_policy(tmp_path):
    path = tmp_path / "policy.json"
    data = {"version": 1, "platform": "fortios", "protected_ports": ["S000000000000001:port3", "s000000000000002:PORT5"]}
    path.write_text(json.dumps(data))

    assert audit_policy.load_policy(path, "fortios", FACTS) == data


@pytest.mark.parametrize("interface", ["wan1", "port3"])
def test_load_fortios_policy_refuses_bare_interface_names(tmp_path, interface):
    path = tmp_path / "policy.json"
    path.write_text(json.dumps({"version": 1, "platform": "fortios", "protected_ports": [interface]}))

    with pytest.raises(PolicyError, match="FortiOS protected_ports.*FortiSwitch SERIAL:portN"):
        audit_policy.load_policy(path, "fortios", FACTS)


@pytest.mark.parametrize("ports", [
    "wan1", [1], ["S000000000000001:port3"] * 2, ["bad port"], ["Ethernet1/4"], ["SWITCH:port3"],
    ["S000000000000001:3"], ["S000000000000001:port0"], ["S000000000000001:port03"],
    ["S000000000000001:port1000"], ["S000000000000001:port3:port4"],
])
def test_load_fortios_policy_refuses_invalid_protected_ports(tmp_path, ports):
    path = tmp_path / "policy.json"
    path.write_text(json.dumps({"version": 1, "platform": "fortios", "protected_ports": ports}))

    with pytest.raises(PolicyError, match="invalid protected port list"):
        audit_policy.load_policy(path, "fortios", FACTS)


def test_load_fortios_policy_refuses_management_vlans(tmp_path):
    path = tmp_path / "policy.json"
    path.write_text(json.dumps({"version": 1, "platform": "fortios", "management_vlans": [40]}))

    with pytest.raises(PolicyError, match="unknown policy fields"):
        audit_policy.load_policy(path, "fortios", FACTS)


@pytest.mark.parametrize(("platform", "field", "values"), [
    ("eos", "protected_ports", ["Etherent1/4"]),
    ("ios", "protected_ports", ["Etherent1/4"]),
    ("iosxe", "protected_ports", ["GigabitEthernet1//4"]),
    ("nxos", "protected_ports", ["Etherent1/4"]),
    ("nxos", "protected_ports", ["Eth1/4-2/8"]),
    ("junos", "protected_ports", ["ge-0/0/4.bad"]),
    ("exos", "protected_ports", ["2:04"]),
    ("exos", "management_vlans", ["management:40"]),
    ("junos", "management_vlans", ["management:40"]),
    ("fortios", "protected_ports", ["S000000000000001:port03"]),
    ("fortios", "protected_ports", []),
    ("eos", "protected_ports", []),
    ("nxos", "management_vlans", []),
    ("exos", "management_vlans", []),
])
def test_audit_policy_loader_refuses_unmatchable_or_empty_protection(tmp_path, platform, field, values):
    path = tmp_path / "policy.json"
    path.write_text(json.dumps({"version": 1, "platform": platform, field: values}))

    with pytest.raises(PolicyError, match="invalid (protected port|management VLAN)"):
        audit_policy.load_audit_policy(path, platform, FACTS)


def test_policy_fields_take_the_certificate_field_from_the_facts():
    assert audit_policy.policy_fields(FACTS)["fortiadc"] == {"certificate_expiry_warning_days"}
    assert audit_policy.validate_policy({"version": 1, "platform": "fortiadc", "certificate_expiry_warning_days": 30},
                                        "fortiadc", FACTS)["certificate_expiry_warning_days"] == 30
    with pytest.raises(PolicyError, match="from 0 to 3650"):
        audit_policy.validate_policy({"version": 1, "platform": "fortiadc", "certificate_expiry_warning_days": 3651},
                                     "fortiadc", FACTS)


def test_rules_come_from_the_facts():
    data = {"version": 1, "platform": "exos", "required_rules": ["vlan-empty"]}
    assert audit_policy.validate_policy(data, "exos", FACTS) == data
    with pytest.raises(PolicyError):
        audit_policy.validate_policy({**data, "required_rules": ["group-empty"]}, "exos", FACTS)


def test_fortiswitch_intent_needs_the_serial_pattern():
    intent = {"unused_ports": ["S108EN0000000001:port3"]}
    assert audit_policy.validate_intent(dict(intent), "fortiswitch", FACTS) == intent
    with pytest.raises(PolicyError):
        audit_policy.validate_intent(dict(intent), "fortiswitch", WITHOUT_SWITCH)
    # another platform refuses the FortiSwitch fields before any serial is read
    with pytest.raises(PolicyError, match="require FortiSwitch"):
        audit_policy.validate_intent(dict(intent), "fortios", WITHOUT_SWITCH)


def test_ruckus_minimum_firmware_has_five_components():
    data = {"version": 1, "platform": "ruckus", "minimum_firmware": "200.15.6.212.27"}
    assert audit_policy.validate_policy(data, "ruckus", FACTS) == data
    with pytest.raises(PolicyError, match="five numeric components"):
        audit_policy.validate_policy({**data, "minimum_firmware": "200.15.6"}, "ruckus", FACTS)
