"""Audit policy boundaries shared by the Admin and the Auditor."""

from dataclasses import replace
import json
import re
import subprocess
import sys

import pytest

from netops_core.config import audit_policy as audit, policy
from netops_core.platforms import AUDITOR_CATALOGS

FACTS = audit.PolicyFacts(frozenset(AUDITOR_CATALOGS), {"exos": audit.EXOS_RULES}, "expiry", 90,
                          re.compile(r"S[0-9A-Z]{11,15}"))
SERIAL = "S00000000001"
MODEL = "FortiSwitch-" + "A" * 40
ROUTE = {"prefix": "192.0.2.0/24", "next_hop": "198.51.100.1"}


@pytest.mark.parametrize("platform,fields,expected", [
    ("exos", {"management_vlans": ["Data_A", "a" * 32], "protected_ports": ["1", "9999:9999"],
              "vlan_tags": [[1, 4094]], "required_rules": ["vlan-empty"]}, {}),
    ("fabric_engine", {"management_vlans": ["0001", 4094], "protected_ports": ["0/1", "9999/9999/9999"]},
     {"management_vlans": ["1", "4094"]}),
    ("junos", {"management_vlans": ["Mixed", 1]}, {"management_vlans": ["mixed", "1"]}),
    ("fortios", {"protected_ports": [SERIAL + ":port999"]}, {}),
    ("fortiadc", {"expiry": 90}, {}),
    ("ruckus", {"wpa3_required": False, "minimum_firmware": "192.0.2.3.999999",
                "management_prefixes": ["2001:db8::/32", "192.0.2.0/24"]}, {}),
])
def test_policy_order_and_normalization(platform, fields, expected):
    document = {"platform": platform, **fields, "version": 1}
    before = json.dumps(document)
    result = audit.validate_policy(document, platform, FACTS)
    assert json.dumps(result) == json.dumps({**document, **expected})
    assert policy.policy_digest(result) == policy.policy_digest({**document, **expected})
    assert json.dumps(document) == before and result is not document


@pytest.mark.parametrize("platform,fields,error", [
    ("ruckus", {"vlan_tags": [], "version": False}, "unknown policy fields"),
    ("ruckus", {"minimum_firmware": "1", "ntp_required": 1}, "Ruckus policy ntp_required must be boolean"),
    ("ruckus", {"minimum_firmware": "192.0.2.4", "management_prefixes": [None]},
     "minimum_firmware must have five numeric components"),
    ("ruckus", {"minimum_firmware": "192.0.2.4.1000000"}, "minimum_firmware must have five numeric components"),
    ("ruckus", {"minimum_firmware": "192.0.2.4.5.6"}, "minimum_firmware must have five numeric components"),
    ("ruckus", {"management_prefixes": ["192.0.2.1/24"]}, "invalid audit_intent management_prefixes"),
    ("exos", {"management_vlans": ["1"], "vlan_tags": []}, "invalid management VLAN name"),
    ("exos", {"management_vlans": ["a" * 33]}, "invalid management VLAN name"),
    ("exos", {"protected_ports": ["10000"], "port_vlans": False}, "invalid protected port list"),
    ("exos", {"vlan_tags": [[1, 4095]]}, "invalid VLAN tag range"),
    ("fabric_engine", {"management_vlans": ["0001", 1]}, "duplicate management VLAN"),
    ("fabric_engine", {"management_vlans": [0]}, "invalid management VLAN ID"),
    ("fortios", {"expiry": 91}, "unknown policy fields"),
    ("fortiadc", {"expiry": True}, "certificate_expiry_warning_days must be an integer from 0 to 90"),
    ("linux", {"extra": True}, "unsupported policy platform"),
])
def test_policy_first_error(platform, fields, error):
    with pytest.raises(policy.PolicyError) as rejected:
        audit.validate_policy({"platform": platform, "version": 1, **fields}, platform, FACTS)
    assert str(rejected.value) == error


@pytest.mark.parametrize("platform,intent", [
    ("exos", {"lag_members": {"1": ["2", "1"], "9999:1": ["9999:1"]}, "compare_saved": False,
              "account_lockout_required": ["operator"], "ports": {"1": {"poe_enabled": True}}}),
    ("fabric_engine", {"mlt_members": {"1": ["0/1"], "512": ["1/1/1"]}, "login_role": "rwa",
                       "minimum_lockout_seconds": 60, "static_routes": [ROUTE, dict(ROUTE, vrf="blue")]}),
    ("fabric_engine", {"minimum_lockout_seconds": 65000, "routing_required": False}),
    ("fortiswitch", {"minimum_firmware": {MODEL: {"version": "0.1.999", "build": 999999}},
                     "fortiswitch_uplink_ports": {SERIAL: {"ports": ["port999"], "complete": True}},
                     "unused_ports": [SERIAL + ":port1"], "voice_ports": [SERIAL + ":port2"]}),
    ("fortiswitch", {"fortiswitch_uplink_ports": {SERIAL: {"ports": []}}}),
    ("linux", {"ssh_root_key_login_allowed": False}),
])
def test_intent_preserves_membership_and_order(platform, intent):
    original = json.dumps(intent)
    assert audit.validate_intent(intent, platform, FACTS) is intent
    assert json.dumps(intent) == original


@pytest.mark.parametrize("platform,intent,error", [
    ("linux", {"unknown": 1, "compare_saved": 1}, "invalid audit_intent fields"),
    ("linux", {"login_role": False, "lag_members": {}, "unused_ports": []},
     "Switch Engine audit_intent fields require the Extreme Switch Engine (EXOS) platform"),
    ("exos", {"login_role": 1, "compare_saved": 1, "ntp_servers": []},
     "Fabric Engine audit_intent fields require Fabric Engine"),
    ("exos", {"ntp_servers": [], "unused_ports": []}, "Linux audit_intent fields require Linux"),
    ("linux", {"ntp_servers": [], "unused_ports": []}, "FortiSwitch audit_intent fields require FortiSwitch"),
    ("exos", {"lag_members": {"1": ["2"]}}, "invalid audit_intent LAG membership"),
    ("exos", {"lag_members": {"1": ["1", "2"], "2": ["2"]}}, "invalid audit_intent LAG membership"),
    ("exos", {"lag_members": {"1": ["1", "1"]}}, "duplicate audit_intent lag_members"),
    ("exos", {"compare_saved": 0, "lag_members": None}, "audit_intent compare_saved must be boolean"),
    ("exos", {"ports": {"1": {"poe_enabled": 1}}}, "invalid Switch Engine audit_intent poe_enabled"),
    ("fabric_engine", {"ports": {"1": {"poe_enabled": True}}}, "invalid Fabric Engine audit_intent port"),
    ("fabric_engine", {"ports": {"1/1": {"poe_enabled": True}}}, "invalid Switch Engine audit_intent poe_enabled"),
    ("fabric_engine", {"login_role": "admin", "mlt_members": {}}, "invalid Fabric Engine login_role"),
    ("fabric_engine", {"minimum_lockout_seconds": 59}, "invalid Fabric Engine minimum_lockout_seconds"),
    ("fabric_engine", {"minimum_lockout_seconds": 65001}, "invalid Fabric Engine minimum_lockout_seconds"),
    ("fabric_engine", {"mlt_members": {"513": []}}, "invalid Fabric Engine MLT ID"),
    ("fabric_engine", {"mlt_members": {"1": ["0/1"], "2": ["0/1"]}}, "invalid Fabric Engine MLT member list"),
    ("fabric_engine", {"static_routes": [ROUTE, dict(ROUTE)]}, "duplicate Fabric Engine static route"),
    ("fabric_engine", {"static_routes": [dict(ROUTE, next_hop="::1")]}, "invalid Fabric Engine IPv4 static route"),
    ("fabric_engine", {"static_routes": [dict(ROUTE, prefix="192.0.2.0/255.255.255.0")]},
     "static route prefix must be canonical IPv4 CIDR"),
    ("fortiswitch", {"unused_ports": ["bad:port1"], "minimum_firmware": {}}, "invalid audit_intent unused_ports"),
    ("fortiswitch", {"voice_ports": [SERIAL + ":port1000"]}, "invalid audit_intent voice_ports"),
    ("fortiswitch", {"fortiswitch_uplink_ports": {SERIAL: {"ports": ["port0"]}}},
     "invalid audit_intent fortiswitch_uplink_ports ports"),
    ("fortiswitch", {"fortiswitch_uplink_ports": {SERIAL: {"ports": [], "complete": 1}}},
     "invalid audit_intent fortiswitch_uplink_ports"),
    ("fortiswitch", {"minimum_firmware": {MODEL: {"version": "1.2.1000", "build": 1}}},
     "invalid audit_intent minimum_firmware"),
    ("fortiswitch", {"minimum_firmware": {MODEL: {"version": "1.2.3", "build": 1000000}}},
     "invalid audit_intent minimum_firmware"),
    ("fortiswitch", {"minimum_firmware": {MODEL + "A": {"version": "1.2.3", "build": 1}}},
     "invalid audit_intent minimum_firmware"),
])
def test_intent_first_error(platform, intent, error):
    with pytest.raises(policy.PolicyError) as rejected:
        audit.validate_intent(intent, platform, FACTS)
    assert str(rejected.value) == error


def test_catalogue_and_role_supplied_facts():
    fields = audit.policy_fields(FACTS)
    assert list(fields) == [*audit.POLICY_FIELDS, "fortiadc"]
    assert fields["fortiadc"] == {"expiry"}
    assert len(audit.POLICY_FIELDS) == len(fields) - 1
    for platform, keys in fields.items():
        assert audit.PolicyAdapter(platform, FACTS).policy_fields == keys
    assert FACTS.ruckus_version is audit.RUCKUS_VERSION
    custom = replace(FACTS, ruckus_version=re.compile("custom"))
    data = {"platform": "ruckus", "version": 1, "minimum_firmware": "custom"}
    assert audit.validate_policy(data, "ruckus", custom) == data


def test_isolated_extreme_layers():
    code = """
import sys
from netops_core import registry
from netops_core.api import Family
from netops_core.config import audit_policy
fields = registry.layer(Family.EXTREME, "audit.policy_fields")
assert registry.layer(Family.EXTREME, "audit.management_exos").EXOS_RULES is fields.EXOS_RULES
assert registry.layer(Family.EXTREME, "audit.fabric_engine_collect").FABRIC_ENGINE_ROLES is fields.FABRIC_ENGINE_ROLES
assert audit_policy.EXOS_RULES is fields.EXOS_RULES
assert audit_policy.POLICY_FIELDS["exos"] == fields.policy_fields(set())["exos"]
assert {m.split(".")[2] for m in sys.modules if m.startswith("netops_core.plugins.")} == {"xt"}
"""
    subprocess.run([sys.executable, "-B", "-c", code], check=True, timeout=120)
