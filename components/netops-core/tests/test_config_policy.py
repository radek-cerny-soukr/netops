import hashlib
import json

import pytest

from netops_core import security_modes
from netops_core.config import policy


class Switch:
    platform = "switch"
    audit_supported = True
    policy_fields = frozenset({"management_vlans", "protected_ports", "port_vlans", "vlan_tags"})
    rules = frozenset({"membership"})
    intent_fields = frozenset({"routing"})
    protected_port_error = "invalid protected port list"

    def validate_policy(self, data):
        if "port_vlans" in data and "membership" not in data.get("required_rules", []):
            raise policy.PolicyError("membership required")

    def valid_protected_port(self, port):
        return port.isdecimal()

    def valid_policy_port(self, port):
        return port.isdecimal()

    def management_vlan(self, value):
        identifier = policy.numeric_management_vlan(value)
        if identifier is None:
            raise policy.PolicyError("invalid management VLAN name")
        return identifier

    def validate_intent(self, intent):
        if type(intent.get("routing", False)) is not bool:
            raise policy.PolicyError("invalid routing")

    def validate_account_lockout(self):
        raise policy.PolicyError("unsupported account lockout")

    def validate_port(self, name, settings):
        if not name.isdecimal() or type(settings.get("poe_enabled", False)) is not bool:
            raise policy.PolicyError("invalid switch port")


BASE = {"version": 1, "platform": "switch"}


def test_policy_round_trip_and_fingerprints(tmp_path):
    doc = dict(BASE, management_vlans=["0010", 11], protected_ports=["2"], required_rules=["membership"],
               port_vlans={"1": {"tagged": ["data"], "untagged": []}}, vlan_tags=[[1, 4094]])
    path = tmp_path / "policy.json"
    path.write_text(json.dumps(doc))
    result = policy.load_policy(path, Switch())
    assert result == dict(doc, management_vlans=["10", "11"])
    assert policy.load_audit_policy(path, Switch()) == (result, {})
    assert policy.policy_digest({"b": 1, "a": 2}) == hashlib.sha256(b'{"a":2,"b":1}').hexdigest()
    assert policy.security_modes is security_modes
    raw = json.dumps({"schema": security_modes.SCHEMA, "admin_gate": "warn"}).encode()
    modes = tmp_path / security_modes.CONFIG_NAME
    modes.write_bytes(raw)
    modes.chmod(0o600)
    config = policy.security_modes.load(tmp_path)
    assert config.error is None
    assert config.sha256 == hashlib.sha256(raw).hexdigest()


@pytest.mark.parametrize("fields,reason", [
    ({"version": True}, "version"), ({"platform": "other"}, "mismatch"),
    ({"required_rules": ["other"]}, "unknown required"), ({"extra": 1}, "unknown policy"),
    ({"management_vlans": [1, "0001"]}, "duplicate"), ({"management_vlans": [4095]}, "ID"),
    ({"protected_ports": ["1", "1"]}, "protected"), ({"protected_ports": ["a"]}, "protected"),
    ({"port_vlans": {}}, "membership required"), ({"vlan_tags": [[2, 1]]}, "tag range"),
    ({"required_rules": ["membership"], "port_vlans": {"1": {"tagged": []}}}, "allowlist"),
])
def test_reject_policy(fields, reason):
    with pytest.raises(policy.PolicyError, match=reason):
        policy.validate_policy({**BASE, **fields}, Switch())


def test_intent_only_and_combined(tmp_path):
    path = tmp_path / "policy.json"
    intent = {"management_prefixes": ["2001:db8::/32"], "ntp_auth_required": True, "routing": False,
              "ports": {"1": {"role": "edge", "native_vlan": 1}, "2": {"poe_enabled": False}}}
    for fields, expected in (({}, None), (BASE, BASE)):
        path.write_text(json.dumps(dict(fields, audit_intent=intent)))
        assert policy.load_audit_policy(path, Switch()) == (expected, intent)
    path.write_text('{"audit_intent":{"ports":{},"ports":{}}}')
    with pytest.raises(policy.PolicyError, match="duplicate policy field"):
        policy.load_audit_policy(path, Switch())
    path.write_bytes(b" " * (policy.MAX_POLICY_BYTES + 1))
    with pytest.raises(policy.PolicyError, match="larger than"):
        policy.load_policy(path, Switch())


@pytest.mark.parametrize("intent,reason", [
    ({"external_aaa_required": 1}, "boolean"), ({"routing": 1}, "routing"),
    ({"syslog_severity": "warn"}, "severity"), ({"management_prefixes": ["192.0.2.1/24"]}, "prefixes"),
    ({"dhcp_snooping_vlans": [1, 1]}, "duplicate"), ({"account_lockout_required": []}, "unsupported"),
    ({"ports": {"1": {"role": "edge", "native_vlan": True}}}, "native_vlan"),
    ({"ports": {"1": {"role": "trunk", "discovery_allowed": 0}}}, "boolean"),
    ({"ports": {"1": {"poe_enabled": 1}}}, "switch port"),
    ({"ports": {str(n): {"poe_enabled": True} for n in range(33)}}, "32 PoE"),
])
def test_reject_intent(intent, reason):
    with pytest.raises(policy.PolicyError, match=reason):
        policy.validate_intent(intent, Switch())


def test_membership_prechecks():
    members = {"1": {"untagged": ["a"], "tagged": []}}
    check = policy.membership_prechecks
    assert check(["a"], members, "1", {"tagged": "a"}) == []
    assert check(["a"], members, "1", {}) == [policy.NATIVE_REFUSAL]
    assert check(["a"], members, "1", {"tagged": "b"}) == ["a requested VLAN does not exist"]
    assert check(["a"], members, "1", {"tagged": "a", "untagged": "a"}) == [
        "the native VLAN cannot also be tagged on this port"]
