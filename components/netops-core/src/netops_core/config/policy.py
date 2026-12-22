"""Shared policy and audit intent checks. Adapters supply platform constraints."""

from __future__ import annotations

import hashlib
import ipaddress
import json
import re
from typing import Protocol

from .. import security_modes as security_modes
from ..inputs import InputError, read_regular
from ..platforms import AUDITOR_RULES
from ..port_protection import vlan_identifier

MAX_POLICY_BYTES = 262144
INTENT_FLAGS = frozenset({"external_aaa_required", "ntp_auth_required"})
PORT_FLAGS = frozenset({"discovery_allowed", "storm_control_required", "default_vlan_allowed"})
INTENT_FIELDS = INTENT_FLAGS | {"syslog_severity", "management_prefixes", "trusted_dhcp_ports",
                               "dhcp_snooping_vlans", "account_lockout_required", "ports"}
SYSLOG_LEVELS = ("emergency", "alert", "critical", "error", "warning", "notice", "info", "debug")
INTENT_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:/-]{0,127}")
NATIVE_REFUSAL = ("the port must have exactly one known native VLAN, or tagged VLANs only, before and after the"
                  " change")


class PolicyAdapter(Protocol):
    """Bound to one platform. Validators raise PolicyError on rejected values.

    None distinguishes an unsupported policy or absent rule catalog from an
    empty one. Intent-only platforms can still load an audit document.
    """

    platform: str
    audit_supported: bool
    policy_fields: frozenset[str] | None
    rules: frozenset[str] | None
    intent_fields: frozenset[str]
    protected_port_error: str

    def validate_policy(self, data: dict) -> None: ...
    def valid_protected_port(self, port: str) -> bool: ...
    def valid_policy_port(self, port: str) -> bool: ...
    def management_vlan(self, value: object) -> str: ...
    def validate_intent(self, intent: dict) -> None: ...
    def validate_account_lockout(self) -> None: ...
    def validate_port(self, name: str, settings: dict) -> None: ...


class PolicyError(ValueError):
    pass


def _require(ok, message):
    if not ok:
        raise PolicyError(message)


def _names(value, pattern=r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}"):
    return isinstance(value, list) and len(value) <= 4096 and all(
        isinstance(item, str) and re.fullmatch(pattern, item)
        for item in value
    ) and len(value) == len(set(value))


def _networks(value):
    _require(isinstance(value, list) and value and len(value) <= 1024, "networks must be a nonempty list")
    for item in value:
        _require(isinstance(item, str), "network must be a string")
        try:
            net = ipaddress.ip_network(item, strict=True)
        except ValueError:
            raise PolicyError("invalid policy network") from None
        _require(net.version == 4, "only IPv4 policy networks are supported")


def _platform_names(platform):
    """The policy platform and its Auditor catalogue key, the former public ID (an accepted input alias)."""
    return platform, AUDITOR_RULES.get(platform, platform)


def validate_policy(data, adapter: PolicyAdapter):
    platform = adapter.platform
    _require(adapter.policy_fields is not None, "unsupported policy platform")
    _require(isinstance(data, dict), "policy must be an object")
    _require(set(data) <= {"version", "platform", "required_rules"} | adapter.policy_fields,
             "unknown policy fields")
    _require(type(data.get("version")) is int and data["version"] == 1, "policy version must be 1")
    _require(data.get("platform") in _platform_names(platform), "policy platform mismatch")
    required = data.get("required_rules", [])
    _require(_names(required) and set(required) <= (adapter.rules or frozenset()), "unknown required rules")
    adapter.validate_policy(data)
    if "protected_ports" in data:
        protected = data["protected_ports"]
        _require(isinstance(protected, list) and 0 < len(protected) <= 4096
                 and all(isinstance(port, str) and len(port) <= 128 and adapter.valid_protected_port(port)
                         for port in protected)
                 and len(set(protected)) == len(protected), adapter.protected_port_error)
    if "management_vlans" in data:
        vlans = data["management_vlans"]
        _require(isinstance(vlans, list) and 0 < len(vlans) <= 4096, "invalid management VLAN list")
        vlans = [adapter.management_vlan(vlan) for vlan in vlans]
        _require(len(set(vlans)) == len(vlans), "duplicate management VLAN")
        data = {**data, "management_vlans": vlans}
    if "protected_groups" in data:
        _require(_names(data["protected_groups"]), "invalid protected object list")
    if "address_networks" in data:
        _networks(data["address_networks"])
    if "dhcp_networks" in data:
        _require(isinstance(data["dhcp_networks"], dict) and len(data["dhcp_networks"]) <= 4096,
                 "dhcp_networks must map server IDs to networks")
        for server, networks in data["dhcp_networks"].items():
            _require(isinstance(server, str) and re.fullmatch(r"[1-9][0-9]{0,9}", server), "invalid DHCP server ID")
            _networks(networks)
    if "vlan_tags" in data:
        ranges = data["vlan_tags"]
        _require(isinstance(ranges, list) and 0 < len(ranges) <= 4096, "vlan_tags must be nonempty")
        for pair in ranges:
            _require(isinstance(pair, list) and len(pair) == 2 and all(type(v) is int for v in pair)
                     and 1 <= pair[0] <= pair[1] <= 4094, "invalid VLAN tag range")
    if "port_vlans" in data:
        mapping = data["port_vlans"]
        _require(isinstance(mapping, dict) and len(mapping) <= 4096, "invalid port_vlans")
        for port, modes in mapping.items():
            _require(isinstance(port, str) and adapter.valid_policy_port(port),
                     "invalid policy port")
            _require(isinstance(modes, dict) and set(modes) == {"tagged", "untagged"}
                     and all(_names(names) for names in modes.values()), "invalid port VLAN allowlist")
    if "description_glob" in data:
        _require(isinstance(data["description_glob"], str) and 0 < len(data["description_glob"]) <= 128,
                 "description_glob must be a bounded glob")
    return json.loads(json.dumps(data))


def numeric_management_vlan(value):
    """Return a canonical ID or None for a name requiring adapter validation."""
    if type(value) is int or (isinstance(value, str) and re.fullmatch(r"[0-9]{1,4}", value)):
        number = int(value)
        _require(_vlan(number), "invalid management VLAN ID")
        return vlan_identifier(number)
    return None


def _read_policy(path):
    try:
        data = read_regular(path, MAX_POLICY_BYTES)
    except InputError as error:
        raise PolicyError("policy is %s" % error) from None
    def unique(pairs):
        result = {}
        for key, value in pairs:
            _require(key not in result, "duplicate policy field")
            result[key] = value
        return result
    try:
        document = json.loads(data.decode("utf-8"), object_pairs_hook=unique)
    except RecursionError:
        raise PolicyError("policy nesting is too deep") from None
    return document


def load_policy(path, adapter: PolicyAdapter):
    return validate_policy(_read_policy(path), adapter)


def _vlan(value):
    return type(value) is int and 1 <= value <= 4094


def _intent_list(value, valid, field):
    _require(isinstance(value, list) and len(value) <= 4096 and all(map(valid, value)),
             "invalid audit_intent " + field)
    _require(len(set(value)) == len(value), "duplicate audit_intent " + field)


def _intent_name(value):
    return isinstance(value, str) and INTENT_NAME.fullmatch(value) is not None


def _prefix(value):
    if not isinstance(value, str) or "/" not in value:
        return False
    try:
        ipaddress.ip_network(value, strict=True)
    except ValueError:
        return False
    return True


def validate_intent(intent, adapter: PolicyAdapter):
    _require(isinstance(intent, dict) and set(intent) <= INTENT_FIELDS | adapter.intent_fields,
             "invalid audit_intent fields")
    adapter.validate_intent(intent)
    for field in INTENT_FLAGS & intent.keys():
        _require(type(intent[field]) is bool, "audit_intent " + field + " must be boolean")
    if "syslog_severity" in intent:
        _require(intent["syslog_severity"] in SYSLOG_LEVELS, "invalid audit_intent syslog_severity")
    for field, valid in (("management_prefixes", _prefix), ("trusted_dhcp_ports", _intent_name),
                         ("dhcp_snooping_vlans", _vlan), ("account_lockout_required", _intent_name)):
        if field in intent:
            _intent_list(intent[field], valid, field)
    if "account_lockout_required" in intent:
        adapter.validate_account_lockout()
    ports = intent.get("ports", {})
    _require(isinstance(ports, dict) and len(ports) <= 4096, "invalid audit_intent ports")
    poe_ports = 0
    for name, settings in ports.items():
        _require(_intent_name(name) and isinstance(settings, dict)
                 and settings.keys() <= PORT_FLAGS | {"role", "native_vlan", "poe_enabled"}
                 and (settings.get("role") in ("edge", "trunk", "unused") or settings.keys() == {"poe_enabled"}),
                 "invalid audit_intent port")
        adapter.validate_port(name, settings)
        if "poe_enabled" in settings:
            poe_ports += 1
        if "native_vlan" in settings:
            _require(_vlan(settings["native_vlan"]), "invalid audit_intent native_vlan")
        for flag in PORT_FLAGS & settings.keys():
            _require(type(settings[flag]) is bool, "audit_intent " + flag + " must be boolean")
    _require(poe_ports <= 32, "audit_intent allows at most 32 PoE ports")
    return intent


def load_audit_policy(path, adapter: PolicyAdapter):
    platform = adapter.platform
    document = _read_policy(path)
    _require(isinstance(document, dict), "policy must be an object")
    if "audit_intent" not in document:
        return validate_policy(document, adapter), {}
    intent = validate_intent(document.pop("audit_intent"), adapter)
    _require(adapter.audit_supported, "unsupported policy platform")
    if not document or document.keys() == {"version", "platform"}:
        if document:
            _require(type(document["version"]) is int and document["version"] == 1, "policy version must be 1")
            _require(document["platform"] in _platform_names(platform), "policy platform mismatch")
        policy = validate_policy(document, adapter) if document and adapter.rules is not None else None
        return policy, intent
    return validate_policy(document, adapter), intent


def policy_digest(policy):
    return hashlib.sha256(json.dumps(policy, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def membership_prechecks(vlans, members, key, after):
    """Check the requested membership before platform-specific switch checks."""
    tagged = after.get("tagged", "").split()
    if (key not in members or len(members[key]["untagged"]) > 1
            or not (members[key]["untagged"] or members[key]["tagged"]) or not (after.get("untagged") or tagged)):
        return [NATIVE_REFUSAL]
    named = set(tagged) | ({after["untagged"]} if after.get("untagged") else set())
    if named - set(vlans):
        return ["a requested VLAN does not exist"]
    if after.get("untagged") in tagged:
        return ["the native VLAN cannot also be tagged on this port"]
    return []
