"""Switch Engine and Fabric Engine audit policy declarations and validation."""

import ipaddress
import re

from netops_core.config.policy import PolicyError, _intent_list, _names, _require
from netops_core.port_protection import EXOS_PORT, FABRIC_ENGINE_PORT

# The management rules of Switch Engine (EXOS) that a policy may name (the Auditor's management checks).
EXOS_RULES = ("vlan-empty", "vlan-policy", "port-policy", "port-native", "port-description")
EXOS_INTENT = frozenset({"compare_saved", "lag_members"})
FABRIC_ENGINE_FLAGS = frozenset({"ntp_synchronization_required", "routing_required", "vist_required"})
FABRIC_ENGINE_ROLES = frozenset({"ro", "l1", "l2", "l3", "rw", "rwa"})
FABRIC_ENGINE_INTENT = FABRIC_ENGINE_FLAGS | {"login_role", "minimum_lockout_seconds", "mlt_members", "static_routes"}
INTENT_SCOPES = (
    ({"exos"}, EXOS_INTENT, "Switch Engine audit_intent fields require the Extreme Switch Engine (EXOS) platform"),
    ({"fabric_engine"}, FABRIC_ENGINE_INTENT, "Fabric Engine audit_intent fields require Fabric Engine"),
)


def policy_fields(protection_fields):
    return {
        "exos": {"vlan_tags", "port_vlans", "protected_ports", "management_vlans", "description_glob"},
        "fabric_engine": protection_fields,
    }


def validate_intent(intent):
    if "login_role" in intent:
        _require(isinstance(intent["login_role"], str)
                 and intent["login_role"] in FABRIC_ENGINE_ROLES,
                 "invalid Fabric Engine login_role")
    if "minimum_lockout_seconds" in intent:
        limit = intent["minimum_lockout_seconds"]
        _require(type(limit) is int and 60 <= limit <= 65000, "invalid Fabric Engine minimum_lockout_seconds")
    if "mlt_members" in intent:
        groups = intent["mlt_members"]
        _require(isinstance(groups, dict) and 0 < len(groups) <= 512, "invalid Fabric Engine mlt_members")
        used = set()
        for identifier, members in groups.items():
            _require(isinstance(identifier, str) and re.fullmatch(r"[1-9][0-9]{0,2}", identifier)
                     and int(identifier) <= 512, "invalid Fabric Engine MLT ID")
            _require(_names(members, FABRIC_ENGINE_PORT) and members and not used.intersection(members),
                     "invalid Fabric Engine MLT member list")
            used.update(members)
    if "static_routes" in intent:
        routes = intent["static_routes"]
        _require(isinstance(routes, list) and 0 < len(routes) <= 512, "invalid Fabric Engine static_routes")
        seen = set()
        for route in routes:
            _require(isinstance(route, dict) and set(route) <= {"prefix", "next_hop", "vrf"}
                     and {"prefix", "next_hop"} <= set(route)
                     and all(isinstance(value, str) and len(value) <= 32 for value in route.values()),
                     "invalid Fabric Engine static route")
            vrf = route.get("vrf")
            _require(vrf is None or re.fullmatch(r"[A-Za-z0-9_.-]{1,16}", vrf), "invalid static route VRF")
            try:
                prefix = str(ipaddress.IPv4Network(route["prefix"]))
                hop = str(ipaddress.IPv4Address(route["next_hop"]))
            except ValueError:
                raise PolicyError("invalid Fabric Engine IPv4 static route") from None
            _require(prefix == route["prefix"], "static route prefix must be canonical IPv4 CIDR")
            key = (prefix, hop, vrf)
            _require(key not in seen, "duplicate Fabric Engine static route")
            seen.add(key)
    if "compare_saved" in intent:
        _require(type(intent["compare_saved"]) is bool, "audit_intent compare_saved must be boolean")
    if "lag_members" in intent:
        groups = intent["lag_members"]
        _require(isinstance(groups, dict) and len(groups) <= 4096, "invalid audit_intent lag_members")
        assigned = set()
        for master, members in groups.items():
            _require(valid_policy_port(master), "invalid audit_intent lag_members master")
            _intent_list(members, valid_policy_port, "lag_members")
            _require(master in members and not assigned.intersection(members), "invalid audit_intent LAG membership")
            assigned.update(members)
    for field in FABRIC_ENGINE_FLAGS & intent.keys():
        _require(type(intent[field]) is bool, "audit_intent " + field + " must be boolean")


def valid_policy_port(value):
    return isinstance(value, str) and re.fullmatch(EXOS_PORT, value) is not None


def management_vlan(platform, value):
    """Return the case-sensitive Switch Engine name, or defer to shared VLAN checks."""
    if platform != "exos":
        return None
    _require(isinstance(value, str) and re.fullmatch(r"[A-Za-z][A-Za-z0-9_-]{0,31}", value),
             "invalid management VLAN name")
    return value


def validate_account_lockout(platform):
    _require(platform == "exos",
             "audit_intent account_lockout_required applies to Extreme Switch Engine (EXOS)")


def validate_port(platform, name, settings):
    if platform == "fabric_engine":
        _require(re.fullmatch(FABRIC_ENGINE_PORT, name) is not None, "invalid Fabric Engine audit_intent port")
    if "poe_enabled" in settings:
        _require(platform == "exos" and valid_policy_port(name) and type(settings["poe_enabled"]) is bool,
                 "invalid Switch Engine audit_intent poe_enabled")
