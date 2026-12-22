"""Audit policy and audit intent validation shared by the Auditor and the Admin.

Moved from the Auditor's management module: the platform constraints of the policy document and of
audit_intent. What only the rule engines know comes in as `PolicyFacts`, which each role builds from its own
registry (the native FortiOS management rules, the FortiADC certificate warning field and the FortiSwitch
serial pattern of the Fortinet plugin). Platforms are the public Auditor IDs (`fabric_engine`), not the
rule-engine catalogue keys.
"""

from __future__ import annotations

import ipaddress
import re
from collections.abc import Mapping
from dataclasses import dataclass

from . import policy as shared_policy
from ..platforms import AUDITOR_RULES
from .policy import PolicyError, _intent_list, _names, _prefix, _require
from ..port_protection import EXOS_PORT as PORT, FABRIC_ENGINE_PORT, valid_protected_port, vlan_identifier

# The management rules of Switch Engine (EXOS) that a policy may name (the Auditor's management checks).
EXOS_RULES = ("vlan-empty", "vlan-policy", "port-policy", "port-native", "port-description")
# Ruckus Unleashed firmware: five numeric components.
RUCKUS_VERSION = re.compile(r"[0-9]{1,6}(?:\.[0-9]{1,6}){4}")

PORT_PROTECTION_PLATFORMS = frozenset({"eos", "junos", "ios", "iosxe", "nxos"})
PORT_PROTECTION_FIELDS = {"protected_ports", "management_vlans"}
RUCKUS_FLAGS = {"allow_open_guest", "ntp_required", "syslog_required", "snmp_v3_required",
                "wpa3_required", "pmf_required"}
POLICY_FIELDS = {
    "fortios": {"address_networks", "dhcp_networks", "protected_groups", "protected_ports"},
    "exos": {"vlan_tags", "port_vlans", "protected_ports", "management_vlans", "description_glob"},
    "fabric_engine": PORT_PROTECTION_FIELDS,
    "ruckus": RUCKUS_FLAGS | {"minimum_firmware", "management_prefixes"},
    **dict.fromkeys(PORT_PROTECTION_PLATFORMS, PORT_PROTECTION_FIELDS),
}

EXOS_INTENT = frozenset({"compare_saved", "lag_members"})
FABRIC_ENGINE_FLAGS = frozenset({"ntp_synchronization_required", "routing_required", "vist_required"})
FABRIC_ENGINE_ROLES = frozenset({"ro", "l1", "l2", "l3", "rw", "rwa"})
FABRIC_ENGINE_INTENT = FABRIC_ENGINE_FLAGS | {"login_role", "minimum_lockout_seconds", "mlt_members", "static_routes"}
LINUX_FLAGS = frozenset({"ssh_root_key_login_allowed", "ssh_password_auth_allowed"})
LINUX_INTENT = LINUX_FLAGS | {"account_baseline", "sudo_nopasswd_accounts", "ntp_servers", "allowed_listeners",
                              "host_roles"}
LINUX_HOST_ROLES = ("router", "hypervisor", "container-host")
LINUX_ACCOUNT = re.compile(r"%?[A-Za-z_][A-Za-z0-9_.-]{0,63}\$?")
LINUX_LISTENER = re.compile(r"(?:tcp|udp)/[1-9][0-9]{0,4}(?::[A-Za-z0-9_.@-]{1,64})?")
# FortiSwitch (through its FortiLink controller): ports are named per switch as `SERIAL:portN`, the names
# D1 proved on the 108E and 224E-POE. `dhcp_snooping_vlans` and `syslog_severity` are shared fields.
FORTISWITCH_FLAGS = frozenset({"dot1x_required", "ip_source_guard_required", "loop_guard_required", "lldp_access_tx"})
FORTISWITCH_INTENT = FORTISWITCH_FLAGS | {"fortiswitch_uplink_ports", "unused_ports", "voice_ports", "minimum_firmware"}
FORTISWITCH_PORT = re.compile(r"port[1-9][0-9]{0,2}")
FORTISWITCH_MODEL = re.compile(r"FortiSwitch-[0-9A-Za-z-]{1,40}")
FORTISWITCH_VERSION = re.compile(r"[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}")


@dataclass(frozen=True)
class PolicyFacts:
    """What the policy checks need from the rule engines, supplied by the role from its registry."""

    platforms: frozenset          # platforms with an audit (the Auditor catalog keys; the policy names the public ID)
    rules: Mapping                # platform -> the management rule names a policy may require
    certificate_field: str        # FortiADC: the policy field of the certificate expiry warning
    max_certificate_days: int
    fortiswitch_serial: re.Pattern | None   # None: the role reads no FortiSwitch
    ruckus_version: re.Pattern = RUCKUS_VERSION


def policy_fields(facts: PolicyFacts) -> dict:
    """The policy document fields per platform."""
    return {**POLICY_FIELDS, "fortiadc": {facts.certificate_field}}


def _platform_intent(intent, platform, serial):
    _require(platform == "exos" or not EXOS_INTENT & intent.keys(), "Switch Engine audit_intent fields require the Extreme Switch Engine (EXOS) platform")
    _require(platform == "fabric_engine" or not FABRIC_ENGINE_INTENT & intent.keys(),
             "Fabric Engine audit_intent fields require Fabric Engine")
    _require(platform == "linux" or not LINUX_INTENT & intent.keys(), "Linux audit_intent fields require Linux")
    _require(platform == "fortiswitch" or not FORTISWITCH_INTENT & intent.keys(),
             "FortiSwitch audit_intent fields require FortiSwitch")
    _validate_linux(intent)
    _validate_fortiswitch(intent, serial)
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
            _require(_exos_port(master), "invalid audit_intent lag_members master")
            _intent_list(members, _exos_port, "lag_members")
            _require(master in members and not assigned.intersection(members), "invalid audit_intent LAG membership")
            assigned.update(members)
    for field in FABRIC_ENGINE_FLAGS & intent.keys():
        _require(type(intent[field]) is bool, "audit_intent " + field + " must be boolean")


def _linux_server(value):
    """An IP address literal (also ::1) or a DNS name."""
    if not isinstance(value, str):
        return False
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9.-]{0,252}", value) is not None


def _validate_linux(intent):
    for field in LINUX_FLAGS & intent.keys():
        _require(type(intent[field]) is bool, "audit_intent " + field + " must be boolean")
    if "account_baseline" in intent:
        baseline = intent["account_baseline"]
        _require(isinstance(baseline, dict) and baseline and set(baseline) <= {"login_accounts", "sudo_accounts"},
                 "invalid audit_intent account_baseline")
        for field, value in baseline.items():
            _intent_list(value, lambda name: isinstance(name, str) and LINUX_ACCOUNT.fullmatch(name) is not None,
                         "account_baseline " + field)
    if "sudo_nopasswd_accounts" in intent:
        _intent_list(intent["sudo_nopasswd_accounts"],
                     lambda name: isinstance(name, str) and LINUX_ACCOUNT.fullmatch(name) is not None,
                     "sudo_nopasswd_accounts")
    if "ntp_servers" in intent:
        _intent_list(intent["ntp_servers"], _linux_server, "ntp_servers")
        _require(intent["ntp_servers"], "audit_intent ntp_servers must not be empty")
    if "allowed_listeners" in intent:
        _intent_list(intent["allowed_listeners"],
                     lambda item: isinstance(item, str) and LINUX_LISTENER.fullmatch(item) is not None
                     and int(item.split("/")[1].split(":")[0]) <= 65535, "allowed_listeners")
    if "host_roles" in intent:
        _intent_list(intent["host_roles"], lambda role: role in LINUX_HOST_ROLES, "host_roles")


def _fortiswitch_port(value, pattern):
    """A port of one switch, `SERIAL:portN`."""
    if not isinstance(value, str):
        return False
    serial, _colon, port = value.partition(":")
    return pattern is not None and pattern.fullmatch(serial) is not None and FORTISWITCH_PORT.fullmatch(port) is not None


def _validate_fortiswitch(intent, serial):
    for field in FORTISWITCH_FLAGS & intent.keys():
        _require(type(intent[field]) is bool, "audit_intent " + field + " must be boolean")
    for field in ("unused_ports", "voice_ports"):
        if field in intent:
            _intent_list(intent[field], lambda value: _fortiswitch_port(value, serial), field)
    if "fortiswitch_uplink_ports" in intent:
        # Per switch: the uplink/ISL ports, and whether the list is complete (only then are the other
        # ports of that switch access ports).
        switches = intent["fortiswitch_uplink_ports"]
        _require(isinstance(switches, dict) and len(switches) <= 4096, "invalid audit_intent fortiswitch_uplink_ports")
        for name, declared in switches.items():
            _require(isinstance(name, str) and serial is not None and serial.fullmatch(name) is not None
                     and isinstance(declared, dict) and "ports" in declared and set(declared) <= {"ports", "complete"}
                     and type(declared.get("complete", False)) is bool,
                     "invalid audit_intent fortiswitch_uplink_ports")
            _intent_list(declared["ports"], lambda port: isinstance(port, str)
                         and FORTISWITCH_PORT.fullmatch(port) is not None, "fortiswitch_uplink_ports ports")
    if "minimum_firmware" in intent:
        # Per FortiSwitch model as `diagnose switch-controller switch-info status` prints it.
        minimum = intent["minimum_firmware"]
        _require(isinstance(minimum, dict) and 0 < len(minimum) <= 256, "invalid audit_intent minimum_firmware")
        for model, release in minimum.items():
            _require(isinstance(model, str) and FORTISWITCH_MODEL.fullmatch(model) is not None
                     and isinstance(release, dict) and set(release) == {"version", "build"}
                     and isinstance(release["version"], str)
                     and FORTISWITCH_VERSION.fullmatch(release["version"]) is not None
                     and type(release["build"]) is int and 0 < release["build"] <= 999999,
                     "invalid audit_intent minimum_firmware")


def _exos_port(value):
    return isinstance(value, str) and re.fullmatch(PORT, value) is not None


class PolicyAdapter:
    intent_fields = EXOS_INTENT | FABRIC_ENGINE_INTENT | LINUX_INTENT | FORTISWITCH_INTENT

    def __init__(self, platform, facts: PolicyFacts):
        self.platform = platform
        self.facts = facts
        # The roles list their Auditor catalogue keys; the policy names the public Auditor ID (one table).
        self.audit_supported = AUDITOR_RULES.get(platform, platform) in facts.platforms
        fields = policy_fields(facts)
        self.policy_fields = frozenset(fields[platform]) if platform in fields else None
        self.rules = frozenset(facts.rules[platform]) if platform in facts.rules else None
        self.protected_port_error = "invalid protected port list"
        if platform == "fortios":
            self.protected_port_error += "; FortiOS protected_ports requires a nonempty list of unique FortiSwitch SERIAL:portN keys"

    def validate_policy(self, data):
        facts = self.facts
        if self.platform == "ruckus":
            for field in RUCKUS_FLAGS & data.keys():
                _require(type(data[field]) is bool, "Ruckus policy " + field + " must be boolean")
            if "minimum_firmware" in data:
                version = data["minimum_firmware"]
                _require(isinstance(version, str) and facts.ruckus_version.fullmatch(version),
                         "minimum_firmware must have five numeric components")
            if "management_prefixes" in data:
                _intent_list(data["management_prefixes"], _prefix, "management_prefixes")
        if facts.certificate_field in data:
            days = data[facts.certificate_field]
            _require(type(days) is int and 0 <= days <= facts.max_certificate_days,
                     "certificate_expiry_warning_days must be an integer from 0 to %d" % facts.max_certificate_days)

    def valid_protected_port(self, port):
        return valid_protected_port(self.platform, port)

    def valid_policy_port(self, port):
        return _exos_port(port)

    def management_vlan(self, value):
        if self.platform == "exos":
            _require(isinstance(value, str) and re.fullmatch(r"[A-Za-z][A-Za-z0-9_-]{0,31}", value),
                     "invalid management VLAN name")
            return value
        numeric = shared_policy.numeric_management_vlan(value)
        if numeric is not None:
            return numeric
        _require(self.platform == "junos" and isinstance(value, str)
                 and re.fullmatch(r"[A-Za-z][A-Za-z0-9_.-]{0,62}", value)
                 and value.casefold() not in {"all", "none"}, "invalid management VLAN name")
        return vlan_identifier(value)

    def validate_intent(self, intent):
        _platform_intent(intent, self.platform, self.facts.fortiswitch_serial)

    def validate_account_lockout(self):
        _require(self.platform == "exos",
                 "audit_intent account_lockout_required applies to Extreme Switch Engine (EXOS)")

    def validate_port(self, name, settings):
        if self.platform == "fabric_engine":
            _require(re.fullmatch(FABRIC_ENGINE_PORT, name) is not None, "invalid Fabric Engine audit_intent port")
        if "poe_enabled" in settings:
            _require(self.platform == "exos" and _exos_port(name) and type(settings["poe_enabled"]) is bool,
                     "invalid Switch Engine audit_intent poe_enabled")


def validate_policy(data, platform, facts: PolicyFacts):
    return shared_policy.validate_policy(data, PolicyAdapter(platform, facts))


def validate_intent(intent, platform, facts: PolicyFacts):
    return shared_policy.validate_intent(intent, PolicyAdapter(platform, facts))


def load_policy(path, platform, facts: PolicyFacts):
    return shared_policy.load_policy(path, PolicyAdapter(platform, facts))


def load_audit_policy(path, platform, facts: PolicyFacts):
    return shared_policy.load_audit_policy(path, PolicyAdapter(platform, facts))
