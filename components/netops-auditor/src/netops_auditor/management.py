from __future__ import annotations

from bisect import bisect_left, bisect_right

import fnmatch
import ipaddress
import re

from netops_core.config import policy as shared_policy
from netops_core.config.policy import (
    MAX_POLICY_BYTES, SYSLOG_LEVELS, PolicyError, _intent_list, _names, _prefix, _require, policy_digest,
)
from netops_core.port_protection import EXOS_PORT as PORT, FABRIC_ENGINE_PORT, valid_protected_port
from netops_core.port_protection import vlan_identifier

from .engine import EVALUATED, NOT_EVALUATED, POLICY_NOT_CONFIGURED, CheckError, check
from .l1_ruckus import VERSION as RUCKUS_VERSION
from .platforms import PLATFORMS
from .plugin_host import capability, converting

FORTISWITCH_SERIAL = capability("serial", "fortiswitch")
checks_fortiadc = capability("checks_fortiadc", "fortiadc")
CERTIFICATE_WARNING_FIELD = checks_fortiadc.CERTIFICATE_WARNING_FIELD
MAX_CERTIFICATE_WARNING_DAYS = checks_fortiadc.MAX_CERTIFICATE_WARNING_DAYS


def _fortios_checks():
    engine = capability("rule_engine", "fortios")
    prefix = "fortios.management."
    return {rule.id.removeprefix(prefix): engine.checks[rule.check] for rule in engine.load_catalog("fortios")
            if rule.id.startswith(prefix)}


_FORTIOS = _fortios_checks()
RULES = {
    "fortios": tuple(_FORTIOS),
    "exos": ("vlan-empty", "vlan-policy", "port-policy", "port-native", "port-description"),
}
PORT_PROTECTION_PLATFORMS = frozenset({"eos", "junos", "ios", "iosxe", "nxos"})
PORT_PROTECTION_FIELDS = {"protected_ports", "management_vlans"}
RUCKUS_FLAGS = {"allow_open_guest", "ntp_required", "syslog_required", "snmp_v3_required",
                "wpa3_required", "pmf_required"}
POLICY_FIELDS = {
    "fortios": {"address_networks", "dhcp_networks", "protected_groups", "protected_ports"},
    "exos": {"vlan_tags", "port_vlans", "protected_ports", "management_vlans", "description_glob"},
    "fortiadc": {CERTIFICATE_WARNING_FIELD},
    "fabric-engine": PORT_PROTECTION_FIELDS,
    "ruckus": RUCKUS_FLAGS | {"minimum_firmware", "management_prefixes"},
    **dict.fromkeys(PORT_PROTECTION_PLATFORMS, PORT_PROTECTION_FIELDS),
}
POLICY_FIELD = {"address-policy": "address_networks", "vlan-policy": "vlan_tags",
                "port-policy": "port_vlans", "port-description": "description_glob"}
RESERVED_VLANS = {"default": "1", "mgmt": None}
ALL_PORTS = "all"
MEMBERSHIP_LIST = "membership-list"
MEMBERSHIP_FORM = "membership-form"
DESCRIPTION_LIST = "description-list"
UNRESOLVED = {
    MEMBERSHIP_LIST: ("unresolved-port-list", "unsupported port list"),
    MEMBERSHIP_FORM: ("unsupported-membership-form", "unsupported VLAN membership form"),
    DESCRIPTION_LIST: ("unresolved-port-list", "unsupported port list"),
}
EXOS_NEEDS = {
    "port-policy": (MEMBERSHIP_LIST, MEMBERSHIP_FORM),
    "port-native": (MEMBERSHIP_LIST, MEMBERSHIP_FORM),
    "port-description": (DESCRIPTION_LIST,),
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


def _platform_intent(intent, platform):
    _require(platform == "exos" or not EXOS_INTENT & intent.keys(), "Switch Engine audit_intent fields require the Extreme Switch Engine (EXOS) platform")
    _require(platform == "fabric-engine" or not FABRIC_ENGINE_INTENT & intent.keys(),
             "Fabric Engine audit_intent fields require Fabric Engine")
    _require(platform == "linux" or not LINUX_INTENT & intent.keys(), "Linux audit_intent fields require Linux")
    _require(platform == "fortiswitch" or not FORTISWITCH_INTENT & intent.keys(),
             "FortiSwitch audit_intent fields require FortiSwitch")
    _validate_linux(intent)
    _validate_fortiswitch(intent)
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


def _fortiswitch_port(value):
    """A port of one switch, `SERIAL:portN`."""
    if not isinstance(value, str):
        return False
    serial, _colon, port = value.partition(":")
    return FORTISWITCH_SERIAL.fullmatch(serial) is not None and FORTISWITCH_PORT.fullmatch(port) is not None


def _validate_fortiswitch(intent):
    for field in FORTISWITCH_FLAGS & intent.keys():
        _require(type(intent[field]) is bool, "audit_intent " + field + " must be boolean")
    for field in ("unused_ports", "voice_ports"):
        if field in intent:
            _intent_list(intent[field], _fortiswitch_port, field)
    if "fortiswitch_uplink_ports" in intent:
        # Per switch: the uplink/ISL ports, and whether the list is complete (only then are the other
        # ports of that switch access ports).
        switches = intent["fortiswitch_uplink_ports"]
        _require(isinstance(switches, dict) and len(switches) <= 4096, "invalid audit_intent fortiswitch_uplink_ports")
        for serial, declared in switches.items():
            _require(isinstance(serial, str) and FORTISWITCH_SERIAL.fullmatch(serial) is not None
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


class _PolicyAdapter:
    intent_fields = EXOS_INTENT | FABRIC_ENGINE_INTENT | LINUX_INTENT | FORTISWITCH_INTENT

    def __init__(self, platform):
        self.platform = platform
        self.audit_supported = platform in PLATFORMS
        self.policy_fields = frozenset(POLICY_FIELDS[platform]) if platform in POLICY_FIELDS else None
        self.rules = frozenset(RULES[platform]) if platform in RULES else None
        self.protected_port_error = "invalid protected port list"
        if platform == "fortios":
            self.protected_port_error += "; FortiOS protected_ports requires a nonempty list of unique FortiSwitch SERIAL:portN keys"

    def validate_policy(self, data):
        if self.platform == "ruckus":
            for field in RUCKUS_FLAGS & data.keys():
                _require(type(data[field]) is bool, "Ruckus policy " + field + " must be boolean")
            if "minimum_firmware" in data:
                version = data["minimum_firmware"]
                _require(isinstance(version, str) and RUCKUS_VERSION.fullmatch(version),
                         "minimum_firmware must have five numeric components")
            if "management_prefixes" in data:
                _intent_list(data["management_prefixes"], _prefix, "management_prefixes")
        if CERTIFICATE_WARNING_FIELD in data:
            days = data[CERTIFICATE_WARNING_FIELD]
            _require(type(days) is int and 0 <= days <= MAX_CERTIFICATE_WARNING_DAYS,
                     "certificate_expiry_warning_days must be an integer from 0 to %d" % MAX_CERTIFICATE_WARNING_DAYS)

    def valid_protected_port(self, port):
        key = "fabric_engine" if self.platform == "fabric-engine" else self.platform
        return valid_protected_port(key, port)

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
        _platform_intent(intent, self.platform)

    def validate_account_lockout(self):
        _require(self.platform == "exos",
                 "audit_intent account_lockout_required applies to Extreme Switch Engine (EXOS)")

    def validate_port(self, name, settings):
        if self.platform == "fabric-engine":
            _require(re.fullmatch(FABRIC_ENGINE_PORT, name) is not None, "invalid Fabric Engine audit_intent port")
        if "poe_enabled" in settings:
            _require(self.platform == "exos" and _exos_port(name) and type(settings["poe_enabled"]) is bool,
                     "invalid Switch Engine audit_intent poe_enabled")


def validate_policy(data, platform):
    return shared_policy.validate_policy(data, _PolicyAdapter(platform))


def validate_intent(intent, platform):
    return shared_policy.validate_intent(intent, _PolicyAdapter(platform))


def load_policy(path, platform):
    return shared_policy.load_policy(path, _PolicyAdapter(platform))


def load_audit_policy(path, platform):
    return shared_policy.load_audit_policy(path, _PolicyAdapter(platform))


def _port_order(port):
    slot, _, number = port.rpartition(":")
    return int(slot) if slot else 0, int(number)


def _slot_range(match, inventory, ordered=None):
    if not inventory or match[1] is None or match[3] is None:
        raise PolicyError("unsupported port list")
    first, last = "%s:%s" % (match[1], match[2]), "%s:%s" % (match[3], match[4])
    if first not in inventory or last not in inventory or _port_order(first) > _port_order(last):
        raise PolicyError("port range outside the port inventory")
    if ordered is None:
        ordered = []
    if not ordered:
        ordered.extend(sorted((_port_order(port), port) for port in inventory))
    start = bisect_left(ordered, _port_order(first), key=lambda item: item[0])
    end = bisect_right(ordered, _port_order(last), key=lambda item: item[0])
    return {port for _order, port in ordered[start:end]}


def ports(value, inventory=None):
    return _ports(value, inventory, [])


def _ports(value, inventory, ordered):
    result = set()
    for item in value.split(","):
        if re.fullmatch(PORT, item):
            result.add(item)
            continue
        if item == ALL_PORTS and inventory:
            result.update(inventory)
            continue
        match = re.fullmatch(r"(?:([0-9]+):)?([0-9]+)-(?:([0-9]+):)?([0-9]+)", item)
        if not match:
            raise PolicyError("unsupported port list")
        if match[3] not in (None, match[1]):
            result.update(_slot_range(match, inventory, ordered))
            continue
        start, end = int(match[2]), int(match[4])
        if not 1 <= start <= end <= 4096:
            raise PolicyError("invalid port range")
        result.update(("%s:" % match[1] if match[1] else "") + str(n) for n in range(start, end + 1))
    if len(result) > 4096:
        raise PolicyError("port list is too large")
    return result


def port_inventory(tree):
    found = set()
    for command in tree.active:
        t = command.tokens
        if len(t) == 6 and t[0] == "configure" and t[1].casefold() == "vr" and t[3] in ("add", "delete") \
                and t[4] == "ports":
            try:
                found |= ports(t[5])
            except PolicyError:
                return None
    return frozenset(found) or None


def _exos_view(tree, inventory=None, strict=False):
    vlans, descriptions, members, populated, unresolved = {}, {}, {}, set(), set()
    ordered = []

    def expand(value, kind):
        try:
            return _ports(value, inventory, ordered)
        except PolicyError:
            if strict:
                raise
            unresolved.add(kind)
            return set()

    for command in tree.active:
        t = command.tokens
        if t[:2] == ("create", "vlan") and len(t) >= 3:
            vlans.setdefault(t[2], {})
            if len(t) == 5 and t[3] == "tag":
                vlans[t[2]]["tag"] = t[4]
        elif t[:2] == ("configure", "vlan") and len(t) >= 5:
            name = t[2]
            vlans.setdefault(name, {})
            if t[3] == "tag" and len(t) == 5:
                vlans[name]["tag"] = t[4]
            elif t[3:5] == ("add", "ports"):
                populated.add(name)
                if len(t) == 7 and t[6] in ("tagged", "untagged"):
                    for port in expand(t[5], MEMBERSHIP_LIST):
                        members.setdefault(port, {"tagged": set(), "untagged": set()})[t[6]].add(name)
                elif strict:
                    raise PolicyError(UNRESOLVED[MEMBERSHIP_FORM][1])
                else:
                    unresolved.add(MEMBERSHIP_FORM)
        elif t[:2] == ("configure", "ports") and len(t) == 5 and t[3] == "display-string":
            for port in expand(t[2], DESCRIPTION_LIST):
                descriptions[port] = t[4]
    if strict and tree.unterminated_upm:
        raise PolicyError("unterminated UPM profile")
    return vlans, members, descriptions, populated, unresolved


def exos_model(tree, inventory=None):
    vlans, members, descriptions, _populated, _unresolved = _exos_view(tree, inventory, strict=True)
    return vlans, members, descriptions


def _exos_content(tree) -> bool:
    return any(
        command.tokens[:2] in (("create", "vlan"), ("configure", "vlan"))
        or (command.tokens[:2] == ("configure", "ports") and "display-string" in command.tokens)
        for command in tree.active
    )


def _hit(key, section, line, code, count=1):
    return {"object_key": key, "section": section, "line": line or 0,
            "evidence": {"code": code, "count": count}}


def _lag_masters(tree, inventory):
    """Master port of every port of a link aggregation (the switch prints the VLANs of a group on its master)."""
    masters = {}
    for command in tree.active:
        t = command.tokens
        if t[:2] == ("enable", "sharing") and len(t) >= 5 and t[3] in ("grouping", "group"):
            try:
                group = _ports(t[4], inventory, [])
            except PolicyError:
                # an unreadable group leaves its members without the master's VLANs (they are reported)
                continue
            for port in group | {t[2]}:
                masters[port] = t[2]
    return masters


def _exos(name, tree, policy):
    if tree.unterminated_upm:
        raise PolicyError("unterminated UPM profile")
    inventory = port_inventory(tree)
    vlans, members, descriptions, populated, unresolved = _exos_view(tree, inventory)
    for kind in EXOS_NEEDS.get(name, ()):
        if kind in unresolved:
            raise PolicyError(UNRESOLVED[kind][1])
    if name == "vlan-empty":
        for vlan in sorted(vlan for vlan in set(vlans) - populated if vlan.casefold() not in RESERVED_VLANS):
            yield _hit("vlan/" + vlan, "vlan", 0, "no-visible-ports")
    elif name == "vlan-policy":
        ranges = policy.get("vlan_tags", [])
        for vlan, attrs in vlans.items():
            tag = attrs.get("tag", RESERVED_VLANS.get(vlan.casefold(), ""))
            if tag is None:
                continue
            if ranges and (not (tag.isascii() and tag.isdigit()) or
                           not any(lo <= int(tag) <= hi for lo, hi in ranges)):
                yield _hit("vlan/" + vlan, "vlan", 0, "tag-outside-policy")
    elif name == "port-policy":
        for port, modes in members.items():
            allowed = policy.get("port_vlans", {}).get(port)
            if allowed is None:
                continue
            for mode, names in modes.items():
                for vlan in sorted(names - set(allowed[mode])):
                    yield _hit("ports/" + port + "/" + mode + "/" + vlan, "vlan", 0,
                               "membership-outside-policy")
    elif name == "port-native":
        masters = _lag_masters(tree, inventory)
        for port in sorted(set(members) | set(policy.get("port_vlans", {}))):
            native = members.get(port, {}).get("untagged", set())
            allowed = policy.get("port_vlans", {}).get(port)
            # an empty untagged allowlist declares a tagged-only trunk: the port has no native VLAN
            expected = 0 if allowed is not None and not allowed["untagged"] else 1
            if len(native) > 1 or (allowed is not None and len(native) != expected):
                yield _hit("ports/" + port, "vlan", 0, "native-vlan-count", len(native))
            elif expected == 0 and not members.get(masters.get(port, port), {}).get("tagged"):
                # a declared trunk carries at least one tagged VLAN; a port without any VLAN is no trunk (a member of
                # a link aggregation carries the VLANs of its master)
                yield _hit("ports/" + port, "vlan", 0, "trunk-without-tagged-vlan", 0)
    elif name == "port-description":
        pattern = policy.get("description_glob")
        if pattern:
            for port, description in descriptions.items():
                if not fnmatch.fnmatchcase(description, pattern):
                    yield _hit("ports/" + port, "ports", 0, "description-policy")


def hits(platform, name, tree, policy=None):
    policy = policy or {}
    if platform == "fortios":
        with converting(default=CheckError):
            yield from _FORTIOS[name].function(tree, policy)
    else:
        yield from _exos(name, tree, policy)


def _exos_status(name, tree, policy) -> tuple:
    if tree.unterminated_upm:
        return NOT_EVALUATED, "unterminated-upm-profile"
    if POLICY_FIELD.get(name) and POLICY_FIELD[name] not in policy:
        return NOT_EVALUATED, POLICY_NOT_CONFIGURED
    if not _exos_content(tree):
        return NOT_EVALUATED, "no-vlan-content"
    unresolved = _exos_view(tree, port_inventory(tree))[4]
    for kind in EXOS_NEEDS.get(name, ()):
        if kind in unresolved:
            return NOT_EVALUATED, UNRESOLVED[kind][0]
    return EVALUATED, ""


def rule_status(platform, name, tree, policy=None) -> tuple:
    if platform == "fortios":
        with converting(default=CheckError):
            return _FORTIOS[name].status(tree, policy or {})
    return _exos_status(name, tree, policy or {})


def coverage(platform, tree, policy=None):
    result = {}
    for name in RULES[platform]:
        state, reason = rule_status(platform, name, tree, policy)
        if state == EVALUATED:
            result[name] = "evaluated"
        elif reason == POLICY_NOT_CONFIGURED:
            result[name] = "not-configured"
        else:
            result[name] = "not-evaluated"
    return result


def _register(platform, name):
    def evaluate(tree, policy=None):
        yield from hits(platform, name, tree, policy)

    def status(tree, policy=None):
        return rule_status(platform, name, tree, policy)
    evaluate.__name__ = "management_" + platform + "_" + name.replace("-", "_")
    check(evaluate.__name__, contextual=True, status=status)(evaluate)
    globals()[evaluate.__name__] = evaluate


for _name in RULES["exos"]:
    _register("exos", _name)
