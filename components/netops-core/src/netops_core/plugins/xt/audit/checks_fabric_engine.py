"""Fabric Engine configuration and local state checks."""
import ipaddress
import re
from collections import defaultdict
from functools import wraps

from netops_core.port_protection import FABRIC_ENGINE_PORT, vlan_identifier
from netops_core.rules import EVALUATED, NOT_EVALUATED, POLICY_NOT_CONFIGURED

from . import l1_fabric_engine as l1
from .declarations import declarations

# The checks of this module; the Auditor's rule engine takes them through checks() (registry layer
# "audit.checks_fabric_engine").
check, checks = declarations()

PORT = re.compile(FABRIC_ENGINE_PORT)
VLAN = re.compile(r"[0-9]{1,4}")
ISID = re.compile(r"[0-9]{1,8}")
ISIS = (l1.Context("router", "isis"),)
UNKNOWN = "visibility-unproven"
VLAN_KIND = re.compile(r"type (?:(spbm-bvlan)|(port-mstprstp) (?:[0-5]?[0-9]|6[0-3]))"
                       r"(?: color (?:[0-2]?[0-9]|3[0-2]))?", re.I)


def _hit(section, code, entry=None, *, key="global", line=None):
    return {"object_key": key, "section": section, "line": line or (entry.line if entry else 0),
            "evidence": {"code": code}}


def _rule(name, *, applies=None, readback=None, sections=(), policy_field=None):
    def register(assess):
        @wraps(assess)
        def guarded(tree, context):
            if tree.incomplete_sections.intersection(sections):
                return None
            hits = assess(tree, context)
            if hits == [] and not all(tree.complete(section) for section in sections):
                return None
            return hits

        def status(tree, context):
            if policy_field and not (context.management_policy or {}).get(policy_field):
                return NOT_EVALUATED, POLICY_NOT_CONFIGURED
            if not tree.snapshot.complete:
                return NOT_EVALUATED, "truncated"
            if tree.incomplete_sections.intersection(sections):
                return NOT_EVALUATED, "section-incomplete"
            if guarded(tree, context) is not None:
                return EVALUATED, ""
            visibility = context.visibility(readback) if readback else None
            reason = visibility.reason if visibility is not None and visibility.state != "visible" else UNKNOWN
            return NOT_EVALUATED, reason

        @check("fabric_engine_" + name, status=status, audit_context=True, applies=applies,
               offline_scope=lambda _tree: True)
        def findings(tree, context):
            return guarded(tree, context) or ()
        return guarded
    return register


def _state(section, value, bad, code, line=0):
    return None if value is None else [_hit(section, code, line=line)] if value == bad else []


@_rule("telnet", sections=("management",))
def _telnet(tree, context):
    enabled, line = l1.switch(tree, "management", "boot config", suffix=("flags", "telnetd"))
    return _state("management", enabled, True, "telnet-enabled", line)


@_rule("ssh")
def _ssh(tree, context):
    # A successful SSH capture itself proves that the daemon accepted this session.
    if context.live:
        return []
    if "management" in tree.incomplete_sections:
        return None
    enabled, line = l1.switch(tree, "management", "boot config", suffix=("flags", "sshd"))
    if enabled is True and not tree.complete("management"):
        return None
    return _state("management", enabled, False, "ssh-disabled", line)


@_rule("http", sections=("management",))
def _http(tree, context):
    enabled, line = l1.switch(tree, "management", "web-server", suffix=("enable",))
    secure, secure_line = l1.switch(tree, "management", "web-server", suffix=("secure-only",))
    if enabled is False or secure is True:
        return []
    return None if enabled is not True else _state("management", secure, False, "cleartext-http", secure_line or line)


@_rule("idle_timeout", sections=("accounts",))
def _idle_timeout(tree, context):
    timeout, line = l1.scalar(tree, "accounts", "cli", ("timeout",))
    return _state("accounts", None if timeout is None else timeout == 0, True, "no-idle-timeout", line)


@_rule("snmp_legacy", sections=("snmp",))
def _snmp_legacy(tree, context):
    communities = {}
    for entry in l1.commands(tree, "snmp", "snmp-server"):
        if entry.arguments[:1] != ("community",):
            continue
        if len(entry.arguments) < 2:
            return None
        name, *options = entry.arguments[1:]
        if entry.verb == "snmp-server":
            communities[name] = entry
        elif entry.verb == "no snmp-server" and not options:
            communities.pop(name, None)
        else:
            return None
    return [_hit("snmp", "legacy-community-configured", next(iter(communities.values())))] if communities else []


SNMP_HOST = re.compile(
    r"(?P<address>\S+)(?: port (?P<port>[0-9]{1,5}))? "
    r"(?:(?P<legacy>v1|v2c)|v3 (?P<level>noauthnopriv|authnopriv|authpriv)) "
    r'(?P<principal>"(?:[^"\\]|\\.)*"|\S+)'
    r"(?: (?P<inform>inform)(?: timeout [0-9]{1,10})?(?: retries [0-9]{1,3})?(?: mms [0-9]{1,10})?)?"
    r'(?: filter (?:"(?:[^"\\]|\\.)*"|\S+))?', re.I,
)


@_rule("snmp_auth_priv", sections=("snmp",))
def _snmp_auth_priv(tree, context):
    hosts = {}
    for entry in l1.commands(tree, "snmp", "snmp-server"):
        if entry.arguments[:1] != ("host",):
            continue
        target = SNMP_HOST.fullmatch(" ".join(entry.arguments[1:]))
        if target is None or entry.verb == "default snmp-server":
            return None
        address, port, legacy, level, principal, inform = target.groups()
        port = int(port or 162)
        if not 1 <= port <= 65535:
            return None
        security = (legacy or level).casefold()
        key = (address.casefold(), port, security, principal, bool(inform))
        if entry.verb == "no snmp-server":
            hosts.pop(key, None)
        else:
            hosts[key] = entry
    for key, entry in hosts.items():
        if key[2] in {"noauthnopriv", "authnopriv"}:
            return [_hit("snmp", "v3-target-without-auth-privacy", entry)]
    return [] if hosts and all(key[2] == "authpriv" for key in hosts) else None


def _ntp_servers(tree):
    servers = {}
    for entry in l1.commands(tree, "ntp", "ntp"):
        if entry.arguments[:1] != ("server",):
            continue
        if len(entry.arguments) < 2:
            return None
        host, *options = entry.arguments[1:]
        host = host.casefold()
        if entry.verb == "no ntp" and not options:
            servers.pop(host, None)
            continue
        settings = servers.setdefault(host, {})
        while options:
            option = options.pop(0).casefold()
            if option in {"enable", "auth-enable"}:
                value = None if entry.verb == "default ntp" else entry.verb == "ntp"
            elif option == "authentication-key":
                if entry.verb == "ntp":
                    if not options or not re.fullmatch(r"[0-9]{1,5}", options[0]):
                        return None
                    value = int(options.pop(0))
                    if value > 65534:
                        return None
                else:
                    value = 0
            else:
                return None
            settings[option] = (value, entry)
    return servers


@_rule("ntp_source", sections=("ntp",))
def _ntp_source(tree, context):
    servers = _ntp_servers(tree)
    if servers is None:
        return None
    enabled, line = l1.switch(tree, "ntp", "ntp")
    if enabled is False:
        return [_hit("ntp", "ntp-disabled", line=line)]
    states = [settings.get("enable", (None, None))[0] for settings in servers.values()]
    if enabled is True and True in states:
        return []
    if enabled is True and None not in states and tree.complete("ntp"):
        return [_hit("ntp", "no-ntp-server")]
    return None


def _operational(context, section):
    return context.snapshot.auxiliary.get(section) if context.snapshot else None


@_rule("ntp_sync", readback="ntp status", applies=lambda intent: intent.get("ntp_synchronization_required") is True)
def _ntp_sync(tree, context):
    state = _operational(context, "ntp status")
    return _state("ntp status", state, "down", "ntp-not-synchronized")


@_rule("syslog", sections=("logging",))
def _syslog(tree, context):
    enabled, line = l1.switch(tree, "logging", "syslog", suffix=("enable",))
    if enabled is False:
        return [_hit("logging", "syslog-disabled", line=line)]
    hosts = defaultdict(dict)
    for entry in l1.commands(tree, "logging", "syslog"):
        args = entry.arguments
        if len(args) < 2 or args[0] != "host" or args[1] not in tuple(map(str, range(1, 11))):
            continue
        if entry.verb == "no syslog" and len(args) == 2:
            hosts.pop(args[1], None)
        elif len(args) == 3 and args[2] == "enable" and entry.verb != "default syslog":
            hosts[args[1]]["enabled"] = entry.verb == "syslog"
        elif len(args) == 4 and args[2] == "address" and entry.verb == "syslog":
            try:
                hosts[args[1]]["address"] = not ipaddress.ip_address(args[3]).is_unspecified
            except ValueError:
                return None
    if enabled is True and any(host.get("address") and host.get("enabled") for host in hosts.values()):
        return []
    if enabled is True and tree.complete("logging"):
        return [_hit("logging", "no-enabled-syslog-target")]
    return None


def _ports_enabled(tree, names, expected):
    known = tree.objects("gigabitethernet")
    hits = []
    for name in sorted(names):
        port = l1.Context("gigabitethernet", name)
        if port not in known or any(l1.selector_covers(entry.path[-1].key, name)
                                   for entry in tree.sections.get("ports", ())
                                   if entry.path and entry.path[-1].kind == "port-selector"):
            return None
        shutdown, line = l1.switch(tree, "ports", "shutdown", path=(port,))
        if shutdown is None:
            return None
        if shutdown == expected:
            code = "protected-port-disabled" if expected else "unused-port-enabled"
            hits.append(_hit("ports", code, key=name, line=line))
    return hits


@_rule("protected_ports", sections=("ports",), policy_field="protected_ports")
def _protected_ports(tree, context):
    ports = (context.management_policy or {}).get("protected_ports", [])
    return _ports_enabled(tree, ports, True) if ports else None


@_rule("unused_ports", sections=("ports",),
       applies=lambda intent: any(p.get("role") == "unused" for p in intent.get("ports", {}).values()))
def _unused_ports(tree, context):
    return _ports_enabled(tree, [name for name, port in context.intent["ports"].items()
                                 if port.get("role") == "unused"], False)


@_rule("native_vlan", sections=("ports",),
       applies=lambda intent: any("native_vlan" in p for p in intent.get("ports", {}).values()))
def _native_vlan(tree, context):
    hits = []
    for name, policy in sorted(context.intent["ports"].items()):
        if "native_vlan" not in policy:
            continue
        path = (l1.Context("gigabitethernet", name),)
        dynamic, _ = l1.switch(tree, "ports", "auto-sense", path=path, suffix=("enable",))
        if dynamic is not False:
            return None
        value, line = l1.scalar(tree, "ports", "default-vlan-id", path=path)
        if value is None:
            return None
        if value != policy["native_vlan"]:
            hits.append(_hit("ports", "static-pvid-mismatch", key=name, line=line))
    return hits


def _vlan_types(tree):
    vlans = {}
    for entry in tree.sections.get("vlan", ()):
        args = entry.arguments
        if not entry.path or entry.path[-1].kind != "vlan":
            continue
        vid = entry.path[-1].key
        if entry.verb == "vlan create":
            options = args[3:] if args[1:2] == ("name",) else args[1:]
            match = VLAN_KIND.fullmatch(" ".join(options))
            vlans[vid] = (match[1] or match[2]).casefold() if match else None
        elif entry.verb in {"no vlan create", "default vlan create", "vlan delete",
                            "vlan type", "no vlan type", "default vlan type"}:
            vlans.pop(vid, None)
    return vlans


def _vlans(value):
    numbers = set()
    for part in value.split(","):
        start, sep, end = part.partition("-")
        if not VLAN.fullmatch(start) or sep and not VLAN.fullmatch(end):
            return None
        low, high = int(start), int(end or start)
        if not 1 <= low <= high <= 4094:
            return None
        numbers.update(str(vid) for vid in range(low, high + 1))
    return numbers


@_rule("spbm", sections=("isis",))
def _spbm(tree, context):
    assignments = {}
    for entry in l1.commands(tree, "isis", "spbm", ISIS):
        args = entry.arguments
        if not args or not re.fullmatch(r"[1-9][0-9]{0,2}", args[0]):
            return None
        if entry.verb == "no spbm" and (len(args) == 1 or args[1:] == ("b-vid",)):
            assignments.pop(args[0], None)
        elif entry.verb == "spbm" and len(args) >= 2 and args[1] == "b-vid":
            assignments[args[0]] = entry
        elif len(args) >= 2 and args[1] == "b-vid":
            return None
    if not assignments:
        return [] if tree.complete("isis") else None
    enabled, line = l1.switch(tree, "isis", "router isis", suffix=("enable",))
    if enabled is None:
        enabled, line = l1.switch(tree, "isis", "router isis", path=ISIS, suffix=("enable",))
    if enabled is False:
        return [_hit("isis", "isis-disabled-with-static-spbm", line=line)]
    if "vlan" in tree.incomplete_sections:
        return None
    hits = []
    uncertain = not tree.complete("vlan")
    types = _vlan_types(tree)
    for instance, entry in sorted(assignments.items()):
        args = entry.arguments
        supported = len(args) == 3 or len(args) == 5 and args[3] == "primary" and VLAN.fullmatch(args[4])
        vids = _vlans(args[2]) if supported else None
        if vids is None:
            uncertain = True
            continue
        bad_primary = len(args) == 5 and str(int(args[4])) not in vids
        if bad_primary or any(types.get(vid) not in {None, "spbm-bvlan"} for vid in vids):
            hits.append(_hit("isis", "invalid-bvid-primary-or-type", entry, key="instance-" + instance))
        elif any(types.get(vid) is None for vid in vids) or len(args) == 3 and len(vids) > 1:
            # Auto-sense can create B-VLANs dynamically. An absent static VLAN is inconclusive.
            uncertain = True
    return None if uncertain and not hits else hits


@_rule("isid", sections=("i-sid", "vlan", "ports", "mlt", "routing"))
def _isid(tree, context):
    types = _vlan_types(tree)
    hits = []
    unknown_type = False
    for family in ("vlan", "ports", "mlt", "routing", "i-sid"):
        for entry in tree.sections.get(family, ()):
            vid = None
            if entry.kind == "context" and entry.path[-1].kind == "i-sid":
                value = entry.path[-1].key
            elif entry.verb == "vlan i-sid":
                if len(entry.arguments) != 2 or not VLAN.fullmatch(entry.arguments[0]):
                    return None
                vid, value = entry.arguments
                vid = vlan_identifier(vid)
            elif entry.verb == "i-sid" and entry.path and len(entry.arguments) == 1:
                value = entry.arguments[0]
            else:
                continue
            if not ISID.fullmatch(value) or not 1 <= int(value) <= 16777215:
                if not any(item["object_key"] == "invalid-bindings" for item in hits):
                    hits.append(_hit("i-sid", "invalid-isid", entry, key="invalid-bindings"))
            elif vid is not None:
                if types.get(vid) == "spbm-bvlan":
                    hits.append(_hit("i-sid", "service-on-backbone-vlan", entry, key="vlan-" + vid))
                elif types.get(vid) is None:
                    unknown_type = True
    if hits or not unknown_type and tree.complete("i-sid"):
        return hits
    return None


@_rule("vist_smlt", sections=("vIST", "mlt"))
def _vist_smlt(tree, context):
    split = {}
    for entry in tree.sections.get("mlt", ()):
        if entry.verb in {"smlt-id", "no smlt-id", "default smlt-id"}:
            return None
        if entry.verb in {"smlt", "no smlt", "default smlt"}:
            if entry.arguments or not entry.path or entry.path[-1].kind != "mlt":
                return None
            split[entry.path[-1].key] = entry
        elif entry.verb == "no mlt" and len(entry.arguments) == 1 and entry.path:
            split.pop(entry.path[-1].key, None)
        elif entry.verb in {"mlt", "no mlt", "default mlt"} and entry.arguments[1:2] in {("smlt",), ("smlt-id",)}:
            return None
    peers = []
    for entry in tree.sections.get("vIST", ()):
        if entry.kind == "command":
            if entry.path or entry.verb not in {"virtual-ist", "no virtual-ist"} or entry.arguments[:1] != ("peer-ip",):
                return None
            peers.append(entry)
    peer = peers[-1] if peers else None
    if peer and peer.verb == "virtual-ist":
        args = peer.arguments
        if len(args) != 4 or args[2] != "vlan" or not VLAN.fullmatch(args[3]):
            return None
        if "vlan" in tree.incomplete_sections:
            return None
        kind = _vlan_types(tree).get(vlan_identifier(args[3]))
        if kind == "spbm-bvlan":
            return [_hit("vIST", "vist-on-backbone-vlan", peer)]
        return [] if kind is not None and tree.complete("vlan") else None
    state = _operational(context, "vIST status")
    configured_absent = (tree.complete("vIST") and
                         (peer is None or peer.arguments == ("peer-ip",)))
    if state == "absent" or configured_absent:
        for entry in split.values():
            if entry.verb == "smlt":
                return [_hit("vIST", "smlt-without-vist", entry)]
        if "MLT INTERFACE" in tree.complete_headings and all(
            entry.verb == "no smlt" for entry in split.values()
        ):
            return []
    return None


@_rule("vist_status", readback="vIST status", applies=lambda intent: intent.get("vist_required") is True)
def _vist_status(tree, context):
    state = _operational(context, "vIST status")
    return _state("vIST status", None if state is None else state == "up", False, "vist-not-up")


@_rule("login_role", applies=lambda intent: "login_role" in intent)
def _login_role(tree, context):
    identity = _operational(context, "identity")
    if not identity or identity["role"] is None:
        return None
    return [_hit("accounts", "login-role-mismatch")] if identity["role"] != context.intent["login_role"] else []


@_rule("management_vlan", sections=("management",), policy_field="management_vlans")
def _management_vlan(tree, context):
    expected = {vlan_identifier(vid) for vid in (context.management_policy or {}).get("management_vlans", [])}
    if not expected:
        return None
    enabled = set()
    for vid, _ in tree.management_vlans:
        state, _ = l1.switch(tree, "management", "enable", path=(l1.Context("management", str(vid)),))
        if state is True:
            enabled.add(str(vid))
    if not enabled:
        return None
    return [] if enabled <= expected else [_hit("management", "enabled-management-vlan-outside-policy")]


@_rule("routing", sections=("routing",), applies=lambda intent: intent.get("routing_required") is True)
def _routing(tree, context):
    enabled, line = l1.switch(tree, "routing", "ip routing")
    return _state("routing", enabled, False, "global-routing-disabled", line)


@_rule("ntp_auth", sections=("ntp",), applies=lambda intent: intent.get("ntp_auth_required") is True)
def _ntp_auth(tree, context):
    servers = _ntp_servers(tree)
    if not servers:
        return None
    unknown = False
    for settings in servers.values():
        auth, auth_entry = settings.get("auth-enable", (None, None))
        key, key_entry = settings.get("authentication-key", (None, None))
        if auth is False or key == 0:
            return [_hit("ntp", "ntp-authentication-key-disabled", auth_entry if auth is False else key_entry)]
        unknown |= auth is None or key is None
    return None if unknown else []


@_rule("lockout", sections=("accounts",), applies=lambda intent: "minimum_lockout_seconds" in intent)
def _lockout(tree, context):
    identity = _operational(context, "identity") or {}
    role = identity.get("role") or context.intent.get("login_role")
    if role is None:
        return None
    seconds, line = l1.scalar(tree, "accounts", "cli", ("password", "access-level", role, "default-lockout-time"))
    if seconds is None:
        return None
    return _state("accounts", seconds < context.intent["minimum_lockout_seconds"], True,
                  "role-lockout-below-policy", line)


@_rule("mlt_members", sections=("mlt",), applies=lambda intent: bool(intent.get("mlt_members")))
def _mlt_members(tree, context):
    groups = context.intent["mlt_members"]
    actual = {}
    for entry in tree.sections.get("mlt", ()):
        if not entry.path or entry.path[-1].key not in groups or entry.verb not in {"mlt", "no mlt", "default mlt"}:
            continue
        ident = entry.path[-1].key
        args = entry.arguments[1:]
        if not args and entry.verb == "no mlt":
            actual[ident] = (set(), entry)
        elif args[:1] == ("member",):
            if entry.verb == "default mlt" or len(args) != 2 or not all(PORT.fullmatch(port) for port in args[1].split(",")):
                return None
            previous, _ = actual.get(ident, (set(), entry))
            ports = set(args[1].split(","))
            if entry.verb == "mlt":
                actual[ident] = (previous | ports, entry)
            elif ident in actual:
                actual[ident] = (previous - ports, entry)
        elif args and args[0] not in {"enable", "disable", "name", "encapsulation", "vlan"}:
            return None
    if set(groups) - actual.keys():
        return None
    return [_hit("mlt", "static-mlt-members-mismatch", actual[ident][1], key="mlt-" + ident)
            for ident, expected in sorted(groups.items()) if set(expected) != actual[ident][0]]


@_rule("static_routes", sections=("routing",), applies=lambda intent: bool(intent.get("static_routes")))
def _static_routes(tree, context):
    expected = {(route.get("vrf"), route["prefix"], route["next_hop"]) for route in context.intent["static_routes"]}
    found = {}
    for entry in tree.sections.get("routing", ()):
        if entry.verb not in {"ip route", "no ip route", "default ip route"}:
            continue
        if entry.path and entry.path[-1].kind != "vrf":
            return None
        vrf = entry.path[-1].key if entry.path else None
        vrf_targets = {prefix for target_vrf, prefix, _ in expected if target_vrf == vrf}
        if not vrf_targets:
            continue
        tokens = entry.arguments
        offset = 1 if tokens and "/" in tokens[0] else 2
        if len(tokens) < offset:
            return None
        try:
            prefix = str(ipaddress.IPv4Network("/".join(tokens[:offset]), strict=False))
            if prefix not in vrf_targets:
                continue
            if len(tokens) <= offset:
                return None
            hop = str(ipaddress.IPv4Address(tokens[offset]))
        except ValueError:
            return None
        route = (vrf, prefix, hop)
        options = tokens[offset + 1:]
        if route not in expected:
            continue
        if entry.verb == "no ip route" and options in ((), ("enable",)):
            found[route] = (False, entry)
        elif entry.verb == "ip route" and options in (("enable",), ("disable",)):
            found[route] = (options == ("enable",), entry)
        else:
            return None
    if expected - found.keys():
        return None
    disabled = [entry for enabled, entry in found.values() if not enabled]
    return [_hit("routing", "required-static-route-disabled", min(disabled, key=lambda entry: entry.line))] if disabled else []


@_rule("ssh_sources", readback="access policy", applies=lambda intent: bool(intent.get("management_prefixes")))
def _ssh_sources(tree, context):
    access = _operational(context, "access policy")
    if access is None:
        return None
    enabled, rules = access
    if not enabled:
        return [_hit("access policy", "ssh-access-policy-disabled")]

    allowed = [ipaddress.ip_network(prefix) for prefix in context.intent["management_prefixes"]]
    if any(network.version != 4 for network in allowed):
        return None
    allowed = tuple(ipaddress.collapse_addresses(allowed))
    unmatched = [ipaddress.IPv4Network("0.0.0.0/0")]
    for _, mode, network in rules:
        remainder = []
        for candidate in unmatched:
            if not candidate.overlaps(network):
                remainder.append(candidate)
                continue
            match = candidate if candidate.subnet_of(network) else network
            if mode == "allow" and not any(match.subnet_of(prefix) for prefix in allowed):
                return [_hit("access policy", "ssh-allowed-outside-source-policy")]
            if candidate != match:
                remainder.extend(candidate.address_exclude(match))
        unmatched = remainder
    return None if unmatched else []
