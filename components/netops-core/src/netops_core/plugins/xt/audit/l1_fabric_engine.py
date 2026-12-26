"""Auditor's evidence projection over Core's context-aware ACLI parser."""
import ipaddress
import re
from dataclasses import dataclass, field, replace

from .. import verified_builds
from ..identity import tested_builds
from ..identity.fabric_engine_config import Context, parse_config

SECTIONS = frozenset({
    "management", "accounts", "snmp", "ntp", "logging", "ports", "vlan", "mlt",
    "routing", "isis", "i-sid", "vIST",
})
HEADINGS = {
    "BOOT": "management", "SSH": "management", "WEB": "management", "ACCESS-POLICY": "management",
    "CLI": "accounts", "SNMP": "snmp", "NTP": "ntp", "SYSTEM": "logging", "LOG": "logging",
    "VLAN": "vlan", "MLT": "mlt", "MLT INTERFACE": "mlt", "IP": "routing", "VRF": "routing",
    "ISIS": "isis", "ISIS SPBM": "isis", "I-SID": "i-sid", "VIRTUAL IST": "vIST", "VIRTUAL VIST": "vIST",
    "PORT": "ports", "PORT CONFIGURATION - PHASE I": "ports", "PORT CONFIGURATION - PHASE II": "ports",
}
HEADING = re.compile(r"#\s*(?:(.*?)\s+)?CONFIGURATION\b(.*)", re.I)
WRAPPER = re.compile(r"\s*\*{84}\s*")

# Explicit values in the virtual 5520-24T verbose read, absent in its normal read.
# SSH and Auto-sense were configured on that switch and are intentionally excluded.
# The physical 5320-48T-8XE and 4220-12P-4X on 9.3.3.0.GA printed the same six values in their verbose reads.
DEFAULT_BUILDS = frozenset(verified_builds("fabric_engine", tested_builds.FE_VERIFIED))
VM_BUILD, = (pair for pair in DEFAULT_BUILDS if pair == tested_builds.FE_VM)
DEFAULT_HEADINGS = {
    ("boot config", ("flags", "telnetd")): "BOOT",
    ("web-server", ("enable",)): "WEB",
    ("web-server", ("secure-only",)): "WEB",
    ("cli", ("timeout",)): "CLI",
    ("syslog", ("enable",)): "SYSTEM",
    ("ip routing", ()): "IP",
}
VM_DEFAULTS = {
    ("boot config", ("flags", "telnetd")): (False, 0),
    ("web-server", ("enable",)): (False, 0),
    ("web-server", ("secure-only",)): (True, 0),
    ("cli", ("timeout",)): (900, 0),
    ("syslog", ("enable",)): (True, 0),
    ("ip routing", ()): (True, 0),
}
GLOBAL_FAMILIES = {
    "boot": "management", "mgmt": "management", "ssh": "management", "telnet": "management",
    "web-server": "management", "cli": "accounts", "username": "accounts", "snmp-server": "snmp",
    "ntp": "ntp", "syslog": "logging", "logging": "logging", "virtual-ist": "vIST",
    "smlt": "mlt", "smlt-id": "mlt",
}


def _words(entry):
    words = (entry.verb or entry.text).casefold().split()
    return words[1:] if words and words[0] in {"no", "default"} else words


def _family(entry):
    words = _words(entry)
    if not words:
        return None
    family = words[0]
    kind = entry.path[-1].kind if entry.path else ""
    if words[:2] == ["router", "isis"] or family in {"isis", "spbm"} and not kind:
        return "isis"
    if family in GLOBAL_FAMILIES:
        return GLOBAL_FAMILIES[family]
    if words[:2] in (["ip", "route"], ["ipv6", "route"]):
        return "routing"
    if kind == "router":
        return "isis" if entry.path[-1].key == "isis" else "routing"
    if kind in {"gigabitethernet", "port-selector"}:
        return "ports"
    if kind in {"vlan", "mlt", "i-sid"}:
        return kind
    if kind.startswith("management"):
        return "management"
    if kind in {"vrf", "loopback", "route-map"} or family in {"ip", "ipv6"}:
        return "routing"
    if family in {"vlan", "mlt", "i-sid"}:
        return family
    if family == "interface" and len(words) >= 2:
        return {"gigabitethernet": "ports", "mlt": "mlt", "vlan": "vlan", "loopback": "routing"}.get(words[1])
    return None


def _project(entry):
    # Exact context commands absent from the initial Core grammar.
    verb = entry.text.casefold()
    if entry.kind == "unparsed" and entry.path:
        if (entry.path[-1].kind == "mlt" and verb in {"smlt", "no smlt", "default smlt"}
                or entry.path[-1].kind == "management" and verb in {"enable", "no enable"}):
            return replace(entry, kind="command", verb=verb)
    return entry


@dataclass(frozen=True)
class Configuration:
    snapshot: object = field(repr=False)
    sections: dict = field(repr=False)
    observed: frozenset
    complete_headings: frozenset
    incomplete_sections: frozenset
    defaults: dict = field(default_factory=dict, repr=False)
    verified: bool = False
    management_vlans: tuple = ()

    def section(self, name):
        return self.sections.get(name) if name not in self.observed else self.sections.get(name, ())

    def complete(self, name):
        return (self.snapshot.complete and self.verified and name in self.observed
                and name not in self.incomplete_sections)

    def default(self, verb, suffix):
        key = (verb, suffix)
        if self.snapshot.complete and self.verified and DEFAULT_HEADINGS.get(key) in self.complete_headings:
            return self.defaults.get(key, (None, 0))
        return None, 0

    def objects(self, kind):
        return frozenset(entry.path[-1] for entry in self.snapshot.entries
                         if entry.path and entry.path[-1].kind == kind)


def parse(text, *, origin="running", verified=False, defaults=None):
    rows = text.split("\n")
    opened = False
    ended = False
    headings = {}
    heading = None
    for number, line in enumerate(rows, 1):
        command = line.strip().casefold()
        if command in {"config terminal", "configure terminal"}:
            opened = True
        if command == "end":
            ended = True
        if not opened and WRAPPER.fullmatch(line):
            rows[number - 1] = ""
        if opened and not ended and (match := HEADING.fullmatch(line.strip())):
            heading = (match[1] or "").upper()
            if match[2]:
                heading += " CONFIGURATION" + match[2].upper()
        headings[number] = heading
    snapshot = parse_config("\n".join(rows), origin=origin)
    sections = {}
    incomplete = set()
    management_vlans = []
    for raw in snapshot.entries:
        entry = _project(raw)
        if (entry.kind == "context" and entry.verb == "mgmt vlan" and len(entry.arguments) == 1
                and re.fullmatch(r"[0-9]{1,4}", entry.arguments[0])):
            management_vlans.append((int(entry.path[-1].key), entry.line))
        family = _family(entry)
        heading_family = HEADINGS.get(headings[entry.line])
        if entry.kind == "unparsed":
            affected = {family, heading_family} - {None}
            incomplete.update(affected or SECTIONS)
        if family := family or heading_family:
            sections.setdefault(family, []).append(entry)
    observed = frozenset(HEADINGS[name] for name in headings.values() if name in HEADINGS)
    complete_headings = frozenset(name for name in headings.values() if name in HEADINGS
                                  and HEADINGS[name] not in incomplete)
    return Configuration(snapshot, {key: tuple(value) for key, value in sections.items()}, observed,
                         complete_headings, frozenset(incomplete), defaults or {}, verified, tuple(management_vlans))


def commands(tree, section, verb, path=()):
    """Return matching global or exact-context commands in ACLI order."""
    forms = {verb, "no " + verb, "default " + verb}
    return tuple(entry for entry in tree.sections.get(section, ())
                 if entry.kind == "command" and entry.path == path and entry.verb in forms)


def switch(tree, section, verb, *, path=(), suffix=()):
    """Resolve an exact on/off command, or a separately proven default."""
    matches = [entry for entry in commands(tree, section, verb, path)
               if tuple(word.casefold() for word in entry.arguments) == suffix]
    if matches:
        last = matches[-1]
        if not last.verb.startswith("default "):
            return not last.verb.startswith("no "), last.line
    return tree.default(verb, suffix) if not path else (None, 0)


def scalar(tree, section, verb, prefix=(), *, path=()):
    relevant = [entry for entry in commands(tree, section, verb, path)
                if entry.arguments[:len(prefix)] == prefix]
    if relevant and relevant[-1].verb == verb:
        last = relevant[-1]
        value = last.arguments[len(prefix):]
        if len(value) == 1 and re.fullmatch(r"[0-9]{1,9}", value[0]):
            return int(value[0]), last.line
        return None, 0
    return tree.default(verb, prefix) if not path else (None, 0)


def with_defaults(tree, verbose):
    """Add the known values that the verbose configuration of the same device prints, or return None if it is cut.

    That reply repeats "interface vlan" inside the interface, lists ports without an "exit" between them and leaves the
    configuration mode for one command, so the configuration parser refuses it as a whole. Only the commands of
    DEFAULT_HEADINGS are read here, each under its own heading. One that is not printed there stays without a value.
    """
    switches = {" ".join((verb, *suffix)): (verb, suffix) for verb, suffix in DEFAULT_HEADINGS if verb != "cli"}
    opened, heading, settings = False, None, {}
    for line in map(str.strip, verbose.split("\n")):
        command = " ".join(line.casefold().split())
        if command in {"config terminal", "configure terminal"}:
            opened = True
        elif opened and command == "end":
            return replace(tree, defaults=tree.defaults | settings)
        elif match := HEADING.fullmatch(line):
            # "IP CONFIGURATION -  GlobalRouter" is the global section, "IP CONFIGURATION -  VRF" is not.
            heading = (match[1] or "").upper() if match[2].strip(" -").casefold() in {"", "globalrouter"} else None
        elif opened:
            timeout = re.fullmatch(r"cli timeout ([0-9]{1,9})", command)
            key = ("cli", ("timeout",)) if timeout else switches.get(command.removeprefix("no "))
            if key and DEFAULT_HEADINGS[key] == heading:
                # Line 0 keeps this source apart from the line numbers of the normal configuration.
                settings[key] = (int(timeout[1]) if timeout else not command.startswith("no "), 0)
    return None


def selector_covers(selector, port):
    # Exact lists and slot-wide/all are explicit. Unknown range forms are conservative.
    slot = port.split("/")[0]
    return any(value in ("all", port, slot + "/all") or "-" in value
               for value in selector.split(","))


def operational_state(section, answer):
    lines = [line.strip() for line in answer.splitlines() if line.strip()]
    if section == "ntp status":
        if lines.count("NTP Client") != 1:
            return None
        rows = [line for line in lines[lines.index("NTP Client") + 1:]
                if re.match(r"[34]\s+(?:True|False)\s+[0-9]+\b", line)]
        if len(rows) != 1:
            return None
        parts = rows[0].split(maxsplit=3)
        if parts[1] == "False" or len(parts) == 3:
            return "down"
        peer = re.search(r"\s([^\s]+)\s+\(Stratum:\s*[0-9]+\)\s*$", parts[-1])
        if peer:
            try:
                return "up" if not ipaddress.ip_address(peer[1]).is_unspecified else "down"
            except ValueError:
                return None
    elif section == "vIST status":
        table = (
            ["PEER-IP", "VLAN", "ENABLE", "IST"],
            ["ADDRESS", "ID", "IST", "STATUS"],
            ["NEGOTIATED", "MASTER/"],
            ["DIALECT", "IST", "STATE", "SLAVE"],
        )
        fields = [line.split() for line in lines]
        if any(fields.count(header) != 1 for header in table):
            return None
        first, header, footer, tail = (fields.index(row) for row in table)
        if first + 1 != header or tail != footer + 1 or footer <= header + 1:
            return None
        if not (re.fullmatch(r"-{3,}", lines[header + 1])
                and len(lines) > tail + 1 and re.fullmatch(r"-{3,}", lines[tail + 1])):
            return None
        peers, negotiated = fields[header + 2:footer], fields[tail + 2:]
        if not peers and not negotiated:
            return "absent"
        if len(peers) == 1 and len(peers[0]) == 4:
            address, vlan, enabled, state = peers[0]
            try:
                ipaddress.ip_address(address)
            except ValueError:
                return None
            if re.fullmatch(r"[0-9]{1,4}", vlan) and enabled in {"true", "false"} and state in {"up", "down"}:
                if state == "up" and (enabled != "true" or len(negotiated) != 1
                                      or len(negotiated[0]) != 3 or negotiated[0][1].casefold() != "up"):
                    return None
                return state
    return None


def access_policy(answer):
    """Project the ordered SSH rules of a complete IPv4 access-policy table."""
    entries = []
    current = None
    enabled = None
    for line in (row.strip() for row in answer.splitlines()):
        if not line or re.fullmatch(r"[*=-]+", line):
            continue
        if enabled is None and line.startswith("Command Execution Time:"):
            continue
        match = re.fullmatch(r"([A-Za-z][A-Za-z0-9 ]*):\s*(.*)", line)
        if not match:
            return None
        name, value = match.groups()
        if name == "AccessPolicyEnable":
            if enabled is not None or current is not None or value not in {"on", "off"}:
                return None
            enabled = value == "on"
        elif name == "Id" and enabled is not None:
            if not re.fullmatch(r"[1-9][0-9]{0,4}", value) or len(entries) >= 128:
                return None
            current = {}
            entries.append(current)
        elif current is None or name in current:
            return None
        else:
            current[name] = value

    if enabled is False:
        return False, ()
    if enabled is None or not entries:
        return None
    rules = []
    for row in entries:
        status, service = row.get("PolicyEnable"), row.get("Service")
        if status not in {"true", "false"} or service is None:
            return None
        if status == "false" or "ssh" not in service.casefold().split("|"):
            continue
        kind = row.get("NetAddrType", "").casefold()
        if kind == "ipv6":
            continue
        mode, precedence = row.get("Mode"), row.get("Precedence", "")
        if mode not in {"allow", "deny"} or not re.fullmatch(r"[1-9][0-9]{0,2}", precedence):
            return None
        if (row.get("TrustedHostAddr") not in {"0.0.0.0", "N/A"}
                or row.get("TrustedHostUserName", "none") != "none"):
            return None
        if kind == "any":
            network = ipaddress.IPv4Network("0.0.0.0/0")
        elif kind == "ipv4":
            try:
                network = ipaddress.IPv4Network(f"{row.get('NetAddr')}/{row.get('NetMask')}", strict=False)
            except ValueError:
                return None
        else:
            return None
        rules.append((int(precedence), mode, network))
    if len({rule[0] for rule in rules}) != len(rules):
        return None
    return True, tuple(sorted(rules))
