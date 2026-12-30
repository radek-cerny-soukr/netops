"""Ordered, context-aware Fabric Engine running and startup ACLI configuration."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from hashlib import sha256
from typing import Literal

from netops_core import prompt
from netops_core.port_protection import FABRIC_ENGINE_PORT

# Durable record identifiers must be available before Admin loads the write layers.
JOURNAL_KINDS = ("fabric-engine-guarded", "fabric-engine-restart-restore", "fabric-engine-pair")

Origin = Literal["running", "running-verbose", "startup"]
Scope = Literal["full", "module", "excerpt"]
SectionState = Literal["present", "empty", "absent", "unavailable"]

_TOKEN = r'''"(?:[^"\\]|\\.)*"|'(?:[^'\\]|\\.)*'|[^ \t"'\x00-\x1f\x7f]+'''
_TOKENIZER = re.compile(_TOKEN)
_COMMAND = re.compile(r"(?:%s)(?:[ \t]+(?:%s))*" % (_TOKEN, _TOKEN))
_PROMPT = re.compile(prompt.FABRIC_ENGINE_PROMPT)
_ECHO = re.compile(r"(?:show running-config(?: .*|)|more \S+(?: .*|))", re.I)
_HEADING = re.compile(r"^#\s*(.+?\bCONFIGURATION\b.*)$", re.I)
_PAGER = re.compile(r"^--More-- \(q = quit\)|\x08|\x1b|^\s*\d+ out of \d+\b", re.I)
_CONFIG_PRELUDE = re.compile(r"Command Execution Time:.*|[=-]{3,}|"
                             r"(?:Preparing to Display|Displaying) (?:the )?Configuration\.{0,3}", re.I)
_HEADER_RULE = re.compile(r"\*{3,}")
_CLI_ERROR = re.compile(r"^(?:\^$|% ?(?:invalid|incomplete|unknown|ambiguous|unrecognized|permission|access)"
                        r"\b|(?:error|permission denied|access denied|not authorized)\b)", re.I)
# The switch prints the sections "... APPLY CONFIGURATIONS" after the closing "end". Only the redistribution commands
# of a live 9.3.1.0 configuration and of the vendor user guide are known there.
_APPLY = re.compile(r"(?:isis|ip[ \t]+(?:bgp|ospf|rip))[ \t]+apply[ \t]+redistribute[ \t]+"
                    r"(?:bgp|direct|dvr|isis|ospf|rip|static)"
                    r"(?:[ \t]+vrf[ \t]+(?:%s)(?:[ \t]+vrf-src[ \t]+(?:%s))?)?" % (_TOKEN, _TOKEN), re.I)
_PORT = re.compile(FABRIC_ENGINE_PORT)
_PORT_SELECTOR = re.compile(r"(?:all|(?:%s|[0-9]+/all)(?:-%s)?)(?:,(?:%s)(?:-%s)?)*"
                            % (FABRIC_ENGINE_PORT, FABRIC_ENGINE_PORT, FABRIC_ENGINE_PORT, FABRIC_ENGINE_PORT))
_ID = re.compile(r"[0-9]+")
_ROUTER_MODES = frozenset(("bgp", "isis", "ospf", "ospfv3", "rip", "ripng", "vrrp", "bfd"))
_MANAGEMENT_SELECTORS = {
    "clip": re.compile(r"(?:vrf " + _TOKEN + r")?"),
    "oob": re.compile(r""),
    "vlan": re.compile(r"(?:(?:i-sid )?[0-9]+)?"),
}
_ISIS_MODE_COMMANDS = frozenset(("ip-source-address", "is-type", "manual-area", "sys-name", "system-id"))

# Recognized command families. Their operands remain lossless tokens; a consumer
# must validate the exact variant it uses.
# A physical 5320-48T-8XE on 9.3.3.0 also printed access-policy, DNS client, port
# auto-negotiation and IQAgent lines in its normal running configuration; a physical
# 4220-12P-4X on 9.3.3.0 printed SONMP (no autotopology) and untagged-frames-discard on a tagged port.
_COMMANDS = frozenset((
    "access-policy", "auto-negotiate", "auto-sense", "autotopology", "boot config", "c-vid", "c-vlan", "cfm", "cli", "default-vlan-id",
    "description", "duplex", "eapol", "encapsulation", "exit-vrf", "fa", "flex-uni",
    "forwarding", "hostname", "i-sid", "i-sid name", "ip address", "ip arp", "ip bgp",
    "ip default-gateway", "ip dhcp-relay", "ip dhcp-server", "ip dns", "ip domain-name", "ip igmp",
    "ip interface", "ip ospf", "ip ospf apply", "ip pim", "ip rip", "ip route",
    "ip name-server", "ip routing", "ip source-address", "ip vrf", "ip vpn", "ipv6 address", "ipv6 nd",
    "ipv6 ospf", "ipv6 route", "ipv6 routing", "ipvpn", "iqagent", "isis", "lacp", "lldp",
    "logging", "mac-address-table", "maximum-paths", "mgmt dhcp-client", "mgmt enable",
    "mtu", "name", "neighbor", "network", "ntp", "password", "prompt", "qos",
    "redistribute", "route-policy", "router-id", "router bgp",
    "router isis", "router ospf", "router rip", "shutdown", "snmp-server",
    "spanning-tree", "spbm", "speed", "ssh", "syslog", "system", "tagging",
    "telnet", "untagged-frames", "untagged-frames-discard", "username", "virtual-ist", "vrf", "vtep", "web-server",
))
_VLAN_COMMANDS = frozenset(("create", "delete", "name", "members", "mlt", "i-sid", "ports", "type", "enable",
                            "disable", "spanning-tree", "private-vlan"))
_CREDENTIAL_COMMANDS = frozenset((
    ("cli", "password"), ("cli", "username"), ("ntp", "authentication-key"), ("ntp", "key"),
    ("snmp-server", "community"), ("snmp-server", "community-by-index"),
    ("snmp-server", "host"), ("snmp-server", "user"),
))
_AUTHENTICATION_COMMANDS = frozenset((
    "auto-sense", "boot config", "cli", "eapol", "fa", "ip bgp", "ip ospf", "ipv6 ospf",
    "isis", "logging", "neighbor", "snmp-server", "ssh", "system",
))
_CREDENTIAL_OPTIONS = frozenset((
    "auth-key", "auth-password", "authentication-key", "encrypted", "key", "key-string", "md5-key",
    "passphrase", "password", "passwd", "pre-shared-key", "priv-key", "priv-password", "secret",
))


@dataclass(frozen=True)
class Context:
    kind: str
    key: str = ""


Path = tuple[Context, ...]


@dataclass(frozen=True)
class Entry:
    kind: Literal["context", "command", "unparsed"]
    path: Path
    line: int
    origin: Origin
    text: str = field(repr=False)
    verb: str | None = None
    arguments: tuple[str, ...] = field(default=(), repr=False)


@dataclass(frozen=True)
class Section:
    state: SectionState
    entries: tuple[Entry, ...]
    complete: bool


@dataclass(frozen=True)
class Snapshot:
    origin: Origin
    scope: Scope
    entries: tuple[Entry, ...]
    headings: tuple[str, ...]
    issues: tuple[str, ...]
    complete: bool

    @property
    def unparsed(self) -> tuple[Entry, ...]:
        return tuple(entry for entry in self.entries if entry.kind == "unparsed")

    def section(self, path: Path) -> Section:
        """Read a context and its descendants. Absence requires a fully understood full snapshot."""
        entries = tuple(entry for entry in self.entries if entry.path[:len(path)] == path)
        complete = self.complete and not self.unparsed
        if complete and path and path[0].kind == "gigabitethernet":
            # Selector entries stay grouped. An individual port section may
            # omit configuration applied to it through a selector.
            complete = not any(entry.path and entry.path[0].kind == "port-selector" for entry in self.entries)
        if any(entry.kind != "context" or entry.path != path for entry in entries):
            return Section("present", entries, complete)
        if complete and (entries or not path):
            return Section("empty", entries, True)
        if complete and self.scope == "full":
            return Section("absent", (), True)
        return Section("unavailable", entries, False)

    def comparison_key(self) -> tuple[tuple[Path, str, str | None, tuple[str, ...]], ...] | None:
        """Compare full snapshots independently of framing, comments and clear credentials."""
        if not self.complete or self.scope != "full" or self.origin == "running-verbose" or self.unparsed:
            return None
        return tuple((entry.path, entry.kind, entry.verb, _comparison_arguments(entry)) for entry in self.entries)


def _comparison_arguments(entry: Entry) -> tuple[str, ...]:
    arguments = entry.arguments
    if not arguments or entry.verb is None:
        return arguments
    verb = entry.verb.removeprefix("no ").removeprefix("default ")
    lower = tuple(word.casefold() for word in arguments)
    if verb == "password" and lower in (("hash", "sha1"), ("hash", "sha2")):
        return arguments
    if (verb in ("password", "username") or (verb, lower[0]) in _CREDENTIAL_COMMANDS
            or verb in _AUTHENTICATION_COMMANDS and _CREDENTIAL_OPTIONS.intersection(lower)):
        # Preserve drift detection with a deterministic digest of the token sequence.
        encoded = json.dumps(arguments, separators=(",", ":")).encode("ascii")
        return ("sha256:" + sha256(encoded).hexdigest(),)
    return arguments


def _identifier(token):
    if _ID.fullmatch(token):
        return token.lstrip("0") or "0"
    return None


def _context(words, lower):
    """Recognize mode-changing forms separately from global object commands."""
    if len(words) == 3 and lower[0] == "interface":
        kind, operand = lower[1], words[2]
        if kind == "gigabitethernet" and _PORT_SELECTOR.fullmatch(lower[2]):
            return Context("gigabitethernet" if _PORT.fullmatch(operand) else "port-selector", lower[2]), 2
        if kind in ("vlan", "mlt", "loopback") and (key := _identifier(operand)) is not None:
            return Context(kind, key), 2
        if kind == "mgmtethernet" and lower[2] == "mgmt":
            return Context("management-interface", "mgmt"), 2
    if lower[:1] == ("router",):
        if len(words) == 2 and lower[1] in _ROUTER_MODES:
            return Context("router", lower[1]), 2
        if len(words) == 3 and lower[1] == "vrf":
            return Context("vrf", words[2]), 2
        if lower == ("router", "isis", "remote"):
            return Context("router", "isis-remote"), 3
    if lower[:1] == ("i-sid",) and len(words) in (2, 3) and (key := _identifier(words[1])) is not None:
        if len(words) == 2 or lower[2] in ("elan", "elan-transparent"):
            return Context("i-sid", key), 1
    if len(words) == 2:
        if lower[0] == "vlan" and (key := _identifier(words[1])) is not None:
            return Context("vlan", key), 1
    if len(words) >= 2 and lower[0] == "mgmt":
        kind = lower[1]
        syntax = _MANAGEMENT_SELECTORS.get(kind)
        if syntax is not None and syntax.fullmatch(" ".join(lower[2:])):
            if kind == "vlan" and len(words) == 3:
                kind = _identifier(words[2])
            elif kind == "vlan" and len(words) == 4:
                kind = "i-sid " + _identifier(words[3])
            return Context("management", kind), 2
    if len(words) in (3, 4) and lower[:2] == ("logical-intf", "isis"):
        return Context("logical-isis", " ".join(words[2:])), 2
    if len(words) == 4 and lower[0] == "vnid" and lower[2] == "i-sid" and _identifier(words[1]) is not None:
        return Context("vnid", _identifier(words[1])), 1
    if len(words) == 3 and lower[0] == "route-map":
        return Context("route-map", " ".join(words[1:])), 1
    if lower in (("application",), ("ovsdb",)):
        return Context(lower[0]), 1
    return None


def _command(lower, path):
    start = int(lower[0] in ("no", "default"))
    command = lower[start:]
    if not command:
        return None
    if path:
        context = path[-1]
        if context.kind == "management" and (command == ("enable",) or command[0] == "mac-offset"):
            return " ".join(lower[:start + 1]), start + 1
        if context.kind == "router" and context.key == "isis" and command[0] in _ISIS_MODE_COMMANDS:
            return " ".join(lower[:start + 1]), start + 1
    if lower[0] == "no" and len(command) == 2 and command[0] == "mgmt" and command[1] in _MANAGEMENT_SELECTORS:
        return " ".join(lower), len(lower)
    if command == ("smlt",) and path and path[-1].kind == "mlt":
        return " ".join(lower), len(lower)
    if len(command) >= 3 and command[0] == "vlan" and command[1] in _VLAN_COMMANDS:
        return " ".join(lower[:start + 2]), start + 2
    if len(command) >= 2 and command[0] == "mlt" and _identifier(command[1]) is not None:
        return " ".join(lower[:start + 1]), start + 1
    for length in (3, 2, 1):
        if len(command) >= length and " ".join(command[:length]) in _COMMANDS:
            end = start + length
            return " ".join(lower[:end]), end
    return None


def _object_path(path, verb, operands):
    if path or not operands:
        return path
    keyword = verb.removeprefix("no ").removeprefix("default ")
    if keyword == "ip vrf":
        return (Context("vrf", operands[0]),)
    if keyword.startswith("vlan "):
        index = 1 if operands[0].casefold() in ("add", "remove") else 0
        if len(operands) > index and (key := _identifier(operands[index])) is not None:
            return (Context("vlan", key),)
    if keyword in ("mlt", "i-sid name") and (key := _identifier(operands[0])) is not None:
        return (Context("mlt" if keyword == "mlt" else "i-sid", key),)
    return path


def parse_config(text: str | bytes, *, origin: Origin, scope: Scope = "full",
                 transport_complete: bool = True) -> Snapshot:
    """Parse a snapshot or projection. Supply the actual collection scope and transport status."""
    if origin not in ("running", "running-verbose", "startup"):
        raise ValueError("invalid Fabric Engine configuration origin")
    if scope not in ("full", "module", "excerpt"):
        raise ValueError("invalid Fabric Engine configuration scope")
    if isinstance(text, bytes):
        text = text.decode("utf-8", errors="replace")
    if not isinstance(text, str):
        raise TypeError("Fabric Engine configuration must be text or bytes")

    entries = []
    issues = [] if transport_complete else ["incomplete_transport"]
    headings = []
    path: Path = ()
    opened = ended = False
    for number, raw in enumerate(text.split("\n"), 1):
        line = raw.strip(" \t\r")
        if not line:
            continue
        if not opened:
            if (echo_prompt := _PROMPT.match(line)) is not None:
                line = line[echo_prompt.end():]
                if not line or _ECHO.fullmatch(line):
                    continue
            if _ECHO.fullmatch(line) or _CONFIG_PRELUDE.fullmatch(line):
                continue
            if not entries and not ended and _HEADER_RULE.fullmatch(line):
                continue
        if ended and _PROMPT.fullmatch(line):
            continue
        if (heading := _HEADING.fullmatch(line)) is not None:
            headings.append(heading[1])
            continue
        if line.startswith(("#", "!")):
            continue
        lower_line = line.casefold()
        if not ended and lower_line in ("config terminal", "configure terminal") and not path:
            opened = True
            continue
        if not ended and lower_line == "end":
            ended = True
            path = ()
            continue
        if not ended and lower_line == "exit" and path:
            path = path[:-1]
            continue
        if (ended and not _APPLY.fullmatch(line) or _PAGER.search(line) or _CLI_ERROR.search(line)
                or _HEADER_RULE.fullmatch(line) or lower_line == "exit" or (scope == "full" and not opened)):
            issues.append("invalid_framing:%d" % number)
        elif "\ufffd" not in line and _COMMAND.fullmatch(line):
            words = tuple(_TOKENIZER.findall(line))
            lower = tuple(word.casefold() for word in words)
            if entered := _context(words, lower):
                context, length = entered
                # I-SID in a VRF or interface is a binding command, whereas the
                # global form enters a service context.
                if not path or (path[-1].kind in ("vrf", "route-map") and context.kind == "router"):
                    path += (context,)
                    entries.append(Entry("context", path, number, origin, line, " ".join(lower[:length]),
                                         words[length:]))
                    continue
                if context.kind != "i-sid":
                    entries.append(Entry("unparsed", path, number, origin, line))
                    issues.append("unexpected_context:%d" % number)
                    continue
            if recognized := _command(lower, path):
                verb, operand = recognized
                arguments = words[operand:]
                entries.append(Entry("command", _object_path(path, verb, arguments),
                                     number, origin, line, verb, arguments))
                continue
        entries.append(Entry("unparsed", path, number, origin, line))
    if scope == "full" and not opened:
        issues.append("missing_config_header")
    if scope in ("full", "module") and not ended:
        issues.append("missing_config_end")
    if path:
        issues.append("unclosed_context")
    return Snapshot(origin, scope, tuple(entries), tuple(headings), tuple(issues),
                    scope != "excerpt" and not issues)
