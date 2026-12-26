from __future__ import annotations

import hashlib
import ipaddress
import json
import re
from contextlib import contextmanager
from contextvars import ContextVar
from hmac import digest as keyed_digest
from dataclasses import dataclass, replace

from netops_core import profile_request
from netops_core.api import (
    ACTION_UNSUPPORTED, ANSWER_UNREADABLE, ATTRIBUTE_UNSUPPORTED, DEVICE_STATE_CHANGED, OBJECT_EXISTS,
    OBJECT_MISSING, OUTSIDE_PROFILE, Rejected, SNAPSHOT_FIRMWARE_MISMATCH, SNAPSHOT_INCOMPLETE,
    SNAPSHOT_SCOPE_UNSUPPORTED, SNAPSHOT_UNREADABLE, SnapshotRejected, StateUnreadable, VALUE_INVALID,
)
from netops_core.host import AdminProfiles, AdminRequests
from netops_core.plan_state import SAFEGUARD_PREFIX
from netops_core.profiles import LIST_TYPES

from ..identity import fortios as l1_fortios
from ..identity.fortios import CONFIG_HEADER as HEADER
from . import fortios_tab_wifi, fortios_tables, fortios_write_scope

NAT_TABLES = ("firewall vip", "firewall ippool")
FORTIOS_GROUP_MEMBER = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9_. -]{0,77}[A-Za-z0-9_.-])?")
FORTIOS_POLICY_LIST_FIELDS = frozenset((
    "srcintf", "dstintf", "srcaddr", "dstaddr", "srcaddr6", "dstaddr6", "service", "poolname", "groups", "users",
    "internet-service-name", "internet-service-group", "internet-service-custom", "internet-service-custom-group",
))
FORTIOS_PORT_VLAN_LISTS = frozenset(("allowed-vlans", "untagged-vlans"))
FORTIOS_VLAN_NAME = re.compile(r"[A-Za-z0-9_.-](?:[A-Za-z0-9_. -]{0,13}[A-Za-z0-9_.-])?")

VIP_TABLE, POOL_TABLE = NAT_TABLES
VIP_GROUP_TABLE = "firewall vipgrp"
ISDB_TABLE = "firewall internet-service-name"

MANAGED_SWITCH = "switch-controller managed-switch"
SWITCH_PORT = MANAGED_SWITCH + "/ports"
SWITCH_BOUNCE = "port-bounce"
SWITCH_POE_CYCLE = "poe-cycle"
SWITCH_PORT_TABLES = (SWITCH_PORT, SWITCH_BOUNCE, SWITCH_POE_CYCLE)
WTP_SERIAL = re.compile(r"[A-Z0-9]{12,17}")
SWITCH_BASE_FIELDS = frozenset(("description", "status"))
SWITCH_CYCLE_FIELDS = SWITCH_BASE_FIELDS | {"poe-status"}
SWITCH_VLAN_FIELDS = FORTIOS_PORT_VLAN_LISTS | {"vlan", "allowed-vlans-all"}
SWITCH_PORT_FIELDS = SWITCH_BASE_FIELDS | SWITCH_VLAN_FIELDS | {"poe-status"}
SWITCH_PORT_STATE_SCHEMA = "fortios-managed-port/2"
# The rest digest of a FortiSwitch one-shot action (port bounce, PoE cycle) since NetOps 1.0.20 (plan field
# rest_scope): only the top-level sections the action and its port check decide on. The managed switch (the port, the
# other ports and their LAG, the FortiLink peer) and the switch-controller settings of FortiLink, LLDP and spanning
# tree; the interfaces and zones (FortiLink and its VLANs, management access and addresses, hardware and software
# switches); the management path (every router section, SD-WAN, the HA management interface and the IPsec tunnels);
# the administrator and the profile of the write account. Firewall addresses and groups, user quarantine and
# switch-controller quarantine (an automation stitch or IoC quarantine changes them every few minutes), policies and
# automation stay outside. The port check itself reads the live state again before the write.
ONESHOT_REST_SCOPE = "fortios-oneshot/1"
ONESHOT_SECTIONS = frozenset((
    MANAGED_SWITCH, "switch-controller fortilink-settings", "switch-controller global",
    "switch-controller lldp-profile", "switch-controller lldp-settings", "switch-controller stp-settings",
    "switch-controller stp-instance", "system interface", "system zone", "system virtual-switch",
    "system switch-interface", "system sdwan", "system ha", "vpn ipsec phase1-interface", "system admin",
    "system accprofile"))
ONESHOT_SECTION_PREFIXES = ("router ",)


def oneshot_section(name: str) -> bool:
    """Whether a top-level section is part of the rest digest of a FortiSwitch one-shot action (ONESHOT_SECTIONS)."""
    return name in ONESHOT_SECTIONS or name.startswith(ONESHOT_SECTION_PREFIXES)
SWITCH_OPTIONS = {"status": ("up", "down"), "poe-status": ("enable", "disable"),
                  "allowed-vlans-all": ("enable", "disable")}
MULTI_VDOM_SECTIONS = ("vdom", "global")
SESSION_TABLE = "sessions"
SESSION_FIRMWARE = (("FortiGate-60F", "7.6.8 build3744"),)
SESSION_FILTER = "diagnose sys session filter"
SESSION_LIST = "diagnose sys session list"
SESSION_CLEAR = "diagnose sys session clear"
SESSION_CHECKSUM = "diagnose sys ha checksum show"
SESSION_STATE_MASK = "80000100"  # EXPECT and local sessions must stay out of the device's filter.
SESSION_SELECTORS = {"src": "source ip", "dst": "dest ip", "sport": "source port",
                     "dport": "dest port", "proto": "proto"}
SESSION_FILTER_FIELDS = frozenset((*SESSION_SELECTORS.values(), "vd", "sintf", "dintf", "proto-state",
                                  "NAT'd source ip", "NAT'd source port", "policy id", "expire", "duration",
                                  "state1", "state2"))
SESSION_TUPLE = re.compile(r"(?m)^hook=(pre|post) dir=org act=(?:noop|snat|dnat) "
                           r"([0-9.]+):([0-9]+)->([0-9.]+):([0-9]+)\([0-9.]+:[0-9]+\)[ \t]*$")
CONTROL = re.compile(r"[\x00-\x1f\x7f]")
NOT_FOUND = "entry is not found in table"
# tables that live one level down in another table, keyed "<parent key>:<child id>". The parent key of a
# DHCP server is its numeric id, that of a DNS zone its name. A request may also name the child by what the operator
# knows (resolve_nested_key): "<interface>@<mac>" for a DHCP reservation, "<zone>@<hostname>" for a DNS entry.
DHCP_TABLE = "system dhcp server/reserved-address"
DNS_TABLE = "system dns-database/dns-entry"
NESTED = {DHCP_TABLE: ("system dhcp server", "reserved-address"), DNS_TABLE: ("system dns-database", "dns-entry")}
ORIGINAL_NESTED = tuple(NESTED)
# the DHCP address range below its server, keyed "<server id>:<range id>" like a reservation (the profile and
# its hooks come from the registry, fortios_tables)
IP_RANGE_TABLE = "system dhcp server/ip-range"
NESTED[IP_RANGE_TABLE] = ("system dhcp server", "ip-range")
# the entries of a URL filter table, keyed "<table id>:<entry id>" (1.0.16, fortios_tab_webfilter)
URL_ENTRIES_TABLE = "webfilter urlfilter/entries"
NESTED[URL_ENTRIES_TABLE] = ("webfilter urlfilter", "entries")
MAC_TEXT = re.compile(r"[0-9A-Fa-f]{2}(?::[0-9A-Fa-f]{2}){5}")


def split_nested(table: str, key: str) -> tuple:
    parent, _, child = key.rpartition(":")
    return parent, child


UNNAMED_PARTS = ("password", "passwd", "passphrase", "pwd", "secret", "psk", "key", "community", "token",
                 "comment", "description")
UNNAMED_ATTRIBUTES = {("system snmp community",): ("name",)}


def _session_ip(value):
    address = ipaddress.IPv4Address(value)
    if address.is_unspecified or address.is_multicast or address.is_loopback or int(address) == 0xffffffff:
        raise ValueError("expected a unicast host")
    return str(address)


@dataclass(frozen=True)
class SessionTarget:
    key: str
    operands: dict

    def commands(self, firmware):
        # The FortiOS 7.x session filter takes range endpoints; 8.x accepts a single value.
        repeat = int(firmware.split(".", 1)[0]) < 8
        return [
            SESSION_FILTER + " vd 0",
            SESSION_FILTER + " session-state1 00000000 " + SESSION_STATE_MASK,
            *(f"{SESSION_FILTER} {name} {value}" + (f" {value}" if repeat else "")
              for name, value in self.operands.items()),
        ]


def clear_target(key, changes):
    """Use src:IPv4 or dst:IPv4 and optional src/dst, sport, dport and proto in changes."""
    field, _, address = key.partition(":")
    try:
        if (field not in ("src", "dst") or field in changes
                or changes.keys() - SESSION_SELECTORS.keys()):
            raise ValueError
        operands = {field: _session_ip(address)}
        for name, value in changes.items():
            if name in ("src", "dst"):
                if not isinstance(value, str):
                    raise ValueError
                operands[name] = _session_ip(value)
            elif type(value) is int and 1 <= value <= (255 if name == "proto" else 65535):
                operands[name] = value
            else:
                raise ValueError
        if {"sport", "dport"} & operands.keys() and operands.get("proto") not in (6, 17):
            raise ValueError
    except ValueError:
        raise Rejected(["a session clear needs src:IPv4 or dst:IPv4, optional opposite IPv4, and TCP or UDP"
                        " (proto 6 or 17) when selecting ports"], reason_codes=["clear_invalid_target"]) from None
    return SessionTarget(key, {name: operands[name] for name in SESSION_SELECTORS if name in operands})


def clear_filter_matches(text, target=None):
    lines = text.strip().splitlines()
    if not lines or lines[0] != "session filter:":
        return False
    fields = {}
    for line in lines[1:]:
        name, colon, value = line.strip().partition(":")
        if not colon or name in fields:
            return False
        fields[name] = value.strip()
    if not SESSION_FILTER_FIELDS <= fields.keys():
        return False
    if target is not None:
        if (fields.pop("vd") != "0"
                or not re.fullmatch(r"\(0{1,8} mask:80000100\)", fields.pop("state1"))):
            return False
        for name, value in target.operands.items():
            value = str(value)
            if fields.pop(SESSION_SELECTORS[name]) not in (value, f"{value}-{value}"):
                return False
    return all(value == "any" for value in fields.values())


def clear_observation(target, text):
    """Read only stable identifiers and the original tuple from a complete, scoped session listing."""
    def unreadable():
        return Rejected(["the FortiOS session listing is incomplete or unrecognised"],
                        reason_codes=["clear_readback_unreadable"])

    lines = text.strip().splitlines()
    total = re.fullmatch(r"total session:? ([0-9]{1,8})[ \t]*", lines[-1]) if lines else None
    if total is None:
        raise unreadable()
    prefix, *blocks = re.split(r"(?m)^(?=session info:)", "\n".join(lines[:-1]))
    if prefix.strip() or len(blocks) != int(total[1]):
        raise unreadable()
    entries = {}
    for block in blocks:
        serial = re.findall(r"(?m)^serial=([0-9a-fA-F]{8})(?= )", block)
        protocol = re.match(r"session info: (?:[^\n]+ )?proto=([0-9]{1,3}) ", block)
        state = re.findall(r"(?m)^state=([^\n]*)", block)
        policy = re.findall(r"(?m)^misc=[^\n]*\bpolicy_id=([0-9]+) [^\n]*\bvd=([0-9]+)(?=\s|$)", block)
        paths = re.findall(
            r"(?m)^orgin->sink: org pre->post, reply pre->post dev=([0-9]+)->([0-9]+)/([0-9]+)->([0-9]+)(?= |$)",
            block,
        )
        hooks = SESSION_TUPLE.findall(block)
        original = [row[1:] for row in hooks if row[0] == "pre"] or [row[1:] for row in hooks]
        if (len(serial) != 1 or protocol is None or len(state) != 1 or len(policy) != 1 or len(original) != 1):
            raise unreadable()
        policy_id, vdom = map(int, policy[0])
        if ({"local", "f31"} & set(state[0].split()) or policy_id in (0, 0xffffffff) or vdom != 0
                or len(paths) != 1):
            raise Rejected(["a listed FortiOS session is outside the permitted forwarded scope"],
                           reason_codes=["clear_protected_target"])
        src, sport, dst, dport = original[0]
        try:
            item = {"src": _session_ip(src), "dst": _session_ip(dst), "sport": int(sport), "dport": int(dport),
                    "proto": int(protocol[1]), "policy_id": policy_id,
                    "interface_indices": [int(index) for index in paths[0]]}
            if (not 1 <= item["proto"] <= 255 or item["sport"] > 65535 or item["dport"] > 65535
                    or serial[0].lower() in entries):
                raise ValueError
        except ValueError:
            raise unreadable() from None
        if any(item[name] != value for name, value in target.operands.items()):
            raise Rejected(["the FortiOS session listing contains an entry outside the requested filter"],
                           reason_codes=["clear_scope_unverified"])
        entries[serial[0].lower()] = item
    return {"filter": dict(target.operands), "entries": [dict(serial=serial, **entries[serial])
                                                         for serial in sorted(entries)]}


# FortiOS name spaces of the objects Admin creates by name: the tables whose objects share one name (a policy names any
# of them in one attribute) and the attributes that reference them. "member" belongs to the name space of its group
# table only. A table or attribute outside every name space keeps counting for every create (conservative).
NAME_SPACES = {
    "address": {"tables": ("firewall address", "firewall addrgrp", "firewall vip", "firewall vipgrp"),
                "attributes": ("srcaddr", "dstaddr"), "members": ("firewall addrgrp", "firewall vipgrp")},
    "address6": {"tables": ("firewall address6", "firewall addrgrp6", "firewall vip6", "firewall vipgrp6"),
                 "attributes": ("srcaddr6", "dstaddr6"), "members": ("firewall addrgrp6", "firewall vipgrp6")},
    "service": {"tables": ("firewall service custom", "firewall service group"),
                "attributes": ("service",), "members": ("firewall service group",)},
    "schedule": {"tables": ("firewall schedule onetime", "firewall schedule recurring", "firewall schedule group"),
                 "attributes": ("schedule",), "members": ("firewall schedule group",)},
    "ippool": {"tables": ("firewall ippool",), "attributes": ("poolname",), "members": ()},
    "interface": {"tables": ("system interface", "system zone"),
                  "attributes": ("srcintf", "dstintf"), "members": ()},
}


def _name_space(table):
    return next((space for space, item in NAME_SPACES.items() if table in item["tables"]), None)


def _other_space(own, section, attribute=None) -> bool:
    """True when the object names of `section` (attribute None) or the values of `attribute` in an entry of `section`
    belong to a known name space other than `own`."""
    if own is None:
        return False
    section = section[0] if section else None
    for space, item in NAME_SPACES.items():
        if space == own:
            continue
        if attribute is None and section in item["tables"]:
            return True
        if attribute is not None and (attribute in item["attributes"]
                                      or attribute == "member" and section in item["members"]):
            return True
    return False


def _named_values(node):
    for name, attr in node.attrs.items():
        folded = name.casefold()
        if any(part in folded for part in UNNAMED_PARTS) or name in UNNAMED_ATTRIBUTES.get(node.path[:1], ()):
            continue
        yield name, attr.values


class ParsedText:
    """One parsed whole configuration. The tree is shared: whoever changes it takes a copy (own_tree). The repr names
    no content, because an unmasked configuration is parsed here too."""

    __slots__ = ("root", "_repeated")

    def __init__(self, text):
        self.root = l1_fortios.parse(text)
        self._repeated = None

    def repeated(self, text) -> dict:
        if self._repeated is None:
            self._repeated = _repetitions(text)
        return self._repeated

    def __repr__(self):
        return "<ParsedText>"


# The parsed configurations of the running operation under the digest of their whole text, None outside an operation.
_PARSED: ContextVar = ContextVar("netops_fortios_parsed", default=None)


@contextmanager
def parsed_texts():
    """Keep the parsed configurations for one operation of a device access; nothing outlives the block."""
    kept = {}
    token = _PARSED.set(kept)
    try:
        yield
    finally:
        _PARSED.reset(token)
        kept.clear()


def forget_parsed() -> None:
    """A new read of the whole configuration: it is parsed again, also when its text equals an earlier one."""
    kept = _PARSED.get()
    if kept is not None:
        kept.clear()


def parsed_text(text: str) -> ParsedText:
    """The parsed whole configuration, one per text until the next read. Raises the errors of l1_fortios.parse."""
    kept = _PARSED.get()
    if kept is None:
        return ParsedText(text)
    name = hashlib.sha256(text.encode("utf-8", "surrogatepass")).digest()
    parsed = kept.get(name)
    if parsed is None:
        parsed = kept[name] = ParsedText(text)
    return parsed


def shared_tree(text: str):
    """The tree of a whole configuration, only for reading."""
    return parsed_text(text).root


def own_tree(node):
    """A copy of a tree that its caller may change. The attribute values are immutable and stay shared."""
    return l1_fortios.Node(node.path, node.line, dict(node.attrs),
                           {name: own_tree(item) for name, item in node.sub.items()},
                           {name: own_tree(item) for name, item in node.entries.items()}, node.config_tokens)


def parse_snapshot(text: str, parse=None):
    try:
        return (parse or l1_fortios.parse)(text)
    except l1_fortios.TruncatedError as exc:
        raise SnapshotRejected(["snapshot is cut off: %s" % exc], SNAPSHOT_INCOMPLETE) from None
    except l1_fortios.ParseError as exc:
        raise SnapshotRejected(["snapshot does not parse: %s" % exc], SNAPSHOT_UNREADABLE) from None


def _repetitions(text: str) -> dict:
    found, stack, entries, attributes = {}, [()], set(), set()
    for number, raw in l1_fortios.logical_lines(text):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        tokens = l1_fortios.tokenize(line)
        if not tokens:
            continue
        command = tokens[0]
        if command == "config":
            stack.append(stack[-1] + (" ".join(tokens[1:]),))
        elif command == "edit":
            path = stack[-1] + (tokens[1] if len(tokens) > 1 else "",)
            if path in entries:
                found.setdefault(path, []).append("line %d: repeated edit" % number)
            entries.add(path)
            stack.append(path)
        elif command in ("set", "unset") and len(tokens) > 1:
            if (stack[-1], tokens[1]) in attributes:
                found.setdefault(stack[-1], []).append("line %d: repeated %s" % (number, tokens[1]))
            attributes.add((stack[-1], tokens[1]))
        elif command in ("next", "end") and len(stack) > 1:
            stack.pop()
    return found


class Snapshot:
    def __init__(self, text: str, firmware: str | None = None, *, requests: AdminRequests, vdom=None):
        self.requests = requests
        self.vdom = vdom
        first = text.lstrip("﻿").split("\n", 1)[0].strip()
        match = HEADER.match(first)
        if match is None:
            raise SnapshotRejected(["snapshot does not identify its firmware: the #config-version header is missing"],
                                   SNAPSHOT_INCOMPLETE)
        self.firmware = "%s build%s" % (match["version"], match["build"])
        model = match["model"]
        self.model_code = model
        self.model = ("FortiGate-" + model[3:] if model.startswith("FGT") else
                      "FortiGate-" + model[2:] if model.startswith("FGVM") else None)
        if firmware is not None and firmware != self.firmware:
            raise SnapshotRejected(["snapshot firmware %r differs from the expected %r" % (self.firmware, firmware)],
                                   SNAPSHOT_FIRMWARE_MISMATCH)
        if vdom is not None:
            if match["vdom"] == "0":
                raise fortios_write_scope.refuse("the FortiOS snapshot does not have VDOMs enabled")
            text = fortios_write_scope.project(text, vdom, parse=shared_tree)
        elif match["vdom"] != "0":
            raise SnapshotRejected(["snapshot has VDOMs enabled; only single-VDOM configurations are evaluated"],
                                   SNAPSHOT_SCOPE_UNSUPPORTED)
        self._parsed = parse_snapshot(text, parsed_text)
        # shared within the operation: a prediction changes its own copy (own_tree)
        self.root = self._parsed.root
        self._text = text
        present = [name for name in MULTI_VDOM_SECTIONS if name in self.root.sub]
        if present:
            raise SnapshotRejected(["snapshot holds %s sections that this profile does not evaluate" % ", ".join(present)],
                                   SNAPSHOT_SCOPE_UNSUPPORTED)

    def _walk(self):
        stack = [self.root]
        while stack:
            node = stack.pop()
            yield node
            stack.extend(node.sub.values())
            stack.extend(node.entries.values())

    def entries(self, table: str):
        registered = fortios_tables.hooks(table)
        if registered is not None and registered.entries is not None:
            return registered.entries(self)
        if registered is not None and registered.kind == "singleton":
            # a singleton is always configured; a snapshot without its section is incomplete, unless the whole show
            # omits the section at the defaults (then the section is the empty one)
            section = self.root.sub.get(table)
            if section is None and registered.omitted_at_defaults:
                section = l1_fortios.Node((table,), 0)
            return None if section is None else {fortios_tables.SINGLETON_KEY: section}
        if table in SWITCH_PORT_TABLES:
            switches = self.root.section(MANAGED_SWITCH)
            if switches is None:
                return None
            return {f"{serial}:{port}": node for serial, switch in switches.entries.items()
                    if (ports := switch.section("ports")) is not None for port, node in ports.entries.items()}
        if table in NESTED:
            parent_table, child_table = NESTED[table]
            parents = self.root.section(parent_table)
            if parents is None:
                # a FortiGate without any DNS zone omits the section; the prechecks then name the missing zone (so does
                # the whole show of 7.6.8 without any URL filter table: the prechecks name the missing table)
                return {} if table in (DNS_TABLE, URL_ENTRIES_TABLE) else None
            result = {}
            for pid, parent in parents.entries.items():
                section = parent.section(child_table)
                if section is not None:
                    result.update({pid + ":" + cid: node for cid, node in section.entries.items()})
            return result
        section = self.root.sub.get(table)
        if section is None:
            # Abbreviated show omits empty tables. The live check account independently proves target absence.
            # so does it omit an empty object table of the registry (router static6 on 7.6.8)
            empty = (GROUP_TABLE, POLICY_TABLE, PHASE2_TABLE, *NAT_TABLES)
            return {} if table in empty or (registered is not None and registered.kind == "object") else None
        return dict(section.entries)

    def logical_lines(self):
        """The (line number, line) pairs of the snapshot text as the parser numbers them, for a table hook that checks
        the block structure of its section against the parsed entries."""
        return l1_fortios.logical_lines(self._text)

    def policy_order(self):
        section = self.root.section(POLICY_TABLE)
        return [] if section is None else policy_order(section, self._text)

    def entry_state(self, entry, lists=()):
        unsupported = ["%s: a list item holds whitespace" % name for name in lists
                       if name in entry.attrs and _list_has_unsupported_whitespace(entry, name, entry.attrs[name].values)]
        registered = fortios_tables.hooks(entry.path[0]) if len(entry.path) == 2 else None
        if len(entry.path) == 3:
            # a table nested in a registered singleton (system sdwan/health-check) names its own child sections
            nested = fortios_tables.hooks("/".join(entry.path[:2]))
            parent = fortios_tables.hooks(entry.path[0])
            if nested is not None and parent is not None and parent.kind == "singleton":
                registered = nested
        children = set(entry.sub) - set(registered.child_sections if registered is not None else ())
        if entry.path == ("system ntp",):
            from . import fortios_tab_ntp
            children.discard(fortios_tab_ntp.SECTION)
            attributes = fortios_tab_ntp.manage_singleton(_shown_attributes(entry, requests=self.requests))
        else:
            attributes = _shown_attributes(entry, requests=self.requests)
        if entry.path[:1] == ("system snmp community",) and len(entry.path) == 2:
            from .fortios_tab_snmp import community_attributes

            attributes = community_attributes(entry)
        if entry.path[:1] == ("system api-user",) and len(entry.path) == 2:
            from .fortios_tab_admin import api_state

            attributes = api_state(entry)
        if children or entry.entries:
            unsupported.append("nested configuration")
        unsupported.extend("unset %s" % name for name, attr in entry.attrs.items()
                           if attr.unset and not service_unset_shown(entry, name))
        repeated_at = self._parsed.repeated(self._text)
        unsupported.extend(repeated_at.get(entry.path, ()))
        if entry.path[:1] in ((fortios_tab_wifi.WTP,), (fortios_tab_wifi.WTP_PROFILE,)):
            repeated = [name for path, names in repeated_at.items()
                        if path[:len(entry.path)] == entry.path for name in names]
            return fortios_tab_wifi.ap_state(entry), repeated
        if entry.path[:1] == ("system api-user",) and len(entry.path) == 2:
            unsupported.extend(item for path, repeated in repeated_at.items()
                               if len(path) > 2 and path[:2] == entry.path for item in repeated)
        if registered is not None and registered.managed_attrs:
            values = _shown_attributes(entry, requests=self.requests)
            names = fortios_tables.managed_names(registered, values)
            return {name: values[name] for name in names}, list(repeated_at.get(entry.path, ()))
        if entry.path[:1] == (MANAGED_SWITCH,) and entry.path[-2:-1] == ("ports",):
            for parent in (entry.path[:2], entry.path[:3]):
                unsupported.extend(repeated_at.get(parent, ()))
            return switch_port_state(entry, requests=self.requests), unsupported
        return attributes, unsupported

    def references(self, table: str, key: str) -> list:
        if table in NESTED:
            return []
        folded = key.casefold()
        found = []
        for node in self._walk():
            if node.path[:2] == (table, key):
                continue
            for name, values in _named_values(node):
                if any(token.casefold() == folded for token in values):
                    found.append("%s: %s" % (" / ".join(node.path) or "(top)", name))
        return sorted(found)

    def in_use(self, key: str, table: str | None = None) -> bool:
        """Whether a create of `key` in `table` would collide with a name of the configuration. Without a known name
        space every object name and every named value of the snapshot counts (conservative). With one (NAME_SPACES),
        object names and references of another known name space do not count: an interface, service or schedule of the
        same name does not hold the name of a new address. Names in tables and attributes of no known name space still
        count."""
        folded = key.casefold()
        own = _name_space(table)
        for node in self._walk():
            if any(entry.casefold() == folded for entry in node.entries) and not _other_space(own, node.path[-1:]):
                return True
            for name, values in _named_values(node):
                if _other_space(own, node.path[-2:-1], name):
                    continue
                if any(token.casefold() == folded for token in values):
                    return True
        return False

    def rest_digest(self, table: str, key: str, safeguard_id=None, *,
                    include_empty_group=False, omit_empty_policy=False, switch_port_g18=False,
                    ignore_uuid=frozenset(), batch=False, singleton_names=frozenset(), tag_key=None,
                    renamed=False, community_scope=False, oneshot_scope=False) -> str:
        """The digest of the configuration outside the planned object. For a rename, the key is the name of a renamed firewall address on one side of the plan; the references
        a rename carries over (RENAME_REFERENCES) hold a placeholder for that name, so the rest before the rename under
        the old name equals the rest after it under the new name only when every reference moved and nothing else
        changed. oneshot_scope (ONESHOT_REST_SCOPE): only the top-level sections of ONESHOT_SECTIONS count."""
        moved = {table: names for table, names in RENAME_REFERENCES} if renamed else {}
        own_names = safeguard_names(safeguard_id) if safeguard_id else {}
        target = (table, key)
        registered = fortios_tables.hooks(table)
        if table == "system snmp community" and not community_scope:
            registered = None
        # the section of a singleton stays in the digest without the attributes of the plan state
        singleton = (table,) if registered is not None and registered.kind == "singleton" else None
        # the child sections of a registered object (DHCP ranges and reservations of a server) are not
        # part of its state, so they stay in the digest of the rest
        wtp_config = table in (fortios_tab_wifi.WTP, fortios_tab_wifi.WTP_PROFILE)
        object_table = (registered is not None and registered.kind == "object"
                        and (not registered.managed_attrs or tag_key is not None or wtp_config))
        # The API user's trusted host is part of the managed object state.
        kept = registered.child_sections if object_table and table != "system api-user" else ()
        singleton_child = None
        if registered is not None and registered.parent is not None:
            parent_table, section = registered.parent
            parent_hooks = fortios_tables.hooks(parent_table)
            if parent_hooks is not None and parent_hooks.kind == "singleton":
                singleton_child = (parent_table, section)
                target = (*singleton_child, split_nested(table, key)[1])
                # the child sections of the target (the config sla of an SD-WAN health check) stay in the rest
                kept = registered.child_sections
        managed = registered.managed_attrs if object_table else ()
        if table in NESTED:
            parent, child = split_nested(table, key)
            target = (NESTED[table][0], parent, NESTED[table][1], child)
        port_target = table in SWITCH_PORT_TABLES
        if port_target:
            serial, port = key.split(":")
            target = (MANAGED_SWITCH, serial, "ports", port)
        port_fields = (SWITCH_PORT_FIELDS if switch_port_g18 else
                       SWITCH_CYCLE_FIELDS if table == SWITCH_POE_CYCLE else SWITCH_BASE_FIELDS)
        ignore = {("system automation-" + kind, name) for kind, name in own_names.items()}
        if safeguard_id:
            ignore |= {("system " + kind, name) for kind, name in webhook_names(safeguard_id).items()}
        def canonical(node):
            attrs = {}
            for name, attr in sorted(node.attrs.items()):
                if (community_scope and node.path[:3] == (*target, "hosts")
                        and len(node.path) == 4 and name == "host-type"):
                    continue
                if managed and node.path == target and fortios_tables.managed_names(registered, (name,)):
                    continue
                if (table == fortios_tab_wifi.WTP_PROFILE and name == "vaps" and node.path[:-1] == target
                        and node.path[-1] in fortios_tab_wifi.RADIOS):
                    continue
                if port_target and node.path == target and name in port_fields:
                    continue
                if node.path == singleton and name in singleton_names:
                    continue
                if name == "uuid" and node.path in ignore_uuid:
                    # the identity the device gave an object created by an earlier step of the batch
                    continue
                values = list(attr.values)
                if len(node.path) == 2 and name in moved.get(node.path[0], ()):
                    values = [RENAME_PLACEHOLDER if item.casefold() == key.casefold() else item for item in values]
                volatile = ((node.path[:1] == ("vpn certificate local",) and name in ("password", "private-key"))
                            or (node.path[:1] == ("wireless-controller vap",) and name == "sae-password"))
                if volatile and len(values) == 2 and values[0] == "ENC":
                    values = ["ENC", "<opaque-ciphertext>"]
                elif batch and len(values) > 1:
                    # a step of a batch compares the objects other steps wrote: the order of their member values is
                    # the order Admin wrote them in, never one the device keeps
                    values = sorted(values, key=lambda item: (item.casefold(), item))
                attrs[name] = [values, attr.unset]
            children = {}
            for name, section in sorted(node.sub.items()):
                if oneshot_scope and not node.path and not oneshot_section(name):
                    continue
                body = canonical(section)
                if section.path == (GROUP_TABLE,) and not any(body.values()) and not include_empty_group:
                    continue
                if section.path == (POLICY_TABLE,) and not any(body.values()) and omit_empty_policy:
                    continue
                if section.path in ((PHASE2_TABLE,), (VIP_TABLE,), (POOL_TABLE,)) and not any(body.values()):
                    continue
                if section.path == singleton_child and not any(body.values()):
                    continue
                if section.path == singleton and registered.omitted_at_defaults and not any(body.values()):
                    # the whole show omits this singleton at its defaults: an empty section is a missing one
                    continue
                if section.path == (table,) and object_table and not any(body.values()):
                    # show omits an empty object table of the registry; the first create and the
                    # last delete of the plan target compare the rest without its empty wrapper. Only the target table:
                    # the digest of a plan for any other table keeps every section as before
                    continue
                if (name.startswith("system automation-") or name in ("reserved-address", "dns-entry", "ip-range", "system api-user")) and not any(body.values()):
                    continue
                children[name] = body
            if include_empty_group and not node.path:
                children.setdefault(GROUP_TABLE, {"attributes": {}, "sections": {}, "entries": []})
            items = []
            unordered = (node.path in (("firewall address",), ("firewall addrgrp",), (VIP_TABLE,), (POOL_TABLE,))
                         or node.path[-1:] in (("reserved-address",), ("dns-entry",)))
            source = sorted(node.entries.items()) if unordered else node.entries.items()
            for name, entry in source:
                if entry.path == target and not port_target and not managed:
                    sections = {child: body for child, body in canonical(entry)["sections"].items() if child in kept}
                    if sections:
                        items.append([name, {"attributes": {}, "sections": sections, "entries": []}])
                    continue
                if len(node.path) == 1 and (node.path[0], name) in ignore:
                    continue
                items.append([name, canonical(entry)])
            return {"attributes": attrs, "sections": children, "entries": items}
        text = json.dumps(canonical(self.root), sort_keys=True, ensure_ascii=True, separators=(",", ":"))
        if tag_key is not None:
            return keyed_digest(tag_key, b"netops-fortios-rest-v2\0" + text.encode("ascii"), "sha256").hex()
        return hashlib.sha256(text.encode("ascii")).hexdigest()


def load(text: str, firmware: str | None, *, requests: AdminRequests, vdom=None) -> Snapshot:
    return Snapshot(text, firmware, vdom=vdom, requests=requests)


def absent(snapshot, table: str, key: str) -> list:
    return ["object %r does not exist" % key]


GROUP_MEMBERS = ("member", "exclude-member")
ADDRESS_TABLE = "firewall address"
GROUP_TABLE = "firewall addrgrp"
GROUP6_TABLE = "firewall addrgrp6"
# address groups whose members FortiOS quotes one by one, so a member name may hold a space
QUOTED_MEMBER_TABLES = (GROUP_TABLE, GROUP6_TABLE)
_QUOTED_MEMBER_PATHS = tuple((table,) for table in QUOTED_MEMBER_TABLES)
ADDRESS_TABLES = (ADDRESS_TABLE, GROUP_TABLE)
# With no explicit type, FortiOS uses ipmask and omits the type in its normal show output.
ADDRESS_FIELDS = {"ipmask": ("subnet",), "fqdn": ("fqdn",), "iprange": ("start-ip", "end-ip"),
                  "mac": ("macaddr",), "geography": ("country",), "interface-subnet": ("interface",)}
INTERFACE_SUBNET = "interface-subnet"
G21_FIRMWARE = "7.6.8 build3744"


def _group_members(entries) -> dict:
    return {name: {item.casefold() for attribute in GROUP_MEMBERS if attribute in entry.attrs
                   for item in entry.attrs[attribute].values}
            for name, entry in (entries or {}).items()}


def _list_has_unsupported_whitespace(entry, name, values) -> bool:
    quoted_names = ((name == "member" and entry.path[:1] in _QUOTED_MEMBER_PATHS)
                    or (name in FORTIOS_PORT_VLAN_LISTS and entry.path[:1] == (MANAGED_SWITCH,))
                    or (name in FORTIOS_POLICY_LIST_FIELDS and entry.path[:1] == (POLICY_TABLE,)))
    allowed = " " if quoted_names else ""
    return any(c.isspace() and c != allowed for item in values for c in item)


def singleton_readback_command(table: str):
    """Read the entire singleton even for a plan that targets a nested entry."""
    def readback_command(plan):
        return "show " + table

    return readback_command


def _shown_attributes(entry, *, requests: AdminRequests | None = None) -> dict:
    attributes = {name: attr.value() for name, attr in entry.attrs.items() if not attr.unset}
    if entry.path[:1] in _QUOTED_MEMBER_PATHS and "member" in attributes:
        attributes["member"] = requests.group_members_text(entry.attrs["member"].values)
    if entry.path[:1] == (POLICY_TABLE,):
        for name in attributes.keys() & FORTIOS_POLICY_LIST_FIELDS:
            attributes[name] = requests.group_members_text(entry.attrs[name].values)
    return attributes


def member_closure(entries, names) -> set:
    groups = {name.casefold(): members for name, members in _group_members(entries).items()}
    found, pending = set(), [name.casefold() for name in names]
    while pending:
        for item in groups.get(pending.pop(), ()):
            if item not in found:
                found.add(item)
                pending.append(item)
    return found


def group_members(state) -> set:
    return {item.casefold() for item in l1_fortios.tokenize((state or {}).get("member", ""))}


def group_policy_use(snapshot, key: str, protected) -> tuple:
    """The policies that name an address group (or a group that holds it) in srcaddr or dstaddr. Returns (protected
    policy IDs from the inventory, active policy IDs); a member change of the group changes the traffic these policies
    match although their own record stays the same."""
    names = {key.casefold()} | {name.casefold() for name in containing_groups(snapshot.entries(GROUP_TABLE), key)}
    return policy_use(snapshot, names, ("srcaddr", "dstaddr"), protected)


def policy_use(snapshot, names, attributes, protected) -> tuple:
    """the policies that name one of names in one of the policy attributes (the generalization of
    group_policy_use for TableHooks.policy_attributes). Returns (protected policy IDs from the inventory, active
    policy IDs)."""
    names = {name.casefold() for name in names}
    guarded = {str(item) for item in (protected or {}).get(POLICY_TABLE, ())}
    used, active = [], []
    for policy_id, entry in (snapshot.entries(POLICY_TABLE) or {}).items():
        values = [item for attribute in attributes for item in entry.values(attribute)]
        if not any(item.casefold() in names for item in values):
            continue
        used.append(policy_id)
        if entry.value("status", "enable") == "enable":
            active.append(policy_id)
    return sorted(item for item in used if item in guarded), active


def containing_groups(entries, key: str) -> set:
    groups = _group_members(entries)
    found, pending = set(), [key.casefold()]
    while pending:
        inner = pending.pop()
        for name, members in groups.items():
            if inner in members and name not in found:
                found.add(name)
                pending.append(name.casefold())
    return found


def typed(line: str) -> str:
    return line.replace("?", "\x16?")


def _quoted(value: str) -> str:
    if CONTROL.search(value):
        raise Rejected(["a value holds a control character and cannot be written safely"],
                       reason_codes=[VALUE_INVALID])
    return '"%s"' % value.replace("\\", "\\\\").replace('"', '\\"')


def _value(profile, name: str, value: str, *, requests: AdminRequests | None = None) -> str:
    if profile.table == VIP_TABLE and name == "mappedip":
        return _quoted(value)
    if profile.table in SWITCH_PORT_TABLES and name in SWITCH_OPTIONS:
        return value
    if profile.table == SERVICE_TABLE and name in SERVICE_PORTS:
        # each range quoted on its own: FortiOS 7.6.8 keeps only the first range of one quoted "80 443"
        return " ".join(_quoted(item) for item in value.split(" "))
    if profile.table == SERVICE_TABLE and name == "protocol":
        return value
    if profile.table == INTERFACE_TABLE and name == "allowaccess":
        # one quoted word per access type, like the port ranges of a custom service
        return " ".join(_quoted(item) for item in value.split(" "))
    if profile.attributes[name].type in LIST_TYPES:
        return " ".join(_quoted(item) for item in requests.list_items(profile.attributes[name], value, profile.platform))
    if profile.attributes[name].type == "text":
        if profile.table == PHASE2_TABLE and name in PHASE2_OPTIONS:
            return value
        return _quoted(value)
    return value


def _context(profile, key):
    if profile.table in SWITCH_PORT_TABLES:
        serial, port = key.split(":")
        return ["config " + MANAGED_SWITCH, "edit " + _quoted(serial), "config ports"], _quoted(port), ["end", "next", "end"]
    if profile.table == DHCP_TABLE:
        sid, rid = split_nested(profile.table, key)
        return ["config system dhcp server", "edit " + sid, "config reserved-address"], rid, ["end", "next", "end"]
    if profile.table == DNS_TABLE:
        zone, entry_id = split_nested(profile.table, key)
        return ["config system dns-database", "edit " + _quoted(zone), "config dns-entry"], entry_id, ["end", "next", "end"]
    if profile.table in NESTED:
        # a registered nested table (DHCP ip-range) below its numeric or named parent
        parent_table, child_table = NESTED[profile.table]
        parent, child = split_nested(profile.table, key)
        parent = parent if parent.isdigit() else _quoted(parent)
        child = child if child.isdigit() else _quoted(child)
        return ["config " + parent_table, "edit " + parent, "config " + child_table], child, ["end", "next", "end"]
    return ["config " + profile.table], _quoted(key), ["end"]


def _singleton(profile) -> bool:
    registered = fortios_tables.hooks(profile.table)
    return registered is not None and registered.kind == "singleton"


def _registered_render(profile, op, key, assign, remove):
    registered = fortios_tables.hooks(profile.table)
    if registered is not None and registered.render is not None:
        return registered.render(profile, op, key, dict(assign), list(remove))
    return None


# measured on FortiGate-60F 7.6.8 build3744 (verification): a VLAN created without a role inherits role lan
# from its parent (show lists "set role lan"), and role lan with an address makes FortiOS create the firewall address
# "<name> address" (type interface-subnet) that blocks the delete of the VLAN (-23, used by 1 entry). Created with
# role undefined, the VLAN has no such address, show omits the role and the delete succeeds.
INTERFACE_CREATE_FIXED = {"role": "undefined"}
# FOS-15, measured on the same build (2026-12-02): roles dmz and wan create no address; a change of the role of a VLAN
# away from undefined drops "device-identification enable" from show, and the way back restores it exactly only in two
# edits: "set role undefined", then "set device-identification enable" with "unset device-user-identification" (in
# one edit with the role FortiOS drops it again). Role lan creates "<name> address" (interface-subnet), which no other
# role nor unset role removes and which blocks the delete of the VLAN (-23): Admin never sets role lan.
INTERFACE_ROLES = ("undefined", "dmz", "wan")
ROLE_LAN = "lan"
IDENTIFICATION = "device-identification"
ROLE_ISOLATED = ("alias", "description", "status")


def interface_create_after(changes: dict, after: dict) -> None:
    """A VLAN is created with role undefined; FortiOS shows it with device-identification enable (measured), which
    Admin never writes itself. A recreation (undo of a delete) names the device-identification the VLAN showed."""
    role = changes.get("role") or "undefined"
    if role != "undefined":
        raise Rejected(["a VLAN is created with role undefined; change its role with a separate update (role %s)"
                        % role], reason_codes=[VALUE_INVALID])
    if changes.get(IDENTIFICATION) not in (None, "enable"):
        raise Rejected(["device-identification follows the role of the interface and is not written by Admin"],
                       reason_codes=[ATTRIBUTE_UNSUPPORTED])
    after.pop("role", None)
    after[IDENTIFICATION] = "enable"


def interface_delete_prechecks(key: str, before: dict) -> None:
    """The inverse of a delete recreates the VLAN with role undefined (INTERFACE_CREATE_FIXED, interface_create_after),
    so a VLAN with another role (dmz, wan after a role change, lan with its "<name> address") would come back with
    a different role and its undo would be refused: such a delete is refused before any write. The way is to return
    its role to undefined first (the undo of the role change or an update role undefined), then delete it."""
    role = (before or {}).get("role", "undefined")
    if role != "undefined":
        raise Rejected(["interface %s has role %s: the inverse of a delete recreates a VLAN with role undefined only;"
                        " return its role to undefined first (undo of the role change or update role undefined),"
                        " then delete it" % (key, role)], reason_codes=["fortios_interface_role_delete_refused"])


def interface_role_after(key: str, before: dict, after: dict, changes: dict, undo) -> None:
    """The predicted state of a role change (FOS-15). Only the role of a VLAN changes, between undefined, dmz and wan;
    a change away from undefined drops device-identification (measured), and only the undo that returns the role to
    undefined writes device-identification enable again. An interface with role lan keeps it and changes only alias,
    description and status."""
    old, new = before.get("role", "undefined"), after.get("role", "undefined")
    if ROLE_LAN in (old, new):
        if new != old:
            raise Rejected(["role lan makes FortiOS create the firewall address \"%s address\" (interface-subnet), which"
                            " no later role removes and which blocks the delete of the VLAN (-23); Admin never sets"
                            " or leaves role lan" % key], reason_codes=[OUTSIDE_PROFILE])
        if set(changes) - set(ROLE_ISOLATED):
            raise Rejected(["interface %s has role lan; Admin changes only its alias, description and status" % key],
                           reason_codes=[OUTSIDE_PROFILE])
    if IDENTIFICATION in changes and not (undo and old != "undefined" and new == "undefined"):
        raise Rejected(["device-identification follows the role of the interface; Admin writes it only when an undo"
                        " returns the role to undefined"], reason_codes=[ATTRIBUTE_UNSUPPORTED])
    if new == old:
        return
    if not (before.get("interface") and before.get("vlanid")):
        raise Rejected(["Admin changes the role of a VLAN interface only"], reason_codes=[ATTRIBUTE_UNSUPPORTED])
    if old == "undefined":
        after.pop(IDENTIFICATION, None)
    elif IDENTIFICATION not in changes:
        after.pop(IDENTIFICATION, None)


def _interface_role_lines(assign: dict, remove) -> tuple:
    """The role first and on its own edit: an explicit role undefined instead of unset role (a VLAN would inherit
    the role of its parent), never an unset of device-identification (the role change drops it), and the restored
    device-identification in a following edit."""
    assign, remove = dict(assign), set(remove)
    if "role" in remove:
        remove.discard("role")
        assign["role"] = "undefined"
    remove.discard(IDENTIFICATION)
    identification = assign.pop(IDENTIFICATION, None)
    return assign, remove, identification

POLICY_CONTROLS = ("action", "srcintf", "dstintf", "nat", "ippool", "utm-status", "internet-service")
POLICY_OPTIONAL_TOGGLES = ("nat", "ippool", "utm-status", "internet-service")
VIP_CONTROLS = ("portforward",)


def _write_order(table, names):
    controls = (POLICY_CONTROLS if table == POLICY_TABLE else VIP_CONTROLS if table == VIP_TABLE
                else SERVICE_CONTROLS if table == SERVICE_TABLE else ())
    return [*(name for name in controls if name in names), *sorted(set(names) - set(controls))]


def render_create(profile, key: str, attributes: dict, *, requests: AdminRequests) -> list:
    rendered = _registered_render(profile, "create", key, attributes, ())
    if rendered is not None:
        return rendered
    prefix, local_key, suffix = _context(profile, key)
    lines = prefix + ["    edit " + local_key]
    values = {name: _value(profile, name, value, requests=requests) for name, value in attributes.items()}
    if profile.table == INTERFACE_TABLE:
        values.pop(IDENTIFICATION, None)  # FortiOS sets it on the create (measured)
        values.update((name, _quoted(value)) for name, value in INTERFACE_CREATE_FIXED.items())
    if profile.table == PHASE2_TABLE:
        # Establish the parent before setting any selector options, and PFS before the DH groups.
        for name in ("phase1name", "pfs"):
            if name in values:
                lines.append("        set %s %s" % (name, values.pop(name)))
    if profile.table == ADDRESS_TABLE and "type" in values:
        lines.append("        set type " + values.pop("type"))
        if attributes["type"] == INTERFACE_SUBNET:
            values.pop("subnet", None)
        elif attributes["type"] == "iprange":
            # Establish the address family before setting the bounds.
            if "start-ip" in values:
                lines.append("        set start-ip " + values.pop("start-ip"))
    if profile.table == POLICY_TABLE:
        if attributes.get("action", "deny") == "deny":
            for name in ("nat", "utm-status"):
                if attributes.get(name) == "disable":
                    values.pop(name)
        if attributes.get("nat") != "enable" and attributes.get("ippool") == "disable":
            values.pop("ippool")
    if profile.table == VIP_TABLE and attributes.get("portforward") != "enable" and attributes.get("protocol") == "tcp":
        values.pop("protocol")
    for name in _write_order(profile.table, values):
        lines.append("        set %s %s" % (name, values[name]))
    return lines + ["    next"] + suffix


def render_update(profile, key: str, assign: dict, remove: list, *, requests: AdminRequests) -> list:
    rendered = _registered_render(profile, "update", key, assign, remove)
    if rendered is not None:
        return rendered
    if _singleton(profile):
        # a singleton is a section without edit/next
        return (["config " + profile.table]
                + ["    set %s %s" % (name, _value(profile, name, assign[name], requests=requests)) for name in sorted(assign)]
                + ["    unset %s" % name for name in sorted(remove)] + ["end"])
    prefix, local_key, suffix = _context(profile, key)
    lines = prefix + ["    edit " + local_key]
    identification = None
    if profile.table == INTERFACE_TABLE and ({"role", IDENTIFICATION} & (set(assign) | set(remove))):
        assign, remove, identification = _interface_role_lines(assign, remove)
        if "role" in assign:
            lines += ["        set role %s" % _quoted(assign.pop("role")), "    next", "    edit " + local_key]
    # Restoring these defaults is an unset before changing the surrounding CLI context.
    defaults = POLICY_OPTIONAL_TOGGLES if profile.table == POLICY_TABLE else ("protocol",) if profile.table == VIP_TABLE else ()
    resets = {name for name in defaults if name in assign and assign[name] == profile.attributes[name].default}
    assign = {name: value for name, value in assign.items() if name not in resets}
    remove = set(remove) | resets
    if profile.table == POLICY_TABLE:
        early = remove & {*POLICY_CONTROLS, *POLICY_PROFILES, *POLICY_ISDB_FIELDS, "poolname", "groups", "users"}
        if assign.get("internet-service") == "enable":
            early.update(remove & {"dstaddr", "service"})
    else:
        early = remove if profile.table == VIP_TABLE else set()
    if early:
        # Unset dependent fields before disabling the CLI context that exposes them.
        lines.extend("        unset " + name for name in reversed(_write_order(profile.table, early)))
    if profile.table == SWITCH_PORT:
        unset_lists = {name for name in FORTIOS_PORT_VLAN_LISTS if assign.get(name) == ""}
        assign = {name: value for name, value in assign.items() if name not in unset_lists}
        remove |= unset_lists
        # Disable wildcard carriage before editing the lists, and enable it after editing them.
        wildcard = assign.pop("allowed-vlans-all", None)
        if wildcard == "disable":
            lines.append("        set allowed-vlans-all disable")
        if "untagged-vlans" in remove:
            lines.append("        unset untagged-vlans")
            remove.remove("untagged-vlans")
    for name in _write_order(profile.table, assign):
        lines.append("        set %s %s" % (name, _value(profile, name, assign[name], requests=requests)))
    for name in sorted(remove - early):
        lines.append("        unset %s" % name)
    if profile.table == SWITCH_PORT and wildcard == "enable":
        lines.append("        set allowed-vlans-all enable")
    if identification is not None:
        lines += ["        set %s %s" % (IDENTIFICATION, identification), "        unset device-user-identification"]
    if lines[-1] == "    edit " + local_key:
        lines.pop()  # the role alone
        return lines + suffix
    return lines + ["    next"] + suffix


def render_delete(profile, key: str) -> list:
    rendered = _registered_render(profile, "delete", key, {}, ())
    if rendered is not None:
        return rendered
    prefix, local_key, suffix = _context(profile, key)
    return prefix + ["    delete " + local_key] + suffix


PHASE1_TABLE = "vpn ipsec phase1-interface"
PHASE2_TABLE = "vpn ipsec phase2-interface"
IPSEC_TUNNEL = "ipsec-tunnel"
IPSEC_RECOVERY_KIND = "fortios-ipsec-recovery"
IPSEC_FIRMWARE = ("7.6.8 build3744",)
PHASE2_OPTIONS = ("proposal", "dhgrp", "pfs", "auto-negotiate")
PHASE2_SUBNETS = ("src-subnet", "dst-subnet")
ANY_IPV4 = "0.0.0.0 0.0.0.0"
PHASE2_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,34}")
PHASE1_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,14}")
PHASE2_COUNT = re.compile(r"proxyid_num=(\d+)(?:\s+[^\r\n]*)?")
PHASE2_STATUS = re.compile(
    r"proxyid=([A-Za-z0-9_.-]+) proto=\d+ sa=(\d+) ref=\d+ serial=([0-9a-fA-F]{1,8})(?: [A-Za-z0-9_-]+)*"
)
PHASE2_SA = re.compile(r"SA:\s+ref=\d+ options=[0-9a-f]+ type=[0-9a-f]+ soft=\d+ mtu=\d+ "
                       r"expire=(\d+)/[0-9A-Za-z]+ replaywin=\d+")


def ipsec_refused(message, code="fortios_ipsec_target_invalid"):
    return Rejected([message], reason_codes=[code])


def ipsec_parent(snapshot, key, parent, protected):
    protected = protected or {}
    interfaces = snapshot.entries("system interface") or {}
    management = set(protected.get("system interface", ())) | set(protected.get("interface", ()))
    protected_names = {name.casefold() for names in protected.values() for name in names}
    tunnel_interface = interfaces.get(parent)
    phase1 = (snapshot.entries(PHASE1_TABLE) or {}).get(parent)
    if not management or not any(name in interfaces for name in management):
        raise ipsec_refused("IPsec changes need a visible protected management interface", "fortios_ipsec_protected")
    if (not isinstance(parent, str) or not PHASE1_NAME.fullmatch(parent)
            or phase1 is None or tunnel_interface is None or tunnel_interface.value("type") != "tunnel"):
        raise ipsec_refused("the Phase 1 and its tunnel interface must exist in the current configuration")
    if (protected_names.intersection((key.casefold(), parent.casefold()))
            or {"ssh", "https"}.intersection(tunnel_interface.values("allowaccess"))):
        raise ipsec_refused("the IPsec selector or its tunnel interface is protected", "fortios_ipsec_protected")
    return phase1


# The attributes of an existing selector that Admin keeps as the device shows them (a lab selector of FortiGate-80F
# 8.0.3 build0253 held set comments, and show full-configuration of FortiGate-60F 7.6.9 build3752 lists the attribute
# in every selector): part of the selector state, so the readback, the expiry check and the undo compare them, but no
# request names them and no create, update, inverse or undo writes them.
PHASE2_KEPT = ("comments",)


def phase2_kept(changes) -> None:
    named = sorted(set(changes) & set(PHASE2_KEPT))
    if named:
        raise ipsec_refused("the %s of a Phase 2 selector are kept as they are; a request does not name them"
                            % ", ".join(named))


def phase2_copy(snapshot, profile, changes, source):
    if not isinstance(source, str) or not PHASE2_NAME.fullmatch(source):
        raise ipsec_refused("copy-from must name one existing IPv4 Phase 2 selector")
    entry = snapshot.entries(PHASE2_TABLE).get(source)
    if entry is None:
        raise ipsec_refused("the Phase 2 copy source does not exist")
    attributes, unsupported = snapshot.entry_state(entry)
    if unsupported or attributes.keys() - profile.attributes.keys():
        raise ipsec_refused("the Phase 2 copy source has attributes outside the IPv4 selector profile")
    for name in PHASE2_KEPT:
        # the comments describe the source selector; the copy is created without them
        attributes.pop(name, None)
    if changes.get("pfs") == "disable":
        attributes.pop("dhgrp", None)
    selectors = {name: ANY_IPV4 for name in PHASE2_SUBNETS}
    return {**selectors, **attributes, **changes}


def phase2_prechecks(snapshot, op, key, state, protected, impact):
    parent = state.get("phase1name")
    ipsec_parent(snapshot, key, parent, protected)
    if impact != key:
        raise ipsec_refused("Phase 2 changes require endpoint_impact naming the selector", "fortios_ipsec_impact_required")
    if state.get("pfs") == "disable" and "dhgrp" in state:
        raise ipsec_refused("DH groups require PFS on the Phase 2 selector")
    if op != "create":
        return
    selectors = tuple(state.get(name, ANY_IPV4) for name in PHASE2_SUBNETS)
    for entry in snapshot.entries(PHASE2_TABLE).values():
        if (entry.value("phase1name") == parent
                and all(entry.value(side + "-addr-type", "subnet") == "subnet" for side in ("src", "dst"))
                and tuple(entry.value(name, ANY_IPV4) for name in PHASE2_SUBNETS) == selectors):
            raise ipsec_refused("the Phase 1 already has this source and destination selector pair")


def ipsec_target(request):
    if (set(request.changes) != {"phase1name"} or not isinstance(request.changes["phase1name"], str)
            or not PHASE1_NAME.fullmatch(request.changes["phase1name"]) or not PHASE2_NAME.fullmatch(request.key)):
        raise ipsec_refused("IPsec recovery needs one Phase 2 key and its phase1name")
    if request.endpoint_impact != request.key:
        raise ipsec_refused("IPsec recovery requires endpoint_impact naming the selector", "fortios_ipsec_impact_required")
    return (request.key, request.changes["phase1name"])


def ipsec_target_prechecks(snapshot, target, protected):
    key, parent = target
    phase1 = ipsec_parent(snapshot, key, parent, protected)
    selector = snapshot.entries(PHASE2_TABLE).get(key)
    if phase1.value("type", "static") != "static" or selector is None or selector.value("phase1name") != parent:
        raise ipsec_refused("the selector must belong to the named static Phase 1")


def ipsec_observation(text, target, *, lifetimes=False):
    key, parent = target
    lines = [line.strip() for line in text.splitlines() if line.strip()]
    count = PHASE2_COUNT.fullmatch(lines[0]) if lines else None
    unreadable = "the Phase 2 operational readback is incomplete or ambiguous"
    rows = {}
    current = None
    for line in lines[1:]:
        row = PHASE2_STATUS.fullmatch(line)
        if row is not None and row[1] not in rows:
            current = rows[row[1]] = (int(row[2]), row[3], [])
            continue
        sa = PHASE2_SA.fullmatch(line) if lifetimes else None
        if sa is None or current is None:
            raise ipsec_refused(unreadable, "clear_readback_unreadable")
        current[2].append(int(sa[1]))
    if (count is None or int(count[1]) != len(rows) or key not in rows
            or (lifetimes and any(total != len(expiries) for total, _, expiries in rows.values()))):
        raise ipsec_refused(unreadable, "clear_readback_unreadable")
    total, serial, expiries = rows[key]
    return {"phase1": parent, "phase2": key, "serial": serial, "up": total > 0,
            **({"sa_expiry_seconds": sorted(expiries)} if lifetimes else {})}


def ipsec_recovery_commands(before):
    verbs = ("down", "up") if before["up"] else ("up",)
    suffix = "%s %s" % (before["phase2"], before["phase1"])
    # The site-to-site form addresses the selector by both configured names.
    return ["diagnose vpn tunnel %s %s" % (verb, suffix) for verb in verbs]


# Phase 2 update: only the proposals, PFS and DH groups of an existing IPv4 selector change; its Phase 1 and both
# subnets stay. show full-configuration prints dhgrp right after "set pfs enable" (FortiGate-60F 7.6.9 build3752,
# FortiGate-80F 8.0.3 build0253); the DH groups belong to PFS, so a selector with PFS disabled is predicted without them
# and its DH groups are written only together with PFS enabled.
PHASE2_UPDATE = ("proposal", "pfs", "dhgrp")
PFS_DEFAULT = "enable"
# the attributes the IPsec REST inverse writes as a space-separated option list (REST GET of vpn.ipsec phase1-interface
# and phase2-interface on 7.6.9 build3752 and 8.0.3 build0253 returns proposal and dhgrp as one string)
IPSEC_OPTION_LISTS = ("proposal", "dhgrp")
IPSEC_UPDATE_TABLES = (PHASE1_TABLE, PHASE2_TABLE)


def phase2_pfs(state) -> str:
    return (state or {}).get("pfs", PFS_DEFAULT)


def phase2_update_after(after: dict) -> dict:
    """The predicted selector after an update: FortiOS shows no DH groups while PFS is disabled."""
    if phase2_pfs(after) == "disable":
        return {name: value for name, value in after.items() if name != "dhgrp"}
    return after


def phase2_update_checks(before, after, changes, undo) -> None:
    """The effective PFS decides on the DH groups: they need PFS enabled after the change, and enabling PFS names them
    (a selector with PFS disabled shows none). The undo returns the recorded state, which may hold no DH groups."""
    if phase2_pfs(after) == "disable" and (changes.get("dhgrp") is not None or ("dhgrp" in changes and not undo)):
        raise ipsec_refused("DH groups require PFS on the Phase 2 selector; PFS is disabled after this change")
    if (not undo and phase2_pfs(before) == "disable" and phase2_pfs(after) == "enable"
            and changes.get("dhgrp") is None):
        raise ipsec_refused("enabling PFS on the Phase 2 selector needs its DH groups (dhgrp) in the same request")


def phase2_update_lines(profile, key, source, target, *, requests: AdminRequests) -> list:
    """The CLI lines that turn the selector from source into target: PFS first, because the DH groups exist only while
    it is enabled, then the proposals and, while PFS ends enabled, the DH groups. Only changing attributes are named."""
    body = []
    if phase2_pfs(source) != phase2_pfs(target):
        body.append("        set pfs " + phase2_pfs(target))
    if source.get("proposal") != target.get("proposal"):
        body.append("        set proposal " + _value(profile, "proposal", target["proposal"], requests=requests))
    shown = source.get("dhgrp") if phase2_pfs(source) == "enable" else None
    if phase2_pfs(target) == "enable" and target.get("dhgrp") != shown:
        body.append("        set dhgrp " + _value(profile, "dhgrp", target["dhgrp"], requests=requests) if "dhgrp" in target
                    else "        unset dhgrp")
    prefix, local_key, suffix = _context(profile, key)
    return prefix + ["    edit " + local_key, *body, "    next"] + suffix


# Creating the automation action puts the webhook token in the FortiOS event log (log ID 0100044547).
# Conservatively assume FortiOS may also show it to any system configuration reader through
# show system automation-action or REST cmdb/system/automation-action. Before installing the IPsec
# safeguard, require log export to be disabled globally and in every VDOM. Only super_admin accounts
# may read the log or the automation action configuration. Otherwise nothing is installed or written.
LOG_EXPORTS = ("log syslogd setting", "log syslogd2 setting", "log syslogd3 setting", "log syslogd4 setting",
               "log fortianalyzer setting", "log fortianalyzer2 setting", "log fortianalyzer3 setting",
               "log fortianalyzer-cloud setting", "log fortiguard setting", "log webtrends setting")
# the per-VDOM exports of the FortiOS CLI reference (config log <export> override-setting, status enable|disable);
# a section of that form the list does not name counts the same way (LOG_OVERRIDE)
LOG_OVERRIDES = ("log syslogd override-setting", "log syslogd2 override-setting", "log syslogd3 override-setting",
                 "log syslogd4 override-setting", "log fortianalyzer override-setting",
                 "log fortianalyzer2 override-setting", "log fortianalyzer3 override-setting",
                 "log fortianalyzer-cloud override-setting", "log fortiguard override-setting")
LOG_OVERRIDE = re.compile(r"log [a-z0-9-]+ override-setting")
# config log setting of a VDOM: the switches that let the VDOM use its own override-setting
LOG_OVERRIDE_SWITCHES = {"faz-override": "log fortianalyzer override-setting",
                         "syslog-override": "log syslogd override-setting"}
LOG_EXPOSED = "fortios_safeguard_log_exposed"
LOG_GUARDED_TABLES = IPSEC_UPDATE_TABLES
LOG_READER_PROFILE = "super_admin"
# the accounts whose access profile is named in their entry
LOG_ACCOUNT_TABLES = (("system admin", "administrator"), ("system api-user", "REST API user"),
                      ("system sso-admin", "SSO administrator"),
                      ("system sso-forticloud-admin", "FortiCloud SSO administrator"),
                      ("system sso-fortigate-cloud-admin", "FortiGate Cloud SSO administrator"))
# The access profile groups that may read system automation-action. The FortiOS 7.6 CLI reference and administration
# guide do not name the group of the automation objects; a Fortinet technical tip ties the Automation page to the
# System permission (sysgrp), and the GUI lists it under Security Fabric (secfabgrp). Both must be none; a custom
# sysgrp passes only when every permission of its sysgrp-permission is none (unknown permission = refused).
CONFIG_READER_GROUPS = ("sysgrp", "secfabgrp")
# Administrative SAML SSO (config system saml, status enable) signs in administrators without an entry in system
# sso-admin with its default-profile; the safeguard passes only when that profile is super_admin.
SSO_SAML = "system saml"
SYSGRP_EXECUTE = ("system-execute-ssh", "system-execute-telnet")


def _profile_exposure(item) -> list:
    """What an access profile (not super_admin) lets its accounts read of the token: the event log or the automation
    action. Empty when it reads neither; an unknown or custom value that is not none counts as a reader."""
    reads = []
    loggrp = item.value("loggrp", "none")
    if loggrp != "none":
        reads.append("the event log (loggrp %s)" % loggrp)
    for group in CONFIG_READER_GROUPS:
        access = item.value(group, "none")
        if group == "sysgrp" and access == "custom":
            custom = item.section("sysgrp-permission")
            granted = sorted("%s %s" % (name, attr.value()) for name, attr in
                             ({} if custom is None else custom.attrs).items()
                             if not attr.unset and attr.value() != "none"
                             and not (name in SYSGRP_EXECUTE and attr.value() in ("enable", "disable")))
            if custom is None or custom.sub or custom.entries or granted:
                reads.append("the automation action (sysgrp custom: %s)" % (", ".join(granted) or "unreadable"))
        elif access != "none":
            reads.append("the automation action (%s %s)" % (group, access))
    return reads


def _export_exposure(snapshot) -> list:
    reasons = []
    sections = snapshot.root.sub
    names = [*LOG_EXPORTS, *LOG_OVERRIDES,
             *sorted(name for name in sections if LOG_OVERRIDE.fullmatch(name) and name not in LOG_OVERRIDES)]
    for section in names:
        node = sections.get(section)
        status = "disable" if node is None else node.value("status", "disable")
        if status != "disable":
            reasons.append("%s sends the event log off the device (status %s)" % (section, status))
    setting = sections.get("log setting")
    for switch, section in LOG_OVERRIDE_SWITCHES.items():
        if setting is not None and setting.value(switch, "disable") != "disable" and section not in sections:
            reasons.append("log setting has %s %s but the configuration shows no %s"
                           % (switch, setting.value(switch), section))
    return reasons


def safeguard_log_exposure(snapshot) -> list:
    """What lets the safeguard token leave the authorised circle: an enabled log export (global or of a VDOM), an
    administrator or REST API user (not super_admin) whose access profile reads the log or the automation action or
    cannot be read, an enabled administrator SAML SSO whose default-profile is not super_admin (or is not shown), or
    VDOM exports the snapshot cannot show. Empty when none does."""
    if getattr(snapshot, "vdom", None) is not None:
        return ["the device runs with multiple VDOMs; the log exports of the other VDOMs cannot be verified from the"
                " configuration of VDOM %s" % snapshot.vdom]
    reasons = _export_exposure(snapshot)
    saml = snapshot.root.sub.get(SSO_SAML)
    if saml is not None and saml.value("status", "disable") != "disable":
        default = saml.value("default-profile")
        if default != LOG_READER_PROFILE:
            reasons.append("administrator SAML SSO (%s status %s) signs in new SSO administrators with default-profile"
                           " %s, not %s" % (SSO_SAML, saml.value("status"), default or "- (not shown)",
                                            LOG_READER_PROFILE))
    profiles = snapshot.entries("system accprofile") or {}
    for table, label in LOG_ACCOUNT_TABLES:
        for name, entry in sorted((snapshot.entries(table) or {}).items()):
            profile = entry.value("accprofile")
            if entry.value("accprofile-override", "disable") != "disable":
                reasons.append("%s %s takes its access profile from the remote server (accprofile-override)"
                               % (label, name))
                continue
            if profile == LOG_READER_PROFILE:
                continue
            item = profiles.get(profile) if profile else None
            reads = (["the event log and the automation action (access profile unreadable)"] if item is None
                     else _profile_exposure(item))
            if reads:
                reasons.append("%s %s with access profile %s can read %s"
                               % (label, name, profile or "-", "; ".join(reads)))
    return reasons


def safeguard_log_exposure_text(text: str, *, requests: AdminRequests) -> list:
    """safeguard_log_exposure of a configuration text: a configuration with VDOMs enabled is refused before parsing,
    because the exports of every VDOM would have to be verified and a profile snapshot holds at most one VDOM."""
    first = text.lstrip("\ufeff").split("\n", 1)[0].strip()
    match = HEADER.match(first)
    lines = text.split("\n", 2)
    if (match is not None and match["vdom"] != "0") or (
            len(lines) > 1 and lines[1].startswith(fortios_write_scope.MARKER)):
        return ["the device runs with multiple VDOMs; the log exports set in its VDOMs (log ... override-setting)"
                " cannot be verified from the snapshot"]
    return safeguard_log_exposure(Snapshot(text, requests=requests))


SERVICE_TABLE = "firewall service custom"
SERVICE_PORTS = ("tcp-portrange", "udp-portrange")
SERVICE_DEFAULT_PROTOCOL = "TCP/UDP/UDP-Lite/SCTP"
# the attributes each protocol of the profile takes (measured on FortiGate-60F 7.6.8 build3744): ICMP prints
# "unset icmptype"/"unset icmpcode" while they are empty, IP omits protocol-number 0 (any protocol)
SERVICE_FIELDS = {SERVICE_DEFAULT_PROTOCOL: SERVICE_PORTS, "ICMP": ("icmptype", "icmpcode"),
                  "IP": ("protocol-number",)}
SERVICE_CONTROLS = ("protocol",)
SERVICE_MAX_RANGES = 16
# ICMP, IP and more than one port range per protocol were measured on this build only (1.0.16); the REST inverse
# of these shapes (webhook safeguard from 8.0.1) is not verified
SERVICE_SHAPES_FIRMWARE = "7.6.8 build3744"
PORT_RANGE = re.compile(r"([0-9]{1,5})(?:-([0-9]{1,5}))?")


def _port_range(value: str) -> bool:
    parts = value.split(":")
    if len(parts) > 2:
        return False
    for part in parts:
        match = PORT_RANGE.fullmatch(part)
        if match is None:
            return False
        low = int(match.group(1))
        high = low if match.group(2) is None else int(match.group(2))
        if not 1 <= low <= high <= 65535:
            return False
    return True


def _port_ranges(value: str) -> bool:
    """One or more port ranges separated by single spaces, as FortiOS prints them (set tcp-portrange 80 443)."""
    items = value.split(" ")
    return 1 <= len(items) <= SERVICE_MAX_RANGES and all(_port_range(item) for item in items)


def _service_set(state, name) -> bool:
    value = (state or {}).get(name)
    return value not in (None, "") and not (name == "protocol-number" and value == "0")


def service_unset_shown(entry, name) -> bool:
    """FortiOS 7.6.8 shows the empty type and code of an ICMP custom service as "unset icmptype"/"unset icmpcode"
    (measured); these lines are the absent attribute, not configuration outside the profile."""
    return (entry.path[:1] == (SERVICE_TABLE,) and name in SERVICE_FIELDS["ICMP"]
            and entry.value("protocol") == "ICMP")


def service_shape(state) -> bool:
    """True for a service the 1.0.16 profile added: protocol ICMP or IP, or more than one range of a protocol."""
    state = state or {}
    return (state.get("protocol", SERVICE_DEFAULT_PROTOCOL) != SERVICE_DEFAULT_PROTOCOL
            or any(" " in (state.get(name) or "") for name in SERVICE_PORTS)
            or any(_service_set(state, name) for name in ("icmptype", "icmpcode", "protocol-number")))


def _service_state(entry) -> dict:
    names = ("protocol", *(name for fields in SERVICE_FIELDS.values() for name in fields))
    return {name: entry.value(name) for name in names if entry.value(name) is not None}


def service_prechecks(snapshot, key: str, after) -> list:
    reasons = []
    entry = (snapshot.entries(SERVICE_TABLE) or {}).get(key)
    states = [state for state in (after, None if entry is None else _service_state(entry)) if state is not None]
    for state in states:
        protocol = state.get("protocol", SERVICE_DEFAULT_PROTOCOL)
        if protocol not in SERVICE_FIELDS:
            reason = "protocol %s is outside the profile (%s)" % (protocol, ", ".join(SERVICE_FIELDS))
            if reason not in reasons:
                reasons.append(reason)
    if after is not None and after.get("protocol", SERVICE_DEFAULT_PROTOCOL) in SERVICE_FIELDS:
        protocol = after.get("protocol", SERVICE_DEFAULT_PROTOCOL)
        foreign = sorted(name for fields in SERVICE_FIELDS.values() for name in fields
                         if name not in SERVICE_FIELDS[protocol] and _service_set(after, name))
        if foreign:
            reasons.append("a service with protocol %s does not take %s" % (protocol, ", ".join(foreign)))
        if protocol == SERVICE_DEFAULT_PROTOCOL and not any(after.get(name) for name in SERVICE_PORTS):
            reasons.append("a TCP/UDP/SCTP service needs tcp-portrange or udp-portrange")
        if protocol == "ICMP" and _service_set(after, "icmpcode") and not _service_set(after, "icmptype"):
            reasons.append("icmpcode needs icmptype")
    for state in states:
        for name in SERVICE_PORTS:
            value = state.get(name)
            if value is not None and not _port_ranges(value):
                reason = ("%s is not one port range low[-high][:low[-high]] or up to %d of them separated by"
                          " single spaces, with ports 1-65535 and low <= high" % (name, SERVICE_MAX_RANGES))
                if reason not in reasons:
                    reasons.append(reason)
    return reasons


def service_support(profile, firmware, before, after, *, profiles: AdminProfiles) -> dict:
    """The tested status of a custom service plan: a shape added in 1.0.16 counts as tested on its measured build only.
    From 8.0.1 the change is returned through the REST API (webhook safeguard), whose inverse of these shapes is not
    verified: such a plan is refused before any write."""
    new_shape = any(service_shape(state) for state in (before, after) if state is not None)
    if new_shape and webhook_firmware(firmware):
        raise Rejected(["the webhook safeguard of FortiOS %s cannot return a custom service with protocol ICMP or IP"
                        " or with more than one port range: its REST inverse is not verified (technical limit, not an"
                        " untested version)" % firmware], reason_codes=[NO_REST_INVERSE])
    measured = replace(profile, versions=(SERVICE_SHAPES_FIRMWARE,)) if new_shape else profile
    return profiles.firmware_support(measured, firmware)


def protected_interfaces(snapshot, protected) -> set:
    protected = protected or {}
    guarded = set(protected.get(INTERFACE_TABLE, ())) | set(protected.get("interface", ()))
    return protected_closure(snapshot, guarded)


def dhcp_protected(snapshot, key: str, protected) -> list:
    """A reservation of the DHCP server of a protected system interface (or of an interface built on it) changes the
    address of a client on the management path; Admin never changes it (checklist item 20e)."""
    servers = snapshot.root.section("system dhcp server")
    server = None if servers is None else servers.entries.get(split_nested(DHCP_TABLE, key)[0])
    if server is None:
        return []
    interface = server.value("interface", "")
    if interface.casefold() in protected_interfaces(snapshot, protected):
        return ["the DHCP server serves interface %s on the management path (protected system interface); Admin never"
                " changes its reservations" % interface]
    return []


def dhcp_server_protected(snapshot, before, after, protected) -> None:
    """a DHCP server (or the parent server of an address range) whose interface - before or
    after the change - is protected or built on a protected interface, or is missing from the snapshot, is never
    changed; refused with fortios_service_scope."""
    guarded = protected_interfaces(snapshot, protected)
    interfaces = {name.casefold() for name in (snapshot.entries(INTERFACE_TABLE) or {})}
    reasons = []
    for state in (before, after):
        name = (state or {}).get("interface")
        if not name:
            continue
        if name.casefold() in guarded:
            reasons.append("the DHCP server serves interface %s on the management path (protected system interface)"
                           % name)
        elif name.casefold() not in interfaces:
            reasons.append("the DHCP server names interface %s, which the snapshot does not hold" % name)
    if reasons:
        raise Rejected(sorted(set(reasons)), reason_codes=["fortios_service_scope"])


def dns_prechecks(snapshot, key: str, after) -> list:
    zone, entry_id = split_nested(DNS_TABLE, key)
    if int(entry_id) > 4294967295:
        return ["DNS entry IDs exceed the supported range"]
    zones = snapshot.root.section("system dns-database")
    node = None if zones is None else zones.entries.get(zone)
    if node is None:
        return ["the DNS zone %s does not exist in the snapshot; Admin changes entries of an existing zone only" % zone]
    if node.value("status", "enable") != "enable" or node.value("type", "primary") != "primary":
        return ["the DNS zone %s must be an enabled primary zone" % zone]
    section = node.section("dns-entry")
    current = None if section is None else section.entries.get(entry_id)
    if current is not None and current.value("type", "A") not in ("A", "PTR"):
        return ["entry %s of the zone has type %s; Admin changes only A and PTR entries" % (entry_id, current.value("type"))]
    if after:
        if after.get("type", "A") == "PTR" and "." not in after.get("hostname", ""):
            return ["a PTR entry needs a host name with a domain"]
        for other, entry in ({} if section is None else section.entries).items():
            if other != entry_id and (entry.value("type", "A"), entry.value("hostname"), entry.value("ip")) == (
                    after.get("type", "A"), after.get("hostname"), after.get("ip")):
                return ["the entry duplicates entry %s of the zone" % other]
    return []


def nested_targets(snapshot, table: str, key: str) -> list:
    """The stored keys ("<parent>:<id>") of every object a key "<interface>@<mac>" or "<zone>@<hostname>" names, in
    the snapshot as it is: it validates neither the request nor its changes and never refuses, so the
    secrets of each named object are checked before any other refusal. No match, another key or another table gives
    no target; resolve_nested_key still decides which single object a plan addresses."""
    if table not in NESTED or not isinstance(key, str) or "@" not in key:
        return []
    name, _, ident = key.partition("@")
    parent_table, child_table = NESTED[table]
    attribute = "mac" if table == DHCP_TABLE else "hostname"
    wanted = ident.lower() if table == DHCP_TABLE else ident.casefold()
    parents = snapshot.root.section(parent_table)
    if parents is None:
        return []
    if table == DHCP_TABLE:
        found = [pid for pid, node in parents.entries.items() if node.value("interface") == name]
    else:
        found = [name] if name in parents.entries else []
    targets = []
    for parent in found:
        section = parents.entries[parent].section(child_table)
        for cid, node in ({} if section is None else section.entries).items():
            if (node.value(attribute) or "").casefold() == wanted:
                targets.append("%s:%s" % (parent, cid))
    return targets


def resolve_nested_key(snapshot, table: str, key: str, op: str, changes: dict) -> tuple:
    """Turn "<interface>@<mac>" (DHCP reservation) or "<zone>@<hostname>" (DNS entry) into the stored key
    "<parent>:<id>". A create takes the next free id and carries the named MAC or host name as its attribute; an
    update or a delete needs exactly one matching object. Any other key is returned unchanged."""
    if table not in NESTED or "@" not in key:
        return key, changes
    name, _, ident = key.partition("@")
    parent_table, child_table = NESTED[table]
    attribute = "mac" if table == DHCP_TABLE else "hostname"
    wanted = ident.lower() if table == DHCP_TABLE else ident.casefold()
    parents = snapshot.root.section(parent_table)
    if table == DHCP_TABLE:
        found = [] if parents is None else [pid for pid, node in parents.entries.items()
                                            if node.value("interface") == name]
        if len(found) != 1:
            raise Rejected(["interface %s has %s" % (name, "no DHCP server" if not found else
                                                      "several DHCP servers; name the reservation by server and id")],
                           reason_codes=[VALUE_INVALID if found else OBJECT_MISSING])
        parent = found[0]
    else:
        parent = name if parents is not None and name in parents.entries else None
        if parent is None:
            raise Rejected(["the DNS zone %s does not exist in the snapshot" % name], reason_codes=[OBJECT_MISSING])
    section = parents.entries[parent].section(child_table)
    entries = {} if section is None else section.entries
    matching = [cid for cid, node in entries.items() if (node.value(attribute) or "").casefold() == wanted]
    given = changes.get(attribute)
    if op == "create":
        if given is not None and given.casefold() != wanted:
            raise Rejected(["%s in the changes differs from the %s in the key" % (attribute, attribute)],
                           reason_codes=[VALUE_INVALID])
        if table == DHCP_TABLE and matching:
            raise Rejected(["the MAC %s is already reserved on interface %s (reservation %s)" % (ident, name, matching[0])],
                           reason_codes=[OBJECT_EXISTS])
        number = max([int(cid) for cid in entries if cid.isdigit()] + [0]) + 1
        return "%s:%d" % (parent, number), {**changes, attribute: ident.lower() if table == DHCP_TABLE else ident}
    if attribute in changes:
        raise Rejected(["%s is part of the key %r; to change it address the object by its numeric key" % (attribute, key)],
                       reason_codes=[ATTRIBUTE_UNSUPPORTED])
    if len(matching) != 1:
        raise Rejected(["%s %s names %s; address the object by its numeric key %s:<id>" % (
            "interface" if table == DHCP_TABLE else "zone", name,
            "no object with %s %s" % (attribute, ident) if not matching else "several objects with %s %s" % (attribute, ident),
            parent)], reason_codes=[VALUE_INVALID if matching else OBJECT_MISSING])
    return "%s:%s" % (parent, matching[0]), changes


def prechecks(snapshot, profile, op: str, key: str, after) -> list:
    if profile.table == SERVICE_TABLE:
        return service_prechecks(snapshot, key, after)
    if profile.table == DHCP_TABLE:
        sid, rid = split_nested(profile.table, key)
        if any(int(v) > 4294967295 for v in (sid, rid)):
            return ["DHCP IDs exceed the supported range"]
        servers = snapshot.root.section("system dhcp server")
        server = None if servers is None else servers.entries.get(sid)
        if server is None or server.value("status", "enable") != "enable" or server.value("server-type", "regular") != "regular":
            return ["the DHCP server must exist, be enabled and have regular type"]
        if after:
            try:
                gateway = ipaddress.IPv4Address(server.value("default-gateway", ""))
                network = ipaddress.IPv4Network(str(gateway) + "/" + server.value("netmask", ""), strict=False)
                address = ipaddress.IPv4Address(after["ip"])
                if address not in network or address in (network.network_address, network.broadcast_address, gateway):
                    return ["the reservation must be a usable address in the DHCP subnet"]
            except (ValueError, KeyError):
                return ["the DHCP reservation subnet cannot be evaluated"]
    if profile.table == DNS_TABLE:
        return dns_prechecks(snapshot, key, after)
    return []


def canonical_value(attribute, value, *, requests: AdminRequests) -> str:
    """Preserve FortiOS token boundaries before applying common profile conversions."""
    name = attribute.name
    if attribute.type == "name-list":
        if name in FORTIOS_PORT_VLAN_LISTS:
            if not isinstance(value, list) or len(value) > 128 or not all(
                isinstance(item, str) and FORTIOS_VLAN_NAME.fullmatch(item) for item in value
            ) or len(value) != len({item.casefold() for item in value}):
                raise Rejected(["attribute %s must be a list of distinct FortiLink VLAN interface names" % name],
                               reason_codes=[VALUE_INVALID])
            return requests.group_members_text(value)
        if name in FORTIOS_POLICY_LIST_FIELDS | {"member"}:
            if not isinstance(value, list) or len(value) > 128 or not all(
                isinstance(item, str) and FORTIOS_GROUP_MEMBER.fullmatch(item) for item in value
            ) or len(value) != len(set(value)):
                raise Rejected(["attribute %s must be a list of distinct object names" % name],
                               reason_codes=[VALUE_INVALID])
            return requests.group_members_text(value)
    return profile_request.canonical_value(attribute, value, reject=Rejected)


def _address_fields(profile, state, *, creating=False, requests: AdminRequests) -> list:
    kind = state.get("type", "ipmask")
    required = ADDRESS_FIELDS.get(kind)
    if required is None:
        return ["address type %s is outside the profile" % kind]
    allowed = {"type", "comment", *required}
    if kind == INTERFACE_SUBNET and not creating:
        allowed.add("subnet")
    if set(state) - allowed:
        return ["address type %s does not accept %s" % (kind, ", ".join(sorted(set(state) - allowed)))]
    missing = [name for name in required if name not in state]
    # Normal show omits the subnet when an ipmask uses the default 0.0.0.0/0.
    if missing and (kind != "ipmask" or creating):
        return ["%s needs %s" % ("create" if creating else "address type " + kind, ", ".join(missing))]
    try:
        for name in required:
            if name in state:
                value = state[name].split() if profile.attributes[name].type in LIST_TYPES else state[name]
                canonical_value(profile.attributes[name], value, requests=requests)
    except Rejected as exc:
        return exc.reasons
    if kind == "iprange" and ipaddress.IPv4Address(state["start-ip"]) > ipaddress.IPv4Address(state["end-ip"]):
        return ["start-ip must be less than or equal to end-ip"]
    return []


def address_prechecks(snapshot, profile, op, key, before, after, changes) -> list:
    if profile.table == ADDRESS_TABLE:
        if op == "create":
            return _address_fields(profile, {name: value for name, value in changes.items() if value is not None},
                                   creating=True, requests=snapshot.requests)
        problems = _address_fields(profile, before, requests=snapshot.requests)
        if before.get("type") == INTERFACE_SUBNET:
            if "subnet" in changes:
                return ["the subnet of an interface-subnet address is derived from its interface"]
            if not problems and op == "delete" and before.get("subnet") != _interface_subnet(snapshot, before["interface"]):
                return ["the interface subnet cannot be recreated with its current configured subnet"]
        return problems or (_address_fields(profile, after, requests=snapshot.requests) if after is not None else [])
    state = before if op == "delete" else after
    members = set(l1_fortios.tokenize(state.get("member", "")))
    if not members or (before is not None and not before.get("member")):
        return ["a static address group must retain at least one member"]
    groups = snapshot.entries(GROUP_TABLE)
    known = set(snapshot.entries(ADDRESS_TABLE) or {}) | set(groups or {})
    if key in members or key.casefold() in member_closure(groups, members):
        return ["the group cannot include itself directly or through another group"]
    if members - known:
        return ["the group names a member missing from the visible snapshot"]
    return []


def _interface_subnet(snapshot, name) -> str:
    entry = (snapshot.entries(INTERFACE_TABLE) or {}).get(name)
    network = _network(entry.value("ip", "")) if entry is not None and entry.value("mode", "static") == "static" else None
    if network is None or network.prefixlen == 0:
        raise Rejected(["interface %r has no static IPv4 subnet in the visible snapshot" % name],
                       reason_codes=[OBJECT_MISSING if entry is None else OUTSIDE_PROFILE])
    return "%s %s" % (network.network_address, network.netmask)


def predict_interface_subnet(snapshot, key, state) -> None:
    if "interface" not in state:
        raise Rejected(["create needs interface"], reason_codes=[VALUE_INVALID])
    name = state["interface"]
    for other, entry in (snapshot.entries(ADDRESS_TABLE) or {}).items():
        if other != key and entry.value("type") == INTERFACE_SUBNET and entry.value("interface") == name:
            raise Rejected(["interface %r already has an interface-subnet address object" % name],
                           reason_codes=[OBJECT_EXISTS])
    state["subnet"] = _interface_subnet(snapshot, name)


ADDRESS_POLICY_FIELDS = ("srcaddr", "dstaddr")


def policy_only_references(snapshot, key: str) -> bool:
    """True when the address is referenced only as a member of address groups and in srcaddr/dstaddr of firewall
    policies, and each group that holds it (directly or through another group) is referenced the same way only. Any
    other reference (a VIP, a route, a local-in policy, SD-WAN, ...) keeps the subnet of a referenced address fixed."""
    holders = containing_groups(snapshot.entries(GROUP_TABLE), key)
    for table, name in ((ADDRESS_TABLE, key), *((GROUP_TABLE, group) for group in sorted(holders))):
        for reference in snapshot.references(table, name):
            path, _, attribute = reference.rpartition(": ")
            parts = path.split(" / ")
            allowed = (len(parts) == 2 and ((parts[0] == GROUP_TABLE and attribute == "member")
                                            or (parts[0] == POLICY_TABLE and attribute in ADDRESS_POLICY_FIELDS)))
            if not allowed:
                return False
    return True


def referenced_subnet_change(snapshot, profile, op, key, before, after) -> bool:
    """A subnet change of an address that policies or address groups use."""
    return (profile.table == ADDRESS_TABLE and op == "update" and before is not None and after is not None
            and before.get("subnet") != after.get("subnet") and bool(snapshot.references(ADDRESS_TABLE, key)))


# A rename is an update of a firewall address whose only change is the attribute "name". Measured on FortiGate-60F
# 7.6.8 build3744 (2026-12-02): "rename "a" to "b"" in config firewall address moves the member of an address group and
# the srcaddr/dstaddr of a firewall policy to the new name in one step, keeps the uuid of the address, and the reverse
# rename returns the configuration exactly; a name an address group holds fails with -163 (node_check_object fail), the
# name of an existing address asks "this operation will overwrite the entry! (y/n)". Admin refuses both before any write.
RENAME = "name"
RENAME_PLACEHOLDER = "\x00address"
# the references a rename carries over, as measured: the members of address groups and srcaddr/dstaddr of policies
RENAME_REFERENCES = ((GROUP_TABLE, ("member",)), ("firewall policy", ADDRESS_POLICY_FIELDS))


def rename_request(profile, op, changes) -> bool:
    """A request that renames a firewall address; a name next to other changes or on create/delete is
    refused."""
    if profile.platform != "fortios" or profile.table != ADDRESS_TABLE or RENAME not in (changes or {}):
        return False
    if op != "update":
        raise Rejected(["a firewall address is named by its key; %s takes no name attribute" % op],
                       reason_codes=[ATTRIBUTE_UNSUPPORTED])
    if set(changes) != {RENAME}:
        raise Rejected(["a firewall address rename is a separate request: it changes only the name"],
                       reason_codes=[VALUE_INVALID])
    return True


def rename_plan(plan) -> bool:
    """The stored plan renames a firewall address: both predicted states carry the name and the names differ."""
    if not isinstance(plan, dict) or plan.get("platform") != "fortios" or plan.get("table") != ADDRESS_TABLE \
            or plan.get("op") != "update":
        return False
    predicted = plan.get("predicted")
    before, after = (predicted.get("before"), predicted.get("after")) if isinstance(predicted, dict) else (None, None)
    return (isinstance(before, dict) and isinstance(after, dict) and RENAME in before and RENAME in after
            and before[RENAME] != after[RENAME])


def rename_state(state: dict, name: str, uuid) -> dict:
    """The state of a renamed address: its profile attributes, its name and its uuid (the identity the rename keeps)."""
    if uuid is None:
        raise Rejected(["the firewall address has no readable uuid; a rename cannot prove it keeps the object"],
                       reason_codes=[OUTSIDE_PROFILE])
    return {**state, RENAME: name, "uuid": uuid}


def rename_prechecks(snapshot, key: str, new: str, protected) -> list:
    """The refusals of a rename before any write: an invalid or equal name, a name of another object of the address
    name space (address, address group, VIP, VIP group) or any other use of the name in the configuration, a
    protected new name, and any reference the rename would not carry over as measured (anything but a group member
    and srcaddr/dstaddr of a firewall policy), or one in a protected policy or group."""
    reasons = []
    if new == key:
        return ["the new name equals the current name"]
    if new.casefold() == key.casefold():
        return ["the new name differs from the current one only in letter case; rename it in two steps"]
    if new.casefold().startswith("netops-enroll-"):
        return ["the enrollment object namespace is reserved"]
    guarded = {name.casefold() for name in (protected or {}).get(ADDRESS_TABLE, ())}
    if new.casefold() in guarded:
        reasons.append("the new name %r is protected" % new)
    if snapshot.in_use(new, ADDRESS_TABLE):
        reasons.append("name %r is already used in the configuration (an address, address group, VIP or a reference);"
                       " FortiOS would refuse it or ask to overwrite the entry" % new)
    allowed = dict(RENAME_REFERENCES)
    guarded_policies = {str(item) for item in (protected or {}).get(POLICY_TABLE, ())}
    guarded_groups = {name.casefold() for name in (protected or {}).get(GROUP_TABLE, ())}
    for reference in snapshot.references(ADDRESS_TABLE, key):
        path, _, attribute = reference.rpartition(": ")
        parts = path.split(" / ")
        if len(parts) != 2 or attribute not in allowed.get(parts[0], ()):
            reasons.append("the address is referenced by %s, which a rename does not carry over as measured"
                           % reference)
        elif parts[0] == POLICY_TABLE and parts[1] in guarded_policies:
            reasons.append("the address is used by the protected firewall policy %s" % parts[1])
        elif parts[0] == GROUP_TABLE and parts[1].casefold() in guarded_groups:
            reasons.append("the address is a member of the protected address group %s" % parts[1])
    return reasons


def predict_rename(tree, old: str, new: str) -> None:
    """The parsed configuration after a rename: the address under its new name in its place, and the references it
    carries over (RENAME_REFERENCES) renamed in their place, as measured."""
    section = tree.section(ADDRESS_TABLE)
    entry = section.entries[old]
    entry.path = (ADDRESS_TABLE, new)
    section.entries = {new if name == old else name: node for name, node in section.entries.items()}
    folded = old.casefold()
    for table, attributes in RENAME_REFERENCES:
        for node in (tree.section(table).entries.values() if tree.section(table) is not None else ()):
            for attribute in attributes:
                attr = node.attrs.get(attribute)
                if attr is not None and any(item.casefold() == folded for item in attr.values):
                    node.attrs[attribute] = replace(attr, values=tuple(new if item.casefold() == folded else item
                                                                       for item in attr.values))


def render_rename(old: str, new: str) -> list:
    return ["config " + ADDRESS_TABLE, "    rename %s to %s" % (_quoted(old), _quoted(new)), "end"]


def rename_support(profile, firmware, *, profiles: AdminProfiles) -> dict:
    """A rename is measured on FortiOS 7.6.8 build3744 only; any other build is untested (never refused for it)."""
    return profiles.firmware_support(replace(profile, versions=(G21_FIRMWARE,)), firmware)


def rename_references(snapshot, name: str) -> list:
    """The references a rename carries over, as "table / id: attribute" (the readback shows them under the new name)."""
    return [reference for reference in snapshot.references(ADDRESS_TABLE, name)
            if reference.rpartition(": ")[0].split(" / ")[0] in dict(RENAME_REFERENCES)]


def address_policy_impact(snapshot, profile, op, key, before, after, protected, impact, undo, firmware) -> list:
    """The policy rules of a subnet change of a referenced address: a protected policy that uses the address (directly
    or through an address group) refuses the change, an active one needs endpoint_impact naming the address. From
    8.0.1 the change would be returned through the REST API, which is not verified for it: refused before any write."""
    if not referenced_subnet_change(snapshot, profile, op, key, before, after):
        return []
    if webhook_firmware(firmware):
        raise Rejected(["the webhook safeguard of FortiOS %s cannot return a subnet change of a referenced address: its"
                        " REST inverse is not verified (technical limit, not an untested version)" % firmware],
                       reason_codes=[NO_REST_INVERSE])
    guarded, active = group_policy_use(snapshot, key, protected)
    if guarded:
        return ["firewall address %s is used by the protected firewall policies %s" % (key, ", ".join(guarded))]
    if active and impact != key and not undo:
        raise Rejected(["firewall address %s is used by the active firewall policies %s: the subnet change alters the"
                        " traffic they match; endpoint_impact naming the address is required"
                        % (key, ", ".join(active))], reason_codes=["fortios_policy_impact_required"])
    return []


def address_support(profile, firmware, op, before, after, *, referenced_subnet=False, profiles: AdminProfiles) -> dict:
    if profile.table == ADDRESS_TABLE:
        new_operation = referenced_subnet or any(state is not None and state.get("type", "ipmask") != "ipmask"
                                                 for state in (before, after))
    else:
        new_operation = op != "update" or before.get("comment") != after.get("comment")
    measured_profile = replace(profile, versions=(G21_FIRMWARE,)) if new_operation else profile
    return profiles.firmware_support(measured_profile, firmware)


INTERFACE_TABLE = "system interface"
ROUTE_TABLE = "router static"
NETWORK_TABLES = (INTERFACE_TABLE, ROUTE_TABLE)
# allowaccess beyond ping (https, ssh, http, telnet, fgfm, snmp, fabric, ...) marks a management interface
UNMANAGED_ACCESS = ("ping",)
# the access a VLAN interface of the profile may take (FOS-15): ping and SNMP polling. The exception holds only for a
# VLAN the profile owns (role undefined on a parent off the management path) and only for its create, its delete and
# a change of allowaccess alone; on every other interface, and for any other change, SNMP marks a management interface
# Admin never changes, as it does in the management addresses of the NAT and VIP checks
INTERFACE_PROFILE_ACCESS = ("ping", "snmp")
SEQ_NUM_MAX = 4294967295


def _network(text):
    parts = (text or "").split()
    if len(parts) != 2:
        return None
    try:
        return ipaddress.IPv4Interface("%s/%s" % tuple(parts)).network
    except ValueError:
        return None


def profile_vlan_access(interfaces, op, key, before, after, closure) -> bool:
    """True when SNMP polling next to ping is the access of a VLAN the profile owns (FOS-15): a VLAN (parent interface
    and vlanid) with role undefined whose parent is off the management path, and the change is its create, its delete
    or a change of allowaccess alone. Any other interface with SNMP stays a management interface."""
    if op == "create":
        state = after or {}
        parent, vlanid, role = state.get("interface"), state.get("vlanid"), "undefined"
    else:
        entry = interfaces.get(key)
        if entry is None:
            return False
        parent, vlanid, role = entry.value("interface"), entry.value("vlanid"), entry.value("role", "undefined")
        if op == "update":
            changed = {name for name in set(before or {}) | set(after or {})
                       if (before or {}).get(name) != (after or {}).get(name)}
            if changed - {"allowaccess"}:
                return False
    return (bool(parent) and vlanid not in (None, "") and role == "undefined" and parent in interfaces
            and parent.casefold() not in closure)


def network_prechecks(snapshot, profile, op, key, before, after, protected) -> list:
    """firewall routing admin: system interface and router static never touch the management path: the protected interfaces, the
    interfaces built on them, the interfaces carrying them, an interface with administrative access, the default
    route, a route through a protected interface or into its subnet or into the destination of a route that leaves
    through a protected interface; no route at all while a protected interface gets its IPv4 address dynamically."""
    reasons = []
    guarded = (protected or {}).get(INTERFACE_TABLE, [])
    interfaces = snapshot.entries(INTERFACE_TABLE) or {}
    if not guarded:
        reasons.append("changes of %s need protected system interface (the management path) in the device"
                       " configuration" % profile.table)
    for name in guarded:
        if name not in interfaces:
            reasons.append("protected interface %s is missing from the snapshot" % name)
    if reasons:
        return reasons
    closure = protected_closure(snapshot, guarded)
    shown = sorted(name for name in interfaces if name.casefold() in closure)
    # a protected interface that gets its IPv4 address from DHCP or PPPoE (mode other than static) has no subnet in the
    # configuration (an ip it shows is not the one in use), and no read of Admin shows the assigned one
    dynamic = [(name, interfaces[name].value("mode", "static")) for name in shown]
    dynamic = [(name, mode) for name, mode in dynamic if mode != "static"]
    protected_nets = [(name, _network(interfaces[name].value("ip"))) for name in shown
                      if name not in dict(dynamic)]
    protected_nets = [(name, net) for name, net in protected_nets if net is not None]
    if profile.table == INTERFACE_TABLE:
        if key.casefold() in closure:
            reasons.append("interface %s is on the management path (protected system interface); Admin never changes"
                           " it" % key)
        elif op != "create":
            carried = sorted(name for name in shown if name.casefold() in protected_closure(snapshot, [key])
                             and name.casefold() != key.casefold())
            if carried:
                reasons.append("interface %s carries the protected interfaces %s; Admin never changes it"
                               % (key, ", ".join(carried)))
        allowed = (INTERFACE_PROFILE_ACCESS if profile_vlan_access(interfaces, op, key, before, after, closure)
                   else UNMANAGED_ACCESS)
        for side in (before, after):
            access = set(str((side or {}).get("allowaccess", "")).split()) - set(allowed)
            if access:
                reasons.append("interface %s allows administrative access (%s); Admin never changes a management"
                               " interface" % (key, " ".join(sorted(access))))
                break
        if op == "create":
            parent = after.get("interface", "")
            if parent not in interfaces:
                reasons.append("the parent interface %s is missing from the snapshot" % parent)
            elif parent.casefold() in closure:
                reasons.append("the parent interface %s is on the management path (protected system interface)"
                               % parent)
        address = (after or {}).get("ip")
        net = _network(address)
        if net is not None and address != (before or {}).get("ip"):
            for name, entry in interfaces.items():
                other = _network(entry.value("ip"))
                if name != key and other is not None and other.overlaps(net):
                    reasons.append("ip %s overlaps the subnet of interface %s" % (address, name))
                    break
    else:
        if op == "create" and int(key) > SEQ_NUM_MAX:
            reasons.append("the route sequence number exceeds %d" % SEQ_NUM_MAX)
        # a default route through the management path stays protected by itself (its device and its dst refuse any
        # change of it); every destination overlaps 0.0.0.0/0, so it does not refuse the other routes. A route through
        # the SD-WAN zone of a protected member leaves through the management path too, and a route to a firewall
        # address (dstaddr) is no default route: its destination is the subnet of that address
        guarded_routes, unresolved = management_routes(snapshot, ROUTE_TABLE, key, closure)
        guarded_routes = [(seq, net) for seq, net in guarded_routes if net is None or net.prefixlen != 0]
        if dynamic:
            # fail-closed: the destination of any route may lie in that subnet (the network Admin may reach the device
            # from) and take its traffic away from the management path; Admin cannot check it, so it changes no route
            reasons.append("protected interface %s gets its IPv4 address dynamically: its subnet is neither in the"
                           " configuration nor in any read of Admin, so Admin cannot check a route destination against"
                           " it and does not change router static"
                           % ", ".join("%s (mode %s)" % item for item in dynamic))
        if unresolved:
            reasons.append("route %s leaves through the management path to a destination Admin cannot resolve"
                           " (a firewall address that is no subnet, a group or an Internet Service); Admin does not"
                           " plan routes beside it" % ", ".join(unresolved))
        for side in (before, after):
            if not side:
                continue
            device = side.get("device", "")
            dst = _network(side.get("dst", "0.0.0.0 0.0.0.0"))
            if device.casefold() in closure:
                reasons.append("the route leaves through interface %s on the management path (protected system"
                               " interface)" % device)
            if dst is None or dst.prefixlen == 0:
                reasons.append("Admin never changes a default route")
                continue
            for name, net in protected_nets:
                if dst.overlaps(net):
                    reasons.append("the route destination %s overlaps the subnet of protected interface %s"
                                   % (dst, name))
            for seq, net in guarded_routes:
                if net is not None and dst.overlaps(net):
                    reasons.append("the route destination %s overlaps route %s that leaves through the management"
                                   " path" % (dst, seq))
        if after and after.get("device") not in interfaces:
            reasons.append("the route names an interface missing from the snapshot")
    return list(dict.fromkeys(reasons))


ROUTE6_TABLE = "router static6"
# the destination of a static route given by name instead of dst: the address table and its subnet attribute
NAMED_DESTINATION = {"router static": ("firewall address", "subnet", "ipmask"),
                     "router static6": ("firewall address6", "ip6", "ipprefix")}
# the destinations of router static given by an Internet Service database entry instead of dst: internet-service (id),
# internet-service-custom and internet-service-fortiguard (FortiOS 7.6.6 and 8.0.0 CLI reference, config router static;
# router static6 has none) and internet-service-id of older builds. Every attribute of that prefix is such a destination,
# also one a later build adds: Admin cannot place it, so a route that names one has no resolved destination
ROUTE_INTERNET_SERVICE = "internet-service"


def management_zones(snapshot, closure) -> set:
    """The SD-WAN zones (casefolded) with a member on the management path."""
    return {zone.casefold() for interface, zone in sdwan_zones(snapshot)["members"].items()
            if interface.casefold() in closure}


def route_through(entry, closure, zones) -> bool:
    """A static route leaves through the management path: its device, or an SD-WAN zone with a protected member."""
    return ((entry.value("device") or "").casefold() in closure
            or any(zone.casefold() in zones for zone in entry.values("sdwan-zone")))


def route_destination(snapshot, table, entry):
    """(network, resolved) of a static route: dst (the default when omitted), or the subnet of the firewall address
    named by dstaddr; resolved is False for a destination Admin cannot place (a group, a range, an FQDN, an Internet
    Service of any database: internet-service, -custom, -fortiguard, -id; several names)."""
    address_table, attribute, kind = NAMED_DESTINATION[table]
    parse = _network if table == ROUTE_TABLE else _network6
    if any(name.startswith(ROUTE_INTERNET_SERVICE) for name in entry.attrs):
        return None, False
    names = list(entry.values("dstaddr")) if "dstaddr" in entry.attrs else []
    if not names:
        return parse(entry.value("dst", "0.0.0.0 0.0.0.0" if table == ROUTE_TABLE else "::/0")), True
    address = (snapshot.entries(address_table) or {}).get(names[0]) if len(names) == 1 else None
    if address is None or address.value("type", kind) != kind:
        return None, False
    network = parse(address.value(attribute, ""))
    return (network, True) if network is not None else (None, False)


def management_routes(snapshot, table, key, closure):
    """([(seq, network)], [seq unresolved]) of the other static routes of table that leave through the management
    path (device or SD-WAN zone)."""
    zones = management_zones(snapshot, closure)
    found, unresolved = [], []
    for seq, entry in (snapshot.entries(table) or {}).items():
        if seq == key or not route_through(entry, closure, zones):
            continue
        network, resolved = route_destination(snapshot, table, entry)
        if not resolved:
            unresolved.append(seq)
        else:
            found.append((seq, network))
    return found, unresolved


def _network6(text):
    try:
        return ipaddress.IPv6Network((text or "").strip(), strict=False)
    except ValueError:
        return None


def interface_networks6(entry) -> list:
    """The IPv6 prefixes of an interface: ip6-address and the ip6-extra-addr entries of its config ipv6 section."""
    section = entry.section("ipv6")
    if section is None:
        return []
    texts = [section.value("ip6-address", "")]
    extra = section.section("ip6-extra-addr")
    texts += [] if extra is None else [name for name in extra.entries] + [
        node.value("prefix", "") for node in extra.entries.values()]
    networks = [_network6(text) for text in texts]
    return [network for network in networks if network is not None and network.prefixlen > 0]


def management_ipv4(address, check_address) -> bool:
    """the sessions of Admin run over IPv4 only when the device address and the check
    address (or the device address when no check address is configured) are IPv4 literals."""
    try:
        for text in (address, check_address or address):
            ipaddress.IPv4Address(text)
    except (ValueError, TypeError):
        return False
    return True


def route6_prechecks(snapshot, key, before, after, protected, *, address=None, check_address=None) -> None:
    """router static6 follows the rules of router static for the state before and after the
    change: no default route, no protected device, no destination into an IPv6 subnet of a protected interface or into
    the destination of another static6 that leaves through one, the shape of a blackhole route, and management over
    IPv4 literals. Refused with fortios_route6_protected, in the preview, the apply and the undo.

    The management rule (f) needs the device address, which the table hook (TableHooks.prechecks, route6_hook) does
    not get: with address None it is left to exec_fortios.plan_prechecks, which checks it for every plan of a
    registered router static6 (preview, apply and undo) where the device is known."""
    guarded = protected_interfaces(snapshot, protected)
    interfaces = snapshot.entries(INTERFACE_TABLE) or {}
    reasons = []
    if address is not None and not management_ipv4(address, check_address):
        reasons.append("an IPv6 static route is changed only while Admin reaches the device over IPv4 literals"
                       " (address and check_address)")
    protected_networks = [network for name, entry in interfaces.items() if name.casefold() in guarded
                          for network in interface_networks6(entry)]
    # the other routes through the management path (device or SD-WAN zone with a protected member); a default route
    # among them does not refuse the others (router static6 hides them, see fortios_tab_ipv6)
    found, unresolved = management_routes(snapshot, ROUTE6_TABLE, key, guarded)
    protected_routes = [network for _seq, network in found if network is not None and network.prefixlen > 0]
    if unresolved:
        reasons.append("IPv6 route %s leaves through the management path to a destination Admin cannot resolve"
                       % ", ".join(unresolved))
    for state in (before, after):
        if state is None:
            continue
        destination = _network6(state.get("dst", "::/0"))
        device = state.get("device") or ""
        blackhole = state.get("blackhole", "disable") == "enable"
        if destination is None:
            reasons.append("the IPv6 destination is not a prefix")
            continue
        if destination.prefixlen == 0:
            reasons.append("the IPv6 default route ::/0 is never changed")
        if blackhole and (device or state.get("gateway")):
            reasons.append("a blackhole IPv6 route has neither device nor gateway")
        if not blackhole and not device:
            reasons.append("an IPv6 route needs a device unless it is a blackhole route")
        if device and device.casefold() in guarded:
            reasons.append("the IPv6 route leaves through %s on the management path (protected system interface)"
                           % device)
        if device and not blackhole and device not in interfaces:
            reasons.append("the IPv6 route names device %s, which the snapshot does not hold" % device)
        if any(destination.overlaps(network) for network in protected_networks):
            reasons.append("the IPv6 destination %s overlaps a subnet of a protected interface" % destination)
        if any(route is not None and destination.overlaps(route) for route in protected_routes):
            reasons.append("the IPv6 destination %s overlaps a route through a protected interface" % destination)
    if reasons:
        raise Rejected(sorted(set(reasons)), reason_codes=["fortios_route6_protected"])


def route6_hook(snapshot, profile, op, key, before, after, protected, impact, undo) -> list:
    """IPv6 static route prechecks with the TableHooks signature.
    exec_fortios.plan_prechecks also checks the management path. Raises Rejected with fortios_route6_protected."""
    route6_prechecks(snapshot, key, before, after, protected)
    return []


POLICY_TABLE = "firewall policy"
POLICYID_MAX = 4294967294
SAFEGUARD_SCRIPT_LIMIT = 1023
POLICY_REFERENCES = (
    ("srcaddr", ("firewall address", "firewall addrgrp"), ("all",)),
    ("dstaddr", ("firewall address", "firewall addrgrp", VIP_TABLE, VIP_GROUP_TABLE), ("all",)),
    ("srcaddr6", ("firewall address6", "firewall addrgrp6"), ("all", "all6")),
    ("dstaddr6", ("firewall address6", "firewall addrgrp6"), ("all", "all6")),
    ("service", ("firewall service custom", "firewall service group"), ()),
    ("schedule", ("firewall schedule onetime", "firewall schedule recurring", "firewall schedule group"),
     ("always",)),
    ("poolname", (POOL_TABLE,), ()),
    ("groups", ("user group",), ()),
    ("users", ("user local",), ()),
    ("internet-service-group", ("firewall internet-service-group",), ()),
    ("internet-service-custom", ("firewall internet-service-custom",), ()),
    ("internet-service-custom-group", ("firewall internet-service-custom-group",), ()),
)
POLICY_PROFILES = {
    "ssl-ssh-profile": ("firewall ssl-ssh-profile", ("no-inspection", "certificate-inspection", "deep-inspection")),
    "webfilter-profile": ("webfilter profile", ("default",)),
    "av-profile": ("antivirus profile", ()),
    "ips-sensor": ("ips sensor", ()),
    "application-list": ("application list", ()),
    "dnsfilter-profile": ("dnsfilter profile", ()),
}
POLICY_ISDB_FIELDS = ("internet-service-name", "internet-service-group",
                      "internet-service-custom", "internet-service-custom-group")
POLICY_MATCH_FIELDS = {"srcaddr", "dstaddr", "srcaddr6", "dstaddr6", "service", "internet-service", *POLICY_ISDB_FIELDS}
G23_POLICY_FIELDS = {*POLICY_PROFILES, *POLICY_ISDB_FIELDS, "ippool", "poolname", "groups", "users",
                     "srcaddr6", "dstaddr6", "internet-service"}
MISSING_OBJECT = "the policy names an object missing from the visible snapshot"
SDWAN_DEFAULT_ZONE = "virtual-wan-link"


def _entry_names(snapshot, table):
    entries = snapshot.entries(table)
    return set() if entries is None else set(entries)


def valid_policy_id(value):
    return isinstance(value, str) and re.fullmatch(r"[1-9][0-9]{0,9}", value) is not None and int(value) <= POLICYID_MAX


def policy_order(section, text):
    if (section is None or section.attrs or section.sub or "--More--" in text
            or not all(valid_policy_id(key) for key in section.entries)
            or any(path[:1] == (POLICY_TABLE,) for path in _repetitions(text))):
        raise Rejected(["the policy order could not be read completely"], reason_codes=["fortios_policy_order_unreadable"])
    return list(section.entries)


def policy_move_digest(entry):
    def body(node):
        return (
            sorted((name, attr.values, attr.unset) for name, attr in node.attrs.items()),
            sorted((name, body(child)) for name, child in node.sub.items()),
            [(name, body(child)) for name, child in node.entries.items()],
        )
    return hashlib.sha256(json.dumps(body(entry), ensure_ascii=True).encode("ascii")).hexdigest()


def policy_position(op, changes):
    attributes = dict(changes)
    positions = {name: attributes.pop(name) for name in ("before", "after") if name in attributes}
    if (len(positions) > 1 or (op == "move" and (not positions or attributes))
            or (positions and op not in ("create", "move"))):
        raise Rejected(["a policy move requires exactly one of before or after; creation may also specify one"],
                       reason_codes=[VALUE_INVALID])
    position = next(iter(positions.items()), None)
    if position is not None:
        direction, anchor = position
        anchor = str(anchor) if type(anchor) is int else anchor
        if not valid_policy_id(anchor):
            raise Rejected(["the position anchor must be a valid policy ID"], reason_codes=[VALUE_INVALID])
        position = direction, anchor
    return attributes, position


def valid_policy_uuid(value):
    return isinstance(value, str) and re.fullmatch(
        r"[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}", value
    ) is not None


def object_uuid(value):
    return value.lower() if valid_policy_uuid(value) else None


def require_policy_uuid(value):
    if not valid_policy_uuid(value):
        raise Rejected(["the original firewall policy UUID is unavailable; its identity cannot be restored"],
                       reason_codes=[OUTSIDE_PROFILE])
    return value.lower()


def policy_restore_attributes(profile, before):
    attributes = {name: value for name, value in before.items() if name != "uuid"}
    for name, attribute in profile.attributes.items():
        if attribute.required_on_create:
            attributes.setdefault(name, attribute.default)
    if attributes.get("action") == "deny":
        attributes.setdefault("logtraffic", "disable")
    return attributes


def policy_support(profile, snapshot, op, changes, before, after, *, profiles: AdminProfiles):
    destinations = {name for state in (before, after)
                    for name in l1_fortios.tokenize((state or {}).get("dstaddr", ""))}
    if destinations & _entry_names(snapshot, VIP_GROUP_TABLE):
        return profiles.firmware_support(profile, snapshot.firmware, unmeasured_operation=True)
    vip_reference = destinations & _entry_names(snapshot, VIP_TABLE)
    measured_here = (op in ("delete", "move") or op == "create" and changes.get("status") == "enable"
                     or changes.keys() & ({"before", "after", "nat", "utm-status"} | G23_POLICY_FIELDS)
                     or vip_reference)
    measured = replace(profile, versions=("7.6.8 build3744",)) if measured_here else profile
    return profiles.firmware_support(measured, snapshot.firmware)


def position_at(order, key):
    index = order.index(key)
    if index + 1 < len(order):
        return "before", order[index + 1]
    if index:
        return "after", order[index - 1]
    return None


def render_move(key, position):
    return ["config firewall policy", "    move %s %s %s" % (key, *position), "end"]


def render_policy_create(profile, key, attributes, position, *, uuid=None, requests: AdminRequests):
    staged = position is not None and attributes.get("status", "enable") == "enable"
    initial = {**attributes, "status": "disable"} if staged else attributes
    lines = render_create(profile, key, initial, requests=requests)
    if uuid is not None:
        lines.insert(-2, "        set uuid " + require_policy_uuid(uuid))
    if position is not None:
        lines.extend(render_move(key, position))
    if staged:
        lines.extend(render_update(profile, key, {"status": "enable"}, [], requests=requests))
    return lines


def plan_policy_order(snapshot, key, op, position, undo_plan):
    order = snapshot.policy_order()
    remaining = [item for item in order if item != key]
    previous = (undo_plan or {}).get("policy_order")
    if previous is not None and (undo_plan["op"] in ("create", "delete", "move")):
        previous_ids = set(previous["after"])
        if [item for item in order if item in previous_ids] != previous["after"]:
            raise Rejected(["the original policy order changed before undo"], reason_codes=["fortios_policy_order_changed"])
        if op in ("create", "move"):
            position = position_at(previous["before"], key)
            if position is None and remaining:
                position = "before", remaining[0]
        if undo_plan["op"] == "move" and (
            policy_move_digest(snapshot.entries(POLICY_TABLE)[key]) != undo_plan["policy_move_sha256"]
        ):
            raise Rejected(["the moved firewall policy changed before undo"], reason_codes=["fortios_policy_order_changed"])
    if position is not None and position[1] not in remaining:
        raise Rejected(["the policy position anchor is missing or is the policy being changed"],
                       reason_codes=["fortios_policy_order_changed"])
    after = list(order)
    if op == "delete":
        after = remaining
    elif op in ("create", "move"):
        after = remaining
        index = len(after) if position is None else after.index(position[1]) + (position[0] == "after")
        after.insert(index, key)
        if op == "move" and order == after:
            raise Rejected(["the policy is already in that position"], reason_codes=[OBJECT_EXISTS])
    return {"before": order, "after": after}, position


def sdwan_zones(snapshot) -> dict:
    node = snapshot.root.section("system sdwan")
    if node is None:
        return {"zones": set(), "members": {}}
    zones = node.section("zone")
    members = node.section("members")
    mapping = {}
    for entry in () if members is None else members.entries.values():
        interface = entry.value("interface")
        if interface:
            mapping[interface] = entry.value("zone", SDWAN_DEFAULT_ZONE)
    return {"zones": set() if zones is None else set(zones.entries), "members": mapping}


def protected_closure(snapshot, protected) -> set:
    folded = {name.casefold() for name in protected}
    interfaces = snapshot.entries("system interface") or {}
    switches = snapshot.entries("system switch-interface") or {}
    changed = True
    while changed:
        changed = False
        for name, entry in list(interfaces.items()) + list(switches.items()):
            if name.casefold() in folded:
                continue
            parent = entry.value("interface")
            related = ([parent] if parent else []) + list(entry.values("member"))
            if any(item.casefold() in folded for item in related):
                folded.add(name.casefold())
                changed = True
    return folded


def protected_exposure(snapshot, protected, names) -> list:
    closure = protected_closure(snapshot, protected)
    blocked = set(closure) | {"any"}
    for name, entry in (snapshot.entries("system zone") or {}).items():
        if any(item.casefold() in closure for item in entry.values("interface")):
            blocked.add(name.casefold())
    sdwan = sdwan_zones(snapshot)
    for interface, zone in sdwan["members"].items():
        if interface.casefold() in closure:
            blocked.add(zone.casefold())
    return sorted(name for name in names if name.casefold() in blocked)


def safeguard_script_length(inverse: list) -> int:
    return len("\n".join(_escaped(line) for line in _script_lines(inverse)).encode("utf-8"))


def check_cli_inverse(inverse: list) -> None:
    if safeguard_script_length(inverse) > SAFEGUARD_SCRIPT_LIMIT:
        raise Rejected(["the inverse exceeds the safeguard script limit"], reason_codes=["safeguard_script_limit"])


def _usable_nat_ip(text):
    try:
        host = ipaddress.IPv4Address(text)
    except ValueError:
        return False
    return not (host.is_unspecified or host.is_multicast or host.is_loopback or int(host) == 0xffffffff)


def _management_ipv4_addresses(interfaces, guarded):
    addresses = set()
    for name, interface in interfaces.items():
        managed = name.casefold() in guarded or bool(set(interface.values("allowaccess")) - set(UNMANAGED_ACCESS))
        secondary = interface.section("secondaryip")
        for entry in (interface, *(secondary.entries.values() if secondary is not None else ())):
            if managed or set(entry.values("allowaccess")) - set(UNMANAGED_ACCESS):
                addresses.update(ipaddress.IPv4Address(ip) for ip in entry.values("ip")[:1] if _usable_nat_ip(ip))
    return addresses


def nat_prechecks(snapshot, table, key, before, after, protected, impact):
    vip = table == VIP_TABLE
    binding = "extintf" if vip else "associated-interface"
    interfaces = snapshot.entries(INTERFACE_TABLE) or {}
    configured = set((protected or {}).get(INTERFACE_TABLE, ())) | set((protected or {}).get("interface", ()))
    if {name.casefold() for name in configured} - {name.casefold() for name in interfaces}:
        raise Rejected(["a protected interface cannot be evaluated from the snapshot"],
                       reason_codes=["fortios_nat_protected"])
    guarded = protected_interfaces(snapshot, protected or {})
    states = [side for side in (before, after) if side is not None]
    names = [side[binding] for side in states if side.get(binding)]
    if guarded and protected_exposure(snapshot, guarded, names):
        raise Rejected(["the NAT object touches a protected interface"],
                       reason_codes=["fortios_nat_protected"])
    if vip:
        guarded_ips = _management_ipv4_addresses(interfaces, guarded)
    else:
        guarded_ips = {ipaddress.IPv4Address(ip) for name, entry in interfaces.items()
                       if name.casefold() in guarded for ip in entry.values("ip")[:1] if _usable_nat_ip(ip)}
    valid_bindings = set(interfaces) | ({"any"} if vip else set())
    for side in states:
        if side.get(binding) is not None and side[binding] not in valid_bindings:
            return ["the NAT object names an interface missing from the snapshot"]
        if vip:
            ports = {"extport", "mappedport"}
            if side.get("portforward") == "enable" and any(
                not re.fullmatch(r"[1-9][0-9]{0,4}", side.get(name, "")) or int(side[name]) > 65535 for name in ports
            ):
                return ["VIP port forwarding requires individual ports in 1..65535"]
            if side.get("portforward") != "enable" and side.keys() & (ports | {"protocol"}):
                return ["VIP protocol and ports require portforward enable"]
            endpoints = (side.get("extip"), side.get("mappedip"))
            if not all(_usable_nat_ip(ip) for ip in endpoints):
                return ["the VIP needs nonzero unicast external and mapped IPv4 addresses"]
            if guarded_ips & {ipaddress.IPv4Address(ip) for ip in endpoints}:
                raise Rejected(["the VIP uses a management address"],
                               reason_codes=["fortios_nat_protected"])
        else:
            start, end = side.get("startip"), side.get("endip")
            if not (_usable_nat_ip(start) and _usable_nat_ip(end)):
                return ["the IP pool needs an ascending range of unicast IPv4 addresses"]
            low, high = ipaddress.IPv4Address(start), ipaddress.IPv4Address(end)
            if low > high:
                return ["the IP pool needs an ascending range of unicast IPv4 addresses"]
            if any(low <= ip <= high for ip in guarded_ips):
                raise Rejected(["the IP pool contains the address of a protected interface"],
                               reason_codes=["fortios_nat_protected"])
    changed = {field for field in (before or {}).keys() | (after or {}).keys()
               if (before or {}).get(field) != (after or {}).get(field)}
    arp = any(side.get("arp-reply", "enable") == "enable" for side in states)
    if arp and changed - {"comment", "comments"} and impact != key:
        raise Rejected(["changing an ARP-enabled NAT object requires endpoint_impact naming the object"],
                       reason_codes=["fortios_nat_impact_required"])
    return []


def _policy_match(after):
    internet = after.get("internet-service") == "enable"
    selectors = after.keys() & set(POLICY_ISDB_FIELDS)
    if internet:
        if (not after.get("srcaddr") or not selectors or any(not after[name] for name in selectors)
                or after.keys() & {"dstaddr", "service", "srcaddr6", "dstaddr6"}):
            return ["Internet Service policy needs srcaddr and an Internet Service selector without destination addresses or service"]
    elif selectors:
        return ["Internet Service selectors require internet-service enable"]
    elif (not after.get("service") or not (after.get("srcaddr") or after.get("srcaddr6"))
          or ("srcaddr" in after) != ("dstaddr" in after)
          or ("srcaddr6" in after) != ("dstaddr6" in after)):
        return ["policy needs matching source and destination address families and a service"]
    return []


def _policy_vip_bindings(snapshot, destinations, guarded_ips):
    vips = snapshot.entries(VIP_TABLE)
    groups = snapshot.entries(VIP_GROUP_TABLE) or {}
    names = set(destinations)
    bindings = set()
    for key in names & groups.keys():
        group = groups[key]
        bindings.add(group.value("interface", "any"))
        if any(member not in vips for member in group.values("member")):
            raise Rejected(["the members of a destination VIP group cannot be verified"],
                           reason_codes=[ANSWER_UNREADABLE])
    names.update(member for key in names & groups.keys() for member in groups[key].values("member"))
    for key in names & vips.keys():
        vip = vips[key]
        bindings.add(vip.value("extintf", "any"))
        mapped = vip.values("mappedip")
        if not mapped:
            raise Rejected(["the mapped addresses of a destination VIP cannot be verified"],
                           reason_codes=["fortios_nat_protected"])
        for value in mapped:
            first, separator, last = value.partition("-")
            last = last if separator else first
            if not (_usable_nat_ip(first) and _usable_nat_ip(last)):
                raise Rejected(["the mapped addresses of a destination VIP cannot be verified"],
                               reason_codes=["fortios_nat_protected"])
            low, high = ipaddress.IPv4Address(first), ipaddress.IPv4Address(last)
            if low > high or any(low <= address <= high for address in guarded_ips):
                raise Rejected(["a destination VIP maps to a management address or an invalid range"],
                               reason_codes=["fortios_nat_protected"])
    return bindings - {"any"}


def policy_prechecks(snapshot, op, before, after, protected, *, impact=None, order=None, key=None) -> list:
    reasons = []
    protected = protected or {}
    guarded = set(protected.get("system interface", ())) | set(protected.get("interface", ()))
    known_interfaces = _entry_names(snapshot, "system interface")
    for name in sorted(guarded):
        if name not in known_interfaces:
            reasons.append("protected interface %s is missing from the snapshot" % name)
    if after and op != "move":
        if before is None or any(before.get(name) != after.get(name) for name in POLICY_MATCH_FIELDS):
            reasons.extend(_policy_match(after))
        for attribute, tables, extra in POLICY_REFERENCES:
            known = set(extra).union(*(_entry_names(snapshot, table) for table in tables))
            value = after.get(attribute)
            if value is None:
                continue
            names = [value] if attribute == "schedule" else l1_fortios.tokenize(value)
            if not names or any(name not in known for name in names):
                reasons.append(MISSING_OBJECT)
                break
        interfaces = known_interfaces | _entry_names(snapshot, "system zone") | sdwan_zones(snapshot)["zones"]
        for attribute in ("srcintf", "dstintf"):
            if any(name not in interfaces and name != "any" for name in l1_fortios.tokenize(after.get(attribute, ""))):
                if MISSING_OBJECT not in reasons:
                    reasons.append(MISSING_OBJECT)
        settings = snapshot.root.section("system settings")
        if after.get("nat") == "enable" and settings is not None and settings.value("central-nat") == "enable":
            reasons.append("policy NAT is unavailable when central NAT is enabled")
        pool = after.get("ippool") == "enable"
        if pool and (after.get("nat") != "enable" or not after.get("poolname")):
            reasons.append("ippool enable requires nat enable and poolname")
        if "poolname" in after and not pool:
            reasons.append("poolname requires ippool enable")
        utm = after.get("utm-status") == "enable"
        if after.get("action", "deny") != "accept" and (
                utm or after.get("nat") == "enable" or after.keys() & {"groups", "users"}):
            reasons.append("UTM, NAT and user authentication require action accept")
        for field, (table, builtins) in POLICY_PROFILES.items():
            if field in after and not utm:
                reasons.append("%s requires utm-status enable" % field)
            if field in after and after[field] not in _entry_names(snapshot, table).union(builtins):
                reasons.append(MISSING_OBJECT)
    active = any(state is not None and state.get("status", "enable") == "enable" for state in (before, after))
    traffic_attributes = set(before or {}) | set(after or {})
    traffic_attributes -= {"name", "comments", "logtraffic"}
    affects_traffic = op != "update" or any((before or {}).get(field) != (after or {}).get(field)
                                             for field in traffic_attributes)
    if active and affects_traffic and impact is None:
        raise Rejected(["an active firewall policy change requires endpoint_impact naming its policy ID"],
                       reason_codes=["fortios_policy_impact_required"])
    activates = (op == "update" and before is not None and before.get("status") == "disable"
                 and after is not None and after.get("status", "enable") == "enable")
    if order is not None and (activates or (active and op in ("create", "move"))):
        before_ids = order["before"]
        start = before_ids.index(key) if key in before_ids else len(before_ids)
        stop = order["after"].index(key)
        others = [item for item in before_ids if item != key]
        entries = snapshot.entries(POLICY_TABLE)
        crossed = others[stop:] if activates else others[min(start, stop):max(start, stop)]
        for other in crossed:
            node = entries[other]
            names = node.values("srcintf") + node.values("dstintf")
            if other in protected.get(POLICY_TABLE, ()) or (guarded and protected_exposure(snapshot, guarded, names)):
                reasons.append("the new policy order crosses a protected policy")
                break
    if not reasons:
        guarded_ips = _management_ipv4_addresses(snapshot.entries(INTERFACE_TABLE) or {},
                                                  protected_interfaces(snapshot, protected))
        names = []
        for side in (before, after):
            for attribute in ("srcintf", "dstintf"):
                names.extend(l1_fortios.tokenize((side or {}).get(attribute, "")))
            names.extend(_policy_vip_bindings(snapshot, l1_fortios.tokenize((side or {}).get("dstaddr", "")),
                                              guarded_ips))
        touched = protected_exposure(snapshot, guarded, names) if guarded else ()
        if touched:
            reasons.append("the policy touches the management path of the protected interfaces: %s"
                           % ", ".join(repr(name) for name in sorted(set(touched))))
    return list(dict.fromkeys(reasons))


CLOCK_LINE = re.compile(r"^System time: (\w{3} \w{3} +\d{1,2} \d{2}:\d{2}:\d{2} \d{4})\s*$", re.MULTILINE)
CLOCK_FORMAT = "%a %b %d %H:%M:%S %Y"
TRIGGER_FORMAT = "%Y-%m-%d %H:%M:%S"
ERROR_MARKERS = (
    "Command fail", "command parse error", "Unknown action", "entry is not found",
    "object set operator error", "discard the setting", "value parse error",
)
QUERY_CLOCK = "get system status"
QUERY_ADMINS = "show system admin"
QUERY_STITCHES = "show system automation-stitch"
BUILTIN_ADMIN_PROFILES = ("super_admin", "super_admin_readonly")


def safeguard_names(change_id: str) -> dict:
    base = SAFEGUARD_PREFIX + change_id[:12]
    return {"action": base + "-a", "trigger": base + "-t", "stitch": base + "-s"}


def _script_lines(inverse: list) -> list:
    if any("%%" in line for line in inverse):
        raise Rejected(["automation placeholders cannot be restored as literal values by the timed safeguard"],
                       reason_codes=[OUTSIDE_PROFILE])
    return [line.strip() for line in inverse]


def _escaped(line: str) -> str:
    return line.replace("\\", "\\\\").replace('"', '\\"')


def render_safeguard(change_id: str, inverse: list, fire_at: str) -> list:
    names = safeguard_names(change_id)
    script = [_escaped(line) for line in _script_lines(inverse)]
    lines = ["config system automation-action", 'edit "%s"' % names["action"], "set action-type cli-script"]
    lines.append('set script "' + script[0])
    lines.extend(script[1:-1])
    lines.append(script[-1] + '"')
    lines.extend(("next", "end"))
    lines.extend((
        "config system automation-trigger", 'edit "%s"' % names["trigger"], "set trigger-type scheduled",
        "set trigger-frequency once", "set trigger-datetime %s" % fire_at, "next", "end",
        "config system automation-stitch", 'edit "%s"' % names["stitch"], "set status enable",
        'set trigger "%s"' % names["trigger"], "config actions", "edit 1",
        'set action "%s"' % names["action"], "next", "end", "next", "end",
    ))
    return lines


SAFEGUARD_PARTS = ("stitch", "trigger", "action")


def render_safeguard_removal(change_id: str, parts=SAFEGUARD_PARTS) -> list:
    names = safeguard_names(change_id)
    lines = []
    for part in parts:
        lines.extend(("config system automation-%s" % part, 'delete "%s"' % names[part], "end"))
    return lines


def safeguard_queries(change_id: str) -> dict:
    names = safeguard_names(change_id)
    return {
        "action": "show system automation-action %s" % names["action"],
        "trigger": "show system automation-trigger %s" % names["trigger"],
        "stitch": "show system automation-stitch %s" % names["stitch"],
    }


def _single_entry(text: str, section: str, name: str):
    try:
        root = l1_fortios.parse(text)
    except l1_fortios.ParseError:
        return None
    node = root.sub.get(section)
    if node is None:
        return None
    return node.entries.get(name)


def safeguard_state(change_id: str, answers: dict, inverse: list, fire_at: str) -> list:
    names = safeguard_names(change_id)
    problems = []
    action = _single_entry(answers.get("action", ""), "system automation-action", names["action"])
    trigger = _single_entry(answers.get("trigger", ""), "system automation-trigger", names["trigger"])
    stitch = _single_entry(answers.get("stitch", ""), "system automation-stitch", names["stitch"])
    if action is None or action.value("action-type") != "cli-script":
        problems.append("safeguard action is missing or not a cli-script")
    elif action.value("script") != "\n".join(_script_lines(inverse)):
        problems.append("safeguard script differs from the planned inverse")
    if not _scheduled_once(trigger, fire_at):
        problems.append("safeguard trigger is missing or not set to fire once at the planned time")
    if stitch is None or stitch.value("trigger") != names["trigger"] or stitch.value("status", "enable") != "enable":
        problems.append("safeguard stitch is missing, disabled or bound to another trigger")
    elif stitch.section("actions") is None or not any(
        entry.value("action") == names["action"] for entry in stitch.section("actions").entries.values()
    ):
        problems.append("safeguard stitch does not run the planned action")
    return problems


def _answers_not_found(text: str) -> bool:
    try:
        return any(line.strip() == NOT_FOUND for _number, line in l1_fortios.logical_lines(text))
    except l1_fortios.ParseError:
        return False


def guard_entry_not_found(text: str) -> bool:
    # FortiOS uses a different message for a missing object in the global CLI context.
    lines = [line.strip() for line in text.splitlines() if line.strip()]
    return bool(lines and lines[0] in (NOT_FOUND, "entry is not found in global table")
                and lines[1:] in ([], ["Command fail. Return code -3"]))


def _entry_absent(text: str, section: str, name: str) -> bool:
    if _answers_not_found(text) or guard_entry_not_found(text):
        return True
    try:
        root = l1_fortios.parse(text)
    except l1_fortios.ParseError:
        return False
    node = root.sub.get(section)
    return node is not None and name not in node.entries


def safeguard_absent(change_id: str, answers: dict) -> bool:
    names = safeguard_names(change_id)
    return all(
        _entry_absent(answers.get(kind, ""), section, names[kind])
        for kind, section in (("action", "system automation-action"), ("trigger", "system automation-trigger"),
                              ("stitch", "system automation-stitch"))
    )


def _scheduled_once(trigger, fire_at: str) -> bool:
    return (trigger is not None and trigger.value("trigger-type", "event-based") == "scheduled"
            and trigger.value("trigger-frequency") == "once" and trigger.value("trigger-datetime") == fire_at)


def leftover_safeguards(text: str) -> list:
    try:
        root = l1_fortios.parse(text)
    except l1_fortios.ParseError as exc:
        raise Rejected(["automation stitches cannot be read: %s" % exc], reason_codes=[ANSWER_UNREADABLE]) from None
    node = root.sub.get("system automation-stitch")
    if node is None:
        return []
    return sorted(name for name in node.entries if name.startswith(SAFEGUARD_PREFIX))


WEBHOOK_FROM = (8, 0, 1)
UNRESERVED = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~")
WEBHOOK_PARTS = ("stitch", "trigger", "action", "user", "profile")
WEBHOOK_SECTIONS = {"stitch": "system automation-stitch", "trigger": "system automation-trigger",
                    "action": "system automation-action", "user": "system api-user", "profile": "system accprofile"}
REST_KEYS = {"firewall policy": "policyid", "firewall address": "name", "firewall addrgrp": "name",
             "firewall service custom": "name", DHCP_TABLE: "id", DNS_TABLE: "id", PHASE2_TABLE: "name",
             VIP_TABLE: "name", POOL_TABLE: "name"}
# a nested table is reached under its parent: <parent path>/<parent key>/<child table>/<child id> (read with GET on
# FortiOS 7.6.8 build3744 and 8.0.2 build0251, 2026-11-20)
REST_PATHS = {"firewall policy": "firewall/policy", "firewall address": "firewall/address",
              "firewall addrgrp": "firewall/addrgrp", "firewall service custom": "firewall.service/custom",
              DHCP_TABLE: "system.dhcp/server", DNS_TABLE: "system/dns-database", PHASE2_TABLE: "vpn.ipsec/phase2-interface",
              VIP_TABLE: "firewall/vip", POOL_TABLE: "firewall/ippool"}
# the tables whose webhook safeguard 1.0.12 already verified; webhook_refusal keeps them unchanged, a table
# of the registry (fortios_tables) adds its REST path, key and permission through rest_path/rest_key/rest_permission
ORIGINAL_REST = frozenset(REST_PATHS) & frozenset(REST_KEYS)
ACCPROFILE_NONE = ("secfabgrp", "ftviewgrp", "authgrp", "sysgrp", "netgrp", "loggrp", "vpngrp", "utmgrp", "wifi")
REST_PERMISSION = {DNS_TABLE: "sysgrp", PHASE2_TABLE: "vpngrp"}
API_KEY = re.compile(r"^New API key:[ \t]*([0-9A-Za-z]+)[ \t\r]*$", re.MULTILINE)
QUERY_GLOBAL = "show system global"
HTTPS_PORT = "443"


def _percent(text: str) -> str:
    return "".join(chr(byte) if chr(byte) in UNRESERVED else "%%%02X" % byte for byte in text.encode("utf-8"))


def webhook_firmware(firmware: str) -> bool:
    match = re.fullmatch(r"([0-9]+)\.([0-9]+)\.([0-9]+) build[0-9]+", firmware or "")
    return match is not None and tuple(int(part) for part in match.groups()) >= WEBHOOK_FROM


# From 8.0.1 the safeguard is the webhook, which
# returns the change through the REST API; a table without a REST inverse cannot be returned there, and the
# cli-script safeguard cannot run configuration commands on these builds.
NO_REST_INVERSE = "safeguard_no_rest_inverse"


def webhook_refusal(profile, firmware, op=None):
    """a table of the original set is unchanged; a registered table needs the operation and
    its opposite operation verified (create with delete, update with update) so every change on 8.0.1+ can be
    returned; op None (doctor) refuses a registered table only when nothing is verified."""
    if not webhook_firmware(firmware) or profile.table in ORIGINAL_REST:
        return None
    registered = fortios_tables.hooks(profile.table)
    if registered is not None and fortios_tables.webhook_allowed(registered, op):
        return None
    if registered is not None and registered.rest_verified and registered.kind != "singleton":
        return ("operation %s of table %s cannot run on FortiOS %s: from 8.0.1 Admin returns a change through the"
                " webhook safeguard (the REST API of the device), and the REST inverse of this operation and of its"
                " opposite operation (%s) is not verified for this table (verified: %s); technical limit, not an"
                " untested version" % (op, profile.table, firmware, fortios_tables.OPPOSITE.get(op, op),
                                       ", ".join(sorted(registered.rest_verified))))
    return ("table %s cannot be changed on FortiOS %s: from 8.0.1 Admin returns a change through the webhook"
            " safeguard (the REST API of the device), and the webhook safeguard has no REST inverse for this table;"
            " the cli-script safeguard of earlier FortiOS versions cannot run configuration commands on these builds"
            " (technical limit, not an untested version)" % (profile.table, firmware))


def rest_path(table):
    registered = fortios_tables.hooks(table)
    return REST_PATHS.get(table) if registered is None else registered.rest_path


def rest_key(table):
    registered = fortios_tables.hooks(table)
    return REST_KEYS.get(table) if registered is None else registered.rest_key


def rest_permission(table):
    registered = fortios_tables.hooks(table)
    return REST_PERMISSION.get(table, "fwgrp") if registered is None else registered.rest_permission


def registered_rest_check(profile, op, key, commands, inverse) -> None:
    """on 8.0.1+ the safeguard of this plan and the safeguard of its opposite operation
    (the undo, whose inverse is this plan's commands) must both render as a REST request within the body limit;
    otherwise the plan is refused before any write with safeguard_no_rest_inverse."""
    opposite = fortios_tables.OPPOSITE[op]
    for operation, lines in ((op, inverse), (opposite, commands)):
        try:
            rest_inverse(profile, operation, key, lines, "")
        except Rejected as exc:
            raise Rejected(["the webhook safeguard cannot return %s of %s: %s"
                            % (operation, profile.table, "; ".join(exc.reasons))],
                           reason_codes=[NO_REST_INVERSE]) from None


def snapshot_firmware(text: str):
    match = HEADER.match(text.lstrip("﻿").split("\n", 1)[0].strip())
    return None if match is None else "%s build%s" % (match["version"], match["build"])


def webhook_names(change_id: str) -> dict:
    base = SAFEGUARD_PREFIX + change_id[:12]
    return {"api-user": base + "-u", "accprofile": base + "-p"}


def webhook_part_names(change_id: str) -> dict:
    names = dict(safeguard_names(change_id))
    own = webhook_names(change_id)
    names.update(user=own["api-user"], profile=own["accprofile"])
    return names


# the addresses the interfaces hold now; an interface that takes its address by DHCP shows no address in its
# configuration (FortiGate 80F 8.0.3 build0253, wan1 by DHCP: "set mode dhcp" and no "set ip"), and the leased
# address appears under the name of that interface (devname=wan1). PPPoE is not accepted: the Fortinet documentation
# does not show under which device name diagnose ip address list reports a PPPoE address, so it stays refused.
QUERY_ADDRESSES = "diagnose ip address list"
RUNTIME_ADDRESS_MODES = ("dhcp",)
_ADDRESS_ROW = re.compile(r"IP=(?P<ip>[0-9]{1,3}(?:\.[0-9]{1,3}){3})->[0-9.]+/[0-9.]+ index=[0-9]+ devname=(?P<name>\S+)")


def runtime_addresses(text: str) -> list:
    """(interface, IPv4 address) of every row of diagnose ip address list; an address row in another form or an
    answer without address rows refuses."""
    rows = []
    for line in (text or "").splitlines():
        line = line.strip()
        if not line.startswith("IP="):
            continue
        match = _ADDRESS_ROW.fullmatch(line)
        if match is None:
            raise Rejected(["the addresses the interfaces hold cannot be read (%s)" % QUERY_ADDRESSES],
                           reason_codes=[ANSWER_UNREADABLE])
        rows.append((match["name"], match["ip"]))
    if not rows:
        raise Rejected(["the addresses the interfaces hold cannot be read (%s)" % QUERY_ADDRESSES],
                       reason_codes=[ANSWER_UNREADABLE])
    return rows


def management_interface(snapshot, address, runtime=None):
    """Find the interface configured with the inventory address, including an HA management IP. With the runtime
    addresses (runtime_addresses) an interface that takes its address by DHCP holds it when exactly that one
    interface holds the address now and the address is configured on no interface."""
    entries = snapshot.entries("system interface") or {}
    holders = [(name, entry) for name, entry in entries.items()
               if entry.values("management-ip")[:1] == (address,) or (
                   entry.value("mode", "static") == "static" and entry.values("ip")[:1] == (address,))]
    if not holders and runtime is not None:
        names = [name for name, held in runtime if held == address]
        holders = [(name, entries[name]) for name in names[:1] if len(names) == 1 and name in entries
                   and entries[name].value("mode", "static") in RUNTIME_ADDRESS_MODES]
    return holders[0] if len(holders) == 1 else None


def needs_runtime_addresses(snapshot, address) -> bool:
    """The configuration holds no IPv4 device address: the runtime addresses can show the DHCP interface."""
    try:
        ipaddress.IPv4Address(address)
    except ValueError:
        return False
    return management_interface(snapshot, address) is None


def read_management_addresses(snapshot, query, *addresses):
    """Read the interface address list once when an inventory IPv4 address needs DHCP evidence."""
    if any(needs_runtime_addresses(snapshot, address) for address in addresses):
        return runtime_addresses(query(QUERY_ADDRESSES))
    return None


def webhook_prechecks(snapshot, address: str, credential_kind, runtime=None) -> list:
    reasons = []
    try:
        ipaddress.IPv4Address(address)
    except ValueError:
        reasons.append("the webhook safeguard needs the device address as an IPv4 address, not a host name")
        address = None
    if address is not None:
        holder = management_interface(snapshot, address, runtime)
        if holder is None:
            reasons.append("the webhook safeguard calls the device at %s, but no interface holds that address" % address)
        elif "https" not in holder[1].values("allowaccess"):
            reasons.append("the webhook safeguard needs https in allowaccess of interface %s" % holder[0])
    if credential_kind != "password":
        reasons.append("the webhook safeguard needs a password write credential: FortiOS asks for the administrator"
                       " password when it generates the API key")
    for section in ("system api-user", "system accprofile"):
        for name in sorted(snapshot.entries(section) or {}):
            if name.startswith(SAFEGUARD_PREFIX):
                reasons.append("a safeguard of an earlier operation is still installed: %s" % name)
    return reasons


WEBHOOK_WRITE_PROFILE = "super_admin"


def write_account_profile(snapshot, login):
    entry = (snapshot.entries("system admin") or {}).get(login)
    return None if entry is None else entry.value("accprofile")


def write_permission(login, profile) -> list:
    if profile is None:
        return ["the webhook safeguard cannot find the write account %s in system admin; on FortiOS 8.0.1 and later"
                " it needs access profile super_admin" % login]
    if profile != WEBHOOK_WRITE_PROFILE:
        return ["the webhook safeguard needs the write account %s with access profile super_admin on FortiOS 8.0.1"
                " and later (only super_admin may create the API user of the safeguard); %s has access profile %s"
                % (login, login, profile)]
    return []


def _rest_value(profile, name, values):
    attribute = profile.attributes.get(name)
    if profile.table == VIP_TABLE and name == "mappedip":
        return [{"range": item} for item in values]
    if profile.table == VIP_TABLE and name in ("extport", "mappedport"):
        return values[0]
    if attribute is not None and attribute.type == "name-list":
        return [{"name": item} for item in values]
    if attribute is not None and attribute.type == "mac-address-list":
        return [{"macaddr": item} for item in values]
    if attribute is not None and attribute.type == "integer":
        return int(values[0])
    return " ".join(values)


def rest_inverse(profile, op: str, key: str, inverse: list, address: str) -> dict:
    field, base = rest_key(profile.table), rest_path(profile.table)
    if field is None or base is None:
        raise Rejected(["the webhook safeguard has no REST inverse for table %s" % profile.table],
                       reason_codes=["safeguard_no_rest_inverse"])
    assign, removed, move = {}, [], None
    radio = None
    for line in inverse:
        tokens = l1_fortios.tokenize(line.strip())
        if profile.table == fortios_tab_wifi.WTP_PROFILE:
            if len(tokens) == 2 and tokens[0] == "config" and tokens[1] in fortios_tab_wifi.RADIOS:
                radio = tokens[1]
            elif radio and tokens[:2] in (["set", "vaps"], ["unset", "vaps"]):
                assign[radio] = {"vaps": [{"name": name} for name in tokens[2:]]}
            elif tokens == ["end"]:
                radio = None
        elif tokens[:1] == ["set"] and len(tokens) > 2:
            assign[tokens[1]] = _rest_value(profile, tokens[1], tokens[2:])
        elif tokens[:1] == ["unset"]:
            removed.append(tokens[1])
        elif tokens[:2] == ["move", key] and len(tokens) == 4 and tokens[2] in ("before", "after") and valid_policy_id(tokens[3]):
            move = tokens[2:]
    path = "api/v2/cmdb/" + base
    child_id = key
    if profile.table in NESTED:
        parent, child_id = split_nested(profile.table, key)
        path = "%s/%s/%s" % (path, _percent(parent), NESTED[profile.table][1])
    item = path + "/" + _percent(child_id)
    if profile.table == fortios_tab_wifi.WTP_PROFILE and (op != "update" or len(assign) != 1):
        raise Rejected(["a WTP profile inverse must address one radio VAP list"], reason_codes=[OUTSIDE_PROFILE])
    if op == "create":
        method, uri, body = "delete", item, None
    elif op == "move" and move is not None:
        method, uri, body = "put", "%s?action=move&%s=%s" % (item, *move), None
    elif op == "update":
        unset = sorted(set(removed) & set(IPSEC_OPTION_LISTS)) if profile.table in IPSEC_UPDATE_TABLES else []
        if unset:
            # an unset returns the FortiOS default of the build, which the profile does not record; the REST request
            # would need that value
            raise Rejected(["the REST inverse cannot return %s of %s to its FortiOS default"
                            % (", ".join(unset), profile.table)], reason_codes=[NO_REST_INVERSE])
        if profile.table == PHASE1_TABLE:
            from . import fortios_tab_vpn

            outside = sorted((set(assign) | set(removed)) - fortios_tab_vpn.UPDATE_ATTRIBUTES)
            if outside:
                # the REST PUT of a gateway returns its proposals and DH groups only
                raise Rejected(["the REST inverse of a Phase 1 update returns only proposal and dhgrp, not %s"
                                % ", ".join(outside)], reason_codes=[NO_REST_INVERSE])
        for name in removed:
            attribute = profile.attributes.get(name)
            if attribute is not None and attribute.default is not None:
                assign[name] = _rest_value(profile, name, [attribute.default])
            elif attribute is not None and attribute.type in LIST_TYPES:
                assign[name] = []
            elif profile.table == VIP_TABLE and name in ("extport", "mappedport"):
                assign[name] = "0-65535"
            else:
                assign[name] = ""
        method, uri, body = "put", item, assign
    else:
        if op == "move" or move is not None:
            raise Rejected(["the timed REST safeguard cannot recreate and reposition a policy in one request"],
                           reason_codes=["safeguard_no_rest_inverse"])
        assign[field] = int(child_id) if field in ("policyid", "id") else key
        method, uri, body = "post", path, assign
    text = "" if body is None else json.dumps(body, sort_keys=True, ensure_ascii=True, separators=(",", ":"))
    if len(text.encode("ascii")) > SAFEGUARD_SCRIPT_LIMIT:
        raise Rejected(["the inverse exceeds the safeguard request body limit"], reason_codes=[OUTSIDE_PROFILE])
    if "%%" in text:
        raise Rejected(["automation placeholders cannot be restored as literal values by the timed safeguard"],
                       reason_codes=[OUTSIDE_PROFILE])
    return {"method": method, "uri": "%s/%s" % (address, uri), "body": text}


def webhook_permissions(table):
    write_group = rest_permission(table)
    return {group: "read-write" if group == write_group else "none" for group in ("fwgrp", *ACCPROFILE_NONE)}


def render_webhook_identity(change_id: str, address: str, table=POLICY_TABLE) -> list:
    names = webhook_names(change_id)
    lines = ["config system accprofile", 'edit "%s"' % names["accprofile"]]
    lines.extend("set %s %s" % item for item in webhook_permissions(table).items())
    lines.extend(("next", "end", "config system api-user", 'edit "%s"' % names["api-user"],
                  'set accprofile "%s"' % names["accprofile"], "config trusthost", "edit 1",
                  "set type ipv4-trusthost", "set ipv4-trusthost %s 255.255.255.255" % address, "next", "end",
                  ("password", "next"), "end"))
    return lines


def render_key_request(change_id: str) -> str:
    return 'execute api-user generate-key "%s"' % webhook_names(change_id)["api-user"]


def api_key(text: str, *, response=False) -> str:
    """Extract one key. The access layer can pass only its matched line to the installer."""
    found = list(API_KEY.finditer(text or ""))
    if len(found) != 1:
        raise Rejected(["the device did not return one API key for the safeguard"], reason_codes=[ANSWER_UNREADABLE])
    return found[0].group(0 if response else 1)


def admin_sport(text: str) -> str:
    try:
        node = l1_fortios.parse(text).sub.get("system global")
    except l1_fortios.ParseError:
        raise Rejected(["the HTTPS administration port cannot be read"], reason_codes=[ANSWER_UNREADABLE]) from None
    if node is None:
        raise Rejected(["the HTTPS administration port cannot be read"], reason_codes=[ANSWER_UNREADABLE])
    port = node.value("admin-sport", HTTPS_PORT)
    if not re.fullmatch(r"[1-9][0-9]{0,4}", port) or int(port) > 65535:
        raise Rejected(["the HTTPS administration port cannot be read"], reason_codes=[ANSWER_UNREADABLE])
    return port


def render_webhook_safeguard(change_id: str, request: dict, port: str, token: str, fire_at: str) -> list:
    names = safeguard_names(change_id)
    if not re.fullmatch(r"[0-9A-Za-z]+", token):
        raise Rejected(["the device did not return one API key for the safeguard"], reason_codes=[ANSWER_UNREADABLE])
    lines = ["config system automation-action", 'edit "%s"' % names["action"], "set action-type webhook",
             "set protocol https", "set method %s" % request["method"], "set uri %s" % _quoted(request["uri"]),
             "set port %s" % port, "set verify-host-cert disable"]
    if request["body"]:
        lines.append("set http-body %s" % _quoted(request["body"]))
    lines.extend(("config http-headers", "edit 1", 'set key "Authorization"', 'set value "Bearer %s"' % token,
                  "next", "end", "next", "end"))
    lines.extend((
        "config system automation-trigger", 'edit "%s"' % names["trigger"], "set trigger-type scheduled",
        "set trigger-frequency once", "set trigger-datetime %s" % fire_at, "next", "end",
        "config system automation-stitch", 'edit "%s"' % names["stitch"], "set status enable",
        'set trigger "%s"' % names["trigger"], "config actions", "edit 1",
        'set action "%s"' % names["action"], "next", "end", "next", "end",
    ))
    return lines


def render_webhook_removal(change_id: str, parts=WEBHOOK_PARTS) -> list:
    names = webhook_part_names(change_id)
    lines = []
    for part in parts:
        delete = 'delete "%s"' % names[part]
        lines.extend(("config " + WEBHOOK_SECTIONS[part], ("password", delete) if part == "user" else delete, "end"))
    return lines


def webhook_queries(change_id: str) -> dict:
    names = webhook_part_names(change_id)
    queries = safeguard_queries(change_id)
    queries["action"] = "show full-configuration system automation-action %s" % names["action"]
    queries["user"] = "show system api-user %s" % names["user"]
    queries["profile"] = "show system accprofile %s" % names["profile"]
    return queries


def webhook_state(change_id: str, answers: dict, request: dict, port: str, token: str, fire_at: str,
                  address: str, table=POLICY_TABLE) -> list:
    names = webhook_part_names(change_id)
    entries = {part: _single_entry(answers.get(part, ""), WEBHOOK_SECTIONS[part], names[part]) for part in WEBHOOK_PARTS}
    problems = []
    action = entries["action"]
    expected = {"action-type": "webhook", "protocol": "https", "method": request["method"], "uri": request["uri"],
                "port": port, "verify-host-cert": "disable", "http-body": request["body"]}
    if action is None or any(action.value(name, "") != value for name, value in expected.items()):
        problems.append("safeguard action is missing or differs from the planned request")
    else:
        headers = action.section("http-headers")
        rows = [] if headers is None else list(headers.entries.values())
        if len(rows) != 1 or rows[0].value("key") != "Authorization" or rows[0].value("value") != "Bearer " + token:
            problems.append("safeguard action does not carry exactly the planned authorization header")
    trigger, stitch = entries["trigger"], entries["stitch"]
    if not _scheduled_once(trigger, fire_at):
        problems.append("safeguard trigger is missing or not set to fire once at the planned time")
    if stitch is None or stitch.value("trigger") != names["trigger"] or stitch.value("status", "enable") != "enable":
        problems.append("safeguard stitch is missing, disabled or bound to another trigger")
    elif stitch.section("actions") is None or [
        entry.value("action") for entry in stitch.section("actions").entries.values()
    ] != [names["action"]]:
        problems.append("safeguard stitch does not run the planned action alone")
    user, profile = entries["user"], entries["profile"]
    hosts = None if user is None else user.section("trusthost")
    trusted = [] if hosts is None else [list(entry.values("ipv4-trusthost")) for entry in hosts.entries.values()]
    if user is None or user.value("accprofile") != names["profile"] or trusted != [[address, "255.255.255.255"]]:
        problems.append("safeguard API user is missing or not limited to the device address")
    if profile is None or any(profile.value(group, "none") != mode
                              for group, mode in webhook_permissions(table).items()):
        problems.append("safeguard access profile is missing or differs from the REST table permissions")
    return problems


def webhook_absent(change_id: str, answers: dict, parts=WEBHOOK_PARTS) -> bool:
    names = webhook_part_names(change_id)
    return all(_entry_absent(answers.get(part, ""), WEBHOOK_SECTIONS[part], names[part]) for part in parts)


def clock_text(text: str) -> str:
    match = CLOCK_LINE.search(text)
    if match is None:
        raise Rejected(["the device clock cannot be read from the system status"], reason_codes=[ANSWER_UNREADABLE])
    return " ".join(match.group(1).split())


def _admin_table(text: str):
    try:
        root = l1_fortios.parse(text)
    except l1_fortios.ParseError as exc:
        raise Rejected(["the administrator table cannot be read: %s" % exc],
                       reason_codes=[ANSWER_UNREADABLE]) from None
    node = root.sub.get("system admin")
    if node is None:
        raise Rejected(["the administrator table is not visible to the write account"],
                       reason_codes=[ANSWER_UNREADABLE])
    if (_repetitions(text) or len({name.casefold() for name in node.entries}) != len(node.entries)):
        raise Rejected(["the administrator table contains ambiguous repeated configuration"],
                       reason_codes=[ANSWER_UNREADABLE])
    return node


def visible_admins(text: str) -> list:
    return sorted(_admin_table(text).entries)


def admin_fingerprint(text: str, snapshot_text=None, immutable_profiles=(), *, tag_key=None):
    if immutable_profiles not in ((), ("super_admin",), BUILTIN_ADMIN_PROFILES):
        raise Rejected(["only the built-in FortiOS administrator profiles may be omitted from a profile export"],
                       reason_codes=[ACTION_UNSUPPORTED])
    table = _admin_table(text)
    from . import fortios_tab_admin

    def packed(node, *, omit_slots=False):
        attrs = {}
        for name, attr in sorted(node.attrs.items()):
            if omit_slots and name in fortios_tab_admin.NAMES:
                continue
            value = [list(attr.values), attr.unset]
            if tag_key is not None:
                data = b"netops-fortios-account-v2\0" + json.dumps(
                    [node.path, name, value], separators=(",", ":")).encode()
                value = keyed_digest(tag_key, data, "sha256").hex()
            attrs[name] = value
        return attrs

    def profile_state(node, *, omit_slots=False):
        return {"attrs": packed(node, omit_slots=omit_slots),
                "sub": {k: profile_state(v) for k, v in node.sub.items()},
                "entries": {k: profile_state(v) for k, v in node.entries.items()}}

    body = {name: packed(entry) if tag_key is None else profile_state(entry, omit_slots=True)
            for name, entry in sorted(table.entries.items())}
    if snapshot_text is not None:
        tree = parse_snapshot(snapshot_text, shared_tree)
        section = tree.section("system accprofile")
        names = {entry.value("accprofile") for entry in table.entries.values() if entry.value("accprofile")}
        omitted = names.intersection(immutable_profiles)
        # Preserve the measured profile when a release includes it in the export.
        if section is not None and "super_admin_readonly" in section.entries:
            omitted.discard("super_admin_readonly")
        mutable = names - omitted
        if mutable and (section is None or mutable - set(section.entries)):
            missing = sorted(mutable if section is None else mutable - set(section.entries))
            raise Rejected(["an administrator access profile is not visible in the snapshot: " + ", ".join(missing)],
                           reason_codes=[ANSWER_UNREADABLE])
        body = {"accounts": body, "profiles": {name: profile_state(section.entries[name]) for name in mutable}}
        if omitted:
            body["immutable_profiles"] = sorted(omitted)
    accounts = hashlib.sha256(json.dumps(body, sort_keys=True).encode("utf-8")).hexdigest()
    if tag_key is None:
        return accounts
    fortios_tab_admin.check_accounts_table(table)
    return accounts, fortios_tab_admin.trust_digest(table)


def cli_error(text: str):
    # A bare failure reply has no command echo. Never search an echoed command for markers.
    if re.fullmatch(r"Command fail\. Return code -?[0-9]+", text.rstrip("\r\n")):
        return "Command fail"
    answer = text.split("\n", 1)[1] if "\n" in text else ""
    for marker in ERROR_MARKERS:
        if marker in answer:
            return marker
    return None


NOT_FOUND = "entry is not found in table"


def switch_port_state(entry, *, requests: AdminRequests):
    result = {}
    for name in SWITCH_PORT_FIELDS:
        attr = entry.attrs.get(name)
        if attr is None:
            continue
        if name in FORTIOS_PORT_VLAN_LISTS:
            valid = (not attr.unset and all(FORTIOS_VLAN_NAME.fullmatch(item) for item in attr.values)
                     and len(attr.values) == len({item.casefold() for item in attr.values}))
            if valid:
                result[name] = requests.group_members_text(attr.values)
                continue
        elif (not attr.unset and len(attr.values) == 1
              and (name not in SWITCH_OPTIONS or attr.value() in SWITCH_OPTIONS[name])
              and (name != "vlan" or FORTIOS_VLAN_NAME.fullmatch(attr.value()))):
            result[name] = attr.value()
            continue
        raise StateUnreadable(["the managed switch port has an ambiguous " + name])
    return result


def shown_switch_port(text, key, *, requests: AdminRequests):
    serial, port = key.split(":")
    if not text.strip().startswith("config " + MANAGED_SWITCH) or "--More--" in text:
        raise Rejected(["the check account cannot read the managed switch"], reason_codes=["state_unreadable"])
    try:
        root = parse_snapshot(text)
    except SnapshotRejected:
        raise Rejected(["the managed switch port configuration is incomplete"], reason_codes=["state_unreadable"]) from None
    switches = root.section(MANAGED_SWITCH)
    switch = None if switches is None else switches.entries.get(serial)
    ports = None if switch is None else switch.section("ports")
    entry = None if ports is None else ports.entries.get(port)
    if entry is None or entry.sub or _repetitions(text):
        raise Rejected(["the managed switch port configuration is incomplete"], reason_codes=["state_unreadable"])
    return switch_port_state(entry, requests=requests)


def _switch_port_voice_vlans(snapshot, port):
    profiles = snapshot.entries("switch-controller lldp-profile") or {}
    profile = profiles.get(port.value("lldp-profile"))
    if profile is None or "network-policy" not in profile.values("med-tlvs"):
        return set()
    policies = profile.section("med-network-policy")
    if policies is None:
        return set()
    return {node.value("vlan-intf") for name, node in policies.entries.items()
            if name in ("voice", "voice-signaling") and node.value("status") == "enable"}


def protect_switch_port(key, entry, protected, *, action=False, snapshot=None, check_tagged=True):
    port = key.split(":")[1]
    names = {name.casefold() for name in (protected or {}).get("interface", ())}
    flags = ("fortilink-port", "stacking-port", "p2p-port", "mclag-icl-port")
    if (key.casefold() in names or (not action and port.casefold() in names)
            or any(entry.value(name, "0") != "0" for name in flags)
            or entry.value("isl-local-trunk-name", "")):
        raise Rejected(["the managed switch port is protected"], reason_codes=["port_protected"])
    if action and check_tagged:
        untagged = set(entry.values("untagged-vlans")) | set(entry.values("vlan"))
        tagged = set(entry.values("allowed-vlans")) - untagged
        voice = _switch_port_voice_vlans(snapshot, entry) if tagged and snapshot is not None else set()
        if (entry.value("allowed-vlans-all", "disable") == "enable"
                or tagged - voice):
            raise Rejected(["the managed switch port carries tagged VLANs"], reason_codes=["port_uplink"])


def switch_vlan_prechecks(snapshot, key, before, after, protected):
    changed = {name for name in SWITCH_VLAN_FIELDS if before.get(name) != after.get(name)}
    if not changed:
        return
    serial, port = key.split(":")
    switch = snapshot.root.section(MANAGED_SWITCH).entries[serial]
    entry = switch.section("ports").entries[port]
    if entry.value("access-mode", "static") != "static" or entry.value("port-policy", ""):
        raise Rejected(["VLAN membership is controlled by a port policy"], reason_codes=["port_protected"])
    interfaces = snapshot.entries(INTERFACE_TABLE) or {}
    link = switch.value("fsw-wan1-peer")
    parent = interfaces.get(link)
    if parent is None or parent.value("fortilink") != "enable":
        raise StateUnreadable(["the switch FortiLink interface is unknown"])
    guarded = protected or {}
    protected_names = {name.casefold() for table in ("interface", INTERFACE_TABLE)
                       for name in guarded.get(table, ())}
    management_protocols = {"https", "ssh", "http", "telnet"}
    for name, node in interfaces.items():
        if node.value("interface") == link and management_protocols.intersection(node.values("allowaccess")):
            protected_names.add(name.casefold())
    for field in changed:
        affected = _switch_vlan_names(before, field) ^ _switch_vlan_names(after, field)
        if field == "allowed-vlans-all":
            affected = {name for name, node in interfaces.items()
                        if node.value("interface") == link and node.value("vlanid")}
        for name in affected:
            if name.casefold() in protected_names:
                raise Rejected(["the VLAN change affects a protected interface"], reason_codes=["port_management_vlan"])
            node = interfaces.get(name)
            vlan_id = "" if node is None else node.value("vlanid", "")
            if node is None or node.value("interface") != link or not vlan_id.isdecimal() or not 1 <= int(vlan_id) <= 4094:
                raise Rejected(["VLAN %r is not an interface on the switch FortiLink" % name],
                               reason_codes=["fortiswitch_vlan_invalid"])
    if not before.get("vlan") or not after.get("vlan"):
        raise StateUnreadable(["the port has no readable native VLAN to restore"])
    if after.get("allowed-vlans-all", "disable") == "disable" and (
        _switch_vlan_names(after, "untagged-vlans") - _switch_vlan_names(after, "allowed-vlans") -
        _switch_vlan_names(after, "vlan")
    ):
        raise Rejected(["untagged VLANs must also be allowed or native"], reason_codes=["fortiswitch_vlan_invalid"])


def vlan_name_in_use(snapshot, interfaces, key):
    name = key.casefold()
    return (any(label.casefold() == name and node.value("interface") and node.value("vlanid")
                for label, node in interfaces.items()) or
            any(value.casefold() == name for node in (snapshot.entries(SWITCH_PORT) or {}).values()
                for field in ("vlan", "allowed-vlans", "untagged-vlans") for value in node.values(field)))


def _switch_vlan_names(state, field):
    if field in FORTIOS_PORT_VLAN_LISTS:
        return set(l1_fortios.tokenize(state.get(field, "")))
    return {state[field]} if field == "vlan" and field in state else set()


SWITCH_POE_RESET = "execute switch-controller switch-action poe reset "


def switch_poe_reset(key):
    serial, port = key.split(":")
    return f"{SWITCH_POE_RESET}{serial} {port}"


def shown_registered(text: str, table: str, key: str, *, requests: AdminRequests):
    """the check account answer for a registered table (show <table> for a singleton, show <table>
    "<key>" for an object, show <parent> <parent id> for a nested table). An answer that is cut off, does not parse or
    holds configuration below the object other than its child sections is refused; the caller gives it the reason
    code of the table."""
    registered = fortios_tables.hooks(table)
    if registered.kind == "nested":
        _shown_parent_scope(text, registered, table, key)
        return shown_object(text, table, key, requests=requests)
    if registered.kind == "object" and _answers_not_found(text):
        return None
    start = text.find("config %s" % table)
    if start < 0 or "--More--" in text:
        raise Rejected(["the check account answer holds no complete %s section" % table],
                       reason_codes=[ANSWER_UNREADABLE])
    try:
        root = l1_fortios.parse(text[start:])
    except (l1_fortios.ParseError, l1_fortios.TruncatedError) as exc:
        raise Rejected(["the check account answer does not parse: %s" % exc],
                       reason_codes=[ANSWER_UNREADABLE]) from None
    section = root.sub.get(table)
    if section is None or set(root.sub) != {table} or _repetitions(text[start:]):
        raise Rejected(["the check account returned incomplete or ambiguous configuration of %s" % table],
                       reason_codes=[ANSWER_UNREADABLE])
    if registered.kind == "singleton":
        node = section
        if node.sub or node.entries:
            raise Rejected(["the check account sees nested configuration in %s" % table],
                           reason_codes=[DEVICE_STATE_CHANGED])
    else:
        node = section.entries.get(key)
        if node is None or len(section.entries) != 1:
            raise Rejected(["the check account answer names no single object %s" % key],
                           reason_codes=[ANSWER_UNREADABLE])
        if node.entries or set(node.sub) - set(registered.child_sections):
            raise Rejected(["the check account sees nested configuration in %s %s" % (table, key)],
                           reason_codes=[DEVICE_STATE_CHANGED])
    if any(attr.unset for attr in node.attrs.values()):
        raise Rejected(["the check account returned an unset attribute of %s" % table],
                       reason_codes=[ANSWER_UNREADABLE])
    if table == "system snmp community":
        from .fortios_tab_snmp import community_attributes

        return community_attributes(node)
    if table == "system api-user":
        from .fortios_tab_admin import api_state

        return api_state(node)
    return _shown_attributes(node, requests=requests)


def _shown_parent_scope(text: str, registered, table: str, key: str) -> None:
    """the readback of a nested table reads its parent object as well; an excluded
    attribute or child section of the parent (DHCP options, DDNS) that the check account sees refuses the readback
    exactly as the plan refuses it, named only. A cut off or unparsable answer is refused here, before shown_object."""
    parent_table, _child = registered.parent
    start = text.find("config " + parent_table)
    if start < 0:
        return  # shown_object names the missing parent
    if "--More--" in text:
        raise Rejected(["the check account answer holds no complete %s section" % parent_table],
                       reason_codes=[ANSWER_UNREADABLE])
    try:
        parents = l1_fortios.parse(text[start:]).section(parent_table)
    except (l1_fortios.ParseError, l1_fortios.TruncatedError) as exc:
        raise Rejected(["the check account answer does not parse: %s" % exc],
                       reason_codes=[ANSWER_UNREADABLE]) from None
    parent = None if parents is None else parents.entries.get(split_nested(table, key)[0])
    if parent is None:
        return
    names = fortios_tables.excluded_names(registered, [*parent.attrs, *parent.sub])
    if names:
        raise Rejected(["the check account sees attributes Admin does not manage on %s %s: %s"
                        % (parent_table, split_nested(table, key)[0], ", ".join(names))],
                       reason_codes=[DEVICE_STATE_CHANGED])


def shown_nested(text: str, table: str, key: str):
    parent_table, child_table = NESTED[table]
    parent_key, child_key = split_nested(table, key)
    start = text.find("config " + parent_table)
    if start < 0:
        if table == DNS_TABLE and _answers_not_found(text):
            raise Rejected(["the check account cannot see the DNS zone"], reason_codes=[ANSWER_UNREADABLE])
        raise Rejected(["the check account cannot read %s" % parent_table], reason_codes=[ANSWER_UNREADABLE])
    tree = l1_fortios.parse(text[start:])
    parents = tree.section(parent_table)
    parent = None if parents is None else parents.entries.get(parent_key)
    if parent is None:
        raise Rejected(["the check account cannot see %s %s" % (parent_table, parent_key)],
                       reason_codes=[ANSWER_UNREADABLE])
    section = parent.section(child_table)
    entry = None if section is None else section.entries.get(child_key)
    return None if entry is None else {name: attr.value() for name, attr in entry.attrs.items() if not attr.unset}


def shown_object(text: str, table: str, key: str, *, requests: AdminRequests):
    if table in NESTED:
        return shown_nested(text, table, key)
    exact_read = table in (*ADDRESS_TABLES, POLICY_TABLE, PHASE2_TABLE, *NAT_TABLES, ISDB_TABLE)
    if exact_read:
        lines = [line.strip() for line in text.splitlines() if line.strip()]
        # FortiOS can report the CMDB lookup code after the absence marker.
        if lines in ([NOT_FOUND], [NOT_FOUND, "Command fail. Return code -3"]):
            return None
    elif _answers_not_found(text):
        return None
    start = text.find("config %s" % table)
    if start < 0:
        raise Rejected(["the check account answer holds no %s section" % table], reason_codes=[ANSWER_UNREADABLE])
    try:
        root = l1_fortios.parse(text[start:])
    except (l1_fortios.ParseError, l1_fortios.TruncatedError) as exc:
        if table == POLICY_TABLE:
            raise Rejected(["the policy could not be read completely"],
                           reason_codes=["fortios_policy_order_unreadable"]) from None
        raise Rejected(["the check account answer does not parse: %s" % exc],
                       reason_codes=[ANSWER_UNREADABLE]) from None
    section = root.sub.get(table)
    entry = None if section is None else section.entries.get(key)
    if entry is None:
        raise Rejected(["the check account answer names no object %s" % key], reason_codes=[ANSWER_UNREADABLE])
    if exact_read:
        list_fields = FORTIOS_POLICY_LIST_FIELDS if table == POLICY_TABLE else ("member", "macaddr")
        if (NOT_FOUND in text[:start] or "--More--" in text or len(section.entries) != 1 or entry.sub
                or _repetitions(text[start:]).get(entry.path)
                or any(attr.unset or (name in list_fields and _list_has_unsupported_whitespace(entry, name, attr.values))
                       for name, attr in entry.attrs.items())):
            raise Rejected(["the check account returned incomplete or ambiguous configuration of %s" % key],
                           reason_codes=[ANSWER_UNREADABLE])
    if table in (*NAT_TABLES, ISDB_TABLE):
        mandatory = ("extip", "mappedip", "extintf") if table == VIP_TABLE else ("startip", "endip")
        if table == ISDB_TABLE:
            mandatory = ()
        if (set(root.sub) != {table} or text[:start].strip()
                or text[start:].splitlines().count("config " + table) != 1
                or any(not entry.value(name) for name in mandatory)):
            raise Rejected(["the check account returned incomplete NAT object configuration"],
                           reason_codes=[ANSWER_UNREADABLE])
    if table == PHASE2_TABLE and (set(root.sub) != {table} or not entry.value("phase1name")):
        raise ipsec_refused("the check account returned incomplete Phase 2 configuration", "clear_readback_unreadable")
    return _shown_attributes(entry, requests=requests)


QUERY_SESSIONS = "get system admin list"
SYSTEM_SESSIONS = ("Fortimanager_Access",)


def foreign_sessions(text: str, own: set) -> int:
    lines = text.splitlines()
    header = next((index for index, line in enumerate(lines)
                   if "username" in line.split() and "profile" in line.split()), None)
    if header is None:
        raise Rejected(["the administrator session list is not readable"], reason_codes=[ANSWER_UNREADABLE])
    count = 0
    for line in lines[header + 1:]:
        words = line.split()
        if not words or (len(words) > 1 and words[1] in ("$", "#")) or words[0].endswith(("$", "#")):
            continue
        if words[0] not in own and words[0] not in SYSTEM_SESSIONS:
            count += 1
    return count
