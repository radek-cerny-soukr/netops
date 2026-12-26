"""Ruckus Unleashed management access and monitoring of the Ruckus adapter.

Only what the Unleashed 200.15 CLI reference documents with an exact syntax, a reversible form and a listing Admin
can read back is written; everything else is refused with its reason before the device is contacted.

``aaa-server`` (key = the AAA server name, update only): the address and port of an existing RADIUS
(authentication or accounting) server, ``aaa <name>``, ``ip-addr <IP>``, ``port <PORT>``, saved by ``end``. The
reference documents neither ``no aaa`` nor the readback of a new entry in the ``loaded`` form, so Admin neither creates
nor deletes a server, and the shared secret is not changed (the inverse could not restore the previous secret).
Admin never changes a server while the administrator login is not the local name and password (``show config``,
section ``Administrator Name/Password``, ``Mode= Authenticate using the <name> name and password``), and after every
write of this module the write account logs in again in a new session before the change is confirmed (otherwise the
change is returned).

``snmpv2-agent`` (key ``agent``): the SNMPv2 agent of ``config-sys-snmpv2`` (``system``, ``snmpv2``,
``contact``/``location``/``ro-community``/``rw-community``, ``end``; ``no snmpv2`` in ``config-sys`` disables it).
Enabling the agent needs a new read-only community from the vault (``ro-community-ref`` = ``SNMP_COMMUNITY_<NAME>``,
resolved only in the transport and verified in memory against the check account's readback) and replaces the
read-write community by a generated value that is never stored, so no earlier or default read-write community
becomes reachable. The inverse of enabling is ``no snmpv2``; it does not bring back the earlier communities (they are
never read into Admin), so after that return the agent is disabled with the communities of the change, and only the
status, contact, location and every WLAN are as before. Disabling the agent is returned by typing its earlier
contact, so an agent without a contact is not disabled (no inverse could be written). Contact and location are single
words and change only on an enabled agent whose earlier value is set (the reference has no form that clears them).
The communities themselves are bound to the plan only by an HMAC tag (``community_tag``, key of the Admin state
directory): a community changed outside Admin between the preview and the apply changes the plan_sha256.

The SNMPv2 trap profile adds the first receiver when both trap versions are disabled. The inverse uses
``no snmp-trap``: the indexed delete replies with success even when the target remains. An enabled event and
a reachable receiver are prerequisites for observing a notification.
"""
from __future__ import annotations

import hashlib
import hmac
import ipaddress
import json
import re

from netops_core.api import ANSWER_UNREADABLE, OUTSIDE_PROFILE, Rejected, VALUE_INVALID

from . import ruckus_users

AAA_TABLE = "aaa-server"
SNMP_TABLE = "snmpv2-agent"
TRAP_TABLE = "snmp-trap"
CREATED_WITH_REFERENCE = {ruckus_users.TABLE: "password-ref", TRAP_TABLE: "community-ref"}
TABLES = (AAA_TABLE, SNMP_TABLE, *CREATED_WITH_REFERENCE)
# the tables whose object only show config lists
CONFIG_TABLES = (SNMP_TABLE, TRAP_TABLE)
SNMP_KEY = "agent"
REFUSED = {
    "snmpv3-agent": "the Unleashed 200.15 CLI reference shows no command that enables the SNMPv3 agent; Admin does"
                    " not change SNMPv3",
}
MGMT_HEADER = "\n#netops-ruckus-management\n"
CONFIG_SECTIONS = ("SNMP Agent:", "SNMP Trap:", "SNMPV3 Agent:", "Administrator Name/Password:")
AAA_QUERY = "show aaa all"
CONFIG_QUERY = "show config"
FIELD = re.compile(r"^\s+([^=]+?)\s*=\s?(.*?)\s*$")
_LEGACY_SECRET_LABEL = re.compile(r"community|phrase|password|secret|key|token", re.I)
COMMUNITY_REF_PREFIX = "<vault-secret:"
VAULT_REFERENCE = re.compile(r"<vault-secret:([A-Z][A-Z0-9_]+)>")
COMMUNITY_REF = re.compile(r"^SNMP_COMMUNITY_[A-Z0-9_]{1,48}$")
COMMUNITY_VALUE = re.compile(r"^[A-Za-z0-9_.-]{8,32}$")
GENERATED_COMMUNITY = "<generated-community>"
WORD = re.compile(r"^[A-Za-z0-9@._:/+-]{1,64}$")
AAA_TYPES = {"RADIUS server": "radius-auth", "RADIUS Accounting server": "radius-acct"}
PRIMARY = {"radius-auth": "Primary RADIUS:", "radius-acct": "Primary RADIUS Accounting:"}
WRITE_ONLY = ("ro-community-ref", "password-ref")


def refuse(table: str) -> None:
    if table in REFUSED:
        raise Rejected([REFUSED[table]], reason_codes=["ruckus_operation_undocumented"])


def redact(text: str) -> str:
    from .ruckus import redact as redact_listing

    return redact_listing(text)


def config_sections(config: str) -> list:
    """The SNMP and administrator sections of show config (every block of a listed heading, up to its blank line)."""
    blocks, current = [], None
    for line in config.replace("\r", "").split("\n"):
        if line.strip() in CONFIG_SECTIONS and not line.startswith(" "):
            current = [line.strip()]
            blocks.append(current)
        elif current is not None and line.strip():
            current.append(line.rstrip())
        else:
            current = None
    return blocks


TAG_CONTEXT = "netops-ruckus-snmpv2-agent-communities"
TRAP_HEAD = ["SNMP Trap:", "  Format= Version2"]
TRAP_V3_OFF = ["SNMP Trap:", "  Format= Version3", "  Status= Disabled"]


def trap_state(blocks):
    """Return a known disabled state or the complete listing of the one supported IPv4 receiver."""
    traps = [block for block in blocks if block[0] == "SNMP Trap:"]
    if len(traps) != 2 or TRAP_V3_OFF not in traps:
        return None
    trap = next(block for block in traps if block != TRAP_V3_OFF)
    if trap == [*TRAP_HEAD, "  Status= Disabled"]:
        return {}
    if len(trap) != 6 or trap[:4] != [*TRAP_HEAD, "  Status= Enabled", "  1:"]:
        return None
    address, community = map(FIELD.fullmatch, trap[4:])
    if (address is None or address[1] != "Trap Server IP/IPV6 Address" or community is None
            or community[1].casefold() != "trap server community" or not community[2]):
        return None
    try:
        return {"ip-addr": str(ipaddress.IPv4Address(address[2].strip())), "community": community[2].strip()}
    except ValueError:
        return None


def trap_refusal(message):
    return Rejected([message], reason_codes=["ruckus_trap_scope_unreadable"])


def community_tag(config: str, key) -> str | None:
    """The HMAC-SHA256 tag of both communities of the SNMPv2 agent (unredacted show config), or None without a key or
    without a readable agent section. Only the tag leaves the memory; the key never does."""
    if not key:
        return None
    values = {}
    for block in config_sections(config):
        if block[0] == "SNMP Agent:":
            for row in block[1:]:
                found = FIELD.match(row)
                if found and found.group(1) in ("RO Community", "RW Community"):
                    values[found.group(1)] = found.group(2)
    if set(values) != {"RO Community", "RW Community"}:
        return None
    text = "%s|%s|%s" % (TAG_CONTEXT, values["RO Community"], values["RW Community"])
    return hmac.new(key, text.encode("utf-8"), hashlib.sha256).hexdigest()


def trap_community_tag(value: str, key) -> str | None:
    if not key:
        return None
    return hmac.new(key, b"netops-ruckus-snmpv2-trap-community|" + value.encode(), hashlib.sha256).hexdigest()


def compose(config: str, aaa: str, key=None, *, users=None, roles=None) -> str:
    """The redacted management listings and HMAC tags of the SNMPv2 communities."""
    blocks = config_sections(redact(config))
    document = {"config": blocks, "aaa": redact(aaa), "community_tag": community_tag(config, key)}
    trap = trap_state(config_sections(config)) if key else None
    if trap:
        document["trap_community_tag"] = trap_community_tag(trap["community"], key)
    if users is not None:
        document.update(users=users, roles=roles)
    return MGMT_HEADER + json.dumps(document, sort_keys=True) + "\n"


class Management:
    def __init__(self, text: str):
        try:
            data = json.loads(text)
        except ValueError:
            data = None
        if (not isinstance(data, dict) or not isinstance(data.get("config"), list) or not isinstance(data.get("aaa"), str)
                or any(not isinstance(block, list) or not block or any(not isinstance(row, str) for row in block)
                       for block in data["config"])):
            raise Rejected(["the management section of the snapshot is not readable"],
                           reason_codes=[ANSWER_UNREADABLE])
        self.community_tag = data.get("community_tag")
        self.trap_community_tag = data.get("trap_community_tag")
        if any(tag is not None and not (isinstance(tag, str) and re.fullmatch(r"[0-9a-f]{64}", tag))
               for tag in (self.community_tag, self.trap_community_tag)):
            raise Rejected(["the management section of the snapshot is not readable"],
                           reason_codes=[ANSWER_UNREADABLE])
        self.blocks = data["config"]
        self.aaa_text = data["aaa"]
        self.agent = self._agent()
        self.servers = parse_aaa(self.aaa_text)
        self.users = data.get("users")
        self.roles = data.get("roles")

    def _block(self, heading: str):
        found = [block for block in self.blocks if block[0] == heading]
        return found[0] if found else None

    def _agent(self):
        block = self._block("SNMP Agent:")
        if block is None:
            return None
        values = {}
        for row in block[1:]:
            found = FIELD.match(row)
            if found is None or found.group(1) in values:
                return None
            values[found.group(1)] = found.group(2)
        if not {"Status", "Contact", "Location", "RO Community", "RW Community"} <= set(values):
            return None
        return values

    def digest_rows(self, table: str, key: str) -> list:
        rows = []
        for block in self.blocks:
            if table == TRAP_TABLE and block[:2] == TRAP_HEAD:
                continue
            own = table == SNMP_TABLE and block[0] == "SNMP Agent:"
            rows.append(block[0])
            rows.extend(row for row in block[1:]
                        if not (own and FIELD.match(row) and FIELD.match(row).group(1) in ("Status", "Contact", "Location")))
        for name in sorted(self.servers):
            server = self.servers[name]
            rows.append("AAA %s" % name)
            rows.extend(server["lines"] if name != key or table != AAA_TABLE else server["rest"])
        if table == ruckus_users.TABLE:
            rows.append(json.dumps({name: user for name, user in self.users.items() if name != key}, sort_keys=True))
            rows.append(json.dumps(self.roles, sort_keys=True))
        return rows


def require_administrator(config: str, table: str, key: str) -> None:
    """The administrator section of show config, checked before a write that could reach the access of Admin: an AAA
    server changes only while the login is the local name and password, and a local user is never the built-in one."""
    block = next((block for block in config_sections(config) if block[0] == "Administrator Name/Password:"), [])
    values = {found.group(1): found.group(2) for found in map(FIELD.match, block[1:]) if found}
    name = values.get("Name")
    if table == ruckus_users.TABLE:
        if not name or key.casefold() == name.casefold():
            raise Rejected(["the built-in administrator account is protected"],
                           reason_codes=["ruckus_admin_access_protected"])
    elif not name or values.get("Mode") != "Authenticate using the %s name and password" % name:
        raise Rejected(["the administrator login is not the local name and password; Admin does not change an AAA"
                        " server that may carry its own access"],
                       reason_codes=[OUTSIDE_PROFILE if name else ANSWER_UNREADABLE])


def parse_aaa(text: str) -> dict:
    """The RADIUS entries of show aaa all: name -> {type, ip-addr, port, lines, rest, unsupported}."""
    rows = [line.rstrip() for line in text.replace("\r", "").split("\n") if line.strip()]
    if rows and rows[0].strip() == AAA_QUERY:
        rows = rows[1:]
    if not rows or rows[0].strip() != "AAA:":
        raise Rejected(["the AAA listing is not complete"], reason_codes=[ANSWER_UNREADABLE])
    blocks, current = [], None
    for row in rows[1:]:
        if row.strip() == "ID:":
            continue
        if re.fullmatch(r" {4}[0-9]+:", row):
            current = []
            blocks.append(current)
        elif current is None:
            raise Rejected(["the AAA listing has a line outside an entry"], reason_codes=[ANSWER_UNREADABLE])
        else:
            current.append(row)
    servers = {}
    for block in blocks:
        values = {}
        for row in block:
            found = FIELD.match(row)
            if found and row.startswith("      ") and not row.startswith("       "):
                values[found.group(1)] = found.group(2)
        name = values.get("Name")
        if not name or name in servers:
            raise Rejected(["the AAA listing has an entry without a unique name"], reason_codes=[ANSWER_UNREADABLE])
        kind = AAA_TYPES.get(values.get("Type", ""))
        server = {"type": kind, "lines": list(block), "rest": [], "unsupported": []}
        if kind is not None:
            primary, inside = {}, False
            for row in block:
                if row == "      " + PRIMARY[kind]:
                    inside = True
                    continue
                if inside and row.startswith("        "):
                    found = FIELD.match(row)
                    if found and found.group(1) in ("IP Address", "Port"):
                        primary[found.group(1)] = found.group(2)
                        continue
                elif inside:
                    inside = False
                server["rest"].append(row)
            if set(primary) != {"IP Address", "Port"} or not primary["IP Address"]:
                server["unsupported"].append("primary server address not listed")
            server["ip-addr"], server["port"] = primary.get("IP Address", ""), primary.get("Port", "")
        servers[name] = server
    return servers


def load(text: str):
    """The management section of a composed snapshot, or None when the snapshot has none."""
    return Management(text) if text else None


def entries(snapshot, table: str, entry_class):
    management = snapshot.management
    if management is None:
        return None
    if table == ruckus_users.TABLE:
        if management.users is None or management.roles is None:
            return None
        return ruckus_users.entries(management.users, entry_class)
    if table == TRAP_TABLE:
        trap = trap_state(management.blocks)
        if trap is None:
            raise trap_refusal("the single-receiver SNMPv2 state or disabled SNMPv3 state is unverified")
        if not trap:
            return {}
        entry = entry_class("1")
        entry.attributes = {"ip-addr": trap["ip-addr"]}
        return {entry.name: entry}
    found = {}
    if table == SNMP_TABLE:
        agent = management.agent
        if agent is None:
            return None
        entry = entry_class(SNMP_KEY)
        status = agent["Status"].lower()
        entry.attributes = {"status": status}
        if status not in ("enabled", "disabled"):
            entry.unsupported.append("Status %s" % agent["Status"])
        for name, field in (("contact", "Contact"), ("location", "Location")):
            if agent[field]:
                if WORD.fullmatch(agent[field]):
                    entry.attributes[name] = agent[field]
                else:
                    entry.unsupported.append("%s is not a single word" % field)
        found[SNMP_KEY] = entry
        return found
    for name, server in management.servers.items():
        if server["type"] is None:
            continue
        entry = entry_class(name)
        entry.attributes = {"type": server["type"], "ip-addr": server["ip-addr"], "port": server["port"]}
        entry.unsupported = list(server["unsupported"])
        entry.lines = server["lines"]
        found[name] = entry
    return found


def rest_digest(snapshot, table: str, key: str, *, legacy=False) -> str:
    rows = ["%s\n%s %s" % (snapshot.firmware, table, key)]
    for row in snapshot.management.digest_rows(table, key):
        field = FIELD.match(row) if legacy else None
        if field and field[2] and _LEGACY_SECRET_LABEL.search(field[1]):
            row = row.partition("=")[0] + "= <redacted>"
        rows.append(row)
    rows.append("WLANS")
    for name in sorted(snapshot.wlans):
        rows.append("WLAN %s" % name)
        rows.extend(snapshot.wlan_lines(name, legacy=legacy))
    return hashlib.sha256("\n".join(rows).encode("utf-8")).hexdigest()


def prechecks(snapshot, table: str, op: str, key: str, before, after, changes: dict, undo=False) -> list:
    if table == ruckus_users.TABLE:
        return ruckus_users.prechecks(snapshot.management, key, op, before, after, changes, undo)
    if table == TRAP_TABLE:
        return []  # entries() has already proved the exact state needed for create or undo
    reasons = []
    if op != "update":
        return ["%s is only updated: the reference documents no reversible create or delete" % table]
    management = snapshot.management
    if table == AAA_TABLE:
        if set(changes) - {"ip-addr", "port"}:
            reasons.append("an AAA server changes only its address and port")
        port = changes.get("port")
        if port is not None and not (port.isdigit() and 1 <= int(port) <= 65535):
            reasons.append("port is a number from 1 to 65535")
        return reasons
    ref = changes.get("ro-community-ref")
    if "ro-community-ref" in changes and (ref is None or not COMMUNITY_REF.fullmatch(ref)):
        reasons.append("ro-community-ref names a vault entry SNMP_COMMUNITY_<NAME>")
    was, will = (before or {}).get("status"), (after or {}).get("status")
    if management.community_tag is None:
        reasons.append("the SNMPv2 communities cannot be bound to the plan (no community tag: the Admin state key or the"
                       " agent section is missing)")
    if was == "enabled" and will == "disabled" and not (before or {}).get("contact") and not undo:
        # the inverse of disabling enables the agent again by typing its earlier contact; without one no inverse
        # can be written (an empty inverse is never accepted as a return)
        reasons.append("disabling an SNMPv2 agent without a contact has no return: the inverse enables the agent again"
                       " by its earlier contact (set a contact first)")
    if was == "enabled" and ref is not None:
        reasons.append("the read-only community of an enabled agent is not changed: the inverse could not restore the"
                       " earlier community")
    # the undo of disabling enables the agent again by its earlier contact, which keeps the earlier communities
    reenabled = undo and changes.get("contact") is not None and changes.get("contact") == (before or {}).get("contact")
    if was == "disabled" and will == "enabled" and ref is None and not reenabled:
        reasons.append("enabling the SNMPv2 agent needs a new read-only community (ro-community-ref)")
    if will != "enabled" and ref is not None:
        reasons.append("a read-only community is set only when the agent is enabled")
    for name in ("contact", "location"):
        if name not in changes:
            continue
        if changes[name] is None:
            reasons.append("%s cannot be cleared: the reference has no form that clears it" % name)
        elif not WORD.fullmatch(changes[name]):
            reasons.append("%s is a single word of letters, digits and @._:/+-" % name)
        elif name == "contact" and reenabled:
            continue
        elif will != "enabled" or was != "enabled" or not (before or {}).get(name):
            reasons.append("%s changes only on an enabled agent where it is already set (the inverse writes the earlier"
                           " value)" % name)
    return reasons


def render_update(table: str, key: str, assign: dict, remove: list) -> list:
    if table == ruckus_users.TABLE:
        return ruckus_users.render_update(key, assign, remove)
    if table == AAA_TABLE:
        lines = ["ip-addr %s" % assign["ip-addr"]] if "ip-addr" in assign else []
        lines += ["port %s" % assign["port"]] if "port" in assign else []
        if not lines:
            raise Rejected(["the AAA change names no address or port"], reason_codes=[VALUE_INVALID])
        return ["config", "aaa %s" % key] + lines + ["end", "exit"]
    agent = []
    for name in ("contact", "location"):
        if name in assign:
            agent.append("%s %s" % (name, assign[name]))
    if assign.get("ro-community-ref") is not None:
        agent.append("ro-community %s%s>" % (COMMUNITY_REF_PREFIX, assign["ro-community-ref"]))
        agent.append("rw-community %s" % GENERATED_COMMUNITY)
    lines = ["config", "system"]
    if agent:
        lines += ["snmpv2", *agent, "end"]
    if assign.get("status") == "disabled":
        lines.append("no snmpv2")
    elif assign.get("status") == "enabled" and not agent:
        # enabling without a community or contact is not possible (the prechecks refuse such a change); as the
        # inverse of disabling an agent without contact it stays empty: that return is not possible
        return []
    if len(lines) == 2:
        return []  # nothing to write (the prechecks refuse such a change with its reason)
    return lines + ["exit", "exit"]


def agent_community(config: str):
    """The read-only community the check account reads (unredacted show config), only compared in memory."""
    for block in config_sections(config):
        if block[0] == "SNMP Agent:":
            for row in block[1:]:
                found = FIELD.match(row)
                if found and found.group(1) == "RO Community":
                    return found.group(2)
    return None
