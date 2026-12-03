"""EOS management and monitoring profiles (E21.1): SNMPv3 trap receivers and the global SNMP trap switch.

Syntax source: Arista AVD eos_cli_config_gen template snmp-server.j2 (github.com/aristanetworks/avd), which renders the
running-config lines "snmp-server host ADDRESS [vrf VRF] version 3 auth|priv USER" and "[no] snmp-server enable traps".

The trap receiver uses an existing SNMPv3 user. The separate SNMPv3 user profile manages its credentials.

The privilege-1 check account cannot read show running-config. These trap settings are read a second time by
the write account (observe). EOS SNMPv3 users have a separate operational readback, show snmp user | json.
"""
from __future__ import annotations

import ipaddress
import re

from netops_admin.errors import Rejected

HOST = "snmp-host"
TRAPS = "snmp-traps"
TABLES = frozenset({HOST, TRAPS})
DEFAULT_VRF = "default"
VRF = r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,62}"
USER = r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,31}"
HOST_LINE = re.compile(r"^snmp-server host (\S+)(?: vrf (%s))? (.*)$" % VRF)
V3_REST = re.compile(r"^version 3 (auth|priv) (%s)$" % USER)
USER_LINE = re.compile(r"^snmp-server user (%s) \S+ v3(?: |$)" % USER)
TRAP_LINES = {"snmp-server enable traps": "enabled", "no snmp-server enable traps": "disabled"}


def refusal(message, code="eos_management_unsupported"):
    return Rejected([message], reason_codes=[code])


def address(value):
    try:
        if not isinstance(value, str) or "%" in value:
            raise ValueError
        return str(ipaddress.ip_address(value))
    except ValueError:
        return None


def host_key(vrf, host):
    host = address(host) or host
    return host if vrf in (None, DEFAULT_VRF) else "%s/%s" % (vrf, host)


def key_parts(key):
    vrf, _, host = key.rpartition("/")
    return vrf or DEFAULT_VRF, host


class _Entry:
    def __init__(self, name):
        self.name = name
        self.attributes = {}
        self.unsupported = []


def entries(snapshot, table, entry_type=_Entry):
    if table == TRAPS:
        entry = entry_type(TRAPS)
        for block in snapshot.blocks:
            if block.header in TRAP_LINES:
                if "traps" in entry.attributes or block.children:
                    entry.unsupported.append("unsupported SNMP trap line %d" % block.line)
                entry.attributes["traps"] = TRAP_LINES[block.header]
        return {TRAPS: entry}
    result = {}
    for block in snapshot.blocks:
        match = HOST_LINE.fullmatch(block.header)
        if match is None:
            continue
        key = host_key(match[2], match[1])
        duplicate = key in result
        entry = result.setdefault(key, entry_type(key))
        rest = V3_REST.fullmatch(match[3])
        if duplicate or rest is None or block.children:
            # a v1/v2c receiver carries its community in the line: only the line number is named
            entry.unsupported.append("unsupported SNMP host line %d" % block.line)
            continue
        entry.attributes.update({"security": rest[1], "user": rest[2]})
    return result


def users(snapshot):
    return {match[1] for block in snapshot.blocks if (match := USER_LINE.match(block.header))}


def without_object(lines, table, key):
    for line in lines:
        if table == TRAPS and line in TRAP_LINES:
            continue
        match = HOST_LINE.fullmatch(line) if table == HOST else None
        if match and host_key(match[2], match[1]) == key:
            continue
        yield line


def _host_line(key, state):
    vrf, host = key_parts(key)
    scope = "" if vrf == DEFAULT_VRF else " vrf " + vrf
    return "snmp-server host %s%s version 3 %s %s" % (host, scope, state["security"], state["user"])


def _host_removal(key, state):
    vrf, host = key_parts(key)
    scope = "" if vrf == DEFAULT_VRF else " vrf " + vrf
    return "no snmp-server host %s%s version 3 %s %s" % (host, scope, state["security"], state["user"])


def _trap_lines(before, after):
    if before.get("traps") == after.get("traps"):
        return []
    if "traps" not in after:
        return ["default snmp-server enable traps"]
    return ["snmp-server enable traps" if after["traps"] == "enabled" else "no snmp-server enable traps"]


def render(table, key, before, after):
    if before == after:
        return []
    if table == TRAPS:
        return ["configure terminal", *_trap_lines(before or {}, after or {}), "end"]
    lines = [] if before is None else [_host_removal(key, before)]
    if after is not None:
        lines.append(_host_line(key, after))
    return ["configure terminal", *lines, "end"]


def snapshot_after(snapshot, plan):
    table, key = plan["table"], plan["key"]
    state = plan["predicted"]["after"]
    lines = list(without_object(snapshot.lines, table, key))
    end = lines.index("end")
    if table == TRAPS:
        added = _trap_lines({}, state or {}) if (state or {}).get("traps") else []
    else:
        added = [] if state is None else [_host_line(key, state)]
    lines[end:end] = added
    return "\n".join(lines)


def prechecks(snapshot, table, key, op, before, after, impact, protected, *, undo=False):
    if table == TRAPS:
        if not undo and impact != key:
            raise refusal("the SNMP trap switch changes the notifications of every receiver; endpoint_impact must "
                          "name snmp-traps", "endpoint_impact_required")
        return
    vrf, host = key_parts(key)
    if address(host) != host or key != host_key(vrf, host):
        raise refusal("use a canonical IP address, optionally preceded by a non-default VRF and '/'")
    vrfs = {block.header.removeprefix("vrf instance ") for block in snapshot.blocks
            if block.header.startswith("vrf instance ")} | {DEFAULT_VRF}
    if vrf not in vrfs:
        raise refusal("the requested VRF is missing from running-config")
    if after is not None:
        if set(after) != {"security", "user"} or after["security"] not in ("auth", "priv"):
            raise refusal("an SNMPv3 trap receiver needs user and security auth or priv")
        if after["user"] not in users(snapshot) and not undo:
            raise refusal("SNMPv3 user %s does not exist on the switch" % after["user"], "eos_management_user_missing")
    if before is not None and not undo and impact != key:
        raise refusal("changing or removing a configured trap receiver requires endpoint_impact naming %s" % key,
                      "endpoint_impact_required")


def observe(access, eos_module, table, key):
    """Second, independent read of show running-config by the write account (see the module notes)."""
    try:
        snapshot = eos_module.load(access.query("show running-config"), None)
    except Exception:
        raise refusal("the EOS readback of %s %s is unreadable" % (table, key),
                      "eos_management_readback_unreadable") from None
    entry = entries(snapshot, table).get(key)
    if entry is None:
        return None
    if entry.unsupported:
        raise refusal("the EOS readback of %s %s holds configuration outside the profile" % (table, key),
                      "eos_management_readback_unreadable")
    return dict(entry.attributes)
