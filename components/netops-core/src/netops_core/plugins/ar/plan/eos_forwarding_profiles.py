"""EOS forwarding profiles: VRF instances and explicit changes to trunk or LAG ports.

vrf: "vrf instance NAME" with an optional description (running-config block, Arista AVD template vrfs.j2). An L3
interface is put into the VRF by the existing l3-interface profile (attribute vrf) and IP routing of the VRF by the
ip-routing profile (key = VRF name); a VRF that any line still names is not deleted.

uplink-port: the admin state and the description of a trunk port, a port-channel member or a Port-Channel,
which the interface profile refuses as an uplink (port_uplink / port_lag_member). A trunk is a switched port in
switchport mode trunk; any other mode (access, dot1q-tunnel, trunk phone) is refused (port_unsupported_interface). The change needs endpoint_impact
naming the port, and a live check that the port does not carry the SSH management path (exec_eos): the VLANs of a
switched port, and for a routed Port-Channel the egress interface of the live route to every SSH peer in its VRF. The check account
reads the result in show interfaces N status and show interfaces N description, as for the interface profile.
"""
from __future__ import annotations

import re

from netops_core.api import Rejected

VRF = "vrf"
UPLINK = "uplink-port"
TABLES = frozenset({VRF, UPLINK})
INDENT = "   "
VRF_NAME = re.compile(r"[A-Za-z][A-Za-z0-9_.-]{0,31}")
VRF_HEADER = re.compile(r"^vrf instance (\S+)$")
VRF_ROUTING_DISABLED = "no ip routing vrf "
ETHERNET = re.compile(r"Ethernet[1-9][0-9]{0,2}(?:/[1-9][0-9]{0,2}){0,2}")
CHANNEL = re.compile(r"Port-Channel[1-9][0-9]{0,5}")
# a trunk is only a port in switchport mode trunk: dot1q-tunnel, trunk phone, a routed port or a port that only names
# switchport trunk options (and stays in the default access mode) is no uplink of this profile
TRUNK = re.compile(r"^switchport mode trunk$")
LAG = re.compile(r"^channel-group ([1-9][0-9]{0,5}) ")
DESCRIPTION_REFUSED = re.compile(r"[?\x00-\x1f\x7f-\x9f]")


def refusal(message, code="eos_forwarding_unsupported"):
    return Rejected([message], reason_codes=[code])


def _children(block):
    return [child[len(INDENT):] for child in block.children
            if child.startswith(INDENT) and not child.startswith(INDENT + " ")]


def _vrf_state(block):
    state, unsupported = {}, []
    for line in _children(block):
        if line.startswith("description ") and "description" not in state:
            state["description"] = line[len("description "):]
        else:
            unsupported.append("unsupported VRF line")
    return state, unsupported


def uplink_kind(snapshot, key):
    """trunk, lag-member or port-channel for a port the profile changes, None for any other interface."""
    if key not in snapshot.interfaces:
        return None
    if CHANNEL.fullmatch(key):
        return "port-channel"
    if not ETHERNET.fullmatch(key):
        return None
    lines = snapshot.interface_lines(key)
    if any(LAG.match(line) for line in lines):
        return "lag-member"
    if any(TRUNK.fullmatch(line) for line in lines) and not any(line == "no switchport" for line in lines):
        return "trunk"
    return None


def _uplink_state(lines):
    state, unsupported = {}, []
    for line in lines:
        if line == "shutdown":
            name, value = "admin-state", "disabled"
        elif line.startswith("description "):
            name, value = "description", line[len("description "):]
        else:
            continue
        if name in state:
            unsupported.append("repeated %s" % name)
        state[name] = value
    return state, unsupported


def entries(snapshot, table, entry_type):
    result = {}
    if table == VRF:
        for block in snapshot.blocks:
            match = VRF_HEADER.fullmatch(block.header)
            if match:
                entry = entry_type(match[1])
                entry.attributes, entry.unsupported = _vrf_state(block)
                result[match[1]] = entry
        return result
    for name in snapshot.interfaces:
        # every Ethernet port and Port-Channel is listed; prechecks refuse a port that is no trunk or LAG port
        if ETHERNET.fullmatch(name) or CHANNEL.fullmatch(name):
            entry = entry_type(name)
            entry.attributes, entry.unsupported = _uplink_state(snapshot.interface_lines(name))
            result[name] = entry
    return result


def _owned(line):
    return line in ("shutdown", "no shutdown") or line.startswith("description ")


def without_object(lines, table, key, *, keep_vrf_default=False):
    vrf_header = "vrf instance %s" % key
    # cEOS creates this default with the VRF and removes it when the VRF is deleted.
    # Retain a dangling line for a missing VRF so verification can detect incomplete cleanup.
    implicit_default = table == VRF and not keep_vrf_default and vrf_header in lines
    inside = False
    for line in lines:
        if implicit_default and line == VRF_ROUTING_DISABLED + key:
            inside = False
            continue
        if line and not line.startswith(" "):
            inside = line == (vrf_header if table == VRF else "interface %s" % key)
            if table == VRF and inside:
                continue
            yield line
            continue
        if inside and (table == VRF or (line.startswith(INDENT) and _owned(line.strip()))):
            continue
        yield line


def is_literal_description(value: str) -> bool:
    return bool(value) and not DESCRIPTION_REFUSED.search(value) and value.isprintable() and value == value.strip()


def _description(value):
    if not is_literal_description(value):
        raise refusal("the description cannot be written literally")
    return value


def _uplink_lines(before, after):
    lines = []
    if before.get("description") != after.get("description"):
        lines.append("description " + _description(after["description"]) if after.get("description")
                     else "no description")
    if before.get("admin-state", "enabled") != after.get("admin-state", "enabled"):
        lines.append("shutdown" if after.get("admin-state") == "disabled" else "no shutdown")
    return lines


def render(table, key, before, after):
    if before == after:
        return []
    if table == UPLINK:
        return ["configure terminal", "interface %s" % key, *_uplink_lines(before or {}, after or {}), "end"]
    if after is None:
        return ["configure terminal", "no vrf instance %s" % key, "end"]
    before = before or {}
    lines = []
    if before.get("description") != after.get("description"):
        lines.append("description " + _description(after["description"]) if after.get("description")
                     else "no description")
    return ["configure terminal", "vrf instance %s" % key, *lines, "end"]


def snapshot_after(snapshot, plan):
    table, key = plan["table"], plan["key"]
    state = plan["predicted"]["after"]
    lines = list(without_object(snapshot.lines, table, key, keep_vrf_default=state is not None))
    if table == UPLINK:
        header = lines.index("interface %s" % key)
        end = header + 1
        while end < len(lines) and lines[end].startswith(" "):
            end += 1
        added = [INDENT + line for line in _uplink_lines({}, state or {})
                 if line not in ("no shutdown", "no description")]
        lines[end:end] = added
        return "\n".join(lines)
    if state is not None:
        block = ["vrf instance %s" % key]
        if state.get("description"):
            block.append(INDENT + "description " + state["description"])
        position = next((index for index, line in enumerate(lines)
                         if line.startswith("interface ") or line == "end"), lines.index("end"))
        lines[position:position] = block + ["!"]
    return "\n".join(lines)


def references(snapshot, key):
    """Lines other than the VRF block that name the VRF (interfaces, routing, routes, services)."""
    found = []
    pattern = re.compile(r"(?:^|\s)vrf %s(?:\s|$)" % re.escape(key))
    for block in snapshot.blocks:
        if VRF_HEADER.fullmatch(block.header):
            continue
        if block.header == VRF_ROUTING_DISABLED + key and not block.children:
            continue
        if pattern.search(block.header) or any(pattern.search(child) for child in block.children):
            found.append(block.header)
    return found


def prechecks(snapshot, table, key, op, before, after, impact, protected, *, undo=False):
    protected = protected or {}
    if table == VRF:
        if not VRF_NAME.fullmatch(key) or key.casefold() == "default":
            raise refusal("a VRF name is a letter and up to 31 letters, digits, '_', '.' or '-' (not default)")
        if key.casefold() in {str(name).casefold() for name in protected.get("vrf", ())}:
            raise refusal("VRF %s is protected" % key, "port_protected")
        if after is None and references(snapshot, key):
            raise refusal("VRF %s is still used by %d configuration statements; remove them first"
                          % (key, len(references(snapshot, key))), "eos_forwarding_vrf_in_use")
        if after and after.get("description"):
            _description(after["description"])
        return
    kind = uplink_kind(snapshot, key)
    if kind is None:
        raise refusal("interface %s is not a trunk, a port-channel member or a Port-Channel; use the interface "
                      "profile" % key, "port_unsupported_interface")
    if key.casefold() in {str(name).casefold() for name in protected.get("interface", ())}:
        raise refusal("interface %s is protected" % key, "port_protected")
    if not undo and impact != key:
        raise refusal("a change of the trunk or LAG port %s cuts or restores the traffic of everything behind it; "
                      "endpoint_impact must name %s" % (key, key), "endpoint_impact_required")
    if after and after.get("description"):
        _description(after["description"])


def carried_interface(snapshot, key):
    """The interface whose switchport lines describe the VLANs of the port (the Port-Channel of a member)."""
    for line in snapshot.interface_lines(key):
        match = LAG.match(line)
        if match:
            return "Port-Channel" + match[1]
    return key


def cuts_traffic(before, after):
    return (after or {}).get("admin-state") == "disabled" and (before or {}).get("admin-state") != "disabled"
