"""EOS access port profiles (E21.2): SPAN monitor sessions, storm control, port QoS trust, PoE limit and priority and
DHCP snooping.

Syntax source: Arista AVD eos_cli_config_gen templates (github.com/aristanetworks/avd, python-avd/pyavd/
_eos_cli_config_gen/j2templates/eos: monitor-sessions.j2, ethernet-interfaces.j2, ip-dhcp-snooping.j2), which render the
running-config lines of EOS. PoE limit/priority and DHCP snooping need a physical EOS switch: they are implemented from
that documentation and verified only by simulation (tests with a Python interpreter of the sent lines over fixtures),
neither on cEOS nor on hardware.

The privilege-1 check account of cEOSLab cannot read show running-config and no operational answer of these
features is measured yet; the readback of these tables is a second, independent read of show running-config by the
write account (observe), compared with the predicted state, besides the postcheck of the whole configuration.
"""
from __future__ import annotations

import re

from netops_admin.errors import Rejected

MONITOR = "monitor-session"
STORM = "storm-control"
QOS = "port-qos"
POE = "poe-port"
SNOOPING = "dhcp-snooping"
TABLES = frozenset({MONITOR, STORM, QOS, POE, SNOOPING})
INTERFACE_TABLES = frozenset({STORM, QOS, POE})
INDENT = "   "
ETHERNET = re.compile(r"Ethernet[1-9][0-9]{0,2}(?:/[1-9][0-9]{0,2}){0,2}")
CHANNEL = re.compile(r"Port-Channel[1-9][0-9]{0,5}")
MEMBER = re.compile(r"^channel-group ([1-9][0-9]{0,5}) ")
SESSION = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{0,31}")
LEVEL = r"(?:100(?:\.0{1,2})?|[0-9]{1,2}(?:\.[0-9]{1,2})?|pps [1-9][0-9]{0,8})"
# attribute: (line prefix, value pattern, removal line)
FIELDS = {
    STORM: {
        "broadcast": ("storm-control broadcast level ", LEVEL, "no storm-control broadcast"),
        "multicast": ("storm-control multicast level ", LEVEL, "no storm-control multicast"),
        "unknown-unicast": ("storm-control unknown-unicast level ", LEVEL, "no storm-control unknown-unicast"),
    },
    QOS: {
        "trust": ("qos trust ", r"cos|dscp", "default qos trust"),
        "cos": ("qos cos ", r"[0-7]", "no qos cos"),
    },
    POE: {
        "priority": ("poe priority ", r"critical|high|medium|low", "no poe priority"),
        "limit": ("poe limit ", r"[0-9]{1,2}\.[0-9]{2}", "no poe limit"),
    },
}
OWNED = {
    STORM: re.compile(r"^storm-control (?:broadcast|multicast|unknown-unicast|all)(?: |$)"),
    QOS: re.compile(r"^(?:no )?qos (?:trust|cos)(?: |$)"),
    POE: re.compile(r"^poe (?:priority|limit)(?: |$)"),
}
MONITOR_LINE = re.compile(r"^monitor session (\S+) (.+)$")
# The EOS Data Transfer reference documents per-source IPv4 ACL filters.
MONITOR_SOURCE_OPTIONS = re.compile(r"(?:(?:rx|tx|both)(?: |$))?(?:ip access-group [A-Za-z0-9_.-]+)?")
SNOOPING_LINES = {"ip dhcp snooping": ("snooping", "enabled"),
                  "ip dhcp snooping information option": ("information-option", "enabled")}
SNOOPING_VLAN = re.compile(r"^ip dhcp snooping vlan ([0-9,-]+)$")


def refusal(message, code="eos_access_unsupported"):
    return Rejected([message], reason_codes=[code])


def _value(table, line):
    """(attribute, value) of an owned interface line, (None, None) for an owned line outside the profile."""
    if table == QOS and line == "no qos trust":
        return "trust", "disabled"
    if table == POE:
        match = re.fullmatch(r"poe limit ([0-9]{1,2}\.[0-9]{2}) watts", line)
        if match:
            return "limit", match[1]
    for name, (prefix, pattern, _remove) in FIELDS[table].items():
        if name == "limit":
            continue
        if line.startswith(prefix) and re.fullmatch(pattern, line[len(prefix):]):
            return name, line[len(prefix):]
    return None, None


def interface_state(table, lines):
    state, unsupported = {}, []
    for line in lines:
        if not OWNED[table].match(line):
            continue
        name, value = _value(table, line)
        if name is None or name in state:
            unsupported.append("unsupported %s line %r" % (table, " ".join(line.split()[:3])))
            continue
        state[name] = value
    return state, unsupported


def _children(block):
    return [child[len(INDENT):] for child in block.children
            if child.startswith(INDENT) and not child.startswith(INDENT + " ")]


def _monitor_sessions(snapshot):
    sessions = {}
    for block in snapshot.blocks:
        match = MONITOR_LINE.fullmatch(block.header)
        if match:
            sessions.setdefault(match[1], []).append((block, match[2]))
    return sessions


def _monitor_state(rows):
    state, unsupported = {}, []
    for block, rest in rows:
        words = rest.split()
        if words[0] == "source" and len(words) in (2, 3) and ETHERNET.fullmatch(words[1]) \
                and (len(words) == 2 or words[2] in ("rx", "tx", "both")) and "source" not in state:
            state["source"] = words[1]
            if len(words) == 3 and words[2] != "both":
                # both is the default direction of the profile and is not part of the state
                state["direction"] = words[2]
        elif words[0] == "destination" and len(words) == 2 and ETHERNET.fullmatch(words[1]) \
                and "destination" not in state:
            state["destination"] = words[1]
        else:
            unsupported.append("unsupported monitor session line %d" % block.line)
        if block.children:
            unsupported.append("unsupported monitor session line %d" % block.line)
    return state, unsupported


def _snooping_state(snapshot):
    state, unsupported = {}, []
    for block in snapshot.blocks:
        header = block.header
        if not header.startswith("ip dhcp snooping"):
            continue
        vlan = SNOOPING_VLAN.fullmatch(header)
        if header in SNOOPING_LINES and SNOOPING_LINES[header][0] not in state and not block.children:
            name, value = SNOOPING_LINES[header]
            state[name] = value
        elif vlan and "vlans" not in state and not block.children:
            state["vlans"] = vlan_list(vlan[1])
        else:
            unsupported.append("unsupported DHCP snooping line %d" % block.line)
    return state, unsupported


def vlan_list(text):
    numbers = set()
    for part in text.split(","):
        low, _, high = part.partition("-")
        if not low.isdigit() or (high and not high.isdigit()):
            raise refusal("the DHCP snooping VLAN list %r is not a VLAN list" % text)
        numbers.update(range(int(low), int(high or low) + 1))
    if not numbers or min(numbers) < 1 or max(numbers) > 4094:
        raise refusal("the DHCP snooping VLAN list %r is outside 1..4094" % text)
    ordered, runs = sorted(numbers), []
    for number in ordered:
        if runs and number == runs[-1][1] + 1:
            runs[-1][1] = number
        else:
            runs.append([number, number])
    return ",".join(str(a) if a == b else "%d-%d" % (a, b) for a, b in runs)


def entries(snapshot, table, entry_type):
    if table in INTERFACE_TABLES:
        result = {}
        for name, block in snapshot.interfaces.items():
            if not ETHERNET.fullmatch(name):
                continue
            entry = entry_type(name)
            entry.attributes, entry.unsupported = interface_state(table, _children(block))
            result[name] = entry
        return result
    if table == MONITOR:
        result = {}
        for name, rows in _monitor_sessions(snapshot).items():
            entry = entry_type(name)
            entry.attributes, entry.unsupported = _monitor_state(rows)
            result[name] = entry
        return result
    entry = entry_type(SNOOPING)
    entry.attributes, entry.unsupported = _snooping_state(snapshot)
    return {SNOOPING: entry}


def without_object(lines, table, key):
    inside = False
    for line in lines:
        if line and not line.startswith(" "):
            inside = line == "interface %s" % key
            match = MONITOR_LINE.fullmatch(line) if table == MONITOR else None
            if match and match[1] == key:
                continue
            if table == SNOOPING and line.startswith("ip dhcp snooping"):
                continue
            yield line
            continue
        if table in INTERFACE_TABLES and inside and line.startswith(INDENT) and OWNED[table].match(line.strip()):
            continue
        yield line


def _interface_line(table, name, value):
    prefix, pattern, remove = FIELDS[table][name]
    if value is None:
        return remove
    if table == QOS and name == "trust" and value == "disabled":
        return "no qos trust"
    if not re.fullmatch(pattern, value):
        raise refusal("%s %r is not a valid EOS value" % (name, value))
    if table == POE and name == "limit":
        return "poe limit %s watts" % value
    return prefix + value


def interface_lines(table, state):
    return [_interface_line(table, name, value) for name, value in sorted(state.items())]


def _monitor_lines(key, state):
    source = "monitor session %s source %s" % (key, state["source"])
    if state.get("direction", "both") != "both":
        source += " " + state["direction"]
    return [source, "monitor session %s destination %s" % (key, state["destination"])]


def _snooping_lines(before, after):
    lines = []
    for header, (name, _value) in SNOOPING_LINES.items():
        if before.get(name) != after.get(name):
            lines.append(header if after.get(name) else "no " + header)
    if before.get("vlans") != after.get("vlans"):
        if before.get("vlans"):
            lines.append("no ip dhcp snooping vlan " + before["vlans"])
        if after.get("vlans"):
            lines.append("ip dhcp snooping vlan " + after["vlans"])
    # EOS takes the global switch first when it is enabled and last when it is disabled
    lines.sort(key=lambda line: (line != "ip dhcp snooping", line == "no ip dhcp snooping"))
    return lines


def render(table, key, before, after):
    if before == after:
        return []
    if table in INTERFACE_TABLES:
        before, after = before or {}, after or {}
        lines = [_interface_line(table, name, after.get(name)) for name in sorted(before.keys() | after.keys())
                 if before.get(name) != after.get(name)]
        return ["configure terminal", "interface %s" % key, *lines, "end"]
    if table == MONITOR:
        lines = [] if before is None else ["no monitor session %s" % key]
        if after is not None:
            lines += _monitor_lines(key, after)
        return ["configure terminal", *lines, "end"]
    return ["configure terminal", *_snooping_lines(before or {}, after or {}), "end"]


def snapshot_after(snapshot, plan):
    table, key = plan["table"], plan["key"]
    state = plan["predicted"]["after"]
    lines = list(without_object(snapshot.lines, table, key))
    if table in INTERFACE_TABLES:
        header = lines.index("interface %s" % key)
        end = header + 1
        while end < len(lines) and lines[end].startswith(" "):
            end += 1
        lines[end:end] = [INDENT + line for line in interface_lines(table, state or {})]
    else:
        end = lines.index("end")
        added = (_monitor_lines(key, state) if state is not None else []) if table == MONITOR else \
            _snooping_lines({}, state or {})
        lines[end:end] = added
    return "\n".join(lines)


def canonical_changes(table, changes):
    if table == SNOOPING and changes.get("vlans"):
        return dict(changes, vlans=vlan_list(changes["vlans"]))
    if table == POE and changes.get("limit"):
        try:
            watts = float(changes["limit"])
        except ValueError:
            raise refusal("limit %r is not a number of watts" % changes["limit"]) from None
        if not 0 < watts < 100:
            raise refusal("limit %r is outside 0..99.99 watts" % changes["limit"])
        return dict(changes, limit="%.2f" % watts)
    return changes


def _ethernet(snapshot, name, what):
    if not ETHERNET.fullmatch(name or ""):
        raise refusal("%s %s is not an Ethernet port" % (what, name), "port_unsupported_interface")
    if name not in snapshot.interfaces:
        raise refusal("%s %s is not in the running configuration" % (what, name), "port_unsupported_interface")
    return snapshot.interface_lines(name)


def _protected(protected, name):
    names = {str(item).casefold() for item in (protected or {}).get("interface", ())}
    return name.casefold() in names


def prechecks(snapshot, table, key, op, before, after, impact, protected, *, undo=False):
    if not undo and impact != key:
        raise refusal("the change of %s %s affects the traffic of the port or the switch; endpoint_impact must name %s"
                      % (table, key, key), "endpoint_impact_required")
    if table in INTERFACE_TABLES:
        lines = _ethernet(snapshot, key, "port")
        if table == POE and any(line == "poe disabled" for line in lines) and after:
            raise refusal("PoE is disabled on port %s; enable it with the inline-power profile first" % key,
                          "poe_disabled")
        return
    if table == SNOOPING:
        vlans = (after or {}).get("vlans")
        for vid in _numbers(vlans) if vlans else ():
            if str(vid) not in snapshot.vlans:
                raise refusal("VLAN %d does not exist in the running configuration" % vid, "vlan_missing")
        return
    if not SESSION.fullmatch(key):
        raise refusal("a monitor session name is 1-32 letters, digits, '_' or '-'")
    if after is None:
        return
    if set(after) - {"source", "direction"} != {"destination"} or "source" not in after:
        raise refusal("a monitor session needs one source and one destination port")
    source, destination = after["source"], after["destination"]
    if source == destination:
        raise refusal("the source and the destination of a monitor session must differ")
    _ethernet(snapshot, source, "source")
    lines = _ethernet(snapshot, destination, "destination")
    if _protected(protected, destination):
        raise refusal("the destination port %s is protected" % destination, "port_protected")
    if any(re.match(r"^(?:switchport mode (?!access$)|switchport trunk |channel-group |no switchport$|ip address )", line)
           for line in lines):
        raise refusal("the destination port %s carries a trunk, a port-channel or IP; a mirror destination stops "
                      "forwarding its own traffic" % destination, "port_uplink")
    sessions = session_ports(snapshot)
    sessions.pop(key, None)
    for name, (sources, destinations) in sorted(sessions.items()):
        if destination in sources | destinations or source in destinations:
            raise refusal("port %s is already used by monitor session %s" % (
                destination if destination in sources | destinations else source, name), "port_in_use")


def session_ports(snapshot):
    """{session: (source ports, destination ports)} of every monitor session in the snapshot, with every source and
    destination line (a session may have several sources) and the members of a named Port-Channel. A source or
    destination line must identify exactly one port. A source may specify the mirror direction and an IPv4 ACL.
    Lists, ranges, unknown interface forms, extra options and nested lines refuse the change."""
    members = {}
    for name in snapshot.interfaces:
        for line in snapshot.interface_lines(name):
            match = MEMBER.match(line)
            if match:
                members.setdefault("Port-Channel" + match[1], set()).add(name)
    used = {}
    for name, rows in _monitor_sessions(snapshot).items():
        sources, destinations = used.setdefault(name, (set(), set()))
        for block, rest in rows:
            words = rest.split()
            if block.children:
                raise refusal("the ports of monitor session %s cannot be determined (line %d)" % (name, block.line),
                              "port_usage_unreadable")
            if words[0] not in ("source", "destination"):
                continue  # session options (access group, truncation, ...) name no port
            if words[0] == "destination" and len(words) >= 2 and words[1] in ("Cpu", "tunnel"):
                continue  # mirroring to the CPU or into a GRE tunnel uses no front-panel port
            options = " ".join(words[2:])
            known_options = (MONITOR_SOURCE_OPTIONS.fullmatch(options) if words[0] == "source" else not options)
            if (len(words) < 2 or not (ETHERNET.fullmatch(words[1]) or CHANNEL.fullmatch(words[1]))
                    or not known_options):
                raise refusal("the ports of monitor session %s cannot be determined (line %d)" % (name, block.line),
                              "port_usage_unreadable")
            ports = {words[1]} | members.get(words[1], set())
            (sources if words[0] == "source" else destinations).update(ports)
    return used


class _Entry:
    def __init__(self, name):
        self.name = name
        self.attributes = {}
        self.unsupported = []


def _numbers(text):
    found = []
    for part in text.split(","):
        low, _, high = part.partition("-")
        found.extend(range(int(low), int(high or low) + 1))
    return found


def mirror_destination(before, after):
    """The destination port a create or a change of a monitor session starts to use (needs the live endpoint checks)."""
    destination = (after or {}).get("destination")
    return destination if destination and destination != (before or {}).get("destination") else None


def observe(access, eos_module, table, key):
    """Second, independent read of show running-config by the write account (see the module notes)."""
    try:
        snapshot = eos_module.load(access.query("show running-config"), None)
    except Exception:
        raise refusal("the EOS readback of %s %s is unreadable" % (table, key),
                      "eos_access_readback_unreadable") from None
    entry = entries(snapshot, table, _Entry).get(key)
    if entry is None:
        return None
    if entry.unsupported:
        raise refusal("the EOS readback of %s %s holds configuration outside the profile" % (table, key),
                      "eos_access_readback_unreadable")
    return dict(entry.attributes)
