"""Per-port controls of an ExtremeXOS switch: PoE priority and power limit, port mirroring and flood limits.

Measured on X440-G2-12p-10G4 with 33.7.1.6-patch1-11:

- ``configure inline-power priority low|high|critical ports N`` and ``configure inline-power operator-limit MW
  ports N`` are saved in module poe only while they differ from the default (priority low, 30000 mW on a PoE+
  port); ``unconfigure inline-power priority|operator-limit ports N`` returns the default. The switch accepts
  3000-32000 mW on a PoE+ port. ``show inline-power configuration ports N`` shows the effective values.
- A mirror is saved in module vlan as ``create mirror "NAME"``, ``configure mirror NAME to port T``,
  ``enable mirror NAME`` and ``configure mirror NAME add port S DIRECTION``. Creating it removes the monitor port
  from every VLAN, and deleting it does not put the port back, so Admin uses only a monitor port without any VLAN
  membership: then create and delete are exact inverses. A mirror must be disabled before it is deleted.
- ``configure ports N rate-limit flood broadcast|multicast|unknown-destmac PPS`` is saved in module vlan as
  ``configure port N rate-limit flood ...``; ``no-limit`` removes the line. The switch accepts 0-262144 pps.
  ``configure ports N qosprofile QPn`` is saved as ``configure ports N qosprofile qpn``; ``qosprofile none``
  removes it. ``show ports N information detail`` shows the rates and the profile.
"""

import hashlib
import re

from netops_admin import membership
from netops_admin.errors import Rejected

POWER = "inline-power-port"
MIRROR = "mirror"
FLOOD = "port-flood-limit"
TABLES = (POWER, MIRROR, FLOOD)
MODULES = {POWER: "poe", MIRROR: "vlan", FLOOD: "vlan"}
PRIORITIES = ("low", "high", "critical")
DEFAULT_PRIORITY = "low"
DEFAULT_LIMIT = "30000"
FLOOD_KINDS = ("broadcast", "multicast", "unknown-destmac")
QOS = "qosprofile"
QOS_PROFILES = tuple("qp%d" % number for number in range(1, 9))
DIRECTIONS = ("ingress", "egress", "ingress-and-egress")
DEFAULT_DIRECTION = "ingress-and-egress"
SYSTEM_MIRROR = "DefaultMirror"
PORT = re.compile(r"[1-9][0-9]{0,2}")
NAME = re.compile(r"[A-Za-z][A-Za-z0-9_-]{0,31}")
SCOPE = "exos_port_control_scope"
IMPACT = "exos_port_control_impact_required"
UNREADABLE = "exos_port_control_readback_unreadable"


def refuse(message, code=SCOPE):
    raise Rejected([message], reason_codes=[code])


def unreadable(table):
    refuse("The Switch Engine operational output for %s is incomplete or unsupported" % table, UNREADABLE)


def _lower(command):
    return tuple(token.casefold() for token in command.tokens)


def line(table, command):
    """The key, attribute and value of a managed configuration line, or None for a line of another object.

    A value None marks a line of the object that the profile cannot express."""
    tokens, lower = command.tokens, _lower(command)
    if table == POWER and lower[:2] == ("configure", "inline-power") and len(tokens) == 6 and lower[4] == "ports":
        if lower[2] == "priority" and lower[3] in PRIORITIES:
            return tokens[5], "priority", lower[3]
        if lower[2] == "operator-limit" and re.fullmatch(r"[0-9]{4,5}", tokens[3]):
            return tokens[5], "operator-limit", tokens[3]
        return tokens[5], None, None
    if table == FLOOD and lower[:1] == ("configure",) and lower[1:2] in (("port",), ("ports",)) and len(tokens) >= 4:
        if lower[3:5] == ("rate-limit", "flood") and len(tokens) == 7 and lower[5] in FLOOD_KINDS \
                and re.fullmatch(r"[0-9]{1,6}", tokens[6]):
            return tokens[2], lower[5], tokens[6]
        if lower[3] == QOS and len(tokens) == 5 and lower[4] in QOS_PROFILES:
            return tokens[2], QOS, lower[4]
        if lower[3] in ("rate-limit", QOS):
            return tokens[2], None, None
        return None
    if table == MIRROR and len(tokens) >= 3 and lower[1] == "mirror":
        name = tokens[2]
        if lower[0] == "create" and len(tokens) == 3:
            return name, "", ""
        if lower[0] == "enable" and len(tokens) == 3:
            return name, "enabled", "yes"
        if lower[0] == "configure" and lower[3:5] == ("to", "port") and len(tokens) == 6:
            return name, "to-port", tokens[5]
        if lower[0] == "configure" and lower[3:5] == ("add", "port") and len(tokens) == 7 and lower[6] in DIRECTIONS:
            return name, "source-port", (tokens[5], lower[6])
        return name, None, None
    return None


def entries(snapshot, table, entry_type):
    if MODULES[table] not in snapshot.configuration.modules:
        refuse("The Switch Engine snapshot is missing the %s module" % MODULES[table])
    found = {}
    for command in snapshot.commands:
        if command.module != MODULES[table] or command.upm_profile:
            continue
        item = line(table, command)
        if item is None:
            continue
        key, attribute, value = item
        entry = found.setdefault(key, entry_type(key))
        if attribute is None:
            entry.unsupported.append("line %d: options outside the profile" % command.line)
        elif attribute == "":
            continue
        elif attribute in entry.attributes or attribute == "direction":
            entry.unsupported.append("line %d: repeated %s" % (command.line, attribute))
        elif attribute == "source-port":
            if "source-port" in entry.attributes:
                entry.unsupported.append("line %d: more than one mirror source" % command.line)
            entry.attributes["source-port"], direction = value
            if direction != DEFAULT_DIRECTION:
                entry.attributes["direction"] = direction
        else:
            entry.attributes[attribute] = value
    if table == MIRROR:
        for name, entry in found.items():
            # Admin manages an enabled mirror with one monitor port and one source port
            if entry.attributes.pop("enabled", None) != "yes":
                entry.unsupported.append("mirror %s is not enabled" % name)
            if "to-port" not in entry.attributes or "source-port" not in entry.attributes:
                entry.unsupported.append("mirror %s has no single monitor and source port" % name)
    return found


def owned(table, key, command):
    if command.module != MODULES[table] or command.upm_profile:
        return False
    item = line(table, command)
    return item is not None and item[0] == key


def rest_digest(table, key, commands):
    kept = "\n".join(command.text for command in commands if not owned(table, key, command))
    return hashlib.sha256(kept.encode()).hexdigest()


def _management_vlans(snapshot, protected):
    """VLANs that carry management of the switch: Mgmt, protected and policy VLANs, a VLAN with an address."""
    names = {"mgmt"} | {str(name).casefold() for name in protected.get("vlan", ())}
    for command in snapshot.commands:
        lower = _lower(command)
        if lower[:2] == ("configure", "vlan") and len(lower) >= 4 and lower[3] in ("ipaddress", "ipv6address"):
            names.add(lower[2])
        if lower[:3] == ("enable", "dhcp", "vlan") and len(lower) == 4:
            names.add(lower[3])
    return names


def port_vlans(snapshot, port):
    """Names of the VLANs of a port (tagged and untagged) from the configuration."""
    _vlans, members, _descriptions = membership.model(snapshot)
    modes = members.get(port, {})
    return {name for mode in modes.values() for name in mode}


DEFAULT_QOS_PROFILES = ("qp1", "qp8")


def qos_profiles(snapshot):
    """The QoS profiles of the switch: QP1 and QP8 always exist, QP2-QP7 only after ``create qosprofile QPn``, which
    the configuration keeps (ExtremeXOS User Guide, QoS profiles). Measured on X440-G2 (33.7.1.6-patch1-11): with
    only QP1 and QP8 in show qosprofile, ``configure ports N qosprofile QP2`` is refused after the rate limits."""
    found = set(DEFAULT_QOS_PROFILES)
    for command in snapshot.commands:
        lower = _lower(command)
        if lower[:2] == ("create", "qosprofile") and len(lower) == 3 and lower[2] in QOS_PROFILES:
            found.add(lower[2])
    return found


def _port_known(snapshot, port):
    if not PORT.fullmatch(port):
        refuse("Use one port number of a standalone switch")
    inventory = getattr(snapshot, "inventory", None)
    if inventory is not None and port not in inventory:
        refuse("Port %s is not in the port inventory of the switch" % port)


def _protected_port(protected, port):
    names = {str(name).casefold() for table in ("ports", "inline-power", "port-flood-limit")
             for name in protected.get(table, ())}
    if port.casefold() in names:
        raise Rejected(["port %r is protected" % port], reason_codes=["port_protected"])


def _lag_port(snapshot, port):
    return any(_lower(command)[:2] == ("enable", "sharing") and port in _listed(command.tokens[2:])
               for command in snapshot.commands if len(command.tokens) >= 3)


def _listed(tokens):
    found = set()
    for token in tokens:
        try:
            found.update(membership.ports(token))
        except Exception:
            continue
    return found


def validate(snapshot, table, key, before, after, *, impact, undo, protected=None):
    protected = protected or {}
    if table in (POWER, FLOOD):
        _port_known(snapshot, key)
        _protected_port(protected, key)
        if table == POWER:
            limit = (after or {}).get("operator-limit")
            if limit is not None and not 3000 <= int(limit) <= 30000:
                refuse("The PoE operator limit must lie in 3000-30000 mW")
            # a lower limit or priority can switch off a powered device; the person names the port
            if not (impact or undo):
                refuse("Approve endpoint_impact naming port %s: a PoE budget change can switch off its device" % key,
                       IMPACT)
            return
        profile = (after or {}).get(QOS)
        if profile is not None and profile != (before or {}).get(QOS) and profile not in qos_profiles(snapshot):
            refuse("QoS profile %s does not exist on the switch: only QP1, QP8 and the profiles created with create "
                   "qosprofile are available; create it first" % profile.upper())
        managed = {name.casefold() for name in port_vlans(snapshot, key)} & _management_vlans(snapshot, protected)
        if managed and not (impact or undo):
            refuse("Port %s carries a management VLAN; approve endpoint_impact naming the port" % key, IMPACT)
        return
    if not NAME.fullmatch(key) or key.casefold() == SYSTEM_MIRROR.casefold():
        refuse("The mirror name must be a user mirror name, not %s" % SYSTEM_MIRROR)
    state = after if after is not None else before
    target, source = state.get("to-port", ""), state.get("source-port", "")
    for port in (target, source):
        _port_known(snapshot, port)
        _protected_port(protected, port)
    if target == source:
        refuse("The monitor port and the mirrored port must differ")
    if after is not None or not undo:
        # a create, and a delete whose undo creates the mirror again: the same conditions hold for both, so a mirror
        # is deleted only when its exact return passes them on the state after the delete
        others = [entry for name, entry in snapshot.entries(MIRROR).items() if name != key]
        if others:
            refuse("Another mirror is configured; Admin manages one mirror per switch%s"
                   % ("" if after is not None else ", and its undo could not create this mirror again"))
        if port_vlans(snapshot, target):
            refuse("Monitor port %s is a VLAN member. Switch Engine removes the monitor port from its VLANs and does not "
                   "restore them when the mirror is deleted; remove its VLAN membership first" % target)
        if _lag_port(snapshot, target) or _lag_port(snapshot, source):
            refuse("Mirroring a link aggregation port is outside the profile")


def _limit_line(key, name, value):
    return "configure ports %s rate-limit flood %s %s" % (key, name, value if value is not None else "no-limit")


def render(table, key, before, after):
    old, new = before or {}, after or {}
    if table == POWER:
        lines = []
        for name in ("priority", "operator-limit"):
            if old.get(name) != new.get(name):
                lines.append("configure inline-power %s %s ports %s" % (name, new[name], key) if name in new
                             else "unconfigure inline-power %s ports %s" % (name, key))
        return lines
    if table == FLOOD:
        lines = [_limit_line(key, name, new.get(name)) for name in FLOOD_KINDS if old.get(name) != new.get(name)]
        if old.get(QOS) != new.get(QOS):
            lines.append("configure ports %s qosprofile %s" % (key, new[QOS].upper() if QOS in new else "none"))
        return lines
    if after is None:
        return ["disable mirror %s" % key, "delete mirror %s" % key]
    return ["create mirror %s to port %s" % (key, new["to-port"]),
            "configure mirror %s add port %s %s" % (key, new["source-port"], new.get("direction", DEFAULT_DIRECTION)),
            "enable mirror %s" % key]


def _saved(table, key, state):
    """The configuration lines the switch prints for a state, in its order."""
    state = state or {}
    if table == POWER:
        return ["configure inline-power %s %s ports %s" % (name, state[name], key)
                for name in ("operator-limit", "priority") if name in state]
    if table == FLOOD:
        lines = ["configure port %s rate-limit flood %s %s" % (key, name, state[name])
                 for name in FLOOD_KINDS if name in state]
        if QOS in state:
            lines.append("configure ports %s qosprofile %s" % (key, state[QOS]))
        return lines
    return ['create mirror "%s"' % key, "configure mirror %s to port %s " % (key, state["to-port"]),
            "enable mirror %s " % key,
            "configure mirror %s add port %s %s" % (key, state["source-port"], state.get("direction", DEFAULT_DIRECTION))]


def prediction(snapshot, table, key, state):
    kept = [command for command in snapshot.commands if not owned(table, key, command)]
    lines = [] if state is None else _saved(table, key, state)
    return "\n".join(membership.modular(snapshot, kept, lines, module=MODULES[table])) + "\n"


POWER_ROW = re.compile(r"^(?P<port>[1-9][0-9]{0,2})\s+(?:Enabled|Disabled)\s+(?P<limit>[0-9]{4,5}) mW\s+"
                       r"(?P<priority>Low|High|Critical)\s+\S", re.MULTILINE)
POWER_HEADER = re.compile(r"^Port\s+Config\s+Operator\s+Priority\s+Detection\s+Classification", re.MULTILINE)


def power_state(text, key):
    if POWER_HEADER.search(text) is None:
        unreadable(POWER)
    rows = [row for row in POWER_ROW.finditer(text) if row["port"] == key]
    if len(rows) != 1:
        unreadable(POWER)
    state = {}
    if rows[0]["priority"].lower() != DEFAULT_PRIORITY:
        state["priority"] = rows[0]["priority"].lower()
    if rows[0]["limit"] != DEFAULT_LIMIT:
        state["operator-limit"] = rows[0]["limit"]
    return state


RATE = {"broadcast": "Broadcast Rate", "multicast": "Multicast Rate", "unknown-destmac": "Unknown Dest Mac Rate"}


def flood_state(text, key):
    from netops_admin.exos import PORT_HEADER
    header = [match[0] for match in PORT_HEADER.findall(text)]
    # a complete detail ends with the static MAC-based VLAN line (measured)
    if header != [key] or not re.search(r"^\s*Static MAC-based VLANs:", text, re.MULTILINE):
        unreadable(FLOOD)
    state = {}
    for name, label in RATE.items():
        rows = re.findall(r"^\s*%s:\s+(No-limit|[0-9]{1,6} packets-per-second)\b" % re.escape(label), text, re.MULTILINE)
        if len(rows) != 1:
            unreadable(FLOOD)
        if rows[0] != "No-limit":
            state[name] = rows[0].split()[0]
    profile = re.findall(r"^\s*QoS Profile:\s+(None configured|(?:qp|Qp|QP)[1-8] Configured by user)\s*$", text,
                         re.MULTILINE)
    if len(profile) != 1:
        unreadable(FLOOD)
    if profile[0] != "None configured":
        state[QOS] = profile[0].split()[0].lower()
    return state


MIRROR_BLOCK = re.compile(r"^(?P<name>\S+)\s+\((?P<state>Enabled|Disabled)\)\s*$", re.MULTILINE)
MIRROR_SOURCE = re.compile(r"^\s*Port (?P<port>[1-9][0-9]{0,2}), all vlans, (?P<direction>ingress only|egress only|"
                           r"ingress and egress)\s*$", re.MULTILINE)
MIRROR_TOTAL = re.compile(r"^Mirrors defined:\s+(\d+)\s*$", re.MULTILINE)
DIRECTION_TEXT = {"ingress only": "ingress", "egress only": "egress", "ingress and egress": "ingress-and-egress"}


def mirror_state(text, key):
    blocks = list(MIRROR_BLOCK.finditer(text))
    total = MIRROR_TOTAL.findall(text)
    if len(total) != 1 or int(total[0]) != len(blocks) or not any(b["name"] == SYSTEM_MIRROR for b in blocks):
        unreadable(MIRROR)
    end = text.index("Mirrors defined:")
    for index, block in enumerate(blocks):
        if block["name"] != key:
            continue
        body = text[block.end():blocks[index + 1].start() if index + 1 < len(blocks) else end]
        targets = re.findall(r"^\s*Mirror to port:\s+([1-9][0-9]{0,2})\s*$", body, re.MULTILINE)
        sources = list(MIRROR_SOURCE.finditer(body))
        if block["state"] != "Enabled" or len(targets) != 1 or len(sources) != 1:
            unreadable(MIRROR)
        state = {"to-port": targets[0], "source-port": sources[0]["port"]}
        direction = DIRECTION_TEXT[sources[0]["direction"]]
        if direction != DEFAULT_DIRECTION:
            state["direction"] = direction
        return state
    return None


QUERIES = {POWER: "show inline-power configuration ports %s", FLOOD: "show ports %s information detail",
           MIRROR: "show mirror"}


def observe(access, table, key):
    from netops_admin import exos
    from netops_admin.access import AccessError
    command = QUERIES[table] % key if "%s" in QUERIES[table] else QUERIES[table]
    try:
        status, text = access.check_query_status(command)
    except (AccessError, TimeoutError):
        unreadable(table)
    if table == POWER and exos.poe_not_capable_line(status, text, key):
        # measured on X435 port 12 (33.7.1.6-patch1-11): the answer for a port without PoE is this single line, the
        # refusal of show inline-power info ports N (inline-power, poe-cycle): the same reason code
        raise exos.NotInlinePower(["port %s is not inline-power capable" % key], reason_codes=["poe_not_capable"])
    # measured: show ports N information detail returns exit status 250 with a complete answer
    if status not in ((0, 250) if table == FLOOD else (0,)) or exos.cli_error(text) is not None:
        unreadable(table)
    try:
        if table == POWER:
            return power_state(text, key)
        if table == FLOOD:
            return flood_state(text, key)
        return mirror_state(text, key)
    except (ValueError, IndexError):
        unreadable(table)
