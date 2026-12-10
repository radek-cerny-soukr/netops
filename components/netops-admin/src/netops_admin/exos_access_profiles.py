"""ExtremeXOS DHCP snooping on a VLAN and trusted DHCP server ports.

Measured on X440-G2-12p-10G4 with 33.7.1.6-patch1-11:

- ``enable ip-security dhcp-snooping vlan V ports LIST violation-action drop-packet`` is saved in module ipSecurity
  as one line per port, ``enable ip-security dhcp-snooping vlan V port N violation-action drop-packet``;
  ``disable ip-security dhcp-snooping vlan V ports LIST`` removes the lines. Every port must already be a member of
  the VLAN ("Port N does not belong to vlan V" otherwise).
- ``configure trusted-ports N trust-for dhcp-server`` is saved in module ipSecurity; ``unconfigure trusted-ports N
  trust-for dhcp-server`` removes it.
- ``show ip-security dhcp-snooping vlan V`` lists the snooping ports of the VLAN (``DHCP Snooping enabled on ports:``,
  absent while there are none) and the trusted ports of the switch (``Trusted Ports:``).
"""

import hashlib
import re

from netops_admin import membership
from netops_admin.errors import Rejected

SNOOPING = "dhcp-snooping"
TRUSTED = "dhcp-trusted-port"
TABLES = (SNOOPING, TRUSTED)
MODULES = {SNOOPING: "ipSecurity", TRUSTED: "ipSecurity"}
NAME = re.compile(r"[A-Za-z][A-Za-z0-9_-]{0,31}")
PORT = re.compile(r"[1-9][0-9]{0,2}")
ACTION = "drop-packet"
SCOPE = "exos_access_scope"
IMPACT = "exos_access_impact_required"
UNREADABLE = "exos_access_readback_unreadable"


def refuse(message, code=SCOPE):
    raise Rejected([message], reason_codes=[code])


def unreadable(table):
    refuse("The Switch Engine operational output for %s is incomplete or unsupported" % table, UNREADABLE)


def _lower(command):
    return tuple(token.casefold() for token in command.tokens)


def _port_text(ports):
    return ",".join(sorted(ports, key=int))


def _ports(value):
    return set((value or "").split())


def line(table, command):
    tokens, lower = command.tokens, _lower(command)
    if table == SNOOPING and lower[:4] == ("enable", "ip-security", "dhcp-snooping", "vlan") and len(tokens) >= 5:
        if len(tokens) == 9 and lower[5] in ("port", "ports") and PORT.fullmatch(tokens[6]) \
                and lower[7:] == ("violation-action", ACTION):
            return tokens[4], "ports", tokens[6]
        return tokens[4], None, None
    if table == TRUSTED and lower[:2] in (("configure", "trusted-ports"), ("configure", "trusted-port")) \
            and len(tokens) >= 3:
        if len(tokens) == 5 and PORT.fullmatch(tokens[2]) and lower[3:] == ("trust-for", "dhcp-server"):
            return tokens[2], "", ""
        return tokens[2], None, None
    return None


def entries(snapshot, table, entry_type):
    if MODULES[table] not in snapshot.configuration.modules:
        refuse("The Switch Engine snapshot is missing the ipSecurity module")
    found, seen = {}, set()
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
        elif attribute == "ports":
            ports = _ports(entry.attributes.get("ports"))
            if value in ports:
                entry.unsupported.append("line %d: repeated port" % command.line)
            entry.attributes["ports"] = " ".join(sorted(ports | {value}))
        elif attribute == "":
            if key in seen:
                entry.unsupported.append("line %d: repeated trusted port" % command.line)
            seen.add(key)
    return found


def owned(table, key, command):
    if command.module != MODULES[table] or command.upm_profile:
        return False
    item = line(table, command)
    return item is not None and item[0] == key


def rest_digest(table, key, commands):
    kept = "\n".join(command.text for command in commands if not owned(table, key, command))
    return hashlib.sha256(kept.encode()).hexdigest()


def _vlan_ports(snapshot, vlan):
    _vlans, members, _descriptions = membership.model(snapshot)
    return {port for port, modes in members.items()
            if any(name.casefold() == vlan.casefold() for mode in modes.values() for name in mode)}


def _management_vlans(snapshot, protected):
    names = {"mgmt"} | {str(name).casefold() for name in protected.get("vlan", ())}
    for command in snapshot.commands:
        lower = _lower(command)
        if lower[:2] == ("configure", "vlan") and len(lower) >= 4 and lower[3] in ("ipaddress", "ipv6address"):
            names.add(lower[2])
        if lower[:3] == ("enable", "dhcp", "vlan") and len(lower) == 4:
            names.add(lower[3])
    return names


def _protected_ports(protected):
    return {str(name) for table in ("ports", TRUSTED) for name in protected.get(table, ())}


def validate(snapshot, table, key, before, after, *, impact, undo, protected=None):
    protected = protected or {}
    if table == TRUSTED:
        if not PORT.fullmatch(key):
            refuse("Use one port number of a standalone switch")
        inventory = getattr(snapshot, "inventory", None)
        if inventory is not None and key not in inventory:
            refuse("Port %s is not in the port inventory of the switch" % key)
        if key in _protected_ports(protected):
            raise Rejected(["port %r is protected" % key], reason_codes=["port_protected"])
        # the check account reads the trusted state only through a VLAN the port belongs to
        if not any(key in _vlan_ports(snapshot, name) for name in [*snapshot.vlans, "Default"]):
            refuse("Port %s is not a VLAN member; the trusted state cannot be read back" % key)
        return
    if not NAME.fullmatch(key):
        refuse("Use the name of an existing VLAN")
    from netops_admin.exos import validate_vlan_name
    validate_vlan_name(key)
    if key not in snapshot.vlans and key.casefold() != "default":
        refuse("VLAN %s does not exist" % key)
    # snooping on the VLAN of the switch's own address or DHCP client could cut off management
    if key.casefold() in _management_vlans(snapshot, protected) | {"default"}:
        refuse("DHCP snooping on Default, Mgmt, a protected VLAN or a VLAN with a switch address is not changed")
    old, new = _ports((before or {}).get("ports")), _ports((after or {}).get("ports"))
    members = _vlan_ports(snapshot, key)
    if new - members:
        refuse("Ports %s are not members of VLAN %s" % (_port_text(new - members), key))
    guarded = (old ^ new) & _protected_ports(protected)
    if guarded:
        raise Rejected(["ports %s are protected" % _port_text(guarded)], reason_codes=["port_protected"])
    # snooping drops DHCP server answers on an untrusted port: a change on an existing VLAN with clients is named
    if (old ^ new) and not (impact or undo):
        refuse("DHCP snooping changes what DHCP clients of VLAN %s receive; approve endpoint_impact naming the VLAN"
               % key, IMPACT)


def render(table, key, before, after):
    if table == TRUSTED:
        verb = "configure" if after is not None else "unconfigure"
        return ["%s trusted-ports %s trust-for dhcp-server" % (verb, key)]
    old, new = _ports((before or {}).get("ports")), _ports((after or {}).get("ports"))
    lines = []
    if old - new:
        lines.append("disable ip-security dhcp-snooping vlan %s ports %s" % (key, _port_text(old - new)))
    if new - old:
        lines.append("enable ip-security dhcp-snooping vlan %s ports %s violation-action %s"
                     % (key, _port_text(new - old), ACTION))
    return lines


def _saved(table, key, state):
    if table == TRUSTED:
        return ["configure trusted-ports %s trust-for dhcp-server" % key]
    return ["enable ip-security dhcp-snooping vlan %s port %s violation-action %s " % (key, port, ACTION)
            for port in sorted(_ports(state.get("ports")), key=int)]


def prediction(snapshot, table, key, state):
    kept = [command for command in snapshot.commands if not owned(table, key, command)]
    lines = [] if state is None else _saved(table, key, state)
    return "\n".join(membership.modular(snapshot, kept, lines, module=MODULES[table])) + "\n"


def _list(text, label):
    rows = re.findall(r"^%s:[ \t]*(.*?)[ \t]*$" % re.escape(label), text, re.MULTILINE)
    if len(rows) > 1:
        raise ValueError("repeated %s" % label)
    if not rows or rows[0] == "None":
        return set() if rows else None
    ports = set()
    for item in rows[0].split(","):
        item = item.strip()
        if not PORT.fullmatch(item):
            raise ValueError("port list")
        ports.add(item)
    return ports


def snooping_state(text, table, key):
    if "Bindings Write Interval" not in text:
        unreadable(table)
    try:
        trusted = _list(text, "Trusted Ports")
        enabled = _list(text, "DHCP Snooping enabled on ports")
    except ValueError:
        unreadable(table)
    if trusted is None:
        unreadable(table)
    if table == TRUSTED:
        return {} if key in trusted else None
    enabled = enabled or set()
    rows = dict(re.findall(r"^([1-9][0-9]{0,2})[ \t]+(\S+)[ \t]*$", text, re.MULTILINE))
    if set(rows) != enabled or any(action != ACTION for action in rows.values()):
        unreadable(table)
    return {"ports": " ".join(sorted(enabled))} if enabled else None


def _read(access, table, command, statuses=(0,)):
    from netops_admin import exos
    from netops_admin.access import AccessError
    try:
        status, text = access.check_query_status(command)
    except (AccessError, TimeoutError):
        unreadable(table)
    if status not in statuses or exos.cli_error(text) is not None:
        unreadable(table)
    return text


def port_vlan(text, key):
    """The first VLAN of a port from show ports N information detail (VLAN cfg), or None."""
    from netops_admin.exos import PORT_HEADER
    if [match[0] for match in PORT_HEADER.findall(text)] != [key] or "Static MAC-based VLANs:" not in text:
        unreadable(TRUSTED)
    names = re.findall(r"^\s*Name: ([A-Za-z][A-Za-z0-9_-]{0,31}), Internal Tag = \d+,", text, re.MULTILINE)
    return names[0] if names else None


def observe(access, table, key):
    if table == TRUSTED:
        # measured: a VLAN view lists only the trusted ports that are members of that VLAN, so the port's own
        # VLAN is read first; show ports N information detail returns exit status 250 with a complete answer
        vlan = port_vlan(_read(access, table, "show ports %s information detail" % key, (0, 250)), key)
        if vlan is None:
            unreadable(table)
    else:
        vlan = key
    return snooping_state(_read(access, table, "show ip-security dhcp-snooping vlan %s" % vlan), table, key)
