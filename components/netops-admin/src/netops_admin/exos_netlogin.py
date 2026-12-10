"""ExtremeXOS MAC-based network login against RADIUS and the LLDP-MED voice VLAN of a port (X40).

Measured on X440-G2-12p-10G4 with 33.7.1.6-patch1-11 (2026-12-02, lab; RADIUS FreeRADIUS 3.2.7 in a container,
client the powered HP 1820 on port 11):

- ``enable netlogin mac`` needs a netlogin VLAN (``Error: No NetLogin VLAN is configured.``); ``configure netlogin
  vlan V`` and ``enable netlogin mac`` are saved in module netLogin, and enabling MAC login adds the line
  ``configure netlogin add mac-list ff:ff:ff:ff:ff:ff 48`` (the default MAC list entry). ``disable netlogin mac`` and
  ``unconfigure netlogin vlan`` remove their lines but keep the MAC list entry; ``configure netlogin delete mac-list
  ff:ff:ff:ff:ff:ff 48`` removes it. ``enable radius netlogin`` is saved in module aaa.
- ``enable netlogin ports N mac`` is saved with two lines it adds, ``configure netlogin ports N mode
  port-based-vlans`` and ``configure netlogin ports N no-restart``; ``disable netlogin ports N mac`` removes all three.
  The client stays blocked (FDB flag n) until RADIUS accepts its MAC (user name = MAC, upper case, no separators);
  ``show netlogin port N`` (check account) lists the client ``Yes, Radius``.
- ``configure lldp ports N advertise vendor-specific med policy application voice vlan V dscp D`` needs the MED
  capabilities TLV first (``... advertise vendor-specific med capabilities``); show configuration prints both as
  ``configure lldp port N ...`` (singular) in module lldp; the two ``no-advertise`` forms remove them.
  ``show lldp ports N detailed`` (check account) shows the MED flags (``C-P-``) and ``MED Policy: Application=voice``
  with ``VLAN=V, DSCP=D``.
"""
from __future__ import annotations

import hashlib
import re

from netops_admin import exos_secrets, membership
from netops_admin.errors import Rejected

NETLOGIN = "netlogin-mac"
PORT = "netlogin-port"
VOICE = "lldp-voice"
TABLES = (NETLOGIN, PORT, VOICE)
MODULES = {NETLOGIN: "netLogin", PORT: "netLogin", VOICE: "lldp"}
GLOBAL_KEY = "mac"
DEFAULT_MAC_LIST = ("configure", "netlogin", "add", "mac-list", "ff:ff:ff:ff:ff:ff", "48")
PORT_NUMBER = re.compile(r"[1-9][0-9]{0,2}")
NAME = re.compile(r"[A-Za-z][A-Za-z0-9_-]{0,31}")
SCOPE = "exos_netlogin_scope"
IMPACT = "exos_netlogin_impact_required"
UNREADABLE = "exos_netlogin_readback_unreadable"


def refuse(message, code=SCOPE):
    raise Rejected([message], reason_codes=[code])


def unreadable(table):
    refuse("The Switch Engine operational output for %s is incomplete or unsupported" % table, UNREADABLE)


def _lower(command):
    return tuple(token.casefold() for token in command.tokens)


def line(table, command):
    """(key, attributes or None for a line outside the profile, part) of a line of the table, or None."""
    tokens, lower = command.tokens, _lower(command)
    if table == NETLOGIN:
        if command.module == "aaa":
            return (GLOBAL_KEY, {"radius": "enabled"}, "radius") if lower == ("enable", "radius", "netlogin") else None
        if lower == ("enable", "netlogin", "mac"):
            return GLOBAL_KEY, {}, "enable"
        if lower[:3] == ("configure", "netlogin", "vlan") and len(tokens) == 4:
            return GLOBAL_KEY, {"vlan": tokens[3]}, "vlan"
        if lower == DEFAULT_MAC_LIST:
            return GLOBAL_KEY, {}, "mac-list"
        if lower[:2] in (("configure", "netlogin"), ("enable", "netlogin"), ("disable", "netlogin")) \
                and lower[2:3] not in (("ports",), ("port",)):
            return GLOBAL_KEY, None, "other"
        return None
    if table == PORT:
        if lower[:3] in (("enable", "netlogin", "ports"), ("configure", "netlogin", "ports"),
                         ("enable", "netlogin", "port"), ("configure", "netlogin", "port")) and len(tokens) >= 5:
            key = tokens[3]
            if lower[:3] == ("enable", "netlogin", "ports") and lower[4:] == ("mac",):
                return key, {}, "enable"
            if lower[4:] == ("mode", "port-based-vlans"):
                return key, {}, "mode"
            if lower[4:] == ("no-restart",):
                return key, {}, "no-restart"
            return key, None, "other"
        return None
    if lower[:3] in (("configure", "lldp", "port"), ("configure", "lldp", "ports")) and len(tokens) >= 6 \
            and "med" in lower:
        key = tokens[3]
        if lower[4:] == ("advertise", "vendor-specific", "med", "capabilities"):
            return key, {}, "capabilities"
        if len(tokens) == 14 and lower[4:11] == ("advertise", "vendor-specific", "med", "policy", "application",
                                                  "voice", "vlan") and lower[12] == "dscp":
            return key, {"vlan": tokens[11], "dscp": tokens[13]}, "policy"
        return key, None, "other"
    return None


PARTS = {NETLOGIN: ("enable", "vlan", "mac-list", "radius"), PORT: ("enable", "mode", "no-restart"),
         VOICE: ("capabilities", "policy")}
# the part whose line makes the object exist
ANCHOR = {NETLOGIN: "enable", PORT: "enable", VOICE: "policy"}


def _commands(snapshot, table):
    modules = {MODULES[table]} | ({"aaa"} if table == NETLOGIN else set())
    return [command for command in snapshot.commands if command.module in modules and not command.upm_profile]


def entries(snapshot, table, entry_type):
    if MODULES[table] not in snapshot.configuration.modules:
        refuse("The Switch Engine snapshot is missing the %s module" % MODULES[table])
    found, parts = {}, {}
    for command in _commands(snapshot, table):
        item = line(table, command)
        if item is None:
            continue
        key, attributes, part = item
        entry = found.setdefault(key, entry_type(key))
        if attributes is None:
            entry.unsupported.append("line %d: options outside the profile" % command.line)
            continue
        if part in parts.setdefault(key, set()):
            entry.unsupported.append("line %d: repeated %s" % (command.line, part))
        parts[key].add(part)
        entry.attributes.update(attributes)
    result = {}
    for key, entry in found.items():
        seen = parts.get(key, set())
        if ANCHOR[table] not in seen and not entry.unsupported:
            # a leftover line (the MAC list entry, a netlogin VLAN, enable radius netlogin) without the object:
            # Admin neither creates over it nor removes it
            entry.unsupported.append("%s lines without %s" % (", ".join(sorted(seen)), ANCHOR[table]))
        missing = set(PARTS[table]) - seen
        if table == NETLOGIN:
            missing.discard("radius")
        if missing and ANCHOR[table] in seen:
            entry.unsupported.append("missing %s" % ", ".join(sorted(missing)))
        result[key] = entry
    return result


def owned(table, key, command):
    if command.upm_profile or command.module not in ({MODULES[table]} | ({"aaa"} if table == NETLOGIN else set())):
        return False
    item = line(table, command)
    return item is not None and item[0] == key


def rest_digest(table, key, commands):
    kept = "\n".join(command.text for command in commands if not owned(table, key, command))
    return hashlib.sha256(kept.encode()).hexdigest()


def _vlan_members(snapshot):
    _vlans, members, _descriptions = membership.model(snapshot)
    return members


def _management_vlans(snapshot, protected):
    names = {"mgmt", "default"} | {str(name).casefold() for name in protected.get("vlan", ())}
    for command in snapshot.commands:
        lower = _lower(command)
        if lower[:2] == ("configure", "vlan") and len(lower) >= 4 and lower[3] in ("ipaddress", "ipv6address"):
            names.add(lower[2])
        if lower[:3] == ("enable", "dhcp", "vlan") and len(lower) == 4:
            names.add(lower[3])
    return names


def _port(snapshot, key, protected):
    if not PORT_NUMBER.fullmatch(key):
        refuse("Use one port number of a standalone switch")
    inventory = getattr(snapshot, "inventory", None)
    if inventory is not None and key not in inventory:
        refuse("Port %s is not in the port inventory of the switch" % key)
    if key in {str(name) for table in ("ports", PORT, VOICE) for name in protected.get(table, ())}:
        raise Rejected(["port %r is protected" % key], reason_codes=["port_protected"])
    modes = _vlan_members(snapshot).get(key, {})
    names = {name.casefold() for mode in modes.values() for name in mode}
    if names & _management_vlans(snapshot, protected):
        refuse("Port %s carries Default, Mgmt, a protected VLAN or a VLAN with a switch address" % key)
    return modes


def validate(snapshot, table, key, before, after, *, impact, undo, protected=None):
    protected = protected or {}
    if table == NETLOGIN:
        if key != GLOBAL_KEY:
            refuse("The MAC-based network login of the switch has the key mac")
        if after is None:
            if any(item for item in entries(snapshot, PORT, _Entry)):
                refuse("Disable network login on every port before MAC-based network login is disabled")
            return
        if after.get("radius") != "enabled":
            refuse("MAC-based network login authenticates against RADIUS: radius must be enabled")
        vlan = after["vlan"]
        if vlan not in snapshot.vlans or vlan.casefold() in _management_vlans(snapshot, protected):
            refuse("The netlogin VLAN %s must exist and be no management, protected or Default VLAN" % vlan)
        if any(vlan.casefold() in {name.casefold() for mode in modes.values() for name in mode}
               for modes in _vlan_members(snapshot).values()):
            refuse("The netlogin VLAN %s must have no ports" % vlan)
        if before is None and any(line(NETLOGIN, command) for command in _commands(snapshot, NETLOGIN)):
            refuse("Network login has lines of another configuration; Admin does not create over them")
        return
    modes = _port(snapshot, key, protected)
    if table == PORT:
        if after is not None:
            if GLOBAL_KEY not in entries(snapshot, NETLOGIN, _Entry):
                refuse("Enable MAC-based network login (netlogin-mac) first")
            if modes.get("tagged") or len(modes.get("untagged", ())) != 1:
                refuse("Port %s must be an untagged member of exactly one VLAN" % key)
        if not (impact or undo):
            refuse("Network login blocks every client of port %s until RADIUS accepts it; approve endpoint_impact"
                   " naming the port" % key, IMPACT)
        return
    if after is not None:
        vlan = after["vlan"]
        if vlan not in snapshot.vlans:
            refuse("VLAN %s does not exist" % vlan)
        if vlan not in modes.get("tagged", ()):
            refuse("Port %s must be a tagged member of the voice VLAN %s" % (key, vlan))
        if not 0 <= int(after["dscp"]) <= 63:
            refuse("dscp must be 0 to 63")
        if before is None and any(line(VOICE, command) and line(VOICE, command)[0] == key
                                  for command in _commands(snapshot, VOICE)):
            refuse("Port %s already has LLDP-MED lines; Admin does not create over them" % key)
    if not (impact or undo):
        refuse("The voice VLAN advertisement changes the VLAN of the phones on port %s; approve endpoint_impact"
               " naming the port" % key, IMPACT)


class _Entry:
    def __init__(self, name):
        self.name, self.attributes, self.unsupported = name, {}, []


def render(table, key, before, after):
    if table == NETLOGIN:
        if after is None:
            return ["disable netlogin mac", "configure netlogin delete mac-list ff:ff:ff:ff:ff:ff 48",
                    "unconfigure netlogin vlan", "disable radius netlogin"]
        return ["configure netlogin vlan %s" % after["vlan"], "enable netlogin mac", "enable radius netlogin"]
    if table == PORT:
        return ["%s netlogin ports %s mac" % ("disable" if after is None else "enable", key)]
    if after is None:
        return ["configure lldp ports %s no-advertise vendor-specific med policy application voice" % key,
                "configure lldp ports %s no-advertise vendor-specific med capabilities" % key]
    return ["configure lldp ports %s advertise vendor-specific med capabilities" % key,
            "configure lldp ports %s advertise vendor-specific med policy application voice vlan %s dscp %s"
            % (key, after["vlan"], after["dscp"])]


def _saved(table, key, state):
    if table == NETLOGIN:
        return {"netLogin": ["configure netlogin vlan %s" % state["vlan"], "enable netlogin mac ",
                             "configure netlogin add mac-list ff:ff:ff:ff:ff:ff 48"],
                "aaa": ["enable radius netlogin"]}
    if table == PORT:
        return {"netLogin": ["enable netlogin ports %s mac " % key,
                             "configure netlogin ports %s mode port-based-vlans" % key,
                             "configure netlogin ports %s no-restart" % key]}
    return {"lldp": ["configure lldp port %s advertise vendor-specific med capabilities" % key,
                     "configure lldp port %s advertise vendor-specific med policy application voice vlan %s dscp %s"
                     % (key, state["vlan"], state["dscp"])]}


def prediction(snapshot, table, key, state):
    kept = [command for command in snapshot.commands if not owned(table, key, command)]
    added = {} if state is None else _saved(table, key, state)
    text = "\n".join(membership.modular(snapshot, kept, added.get(MODULES[table], []), module=MODULES[table]))
    for module, lines in added.items():
        if module != MODULES[table] and lines:
            marker = "# Module %s configuration." % module
            text = text.replace(marker, "\n".join([marker, *lines]), 1) if marker in text else text + "\n" + \
                "\n".join([marker, *lines])
    return text + "\n"


def _read(access, table, command):
    from netops_admin import exos
    from netops_admin.access import AccessError
    try:
        status, text = access.check_query_status(command)
    except (AccessError, TimeoutError):
        unreadable(table)
    # measured: show radius netlogin ends with exit status 250 and a complete answer
    if status not in ((0, 250) if command.startswith("show radius") else (0,)) or exos.cli_error(text) is not None:
        unreadable(table)
    # the encrypted secret of show radius / show tacacs never leaves the read (exos_secrets.redact_values)
    return exos_secrets.redact_values(text)


def netlogin_state(text, radius):
    mode = re.search(r"^NetLogin Authentication Mode\s*:.*MAC-based (ENABLED|DISABLED)", text, re.MULTILINE)
    vlan = re.search(r'^NetLogin VLAN\s*:\s*(?:"([^"]+)"|(<Not Configured>))\s*$', text, re.MULTILINE)
    # " *" marks a global value in use (legend of show radius netlogin); 4220 with 33.7.1.6-patch1-32 prints
    # "Netlogin RADIUS: disabled *" before network login has been configured (measured 2026-12-06)
    enabled = re.search(r"^Netlogin RADIUS: (enabled|disabled)(?: \*)?\s*$", radius, re.MULTILINE)
    if mode is None or vlan is None or enabled is None:
        unreadable(NETLOGIN)
    if mode[1] == "DISABLED" and vlan[2] and enabled[1] == "disabled":
        return None
    state = {"vlan": vlan[1] or "none"} if mode[1] == "ENABLED" else {"vlan": vlan[1] or "none", "mac": "disabled"}
    if enabled[1] == "enabled":
        state["radius"] = "enabled"
    return state


CLIENT = re.compile(r"^([0-9a-f]{2}(?::[0-9a-f]{2}){5})\s+\S+\s+(Yes, Radius|Yes, Local|No)\s", re.MULTILINE)


def port_state(text, key):
    port = re.search(r"^Port\s*:\s*(\S+)\s*$", text, re.MULTILINE)
    if port is None:
        # a port without network login prints only the client count
        if re.fullmatch(r"\s*Number of Clients Authenticated\s*:\s*0\s*", text):
            return None
        unreadable(PORT)
    if port[1] != key:
        unreadable(PORT)
    fields = dict(re.findall(r"^([A-Za-z][A-Za-z -]*?)\s*:\s*(.*?)\s*$", text, re.MULTILINE))
    if fields.get("Authentication") == "Disabled" and fields.get("Port State") == "Administratively Disabled":
        # Switch Engine 33.7.1.6-patch1-32 (5320-48T-8XE) keeps printing the block of a port that is still a VLAN
        # member after disable netlogin ports N mac: network login is off on the port (measured, 5320-B)
        return None
    if fields.get("Authentication") != "mac-based" or fields.get("Port State") != "Enabled":
        return {"authentication": fields.get("Authentication", "unknown")}
    return {}


def clients(text):
    """[(MAC, authenticated)] of show netlogin port N (evidence of the RADIUS decision, not part of the state)."""
    return CLIENT.findall(text)


def voice_state(text, key):
    row = re.search(r"^%s\s+(?:Enabled|Disabled)\s+(?:Enabled|Disabled)\s+\S+\s+\S+\s+\S+\s+\S+\s+(\S+)\s" % key,
                    text, re.MULTILINE)
    if row is None or "LLDP Port Configuration:" not in text:
        unreadable(VOICE)
    med = row[1]
    policy = re.search(r"MED Policy: Application=voice\s*\n\s*VLAN=([A-Za-z0-9_-]+), DSCP=(\d+)", text)
    if med == "----" and policy is None:
        return None
    if med != "C-P-" or policy is None:
        return {"vlan": "other"}
    return {"vlan": policy[1], "dscp": policy[2]}


def observe(access, table, key):
    if table == NETLOGIN:
        return netlogin_state(_read(access, table, "show netlogin"), _read(access, table, "show radius netlogin"))
    if table == PORT:
        return port_state(_read(access, table, "show netlogin port %s" % key), key)
    return voice_state(_read(access, table, "show lldp ports %s detailed" % key), key)
