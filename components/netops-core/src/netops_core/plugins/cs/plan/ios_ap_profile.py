"""Configuration scopes for autonomous Cisco Aironet SSIDs and radio bindings."""
from __future__ import annotations

import re

from netops_core.api import Rejected

SSID = "ios-ap-ssid"
BINDING = "ios-ap-radio-ssid"
TABLES = (SSID, BINDING)
NAME = r"[A-Za-z0-9][A-Za-z0-9_.-]{0,31}"
RADIO = r"Dot11Radio[01]"
UPLINK = r"(?:FastEthernet|GigabitEthernet)[0-9]+"
ENCAP = re.compile(r"encapsulation dot1[qQ] ([0-9]+)( native)?$")


def _deny(message, code="ios_ap_scope"):
    raise Rejected([message], reason_codes=[code])


def scope(platform, snapshot, table, key):
    from .cisco_routing import NUMBER, Row, Scope, flag, row

    if table == SSID:
        root = ("dot11 ssid " + key,)
        auth = "authentication open"
        open_auth = Row(root, re.escape(auth) + "$", re.escape(auth), auth,
                        ("open-authentication",), enabled=True)
        rows = (row(root, "vlan", "vlan", NUMBER, remove="no vlan"),
                open_auth,
                flag(root, "guest-mode", "broadcast"))
        # Preserve security and other unmanaged options while editing the VLAN/broadcast settings.
        return Scope(rows, (), root=root, drop="no " + root[0], allow_unmanaged=True)
    number, name = key.split(":")
    root = ("interface Dot11Radio" + number,)
    return Scope((flag(root, "ssid " + name, "attached"),), ())


def affected(platform, snapshot, table, key, before, after):
    # Access points are bridged. This module checks radio/uplink/VLAN protection itself.
    return set()


def _ssid_radios(snapshot, name):
    from .cisco_routing import paths

    return {path[0].removeprefix("interface ") for path in paths(snapshot) if len(path) == 2
            and re.fullmatch(r"interface " + RADIO, path[0]) and path[1] == "ssid " + name}


def _bridge(snapshot, radio, vlan):
    interfaces = [name for name in snapshot.interfaces if re.fullmatch(UPLINK + rf"\.{vlan}", name)]
    radio_vlan = f"{radio}.{vlan}"

    def settings(interface):
        lines = snapshot.interface_lines(interface)
        dot1q = [match.groups() for line in lines if (match := ENCAP.fullmatch(line))]
        groups = [line.split()[1] for line in lines if re.fullmatch(r"bridge-group [0-9]+", line)]
        if len(dot1q) == len(groups) == 1 and dot1q[0][0] == vlan:
            return dot1q[0][1], groups[0]
        return None

    actual = settings(radio_vlan)
    uplinks = [name for name in interfaces if actual is not None and settings(name) == actual]
    if len(uplinks) != 1:
        _deny("configure matching dot1q radio and Ethernet bridge-group subinterfaces before binding the VLAN")
    return {radio, radio_vlan, *uplinks}


def _vlans(before, after):
    return {state["vlan"] for state in (before, after) if state and "vlan" in state}


def check_protected(platform, snapshot, table, key, before, after, protected, impact):
    from .cisco_routing import paths

    if table == SSID:
        radios = _ssid_radios(snapshot, key)
        if radios and after is not None and "vlan" not in after:
            _deny("an attached SSID requires an explicit target VLAN")
        vlans = _vlans(before, after)
    else:
        number, ssid = key.split(":")
        radio = "Dot11Radio" + number
        if radio not in snapshot.interfaces:
            _deny("the selected autonomous AP radio does not exist")
        radios = {radio}
        target = scope(platform, snapshot, SSID, ssid).state(paths(snapshot))
        if target is None:
            _deny("create the autonomous SSID before binding it")
        vlans = _vlans(target, None)
    if {str(value) for value in protected.get("vlan", ())} & vlans:
        _deny("the autonomous SSID uses a protected VLAN", "port_protected")
    if radios and impact != key:
        _deny("endpoint_impact must name the affected SSID or radio binding", "endpoint_impact_required")
    if radios and not vlans:
        _deny("resolve the native VLAN explicitly before changing an attached SSID")
    interfaces = set(radios)
    for radio in radios:
        for vlan in vlans:
            interfaces.update(_bridge(snapshot, radio, vlan))
    excluded = {str(name).casefold() for name in (*protected.get("interface", ()), *protected.get("ports", ()))}
    if excluded & {part.casefold() for name in interfaces for part in (name, name.split(".", 1)[0])}:
        _deny("the autonomous SSID uses a protected radio or uplink", "port_protected")


def validate(platform, snapshot, table, key, before, after):
    from .cisco_routing import paths

    if table == SSID:
        selected = scope(platform, snapshot, table, key)
        if any(path[:1] == selected.root and len(path) > 1 and not selected.owns(path)
               for path in paths(snapshot)):
            if after is None or before.get("open-authentication") != after.get("open-authentication"):
                _deny("authentication changes or deletion would affect unmanaged SSID configuration")
        if after is None and _ssid_radios(snapshot, key):
            _deny("detach the SSID from all radios before deleting it")
        if before is None and after.get("open-authentication") != "enabled":
            _deny("creating an open SSID requires explicitly setting open-authentication=enabled")
    elif after is not None and after != {"attached": "enabled"}:
        _deny("a radio binding requires attached=enabled")


def live_checks(access, device, plan, *, observe=False):
    if observe:
        return None
    from ..adapter.cisco_restore import read

    version = read(access, "show version")
    if not re.search(r"(?im)(?:\bap[0-9]+[a-z]?-k9w7\b|\bAIR-AP[0-9][A-Z0-9-]*\b)", version) or re.search(
            r"(?i)\bk9w8\b|\bCAPWAP\b.*(?:image|mode)", version):
        _deny("the write account did not identify an autonomous Aironet image")
    return ["The device reports an autonomous Aironet image."]
