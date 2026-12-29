"""Verify the NX-OS path of a VLAN across access ports and trunks."""
import re

from . import nxos


def access_members(read, snapshot, key):
    from .cisco_port_settings import reject

    vlan = nxos.vlan_status(read("show vlan id " + key), key)
    if vlan is None:
        raise reject("the VLAN does not exist", "vlan_missing")
    trunk_view = read("show interface trunk")
    trunks = nxos.trunk_ports(trunk_view)
    allowed_block = re.search(r"^Port\s+Vlans Allowed on Trunk[ \t]*\n[-]+\n(.*?)(?=^\s*Port\s|\Z)",
                              trunk_view, re.M | re.S)
    if allowed_block is None:
        raise reject("cannot verify the allowed VLANs on NX-OS trunks")
    observed = {}
    for row in allowed_block[1].splitlines():
        if not row.strip() or set(row.strip()) == {"-"}:
            continue
        fields = row.split()
        if len(fields) != 2 or fields[0] in observed or fields[0] not in trunks:
            raise reject("cannot verify the allowed VLANs on NX-OS trunks")
        observed[fields[0]] = nxos.trunk_vlans(fields[1])
    if set(observed) != trunks:
        raise reject("cannot account for every operational NX-OS trunk")

    access = {}
    declared_trunks = set()
    tag = int(key)
    for interface in snapshot.interfaces:
        if not (nxos.ETHERNET.fullmatch(interface) or nxos.PORT_CHANNEL.fullmatch(interface)):
            continue
        lines = snapshot.interface_lines(interface)
        if "no switchport" in lines or ("no system default switchport" in snapshot.lines and "switchport" not in lines):
            continue
        mode = nxos.link_mode(snapshot, interface)
        short = nxos.short_name(interface)
        if mode == "trunk":
            declared_trunks.add(short)
            permitted = [line.split()[-1] for line in lines if line.startswith("switchport trunk allowed vlan ")]
            native = [line.split()[-1] for line in lines if line.startswith("switchport trunk native vlan ")]
            if (len(permitted) != 1 or len(native) > 1 or native == [key] or tag in nxos.trunk_vlans(permitted[0])
                    or tag in observed.get(short, ())):
                raise reject("a configured or operational trunk may carry this VLAN", "port_uplink")
        elif any(line in ("switchport access vlan " + key, "switchport voice vlan " + key) for line in lines):
            access[short] = interface
    if not trunks <= declared_trunks or set(access) != vlan["ports"]:
        raise reject("configured and operational NX-OS VLAN membership differ")
    return tuple(sorted(access.values()))


def verify_stp(read, key):
    from .cisco_port_settings import reject

    answer = read("show spanning-tree vlan " + key)
    if answer.strip() == "Spanning tree instance(s) for vlan does not exist.":
        # An isolated VLAN without a spanning-tree instance can still take a configured priority.
        return
    if not re.search(r"^VLAN0*" + key + r"\s*$", answer, re.M | re.I):
        raise reject("cannot verify NX-OS spanning-tree state for the selected VLAN")
