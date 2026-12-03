"""IPv4 VRF definitions and reversible Layer 3 interface membership."""
from __future__ import annotations

import ipaddress
import re

from netops_admin.cisco_routing import (
    IP, NAME, NUMBER, Scope, flag, interface_networks, paths, read_operational, refuse, render, row,
)

VRF = "vrf"
MEMBERSHIP = "vrf-interface"
TABLES = (VRF, MEMBERSHIP)
HEAD = {"ios": "ip vrf ", "iosxe": "vrf definition ", "nxos": "vrf context "}
BIND = {"ios": "ip vrf forwarding", "iosxe": "vrf forwarding", "nxos": "vrf member"}
MANAGEMENT = re.compile(r"(?:mgmt|management|mgmt[-_].*|management[-_].*)", re.I)
LOGICAL = re.compile(r"(?:Loopback|Vlan|Tunnel)\d+", re.I)
PORT = re.compile(r"(?:Ethernet|FastEthernet|GigabitEthernet|TenGigabitEthernet|TwentyFiveGigE|"
                  r"FortyGigabitEthernet|HundredGigE)\d+(?:/\d+){0,3}")


def vrf_of(platform, snapshot, name):
    lines = [line for line in snapshot.interface_lines(name)
             if line.startswith(("vrf ", "ip vrf "))]
    if not lines:
        return None
    if len(lines) == 1 and (found := re.fullmatch(re.escape(BIND[platform]) + rf" ({NAME})", lines[0])):
        return found[1]
    raise refuse("the interface has unsupported or ambiguous VRF membership")


def exists(platform, snapshot, name):
    root = HEAD[platform] + name
    for block in snapshot.blocks:
        if block.header == root:
            return platform != "iosxe" or "address-family ipv4" in (line.strip() for line in block.children)
    return False


def scope(platform, snapshot, table, key):
    vrfs = "show vrf" if platform != "ios" else "show ip vrf"
    reads = ((vrfs, r"Name\s+Default RD\s+|Name\s+VRF-ID\s+State\s+Reason"),)
    if table == VRF:
        if platform == "iosxe":
            reads = ()
        root = (HEAD[platform] + key,)
        rows = (row(root, "description", "description", r"[A-Za-z0-9][A-Za-z0-9 ._-]{0,62}",
                    remove="no description"),)
        if platform == "iosxe":
            rows += (flag(root, "address-family ipv4", "ipv4"),)
        if platform == "nxos":
            rows += (row(root, "vni", "vni", NUMBER, remove="no vni"),)
        alternates = tuple(((), re.escape(header + key)) for header in HEAD.values() if header != HEAD[platform])
        return Scope(rows, reads, root=root, drop="no " + root[0], extra_claims=alternates)
    root = ("interface " + key,)
    address = rf"{IP}/[0-9]{{1,2}}" if platform == "nxos" else rf"{IP} {IP}"
    ip_row = row(root, "ip address", "ipv4-address", address)
    membership = row(root, BIND[platform], "vrf", NAME)
    return Scope((membership, ip_row), (), interfaces=(key,), presence=root)


def affected(platform, snapshot, table, key, before, after):
    return set()


def referenced(snapshot, name, own, *, allow_svi_membership=False):
    token = re.compile(r"(?<![\w.-])" + re.escape(name) + r"(?![\w.-])", re.I)
    return any(token.search(path[-1]) for path in paths(snapshot) if path[0] != own and not (
        allow_svi_membership and len(path) == 2 and re.fullmatch(r"interface Vlan\d+", path[0])
        and path[-1] == "vrf member " + name))


def nxos_vni_owners(snapshot, vni):
    """Return configured VLANs, VRFs and NVE members of one VNI."""
    vlans, vrfs, members = [], [], []
    for path in paths(snapshot):
        if len(path) != 2:
            continue
        root, line = path
        if root.startswith("vlan ") and line == f"vn-segment {vni}":
            vlans.append(root.removeprefix("vlan "))
        elif root.startswith("vrf context ") and line in (f"vni {vni}", f"vni {vni} l3"):
            vrfs.append(root.removeprefix("vrf context "))
        elif re.fullmatch(r"interface nve\d+", root):
            selection = re.match(r"member vni ([0-9,-]+)(?: |$)", line)
            if selection and any(
                    int(first) <= int(vni) <= int(last or first)
                    for first, last in re.findall(r"(\d+)(?:-(\d+))?", selection[1])):
                members.append(path)
    return vlans, vrfs, members


def nxos_l3_vni(snapshot, vni, vrf, *, vlan=None):
    vlans, vrfs, members = nxos_vni_owners(snapshot, vni)
    if (int(vni) > 16777215 or len(vlans) > 1 or len(vrfs) > 1 or any(name != vrf for name in vrfs)
            or len(members) > 1 or any(
                path != ("interface nve1", f"member vni {vni} associate-vrf") for path in members)
            or any(path == ("evpn", f"vni {vni} l2") or path[-1] == f"vni {vni} l3" for path in paths(snapshot))):
        raise refuse("the VRF VNI conflicts with another overlay assignment")
    if vlan is None:
        vlan = next(iter(vlans), None)
    if vlan is not None:
        interface = "Vlan" + vlan
        if (vlans not in ([], [vlan]) or vrf_of("nxos", snapshot, interface) != vrf
                or "ip forward" not in snapshot.interface_lines(interface)):
            raise refuse("the L3 VNI transit VLAN must have an SVI with ip forward in the same VRF")
    return vlan


def validate(platform, snapshot, table, key, before, after):
    if table == VRF:
        if before is not None and (after is None or before.get("vni") != after.get("vni")):
            # VLAN membership is independent of the VNI and can be provisioned first.
            if referenced(snapshot, key, HEAD[platform] + key, allow_svi_membership=after is not None):
                raise refuse("detach VRF consumers before deleting the VRF or changing its VNI")
            if before.get("vni") and nxos_vni_owners(snapshot, before["vni"])[2]:
                raise refuse("detach the NVE member before changing its VRF")
        if after and (vni := after.get("vni")):
            nxos_l3_vni(snapshot, vni, key)
        return

    # NX-OS clears Layer 3 interface settings on a VRF move. Accept only the
    # supported static IPv4 shape and attributes that survive a move.
    allowed = (r"(?:description .+|shutdown|no shutdown|no switchport|"
               r"ip address .+|" + re.escape(BIND[platform]) + r" .+)")
    if any(not re.fullmatch(allowed, line.strip()) for line in snapshot.interface_lines(key)
           if line.strip() not in ("", "!")):
        raise refuse("the interface has Layer 3 or other settings outside the reversible VRF profile")
    if (referenced(snapshot, key, "interface " + key)
            or any(name.startswith(key + ".") for name in snapshot.interfaces)):
        raise refuse("detach references to this Layer 3 interface before moving it")
    try:
        address = ipaddress.IPv4Interface(before["ipv4-address"].replace(" ", "/"))
    except (KeyError, ValueError, TypeError):
        raise refuse("the interface requires one static primary IPv4 address") from None
    old_vrf = before.get("vrf")
    next_vrf = after.get("vrf")
    for vrf in {old_vrf, next_vrf} - {None}:
        if not exists(platform, snapshot, vrf):
            raise refuse("create an IPv4 VRF before attaching a Layer 3 interface")
    for name in snapshot.interfaces.keys() - {key}:
        if not vrf_match(platform, snapshot, name, next_vrf):
            continue
        if any(configured.network.overlaps(address.network) for configured in interface_networks(snapshot, name)):
            raise refuse("the IPv4 network overlaps another interface in the destination VRF")


def vrf_match(platform, snapshot, name, wanted):
    bindings = [line for line in snapshot.interface_lines(name) if line.startswith(("vrf ", "ip vrf "))]
    if not bindings:
        return wanted is None
    return any(line.split()[-1].casefold() == (wanted or "").casefold() for line in bindings)


def protect_targets(platform, snapshot, interfaces, protected):
    for name in interfaces:
        if (name not in snapshot.interfaces or not (LOGICAL.fullmatch(name) or PORT.fullmatch(name))
                or any(line.startswith(("switchport", "channel-group ", "encapsulation dot1"))
                       or (line.startswith("description ") and re.search(r"\b(?:uplink|trunk)\b", line, re.I))
                       for line in snapshot.interface_lines(name))):
            raise refuse("the interface is not an unambiguous standalone routed endpoint", "port_uplink")
        vrf = vrf_of(platform, snapshot, name)
        if vrf:
            protect_names({vrf}, protected)


def protect_names(names, protected, active=()):
    reserved = {"default", *[name.casefold() for name in (*protected.get("vrf", ()), *active) if name]}
    if any(name.casefold() in reserved or MANAGEMENT.fullmatch(name) for name in names if name):
        raise refuse("the routing context is protected or carries SSH management", "port_management_interface")


def protect_vrfs(platform, table, key, before, after, protected, active=()):
    if table == VRF:
        protect_names({key}, protected, active)
    if table == MEMBERSHIP:
        protect_names({state.get("vrf") for state in (before, after) if state}, protected, active)


def render_change(platform, table, scope, before, after):
    if table == VRF:
        return render(platform, scope, before, after)
    membership, address = scope.rows
    commands = ["configure terminal", membership.context[0]]
    if old := membership.line(before):
        commands.append("no " + old)
    if new := membership.line(after):
        commands.append(new)
    return [*commands, address.line(after), "end"]


def verify_operational(access, snapshot, table, key, state):
    if table != VRF or getattr(snapshot, "platform", None) != "iosxe":
        return
    command = "show vrf " + key
    missing = r"% No VRF named " + re.escape(key)
    text = read_operational(access.check_query_status, command, missing=missing)
    if text is None and state is None:
        return
    if text is not None:
        text = text.replace("\r\n", "\n")
    header = r"^[ \t]*Name\s+Default RD\s+Protocols\s+Interfaces[ \t]*$"
    row = rf"^[ \t]*{re.escape(key)}[ \t]+(?:<not set>|\S+)[ \t]+([a-z0-9,]+)(?:[ \t]|$)"
    if text is not None and state is not None and re.search(header, text, re.M):
        protocols = re.findall(row, text, re.M)
        if len(protocols) == 1 and "ipv4" in protocols[0].split(","):
            return
    raise refuse("the IOS XE VRF table differs from the expected definition",
                 "cisco_routing_read_unreadable", command=command)


def verify_live(access, platform, snapshot, plan):
    if plan["table"] != MEMBERSHIP:
        return
    key = plan["key"]
    networks = list(interface_networks(snapshot, key))
    if len(networks) != 1:
        raise refuse("the VRF interface snapshot has no unique IPv4 address", "cisco_routing_read_unreadable")
    vrf = vrf_of(platform, snapshot, key)
    if platform == "nxos":
        name = vrf or "default"
        command = f"show ip interface {key} vrf {name}"
        shown = read_operational(access.check_query_status, command, rf"^{re.escape(key)}, Interface status: ")
        vrfs = re.findall(r'^IP Interface Status for VRF "([^"]+)"\(\d+\)$', shown, re.M)
        addresses = re.findall(rf"^\s*IP address: ({IP}), IP subnet: ({IP}/\d+)(?: |$)", shown, re.M)
        if vrfs == [name] and len(addresses) == 1 and addresses[0] == (str(networks[0].ip), str(networks[0].network)):
            return
    else:
        from netops_admin import ios

        shown = read_operational(access.check_query_status, "show ip interface " + key, rf"^{re.escape(key)} is ")
        observed = ios.ip_interface_state(shown, key)
        expected = f"{networks[0].ip} {networks[0].netmask}"
        if observed.get("ipv4-address") == expected and observed.get("vrf") == vrf:
            return
    raise refuse("operational VRF membership or the restored IPv4 address differs from running configuration",
                 "cisco_routing_read_unreadable")
