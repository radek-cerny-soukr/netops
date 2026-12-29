"""NX-OS VLAN/VNI mappings, NVE members and dedicated EVPN BGP peers."""
from __future__ import annotations

import re

from . import nxos

VLAN = "vxlan-vlan-vni"
MEMBER = "vxlan-nve-member"
VRF_MEMBER = "vxlan-vrf-member"
PEER = "evpn-neighbor"
PEER_FAMILY = "evpn-address-family"
TABLES = (VLAN, MEMBER, VRF_MEMBER, PEER, PEER_FAMILY)
NVE = ("interface nve1",)
EVPN_AF = "address-family l2vpn evpn"


def scope(platform, snapshot, table, key):
    from .cisco_routing import NUMBER, Scope, flag, row

    if table == VLAN:
        port = ("vlan " + key,)
        return Scope((row(port, "vn-segment", "vni", NUMBER, remove="no vn-segment"),),
                     (), presence=port)
    if table == MEMBER:
        root = (*NVE, "member vni " + key)
        replication = flag(root, "ingress-replication protocol bgp", "replicate",
                           remove="no ingress-replication protocol bgp")
        return Scope((replication,), (), root=root, drop="no member vni " + key,
                     extra_claims=((NVE, re.escape(root[-1]) + r"(?= )"),))
    if table == VRF_MEMBER:
        vni = _vrf_vni(snapshot, key)
        binding = flag(NVE, f"member vni {vni} associate-vrf", "associate", remove="no member vni " + vni)
        root = (*NVE, binding.template)
        return Scope((binding,), (), root=root, drop=binding.remove,
                     extra_claims=((NVE, rf"member vni {vni}(?! associate-vrf$)"),))
    autonomous_system, peer = key.split(":")
    root = ("router bgp " + autonomous_system, "neighbor " + peer)
    if table == PEER_FAMILY:
        family = (*root, EVPN_AF)
        return Scope((flag(family, "send-community extended", "send-community"),),
                     (), root=family, drop="no " + EVPN_AF, feature="bgp")
    return Scope((row(root, "remote-as", "remote-as", NUMBER, remove="no remote-as"),
                  row(root, "update-source", "update-source", r"loopback\d+", remove="no update-source"),
                  flag((*root, EVPN_AF), "send-community extended", "send-community")),
                 (), root=root, drop="no neighbor " + peer, feature="bgp")


def _nve_source(config):
    from .cisco_routing import refuse

    if ("feature nv overlay",) not in config or ("nv overlay evpn",) not in config:
        raise refuse("enable the NX-OS VXLAN and EVPN features before managing overlay state")
    if (*NVE, "host-reachability protocol bgp") not in config:
        raise refuse("configure NVE1 for BGP host reachability before adding overlay state")
    sources = [path[-1].split()[-1] for path in config if path[:-1] == NVE
               and re.fullmatch(r"source-interface loopback\d+", path[-1], re.I)]
    if len(sources) != 1:
        raise refuse("NVE1 requires one unambiguous source loopback")
    return sources[0]


def _vlan_for(config, vni):
    from .cisco_routing import refuse

    vlans = [path[0].split()[1] for path in config if len(path) == 2 and
             re.fullmatch(r"vlan [1-9][0-9]{0,3}", path[0]) and path[1] == "vn-segment " + vni]
    if len(vlans) != 1:
        raise refuse("configure one VLAN–VNI mapping before creating an NVE member")
    return vlans[0]


def _tenant(snapshot, vlan):
    from . import cisco_vrf_profiles
    from .cisco_routing import refuse

    if int(vlan) > 4094 or vlan == "1" or nxos.reserved_vlan(vlan):
        raise refuse("the VLAN is outside the configurable overlay VLAN range")
    interface = "Vlan" + vlan
    vrf = cisco_vrf_profiles.vrf_of("nxos", snapshot, interface)
    if vrf is None or not cisco_vrf_profiles.exists("nxos", snapshot, vrf):
        raise refuse("configure the tenant VRF and routed SVI before mapping its overlay")
    return interface, vrf


def _vrf_vni(snapshot, vrf):
    from .cisco_routing import NUMBER, paths, refuse

    root = ("vrf context " + vrf,)
    numbers = [path[-1].split()[1] for path in paths(snapshot) if path[:-1] == root
               and re.fullmatch(r"vni " + NUMBER, path[-1])]
    if len(numbers) != 1 or int(numbers[0]) > 16777215:
        raise refuse("configure one valid VNI on the tenant VRF before adding its NVE member")
    return numbers[0]


def _vlans(snapshot, config, table, key):
    from . import cisco_vrf_profiles
    from .cisco_routing import refuse

    if table in (PEER, PEER_FAMILY):
        return set()
    if table == VRF_MEMBER:
        vlan = cisco_vrf_profiles.nxos_l3_vni(snapshot, _vrf_vni(snapshot, key), key)
        if vlan is None:
            raise refuse("configure the L3 VNI transit VLAN before managing its NVE member")
        return {vlan}
    return {key if table == VLAN else _vlan_for(config, key)}


def affected(platform, snapshot, table, key, before, after):
    from .cisco_routing import paths

    config = set(paths(snapshot))
    source = _nve_source(config)
    return {source, *(_tenant(snapshot, vlan)[0] for vlan in _vlans(snapshot, config, table, key)),
            *(state["update-source"] for state in (before, after) if state and "update-source" in state)}


def protect(platform, snapshot, table, key, before, after, protected, short_name):
    from . import cisco_vrf_profiles
    from .cisco_routing import paths, refuse

    if table == VRF_MEMBER:
        cisco_vrf_profiles.protect_names({key}, protected)
    if any(vlan in {str(item) for item in protected.get("vlan", ())}
           for vlan in _vlans(snapshot, set(paths(snapshot)), table, key)):
        raise refuse("the overlay VLAN is protected", "port_protected")


def validate(platform, snapshot, table, key, before, after):
    from . import cisco_vrf_profiles
    from .cisco_routing import NUMBER, ipv4, paths, refuse

    config = set(paths(snapshot))
    if table in (PEER, PEER_FAMILY):
        autonomous_system, peer = key.split(":")
        address = ipv4(peer)
        if address.is_multicast or address.is_loopback or address.is_unspecified or int(autonomous_system) > 4294967295:
            raise refuse("use a unicast IPv4 EVPN neighbor and valid local AS")
        if table == PEER and after and int(after["remote-as"]) > 4294967295:
            raise refuse("the remote AS is outside the BGP range")
        if ("router bgp " + autonomous_system, EVPN_AF) not in config:
            raise refuse("configure BGP with the L2VPN EVPN address family before adding its peer")
        if table == PEER_FAMILY:
            base = ("router bgp " + autonomous_system, "neighbor " + peer)
            if not any(path[:-1] == base and re.fullmatch(r"remote-as " + NUMBER, path[-1]) for path in config):
                raise refuse("configure the BGP neighbor and its remote AS before attaching an EVPN family")
        return
    if ("feature vn-segment-vlan-based",) not in config:
        raise refuse("enable the NX-OS VLAN-based VNI feature before managing overlay mappings")
    if table == VRF_MEMBER:
        return  # The VLAN and VRF dependency was checked when resolving affected interfaces.
    if table == MEMBER:
        if int(key) > 16777215:
            raise refuse("the VNI is outside the VXLAN range")
        _, vrfs, members = cisco_vrf_profiles.nxos_vni_owners(snapshot, key)
        if vrfs or len(members) > 1 or any(path != (*NVE, "member vni " + key) for path in members):
            raise refuse("the VNI belongs to a VRF or another NVE")
        return
    if ("vlan " + key,) not in config:
        raise refuse("create an explicit VLAN before mapping it to a VNI")
    chosen = (after or {}).get("vni")
    current = (before or {}).get("vni")
    if current and current != chosen and cisco_vrf_profiles.nxos_vni_owners(snapshot, current)[2]:
        raise refuse("detach the NVE member before changing its VLAN–VNI mapping")
    if chosen:
        if int(chosen) > 16777215:
            raise refuse("the VNI is outside the VXLAN range")
        vlans, vrfs, members = cisco_vrf_profiles.nxos_vni_owners(snapshot, chosen)
        if vlans not in ([], [key]) or len(vrfs) > 1:
            raise refuse("the VNI is already assigned")
        if vrfs:
            cisco_vrf_profiles.nxos_l3_vni(snapshot, chosen, vrfs[0], vlan=key)
        elif members and chosen != current:
            raise refuse("the VNI already has an NVE member")


def protect_trunks(snapshot, table, key, trunks):
    from .cisco_routing import paths, refuse

    if table not in (VLAN, MEMBER, VRF_MEMBER):
        return
    vlans = _vlans(snapshot, set(paths(snapshot)), table, key)
    if not trunks <= {nxos.short_name(name) for name in snapshot.interfaces}:
        raise refuse("an operational trunk has no unambiguous configuration", "port_uplink")
    for name in snapshot.interfaces:
        lines = snapshot.interface_lines(name)
        if nxos.short_name(name) not in trunks and not any(
                line.startswith(("switchport mode trunk", "switchport mode dynamic")) for line in lines):
            continue
        allowed = [line.removeprefix("switchport trunk allowed vlan ") for line in lines
                   if line.startswith("switchport trunk allowed vlan ")]
        native = [line.split()[-1] for line in lines if line.startswith("switchport trunk native vlan ")]
        if (len(allowed) != 1 or not re.fullmatch(r"\d+(?:-\d+)?(?:,\d+(?:-\d+)?)*|none", allowed[0])
                or vlans & set(native)
                or allowed[0] != "none" and vlans & {str(vlan) for vlan in nxos.trunk_vlans(allowed[0])}):
            raise refuse("the overlay VLAN is on a trunk or its allowed VLANs are unknown", "port_uplink")


def render_change(platform, table, scope, before, after):
    from .cisco_routing import render

    if table == VRF_MEMBER:
        return ["configure terminal", *NVE, scope.root[-1] if after is not None else scope.drop, "end"]
    return render(platform, scope, before, after)


def _vlan_matches(read, key, state):
    from .cisco_routing import read_operational

    shown = read_operational(read, f"show vlan id {key} vn-segment", r"^VLAN[ \t]+Segment-id[ \t]*$")
    lines = shown.strip().splitlines()
    if not re.fullmatch(r"VLAN\s+Segment-id", lines[0].strip()):
        return False
    expected = state.get("vni")
    rows = [line.split() for line in lines[1:] if line.strip() and not re.fullmatch(r"[- \t]+", line)]
    if expected is not None:
        return rows == [[key, expected]]
    return rows in ([], [[key, "0"]], [[key, "--"]])


def _nve_matches(read, vni, expected):
    from .cisco_routing import read_operational

    header = r"^\s*Interface[ \t]+VNI[ \t]+Multicast-group[ \t]+State[ \t]+Mode[ \t]+Type[ \t]+\[BD/VRF\][ \t]+Flags[ \t]*$"
    shown = read_operational(read, "show nve vni", header)
    _, body = re.split(header, shown, maxsplit=1, flags=re.M)
    rows = []
    for line in body.splitlines():
        if not line.strip() or re.fullmatch(r"[- \t]+", line):
            continue
        found = re.fullmatch(r"(nve\d+)\s+(\d+)\s+\S+\s+(?:Up|Down)\s+\S+\s+(L[23])\s+"
                             r"\[([^\]]+)\](?:\s+.*)?", line.strip())
        if found is None:
            return False
        interface, number, layer, binding = found.groups()
        if number == vni:
            rows.append((interface, layer, binding))
    return rows == ([("nve1", *expected)] if expected else [])


def _evpn_matches(read, snapshot, table, key, state):
    from .cisco_routing import NUMBER, paths, read_operational

    local_as, peer = key.split(":")
    shown = read_operational(read, "show bgp l2vpn evpn summary",
                             r"^BGP summary information for VRF default, address family L2VPN EVPN\s*$")
    local = re.findall(r"^BGP router identifier \S+, local AS number (\d+)\s*$", shown, re.M)
    counts = re.findall(r"^BGP table version is \d+, L2VPN EVPN config peers (\d+), capable peers \d+\s*$", shown, re.M)
    header = r"^Neighbor\s+V\s+AS\s+MsgRcvd\s+MsgSent\s+TblVer\s+InQ\s+OutQ\s+Up/Down\s+State/PfxRcd[ \t]*$"
    rows = re.split(header, shown, flags=re.M)
    if local != [local_as] or len(counts) != 1 or len(rows) > 2:
        return False
    if len(rows) == 1 and counts != ["0"]:
        return False
    peers = []
    body = rows[1] if len(rows) == 2 else ""
    for line in body.splitlines():
        if not line.strip() or re.fullmatch(r"\s*\d+ received paths for inbound soft reconfiguration", line):
            continue
        found = re.fullmatch(r"\s*([0-9a-fA-F.:]+)\s+4\s+(\d+)\s+(?:\d+\s+){5}\S+\s+\S.*", line)
        if found is None:
            return False
        peers.append(found.groups())
    if len(peers) != int(counts[0]):
        return False
    observed = [remote_as for address, remote_as in peers if address == peer]
    if not state:
        return not observed
    if table == PEER:
        return observed == [state["remote-as"]]
    root = ("router bgp " + local_as, "neighbor " + peer)
    return observed == [path[-1].split()[1] for path in paths(snapshot) if path[:-1] == root
                        and re.fullmatch(r"remote-as " + NUMBER, path[-1])] and len(observed) == 1


def verify_operational(access, snapshot, table, key, state):
    from .cisco_routing import paths, refuse

    read = access.check_query_status
    if table == VLAN:
        matches = _vlan_matches(read, key, state or {})
    elif table in (MEMBER, VRF_MEMBER):
        vni = key if table == MEMBER else _vrf_vni(snapshot, key)
        expected = None
        if state is not None:
            expected = ("L2", _vlan_for(set(paths(snapshot)), vni)) if table == MEMBER else ("L3", key)
        matches = _nve_matches(read, vni, expected)
    else:
        matches = _evpn_matches(read, snapshot, table, key, state)
    if not matches:
        raise refuse("the operational overlay state does not match the configured object",
                     "cisco_routing_read_unreadable")
