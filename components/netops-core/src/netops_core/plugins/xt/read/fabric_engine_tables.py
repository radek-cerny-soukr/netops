"""Operational table projections from Fabric Engine ACLI output."""

from __future__ import annotations

import ipaddress
import re

from netops_core.history_kinds import LagMembers
from netops_core.port_protection import FABRIC_ENGINE_PORT


BINDINGS = {
    "interface": "port_state", "interface_errors": "port_errors", "port_vlan": "port_vlan",
    "vlan": "vlan_summary", "vlan_membership": "vlan_members", "mac_entry": "mac_table",
    "remote_mac_entry": "mac_table_remote", "isid_mac_entry": "isid_mac_table",
    "lldp_neighbor": "lldp_neighbors", "lag": "lag", "lacp_member": "lacp_actor",
    "neighbor_l3": "arp", "ip_interface": "ip_interfaces", "route": "route_table",
    "ip_interface_v6": "ipv6_interfaces", "ospf_neighbor": "ospf_neighbors", "bgp_peer": "bgp_summary",
    "vrf": "vrfs", "isis_neighbor": "isis_neighbors", "spbm_fib": "isis_spbm_fib",
    "isid": "isid", "isid_discovery": "isid_discovery", "isid_config": "isid_config",
    "poe_port": "poe_port", "transceiver": "optics_basic", "optics_port": "optics_basic", "virtual_ist": "vist",
    "port_packets": "port_statistics", "lag_member": "lacp_actor_port",
}

# The Insight ports 1/s1 and 1/s2 of a 7720-32C appear in tables only, never as a selector or a write target.
_PORT = re.compile(FABRIC_ENGINE_PORT + r"|[1-9][0-9]{0,3}/s[1-9][0-9]{0,3}")
_TOKEN = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:/-]{0,80}")
_SEPARATOR = re.compile(r"[-=* ]{3,}")
EXECUTION_TIMESTAMP = re.compile(r"Command Execution Time: .*")
_TUNNEL = re.compile(r"(?i)(?:spbm(?:[ -]tunnel)?|tunnel)[- ]?(?:[0-9]+|n/a)?")
_SMLT_REMOTE = {"true": True, "false": False}
# The second number of 9.3.1 counts the entries of every router, the first those of the router that was asked for.
ARP_DISPLAY_COUNT = re.compile(r"(\d+) out of (\d+) ARP entries displayed", re.I)
MAC_DISPLAY_COUNT = re.compile(r"(\d+) out of (\d+) entries in all fdb\(s\) displayed\.", re.I)
_FDB_AGING_ROW = re.compile(r"(\d{1,4})\s+\d+")
_FOOTERS = (
    re.compile(r"(?:(?:Home|Remote|Level-[12] (?:Home|Remote) Area):\s*|All )?(\d+) out of \d+ (?:Total |ARP |interfaces have formed an adjacency).*", re.I),
    re.compile(r"(?:Home|Remote):\s*Total number of SPBM ISID entries (?:configured|discovered):\s*(\d+)", re.I),
    re.compile(r"Total (?:(?:bgp|ospf) )?neighbors\s*:\s*(\d+)", re.I),
    MAC_DISPLAY_COUNT,
    re.compile(r"(\d+) of \d+ matching entries out of total of \d+ Remote Mac entries in all fdb\(s\) displayed\.", re.I),
)
_SCOPE = re.compile(r"(?:IP Arp|IP Interface|IP Route|IPv6 Routing Table Information|Interface Information|"
                    r"BGP (?:Summary|Networks)|OSPF Neighbors?|OSPF Virtual Neighbor|OSPF NBMA Neighbor) - (?:VRF )?(\S+)", re.I)
_ROUTE_COLUMNS = {
    "route_table": "DST MASK NEXT VRF/ISID COST FACE PROT AGE TYPE PRF",
    "ipv6_routes": "Destination Address/PrefixLen NEXT HOP NH VRF/ISID VID/BID/TID PROTO COST AGE TYPE PREF",
}
_FIB_TOTALS = {
    "isis_spbm_fib": re.compile(r"(Home|Remote):\s*Total number of SPBM UNICAST FIB entries\s+(\d+)", re.I),
    "isis_spbm_multicast_fib": re.compile(
        r"(?:(Home|Remote):\s*)?Total number of SPBM MULTICAST FIB entries\s+(\d+)", re.I),
}
_MULTICAST_FIB_HEADER = re.compile(
    r" *MCAST DA +ISID +BVLAN +SYSID +HOST-NAME +(?P<outgoing>OUTGOING-INTERFACES)"
    r" +(?P<incoming>INCOMING) +(?P<area>AREA) +AREA-NAME *", re.I,
)
_ISID_SOURCE_HEADER = re.compile(r" *ISID +(?P<source>SOURCE NAME) +(?P<vlan>VLAN) +SYSID +TYPE +HOST_NAME\b.*", re.I)
_ACCESS_HEADER = re.compile(r".* (?P<access>ACCESS) +(?P<encap>ENCAP) .*")
_BGP_SECTION = re.compile(r"BGP (NETWORK|NEIGHBOR|CONFEDERATION) INFO :", re.I)
_VIST_SESSION = re.compile(
    r"(NONE|v\d+\.\d+)\s+(Up|Down|MLT Table Sync In-progress|Dialect Negotiate In-progress)\s+(Master|Slave)",
    re.I,
)

# Columns that 9.4.1.0 (7720-32C) prints and 9.3 does not. The rows below them are longer, a shorter one is cut.
_ADDED_COLUMNS = frozenset(("ACCESS", "ALLOCATED", "SEGMENTED"))
_VLAN_ROW = r"(\d+)\s+(.+?)\s+(\S+)\s+(\d+)\s+(\S+)\s+(\S+)\s+(\S+)\s+(\d+)\s+(\S+)"

# A table is recognized only after its platform-specific heading or an explicit count.
_HEADINGS = {
    "port_statistics": (r"Please widen the terminal for optimal viewing of data\.",
                        r"Port Stats Interface Extended", r"PORT_NUM IN_UNICST +OUT_UNICST.*"),
    "port_state": (r"Port State", r"PORT NUM +ADMINSTATUS +PORTSTATE.*"),
    "port_errors": (r"Port Ethernet Error", r"PORT +ERROR +ERROR.*", r"NUM +ALIGN +FCS.*"),
    "port_vlan": (r"Port Vlans", r"PORT +DISCARD +DISCARD.*", r"NUM +TAGGING TAGFRAM.*",
                  r"DYNAMIC VLAN Legend:", r"P=Protocol enabled\."),
    "vlan_summary": (r"Vlan Basic", r"VLAN +MSTP(?: +L3)?", r"ID +NAME +TYPE.*"),
    "vlan_members": (r"Vlan Port", r"VLAN PORT +ACTIVE +STATIC +NOT_ALLOW",
                     r"ID +MEMBER +MEMBER +MEMBER +MEMBER"),
    "mac_table": (r"Vlan Fdb", r"VLAN +MAC +SMLT", r"ID +STATUS +ADDRESS +INTERFACE +REMOTE +TUNNEL",
                  r"c: customer vid +u: untagged-traffic", r"Total peer MAC move count\s*:\s*\d+"),
    "mac_table_remote": (r"Vlan Remote Mac Table", r"VLAN STATUS +MAC-ADDRESS +DEST-MAC.*"),
    "isid_mac_table": (r"I-SID Fdb Table", r"I-SID +STATUS +MAC-ADDRESS.*", r"c: customer vid +u: untagged-traffic",
                       r"C: manually configured; D: discovered by FA or EPT",
                       r"M: FA management; E: discovered by EAP; A: auto-sense",
                       r"l: discover by local switch +r: discover by remote VIST switch"),
    "lldp_neighbors": (r"LLDP Neighbor", r"Capabilities Legend: \(Supported/Enabled\)",
                       r"B= Bridge, +D= DOCSIS, +O= Other, +R= Repeater,",
                       r"S= Station, +T= Telephone, +W= WLAN, +r= Router"),
    "lag": (r"Mlt Info", r"PORT +MLT +MLT +PORT +VLAN", r"MLTID IFINDEX NAME +TYPE.*",
            r"DESIGNATED +LACP +LACP", r"MLTID IFINDEX +PORTS +ADMIN +OPER",
            r"WHICH PORTS", r"WHERE +LOCAL +REMOTE +PROGRAMMED",
            r"MLTID NAME +CREATED +PORT MEMBERS +PORT MEMBERS +IN DATA PATH",
            r"ENCAP +PVLAN +VID", r"MLTID IFINDEX +DOT1Q +LOSSLESS.*"),
    "lacp_actor": (r"Actor Oper", r"INDEX KEY +SELECTED ATTACHED AGGR +STATE", r"AGGR ID +AGGR ID"),
    "lacp_partner": (r"Partner Operational", r"INDEX +SYS +SYS +KEY +PORT +PORT +STATE", r"PRIO +ID +PRIO"),
    "arp": (r"IP_ADDRESS +MAC_ADDRESS +VLAN +PORT +TYPE +TTL\(10 Sec\) TUNNEL",
            r"IP Arp Extn - (?:VRF )?\S+", r"MULTICAST-MAC-FLOODING +AGING\(Minutes\) +ARP-THRESHOLD",
            r"(?:enable|disable|N/A) +\d+ +(?:\d+|N/A)", r"c: customer vid +u: untagged-traffic",
            r"ARPs on TX-NNI: Current = \d+, re-ARP count = \d+"),
    "ip_interfaces": (r"INTERFACE +IP +NET +ADMIN +OPER +VLAN +BROUTER +IPSEC +(?:ACCESS +)?IP",
                      r"ADDRESS +MASK +STATUS +STATE +ID +PORT +STATE +NAME"),
    "ipv6_interfaces": (r"IF +Descr +VLAN PHYSICAL +ADMIN +OPER.*", r"INDX +ADDRESS +STATE.*",
                        r"Legend: NA - Information not available"),
    "route_table": (r"NH +INTER", r"DST +MASK +NEXT +VRF/ISID.*", r"TYPE Legend:", r"PROTOCOL Legend:",
                    r"(?:[A-Z]=[^,=]+,? ?)+", r"v=Inter-VRF route redistributed"),
    "ipv6_routes": (r"Destination Address/PrefixLen +NEXT HOP.*", r"TYPE Legend:", r"(?:[A-Z]=[^,=]+,? ?)+"),
    "bgp_summary": (r"BGP version - \d+", r"local-as - \d+", r"Identifier - \S+",
                    r"Decision state - [A-Za-z]+", r"The total number of routes is +\d+",
                    r"BGP NEIGHBOR INFO :", r"NEIGHBOR +RMTAS +STATE.*",
                    r"BGP (?:CONFEDERATION|NETWORK) INFO :", r"confederation identifier \d+", r"confederation peer as",
                    # 4220-12P-4X, 9.3.3.0 without BGP configured, in the confederation block.
                    r"rcIpBgpConfederationGrp not found!"),
    "ospf_neighbors": (r"INTERFACE +NBRROUTERID +NBRIPADDR +PRIO +STATE.*", r"STATUS +AGE +EXIT REASON"),
    "ospfv3_neighbors": (r"IFINDX\(VID/BRT/CLIP\) +NBRROUTERID.*", r"NBRAREAID +NBRROUTERID.*",
                         r"INTERFACE +NBRROUTERID +NBRIPADDR +STATE", r"H = Helping a Restarting neighbor"),
    "vrfs": (r"VRF INFORMATION", r"VRF +VLAN +ARP +RIP +OSPF.*", r"COUNT(?: +COUNT)+(?: +ALLOCATED)?",
             r"\d+(?: +\d+){10,11}", r"VRF +VRF +VLAN +ARP.*", r"NAME +ID +COUNT +COUNT.*"),
    "isis_neighbors": (r"ISIS Adjacencies", r"INTERFACE +L STATE +UPTIME PRI HOLDTIME.*"),
    "isis_spbm_fib": (r"SPBM UNICAST FIB ENTRY INFO", r"DESTINATION +BVLAN +SYSID.*", r"ADDRESS +INTERFACE"),
    "isis_spbm_multicast_fib": (r"SPBM MULTICAST FIB ENTRY INFO", r"INTERFACE"),
    "isid": (r"Isid Info", r"ISID +ISID +PORT +MLT +ORIGIN.*", r"ID +TYPE +VLANID.*",
             r"c: customer vid +u: untagged-traffic", r"ORIGIN Legend:",
             r"C: manually configured; D: discovered by FA or EPT(?:; M: FA management; E: discovered by EAP)?",
             r"l: discover by local switch +r: discover by remote VIST switch",
             r"A: auto-sense(?:.*)", r"M: FA management; E: discovered by EAP; A: auto-sense"),
    "isid_discovery": (r"SPBM ISID DISCOVER", r"ISID +SOURCE NAME +VLAN +SYSID.*"),
    "isid_config": (r"SPBM ISID CONFIG", r"ISID +SOURCE NAME +VLAN +SYSID.*"),
    "poe_port": (r"POE Port Status", r"ADMIN +CURRENT +LIMIT +FAST +PERPETUAL +PD DETECTION",
                 r"PORT +STATUS +STATUS +CLASSIFICATION.*",
                 # 4220-12P-4X, 9.3.3.0 names the management port and the uplinks without PoE.
                 r"Port (?:mgmt|[0-9]+/[0-9]+(?:/[0-9]+)?) does not support DTE power"),
    "optics_basic": (r"Pluggable Optical Module Info", r"PORT +DDM", r"NUM +TYPE +SUPPORTED +VENDOR NAME.*"),
    "optics_temperature": (r"Pluggable Optical Module Temperature\(C\)", r"PORT +LOW_ALARM +LOW_WARN.*",
                           r"NUM +THRESHOLD +THRESHOLD +VALUE.*"),
    "optics_voltage": (r"Pluggable Optical Module Voltage\(V\)", r"PORT +LOW_ALARM +LOW_WARN.*",
                       r"NUM +THRESHOLD +THRESHOLD +VALUE.*"),
    "vist": (r"IST Info", r"PEER-IP +VLAN +ENABLE +IST", r"ADDRESS +ID +IST +STATUS",
             r"NEGOTIATED +MASTER/", r"DIALECT +IST STATE +SLAVE"),
    "vist_statistics": (r"IST Message Statistics", r"PROTOCOL MESSAGE +COUNT"),
    "isid_vlan": (r"Vlan I-SID", r"VLAN_ID +I-SID +VLAN NAME +I-SID NAME"),
    "vlan_advanced": (r"Vlan Advance", r"VLAN +IF +AGING MAC +USER(?: +L3)?",
                      r"ID +NAME +INDEX TIME +ADDRESS +DEFINEPID (?:ACCESS +)?ENCAP +DSAP/SSAP"),
    "bgp_networks": (r"BGP Networks - (?:VRF )?\S+", r"NETWORK +MASK.*"),
    "port_autosense": (r"Port Auto-sense", r"PORT +AUTO-SENSE +AUTO-SENSE.*", r"NUM +STATUS +STATE +PORT-DATA-ISID.*"),
    "lacp_statistics": (r"Port Stats Lacp", r"PORT +TX +RX.*", r"NUM +LACPDU +LACPDU.*"),
}


def request(table, vlan_id, mac, ip, interface, managed_switch, vr, vrf, family, *, enabled_queries=None,
            _validate_slot):
    if managed_switch is not None or vr is not None:
        raise ValueError("managed_switch and vr do not apply to Fabric Engine")
    query = BINDINGS.get(table)
    if query is None:
        return None, {}, {}
    parameters, filters = {}, {}
    if family is not None and (table not in {"route", "ip_interface", "ip_interface_v6", "bgp_peer",
                                             "ospf_neighbor", "neighbor_l3"} or family not in ("ipv4", "ipv6")):
        raise ValueError("address_family does not apply to this Fabric Engine table")
    if ip is not None:
        if table not in {"route", "ip_interface", "neighbor_l3"}:
            raise ValueError("ip does not apply to this Fabric Engine table")
        address = ipaddress.ip_address(_validate_slot(ip, "ip_literal"))
        if family and family != f"ipv{address.version}":
            raise ValueError("ip and address_family do not match")
        family = f"ipv{address.version}"
        filters["prefix_lookup" if table == "route" else "ip"] = str(address)
    if family == "ipv6":
        if table in {"bgp_peer", "neighbor_l3"}:
            return None, {}, filters
        query = {"ip_interface": "ipv6_interfaces", "route": "ipv6_routes",
                 "ospf_neighbor": "ospfv3_neighbors"}.get(table, query)
    elif table == "ip_interface_v6" and family == "ipv4":
        raise ValueError("ip_interface_v6 requires address_family ipv6")
    if vrf is not None:
        if query not in {"route_table", "ipv6_routes", "ip_interfaces", "arp", "bgp_summary",
                         "ospf_neighbors", "ospfv3_neighbors"}:
            raise ValueError("vrf does not apply to this Fabric Engine table")
        parameters["vrf"] = _validate_slot(vrf, "fabric_engine_vrf")
        query += "_vrf"
    if vlan_id is not None:
        vlan_id = _validate_slot(vlan_id, "fabric_engine_vlan")
        if table == "mac_entry" and "mac_table_backbone_vlan" in (enabled_queries or ()):
            query = "mac_table_backbone_vlan"
        if table in {"vlan", "vlan_membership", "mac_entry", "remote_mac_entry"}:
            parameters["vlan_id"] = vlan_id
        elif table not in {"neighbor_l3", "ip_interface"}:
            raise ValueError("vlan_id does not apply to this Fabric Engine table")
        filters["vlan_id"] = int(vlan_id)
    elif table == "remote_mac_entry":
        raise ValueError("remote_mac_entry requires vlan_id")
    if mac is not None:
        if table not in {"mac_entry", "remote_mac_entry", "isid_mac_entry", "neighbor_l3"}:
            raise ValueError("mac does not apply to this Fabric Engine table")
        filters["mac"] = _validate_slot(mac, "mac_literal")
    if interface is not None:
        port = _validate_slot(interface, "fabric_engine_port")
        if table in {"lldp_neighbor", "lacp_member"}:
            query += "_port"
            parameters["interface"] = port
        elif table in {"port_vlan", "interface_errors", "transceiver", "optics_port", "port_packets", "lag_member"}:
            parameters["interface"] = port
        elif table not in {"interface", "mac_entry", "neighbor_l3", "poe_port"}:
            raise ValueError("interface does not apply to this Fabric Engine table")
        filters[{"interface": "name", "lldp_neighbor": "local_port", "neighbor_l3": "interface"}.get(table, "port")] = port
    elif table in {"port_vlan", "interface_errors", "transceiver", "optics_port", "port_packets", "lag_member"}:
        raise ValueError(f"{table} requires an enrolled interface")
    return query, parameters, filters


def _port(value):
    value = re.sub(r"^Port-?", "", value, flags=re.I)
    return value if _PORT.fullmatch(value) else None


def _vlan_members(line):
    # The four membership columns can be blank. Splitting on whitespace would move later columns left.
    match = re.match(r"^(\d{1,4})(?=\s|$)", line)
    if not match:
        raise ValueError
    selectors = line[5:24].strip()
    if selectors and not re.fullmatch(r"[0-9/,\- ]+", selectors):
        raise ValueError
    return {"vlan_id": int(match[1]), "ports": re.split(r"[, ]+", selectors) if selectors else []}


def _forwarding(query, cells, *, normalize_mac):
    if query == "mac_table":
        vlan, status, mac, endpoint, smlt, tunnel = cells
        remote = tunnel != "-" or _TUNNEL.fullmatch(endpoint) is not None
        return {"vlan_id": int(vlan), "type": status, "mac": normalize_mac(mac),
                "port": None if remote else _port(endpoint), "destination": endpoint,
                "smlt_remote": _SMLT_REMOTE[smlt.casefold()],
                "tunnel": tunnel if remote and tunnel != "-" else None,
                "backbone_mac": normalize_mac(tunnel) if remote and ":" in tunnel else None,
                "remote": remote}
    if query == "mac_table_remote":
        vlan, status, mac, destination, bvlan, name, *ports, smlt = cells
        return {"vlan_id": int(vlan), "type": status, "mac": normalize_mac(mac),
                "port": None, "tunnel": name, "backbone_mac": normalize_mac(destination),
                "backbone_vlan": int(bvlan), "remote": True, "egress": ports,
                "smlt_remote": _SMLT_REMOTE[smlt.casefold()]}
    isid, status, mac, endpoint, service, destination, bvlan, name, area, *_ = cells
    return {"isid": int(isid), "type": status, "mac": normalize_mac(mac),
            "port": _port(endpoint) if destination == "-" else None, "service_type": service,
            "backbone_mac": None if destination == "-" else normalize_mac(destination),
            "backbone_vlan": int(bvlan) if bvlan.isdecimal() else None,
            "tunnel": name if name != "-" else None, "area": area, "remote": destination != "-"}


def _multicast_fib_row(line, columns, *, normalize_mac):
    if not columns or len(line) <= columns[-1] or any(line[start - 1] != " " for start in columns):
        raise ValueError
    outgoing_start, incoming_start, area_start = columns
    destination, isid, bvlan, system, host = line[:outgoing_start].split()
    # Transit entries can leave the outgoing-interface column blank.
    outgoing = line[outgoing_start:incoming_start].strip()
    incoming, = line[incoming_start:area_start].split()
    area, *area_name = line[area_start:].split()
    return {"multicast_mac": normalize_mac(destination), "isid": int(isid), "backbone_vlan": int(bvlan),
            "system_id": normalize_mac(system), "neighbor": host, "egress": outgoing or None,
            "ingress": incoming, "area": area, "area_name": " ".join(area_name) or None}


def _isid_source_row(line, columns, *, normalize_mac):
    # SOURCE NAME can be blank (a local I-SID without an SPBM nickname). The header gives its
    # boundaries; the columns from VLAN on keep single-word values.
    if not columns or len(line) <= columns[1] or any(line[start - 1] != " " for start in columns):
        raise ValueError
    source_start, vlan_start = columns
    isid, = line[:source_start].split()
    nickname = line[source_start:vlan_start].strip()
    if " " in nickname:
        raise ValueError
    bvlan, system, kind, host, *_ = line[vlan_start:].split()
    return {"isid": int(isid), "nickname": nickname or None, "backbone_vlan": int(bvlan),
            "system_id": normalize_mac(system), "type": kind, "neighbor": host}


def _without_access(line, columns):
    """The row of ``show vlan advance`` without its L3 ACCESS cell, whose place the header gives."""
    start, end = columns
    if (len(line[:start].split()) != 6 or line[start - 1] != " " or len(line[start:end].split()) != 1
            or line[end - 1:end].strip()):
        raise ValueError
    return line[:start] + line[end:]


def mlt_bounds(member):
    """Validate a single MLT selector, including the abbreviated last port or subport."""
    if not isinstance(member, str):
        return None
    first, separator, last = member.partition("-")
    if not re.fullmatch(FABRIC_ENGINE_PORT, first):
        return None
    if not separator:
        return first, first
    if "/" not in last:
        last = first.rpartition("/")[0] + "/" + last
    if not re.fullmatch(FABRIC_ENGINE_PORT, last):
        return None
    if tuple(map(int, first.split("/"))) > tuple(map(int, last.split("/"))):
        return None
    return first, last


def mlt_covers(ranges, port):
    """Resolve validated intervals against a port actually seen on the switch."""
    from .triage_port_fabric_engine import _covers

    return isinstance(port, str) and re.fullmatch(FABRIC_ENGINE_PORT, port) is not None and _covers(ranges, port)


def _mlt_evidence(row):
    """History projects only members. Live local members are also evidence, remote ones are not."""
    return row.get("members"), row.get("local_members", [])


# OS -> how its aggregates name their member ports, read by registry.lag_members.
LAG_MEMBERS = {"fabric_engine": LagMembers(_mlt_evidence, mlt_bounds, mlt_covers)}

_MLT_EXPANSION_LIMIT = 256


def _mlt_members(value):
    ports = []
    for member in value.split(","):
        bounds = mlt_bounds(member)
        if bounds is None:
            raise ValueError
        first, last = bounds
        prefix, _, low = first.rpartition("/")
        end, _, high = last.rpartition("/")
        # MLT has no inventory of slot sizes or breakout widths. Keep such intervals for
        # matching against observed ports. Also bound expansion of large device replies.
        if prefix != end or len(ports) + int(high) - int(low) + 1 > _MLT_EXPANSION_LIMIT:
            ports.append(member)
        else:
            ports.extend(f"{prefix}/{number}" for number in range(int(low), int(high) + 1))
    return ports


def route_best(kind):
    """Best or equal-cost routes are usable unless the next hop is unresolved."""
    return ("B" in kind or "E" in kind) and "U" not in kind


def _row(query, line, vrf, *, normalize_mac, added=frozenset(), route_columns=False):
    cells = line.split()
    if query == "ports":
        port, index, *description, trap, locked, mtu, mac, admin, oper = cells
        if not _PORT.fullmatch(port) or not index.isdecimal() or trap not in {"true", "false"} or locked not in {"true", "false"}:
            raise ValueError
        return {"name": port, "ifindex": int(index), "description": " ".join(description),
                "admin_status": admin, "oper_status": oper, "mtu": int(mtu), "mac": normalize_mac(mac)}
    if query == "port_statistics":
        port, *values = cells
        columns = ("in_unicast", "out_unicast", "in_multicast", "out_multicast", "in_broadcast",
                   "out_broadcast", "in_lsm", "out_lsm")
        if not _PORT.fullmatch(port) or len(values) != len(columns):
            raise ValueError
        return {"port": port, **dict(zip(columns, map(int, values)))}
    if query == "port_state":
        port, admin, oper, *_ = cells
        if not _PORT.fullmatch(port) or admin not in {"up", "down"} or oper not in {"up", "down", "testing", "unknown"}:
            raise ValueError
        return {"name": port, "admin_status": admin, "oper_status": oper}
    if query == "port_errors":
        port, *values = cells
        names = ("alignment", "crc", "long_frames", "short_frames", "link_failures",
                 "carrier_sense", "carrier_errors", "sqe_test", "discards", "rate_limit_drops")
        if not _PORT.fullmatch(port) or len(values) != len(names) or not all(v.isdecimal() for v in values):
            raise ValueError
        return {"port": port, **dict(zip(names, map(int, values)))}
    if query == "port_vlan":
        port, tagging, discard_tag, discard_untag, pvid, vlans, *_ = cells
        if not _PORT.fullmatch(port) or tagging not in {"enable", "disable"}:
            raise ValueError
        return {"port": port, "pvid": int(pvid) or None, "tagging": tagging == "enable",
                "vlan_ids": [int(v) for v in vlans.split(",") if int(v)],
                "discard_tagged": discard_tag == "true", "discard_untagged": discard_untag == "true"}
    if query == "vlan_summary":
        match = re.fullmatch(_VLAN_ROW + (r"\s+\S+" if "ACCESS" in added else ""), line)
        if not match:
            raise ValueError
        vid, name, kind, mstp, protocol, _, _, vrf_id, origin = match.groups()
        return {"vlan_id": int(vid), "name": name, "type": kind, "backbone": kind == "spbm-bvlan",
                "mstp_instance": int(mstp), "protocol": protocol, "vrf_id": int(vrf_id), "origin": origin}
    if query == "vlan_members":
        return _vlan_members(line)
    if query in {"mac_table", "mac_table_remote", "isid_mac_table"}:
        return _forwarding(query, cells, normalize_mac=normalize_mac)
    if query == "arp":
        # 9.3.1 leaves the TUNNEL cell blank for an entry without a tunnel and prints no VLAN for a loopback.
        address, mac, vlan, endpoint, kind, ttl, tunnel = cells if len(cells) != 6 else (*cells, "-")
        return {"ip": str(ipaddress.IPv4Address(address)), "mac": normalize_mac(mac),
                "interface": _port(endpoint) if tunnel == "-" else None, "vlan_id": None if vlan == "-" else int(vlan),
                "vrf": vrf, "type": kind, "ttl_10s": int(ttl), "tunnel": None if tunnel == "-" else tunnel}
    if query == "ip_interfaces":
        name, address, mask, admin, oper, vlan, *rest = cells
        if "ACCESS" in added and len(rest) < 2:  # ACCESS and the name can be blank, BROUTER PORT and IPSEC STATE not
            raise ValueError
        network = ipaddress.IPv4Network("0.0.0.0/" + mask)
        return {"interface": name, "ip": str(ipaddress.IPv4Address(address)), "prefix_length": network.prefixlen,
                "admin_status": admin, "oper_status": oper,
                "vlan_id": None if vlan == "--" else int(vlan), "vrf": vrf}  # a loopback has no VLAN
    if query in {"route_table", "ipv6_routes"}:
        if query == "route_table":
            destination, mask, hop, next_vrf, cost, interface, protocol, *tail = cells
            network = ipaddress.IPv4Network(f"{destination}/{mask}", strict=False)
        else:
            destination, hop, next_vrf, interface, protocol, cost, *tail = cells
            network = ipaddress.IPv6Network(destination, strict=False)
        row = {"prefix": str(network), "next_hop": hop, "interface": interface, "protocol": protocol,
               "cost": int(cost), "vrf": vrf, "next_hop_context": None if next_vrf == "-" else next_vrf}
        if row["cost"] >= 0:
            row["metric"] = row["cost"]
        if route_columns and len(tail) in (2, 3) and tail[0].isdecimal():
            if re.fullmatch(r"[IDABEUNFVSR]+", tail[1]):
                row["best"] = route_best(tail[1])
            if len(tail) == 3 and tail[2].isdecimal():
                row["preference"] = int(tail[2])
        return row
    if query == "bgp_summary":
        neighbor, remote_as, state, *_ = cells
        return {"neighbor": str(ipaddress.IPv4Address(neighbor)), "remote_as": int(remote_as),
                "state": state, "vrf": vrf}
    if query in {"ospf_neighbors", "ospfv3_neighbors"}:
        if query == "ospf_neighbors":
            interface, router_id, address, _, state, *_ = cells
        else:
            interface, router_id, address, state, *_ = cells
        return {"neighbor_id": str(ipaddress.IPv4Address(router_id)), "address": str(ipaddress.ip_address(address)),
                "interface": _port(interface) or interface, "state": state, "vrf": vrf}
    if query == "vrfs":
        name, vrf_id, vlan_count, arp_count, *_ = cells
        # 9.3.1.0 and 9.3.3.0 print 15 cells when the LOCAL BREAKOUT column is blank, 9.4.1.0 adds SEGMENTED.
        if len(cells) not in ((16,) if "SEGMENTED" in added else (15, 16)) or not _TOKEN.fullmatch(name):
            raise ValueError
        return {"name": name, "vrf_id": int(vrf_id), "vlan_count": int(vlan_count), "arp_count": int(arp_count)}
    if query == "isis_neighbors":
        interface, level, state, uptime, priority, hold, system, host, status, area, *_ = cells
        return {"interface": _port(interface) or interface, "level": int(level), "state": state,
                "uptime": uptime, "priority": int(priority), "holdtime": int(hold),
                "system_id": normalize_mac(system), "neighbor": host, "status": status, "area": area}
    if query == "isis_spbm_fib":
        destination, bvlan, system, host, outgoing, cost, area, *_ = cells
        return {"backbone_mac": normalize_mac(destination), "backbone_vlan": int(bvlan),
                "system_id": normalize_mac(system), "neighbor": host, "egress": outgoing, "cost": int(cost), "area": area}
    if query == "isid":
        isid, kind, vlan, ports, mlts, origin, *_ = cells
        name = re.split(r"\s{2,}", line.rstrip())[-1]
        return {"isid": int(isid), "type": kind, "vlan_id": int(vlan) if vlan.isdecimal() else None,
                "port_members": ports, "mlt_members": mlts, "origin": origin, "name": name}
    if query == "lag":
        mlt, ifindex, name, kind, admin, state, *tail = cells
        if kind.lower() not in {"trunk", "access", "normal", "nni"} or not tail:
            raise ValueError
        # Padding can shrink to a single space. A blank member column leaves the origin here.
        origins = {"CONFIG", "AUTO-SENSE"}
        ports = []
        if tail[0] not in origins:
            ports = _mlt_members(tail.pop(0))
            if not tail:
                raise ValueError
        # A split selector must not be mistaken for a port followed by an origin or VLAN IDs.
        vlans = tail[1:] if tail[0] in origins else tail
        if any(not re.fullmatch(r"[0-9][0-9,\-]*", value) for value in vlans):
            raise ValueError
        return {"name": name, "mlt_id": int(mlt), "ifindex": int(ifindex), "port_type": kind,
                "admin_status": admin, "status": state, "members": ports}
    if query == "lacp_actor":
        port, key, selected, attached, aggregate, *state = cells
        if not _PORT.fullmatch(port):
            raise ValueError
        return {"port": port, "key": int(key), "selected_aggregate": int(selected),
                "attached_aggregate": int(attached), "aggregating": aggregate == "true", "state": state}
    if query == "lacp_partner":
        port, priority, system, key, partner_port, port_priority, *state = cells
        if not _PORT.fullmatch(port):
            raise ValueError
        return {"port": port, "system_priority": int(priority), "system_id": normalize_mac(system),
                "key": int(key), "partner_port": int(partner_port, 16), "port_priority": int(port_priority),
                "state": state}
    if query in {"optics_temperature", "optics_voltage"}:
        port, low_alarm, low_warning, value, high_warning, high_alarm, status = cells
        if not _PORT.fullmatch(port) or not all(re.fullmatch(r"-?\d{1,8}(?:\.\d{1,8})?", number)
                                                 for number in (low_alarm, low_warning, value, high_warning, high_alarm)):
            raise ValueError
        return {"port": port, "temperature_c" if query == "optics_temperature" else "voltage_v": float(value),
                "low_alarm": float(low_alarm), "low_warning": float(low_warning),
                "high_warning": float(high_warning), "high_alarm": float(high_alarm), "status": status}
    if query == "vist":
        peer, vlan, enabled, state = cells
        if enabled.casefold() not in {"true", "false", "enable", "disable", "enabled", "disabled"}:
            raise ValueError
        return {"peer_ip": str(ipaddress.ip_address(peer)), "vlan_id": int(vlan),
                "enabled": enabled.casefold() in {"true", "enable", "enabled"}, "status": state}
    if query == "vist_statistics":
        label, count = line.rsplit(":", 1)
        if not re.fullmatch(r"[A-Za-z][A-Za-z0-9 /()-]{1,63}", label.strip()):
            raise ValueError
        return {"counter": label.strip(), "value": int(count)}
    if query == "isid_vlan":
        vlan, *rest = cells
        if rest:
            isid, *names = rest
            return {"vlan_id": int(vlan), "isid": int(isid), "names": names}
        # A VLAN row with no I-SID is still evidence that the VLAN exists.
        return {"vlan_id": int(vlan), "isid": None}
    if query == "vlan_advanced":
        vlan, name, ifindex, age, mac, pid, *encap = cells
        return {"vlan_id": int(vlan), "name": name, "ifindex": int(ifindex), "aging_seconds": int(age),
                "mac": normalize_mac(mac), "pid": pid, "encapsulation": encap}
    if query == "bgp_networks":
        if cells[1:2] == ["mask"]:
            ip, _, mask, metric_label, metric = cells
            if metric_label != "metric" or not metric.isdecimal():
                raise ValueError
        else:
            ip, mask, *_ = cells
        return {"prefix": str(ipaddress.IPv4Network(f"{ip}/{mask}", strict=False)), "vrf": vrf}
    if query == "port_autosense":
        port, enabled, state, isid, interval, no_nni = cells
        if not _PORT.fullmatch(port) or enabled not in {"Enable", "Disable"}:
            raise ValueError
        return {"port": port, "enabled": enabled == "Enable", "state": state, "data_isid": int(isid) if isid.isdecimal() else None,
                "wait_interval": int(interval), "no_nni": no_nni == "Enable"}
    if query == "lacp_statistics":
        port, tx, rx, tx_marker, rx_marker, tx_response, rx_response, unknown, illegal = cells
        if not _PORT.fullmatch(port):
            raise ValueError
        return {"port": port, "tx_lacpdu": int(tx), "rx_lacpdu": int(rx), "tx_marker": int(tx_marker),
                "rx_marker": int(rx_marker), "tx_marker_response": int(tx_response),
                "rx_marker_response": int(rx_response), "rx_unknown": int(unknown), "rx_illegal": int(illegal)}
    if query == "poe_port":
        port, admin, status, classification, watts, priority, *_ = cells
        if not _PORT.fullmatch(port):
            raise ValueError
        return {"port": port, "admin_status": admin, "status": status, "classification": classification,
                "limit_watts": float(watts), "priority": priority}
    if query == "optics_basic":
        parts = re.split(r"\s{2,}", line)
        if len(parts) < 5 or not _PORT.fullmatch(parts[0]):
            raise ValueError
        port, kind, ddm, vendor, part, *_ = parts
        return {"port": port, "module_type": kind, "ddm": ddm, "vendor": vendor, "part_number": part}
    raise ValueError


def _lag_detail(line, records, section, member_columns):
    cells = line.split()
    row = records[int(cells[0])]
    if section == "lacp":
        _, index, *ports, admin, oper = cells
        if int(index) != row["ifindex"] or not ports:
            raise ValueError
        row.update(lacp_admin=admin, lacp_oper=oper)
    elif section == "distribution":
        _, name, where, *ports, plane = cells
        if where == "LOC" and ports[:2] == ["&", "REM"]:
            where, ports = "LOC & REM", ports[2:]
        if name != row["name"] or where.upper() not in {"LOCAL", "REMOTE", "LOC & REM"}:
            raise ValueError
        row.update(created_on=where, datapath=plane)
        # A pair remains unambiguous in captures with collapsed columns.
        if len(ports) == 2:
            row.update(local_members=_mlt_members(ports[0]), remote_members=_mlt_members(ports[1]))
        elif len(ports) == 1 and len(member_columns) == 3:
            local, remote, datapath = member_columns
            value = ports[0]
            local_value = line[local:remote].strip()
            remote_value = line[remote:datapath].strip()
            if line[datapath:].strip() != plane:
                raise ValueError
            if (local_value, remote_value) == (value, ""):
                row["local_members"] = _mlt_members(value)
            elif (local_value, remote_value) == ("", value):
                row["remote_members"] = _mlt_members(value)
            else:
                raise ValueError
        elif ports:
            raise ValueError
    else:
        _, index, dot1q, lossless, pvlan, pvlan_type, vid_type, flex = cells
        if int(index) != row["ifindex"]:
            raise ValueError
        row.update(dot1q=dot1q, lossless=lossless, pvlan=pvlan, pvlan_type=pvlan_type,
                   vid_type=vid_type, flex_uni=flex)


# The switch prints the identifier type in a padded column before the value. The atomic group keeps a type of two words
# whole when its value is missing.
_LLDP_IDENTIFIER = re.compile(
    r"((?>MAC Address|Network Address|Interface Name|Interface Alias|Local Assigned|Port Component|Chassis Component"
    r"|Agent Circuit Id|\S*))\s*(.*)", re.I)


def _lldp_line(line, current):
    start = re.fullmatch(r"Port: (" + _PORT.pattern + r")\s+Index\s*:\s*\d+", line)
    if start:
        return {"local_port": start[1]}
    if current is None or not (field := re.fullmatch(r"(\S+(?: Address)?)\s*:\s*(.*)", line)):
        raise ValueError
    name, value = field.groups()
    if name == "PortId":
        subtype, port = _LLDP_IDENTIFIER.fullmatch(value).groups()
        if not port:
            raise ValueError
        current.update(neighbor_port=port, neighbor_port_subtype=subtype)
    elif name == "SysName":
        current["neighbor"] = value
    elif name == "ChassisId":
        current["chassis_id"] = _LLDP_IDENTIFIER.fullmatch(value)[2]
    elif name == "Address" and value:
        current["management_ip"] = str(ipaddress.ip_address(value))
    elif name == "SysCap":
        current["capabilities"] = value
    elif name not in {"Protocol", "PortDescr", "SysDescr", "IPv6 Address"}:
        raise ValueError
    return None


# The unqualified Ethernet command includes the inventory and the detail tables below.
# The header selects each row format. The "|" separates header lines in this
# catalogue. The CLI may place blank lines or rulers between them at page breaks.
_LACP_SYSTEM_HEADER = "INDEX SYS SYS KEY PORT PORT STATE|PRIO ID PRIO"
_PORT_LAYOUTS = {
    "Port Interface": {
        "PORT LINK PORT PHYSICAL STATUS|NUM INDEX DESCRIPTION TRAP LOCK MTU ADDRESS ADMIN OPERATE": "ports",
        "PORT PKT-RX PKT-RX INCOMING SLPP PDU|NUM THRESHOLD VLAN ID ORIGINATOR": None,
        "PORT PKT-RX TIME LEFT TO CLEAR|NUM COUNT RX COUNT(IN SECONDS)": None,
    },
    "Port Name": {
        "PORT OPERATE OPERATE OPERATE|NUM NAME DESCRIPTION STATUS DUPLEX SPEED VLAN": "name",
    },
    "Port Config": {
        "PORT DIFF-SERV QOS MLT VENDOR|NUM TYPE EN TYPE LVL ID NAME": "config",
        "PORT ADMIN OPERATE AUTO ACCESS-SERV RMON FLEX-UNI ADMIN FEC-APPLICABLE OPERATE NODE ALIAS"
        "|NUM ROUTING ROUTING RECOVER EN FEC FEC STATE": "config_extended",
    },
    "Port Config L1": {
        "PORT AUTO OPERATE CUSTOM AUTO NEGOTIATION CANA ADMIN OPERATE ADMIN OPERATE"
        "|NUM NEG. AUTO-NEG ADVERTISEMENTS ORIGIN DPLX SPD DPLX SPD TX-FLW-CTRL TX-FLW-CTRL": "l1",
    },
    "Port Auto-sense": {
        "PORT AUTO-SENSE AUTO-SENSE AUTO-SENSE AUTO-SENSE AUTO-SENSE"
        "|NUM STATUS STATE PORT-DATA-ISID PORT-WAIT-INTERVAL NO-NNI": "port_autosense",
    },
    "Port State": {"PORT NUM ADMINSTATUS PORTSTATE REASON DATE FA/Flex UNI": "port_state"},
    "Port Arp": {"PORT_NUM DOPROXY DORESP": "arp_flags"},
    "Port Dhcp": {"PORT VRF MAX MIN ALWAYS CIRCUIT REMOTE TRUST|NUM NAME ENABLE HOP SEC MODE BCAST ID ID CIRC": None},
    "Port High-Secure": {"PORT NUM HIGH_SECURE": "high_secure"},
    "Port Fdb": {"VLAN MAC SMLT|ID STATUS ADDRESS INTERFACE REMOTE": "fdb"},
    "Brouter Port Ip": {
        "PORT VRF IP_ADDRESS NET_MASK ADMIN OPER ADVERTISE DIRECT RPC RPCMODE|NUM NAME STATUS STATE WHEN_DOWN BCAST": None,
        "PORT VRF BROADCAST REASM|NUM NAME MAXSIZE": None,
    },
    "Port Ipv6 Interface": {
        "IFINDX VRF BROUTER PHYSICAL ADMIN OPER TYPE MTU HOP REACHABLE RETRANSMIT MCAST IPSEC RPC RPCMODE"
        "|INDX NAME ADDRESS STATE STATE LMT TIME TIME STATUS": None,
    },
    "Port Ipv6 Address": {"IPV6 ADDRESS BROUTER TYPE ORIGIN STATUS": None},
    "Port Ipv6 Nd": {
        "IFID VRF BTR RTR-ADV MAX-INT MIN-INT LIFETIME MANAG OTHER DAD-NS MTU HOP REACHABLE RETRANSMIT"
        "|NAME FLAG CONF LIMIT TIME TIME": None,
    },
    "Port Ipv6 Nd Prefix": {"INTF VRF IPV6 BTR VALID PREF EUI|INDEX NAME ADDRESS/PREFIX LIFE LIFE": None},
    "Port Ipv6 MLD": {"BROUTER Q-INT VR QUERIER Q-M-R ROBUST L-M-Q": None},
    "Port Ospf": {"PORT HELLO RTRDEAD OSPF|NUM ENABLE INTVAL INTVAL PRIORITY METRIC AUTHTYPE AUTHKEY AREA_ID": "ospf"},
    "Port Ospfv3 Interface": {"IFINDX(BTR) AREAID ADM IFSTATE METRIC PRI DR/BDR IFTYPE": None},
    "Port Rip": {"PORT DEFAULT DEFAULT TRIGGERED AUTOAGG|NUM ENABLE SUPPLY LISTEN UPDATE ENABLE SUPPLY LISTEN POISON": "rip"},
    "Port Rip - Extn": {"PORT ADVERTISE HOLD TIME MANUAL|NUM WHEN-DOWN COST DOWN OUT TRIGGER": "rip_timers"},
    "Port Rip - In Policy": {"PORT IN-POLICY": "policy"},
    "Port Rip - Out Policy": {"PORT OUT-POLICY": "policy"},
    "Port Ripng Interface": {"IFINDX COST POISON SEND OPER|STATUS DEFAULT STATUS": None},
    "Port Vrrp": {"PORT VRF VRRP IP VIRTUAL VERSION|NUM NAME ID ADDRESS MAC ADDRESS": None},
    "Port Vrrp Extended": {
        "PORT VRRP VRF MASTER ADVERTISE CRITICAL VERSION|NUM ID NAME STATE CONTROL PRIORITY IPADDR INTERVAL IPADDR": None,
        "PORT VRRP VRF HOLDDWN ACTION CRITICAL BACKUP BACKUP FAST ADV FAST ADV VERSION"
        "|NUM ID NAME TIME IP MASTER MASTER INTERVAL ENABLE|ENABLE STATE": None,
        "PORT VRRP VRF MASTER ADV PREEMPT PSEUDO-HEADER VERSION|NUM ID NAME INTERVAL(ms) MODE CHECKSUM": None,
    },
    "Port Vlans": {
        "PORT DISCARD DISCARD DEFAULT VLAN PORT UNTAG DYNAMIC UNTAG FA/"
        "|NUM TAGGING TAGFRAM UNTAGFRAM VLANID IDS TYPE DEFVLAN VLANS VLANS Flex UNI": "port_vlan",
    },
    "Port VRF Association": {"PORT VRF VRF|NUM COUNT LIST": "vrf"},
    "Port Ip Igmp": {
        "PORT QUERY QUERY ROBUST VERSION LAST PROXY SNOOP SNOOP SSM UPnP FAST"
        "|NUM INTVL MAX MEMB SNOOP ENABLE ORIGIN SNOOP FILTER LEAVE|RESP QUERY ENABLE ENABLE ENABLE ENABLE": "igmp",
        "PORT DYNAMIC COMPATIBILITY EXPLICIT UPnP|NUM DOWNGRADE MODE HOST FILTER|VERSION TRACKING ADDRESS": "igmp_filter",
    },
    "Port limit-fdb-learning": {"PORT FDB MAXMAC MINMAC PORT CURMAC MAC|NUM PROTECT COUNT COUNT DOWN COUNT LEARN": "fdb_limit"},
    "Port Loop-Detect": {"PORT VLAN MAC LOOP DETECT SMLT REMOTE|ACTION": None},
    "Port Ip Pim": {"PORT-NUM PIM-ENABLE MODE HELLOINT JPINT CBSRPREF INTF TYPE": None},
    "Actor Admin": {_LACP_SYSTEM_HEADER: "lacp_partner"},
    "Actor Oper": {"INDEX KEY SELECTED ATTACHED AGGR STATE|AGGR ID AGGR ID": "lacp_actor"},
    "Partner Admin": {_LACP_SYSTEM_HEADER: "lacp_partner"},
    "Partner Operational": {_LACP_SYSTEM_HEADER: "lacp_partner"},
    "LACP Extension": {
        "INDEX ADMIN OPER FAST SLOW AGGRWAIT TIMEOUT FAST SLOW AGGRWAIT TIMEOUT"
        "|ENABLED ENABLED TIME TIME TIME SCALE TIME TIME TIME SCALE|ADMIN ADMIN ADMIN ADMIN OPER OPER OPER OPER": "lacp_timers",
    },
    "Port Mroute-Limit": {"PORT MROUTE STR MROUTE STR ENABLE|LIMIT LIMIT TMR": "mroute_limit"},
    "Port Private Vlans": {"PORT VID|NUM TAGGING ORIGIN PVLAN PVLAN TYPE TYPE VID": None},
}
_PORT_HEADERS = {
    section: {lines[0]: (tuple(lines[1:]), kind)
              for header, kind in layout.items() for lines in [header.split("|")]}
    for section, layout in _PORT_LAYOUTS.items()
}
_PORT_NOTES = {
    "Port Fdb": {"c: customer vid u: untagged-traffic"},
    "Port Ipv6 Address": {"0 out of 0 Total Num of Interface Entries displayed.",
                          "0 out of 0 Total Num of Address Entries displayed."},
    "Port Ipv6 Nd": {"Note: (s) = Set, (d) = Default, (i) = inherit.",
                     "0 out of 0 Total Num of Ipv6 ND Entries displayed."},
    "Port Ipv6 Nd Prefix": {"0 out of 0 Total Num of Ipv6 ND prefix Entries displayed."},
    "Port Ipv6 MLD": {"Legend: Q-INT: query-interval VR: version", "Q-M-R: query-max-resp ROBUST: robustval",
                      "L-M-Q: last-memb-query-int", "0 out of 0 Total Num of Ipv6 MLD Entries displayed."},
    "Port Ospfv3 Interface": {"0 out of 0 Total Num of Ospf Interface Entries displayed."},
    "Port Vlans": {"DYNAMIC VLAN Legend:", "P=Protocol enabled."},
    "Port Private Vlans": {"All 0 out of 0 Total Num displayed"},
}
_BOOL = r"(?:true|false)"
_ENABLE = r"(?:enable|disable)"
_PORT_DETAIL_ROWS = {
    kind: re.compile(pattern, re.I)
    for kind, pattern in {
        "name": r".+ (?:up|down|testing|unknown) (?:half|full) \d+ \S+",
        "config": rf"\S+ {_BOOL} \S+ \d+ \d+(?: .+)?",
        "config_extended": rf"(?:{_ENABLE} ){{3}}{_BOOL}(?: \S+){{6,7}}",
        "l1": rf"{_BOOL} {_BOOL} .+ {_ENABLE} {_ENABLE}",
        "arp_flags": rf"{_BOOL} {_BOOL}",
        "high_secure": _BOOL,
        "ospf": rf"{_BOOL}(?: \d+){{4}} \S+(?: \S+)? (?:\d{{1,3}}\.){{3}}\d{{1,3}}",
        "rip": rf"{_BOOL}(?: {_BOOL}){{7}}",
        "rip_timers": rf"{_ENABLE} \d+ \d+ \d+ \S+",
        "policy": r".+",
        "vrf": r"\d+(?: .+)?",
        "igmp": rf"\d+(?: \d+){{4}} {_BOOL} {_BOOL} \S+ {_BOOL} {_BOOL} {_BOOL}",
        "igmp_filter": rf"{_ENABLE} {_ENABLE} {_ENABLE} (?:\d{{1,3}}\.){{3}}\d{{1,3}}/\d+",
        "fdb_limit": rf"\S+ \d+ \d+ \S+ \d+ {_BOOL}",
        "lacp_timers": rf"{_BOOL} {_BOOL}(?: \d+){{8}}",
        "mroute_limit": rf"\d+ \d+ {_BOOL}",
    }.items()
}


def _parse_ports(text, vrf, *, normalize_mac):
    """Check all measured sections while projecting records from the inventory table."""
    records, unknown, ports = [], [], set()
    section, kind, expected = None, None, ()
    inventory_seen = header_seen = False
    fdb_rows, fdb_closed = 0, False
    for number, line in enumerate(text.splitlines(), 1):
        value = " ".join(line.split())
        if not value or _SEPARATOR.fullmatch(value) or EXECUTION_TIMESTAMP.fullmatch(value):
            continue
        if value in _PORT_HEADERS:
            if section is not None and (expected or not header_seen or (kind == "fdb" and not fdb_closed)):
                unknown.append({"line": number})
            section, kind, expected, header_seen = value, None, (), False
            fdb_rows, fdb_closed = 0, False
            continue
        if expected and value == expected[0]:
            expected = expected[1:]
            inventory_seen |= not expected and kind == "ports"
            continue
        if not expected and (header := _PORT_HEADERS.get(section, {}).get(value)):
            expected, kind = header
            header_seen = True
            continue
        try:
            if expected or not header_seen:
                raise ValueError
            if value in _PORT_NOTES.get(section, ()):
                continue
            if kind == "ports":
                row = _row(kind, value, vrf, normalize_mac=normalize_mac)
                ports.add(row["name"])
                records.append(row)
            elif kind == "fdb":
                if count := MAC_DISPLAY_COUNT.fullmatch(value):
                    if fdb_closed:
                        raise ValueError
                    fdb_closed = True
                    if int(count[1]) != fdb_rows or fdb_rows > int(count[2]):
                        raise ValueError
                    continue
                vlan, status, mac, endpoint, remote = value.split()
                if (fdb_closed or not vlan.isdecimal() or not _TOKEN.fullmatch(status)
                        or _port(endpoint) not in ports or remote not in _SMLT_REMOTE):
                    raise ValueError
                normalize_mac(mac)
                fdb_rows += 1
            else:
                port, detail = value.split(" ", 1)
                if port not in ports:
                    raise ValueError
                if kind in _PORT_DETAIL_ROWS:
                    if not _PORT_DETAIL_ROWS[kind].fullmatch(detail):
                        raise ValueError
                elif kind is not None:
                    _row(kind, value, vrf, normalize_mac=normalize_mac)
                else:
                    # These sections had headings but no rows in the measured replies.
                    raise ValueError
        except (ValueError, KeyError, IndexError):
            unknown.append({"line": number})
    complete = (inventory_seen and header_seen and not expected and not unknown and "\ufffd" not in text
                and (kind != "fdb" or fdb_closed))
    return records, unknown, {"complete": complete, "parsed_records": len(records),
                              "unparsed_lines": len(unknown), "scope_verified": True, "reported_counts": []}


def parse(query, text, parameters, *, normalize_mac):
    """Return records and coverage. Only recognized framing proves an empty table."""
    base = query.removesuffix("_vrf")
    if base == "ports":
        return _parse_ports(text, parameters.get("vrf", "GlobalRouter"), normalize_mac=normalize_mac)
    if base in {"lldp_neighbors_port", "lacp_actor_port", "lacp_partner_port"}:
        base = base.removesuffix("_port")
    if base in {"mac_table_backbone", "mac_table_backbone_vlan"}:
        base = "mac_table"
    elif base == "isid_elan":
        base = "isid"
    if base not in _HEADINGS:
        return None
    headings = tuple(re.compile(pattern, re.I) for pattern in _HEADINGS[base])
    fib_total = _FIB_TOTALS.get(base)
    footers = (MAC_DISPLAY_COUNT,) if base == "mac_table" else _FOOTERS
    records, unknown, counts, scopes = [], [], [], set()
    seen = False
    has_home_total = False
    current = None
    lag_section = "information"
    lag_by_id = {}
    member_columns = ()
    multicast_columns = ()
    isid_columns = ()
    access_columns = ()
    route_columns = False
    added = frozenset()
    fdb_extension = False
    bgp_network_section = False
    vist_session_section = False
    requested_vlan = parameters.get("vlan_id") if base == "mac_table" else None
    vrf = parameters.get("vrf", "GlobalRouter")
    for number, line in enumerate(text.splitlines(), 1):
        value = line.strip()
        if not value or _SEPARATOR.fullmatch(value) or EXECUTION_TIMESTAMP.fullmatch(value):
            continue
        if scope := _SCOPE.fullmatch(value):
            scopes.add(scope[1].casefold())
            route_columns = False
            seen = True
            continue
        if base in {"isid_config", "isid_discovery"} and (header := _ISID_SOURCE_HEADER.fullmatch(line)):
            isid_columns = (header.start("source"), header.start("vlan"))
            seen = True
            continue
        if base == "isis_spbm_multicast_fib" and (header := _MULTICAST_FIB_HEADER.fullmatch(line)):
            multicast_columns = tuple(header.start(field) for field in ("outgoing", "incoming", "area"))
            seen = True
            continue
        if any(heading.fullmatch(value) for heading in headings):
            seen = True
            if base in _ROUTE_COLUMNS and value.upper().startswith(("DST ", "DESTINATION ")):
                route_columns = " ".join(value.split()).upper() == _ROUTE_COLUMNS[base].upper()
            added |= _ADDED_COLUMNS.intersection(value.split())
            if base == "vrfs" and value[0].isdecimal() and len(value.split()) != (12 if "ALLOCATED" in added else 11):
                unknown.append({"line": number})
            if base == "vlan_advanced" and (header := _ACCESS_HEADER.fullmatch(line)):
                access_columns = (header.start("access"), header.start("encap"))
            if base == "bgp_summary" and (section := _BGP_SECTION.fullmatch(value)):
                bgp_network_section = section[1].casefold() == "network"
            if base == "vist" and re.fullmatch(r"DIALECT +IST STATE +SLAVE", value, re.I):
                vist_session_section = True
            if base == "lag":
                if value.startswith("DESIGNATED"):
                    lag_section = "lacp"
                elif value == "WHICH PORTS":
                    lag_section = "distribution"
                elif value.startswith("MLTID NAME") and lag_section == "distribution":
                    member_columns = tuple(match.start() for match in re.finditer(r"PORT MEMBERS|IN DATA PATH", line))
                elif value.startswith("ENCAP"):
                    lag_section = "encapsulation"
            continue
        if fib_total and (footer := fib_total.fullmatch(value)):
            has_home_total |= (footer[1] or "").casefold() != "remote"
            counts.append(int(footer[2]))
            seen = True
            continue
        if any(footer := pattern.fullmatch(value) for pattern in footers):
            counts.append(int(footer[1]))
            seen = True
            continue
        if base == "mac_table" and value == "Vlan Fdb Extn":
            fdb_extension = True
            continue
        if fdb_extension:
            if re.fullmatch(r"VLAN ID +AGING-TIME\(Seconds\)", value):
                continue
            if (aging := _FDB_AGING_ROW.fullmatch(value)) and (requested_vlan is None or aging[1] == requested_vlan):
                continue
            unknown.append({"line": number})
            continue
        try:
            if not seen:
                raise ValueError
            if bgp_network_section:
                _row("bgp_networks", value, vrf, normalize_mac=normalize_mac)
                continue
            if vist_session_section:
                negotiated = _VIST_SESSION.fullmatch(value)
                if negotiated is None or len(records) != 1 or "ist_state" in records[0]:
                    raise ValueError
                dialect, state, role = negotiated.groups()
                records[0].update(negotiated_dialect=dialect, ist_state=state, peer_role=role)
                continue
            if base == "lag" and lag_section != "information":
                _lag_detail(line, lag_by_id, lag_section, member_columns)
                continue
            if base == "lldp_neighbors":
                row = _lldp_line(value, current)
            elif base == "isis_spbm_multicast_fib":
                row = _multicast_fib_row(line, multicast_columns, normalize_mac=normalize_mac)
            elif base in {"isid_config", "isid_discovery"}:
                row = _isid_source_row(line, isid_columns, normalize_mac=normalize_mac)
            else:
                cells = _without_access(line, access_columns) if access_columns else value
                row = _row(base, cells, vrf, normalize_mac=normalize_mac, added=added, route_columns=route_columns)
            if row is not None:
                if requested_vlan is not None and str(row["vlan_id"]) != requested_vlan:
                    raise ValueError
                records.append(row)
                current = row
                if base == "lag":
                    lag_by_id[row["mlt_id"]] = row
        except (ValueError, KeyError, IndexError):
            unknown.append({"line": number})
    if base == "lldp_neighbors":
        for row in records:
            if not row.get("neighbor") and row.get("chassis_id"):
                row["neighbor"] = row["chassis_id"]
    count_mismatch = (any(count != len(records) for count in counts) if base == "lag"
                      else bool(counts) and sum(counts) != len(records))
    missing = not seen or "\ufffd" in text or count_mismatch
    if base == "lldp_neighbors":
        missing |= not counts
        missing |= any(not row.get("neighbor_port") or not row.get("neighbor") for row in records)
    if vist_session_section:
        missing |= any("ist_state" not in row for row in records)
    scoped = base in {"arp", "ip_interfaces", "ipv6_interfaces", "route_table", "ipv6_routes",
                      "bgp_summary", "ospf_neighbors", "ospfv3_neighbors"}
    missing |= scoped and not counts
    missing |= fib_total is not None and not has_home_total
    missing |= base == "mac_table" and len(counts) != 1
    mismatch = scoped and scopes != {vrf.casefold()}
    complete = not (missing or mismatch or unknown)
    return ([] if mismatch else records), unknown, {"complete": complete, "parsed_records": len(records),
                              "unparsed_lines": len(unknown), "scope_verified": not mismatch,
                              "reported_counts": counts}
