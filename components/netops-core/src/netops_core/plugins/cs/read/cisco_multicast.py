"""IPv4 EIGRP, IGMP and multicast route tables reported by Cisco CLI."""
from __future__ import annotations

import ipaddress
import re

from netops_core.read.tables import vlan

from .ios_ports import current_tables


_EIGRP_PREFIX = r'(?:IP-EIGRP|EIGRP-IPv4)(?: VR\((?P<instance>[^)]+)\))?(?: VRF\((?P<leading_vrf>[^)]+)\))?'
_EIGRP_VRF = r'(?: VRF\((?P<vrf>[^)]+)\)| (?:VRF\s+|Routing Table:\s*)(?P<legacy_vrf>\S+))?'


def eigrp_neighbors(table, text):
    t = current_tables()

    process = instance = vrf = None
    header = False
    heading = False

    def handle(raw, value):
        nonlocal process, instance, vrf, header, heading
        match = re.fullmatch(_EIGRP_PREFIX + r'(?: Address-Family)? Neighbors for '
                             r'(?:AS\((?P<asn>\d+)\)|process (?P<process>\S+))' + _EIGRP_VRF, value, re.I)
        if match:
            process = match['asn'] or match['process']
            instance = match['instance']
            vrf = match['vrf'] or match['legacy_vrf'] or match['leading_vrf']
            heading, header = True, False
            return []
        if re.fullmatch(r'H\s+Address\s+Interface\s+Hold\s+Uptime\s+SRTT\s+RTO\s+Q\s+Seq(?:\s+(?:Type|Num))?', value):
            header = True
            return []
        if header and re.fullmatch(r'\(sec\)\s+\(ms\)\s+(?:\(ms\)\s+)?Cnt\s+Num', value):
            return []
        match = re.fullmatch(r'(\d+)\s+(\S+)\s+(\S+)\s+(\d+)\s+(\S+)\s+(\d+)\s+(\d+)\s+(\d+)\s+(\d+)', value)
        if match and header:
            return t.record(table, process=process, instance=instance, vrf=vrf, neighbor=str(ipaddress.IPv4Address(match[2])),
                            interface=t.port(match[3]), hold_seconds=int(match[4]), uptime=match[5],
                            srtt_ms=int(match[6]), rto_ms=int(match[7]), queue=int(match[8]), sequence=int(match[9]))
        return None

    rows, unknown = t.scan(text, handle)
    if not (header or heading):
        unknown.append({'line': 1, 'text': 'EIGRP neighbor table header is missing'})
    return rows, unknown


def eigrp_topology(table, text):
    t = current_tables()

    process = instance = vrf = None
    current = None
    header = False

    def handle(raw, value):
        nonlocal process, instance, vrf, current, header
        match = re.fullmatch(_EIGRP_PREFIX + r'(?: Address-Family)? Topology (?:Table|Entries) for '
                             r'AS\((?P<asn>\d+)\)(?:/ID\([^)]+\))?' + _EIGRP_VRF, value, re.I)
        if match:
            process, instance = match['asn'], match['instance']
            vrf = match['vrf'] or match['legacy_vrf'] or match['leading_vrf']
            current, header = None, True
            return []
        if header and re.fullmatch(r'Codes: P - Passive,.*|r - reply Status, s - sia Status', value):
            return []
        match = re.fullmatch(r'([PAUQRrs])\s+(\S+/\d+)\s*,\s*(\d+) successors?, FD is (\d+|Infinity|Inaccessible)(?:,.*)?', value, re.I)
        if match and header:
            current = None
            current = t.record(table, process=process, instance=instance, vrf=vrf,
                               prefix=str(ipaddress.IPv4Network(match[2], strict=False)),
                               state={'P': 'passive', 'A': 'active'}.get(match[1], match[1]),
                               successors=int(match[3]), feasible_distance=int(match[4]) if match[4].isdecimal() else match[4],
                               paths=[])
            return current
        match = re.fullmatch(r'via (Connected|Summary|Redistributed|\d+\.\d+\.\d+\.\d+)'
                             r'(?: \((\d+|Infinity)/(\d+|Infinity)\))?(?:, (\S+?))?(?:, \[LFA\])?', value)
        if match and current is not None:
            peer, distance, reported, interface = match.groups()
            current['paths'].append({'via': str(ipaddress.IPv4Address(peer)) if peer[0].isdigit() else peer.lower(),
                                     'interface': t.port(interface) if interface else None,
                                     'distance': int(distance) if distance and distance.isdecimal() else distance,
                                     'reported_distance': int(reported) if reported and reported.isdecimal() else reported})
            return []
        return None

    rows, unknown = t.scan(text, handle)
    if not header or any(row['successors'] > len(row['paths']) for row in rows):
        unknown.append({'line': 1, 'text': 'EIGRP topology header or successor paths are missing'})
    return rows, unknown


def multicast_routes(table, text):
    t = current_tables()

    vrf = current = None
    header = False
    expected = []
    outgoing = None

    def handle(raw, value):
        nonlocal vrf, current, header, outgoing
        match = re.fullmatch(r'IP Multicast Routing Table(?: for VRF "([^"]+)")?', value)
        if match:
            vrf, current, outgoing, header = match[1], None, None, True
            return []
        if value == 'IP Multicast Forwarding is not enabled.' and current is None:
            # IOS and IOS XE print this before an empty table when multicast routing is off (measured).
            return []
        if header and re.fullmatch(r'(?:Flags:|Outgoing interface flags:|Timers:|Interface state:|'
                                   r'[A-Za-z#*] - ).+', value):
            return []
        match = re.fullmatch(r'\((\*|[\d.]+),\s*([\d.]+(?:/\d+)?)\),\s+(?:uptime:\s+)?(\S+?)(?:,\s*(?:RP [\d.]+,\s*)?(?:flags:\s*)?(.*))?', value)
        if match and header:
            current, outgoing = None, None
            group = ipaddress.IPv4Interface(match[2])
            if not group.ip.is_multicast:
                return None
            current = t.record(table, vrf=vrf, source=None if match[1] == '*' else str(ipaddress.IPv4Address(match[1])),
                               group=str(group.ip), group_prefix_length=group.network.prefixlen if '/' in match[2] else None,
                               timers=match[3], flags=match[4], outgoing_interfaces=[])
            expected.append([current, None, False])
            return current
        if current is None:
            return None
        match = re.fullmatch(r'Incoming interface: (\S+?)(?: \(iod: \d+\))?, RPF nbr:? ([\d.]+)(?:, .+)?', value)
        if match and current['incoming_interface'] is None:
            current['incoming_interface'] = match[1] if match[1] == 'Null' else t.port(match[1])
            current['rpf_neighbor'] = str(ipaddress.IPv4Address(match[2]))
            return []
        match = re.fullmatch(r'Outgoing interface list:(?:\s*(?:\(count: (\d+)\)|(Null)))?', value)
        if match and not expected[-1][2]:
            outgoing = current['outgoing_interfaces']
            expected[-1][1] = int(match[1]) if match[1] else 0 if match[2] else None
            expected[-1][2] = True
            return []
        match = re.fullmatch(r'(\S+?)(?: \(iod \d+\))?, (?:[^,]+/[^,]+|uptime: \S+|(?:Forward|Prune)/\S+)(?:, .*)?', value)
        if match and outgoing is not None:
            outgoing.append(t.port(match[1]))
            return []
        return None

    rows, unknown = t.scan(text, handle)
    if not header or any(row['incoming_interface'] is None or not seen or
                         count is not None and count != len(row['outgoing_interfaces']) or
                         count is None and not row['outgoing_interfaces']
                         for row, count, seen in expected):
        unknown.append({'line': 1, 'text': 'Multicast route header, RPF or outgoing interfaces are incomplete'})
    return rows, unknown


def igmp_groups(table, text):
    t = current_tables()

    vrf = None
    remaining = None
    header = False
    accounted = False

    def handle(raw, value):
        nonlocal vrf, remaining, header, accounted
        match = re.fullmatch(r'IGMP Connected Group Membership(?: for (?:Context|VRF) "([^"]+)" - (\d+) total entries)?', value)
        if match:
            if remaining not in (None, 0):
                return None
            vrf, remaining, header = match[1], int(match[2]) if match[2] else None, False
            return []
        if re.fullmatch(r'Type: S - Static, D - Dynamic, L - Local, T - SSM Translated', value):
            return []
        match = re.fullmatch(r'Group Address\s+(?:Type\s+)?Interface\s+Uptime\s+Expires\s+Last Reporter'
                             r'(\s+Group Accounted)?', value)
        if match:
            header = True
            accounted = bool(match[1])
            return []
        match = re.fullmatch(r'(\S+)\s+(?:([SDLT])\s+)?(\S+)\s+(\S+)\s+(\S+)\s+(\S+)'
                             + (r'(?:\s+(Yes|No|-))?' if accounted else ''), value, re.I)
        if match and header and (group := ipaddress.IPv4Address(match[1])).is_multicast:
            row = t.record(table, group=str(group), type=match[2], interface=t.port(match[3]), uptime=match[4],
                           expires=match[5], last_reporter=str(ipaddress.IPv4Address(match[6])), vrf=vrf)
            if remaining is not None:
                remaining -= 1
            return row
        return None

    rows, unknown = t.scan(text, handle)
    if not header or remaining not in (None, 0):
        unknown.append({'line': 1, 'text': 'IGMP membership heading or reported entry count disagrees'})
    return rows, unknown


def snooping_groups(table, text):
    t = current_tables()

    style = None
    current = None

    def ports(value):
        cells = value.replace(',', ' ').split()
        # Cisco prints named interfaces. The shared normalizer also accepts
        # bare port numbers used by other platforms.
        if not cells or any(not cell[0].isalpha() for cell in cells):
            raise ValueError('invalid Cisco snooping port list')
        return [t.port(cell) for cell in cells]

    def handle(raw, value):
        nonlocal style, current
        if re.fullmatch(r'T?Type: S - Static, D - Dynamic, R - Router port(?:, F - Fabricpath core port)?', value):
            current = None
            return []
        if style is None and re.fullmatch(r'Flags: I -- IGMP snooping, S -- Static, P -- PIM snooping, A -- ASM mode'
                                          r'|E -- EVPN sync', value):
            # IOS XE 17 legend before the Group/source table (measured IOL-L2 XE 17.18.2).
            return []
        match = re.fullmatch(r'Vlan\s+(Group Address\s+Ver\s+Type|Group(?:/source)?\s+Type\s+Version|Group\s+Version)'
                             r'\s+Port List', value, re.I)
        if match:
            heading = match[1].lower()
            # IOS 15.2 on IOSvL2 and older Catalyst releases print no Type column.
            style = 'nxos' if heading.startswith('group address') else 'ios' if 'type' in heading else 'untyped'
            current = None
            return []
        match = (re.fullmatch(r'(\d+)\s+(\S+)\s+()(\S+)\s+(\S.*)', value) if style == 'untyped'
                 else re.fullmatch(r'(\d+)\s+(\S+)\s+(\S+)\s+(\S+)\s+(\S.*)', value))
        if match and style and (vlan_id := vlan(match[1])) is not None:
            current = None
            kind, version = (match.group(4, 3) if style == 'nxos' else (None, match[4]) if style == 'untyped'
                             else match.group(3, 4))
            if version not in ('v1', 'v2', 'v3', '-'):
                return None
            group = None if match[2] == '*/*' and kind == 'R' else ipaddress.IPv4Address(match[2])
            if group is not None and not group.is_multicast:
                return None
            current = t.record(table, vlan_id=vlan_id, group=str(group) if group is not None else None, type=kind,
                               version=version if version != '-' else None, ports=ports(match[5]))
            return current
        previous, current = current, None
        if previous is not None and raw[:1].isspace() and not match:
            previous['ports'].extend(ports(value))
            current = previous
            return []
        return None

    rows, unknown = t.scan(text, handle)
    if style is None:
        unknown.append({'line': 1, 'text': 'IGMP snooping membership heading is missing'})
    return rows, unknown


def snooping_querier(table, text):
    t = current_tables()

    header = None

    def handle(raw, value):
        nonlocal header
        # NX-OS 9.3(12) labels the address column `IPv4 Address` (measured).
        match = re.fullmatch(r'Vlan\s+IP(?:v4)? Address\s+(?:IGMP )?Version(?:\s+(Expires))?\s+Port', value, re.I)
        if match:
            header = bool(match[1])
            return []
        if header is None:
            return None
        pattern = r'(?:Vl)?(\d+)\s+(\S+)\s+(v?[123])\s+' + (r'(\S+)\s+' if header else r'()') + r'(.+)'
        match = re.fullmatch(pattern, value)
        if match and (vlan_id := vlan(match[1])) is not None:
            port = match[5]
            local = port in ('Router', 'Switch querier')
            return t.record(table, vlan_id=vlan_id, ip=str(ipaddress.IPv4Address(match[2])),
                            version='v' + match[3][-1], expires=match[4] or None,
                            port=port if local else t.port(port))
        return None

    rows, unknown = t.scan(text, handle)
    if header is None:
        unknown.append({'line': 1, 'text': 'IGMP snooping querier heading is missing'})
    return rows, unknown


NXOS_ND_HEADING = re.compile(r'ICMPv6 Adjacency Table for VRF (\S+)')


def nxos_nd(table, text):
    t = current_tables()

    vrf = None
    header = False
    pending = None
    unknown = []
    rows = []
    for number, raw in enumerate(text.splitlines(), 1):
        value = raw.strip()
        if not value:
            continue
        evidence = {'line': number, 'text': raw}
        if pending and raw[0].isspace():
            value = pending['text'].strip() + ' ' + value
            pending = None
        elif pending:
            unknown.append(pending)
            pending = None
        match = NXOS_ND_HEADING.fullmatch(value)
        if match:
            vrf, header = match[1], False
            continue
        if re.fullmatch(r'(?:Flags:\s*)?\+ - Adjacencies synced via CFSoE|# - Adjacencies Throttled for Glean', value):
            continue
        if vrf and re.fullmatch(r'Address\s+Age\s+MAC Address\s+State\s+Interface(?:\s+Flags)?', value):
            header = True
            continue
        if header and re.fullmatch(r'[\da-fA-F:]+', value) and ':' in value:
            pending = evidence
            continue
        match = re.fullmatch(rf'(\S+)\s+(\S+)\s+({t.MAC}|INCOMPLETE|-)\s+'
                             r'(INCOMPLETE|REACHABLE|STALE|DELAY|PROBE|FAILED|UNKNOWN)\s+(\S+)'
                             r'(\s+[+#](?:\s*[+#])*)?', value)
        if match and header:
            try:
                rows.append(t.record(table, vrf=vrf, ip=str(ipaddress.IPv6Address(match[1])), age=match[2],
                                     mac=None if match[3] in ('INCOMPLETE', '-') else t.normalize_mac(match[3]),
                                     state=match[4].lower(), interface=t.port(match[5]),
                                     flags=list((match[6] or '').replace(' ', ''))))
                continue
            except ValueError:
                pass
        unknown.append(evidence)
    if pending:
        unknown.append(pending)
    if not header:
        unknown.append({'line': 1, 'text': 'NX-OS ICMPv6 adjacency heading is missing'})
    return rows, unknown
