"""Switch Engine (EXOS) operational tables: interface, FDB, VLAN, ARP/ND, LLDP, route, LACP and sharing outputs.

`tables` is the table module of the role (the record shape, the line scanners and the parser registry)."""
from __future__ import annotations

import ipaddress
import re

from netops_core.read.table_cells import matches
from netops_core.read.tables import MAC

# ExtremeXOS routing neighbor tables by (table, address family) and their catalogue queries. A binding is served
# only once QUERY_PARSERS has a parser for exactly ('exos', table, query); until then the table stays
# unsupported and address_family stays refused. OSPFv3 is ospf_neighbor with address_family ipv6; BGP is IPv4
# only (bgp_summary), so an IPv6 BGP request is refused, never answered from the IPv4 table.
EXOS_ROUTING_QUERIES = {('ospf_neighbor', 'ipv4'): 'ospf_neighbors', ('ospf_neighbor', 'ipv6'): 'ospfv3_neighbors',
                        ('bgp_peer', 'ipv4'): 'bgp_summary'}


def exos_routing_query(table, address_family=None, *, tables):
    """The served EXOS routing query of a table and address family, or None."""
    query = EXOS_ROUTING_QUERIES.get((table, address_family or 'ipv4'))
    return query if query is not None and ('exos', table, query) in tables.QUERY_PARSERS else None


def neighbor_interface(style, parts):
    """The interface cell of a neighbor row of the Switch Engine layout, None for another layout."""
    if style == 'exos':
        return parts[-1]
    return None


EXOS_PORT_STATE = {'E': 'up', 'D': 'down', 'F': 'down', 'L': 'down'}
EXOS_ORIGIN = {'d': 'connected', 'div': 'connected', 's': 'static', 'bo': 'bootp', 'h': 'hardcoded', 'b': 'blackhole', 'i': 'icmp',
               'r': 'rip', 'o': 'ospf', 'o1': 'ospf', 'o2': 'ospf', 'oa': 'ospf', 'oe': 'ospf', 'or': 'ospf', 'oiv': 'ospf',
               'bg': 'bgp', 'be': 'bgp', 'bi': 'bgp', 'un': 'unknown'}


def exos_lldp(text, *, tables):
    """`show lldp neighbors detailed`: one record per "Neighbor:" block; TLV lines are recognized by structure."""
    rows, unknown, current, port_name = [], [], None, None
    for number, raw in enumerate(text.splitlines(), 1):
        value = raw.strip()
        if not value or re.fullmatch(r'-{20,}', value):
            continue
        m = re.fullmatch(r'LLDP Port (\S+) detected (\d+) neighbors?', value)
        if m:
            current = None
            try:
                port_name = m[1] if m[1] == 'mgmt' else tables.port(m[1])      # the out-of-band port is only called "mgmt"
            except ValueError:
                port_name = None
                unknown.append({'line': number, 'text': raw})
            continue
        if re.fullmatch(r'Neighbor: .+, age \d+ seconds?', value) and re.match(r' {2}\S', raw):
            current = tables.record('lldp_neighbor', local_port=port_name, neighbor_port_subtype=None)
            rows.append(current)
            continue
        if current is None:
            unknown.append({'line': number, 'text': raw})
            continue
        m = re.fullmatch(r'Chassis ID +: (.*)', value) and re.match(r' {6}Chassis ID ', raw)
        if m:
            continue
        if re.fullmatch(r' {4}- Port ID type: ifName \(5\)', raw):
            current['neighbor_port_subtype'] = 'ifName'
            continue
        m = re.fullmatch(r'Port ID +: "?(.*?)"?', value) if re.match(r' {6}Port ID ', raw) else None
        if m:
            current['neighbor_port'] = m[1] or None
            continue
        m = re.fullmatch(r'- System Name: "(.*)"', value)
        if m:
            current['neighbor'] = m[1] or None
            continue
        m = re.fullmatch(r'Enabled Capabilities: "(.*)"', value)
        if m:
            current['capabilities'] = tables.capabilities(m[1])
            continue
        m = re.fullmatch(r'Management Address +: (\S+)', value)
        if m and current['management_ip'] is None:
            try:
                current['management_ip'] = str(ipaddress.ip_address(m[1]))
            except ValueError:
                pass            # a MAC or other address subtype is not a management IP
            continue
        # TLV headers ("    - ..."), their attributes (6 spaces) and wrapped quoted strings
        # (deeper indent) keep the structure of the output; anything else is unknown.
        if re.match(r' {4}- \S', raw) or re.match(r' {6,}\S', raw):
            continue
        unknown.append({'line': number, 'text': raw})
    return rows, unknown


def exos_lacp(text, *, tables):
    """`show lacp`: one record per LAG row; the LAG is named by its master port, which is what the FDB shows."""
    def handle(raw, value):
        if matches(value, (r'LACP (?:Up|Enabled)\s*:\s*\S+', r'System MAC\s*:\s*(?:' + MAC + ')', r'LACP PDUs dropped on non-LACP ports\s*:\s*\d+',
                           r'Lag\s+Actor\s+Actor\s+Partner\s+Partner\s+Partner\s+Agg', r'Sys-Pri\s+Key\s+MAC\s+Sys-Pri\s+Key\s+Count')):
            return []
        m = re.fullmatch(r'(\d+(?::\d+)?)\s+\d+\s+0x[0-9a-fA-F]+\s+(?:' + MAC + r')\s+\d+\s+0x[0-9a-fA-F]+\s+(\d+)', value)
        if m:
            return tables.record('aggregate', name=tables.port(m[1]), member_count=int(m[2]))
        return None
    return tables.scan(text, handle)


def exos_sharing(text, *, tables):
    """Load Sharing Monitor: config master names the group; Agg Mbr and Link State describe members."""
    current = [None]
    number_of_groups = [None]
    def handle(raw, value):
        if matches(value, (r'show sharing', r'\*?\s*[A-Za-z0-9_.-]+\.\d+\s+[>#]', r'Load Sharing Monitor', r'Config\s+Current Agg\s+Min\s+Ld Share\s+Ld Share\s+Agg Link\s+Link Up',
                           r'Master\s+Master\s+Control Active Algorithm Flags Group\s+Mbr State Transitions',
                           r'Link State: A-Active, D-Disabled, R-Ready, NP-Port not present, L-Loopback',
                           r'Minimum Active: \(<\) Group is down\. # active links less than configured minimum',
                           r'Flags:',
                           r'A - All: Distribute to all members,', r'd - Dynamically created shared port,',
                           r'L - Local Slot: Distribute to members local to ingress slot,',
                           r'P - Port Lists: Distribute to per-slot configurable subset of members,',
                           r'R - Resilient Hashing enabled\.')):
            return []
        # Split at commas first: each item has a disjoint token/description grammar,
        # so a malformed or long legend cannot cause nested-regex backtracking.
        legend = value.removeprefix('Load Sharing Algorithm: ')
        if (legend != value or value.startswith('(L')) and all(
                re.fullmatch(r'\(L[0-9][A-Za-z0-9_]*\)[ \t]+[A-Za-z][^,()\r\n]*', item.strip())
                for item in legend.split(',')):
            return []
        m = re.fullmatch(r'Number of load sharing trunks:\s*(\d+)', value)
        if m:
            number_of_groups[0] = int(m[1])
            return []
        # Flags may be blank on continuation rows; '-' is an unaggregated member.
        m = re.fullmatch(r'(\d+(?::\d+)?)\s+(?:(\d+(?::\d+)?|-)\s+)?(LACP|STATIC)\s+(<?\d+)\s+'
                         r'(?:(L2|L3_L4|L3|custom)\s+)?([AdLPR-]+)\s+(\d+(?::\d+)?)\s+(Y|N|-)\s+(A|D|R|NP|L)\s+(\d+)', value, re.I)
        # The EXOS-VM 33.6 LACP group reads blank under Algorithm. The group
        # number and member link state are still printed.
        if m and (m[3].upper() == 'LACP' or m[2] and m[5]):
            current[0] = tables.record('lag', name=tables.port(m[1]), protocol='LACP' if m[3].upper() == 'LACP' else 'Static',
                                status='down' if m[4].startswith('<') else None, members=[])
            member, aggregated, link = m[7], m[8], m[9]
            result = current[0]
        else:
            m = re.fullmatch(r'(L2|L3_L4|L3|custom)[ \t]+(?:([AdLPR-]+)[ \t]+)?(\d+(?::\d+)?)[ \t]+(Y|N|-)[ \t]+(A|D|R|NP|L)[ \t]+\d+', value, re.I)
            if not m or current[0] is None:
                return None
            member, aggregated, link = m[3], m[4], m[5]
            result = []
        bundled = aggregated.upper() == 'Y' and link.upper() == 'A'
        current[0]['members'].append({'port': tables.port(member), 'state': 'bundled' if bundled else 'down' if link.upper() in ('D', 'R', 'NP', 'L') else 'suspended'})
        if current[0]['status'] is None or current[0]['status'] == 'up':
            current[0]['status'] = 'up' if any(m['state'] == 'bundled' for m in current[0]['members']) else None
        return result
    rows, unknown = tables.scan(text, handle)
    for row in rows:
        if row['status'] is None:
            row['status'] = 'down'
    if number_of_groups[0] != len(rows):
        unknown.append({'line': len(text.splitlines()), 'text': 'load sharing group count missing or mismatched'})
    return rows, unknown


def exos(table, text, *, tables):
    if table == 'lldp_neighbor':
        return exos_lldp(text, tables=tables)
    if table == 'route':
        return exos_routes(text, tables=tables)
    if table == 'aggregate':
        return exos_lacp(text, tables=tables)
    if table == 'lag':
        return exos_sharing(text, tables=tables)
    pending = [None]
    incomplete = []

    def row(value):
        if table == 'interface':
            m = re.fullmatch(r'(\d+(?::\d+)?)\s+(?:(\S+)\s+)??(\(\d+\)|\S+)\s+([DEFL])\s+(A|R|NP|L|D|d|B)'
                             r'(?:\s+(\d+|-)\s+(HALF|FULL))?', value)
            if m:
                count = re.fullmatch(r'\((\d+)\)', m[3])
                return tables.record(table, name=tables.port(m[1]), description=m[2], admin_status=EXOS_PORT_STATE[m[4]],
                              oper_status='up' if m[5] == 'A' else 'down', speed=None if m[6] in (None, '-') else m[6],
                              trunk=int(count[1]) > 1 if count else False)
        elif table == 'mac_entry':
            m = re.fullmatch(r'('+MAC+r')\s+(\S+?)\((\d{4})\)\s++\d+\s++(\S(?:.*?\S)?)\s++(\S+)', value)
            if m:
                flags = m[4].replace(' ', '')
                kind = 'dynamic' if 'd' in flags else 'static' if 's' in flags else 'permanent' if 'p' in flags else None
                return tables.record(table, mac=tables.normalize_mac(m[1]), vlan_id=int(m[3]), vlan_name=m[2], port=tables.port(m[5].split('(')[0]), type=kind)
        elif table == 'vlan':
            m = re.fullmatch(r'(\S+)\s+(\d+)\s+(?:\S+\s+/\d+\s+\S+|[-\w]{20,})\s+(\S+)\s+\d+\s*/\s*\d+\s+VR-\S+', value)
            if m and 1 <= int(m[2]) <= 4095:
                return tables.record(table, vlan_id=int(m[2]), name=m[1])
        elif table == 'neighbor_l3':
            m = re.fullmatch(r'(VR-\S+)\s+([0-9a-fA-F:]+)(?:%([^%\s]+))?', value)
            if m and ':' in m[2]:
                try:
                    address = ipaddress.IPv6Address(m[2])
                except ValueError:
                    return None
                if m[3] is not None and not address.is_link_local:
                    return None
                if pending[0] is not None:
                    incomplete.append(pending[0][2])
                pending[0] = (str(address), m[1], value, m[3])
                return []
            m = re.fullmatch(r'('+MAC+r')\s+\d+\s+(?:YES|NO)\s+(\S+)\s+(\d+)(?:\s+(\S+))?', value)
            if m and pending[0]:
                address, vrf, first_line, zone = pending[0]
                pending[0] = None
                if zone is not None and zone != m[2]:
                    incomplete.append(first_line)
                    return None
                return tables.record(table, ip=address, vrf=vrf, mac=tables.normalize_mac(m[1]), vlan_id=int(m[3]),
                              interface=tables.port(m[4]) if m[4] else None)
            m = re.fullmatch(r'(VR-\S+)\s+(\d+\.\d+\.\d+\.\d+)\s+('+MAC+r'|-+|\(?[Ii]ncomplete\)?)\s+\d+\s+(?:YES|NO)\s+(\S+)\s+(\d+)(?:\s+(\S+))?', value)
            if m:
                known = re.fullmatch(MAC, m[3])
                return tables.record(table, ip=str(ipaddress.ip_address(m[2])), vrf=m[1], mac=tables.normalize_mac(m[3]) if known else None,
                              interface=tables.port(m[6]) if m[6] else None, vlan_id=int(m[5]))
        return None
    rows, unknown = tables.lines(text, row, EXOS_HEADINGS[table])
    if pending[0]:
        incomplete.append(pending[0][2])
    for value in incomplete:
        number, raw = next((n, line) for n, line in enumerate(text.splitlines(), 1) if line.strip() == value)
        unknown.append({'line': number, 'text': raw})
    return rows, sorted(unknown, key=lambda item: item['line'])


def exos_routes(text, *, tables):
    """`show iproute`: a route row is "Ori Destination Gateway Mtr Flags VLAN Duration"; the rest is legend."""
    def row(value):
        m = re.fullmatch(r'[#*@]?(\w{1,3})\s+(Default Route|\d+\.\d+\.\d+\.\d+/\d+)\s+(\S+)\s+(\d+)\s+(\S+)\s+(\S+)\s+(?:\d+d:\d+h:\d+m:\d+s|\S+)', value)
        if not m:
            return None
        prefix = '0.0.0.0/0' if m[2] == 'Default Route' else str(ipaddress.ip_network(m[2], strict=False))
        try:
            hop = str(ipaddress.ip_address(m[3]))
        except ValueError:
            hop = None
        protocol = EXOS_ORIGIN.get(m[1], m[1])
        # EXOS prints the local VLAN address in Gateway for direct routes.
        return tables.record('route', prefix=prefix, next_hop=None if protocol == 'connected' else hop,
                             interface=m[6], protocol=protocol, vrf='VR-Default',
                             metric=int(m[4]), best=value.startswith(('*', '#')))
    rows, unknown = tables.lines(text, row, EXOS_HEADINGS['route'])
    # The separate compressed-route count cannot certify a complete table.
    totals = re.findall(r'^[ \t]*Total number of routes[ \t]*=[ \t]*([0-9]+)[ \t\r]*$', text, re.M | re.I)
    if not unknown and (len(totals) != 1 or (totals[0].lstrip('0') or '0') != str(len(rows))):
        unknown.append({'line': len(text.splitlines()), 'text': 'route count missing, duplicated or mismatched'})
    return rows, unknown


_EXOS_LEGEND = (r'\(\w{1,3}\) .*', r'[A-Za-z]-[A-Za-z!$#?*].*')
EXOS_HEADINGS = {
    'interface': (r'Port Summary', r'Port\s+Display\s+VLAN Name\s+Port\s+Link\s+Speed\s+Duplex',
                  r'#\s+String\s+\(or # VLANs\)\s+State State Actual Actual', r'Port State: .*', r'Link State: .*',
                  r'[A-Za-z]-[A-Za-z][^:]*,?'),
    'mac_entry': (r'VLAN \d+: show fdb vlan \S+', r'MAC\s+VLAN Name\( Tag\)\s+Age\s+Flags\s+Port / Virtual Port List', r'Flags : .*',
                  r'[a-zA-Z] ?- .*', r'Total: \d+ Static: \d+ +Perm: \d+ +Dyn: \d+ +Dropped: \d+ +Locked: \d+ +Locked with Timeout: \d+',
                  r'FDB Aging time: \d+', r'No FDB entries.*'),
    'vlan': (r'Untagged ports auto-move: \w+', r'Name\s+VID\s+Protocol Addr\s+Flags\s+Proto\s+Ports\s+Virtual',
             r'Active router', r'/Total', r'Flags : .*', r'\(\w\) .*', r'Total number of VLAN\(s\)\s*: \d+'),
    'neighbor_l3': (r'VLAN \d+: show iparp vlan \S+', r'VR\s+Destination\s+Mac\s+Age\s+Static\s+VLAN\s+VID\s+Port', r'VR\s+Destination',
                    r'Mac\s+Age\s+Static\s+VLAN\s+VID\s+Port',
                    r'Total Entries\s*:\s*\d+', r'Dynamic Entries\s*:\s*\d+\s+Static Entries\s*:\s*\d+', r'Pending Entries\s*:\s*\d+',
                    r'ARP address check:\s*\w+\s+ARP refresh\s*:\s*\w+', r'Timeout\s*:\s*\d+ minutes\s+(?:ARP Sender-Mac Learning|Refresh)\s*:\s*\w+',
                    r'Locktime\s*:\s*\d+ milliseconds', r'Retransmit Time\s*:\s*\d+ milliseconds',
                    r'Reachable Time\s*:\s*\d+ milliseconds \(\w+\)', r'Fast Convergence\s*:\s*\w+',
                    r'ARP Global Settings', r'Neighbor Discovery Global Settings',
                    r'Max (?:Pending |Proxy )?Entries\s*:\s*\d+'),
    'route': (r'Ori\s+Destination\s+Gateway\s+Mtr\s+Flags\s+VLAN\s+Duration', r'Origin\(Ori\):.*', r'\(\W?\w{0,3}\W?\) .*',
              r'Flags:.*', r'MPLS Label: .*', r'Mask distribution:', r'\d+ default routes.*', r'\d+ routes at length +\d+.*',
              r'Route [Oo]rigin distribution:', r'\d+ routes from \w+.*', r'Total number of (?:compressed )?routes\s*=\s*\d+'),
}
