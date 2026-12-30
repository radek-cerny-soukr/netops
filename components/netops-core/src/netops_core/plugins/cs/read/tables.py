"""Cisco table grammars and ordered registration in the caller's table registries.

The caller supplies table services at registration. Stateful line handlers are
factories: each scan binds its own closure, including any final-state reader.
The shared parsers remain callbacks so other families can use the same grammar.
"""
from __future__ import annotations

import ipaddress
import re
from functools import partial

from netops_core import registry
from netops_core.api import Family
from netops_core.read.table_cells import mac_type, matches, protocol_of
from netops_core.read.tables import MAC, vlan


tables__IOS_FORWARDING_PROFILES = frozenset({'cisco_ios', 'cisco_xe'})
tables__SYSTEM_PORTS = re.compile(r'(?:CPU|Cpu|Router|Switch|[Ss]up-eth\d+|Vl\d+|Vlan\d+|nve\d+.*|--)(?:\(R\))?')
tables__IOS_ND_CACHE_TIMER = r'ND cache expire time is [0-9]+ seconds'


def tables__services():
    return dict(
        CISCO_OPERATIONAL_TABLES=tables__CISCO_OPERATIONAL_TABLES, IOS_FORWARDING_TABLES=tables__IOS_FORWARDING_TABLES,
        NXOS_LOOKUPS=tables__NXOS_LOOKUPS, NXOS_NEIGHBOR_QUERIES=tables__NXOS_NEIGHBOR_QUERIES,
        NXOS_SCOPED_TABLES=tables__NXOS_SCOPED_TABLES, NXOS_VRF_TABLE_QUERIES=tables__NXOS_VRF_TABLE_QUERIES)


def tables___ios_forwarding_request__enabled(enabled_queries):
    def enabled(query):
        # Only the switch_read authorization and engine pass the target's query set.
        # Callers without that set retain the whole-table reads for local selectors.
        return enabled_queries is not None and query in enabled_queries
    return enabled


def tables___ios_forwarding_request(table, filters, interface, vrf, family, ipv6, enabled_queries):
    enabled = tables___ios_forwarding_request__enabled(enabled_queries)

    if table == 'mac_entry':
        if interface is not None:
            return 'mac_table_interface', {'interface': interface}, filters
        for field, query in (('mac', 'mac_table_address'), ('vlan_id', 'mac_table_vlan')):
            if field in filters and enabled(query):
                return query, {field: str(filters[field])}, filters
        return None
    if interface is not None and (family == 'ipv4' or 'ip' in filters and not ipv6):
        raise ValueError('interface selects an IPv6 neighbor table on IOS')
    scope = {'vrf': vrf} if vrf is not None else {}
    suffix = '_vrf' if scope else ''
    if ipv6 or interface is not None:
        if interface is not None:
            return 'ipv6_neighbors_interface' + suffix, {**scope, 'interface': interface}, filters
        return 'ipv6_neighbors' + suffix, scope, filters
    if 'ip' in filters and (scope or enabled('arp_lookup')):
        return 'arp_lookup' + suffix, {**scope, 'address': filters['ip']}, filters
    if scope:
        query = 'vrf_arp_table' if not enabled('arp_table_vrf') and enabled('vrf_arp_table') else 'arp_table_vrf'
        return query, scope, filters
    return None


def incomplete_neighbor(style, parts, address):
    return (style == 'ios' and len(parts) == 5 and parts[2:4] == ['-', 'INCMP']
            and str(ipaddress.IPv6Address(parts[0])) == address
            and re.fullmatch(r'[0-9]+|-', parts[1]) is not None)


def mark_incomplete(row, ios_incomplete):
    if ios_incomplete:
        row.update(mac=None, state='INCMP')


def arp_context(style, value):
    return re.fullmatch(r'IP ARP Table for context (\S+)', value) if style == 'nxos' else None


def bare_arp_header(nxos_bare_header, value):
    return nxos_bare_header and value == 'IP ARP Table'


def tables__arp_rows__handle(style):
    def handle(raw, value):
        if style == 'ios':
            m = re.fullmatch(r'Internet\s+(\S+)\s+(\S+)\s+(' + MAC + r'|Incomplete)\s+ARPA(?:\s+(\S+))?', value)
            fields = (m[1], m[3], m[4]) if m else None
        elif style == 'nxos':
            m = re.fullmatch(r'(\S+)\s+(\S+)\s+(' + MAC + r'|INCOMPLETE)(?:\s+(\S+))?(?:\s+(?:[*+#]|CP|PS|RO|D))*', value)
            fields = (m[1], m[3], m[4]) if m else None
        else:
            return None
        return m, fields
    return handle


def arp_type(style, m, interface, known):
    return 'interface' if style == 'ios' and m[2] == '-' and interface and known else None


def nxos_style(style):
    return style == 'nxos'


def tables__ospf_neighbors__handle(nx_vrf, OSPF_STATE_CELL):
    def handle(raw, value):
        m = re.fullmatch(r'OSPF Process ID \S+ VRF (\S+)', value)
        if m:
            nx_vrf[0] = m[1]
            return []
        if matches(value, (r'Total number of neighbors: \d+', r'Neighbor ID\s+Pri\s+State\s+Up Time\s+Address\s+Interface')):
            return []
        m = re.fullmatch(r'(\d+\.\d+\.\d+\.\d+)\s+\d+\s+'+OSPF_STATE_CELL+r'\s+\S+\s+(\d+\.\d+\.\d+\.\d+)\s+(\S+)', value)
        vrf = nx_vrf[0]
        fields = (m[1], m[2], m[3], m[4]) if m else None
        return m, vrf, fields
    return handle


def ospf_ios(value, OSPF_STATE_CELL):
    if matches(value, (r'Neighbor ID\s+Pri\s+State\s+Dead Time\s+Address\s+Interface',)):
        return []
    m = re.fullmatch(r'(\d+\.\d+\.\d+\.\d+)\s+\d+\s+'+OSPF_STATE_CELL+r'\s+\S+\s+(\d+\.\d+\.\d+\.\d+)\s+(\S+)', value)
    vrf = None
    fields = (m[1], m[2], m[3], m[4]) if m else None
    return m, vrf, fields


tables__NXOS_BGP_WRAPPED_COUNTERS = re.compile(r'[ \t]+\d[ \t]+\d+(?:\.\d+)?(?:[ \t]+\d+){5}[ \t]+\S+[ \t]+\S.*')


def tables___nxos_bgp_address_only(line):
    try:
        ipaddress.ip_address(line.rstrip().split('%')[0])
    except ValueError:
        return False
    return not line[:1].isspace()


def tables__nxos_join_wrapped_peers(text):
    """NX-OS prints a neighbor longer than the 15-character column (IPv6) alone and its counters indented on the next
    line. Such a pair becomes one row on the address line and the counter line is left blank, so line numbers of
    `unparsed` stay those of the capture; an address or counter line without its partner stays as printed."""
    lines = text.split('\n')
    for i in range(len(lines) - 1):
        if tables___nxos_bgp_address_only(lines[i]) and tables__NXOS_BGP_WRAPPED_COUNTERS.fullmatch(lines[i + 1].rstrip('\r')):
            lines[i] = lines[i].rstrip() + ' ' + lines[i + 1].strip()
            lines[i + 1] = ''
    return '\n'.join(lines)


def bgp_text(text, style):
    if style == 'nxos':
        text = tables__nxos_join_wrapped_peers(text)
    return text


def tables__bgp_peers__handle(style):
    def handle(raw, value):
        return style == 'ios' and re.fullmatch(
            r'\d+ networks peaked at \d{2}:\d{2}:\d{2} [A-Z][a-z]{2} \d{1,2} \d{4} \S+ \([^()]+ ago\)', value
        )
    return handle


def bgp_peer(value, *, count):
    """State/PfxRcd layout shared by IOS, NX-OS and callers with the same columns."""
    match = re.fullmatch(r'(\S+)\s+(\d)\s+(\d+(?:\.\d+)?)\s+\d+\s+\d+\s+\d+\s+\d+\s+\d+\s+\S+\s+(\S+(?:\s+\([^()\s]+\))?)', value)
    if not match:
        return None
    state = match[4]
    if count and state.isdigit():
        return match[1], match[3], 'Established', state
    return match[1], match[3], state, None


def bind_bgp(style):
    return tables__bgp_peers__handle(style), partial(bgp_peer, count=style in ('ios', 'nxos'))


def tables__lag_summary__handle(style):
    def handle(raw, value):
        if style == 'nxos':
            m = re.fullmatch(r'(?:(\d+)\s+)?(Po\d+)\(([A-Za-z]+)\)\s+(\S+)\s+(\S+)\s*(.*)', value)      # NX-OS adds a Type column (Eth)
            m = m and (m[0], m[1], m[2], m[3], m[5], m[6])
        else:
            m = re.fullmatch(r'(?:(\d+)\s+)?(Po\d+)\(([A-Za-z]+)\)\s+(\S+)\s*(.*)', value)
            m = m and (m[0], m[1], m[2], m[3], m[4], m[5])
        return m
    return handle


def tables__mac_ios__handle(raw, value):
    if matches(value, (r'Mac Address Table', r'Vlan\s+Mac Address\s+Type\s+Ports?', r'Total Mac Addresses for this criterion:\s*\d+',
                       r'Unicast Entries', r'Multicast Entries')):
        return []
    m = re.fullmatch(r'(\d+|All)\s+(' + MAC + r')\s+(\S+)\s+(.+)', value)
    if not m:
        return None
    cell = m[4].strip()
    if m[1] == 'All' or tables__SYSTEM_PORTS.fullmatch(cell):
        return []
    return [_services.record('mac_entry', mac=_services.normalize_mac(m[2]), vlan_id=int(m[1]), type=mac_type(m[3]), port=_services.port(item))
            for item in cell.split(',')]


def tables__mac_ios(text):
    """IOS / IOS XE `show mac address-table`; "All ... CPU" and SVI rows are the switch itself, not a host."""
    handle = tables__mac_ios__handle
    return _services.scan(text, handle)


def tables__mac_nxos__handle(legend, include_remote):
    def handle(raw, value):
        if value == 'Legend:':
            legend['on'] = True
            return []
        if re.match(r'VLAN\s+MAC Address\s+Type\s+age\s+Secure\s+NTFY\s+Ports', value):
            legend['on'] = False
            return []
        if legend['on']:
            return [] if re.match(r'(?:[*+GOC] - |age - |\(T\) - |\(R\) - |\*\s*-)', value) or ' - ' in value else None
        m = re.fullmatch(r'(?:[*+GOC~]|\(R\))*\s*(\d+|-)\s+(' + MAC + r')\s+(\S+)\s+(\S+)\s+(\S+)\s+(\S+)\s+(.+)', value)
        if not m:
            return None
        cell = m[7].strip()
        if m[1] == '-':
            return []
        peer = re.fullmatch(r'(nve\d+)\(([^()]+)\)', cell) if include_remote else None
        if peer:
            return _services.record('mac_entry', mac=_services.normalize_mac(m[2]), vlan_id=int(m[1]), type=mac_type(m[3]),
                          port=peer[1]) | {'remote': True, 'peer_ip': str(ipaddress.ip_address(peer[2]))}
        if tables__SYSTEM_PORTS.fullmatch(cell):
            return []
        if cell.startswith('vPC Peer-Link'):
            return _services.record('mac_entry', mac=_services.normalize_mac(m[2]), vlan_id=int(m[1]), type='trunk', port='vPC Peer-Link')
        return [_services.record('mac_entry', mac=_services.normalize_mac(m[2]), vlan_id=int(m[1]), type=mac_type(m[3]), port=_services.port(item))
                for item in cell.split(',')]
    return handle


def tables__mac_nxos(text, *, include_remote=False):
    legend = {'on': False}

    handle = tables__mac_nxos__handle(legend, include_remote)
    return _services.scan(text, handle)


# --- LLDP ---------------------------------------------------------------------------------

def tables__cisco_lldp(text, style='ios', *, check_total=False):
    """`show lldp neighbors detail`: one block per neighbour. System Description, the management address list,
    media capabilities and the MED section are free text; they are recognized by their section, not parsed.
    `management_ip` prefers the first IPv4 address, with IPv6 as the fallback.
    When several distinct addresses are advertised, `management_ips` lists them with the preferred one first."""
    rows, unknown = [], []
    current, section, total = None, None, None
    addresses = []
    start = 'Local Intf:' if style == 'ios' else 'Chassis id:'
    simple = {'chassis id', 'chassis type', 'port type', 'port description', 'time remaining', 'time to live', 'system capabilities',
              'vlan id', 'peer source mac', 'auto negotiation', 'media attachment unit type', 'mtu', 'max frame size',
              'tac support', 'technical support', 'local port id', 'local intf service instance'}
    for number, raw in enumerate(text.splitlines(), 1):
        value = raw.strip()
        if not value:
            section = None if section == 'description' else section
            continue
        count = re.fullmatch(r'Total (?:entries|neighbors) displayed:\s*(\d+)', value, re.I)
        if count:
            total = int(count[1])
            continue
        if re.fullmatch(r'-{10,}', value):
            continue
        if current is None and matches(value, (r'Capability codes:', r'\(\w\) .*', r'Device ID\s+Local Intf\s+Hold-time\s+Capability\s+Port ID')):
            continue            # NX-OS prints the legend and a summary header above the detail blocks
        if value.startswith(start):
            current = _services.record('lldp_neighbor')
            rows.append(current)
            addresses.append({})
            section = None
        if current is None:
            unknown.append({'line': number, 'text': raw})
            continue
        indented = raw[:1].isspace()
        if re.fullmatch(r'Auto Negotiation - .*', value) or re.fullmatch(r'[A-Za-z][A-Za-z ]* - not advertised', value):
            continue
        m = re.fullmatch(r'([A-Za-z][A-Za-z0-9 /().-]*?):\s*(.*)', value)
        key = m[1].lower() if m else None
        if section == 'description' and key not in ('time remaining', 'time to live', 'system capabilities', 'enabled capabilities'):
            continue        # System Description is wrapped over several lines, some with a colon
        if section in ('media', 'med', 'addresses') and indented and key not in ('ip', 'ipv6'):
            continue
        if m is None:
            unknown.append({'line': number, 'text': raw})
            continue
        argument = m[2].strip()
        if key == 'other' and section == 'addresses' and indented:
            continue        # a non-IP management address (OID/MAC) is listed beside the IP
        if not (indented and section == 'addresses'):
            section = None if section in ('media', 'addresses') or section == 'description' else section
        try:
            if key in ('local intf', 'local port id') and argument:
                current['local_port'] = _services.port(argument)
            elif key == 'system name':
                current['neighbor'] = None if argument.lower() in ('not advertised', '') else argument
            elif key == 'port id':
                current['neighbor_port'] = argument
            elif key == 'enabled capabilities':
                current['capabilities'] = tables__capabilities(argument)
            elif key in ('management address', 'ip', 'ipv6', 'management address ipv6'):
                if argument and argument.lower() != 'not advertised':
                    address = ipaddress.ip_address(argument)
                    if key in ('ipv6', 'management address ipv6') and address.version != 6:
                        raise ValueError(argument)
                    addresses[-1][str(address)] = address.version
            elif key == 'management addresses':
                section = 'addresses'
            elif key == 'system description':
                section = 'description'
            elif key == 'physical media capabilities':
                section = 'media'
            elif key == 'med information':
                section = 'med'
            elif key in simple or section == 'med':
                continue
            else:
                unknown.append({'line': number, 'text': raw})
        except ValueError:
            unknown.append({'line': number, 'text': raw})
    for row, found in zip(rows, addresses, strict=True):
        if found:
            preferred = min(found, key=found.get)
            row['management_ip'] = preferred
            if len(found) > 1:
                row['management_ips'] = [preferred, *(address for address in found if address != preferred)]
    if check_total and total != len(rows):
        unknown.append({'line': 1, 'text': f'LLDP entry total {total} differs from the {len(rows)} parsed blocks'})
    if check_total and any(not row['local_port'] or not row['neighbor_port'] for row in rows):
        unknown.append({'line': 1, 'text': 'incomplete LLDP neighbor block'})
    return rows, unknown


# --- routes -------------------------------------------------------------------------------

tables__IOS_ROUTE_DETAIL = (r'Route metric is .*', r'Last update from .*', r'Tag \S+.*', r'AS Hops .*', r'Route tag .*', r'MPLS label: .*',
                    r'Redistributing via .*', r'Advertised by .*', r'Originating router is .*', r'Routing Descriptor Blocks:',
                    r'Distance: .*', r'Traffic Share .*', r'Multipath .*', r'Forwarding .*', r'Installed .*',
                    r'% (?:Network|Subnet) not in table', r'% Route not found', r'Gateway of last resort .*', r'Codes: .*', r'\S[^,]* - [^,]+,?',
                    r'[<>].*', r'\d+\.\d+\.\d+\.\d+/\d+ is (?:variably )?subnetted.*', r'Known via ".*')


tables__IOS_ROUTE_CODES = {'L': 'local', 'C': 'connected', 'S': 'static', 'R': 'rip', 'M': 'mobile', 'B': 'bgp', 'D': 'eigrp', 'EX': 'eigrp',
                   'O': 'ospf', 'IA': 'ospf', 'N1': 'ospf', 'N2': 'ospf', 'E1': 'ospf', 'E2': 'ospf', 'i': 'isis', 'su': 'isis',
                   'L1': 'isis', 'L2': 'isis', 'ia': 'isis', 'o': 'odr', 'P': 'static', 'H': 'nhrp', 'l': 'lisp', 'U': 'static',
                   'a': 'application'}
tables___IOS_PREFIX = r'(\d+\.\d+\.\d+\.\d+(?:/\d+|\s+\d+\.\d+\.\d+\.\d+)?)'


def tables__route_ios_table__prefix_of(state):
    def prefix_of(raw_prefix):
        parts = raw_prefix.split()
        if len(parts) == 2 or '/' in parts[0]:
            return str(ipaddress.ip_network('/'.join(parts), strict=False))
        if state['group_mask'] is None:
            raise ValueError('route prefix has no known mask')
        return str(ipaddress.ip_network(f"{parts[0]}/{state['group_mask']}", strict=False))
    return prefix_of


def tables__route_ios_table__hop(state):
    def hop(preference, metric, address, rest):
        found = re.fullmatch(r'(?:, \d[\d:wdhm]*)?(?:, (\S+))?', rest or '')
        if found is None:
            raise ValueError
        return _services.record('route', prefix=state['prefix'], next_hop=str(ipaddress.ip_address(address)),
                      interface=_services.port(found[1]) if found[1] else None, protocol=state['protocol'],
                      preference=int(preference), metric=int(metric))
    return hop


def tables__route_ios_table__handle(state, hop, prefix_of):
    def handle(raw, value):
        if value.startswith('Codes:'):
            state['in_codes'] = True
            return []
        if state['in_codes'] and re.match(r' {7}\S.* - ', raw):
            return []
        state['in_codes'] = False
        if matches(value, (r'Gateway of last resort is .*', r'Gateway of last resort not set', r'Gateway of last resort is not set')):
            state.update(prefix=None, protocol=None, group_mask=None)
            return []
        group = re.fullmatch(tables___IOS_PREFIX + r' is (variably )?subnetted, \d+ subnets?(?:, \d+ masks?)?', value)
        if group:
            state.update(prefix=None, protocol=None, group_mask=None)
            if not group[2] and ('/' in group[1] or len(group[1].split()) == 2):
                state['group_mask'] = ipaddress.ip_network('/'.join(group[1].split()), strict=False).prefixlen
            return []
        m = re.fullmatch(r'\[(\d+)/(\d+)\] via (\S+?)(,.*)?', value)
        if m and state['prefix']:
            return hop(*m.groups())
        m = re.fullmatch(r'([A-Za-z][A-Za-z0-9]?(?: [A-Za-z][A-Za-z0-9]?)?)[*+%]*\s+' + tables___IOS_PREFIX + r'(?:\s+(.*))?', value)
        if not m:
            return None
        state.update(prefix=None, protocol=None)
        codes = m[1].split()
        if not all(code in tables__IOS_ROUTE_CODES for code in codes):
            return None
        state.update(prefix=prefix_of(m[2]), protocol=tables__IOS_ROUTE_CODES[codes[0]])
        tail = (m[3] or '').strip()
        if not tail:
            return []                       # next hops follow on continuation lines
        d = re.fullmatch(r'is directly connected, (\S+)', tail)
        if d:
            return _services.record('route', prefix=state['prefix'], interface=_services.port(d[1]), protocol=state['protocol'])
        d = re.fullmatch(r'is a summary(?:, [\d:wdhm]+)?, (\S+)', tail)
        if d:
            return _services.record('route', prefix=state['prefix'], interface=_services.port(d[1]), protocol=state['protocol'])
        d = re.fullmatch(r'\[(\d+)/(\d+)\](?: via (\S+?)(,.*)?)?', tail)
        if d:
            return hop(*d.groups()) if d[3] else []
        return None
    return handle


def tables__route_ios_table(text):
    """IOS / IOS XE `show ip route`: legend, "Gateway of last resort", "P is variably subnetted" parents and the
    route lines ("C  P is directly connected, X", "O  P [110/2] via N, age, X", prefix alone + `[ad/m] via` continuation)."""
    state = {'prefix': None, 'protocol': None, 'in_codes': False, 'group_mask': None}

    prefix_of = tables__route_ios_table__prefix_of(state)
    hop = tables__route_ios_table__hop(state)
    handle = tables__route_ios_table__handle(state, hop, prefix_of)
    return _services.scan(text, handle)


def tables__route_ios__prefix_of(raw_prefix):
    if ':' in raw_prefix:
        return str(ipaddress.IPv6Network(raw_prefix, strict=False))
    found = re.fullmatch(r'(\d+\.\d+\.\d+\.\d+)(?:/(\d+)|\s+(\d+\.\d+\.\d+\.\d+))?', raw_prefix)
    if found is None:
        raise ValueError
    if found[2]:
        return str(ipaddress.ip_network(f'{found[1]}/{found[2]}', strict=False))
    if found[3]:
        return str(ipaddress.ip_network(f'{found[1]}/{found[3]}', strict=False))
    return str(ipaddress.ip_network(found[1] + '/32'))      # classful host route without a mask


def tables__route_ios__handle(state, prefix_of):
    def path(interface, next_hop=None):
        # The descriptor's star alone does not establish a best unicast path.
        row = _services.record('route', prefix=state['prefix'], protocol=state['protocol'],
                               next_hop=next_hop, interface=interface, **state['attributes'])
        state['hops'] += 1
        state['descriptor'] = row
        return row

    def handle(raw, value):
        m = re.fullmatch(r'Routing entry for (\S+(?: \d+\.\d+\.\d+\.\d+)?)(?:,.*)?', value)
        if m:
            state.update(prefix=None, protocol=None, hops=0, ipv6_paths=False, attributes={}, descriptor=None)
            state['prefix'] = prefix_of(m[1])
            return []
        if state['prefix'] is None:
            return [] if matches(value, tables__IOS_ROUTE_DETAIL) else None
        m = re.match(r'Known via "([^"]+)"', value)
        if m:
            state.update(protocol=protocol_of(m[1]), attributes={}, descriptor=None)
            for key, number in re.findall(r', (distance|metric) (\d+)(?=,| |$)', value[m.end():]):
                state['attributes']['preference' if key == 'distance' else key] = int(number)
            return []
        metric = re.fullmatch(r'Route metric is (\d+)(?:,.*)?', value)
        if metric:
            if state['descriptor'] is not None:
                state['descriptor']['metric'] = int(metric[1])
                state['descriptor'] = None
            return []
        state['descriptor'] = None
        if ':' in state['prefix']:
            if value == 'Routing paths:':
                state['ipv6_paths'] = True
                return []
            if matches(value, (r'Route count is \d+/\d+, share count \d+',
                               r'Last updated [\d:wdhm]+ ago', r'From [0-9a-fA-F:.]+(?:%\S+)?')):
                return []
            if state['ipv6_paths']:
                m = re.fullmatch(r'([0-9a-fA-F:.]+)(?:%[^,\s]+)?, (\S+)', value)
                if m:
                    return path(_services.port(m[2]), str(ipaddress.IPv6Address(m[1])))
                m = re.fullmatch(r'receive via ([A-Za-z][^\s,*]*)', value)
                if m:
                    return path(_services.port(m[1]))
                # Cisco's IPv6 RTBH and SRv6 examples use these exact interface spellings.
                if value == 'directly connected via Null 0':
                    return path('Null0')
                if value == 'directly connected via SR0':
                    return path('SR0')
                m = re.fullmatch(r'directly connected via (\S+)', value)
                if m:
                    return path(_services.port(m[1]))
        m = re.fullmatch(r'\*?\s*directly connected, via (\S+)', value)
        if m:
            return path(_services.port(m[1]))
        m = re.fullmatch(r'\*?\s*(\d+\.\d+\.\d+\.\d+|[0-9a-fA-F:]+)(?:%\S+)?(?:, from \S+)?(?:, [\d:wdhm]+ ago)?(?:, via (\S+))?', value)
        if m and not value.startswith('Route'):
            return path(_services.port(m[2]) if m[2] else None, str(ipaddress.ip_address(m[1])))
        return [] if matches(value, tables__IOS_ROUTE_DETAIL) else None
    return handle


def tables__route_ios(text):
    """IOS / IOS XE IPv4/IPv6 detail lookup: "Routing entry for P[ M]", one record per next hop."""
    if re.search(r'(?m)^Codes: ', text) or re.search(r'(?m)^Gateway of last resort', text):
        return tables__route_ios_table(text)
    state = {'prefix': None, 'protocol': None, 'hops': 0, 'ipv6_paths': False}
    prefix_of = tables__route_ios__prefix_of
    handle = tables__route_ios__handle(state, prefix_of)
    rows, unknown = _services.scan(text, handle)
    if state['prefix'] and not state['hops']:
        rows.append(_services.record('route', prefix=state['prefix'], protocol=state['protocol'], **state['attributes']))
    return rows, unknown


def tables__route_nxos__protocol(value):
    word = value.lower()
    if word == 'is-is' or word.startswith('is-is-'):
        return 'isis'
    word = word.split('-')[0]
    return {'direct': 'connected', 'ospfv3': 'ospf'}.get(word, word)


tables__NXOS_ROUTE_PREFIX = re.compile(r'([0-9a-fA-F:.]+/\d+), ubest/mbest: \d+/\d+(?:, .*)?')
tables__NXOS_ROUTE_PATH = re.compile(
    r'(\*{0,2})via (?:([0-9a-fA-F:.]+)(?:%[^\s,]+)?(?:, ([A-Za-z][^\s,]*))?|([A-Za-z][^\s,]*)), '
    r'\[(\d+)/(\d+)\], [^,]+, ([\w-]+)(?:, .*)?')


def tables__route_nxos__handle(state, protocol):
    def handle(raw, value):
        m = re.fullmatch(r'IP(?:v6)? Rout(?:e Table|ing Table) for VRF "([^"]+)"', value)
        if m:
            state.update(vrf=m[1], prefix=None, unicast=False)
            return []
        if re.fullmatch(r"'\*' denotes best (?:ucast|unicast) next-hop", value):
            state['unicast'] = True
            return []
        if matches(value, (r"'\*' denotes .*", r"'\*\*' denotes .*", r"'\[x/y\]' denotes .*", r"'%<string>' in via output .*",
                           r"'%<string>'.*", r"'\[x/y\]'.*", r"'\*'.*", r'Route not found')):
            return []
        m = tables__NXOS_ROUTE_PREFIX.fullmatch(value)
        if m:
            state['prefix'] = None
            state['prefix'] = str(ipaddress.ip_network(m[1], strict=False))
            return []
        m = tables__NXOS_ROUTE_PATH.fullmatch(value)
        if m and state['prefix']:
            marker, address, port, interface, preference, metric, source = m.groups()
            name = protocol(source)
            gateway = str(ipaddress.ip_address(address)) if address and name not in ('connected', 'local') else None
            interface = port or interface
            return _services.record('route', prefix=state['prefix'], next_hop=gateway,
                                    interface=_services.port(interface) if interface else None,
                                    protocol=name, vrf=state['vrf'], preference=int(preference), metric=int(metric),
                                    best=marker == '*' if state['unicast'] else None)
        return None
    return handle


def tables__route_nxos(text):
    state = {'prefix': None, 'vrf': None, 'unicast': False}
    handle = tables__route_nxos__handle(state, tables__route_nxos__protocol)
    record_lines = []
    rows, unknown = _services.scan(text, handle, record_lines=record_lines)
    # Match paths to individual prefix occurrences, including repeats across VRFs.
    paths = set(record_lines)
    rejected = {item['line'] for item in unknown}
    pending = None
    for number, raw in enumerate(text.splitlines(), 1):
        if number in paths:
            pending = None
        elif number not in rejected and tables__NXOS_ROUTE_PREFIX.fullmatch(raw.strip()):
            if pending:
                unknown.append(pending)
            pending = {'line': number, 'text': raw}
    if pending:
        unknown.append(pending)
    return rows, sorted(unknown, key=lambda item: item['line'])


def tables__cisco(table, text, style='ios'):
    if table == 'ospf_neighbor':
        return tables__ospf_neighbors(text, style=style)
    if table == 'bgp_peer':
        return tables__bgp_peers(text, style=style)
    if table == 'lag':
        return tables__lag_summary(text, style)
    if table == 'stp_port':
        return tables__stp_tree(text, style)
    if table == 'lldp_neighbor':
        return tables__cisco_lldp(text, style)
    if table == 'route':
        return tables__route_nxos(text) if style == 'nxos' else tables__route_ios(text)
    if table == 'interface':
        return tables__status_table(text)
    if table == 'vlan':
        return tables__vlan_sections(text, style)
    if table == 'mac_entry':
        return tables__mac_nxos(text) if style == 'nxos' else tables__mac_ios(text)
    return tables__neighbors(text, style=style)


def register_parsers(services):
    """Bind the shared scanners once and publish IOS before any family clones it."""
    global _services
    _services = services
    BINDINGS, PARSERS = services.BINDINGS, services.PARSERS
    for _profile in ('cisco_ios', 'cisco_xe'):
        BINDINGS[_profile] = {'interface': 'interfaces', 'vlan': 'vlans', 'mac_entry': 'mac_table',
                              'neighbor_l3': 'arp_table', 'neighbor_l3_v6': 'ipv6_neighbors',
                              'lldp_neighbor': 'lldp_neighbors', 'route': 'route_lookup', 'route_v6': 'ipv6_route_lookup',
                              'route_all': 'route_table', 'ospf_neighbor': 'ospf_neighbors', 'bgp_peer': 'bgp_summary',
                              'lag': 'lag_summary', 'stp_port': 'stp_tree'}
        PARSERS[_profile] = tables__cisco

    BINDINGS['cisco_nxos'] = dict(BINDINGS['cisco_ios'])
    PARSERS['cisco_nxos'] = lambda table, text: tables__cisco(table, text, 'nxos')


def ios_bindings(services):
    return services.BINDINGS['cisco_ios']


# NX-OS shares the Cisco detail layout with two vPC port annotations.
def tables___nxos_stp(table, text):
    return registry.layer(Family.CISCO, "read.ios_ports").stp(table, text, nxos=True)


def tables___nxos_optics(table, text):
    return registry.layer(Family.CISCO, "read.ios_ports")._optics_rows(table, text, nxos=True)


def tables___nxos_lacp(table, text):
    PORT_STATE_BITS = registry.layer(Family.CISCO, "read.ios_ports").PORT_STATE_BITS

    # These counters and state values appear in both the valid-member and
    # unconfigured-port responses. A timestamp of 1970 is printed in the latter.
    patterns = {
        'port': r'Interface (Ethernet[0-9/]+) is (.+)',
        'group': r'Channel group is ([0-9]+) port channel is *(Po[0-9]+)?',
        'pdus_sent': r'PDUs sent: ([0-9]+)',
        'pdus_received': r'PDUs rcvd: ([0-9]+)',
        'actor': r'Actor Oper State=([0-9]{1,3})',
        'partner': r'Partner Oper State=([0-9]{1,3})',
        'aggregate': r'Aggregate or Individual\(True=1\)= ([12])',
    }
    found = {key: re.findall(r'(?m)^[ \t]*' + pattern + r'[ \t]*$', text) for key, pattern in patterns.items()}
    if any(len(matches) != 1 for matches in found.values()):
        return [], [{'line': 1, 'text': 'incomplete or ambiguous NX-OS LACP interface response'}]
    name, state = found['port'][0]
    group, channel = found['group'][0]
    actor, partner = (int(found[key][0]) for key in ('actor', 'partner'))
    if actor > 255 or partner > 255 or bool(int(group)) != bool(channel):
        return [], [{'line': 1, 'text': 'contradictory NX-OS LACP interface response'}]
    flags = [key for bit, key in PORT_STATE_BITS if actor & bit]
    bundled = bool(int(group)) and found['aggregate'][0] == '1' and (actor & 0x38) == 0x38
    reason = None
    if not int(group):
        reason = 'no channel group'
    elif found['aggregate'][0] != '1':
        reason = 'device reports an individual link'
    elif not actor & 8:
        reason = 'actor is out of sync'
    elif not bundled:
        reason = 'actor is not collecting or distributing'
    values = dict(port=_services.port(name), group=int(group), state=state.strip(), bundled=bundled, port_state=actor,
                  port_state_flags=flags, mode='active' if actor & 1 else 'passive', reason=reason,
                  port_channel=channel or None, partner_state=partner,
                  pdus_sent=int(found['pdus_sent'][0]), pdus_received=int(found['pdus_received'][0]))
    extra = ('port_channel', 'partner_state', 'pdus_sent', 'pdus_received')
    return [_services.record(table, **values) | {key: values[key] for key in extra}], []


def tables__nxos_ospfv3_neighbors(table, text):
    """NX-OS OSPFv3 shows the link-local neighbor address on a continuation."""
    vrf, pending = None, None
    rows, unknown = [], []
    for number, raw in enumerate(text.splitlines(), 1):
        value = raw.strip()
        if not value:
            continue
        match = re.fullmatch(r'OSPFv3 Process ID \S+ VRF (\S+)', value)
        if match:
            vrf = match[1]
            continue
        if matches(value, (r'Total number of neighbors: \d+', r'Neighbor ID\s+Pri\s+State\s+Up Time\s+Interface ID\s+Interface')):
            continue
        match = re.fullmatch(r'(\d+\.\d+\.\d+\.\d+)\s+\d+\s+(\w+)/(DR|BDR|DROTHER|-)\s+\S+\s+\d+\s+(\S+)', value)
        if match and vrf is not None:
            if pending:
                unknown.append(pending[1])
            pending = (match, {'line': number, 'text': raw})
            continue
        match = re.fullmatch(r'Neighbor address ([0-9A-Fa-f:]+)', value)
        if match and pending:
            peer, evidence = pending
            try:
                address = str(ipaddress.IPv6Address(match[1]))
                rows.append(_services.record(table, neighbor_id=str(ipaddress.IPv4Address(peer[1])), address=address,
                                   interface=_services.port(peer[4]), state=peer[2].lower(),
                                   role=None if peer[3] == '-' else peer[3], vrf=vrf))
            except ValueError:
                unknown.extend((evidence, {'line': number, 'text': raw}))
            pending = None
            continue
        unknown.append({'line': number, 'text': raw})
    if pending:
        unknown.append(pending[1])
    return rows, unknown


tables__NXOS_LOOKUPS = frozenset({'arp_lookup', 'arp_lookup_vrf', 'ipv6_neighbor_lookup', 'ipv6_neighbor_lookup_vrf'})
tables__NXOS_NEIGHBOR_QUERIES = tables__NXOS_LOOKUPS | {'arp_table_vrf', 'ipv6_neighbors_vrf'}
tables__NXOS_SCOPED_TABLES = tables__NXOS_LOOKUPS | {'mac_table_address', 'mac_table_vlan', 'dhcp_snooping_binding'}


def tables___nxos_mac_scope(table, text):
    rows, unknown = tables__mac_nxos(text, include_remote=True)
    if not re.search(r'(?m)^[ \t]*VLAN[ \t]+MAC Address[ \t]+Type[ \t]+age[ \t]+Secure[ \t]+NTFY[ \t]+Ports[ \t]*\r?$', text):
        unknown.append({'line': 1, 'text': 'NX-OS MAC table header is missing'})
    return rows, unknown


def tables___nxos_neighbor_scope__nd_line(vrf, table):
    def nd_line(raw, value):
        nonlocal vrf
        header = re.fullmatch(r'IPv6 Adjacency Table for VRF (\S+)', value)
        if header:
            vrf = header[1]
            return []
        if re.fullmatch(r'(?:Flags:.*|(?:[\#GR]|CP|PS|RO|CC)\s*-\s+.*|'
                        r'Total number of entries:\s*\d+|Address\s+Age\s+MAC Address\s+Pref Source\s+Interface(?:\s+Flags)?)', value):
            return []
        row = re.fullmatch(rf'(\S+)\s+\S+\s+({MAC}|INCOMPLETE)\s+\d+\s+\S+\s+(\S+)'
                           r'(?:\s+(?:[#GR]|CP|PS|RO|CC))*', value)
        if not row or vrf is None:
            return None
        iface = _services.port(row[3])
        return _services.record(table, ip=str(ipaddress.IPv6Address(row[1])), interface=iface, vlan_id=vlan(iface),
                      mac=None if row[2] == 'INCOMPLETE' else _services.normalize_mac(row[2]), vrf=vrf)
    return nd_line


def tables___nxos_neighbor_scope(table, text):
    # NX-OS wraps a long IPv6 address onto its own line above the rest of its row.
    text = re.sub(r'(?m)^([0-9a-fA-F]{0,4}:[0-9a-fA-F:]{1,38})[ \t]*\r?\n[ \t]+(?=\d)', r'\1 ', text)
    if tables__ipv6_table(text):
        vrf = None
        nd_line = tables___nxos_neighbor_scope__nd_line(vrf, table)

        rows, unknown = _services.scan(text, nd_line)
    else:
        rows, unknown = tables__arp_rows(text, 'nxos', nxos_bare_header=True)
    totals = re.findall(r'(?m)^Total number of entries:[ \t]*(\d{1,10})[ \t]*\r?$', text)
    if not totals or sum(map(int, totals)) != len(rows):
        unknown.append({'line': 1, 'text': 'NX-OS neighbor entry total is missing or disagrees with the rows'})
    if not re.search(r'(?m)^Address\s+Age\s+MAC Address\s+', text):
        unknown.append({'line': 1, 'text': 'NX-OS neighbor table header is missing'})
    return rows, unknown


def tables___nxos_dhcp_bindings(table, text):
    return _services.switch_dhcp.nxos_bindings(text, _services.port)


tables__IOS_FORWARDING_TABLES = {
    **dict.fromkeys(('mac_table_address', 'mac_table_interface', 'mac_table_vlan'), 'mac_entry'),
    **dict.fromkeys(('arp_lookup', 'arp_lookup_vrf', 'arp_table_vrf', 'vrf_arp_table',
                     'ipv6_neighbors_interface', 'ipv6_neighbors_vrf', 'ipv6_neighbors_interface_vrf'), 'neighbor_l3'),
    'dhcp_snooping_binding': 'dhcp_binding',
}


def tables___ios_forwarding_scope(query, command, rows):
    parts = command.split()
    selector = None
    if 'vrf' in parts:
        vrf = parts[parts.index('vrf') + 1]
        for row in rows:
            row['vrf'] = vrf
    if query == 'mac_table_address':
        selector = 'mac', _services.normalize_mac(parts[-1])
    elif query == 'mac_table_vlan':
        selector = 'vlan_id', int(parts[-1])
    elif query == 'mac_table_interface':
        selector = 'port', _services.port(parts[-1])
    elif query in ('arp_lookup', 'arp_lookup_vrf'):
        selector = 'ip', str(ipaddress.IPv4Address(parts[-1]))
    elif query in ('ipv6_neighbors_interface', 'ipv6_neighbors_interface_vrf'):
        selector = 'interface', _services.port(parts[-1])
    if selector and any(row[selector[0]] != selector[1] for row in rows):
        return [{'line': 1, 'text': 'IOS response does not match the command selector'}]
    return []


def tables___ios_scoped_mac(table, text):
    rows, unknown = tables__mac_ios(text)
    totals = re.findall(r'(?mi)^\s*Total Mac Addresses for this criterion:[ \t]*(\d+)[ \t]*$', text)
    entries = re.findall(r'(?mi)^[ \t]*(?:\d+|All)[ \t]+(?:' + MAC + r')[ \t]+\S+[ \t]+\S+', text)
    header = re.search(r'(?mi)^[ \t]*Vlan[ \t]+Mac Address[ \t]+Type[ \t]+Ports?[ \t]*$', text)
    # IOSvL2 omits the total when there are no entries.
    if not header or len(totals) > 1 or (totals or entries) and (not totals or int(totals[0]) != len(entries)):
        unknown.append({'line': 1, 'text': 'IOS MAC table header or entry total could not be verified'})
    return rows, unknown


def tables___ios_scoped_neighbors(table, text):
    rows, unknown = tables__neighbors(text, 'ios')
    header = r'(?mi)^[ \t]*(?:Protocol[ \t]+Address[ \t]+Age|IPv6 Address[ \t]+Age)\b'
    totals = re.findall(r'(?mi)^[ \t]*Total (?:number of )?entries:[ \t]*(\d+)[ \t]*$', text)
    if not re.search(header, text) or totals and sum(map(int, totals)) != len(rows):
        unknown.append({'line': 1, 'text': 'IOS neighbor table header or entry total could not be verified'})
    return rows, unknown


tables___NXOS_ACL_FAMILIES = {
    'access_lists': 'ipv4', 'ipv4_access_lists': 'ipv4', 'ipv4_access_lists_summary': 'ipv4',
    'ipv6_access_lists': 'ipv6', 'ipv6_access_lists_summary': 'ipv6',
    'mac_access_lists': 'mac', 'mac_access_lists_summary': 'mac',
}


def tables___nxos_acl__finished(summary, acl, seen):
    return not summary or acl is None or {'total_entries', 'configured_interfaces', 'active_interfaces'} <= seen


def tables___nxos_acl(text, family, name, summary):
    acl = None
    section = None
    seen = set()
    complete = True
    records, unknown = [], []
    family_label = {'ipv4': 'IPV4 ACL' if summary else 'IP access list',
                    'ipv6': 'IPV6 ACL' if summary else 'IPv6 access list',
                    'mac': 'MAC ACL' if summary else 'MAC access list'}[family]

    def finished():
        return tables___nxos_acl__finished(summary, acl, seen)

    for number, raw in enumerate(text.splitlines(), 1):
        line = raw.strip()
        if not line:
            continue
        header = re.fullmatch(re.escape(family_label) + r'\s+(\S+)', line)
        if header:
            complete = complete and finished() and (name is None or header[1] == name)
            acl = {'family': family, 'name': header[1], 'statistics_enabled': False}
            if summary:
                acl.update(total_entries=None, configured_interfaces=[], active_interfaces=[])
            else:
                acl['entries'] = []
            records.append(acl)
            section = None
            seen = set()
            continue
        if acl is None:
            unknown.append({'line': number, 'text': raw})
            continue
        if line == ('Statistics enabled' if summary else 'statistics per-entry'):
            acl['statistics_enabled'] = True
            continue
        if summary:
            section_name = {'Configured on interfaces:': 'configured_interfaces',
                            'Active on interfaces:': 'active_interfaces'}.get(line)
            count = re.fullmatch(r'Total ACEs Configured:\s*(\d+)', line)
            binding = re.fullmatch(r'(\S+)\s+-\s+(ingress|egress)\s+\(([^()]+)\)', line)
            if section_name and section_name not in seen:
                section = section_name
                seen.add(section)
                continue
            if count and 'total_entries' not in seen:
                acl['total_entries'] = int(count[1])
                seen.add('total_entries')
                continue
            if binding and section:
                acl[section].append({'interface': binding[1], 'direction': binding[2], 'type': binding[3]})
                continue
        else:
            ace = re.fullmatch(r'(\d+)\s+(permit|deny|remark)\s+(.+)', line)
            if ace:
                rule, hits = ace[3], None
                count = re.search(r'\s+\[match=(\d+)\]$', rule) if ace[2] != 'remark' else None
                if count:
                    rule, hits = rule[:count.start()], int(count[1])
                elif ace[2] != 'remark' and '[match=' in rule:
                    unknown.append({'line': number, 'text': raw})
                    continue
                acl['entries'].append({'sequence': int(ace[1]), 'action': ace[2], 'rule': rule, 'hit_count': hits})
                continue
            if re.fullmatch(r'fragments (?:permit-all|deny-all)', line):
                acl['fragment_policy'] = line.split()[1]
                continue
        unknown.append({'line': number, 'text': raw})
    return records, unknown, complete and finished() and bool(records) and not unknown


def tables__parse_nxos_forwarding(query, text, parameters, state):
    """Parse redacted CLI output. Keep recognized records when another line is incomplete."""
    if state not in ('ok', 'empty'):
        return None
    if state == 'empty':
        if query not in tables___NXOS_ACL_FAMILIES and query not in {
            'arp_inspection_statistics', 'arp_inspection_statistics_vlan',
        }:
            return None
        records, unknown, complete = [], [], True
    elif query in tables___NXOS_ACL_FAMILIES:
        records, unknown, complete = tables___nxos_acl(text, tables___NXOS_ACL_FAMILIES[query],
                                                parameters.get('name'), query.endswith('_summary'))
    else:
        if query == 'dhcp_snooping_status':
            fields, complete = _services.switch_dhcp.nxos_snooping(text)
        elif query == 'dhcp_relay_status':
            fields, complete = _services.switch_dhcp.nxos_relay(text)
        elif query in ('dhcp_snooping_statistics', 'dhcp_relay_statistics'):
            fields, complete = _services.switch_dhcp.nxos_dhcp_counters(text, relay=query == 'dhcp_relay_statistics')
        elif query in ('arp_inspection_statistics', 'arp_inspection_statistics_vlan'):
            fields, complete = _services.switch_dhcp.nxos_dai(text, parameters.get('vlan_id'))
        else:
            return None
        records, unknown = fields if isinstance(fields, list) else [fields], []
    status = ('ok' if records else 'empty') if complete else 'incomplete'
    result = _services.response_envelope('cisco_nxos', status, [_services.source_record(query, text, status)], identity_coverage=False)
    result.update(records=records, unparsed=unknown, coverage={'complete': complete, 'parsed_records': len(records),
                                                               'unparsed_lines': len(unknown), 'missing_fields': []})
    return result


tables___NXOS_QOS_INTERFACE = r'Eth(?:ernet)?\d+/\d+(?:/\d+)?'
tables___NXOS_QOS_SLOT = r'slot\s+\d+'
tables___NXOS_QUEUE_COUNTERS = {
    'Tx Pkts': 'tx_packets',
    'Tx Byts': 'tx_bytes',
    'Dropped Pkts': 'dropped_packets',
    'Dropped Byts': 'dropped_bytes',
    'Tail Drop Pkts': 'tail_drop_packets',
    'Tail Drop Byts': 'tail_drop_bytes',
    'WRED/AFD & Tail Drop Pkts': 'wred_afd_tail_drop_packets',
    'WRED/AFD & Tail Drop Byts': 'wred_afd_tail_drop_bytes',
    'WD & Tail Drop Pkts': 'watchdog_tail_drop_packets',
    'Q Depth Byts': 'depth_bytes',
}
tables___NXOS_QUEUE_TRAFFIC = {'Unicast': 'unicast', 'OOBFC Unicast': 'oobfc_unicast', 'Multicast': 'multicast'}


def tables___nxos_qos_queues__handle(queue, port_seen, traffic, span, interface, schedule, groups):
    def handle(raw, value):
        nonlocal queue, port_seen, traffic, span
        heading = re.fullmatch(rf'Egress Queuing for ({tables___NXOS_QOS_INTERFACE}) \[[^\]]+\]', value)
        if heading and not port_seen and _services.port(heading[1]) == interface:
            port_seen = True
            return []
        if re.fullmatch(tables___NXOS_QOS_SLOT, value):
            return []
        if not port_seen:
            return None
        if re.fullmatch(r'QoS-Group#\s+Bandwidth%\s+PrioLevel\s+Shape(?:\s+QLimit)?|Min\s+Max\s+Units', value):
            return []
        scheduling = re.fullmatch(r'(\d+)\s+(\d+|-)\s+(\d+|-)\s+\S+\s+\S+\s+\S+(?:\s+\d+\(D\))?', value)
        if scheduling and queue is None:
            group = int(scheduling[1])
            if group in schedule:
                return None
            schedule[group] = {
                'bandwidth_percent': int(scheduling[2]) if scheduling[2] != '-' else None,
                'priority_level': int(scheduling[3]) if scheduling[3] != '-' else None,
            }
            return []
        if value.startswith('|') and value.endswith('|'):
            cells = [cell.strip() for cell in value[1:-1].split('|')]
            heading = re.fullmatch(r'QOS GROUP (\d+)|(CONTROL|SPAN) QOS GROUP', cells[0])
            if len(cells) == 1 and heading:
                group = int(heading[1]) if heading[1] is not None else heading[2].lower()
                if group in groups:
                    return None
                groups.add(group)
                traffic = []
                queue = {'interface': interface, 'qos_group': group, 'counters': {}}
                if group in schedule:
                    queue.update(schedule[group])
                return [queue]
            if queue is None or span is not None:
                return None
            if not cells[0] and cells[1:] in (['Unicast', 'Multicast'], ['Unicast', 'OOBFC Unicast', 'Multicast']):
                traffic = [tables___NXOS_QUEUE_TRAFFIC[item] for item in cells[1:]]
                return []
            key = tables___NXOS_QUEUE_COUNTERS.get(cells[0])
            if not key or not traffic or len(cells) != len(traffic) + 1 or key in queue['counters']:
                return None
            queue['counters'][key] = dict(zip(traffic, map(int, cells[1:]), strict=True))
            return []
        if value == 'Per Slice Egress SPAN Statistics':
            span = {'interface': interface, 'section': 'per_slice_egress_span', 'counters': {}}
            return [span]
        if span is not None:
            counter = re.fullmatch(r'(SPAN (?:Copies Tail Drop|Input Queue Drop|Copies/Transit Tail Drop|Input Desc Drop))\s+Pkts\s+(\d+)', value)
            if counter:
                span['counters']['_'.join(counter[1].lower().replace('/', ' ').split()) + '_packets'] = int(counter[2])
                return []
        return None
    return handle, lambda: span


def tables___nxos_qos_queues(text, interface):
    queue = None
    port_seen = False
    schedule = {}
    groups = set()
    span = None
    traffic = []

    handle, final_state = tables___nxos_qos_queues__handle(queue, port_seen, traffic, span, interface, schedule, groups)

    rows, unknown = _services.scan(text, handle)
    span = final_state()
    if rows and re.search(r'(?m)^[ \t]*\|[^\n]+\|[ \t]*(?:\n[ \t]*)*\Z', text):
        unknown.append({'line': len(text.splitlines()), 'text': 'NX-OS queue table footer is missing'})
    queue_rows = [row for row in rows if 'qos_group' in row]
    mandatory = {'tx_packets', 'tx_bytes'}
    missing = []
    if not queue_rows or set(schedule) != {group for group in groups if isinstance(group, int)}:
        missing.append('queue_groups')
    if any(not mandatory <= row['counters'].keys() or isinstance(row['qos_group'], int) and not (
        {'dropped_packets', 'tail_drop_packets', 'wred_afd_tail_drop_packets'} & row['counters'].keys()
    ) for row in queue_rows):
        missing.append('queue_counters')
    if span is not None and len(span['counters']) != 4:
        missing.append('span_counters')
    return rows, unknown, missing


def tables___nxos_qos_policy__handle(stats, port_seen, policy, policy_class, interface):
    def handle(raw, value):
        nonlocal stats, port_seen, policy, policy_class
        state = re.fullmatch(r'Global statistics status\s*:\s*(enabled|disabled)', value)
        if state and stats is None:
            stats = state[1] == 'enabled'
            return []
        if re.fullmatch(tables___NXOS_QOS_INTERFACE, value) and not port_seen and _services.port(value) == interface:
            port_seen = True
            return []
        if not port_seen:
            return None
        service = re.fullmatch(r'Service-policy \((qos|queuing|network-qos)\) (input|output):\s+(\S+)', value)
        if service:
            policy = {'interface': interface, 'policy_type': service[1], 'direction': service[2],
                      'name': service[3], 'statistics_enabled': stats, 'classes': []}
            policy_class = None
            return [policy]
        if policy is None:
            return None
        index = re.fullmatch(r'SNMP Policy Index:\s+(\d+)', value)
        if index and policy_class is None:
            policy['snmp_policy_index'] = int(index[1])
            return []
        class_map = re.fullmatch(r'Class-map \((qos|queuing|network-qos)\):\s+(\S+)\s+\((match-any|match-all)\)', value)
        if class_map and class_map[1] == policy['policy_type']:
            policy_class = {'name': class_map[2], 'match_mode': class_map[3], 'rules': [], 'counters': {}}
            policy['classes'].append(policy_class)
            return []
        if policy_class is None or not raw[:1].isspace():
            return None
        if re.fullmatch(r'(?:(?:match|set|police|shape|queue-limit|random-detect)\s+.+|'
                        r'priority level \d+|bandwidth (?:remaining )?percent \d+)', value):
            policy_class['rules'].append(value)
            return []
        counter = re.fullmatch(r'((?:Match|Transmitted|Dropped) (?:Packets|Bytes))\s*:\s*(\d+)', value, re.I)
        if counter:
            policy_class['counters']['_'.join(counter[1].lower().split())] = int(counter[2])
            return []
        return None
    return handle, lambda: (stats, port_seen)


def tables___nxos_qos_policy(text, interface):
    stats = None
    port_seen = False
    policy = None
    policy_class = None

    handle, final_state = tables___nxos_qos_policy__handle(stats, port_seen, policy, policy_class, interface)

    rows, unknown = _services.scan(text, handle)
    stats, port_seen = final_state()
    missing = []
    if stats is None or not port_seen or not rows:
        missing.append('interface_policy')
    if any(not row['classes'] or any(not (item['rules'] or item['counters']) for item in row['classes'])
           for row in rows):
        missing.append('policy_classes')
    return rows, unknown, missing


def tables___nxos_pfc__handle(header, ports):
    def handle(_raw, value):
        nonlocal header
        if re.fullmatch(tables___NXOS_QOS_SLOT, value):
            return []
        if re.fullmatch(r'Port\s+Mode\s+Oper\s*\(VL bmap\)\s+RxPPP\s+TxPPP', value, re.I):
            header = True
            return []
        row = re.fullmatch(rf'({tables___NXOS_QOS_INTERFACE})\s+(Auto|On|Off)\s+(On|Off)'
                           r'(?:\s+\((\d+)\))?\s+(\d+)\s+(\d+)', value, re.I)
        if not header or not row or _services.port(row[1]) in ports:
            return None
        interface = _services.port(row[1])
        ports.add(interface)
        return [{'interface': interface, 'admin_mode': row[2].lower(), 'oper_mode': row[3].lower(),
                 'vl_bitmap': int(row[4]) if row[4] is not None else None,
                 'rx_pause_frames': int(row[5]), 'tx_pause_frames': int(row[6])}]
    return handle


def tables___nxos_pfc(text):
    header = False
    ports = set()

    handle = tables___nxos_pfc__handle(header, ports)

    rows, unknown = _services.scan(text, handle)
    return rows, unknown, [] if rows else ['pfc_counters']


# Only try the column separator at the start of a whitespace run.
tables___NXOS_TCAM_ROW = re.compile(r'([A-Za-z][\w ,()/.:\[\]-]*?)(?<!\s)\s{2,}+(\d++)'
                           r'(?:\s++(?:(\d++)\s++)?(\d++\.\d++)%?)?')
tables___NXOS_CAPACITY_SECTION = re.compile(r'`show [^`]+`')
tables___NXOS_CAPACITY_ACL = re.compile(r'`show (?:system internal|hardware) access-list resource utilization'
                                r'(?: module \d+)?`')


def tables___nxos_tcam__handle(in_acl, module, instance, slot, header, capacity, row_keys):
    def handle(_raw, value):
        nonlocal in_acl, module, instance, slot, header
        if capacity and tables___NXOS_CAPACITY_SECTION.fullmatch(value):
            in_acl = tables___NXOS_CAPACITY_ACL.fullmatch(value) is not None
            module = instance = slot = None
            header = False
            return []
        if capacity and (value == 'Cmd exec error.' or value.startswith('Failed to get ')):
            return None
        if not in_acl:
            return []
        slot_heading = re.fullmatch(r'slot\s+(\d+)', value)
        if slot_heading:
            slot = int(slot_heading[1])
            module = instance = None
            header = False
            return []
        asic = re.fullmatch(r'INSTANCE (0x[0-9a-fA-F]+)', value)
        if asic:
            instance = int(asic[1], 16)
            module = None
            header = False
            return []
        heading = re.fullmatch(r'ACL Hardware Resource Utilization \(Mod (\d+)\)', value)
        if heading and (slot is None or slot == int(heading[1])):
            module = int(heading[1])
            return []
        if module is not None and re.fullmatch(r'Used\s+Free\s+Percent(?:\s+Utilization)?', value):
            header = True
            return []
        if header and value == 'Utilization':
            return []
        if header and value == 'Note: Ingress SUP region includes the Redirect region':
            return []
        row = tables___NXOS_TCAM_ROW.fullmatch(value)
        if not header or not row:
            return None
        resource, used, free, percent = row.groups()
        if percent is None and not re.fullmatch(r'(?:Both|Single) LOU Operands|LOU [\w ]+:', resource):
            return None
        key = module, instance, resource
        if key in row_keys:
            return None
        row_keys.add(key)
        return [{'module': module, 'instance': instance, 'resource': resource, 'used': int(used),
                 'free': int(free) if free is not None else None,
                 'utilization_percent': float(percent) if percent is not None else None}]
    return handle


def tables___nxos_tcam(text, capacity):
    in_acl = not capacity
    module = instance = slot = None
    header = False
    row_keys = set()

    handle = tables___nxos_tcam__handle(in_acl, module, instance, slot, header, capacity, row_keys)

    rows, unknown = _services.scan(text, handle)
    has_regions = any(row['free'] is not None and (
        re.search(r'\b(?:[PRV]ACL|TCAM|ACL|QOS|SUP|SPAN)\b', row['resource'], re.I)
        and not row['resource'].startswith('L4 op labels,')
    ) for row in rows)
    return rows, unknown, [] if has_regions else ['tcam_regions']


def tables__parse_nxos_qos_hardware(query, text, parameters, state, rc):
    """Return available QoS and ACL observations with conservative coverage."""
    slot_only = re.fullmatch(r'\s*(?:slot\s+\d+\s+=+\s*)+(?:Cmd exec error\.\s*)?', text) is not None
    partial_exit = state == 'transport_error' and rc == 244 and (
        query == 'priority_flow_control' and slot_only or
        query == 'tcam_utilization' and text.rstrip().endswith('Cmd exec error.')
        and 'ACL Hardware Resource Utilization (Mod ' in text
    )
    if state != 'ok' and not partial_exit:
        return None
    if query == 'qos_queues':
        records, unknown, missing = tables___nxos_qos_queues(text, _services.port(parameters['interface']))
    elif query == 'qos_policy':
        records, unknown, missing = tables___nxos_qos_policy(text, _services.port(parameters['interface']))
    elif query == 'priority_flow_control':
        records, unknown, missing = tables___nxos_pfc(text)
    else:
        records, unknown, missing = tables___nxos_tcam(text, capacity=query == 'hardware_capacity')

    complete = not (unknown or missing or partial_exit)
    status = 'ok' if complete else 'incomplete'
    warnings = ['device_command_partial'] if partial_exit else []
    result = _services.response_envelope('cisco_nxos', status, [_services.source_record(query, text, status)],
                               warnings=warnings, identity_coverage=False)
    result.update(records=records, unparsed=unknown, coverage={
        'complete': complete, 'parsed_records': len(records), 'unparsed_lines': len(unknown), 'missing_fields': missing,
    })
    return result


tables___NVE_PEER_HEADER = r'Interface\s+Peer-IP\s+State\s+LearnType\s+Uptime\s+Router-Mac'
tables___NVE_VNI_HEADER = r'Interface\s+VNI\s+Multicast-group\s+State\s+Mode\s+Type\s+\[BD/VRF\]\s+Flags'
tables___EVPN_MAC_IP_HEADERS = (
    r'Topology(?: ID)?\s+Mac Address\s+Prod\s+Host IP\s+Next Hop \(s\)',
    r'Topology(?: ID)?\s+Mac Address\s+Host IP\s+Prod\s+Flags\s+Seq No\s+Next-Hops',
)


def tables___nxos_overlay_rows__handle(layout, headers, query):
    def handle(raw, line):
        nonlocal layout
        for index, header in enumerate(headers):
            if re.fullmatch(header, line):
                layout = index
                return []
        if query == 'nve_vni' and matches(line, (r'Codes: CP - Control Plane\s+DP - Data Plane(?:\s+.*)?',
                                                r'(?:UC - Unconfigured|SU - Suppress Unknown Unicast|'
                                                r'Xconn - Crossconnect|MS-IR - Multisite Ingress Replication).*')):
            return []
        if query == 'evpn_mac_ip' and matches(line, (r'Flags\s*-\s*\(Rmac\):Router MAC.*',
                                                    r'\(Dup\):Duplicate.*', r'\(Ps\):Peer Sync.*')):
            return []
        if layout is None:
            return None
        if query == 'nve_peers':
            match = re.fullmatch(r'(nve\d+)\s+(\S+)\s+(Up|Down)\s+(\S+)\s+(\S+)\s+(\S+)', line)
            if match:
                interface, peer, state, learn_type, uptime, mac = match.groups()
                return dict(interface=interface, peer_ip=str(ipaddress.ip_address(peer)), state=state,
                            learn_type=learn_type, uptime=uptime,
                            router_mac=None if mac.lower() in {'n/a', '--'} else _services.normalize_mac(mac))
        elif query == 'nve_vni':
            match = re.fullmatch(r'(nve\d+)\s+(\d+)\s+(\S+)\s+(Up|Down)\s+(\S+)\s+'
                                 r'(L[23])\s+\[([^\]]+)\](?:\s+(.*))?', line)
            if match:
                interface, vni, multicast, state, mode, layer, binding, flags = match.groups()
                return dict(interface=interface, vni=int(vni), state=state, mode=mode, type=layer,
                            multicast_group=None if multicast.lower() in {'n/a', '--'} else str(ipaddress.ip_address(multicast)),
                            bridge_domain=binding if layer == 'L2' else None,
                            vrf=binding if layer == 'L3' else None, flags=flags.split() if flags else [])
        else:
            pattern = (rf'(\d+)\s+({MAC})\s+(?P<producer>\S+)\s+(?P<ip>\S+)\s+(?P<next_hops>.+)'
                       if layout == 0 else rf'(\d+)\s+({MAC})\s+(?P<ip>\S+)\s+(?P<producer>\S+)\s+'
                       r'(?P<flags>\S+)\s+(?P<sequence>\d+)\s+(?P<next_hops>.+)')
            match = re.fullmatch(pattern, line)
            if match:
                fields = match.groupdict()
                fields['ip'] = str(ipaddress.ip_address(fields['ip']))
                if not re.fullmatch(r'Ifindex \d+', fields['next_hops']):
                    ipaddress.ip_address(fields['next_hops'].split()[0].rstrip(','))
                if layout == 1:
                    fields['sequence'] = int(fields['sequence'])
                return dict(topology_id=int(match[1]), mac=_services.normalize_mac(match[2]), **fields)
        return None
    return handle, lambda: layout


def tables___nxos_overlay_rows(query, text):
    headers = {'nve_peers': (tables___NVE_PEER_HEADER,), 'nve_vni': (tables___NVE_VNI_HEADER,),
               'evpn_mac_ip': tables___EVPN_MAC_IP_HEADERS}[query]
    layout = None

    handle, final_state = tables___nxos_overlay_rows__handle(layout, headers, query)

    rows, unknown = _services.scan(text, handle)
    layout = final_state()
    return rows, unknown, layout is not None


tables___NVE_DETAIL_FIELDS = {
    'VPC Capability', 'Local Router MAC', 'Host Learning Mode', 'Source-Interface', 'Anycast-Interface',
    'Source Interface State', 'Anycast Interface State', 'Virtual RMAC Advertisement', 'NVE Flags',
    'Interface Handle', 'Source Interface hold-down-time', 'Source Interface hold-up-time',
    'Remaining hold-down time', 'Virtual Router MAC', 'Interface state', 'Fabric convergence time',
    'Fabric convergence time left', 'ESI multihoming delay-restore time', 'ESI multihoming delay-restore time left',
    'ESI multihoming FRR anycast source IP',
}


def tables___nxos_nve_interface__handle(interface, details):
    def handle(raw, line):
        nonlocal interface
        if match := re.fullmatch(r'Interface: (nve1), State: (\w+), encapsulation: (VXLAN)', line):
            if interface is None:
                interface = dict(interface=match[1], state=match[2], encapsulation=match[3], details=details)
                return interface
            return None
        key, sep, value = line.partition(':')
        if interface is not None and sep and key in tables___NVE_DETAIL_FIELDS and key not in details:
            if value.strip() or key == 'NVE Flags':
                details[key] = value.strip()
                return []
        return None
    return handle


def tables___nxos_nve_interface(text):
    details = {}
    interface = None

    handle = tables___nxos_nve_interface__handle(interface, details)

    rows, unknown = _services.scan(text, handle)
    required = {'Source-Interface', 'Source Interface State', 'Host Learning Mode', 'Interface state'}
    return rows, unknown, required <= details.keys()


def tables___nxos_evpn_summary(text):
    # The existing NX-OS BGP table parser handles wrapped IPv6 neighbors and multiword states.
    filtered = re.sub(r'(?m)^[ \t]*\d+ received paths for inbound soft reconfiguration[ \t]*$', '', text)
    rows, unknown = tables__bgp_peers(filtered, 'nxos')
    contexts = re.findall(r'(?m)^\s*BGP summary information for VRF (\S+), address family L2VPN EVPN\s*$', text)
    counts = re.findall(r'(?m)^\s*BGP table version is \d+, L2VPN EVPN config peers (\d+), capable peers \d+\s*$', text)
    header = re.search(r'(?m)^[ \t]*Neighbor\s+V\s+AS\s+MsgRcvd\s+MsgSent\s+TblVer\s+InQ\s+OutQ\s+Up/Down'
                       r'\s+State/PfxRcd[ \t]*$', text)
    complete = len(contexts) == len(counts) == 1 and int(counts[0]) == len(rows)
    return rows, unknown, complete and (header is not None or not rows)


tables___EVPN_PATH_ATTRIBUTES = (
    r'AS-Path: .+', r'Imported (?:to|from) .+', r'Gateway IP: \S+',
    # The extended community line (route targets) reaches the parser unchanged.
    r'Received (?:label|path-id) \d+', r'Extcommunity: .+', r'Router MAC:\s*\S+',
)


def tables___nxos_evpn_prefix__handle(vrf, rd, route, path):
    def handle(raw, line):
        nonlocal vrf, rd, route, path
        if match := re.fullmatch(r'BGP routing table information for VRF (\S+), address family L2VPN EVPN', line):
            vrf = match[1]
            rd = route = path = None
        elif match := re.fullmatch(r'Route Distinguisher: (\S+)(?:\s+\(L[23]VNI \d+\))?', line):
            rd = match[1]
            route = path = None
        elif match := re.fullmatch(r'BGP routing table entry for (\[(\d+)\]\S+), version (\d+)', line):
            if rd is None or vrf is None:
                return None
            route = dict(vrf=vrf, rd=rd, nlri=match[1], route_type=int(match[2]),
                         version=int(match[3]), paths=[])
            path = None
            return route
        elif route is None:
            return None
        elif match := re.fullmatch(r'Paths: \((\d+) available, (?:best #(\d+)|no best path)\)', line):
            if 'path_count' in route:
                return None
            route.update(path_count=int(match[1]), best_path=int(match[2]) if match[2] else None)
        elif match := re.fullmatch(r'Path type: (.+)', line):
            path = {'description': match[1], 'attributes': []}
            route['paths'].append(path)
        elif match := re.fullmatch(r'(\S+)(?: \(metric \d+\))? from (\S+) \((\S+)\)', line):
            if path is None or 'next_hop' in path:
                return None
            path.update(next_hop=str(ipaddress.ip_address(match[1])), received_from=str(ipaddress.ip_address(match[2])))
        elif re.fullmatch(r'Origin (?:IGP|EGP|incomplete), .*\bweight \d+(?:,.*)?', line, re.I):
            if path is None or 'origin' in path:
                return None
            path['origin'] = line
        elif path is not None and matches(line, tables___EVPN_PATH_ATTRIBUTES):
            path['attributes'].append(line)
        elif not matches(line, (r'Flags: \(.+\).+', r'Multipath: .+', r'Advertised path-id \d+',
                                r'Path-id \d+ (?:not advertised to any peer|advertised to peers:)')):
            return None
        return []
    return handle, lambda: route


def tables___nxos_evpn_prefix(text):
    vrf = rd = route = path = None

    handle, final_state = tables___nxos_evpn_prefix__handle(vrf, rd, route, path)

    rows, unknown = _services.scan(text, handle)
    route = final_state()
    complete = bool(rows) and route is not None and all(
        row.get('path_count') == len(row['paths'])
        and (row['best_path'] is None or 1 <= row['best_path'] <= len(row['paths']))
        and all(path.keys() >= {'next_hop', 'received_from', 'origin'} for path in row['paths'])
        for row in rows
    )
    return rows, unknown, complete


def tables__nxos_overlay_diagnostics(query, text, state):
    """Build records from one redacted NX-OS overlay capture and retain unknown lines."""
    if state == 'empty':
        rows, unknown, shape_complete = [], [], False
    elif query == 'nve_interface_detail':
        rows, unknown, shape_complete = tables___nxos_nve_interface(text)
    elif query == 'evpn_bgp_summary':
        rows, unknown, shape_complete = tables___nxos_evpn_summary(text)
    elif query == 'evpn_bgp_prefix':
        rows, unknown, shape_complete = tables___nxos_evpn_prefix(text)
    else:
        rows, unknown, shape_complete = tables___nxos_overlay_rows(query, text)
    complete = state in {'ok', 'empty'} and shape_complete and not unknown
    if complete:
        state = 'ok' if rows else 'empty'
    elif state in {'ok', 'empty'}:
        state = 'incomplete'
    result = _services.response_envelope('cisco_nxos', state, [_services.source_record(query, text, state)], identity_coverage=False)
    result.update(records=rows, unparsed=unknown, coverage={'complete': complete, 'parsed_records': len(rows),
                                                           'unparsed_lines': len(unknown)})
    return result


def tables__ios_security_diagnostic(profile, query, text, state, parameters):
    """Recognize IOS ACL data and verified empty responses for DHCP/port security."""
    if state not in ('ok', 'empty'):
        return None
    records, unknown = [], []
    if query in ('ipv4_access_lists', 'ipv6_access_lists'):
        records, unknown = tables___ios_acl_rows(text)
    elif not tables___ios_security_empty(profile, query, text, parameters):
        return None
    state = 'unparsed' if unknown else 'ok' if records else 'empty'
    result = _services.response_envelope(profile, state, [_services.source_record(query, text, state)], identity_coverage=False)
    result.update(records=records, unparsed=unknown, coverage={
        'complete': not unknown, 'parsed_records': len(records), 'unparsed_lines': len(unknown),
    })
    return result


def tables___ios_acl_rows__handle(acl):
    def handle(raw, value):
        nonlocal acl
        heading = re.fullmatch(r'(IPv6|Standard IP|Extended IP) access list (\S+)(?: \([^()]+\))*', value)
        if heading:
            family = 'ipv6' if heading[1] == 'IPv6' else 'ipv4'
            acl = {'name': heading[2], 'family': family, 'rules': []}
            return [acl]
        rule = re.fullmatch(r'(?:(\d+) )?((?:permit|deny|remark|evaluate|dynamic)\s+.+?)(?: sequence (\d+))?', value)
        if not raw[0].isspace() or acl is None or not rule:
            return None
        body = rule[2]
        count = re.search(r' \((\d+) match(?:es)?\)$', body)
        seq = rule[1] or rule[3]
        acl['rules'].append({'sequence': int(seq) if seq else None,
                             'rule': body[:count.start()] if count else body,
                             'hits': int(count[1]) if count else None})
        return []
    return handle


def tables___ios_acl_rows(text):
    acl = None

    handle = tables___ios_acl_rows__handle(acl)

    return _services.scan(text, handle)


def tables___ios_security_empty(profile, query, text, parameters):
    lines = [' '.join(line.split()) for line in text.splitlines() if line.strip()]
    if query == 'dhcp_server_binding_address':
        address = parameters.get('address')
        prefixes = ('Address', 'Adddress') if profile == 'cisco_xe' else ('Address',)
        return any(lines == [f'% {prefix} {address} is not in the database.'] for prefix in prefixes)
    if query == 'dhcp_server_bindings':
        columns = 'IP address Client-ID/ Lease expiration Type'
        if profile == 'cisco_xe' and len(lines) == 4 and lines[1] == columns + ' State Interface':
            columns = lines[1]
        return lines == ['Bindings from all pools not associated with VRF:', columns, 'Hardware address/', 'User name']
    if query == 'dhcp_server_conflicts':
        return lines == ['IP address Detection method Detection time VRF']
    if query == 'port_security_addresses':
        return (len(lines) == 8
                and lines[0] == 'Secure Mac Address Table'
                and lines[2:4] == ['Vlan Mac Address Type Ports Remaining Age', '(mins)']
                and all(re.fullmatch(r'-+(?: -+)*', lines[i]) for i in (1, 4, 5))
                and re.fullmatch(r'Total Addresses in System \(excluding one mac per port\) *: 0', lines[6]) is not None
                and re.fullmatch(r'Max Addresses limit in System \(excluding one mac per port\) *: [0-9]+', lines[7]) is not None)
    if query == 'authentication_sessions_interface':
        return lines == ['No sessions match supplied criteria.']
    if query == 'arp_inspection_statistics':
        return lines == ['Source Mac Validation : Disabled', 'Destination Mac Validation : Disabled',
                         'IP Address Validation : Disabled', 'No active or enabled vlans on switch.']
    if query == 'ip_source_guard':
        if profile == 'cisco_xe' and not lines:
            return True
        return len(lines) == 2 and lines[0] == 'Interface Filter-type Filter-mode IP-address Mac-address Vlan' and bool(
            re.fullmatch(r'[- ]+', lines[1]))
    return query in ('dhcp_server_pools', 'dot1x_interface') and not lines


# router diagnostics operational reads use the ssh_read envelope and retain partial, sourced results.
tables___IOS_QOS_PORT = r'[A-Za-z][A-Za-z-]*\d+(?:/\d+)*(?:\.\d+)?'
tables___IOS_QOS_CLASS = re.compile(r'Class-map:\s*(\S+)\s+\(match[- ](?:all|any)\)(?: fragment \S+)?', re.I)
tables___IOS_QOS_POLICY = re.compile(r'Service-policy(?: (input|output))?\s*:\s*(\S+)(?: \(\d+\))?', re.I)
tables___IOS_QOS_COUNTERS = [
    (r'(\d+) packets, (\d+) bytes', ('packets', 'bytes')),
    (r'\d+ (?:seconds?|minute) offered rate (\d+) bps, drop rate (\d+) bps', ('offered_rate_bps', 'drop_rate_bps')),
    (r'\((?:queue )?depth/total drops/no-buffer drops\)\s*(\d+)/(\d+)/(\d+)',
     ('queue_depth', 'total_drops', 'no_buffer_drops')),
    (r'\(pkts output/bytes output\)\s*(\d+)/(\d+)', ('output_packets', 'output_bytes')),
    (r'Packets dropped (\d+) packets/(\d+) bytes', ('dropped_packets', 'dropped_bytes')),
    (r'Priority: .+, b/w exceed drops: (\d+)', ('bandwidth_exceed_drops',)),
]
tables___IOS_QOS_DETAILS = re.compile(
    r'Match:\s*.+|Queueing|queue limit \d+ (?:packets|bytes)|shape \(average\) cir .+|target shape rate \d+'
    r'|bandwidth (?:remaining ratio \d+|\d+% \(\d+ kbps\))|\d+ (?:second|minute) rate \d+ bps'
    r'|QoS Set|(?:cos|dscp) \w+|No packet marking statistics available|Account QoS statistics', re.I,
)
tables___IOS_QOS_POLICER_ACTION = r'(?:transmit|drop|set-[\w-]+(?: [\w./-]+)*)'
tables___IOS_QOS_POLICER_COUNTER = re.compile(
    rf'(conformed|exceeded|violated) (\d+) packets, (\d+) bytes; actions?:(?:\s+({tables___IOS_QOS_POLICER_ACTION}))?', re.I,
)
tables___IOS_QOS_POLICER_LIMIT = re.compile(
    r'cir \d+ bps, (?:bc \d+ bytes|conform-burst \d+)'
    r'(?:, (pir) \d+(?: bps)?, (?:be \d+ bytes|peak-burst \d+)|, be \d+ bytes)?'
    r'|(pir) \d+ bps, be \d+ bytes', re.I,
)
tables___IOS_QOS_POLICER_RATES = re.compile(
    r'conformed \d+ bps, exceed(?:ed)? \d+ bps(?:,? (violate(?:d)? \d+ bps))?', re.I,
)


def tables___ios_qos_policer(lines, *, classic_ios):
    outcomes, unknown = {}, []
    required = {'conformed', 'exceeded'}
    actions = None
    action_indent = 0
    for number, indent, line in lines:
        if match := tables___IOS_QOS_POLICER_COUNTER.fullmatch(line):
            outcome, packets, octets, action = match.groups()
            outcome = outcome.lower()
            actions = None
            if outcome in outcomes:
                unknown.append(number)
                continue
            action_indent = indent
            entry = {'packets': int(packets), 'bytes': int(octets), 'actions': [action] if action else []}
            outcomes[outcome] = entry
            if action is None:
                actions = entry['actions']
        elif actions is not None and indent > action_indent and re.fullmatch(tables___IOS_QOS_POLICER_ACTION, line, re.I):
            actions.append(line)
        else:
            actions = None
            if limit := tables___IOS_QOS_POLICER_LIMIT.fullmatch(line):
                if limit[1] or limit[2]:
                    required.add('violated')
            elif rates := tables___IOS_QOS_POLICER_RATES.fullmatch(line):
                if classic_ios and rates[1]:
                    required.add('violated')
            else:
                unknown.append(number)
    return outcomes, unknown, required <= outcomes.keys() and all(entry['actions'] for entry in outcomes.values())


def tables___ios_qos_policy(lines, interface, *, classic_ios=False):
    records, unknown, policies = [], [], []
    active = None
    class_indent = 0
    queueing = set()
    policers = {}
    policer_indent = None
    complete = True
    port = _services.normalize_port(interface)['name']
    for number, raw in lines:
        line = raw.strip()
        indent = len(raw.expandtabs()) - len(raw.expandtabs().lstrip())
        if policer_indent is not None and indent <= policer_indent:
            policer_indent = None
        if re.fullmatch(tables___IOS_QOS_PORT, line):
            if _services.normalize_port(line)['name'].lower() != port.lower():
                return [], [number], False
            continue
        while policies and indent <= policies[-1][0]:
            complete &= policies.pop()[3]
            active = None
        if policy := tables___IOS_QOS_POLICY.fullmatch(line):
            policer_indent = None
            direction = policy[1] or (policies[-1][1] if policies else None)
            if direction is None:
                unknown.append(number)
                continue
            policies.append([indent, direction.lower(), policy[2], False])
            active = None
        elif (match := tables___IOS_QOS_CLASS.fullmatch(line)) and policies:
            policer_indent = None
            policies[-1][3] = True
            active = {'interface': port, 'direction': policies[-1][1],
                      'policy_path': [item[2] for item in policies], 'class_name': match[1]}
            class_indent = indent
            records.append(active)
        elif active is not None and indent >= class_indent:
            index = len(records) - 1
            if policer_indent is not None:
                policers[index].append((number, indent, line))
                continue
            if line.casefold() == 'police:' and index not in policers:
                policer_indent = indent
                policers[index] = []
                continue
            if line.casefold() == 'queueing':
                queueing.add(index)
            for pattern, fields in tables___IOS_QOS_COUNTERS:
                if match := re.fullmatch(pattern, line, re.I):
                    # Deeper packet counters under Match describe the criterion, not the class.
                    active.update({name: int(value) for name, value in zip(fields, match.groups())
                                   if name not in active})
                    break
            else:
                if not tables___IOS_QOS_DETAILS.fullmatch(line):
                    unknown.append(number)
        else:
            unknown.append(number)
    complete &= bool(records) and all(item[3] for item in policies)
    complete &= all({'packets', 'bytes', 'drop_rate_bps'} <= row.keys() for row in records)
    complete &= all({'total_drops', 'dropped_packets'} & records[index].keys() for index in queueing)
    for index, block in policers.items():
        records[index]['policer'], unparsed, finished = tables___ios_qos_policer(block, classic_ios=classic_ios)
        unknown.extend(unparsed)
        complete &= finished
    return records, sorted(unknown), complete


def tables___ios_qos_queues(lines, interface):
    records, unknown = {}, []
    category = None
    complete = True
    port = _services.normalize_port(interface)['name']
    policer = None
    header = re.fullmatch(rf'({tables___IOS_QOS_PORT})(?: \(All statistics are in packets\))?', lines[0][1].strip(), re.I)
    if not header or _services.normalize_port(header[1])['name'].lower() != port.lower():
        return [], [lines[0][0]], False
    for number, raw in lines[1:]:
        line = raw.strip()
        if match := re.fullmatch(r'output queues (enqueued|dropped):', line, re.I):
            category = match[1].lower()
        elif (match := re.fullmatch(r'queue (\d+):\s+(\d+)\s+(\d+)\s+(\d+)', line, re.I)) and category:
            row = records.setdefault(int(match[1]), {'interface': port, 'queue': int(match[1])})
            complete &= category not in row
            row[category] = [int(value) for value in match.groups()[1:]]
        elif match := re.fullmatch(r'Policer:\s+Inprofile:\s*(\d+)\s+OutofProfile:\s*(\d+)', line, re.I):
            policer = {'interface': port, 'policer_in_profile': int(match[1]), 'policer_out_of_profile': int(match[2])}
        elif not re.fullmatch(r'(?:dscp|cos):\s*(?:incoming|outgoing)|-+|'
                              r'\d+\s*-\s*\d+\s*:\s*\d+(?:\s+\d+)*|'
                              r'queue:\s+threshold1\s+threshold2\s+threshold3', line, re.I):
            unknown.append(number)
    # The documented Catalyst format has four egress queues, with three thresholds each.
    complete &= set(records) == {0, 1, 2, 3} and all({'enqueued', 'dropped'} <= row.keys() for row in records.values())
    return [*records.values(), *([policer] if policer else [])], unknown, complete and policer is not None


tables___XE_FED_COLUMNS = {
    'Enqueue': ('Buffers', 'Enqueue-TH0', 'Enqueue-TH1', 'Enqueue-TH2', 'Qpolicer'),
    'Drop': ('Drop-TH0', 'Drop-TH1', 'Drop-TH2', 'SBufDrop', 'QebDrop', 'QpolicerDrop'),
}


def tables___xe_fed_qos_queues(lines, interface):
    records, unknown = {}, []
    queues = {'Enqueue': set(), 'Drop': set()}
    section, port, column_count = None, None, 0
    sections = set()
    for number, raw in lines:
        line = raw.strip()
        if heading := re.fullmatch(r'DATA Port:(\d+) (Enqueue|Drop) Counters', line):
            section, port, column_count = heading[2], int(heading[1]), 0
            if section in sections:
                unknown.append(number)
                section = None
            else:
                sections.add(section)
            continue
        if re.fullmatch(r'-+(?:\s+-+)*', line):
            continue
        parts = line.split()
        if section and not column_count and parts[0] in {'Q', 'Queue'}:
            expected = tables___XE_FED_COLUMNS[section]
            if tuple(parts[1:]) in (expected, expected[:-1]):
                column_count = len(parts) - 1
                continue
        if column_count:
            units = ['(Bytes)'] * column_count
            if section == 'Enqueue':
                units[0] = '(Count)'
            if parts == units:
                continue
            if len(parts) == column_count + 1 and all(value.isdecimal() for value in parts):
                queue, *values = map(int, parts)
                key = (port, queue)
                if key not in queues[section]:
                    queues[section].add(key)
                    row = records.setdefault(key, {'interface': interface, 'data_port': port, 'queue': queue})
                    if section == 'Enqueue':
                        row.update(buffer_count=values[0], enqueued_bytes=values[1:4])
                        if len(values) == 5:
                            row['policer_enqueued_bytes'] = values[4]
                    else:
                        row.update(dropped_bytes=values[:3], shared_buffer_drop_bytes=values[3],
                                   queue_buffer_drop_bytes=values[4])
                        if len(values) == 6:
                            row['policer_drop_bytes'] = values[5]
                    continue
        unknown.append(number)
    complete = bool(queues['Enqueue']) and queues['Enqueue'] == queues['Drop']
    return list(records.values()), unknown, complete


tables___IOS_NAT_HEADER = re.compile(r'Pro\s+Inside global\s+Inside local\s+Outside local\s+Outside global', re.I)


def tables___ios_nat_endpoint(value):
    if value in {'---', '--'}:
        return None
    address, sep, port = value.partition(':')
    if sep and (not port.isdecimal() or int(port) > 65535):
        raise ValueError('invalid NAT port')
    return {'address': str(ipaddress.IPv4Address(address)), 'port': int(port) if sep else None}


def tables___ios_nat_translations(lines, _interface):
    records, unknown = [], []
    total, header = None, False
    for number, raw in lines:
        line = raw.strip()
        if tables___IOS_NAT_HEADER.fullmatch(line) and not header and total is None:
            header = True
            continue
        if (match := re.fullmatch(r'Total number of translations:\s*(\d+)', line, re.I)) and total is None:
            total = int(match[1])
            continue
        parts = line.split()
        if header and total is None and len(parts) == 5 and re.fullmatch(r'---|[a-z][a-z0-9-]*', parts[0]):
            try:
                endpoints = [tables___ios_nat_endpoint(value) for value in parts[1:]]
            except ValueError:
                pass
            else:
                records.append(dict(zip(('inside_global', 'inside_local', 'outside_local', 'outside_global'),
                                        endpoints), protocol=None if parts[0] == '---' else parts[0]))
                continue
        unknown.append(number)
    complete = (header or total == 0) and (total is None or total == len(records))
    return records, unknown, complete


tables___IOS_NAT_COUNTS = [
    (r'Total (?:active )?translations:\s*(\d+) \((\d+) static, (\d+) dynamic; (\d+) extended\)',
     ('total_translations', 'static_translations', 'dynamic_translations', 'extended_translations')),
    (r'Hits:\s*(\d+)\s+Misses:\s*(\d+)', ('hits', 'misses')),
    (r'Expired translations:\s*(\d+)', ('expired_translations',)),
    (r'Peak translations:\s*(\d+)(?:, occurred .+ ago)?', ('peak_translations',)),
    (r'max entry: max allowed (\d+), used (\d+), missed (\d+)',
     ('translation_limit', 'translation_limit_used', 'translation_limit_misses')),
    (r'In-to-out drops: (\d+)\s+Out-to-in drops: (\d+)', ('outbound_drops', 'inbound_drops')),
    (r'Pool stats drop: (\d+)\s+Mapping stats drop: (\d+)', ('pool_drops', 'mapping_drops')),
    (r'Port block alloc fail: (\d+)', ('port_block_allocation_failures',)),
    (r'IP alias add fail: (\d+)', ('ip_alias_creation_failures',)),
    (r'Limit entry add fail: (\d+)', ('limit_entry_creation_failures',)),
]
tables___IOS_NAT_DETAIL = re.compile(
    r'Dynamic mappings:|-- (?:Inside|Outside) (?:Source|Destination)|nat-limit statistics:'
    r'|(?:\[Id: \d+\] )?(?:access-list|route-map) \S+ (?:pool|interface) \S+ refcount \d+'
    r'|Reserved port setting (?:enabled|disabled) provisioned (?:yes|no)|start [\d.]+\s+end [\d.]+', re.I,
)


def tables___ios_nat_statistics(lines, _interface):
    summary, pools, unknown = {}, [], []
    direction = None
    port_list = rf'{tables___IOS_QOS_PORT}(?:,\s*{tables___IOS_QOS_PORT})*,?'
    for number, raw in lines:
        line = raw.strip()
        if match := re.fullmatch(rf'(Inside|Outside) interfaces:(?:\s+({port_list}))?', line, re.I):
            direction = match[1].lower() + '_interfaces'
            summary[direction] = re.findall(tables___IOS_QOS_PORT, match[2] or '')
            continue
        if direction and re.fullmatch(port_list, line):
            summary[direction].extend(re.findall(tables___IOS_QOS_PORT, line))
            continue
        direction = None
        if match := re.fullmatch(r'pool (\S+):\s*(?:id \d+, )?(?:netmask [\d.]+|prefix-length \d+)', line, re.I):
            pools.append({'pool': match[1]})
        elif (match := re.fullmatch(r'type \S+, total addresses (\d+), allocated (\d+) \((\d+)%\), misses (\d+)',
                                    line, re.I)) and pools and 'total_addresses' not in pools[-1]:
            pools[-1].update(zip(('total_addresses', 'allocated_addresses', 'allocated_percent', 'allocation_misses'),
                                 map(int, match.groups())))
        else:
            for pattern, fields in tables___IOS_NAT_COUNTS:
                if (match := re.fullmatch(pattern, line, re.I)) and fields[0] not in summary:
                    summary.update(zip(fields, map(int, match.groups())))
                    break
            else:
                if not tables___IOS_NAT_DETAIL.fullmatch(line):
                    unknown.append(number)
    complete = {'total_translations', 'hits', 'misses', 'expired_translations'} <= summary.keys()
    if complete:
        complete = (summary['total_translations'] == summary['static_translations'] + summary['dynamic_translations']
                    and summary['extended_translations'] <= summary['total_translations'])
    complete &= all('total_addresses' in pool and pool['allocated_addresses'] <= pool['total_addresses']
                    and pool['allocated_percent'] <= 100 for pool in pools)
    return [*([summary] if summary else []), *pools], unknown, complete


tables___IOS_IKE_V1_HEADER = re.compile(r'dst\s+src\s+state\s+conn-id(?P<slot>\s+slot)?(?P<status>\s+status)?', re.I)
tables___IOS_IKE_V2_HEADER = re.compile(r'Tunnel-id\s+Local\s+Remote\s+fvrf/ivrf\s+Status', re.I)


def tables___ios_ikev1(lines, _interface):
    records, unknown = [], []
    fields = ()
    saw_header = False
    for number, raw in lines:
        line = raw.strip()
        if re.fullmatch(r'IPv[46] Crypto ISAKMP SA', line, re.I):
            fields = ()
        elif (header := tables___IOS_IKE_V1_HEADER.fullmatch(line)) and (header['slot'] or header['status']):
            saw_header = True
            fields = ('connection_id',)
            if header['slot']:
                fields += ('slot',)
            if header['status']:
                fields += ('sa_status',)
        elif fields and len(parts := line.split(maxsplit=2 + len(fields))) == 3 + len(fields):
            try:
                destination, source = map(lambda value: str(ipaddress.ip_address(value)), parts[:2])
                if not re.fullmatch(r'[A-Z0-9_]+', parts[2]):
                    raise ValueError('invalid IKEv1 state')
                row = {'destination': destination, 'source': source, 'state': parts[2]}
                for field, value in zip(fields, parts[3:]):
                    if field == 'sa_status' and re.fullmatch(r'[A-Z0-9_]+(?: \(deleted\))?', value):
                        row[field] = value
                    elif field != 'sa_status' and value.isdecimal():
                        row[field] = int(value)
                    else:
                        raise ValueError('invalid IKEv1 table value')
            except ValueError:
                unknown.append(number)
            else:
                records.append(row)
        else:
            unknown.append(number)
    return records, unknown, saw_header


def tables___ios_ikev2(lines, _interface):
    records, unknown = [], []
    active = None
    header = False
    for number, raw in lines:
        line = raw.strip()
        if re.fullmatch(r'IPv[46] Crypto IKEv2 SA', line, re.I):
            header, active = False, None
        elif tables___IOS_IKE_V2_HEADER.fullmatch(line):
            header, active = True, None
        elif header and (match := re.fullmatch(r'(\d+)\s+(\S+)/(\d+)\s+(\S+)/(\d+)\s+(\S+)/(\S+)\s+([A-Z_]+)', line)):
            active = None
            try:
                local, remote = (str(ipaddress.ip_address(match[i])) for i in (2, 4))
            except ValueError:
                unknown.append(number)
            else:
                active = {'tunnel_id': int(match[1]), 'local_address': local, 'local_port': int(match[3]),
                          'remote_address': remote, 'remote_port': int(match[5]), 'front_vrf': match[6],
                          'inside_vrf': match[7], 'sa_status': match[8]}
                records.append(active)
        elif active is not None and (match := re.fullmatch(r'Life/Active Time:\s*(\d+)/(\d+) sec', line, re.I)):
            active.update(lifetime_seconds=int(match[1]), active_seconds=int(match[2]))
        elif active is not None and re.fullmatch(r'Encr: [\w/-]+(?: \(keysize: \d+\)|, keysize: \d+)?, '
                                                 r'(?:Hash|PRF): [\w/-]+(?:, Hash: [\w/-]+)?, DH Grp:\s*\d+, '
                                                 r'Auth(?: sign)?: [\w/-]+(?:, Auth verify: [\w/-]+)?', line, re.I):
            active['algorithms'] = line
        else:
            unknown.append(number)
    return records, unknown, (header or bool(records)) and all(
        row['sa_status'] != 'READY' or {'algorithms', 'active_seconds'} <= row.keys() for row in records
    )


tables___IOS_IPSEC_COUNTER = re.compile(r'#(?:pkts )?([a-z][\w .()-]*?)\s*:?\s+(\d+)', re.I)
tables___IOS_IPSEC_DETAIL = re.compile(
    r'Group: \S+|(?:PERMIT|DENY), flags=\{[^}]*\}|(?:plaintext|path|media) mtu \d+.*'
    r'|PFS \(Y/N\): [YN], DH group: \S+|in use settings\s*=\s*\{[^}]*\}'
    r'|(?:slot: \d+, )?conn id: \d+,.+|sa timing: remaining key lifetime \((?:k/sec|sec)\): .+'
    r'|HA last key lifetime sent\(k\): \(\d+\)|ike_cookies: (?:[0-9a-f]{8} ){3}[0-9a-f]{8}'
    r'|Kilobyte Volume Rekey has been disabled|IV size: \d+ bytes|replay detection support: [YN]'
    r'|ecn bit support: [YN] status: \w+|local crypto endpt\.: \S+, remote crypto endpt\.: \S+', re.I,
)


def tables___ios_ipsec(lines, _interface):
    if len(lines) == 1 and lines[0][1].strip().lower() == 'no sas found':
        return [], [], True
    records, unknown = [], []
    context, row, sa, direction = {}, None, None, None
    for number, raw in lines:
        line = raw.strip()
        if match := re.fullmatch(r'interface:\s*(\S+)', line, re.I):
            context = {'interface': match[1]}
            row, sa, direction = None, None, None
        elif 'interface' in context and (match := re.fullmatch(r'Crypto map tag:\s*(\S+), local addr\.?\s+(\S+)', line, re.I)):
            context.update(crypto_map=match[1], local_address=match[2])
        elif 'interface' in context and (match := re.fullmatch(r'protected vrf:\s*(\S+)', line, re.I)):
            context['vrf'] = match[1]
        elif 'interface' in context and (match := re.fullmatch(r'local\s+ident \(addr/mask/prot/port\):\s*\((\S+)\)', line, re.I)):
            row = {**context, 'local_selector': match[1], 'counters': {}, 'associations': []}
            records.append(row)
            sa, direction = None, None
        elif row is None:
            unknown.append(number)
        elif match := re.fullmatch(r'remote\s+ident \(addr/mask/prot/port\):\s*\((\S+)\)', line, re.I):
            row['remote_selector'] = match[1]
        elif match := re.fullmatch(r'current_peer\s+(\S+) port (\d+)', line, re.I):
            row.update(peer=match[1], peer_port=int(match[2]))
        elif match := re.fullmatch(r'current outbound spi:\s*((?:0x)?[0-9a-f]+)(?:\(\d+\))?', line, re.I):
            row['outbound_spi'] = match[1]
        elif match := re.fullmatch(r'(inbound|outbound) (esp|ah|pcp) sas:', line, re.I):
            direction = (match[1].lower(), match[2].lower())
            sa = None
            if direction == ('outbound', 'esp'):
                row['outbound_esp_reported'] = True
        elif direction and (match := re.fullmatch(r'spi:\s*((?:0x)?[0-9a-f]+)(?:\(\d+\))?', line, re.I)):
            sa = {'direction': direction[0], 'protocol': direction[1], 'spi': match[1]}
            row['associations'].append(sa)
        elif sa is not None and (match := re.fullmatch(r'transform:\s*([\w-]+(?:\s+[\w-]+)*)\s*,?', line, re.I)):
            sa['transforms'] = match[1].split()
        elif sa is not None and (match := re.fullmatch(r'Status:\s*(\S+)', line, re.I)):
            sa['sa_status'] = match[1]
        elif sa is not None and (match := re.fullmatch(r'replay detection support: [YN]\s+replay window size: (\d+)',
                                                      line, re.I)):
            sa['replay_window_size'] = int(match[1])
        elif line.startswith('#') and all(tables___IOS_IPSEC_COUNTER.fullmatch(part.strip()) for part in line.rstrip(',').split(',')):
            for part in line.rstrip(',').split(','):
                counter = tables___IOS_IPSEC_COUNTER.fullmatch(part.strip())
                row['counters'][counter[1]] = int(counter[2])
        elif not tables___IOS_IPSEC_DETAIL.fullmatch(line):
            unknown.append(number)
    complete = bool(records)
    for row in records:
        complete &= (row.pop('outbound_esp_reported', False) and
                     {'crypto_map', 'peer', 'remote_selector', 'outbound_spi'} <= row.keys() and
                     {'encaps', 'decaps', 'send errors', 'recv errors'} <= row['counters'].keys() and
                     all('transforms' in sa for sa in row['associations']))
    return records, unknown, complete


tables___IOS_QOS_NAT_VPN_PARSERS = {
    'qos_policy': tables___ios_qos_policy, 'qos_queues': tables___ios_qos_queues,
    'nat_translations': tables___ios_nat_translations, 'nat_statistics': tables___ios_nat_statistics,
    'ikev1_sa': tables___ios_ikev1, 'ikev2_sa': tables___ios_ikev2, 'ipsec_sa': tables___ios_ipsec,
}


def tables__ios_qos_nat_vpn_diagnostics(profile, query, text, parameters, state):
    lines = [(number, raw) for number, raw in enumerate(text.splitlines(), 1) if raw.strip()]
    records, unknown, complete = [], [], state == 'empty'
    if state == 'ok':
        parser = tables___xe_fed_qos_queues if profile == 'cisco_xe' and query == 'qos_queues' else tables___IOS_QOS_NAT_VPN_PARSERS[query]
        options = {'classic_ios': True} if profile == 'cisco_ios' and query == 'qos_policy' else {}
        records, unknown, complete = parser(lines, parameters.get('interface'), **options)
        complete &= not unknown
        state = ('ok' if records else 'empty') if complete else ('incomplete' if records else 'unparsed')
    result = _services.response_envelope(profile, state, [_services.source_record(query, text, state)], identity_coverage=False)
    result.update(records=records, unparsed=[{'line': number} for number in unknown],
                  coverage={'complete': complete, 'parsed_records': len(records),
                            'unparsed_lines': len(unknown), 'missing_fields': []})
    return result


# forwarding processor — Cisco IOS XE hardware Quantum Flow Processor.
tables___QFP_DROP_HEADER = re.compile(r"Global Drop Stats\s+Packets\s+Octets")
tables___QFP_DROP_ROW = re.compile(r"([A-Za-z][A-Za-z0-9_/-]*)\s+(\d+)\s+(\d+)")
tables___QFP_SEPARATOR = re.compile(r"-+")
tables___QFP_WINDOWS = {"5_seconds": 5, "1_minute": 60, "5_minutes": 300, "60_minutes": 3600}
tables___QFP_CPP = re.compile(r"CPP\s+(\d+):?\s+5 secs\s+1 min\s+5 min\s+60 min")
tables___QFP_DIRECTION = re.compile(r"(Input|Output):")
tables___QFP_TRAFFIC = re.compile(r"(Priority|Non-Priority|Total)?\s*\((pps|bps)\)")
tables___QFP_PROCESSING = re.compile(r"(Processing|Crypto|RX|TX):\s+Load \(pct\)|Idle \(pct\)")


def tables___qfp_drops(lines):
    last_clearing = None
    if lines:
        label, _, value = lines[0].partition(":")
        if label.rstrip() == "Last clearing of QFP drops statistics" and value:
            last_clearing = value.lstrip()
            lines = lines[1:]
    if lines and tables___QFP_SEPARATOR.fullmatch(lines[0]):
        lines = lines[1:]
    if len(lines) < 2 or not tables___QFP_DROP_HEADER.fullmatch(lines[0]) or not tables___QFP_SEPARATOR.fullmatch(lines[1]):
        return {}, [], False
    rows = []
    for line in lines[2:]:
        match = tables___QFP_DROP_ROW.fullmatch(line)
        if match:
            rows.append(dict(reason=match[1], packets=int(match[2]), octets=int(match[3])))
    summary = {"last_clearing": last_clearing}
    complete = bool(rows) and len(rows) == len(lines) - 2 == len({row["reason"] for row in rows})
    return summary, rows, complete


def tables___qfp_utilization(lines):
    records = []
    crypto_processors = set()
    unknown = False
    for line in lines:
        processor = tables___QFP_CPP.fullmatch(line)
        if processor:
            records.append({"cpp": int(processor[1]), "input": {}, "output": {}, "load_percent": {}})
            crypto_seen = False
            direction = None
            priority = None
            continue
        if not records:
            unknown = True
            continue
        if line == "Crypto/IO" and not crypto_seen:
            crypto_seen = True
            crypto_processors.add(records[-1]["cpp"])
            continue
        fields = line.rsplit(maxsplit=4)
        if len(fields) != 5 or not all(value.isdecimal() for value in fields[1:]):
            unknown = True
            continue
        label, *measurements = fields
        values = dict(zip(tables___QFP_WINDOWS, map(int, measurements)))
        data = records[-1]
        prefix = tables___QFP_DIRECTION.match(label)
        traffic_label = label[prefix.end():].lstrip() if prefix else label
        traffic = tables___QFP_TRAFFIC.fullmatch(traffic_label)
        load = tables___QFP_PROCESSING.fullmatch(label)
        if traffic and not crypto_seen:
            category, unit = traffic.groups()
            if prefix:
                direction = prefix[1].lower()
            if category:
                priority = category.lower().replace("-", "_")
            if direction is None or priority is None or unit == "pps" and category is None:
                unknown = True
                continue
            kind = data[direction].setdefault(priority, {})
            if unit in kind:
                unknown = True
            kind[unit] = values
        elif load and all(0 <= value <= 100 for value in values.values()):
            field = (load[1] or "Idle").lower()
            if (field == "processing") == crypto_seen or field in data["load_percent"]:
                unknown = True
            data["load_percent"][field] = values
        else:
            unknown = True
    for record in records:
        for direction in ("input", "output"):
            traffic = record[direction]
            if ("total" not in traffic or any(set(rates) != {"pps", "bps"} for rates in traffic.values())
                    or set(traffic) not in ({"total"}, {"priority", "non_priority", "total"})):
                unknown = True
        loads = set(record["load_percent"])
        expected = {"processing", "crypto", "rx", "tx", "idle"} if record["cpp"] in crypto_processors else {"processing"}
        if loads != expected:
            unknown = True
    complete = bool(records) and not unknown and len(records) == len({row["cpp"] for row in records})
    return {"window_seconds": tables___QFP_WINDOWS}, records, complete


def tables__ios_xe_qfp_diagnostic(query, text, status, *, full_page):
    """Decode only the documented hardware formats and keep partial observations distinct."""
    lines = [line.strip() for line in text.splitlines() if line.strip()]
    if full_page:
        summary, records, complete = tables___qfp_drops(lines) if query == "qfp_drops" else tables___qfp_utilization(lines)
    else:
        summary, records, complete = {}, [], False
    complete = complete and status == "ok"
    verdict = "ok" if complete else "incomplete"
    result = _services.response_envelope("cisco_xe", verdict, [_services.source_record(query, text, status)], identity_coverage=False)
    result.update(summary=summary, records=records, coverage={"complete": complete})
    return result


# Cisco operational tables keep one catalogue source per request.
tables___CISCO_PROFILES = ('cisco_ios', 'cisco_xe', 'cisco_nxos')
tables___CISCO_IOS_PROFILES = ('cisco_ios', 'cisco_xe')
tables___CISCO_NXOS = ('cisco_nxos',)

# Populated after the role has registered its address fields.
tables___CISCO_FIELDS = {}
tables__CISCO_OPERATIONAL_TABLES = set()
tables__NXOS_VRF_TABLE_QUERIES = {}
tables___binding = None


def register_ports(s):
    _ios_ports = s._ios_ports
    FIELDS, BINDINGS, PARSERS = s.FIELDS, s.BINDINGS, s.PARSERS
    PROFILE_OPTIONAL_FIELDS, QUERY_PARSERS = s.PROFILE_OPTIONAL_FIELDS, s.QUERY_PARSERS
    _ios_ports.register(s)
    for _table, _query, _parser in (
        ('stp_topology', 'stp_detail', tables___nxos_stp),
        ('stp_port_counters', 'stp_detail', tables___nxos_stp),
        ('stp_port_counters', 'stp_interface_detail', tables___nxos_stp),
        ('optics_port', 'interface_transceiver', tables___nxos_optics),
        ('lag_member', 'lacp_interface', tables___nxos_lacp),
        ('lldp_neighbor', 'lldp_neighbor_interface', PARSERS['cisco_nxos']),
    ):
        QUERY_PARSERS[('cisco_nxos', _table, _query)] = _parser
    PROFILE_OPTIONAL_FIELDS.setdefault('cisco_nxos', {}).update(
        {table: _ios_ports.OPTIONAL[table] for table in ('stp_topology', 'stp_port_counters', 'optics_port')})
    PROFILE_OPTIONAL_FIELDS['cisco_nxos']['lag_member'] = set(FIELDS['lag_member']) - {
        'group', 'port', 'state', 'bundled', 'port_state', 'port_state_flags'}
    BINDINGS['cisco_nxos'].update(stp_topology='stp_detail', stp_port_counters='stp_detail',
                                 optics_port='interface_transceiver', lag_member='lacp_interface')


def _ios_ipv6(table, text):
    return registry.layer(Family.CISCO, "read.route_ipv6").route_ipv6__ios_table(table, text)


def _nxos_ipv6(table, text):
    return registry.layer(Family.CISCO, "read.route_ipv6").route_ipv6__nxos(table, text)


def register_routes(s):
    _triage_routing, ip_interfaces = s._triage_routing, s.ip_interfaces
    FIELDS, OPTIONAL_FIELDS, QUERY_PARSERS = s.FIELDS, s.OPTIONAL_FIELDS, s.QUERY_PARSERS
    # router routing: direct catalogue reads have table adapters without changing existing
    # table_read defaults or adding implicit device reads.
    FIELDS['vrf'] = ('name', 'rd', 'interfaces')
    OPTIONAL_FIELDS['vrf'] = {'rd', 'interfaces'}
    QUERY_PARSERS[('cisco_ios', 'vrf', 'vrfs')] = _triage_routing.ios_vrfs
    QUERY_PARSERS[('cisco_ios', 'route', 'vrf_route_lookup')] = _triage_routing.ios_vrf_routes
    QUERY_PARSERS[('cisco_ios', 'neighbor_l3', 'vrf_arp_table')] = lambda table, text: tables__neighbors(text, 'ios')
    QUERY_PARSERS[('cisco_ios', 'ip_interface', 'vrf_ip_interfaces')] = _triage_routing.ios_vrf_interfaces
    QUERY_PARSERS[('cisco_ios', 'route', 'ipv6_route_table')] = _ios_ipv6
    for _query in ('ip_interface_details', 'ipv6_interface_details'):
        QUERY_PARSERS[('cisco_ios', 'ip_interface', _query)] = ip_interfaces.ios_addresses
    # VRF variants use the same measured output grammar as the default queries.
    QUERY_PARSERS[('cisco_nxos', 'ip_interface', 'ip_interfaces_vrf')] = ip_interfaces.nxos
    QUERY_PARSERS[('cisco_nxos', 'bgp_peer', 'bgp_ipv6_summary')] = lambda table, text: tables__bgp_peers(text, 'nxos')
    QUERY_PARSERS[('cisco_nxos', 'bgp_peer', 'bgp_ipv6_summary_vrf')] = lambda table, text: tables__bgp_peers(text, 'nxos')

    for _query in ('ipv6_route_table', 'ipv6_route_table_vrf', 'ipv6_route_lookup', 'ipv6_route_lookup_vrf'):
        QUERY_PARSERS[('cisco_nxos', 'route', _query)] = _nxos_ipv6
    for _query in ('ospfv3_neighbors', 'ospfv3_neighbors_vrf'):
        QUERY_PARSERS[('cisco_nxos', 'ospf_neighbor', _query)] = tables__nxos_ospfv3_neighbors

    # xe routing: IOS XE uses the verified IOS address/RIB/VRF grammars.
    for _query, _table in _triage_routing.IOS_TABLES.items():
        QUERY_PARSERS[("cisco_xe", _table, _query)] = QUERY_PARSERS[("cisco_ios", _table, _query)]
    for _query in tables__NXOS_NEIGHBOR_QUERIES:
        QUERY_PARSERS['cisco_nxos', 'neighbor_l3', _query] = tables___nxos_neighbor_scope
    for _query in ('mac_table_address', 'mac_table_vlan'):
        QUERY_PARSERS['cisco_nxos', 'mac_entry', _query] = tables___nxos_mac_scope
    QUERY_PARSERS['cisco_nxos', 'dhcp_binding', 'dhcp_snooping_binding'] = tables___nxos_dhcp_bindings
    for _profile in tables__IOS_FORWARDING_PROFILES:
        for _query, _table in tables__IOS_FORWARDING_TABLES.items():
            if _table == 'mac_entry':
                QUERY_PARSERS[_profile, _table, _query] = tables___ios_scoped_mac
            elif _table == 'neighbor_l3':
                QUERY_PARSERS[_profile, _table, _query] = tables___ios_scoped_neighbors
            else:
                QUERY_PARSERS[_profile, _table, _query] = lambda table, text: _services.switch_dhcp.ios_snooping_bindings(text, _services.port)


def register_operational(s):
    global tables___CISCO_FIELDS, tables__CISCO_OPERATIONAL_TABLES, tables__NXOS_VRF_TABLE_QUERIES, tables___binding
    ip_interfaces = s.ip_interfaces
    _cisco_monitoring, _cisco_multicast, _cisco_system = s._cisco_monitoring, s._cisco_multicast, s._cisco_system
    FIELDS, OPTIONAL_FIELDS, BINDINGS = s.FIELDS, s.OPTIONAL_FIELDS, s.BINDINGS
    PROFILE_OPTIONAL_FIELDS, QUERY_PARSERS = s.PROFILE_OPTIONAL_FIELDS, s.QUERY_PARSERS
    tables___CISCO_FIELDS = {
        'boot_variables': ('phase', 'supervisor', 'variable', 'value'),
        'boot_switch': ('phase', 'supervisor', 'variable', 'value'),
        'flash_capacity': ('filesystem', 'aliases', 'total_bytes', 'free_bytes', 'used_bytes'),
        'license_detail': ('feature', 'index', 'state', 'license_type', 'remaining', 'expires'),
        'license_usage': ('feature', 'installed', 'state', 'expires', 'comment'),
        'license_summary': ('feature', 'entitlement', 'count', 'state'),
        'redundancy_states': ('configured_mode', 'operational_mode', 'hardware_mode', 'local_state', 'peer_state', 'communications'),
        'redundancy_status': ('configured_mode', 'operational_mode', 'local_supervisor', 'peer_supervisor', 'local_state',
                              'peer_state', 'local_supervisor_state', 'peer_supervisor_state', 'local_internal_state', 'peer_internal_state'),
        'stack_power_detail': ('name', 'mode', 'topology', 'total_watts', 'reserved_watts', 'allocated_watts',
                               'available_watts', 'power_supplies', 'members'),
        'eigrp_neighbors': ('process', 'instance', 'vrf', 'neighbor', 'interface', 'hold_seconds', 'uptime', 'srtt_ms', 'rto_ms',
                            'queue', 'sequence'),
        'eigrp_topology': ('process', 'instance', 'vrf', 'prefix', 'state', 'successors', 'feasible_distance', 'paths'),
        'multicast_routes': ('vrf', 'source', 'group', 'group_prefix_length', 'timers', 'flags', 'incoming_interface',
                             'rpf_neighbor', 'outgoing_interfaces'),
        'igmp_groups': ('vrf', 'group', 'type', 'interface', 'uptime', 'expires', 'last_reporter'),
        'igmp_snooping_groups': ('vlan_id', 'group', 'type', 'version', 'ports'),
        'igmp_snooping_querier': ('vlan_id', 'ip', 'version', 'expires', 'port'),
        'span_sessions': ('session', 'type', 'state', 'source_ports', 'source_vlans', 'source_vsans', 'destination_ports',
                          'destination_vlan', 'description', 'encapsulation', 'ingress', 'ingress_encapsulation',
                          'source_rspan_vlan', 'filter_vlans'),
        'dot11_associations': ('radio', 'ssid', 'mac', 'ip', 'ipv6', 'device', 'name', 'parent', 'state'),
        'ip_interface_addresses': (*FIELDS['ip_interface_v6'], 'vrf'),
        'ip_interface_v6_addresses': (*FIELDS['ip_interface_v6'], 'vrf'),
        'stackwise_virtual_links': ('switch', 'link', 'interface', 'link_state', 'protocol_status'),
        'supervisor_reset_history': ('module', 'supervisor', 'resets'),
    }
    FIELDS.update(tables___CISCO_FIELDS)
    OPTIONAL_FIELDS.update({
        'boot_variables': {'supervisor'}, 'boot_switch': {'supervisor'}, 'flash_capacity': {'aliases'},
        'license_detail': {'remaining', 'expires'}, 'license_usage': {'expires', 'comment'},
        'eigrp_neighbors': {'vrf', 'process', 'instance'}, 'eigrp_topology': {'vrf', 'instance'},
        'multicast_routes': {'vrf', 'source', 'group_prefix_length', 'flags'}, 'igmp_groups': {'vrf', 'type'},
        'igmp_snooping_groups': {'group', 'type', 'version'}, 'igmp_snooping_querier': {'expires'},
        # The parser requires both modes unless a simplex IOSv prints neither.
        'redundancy_states': {'configured_mode', 'operational_mode'},
        'span_sessions': set(tables___CISCO_FIELDS['span_sessions']) - {'session', 'type'},
        'dot11_associations': {'ssid', 'ip', 'ipv6', 'name'},
        'ip_interface_addresses': {'prefix_length'}, 'ip_interface_v6_addresses': {'prefix_length'},
    })
    PROFILE_OPTIONAL_FIELDS['cisco_nxos']['ip_interface_v6'] = {'prefix_length'}
    PROFILE_OPTIONAL_FIELDS['cisco_nxos']['nd_neighbor'] = {'age', 'mac'}
    tables__CISCO_OPERATIONAL_TABLES = set()
    for _profiles, _table, _parser in (
        (tables___CISCO_PROFILES, 'boot_variables', _cisco_system.boot),
        (tables___CISCO_IOS_PROFILES, 'boot_switch', _cisco_system.boot),
        (tables___CISCO_IOS_PROFILES, 'flash_capacity', _cisco_system.ios_flash),
        (tables___CISCO_NXOS, 'flash_capacity', _cisco_system.nxos_flash),
        (tables___CISCO_IOS_PROFILES, 'license_detail', _cisco_system.ios_license),
        (tables___CISCO_NXOS, 'license_usage', _cisco_system.nxos_license),
        (('cisco_xe',), 'license_summary', _cisco_system.xe_license_summary),
        (tables___CISCO_IOS_PROFILES, 'redundancy_states', _cisco_system.ios_redundancy),
        (tables___CISCO_NXOS, 'redundancy_status', _cisco_system.nxos_redundancy),
        (tables___CISCO_IOS_PROFILES, 'stack_power_detail', _cisco_system.stack_power),
        (('cisco_xe',), 'stackwise_virtual_links', _cisco_system.stackwise_virtual_links),
        (tables___CISCO_PROFILES, 'eigrp_neighbors', _cisco_multicast.eigrp_neighbors),
        (tables___CISCO_PROFILES, 'eigrp_topology', _cisco_multicast.eigrp_topology),
        (tables___CISCO_PROFILES, 'multicast_routes', _cisco_multicast.multicast_routes),
        (tables___CISCO_PROFILES, 'igmp_groups', _cisco_multicast.igmp_groups),
        (tables___CISCO_PROFILES, 'igmp_snooping_groups', _cisco_multicast.snooping_groups),
        (tables___CISCO_PROFILES, 'igmp_snooping_querier', _cisco_multicast.snooping_querier),
        (tables___CISCO_PROFILES, 'span_sessions', _cisco_monitoring.span_sessions),
        (('cisco_ios',), 'dot11_associations', _cisco_monitoring.dot11_associations),
    ):
        for _profile in _profiles:
            BINDINGS[_profile][_table] = _table
            tables___binding = (_profile, _table, _table)
            QUERY_PARSERS[tables___binding] = _parser
            tables__CISCO_OPERATIONAL_TABLES.add(tables___binding)

    tables__NXOS_VRF_TABLE_QUERIES = {**ip_interfaces.NXOS_ADDRESS_TABLES, 'nd_neighbor': 'ipv6_nd_state'}
    BINDINGS['cisco_nxos']['ip_interface_v6'] = 'ipv6_interfaces'
    QUERY_PARSERS['cisco_nxos', 'ip_interface_v6', 'ipv6_interfaces'] = ip_interfaces.nxos_address_inventory
    for _table, _query in tables__NXOS_VRF_TABLE_QUERIES.items():
        BINDINGS['cisco_nxos'][_table] = _query
        for _name in (_query, _query + '_vrf'):
            tables___binding = ('cisco_nxos', _table, _name)
            QUERY_PARSERS[tables___binding] = _cisco_multicast.nxos_nd if _table == 'nd_neighbor' else ip_interfaces.nxos_address_inventory
            tables__CISCO_OPERATIONAL_TABLES.add(tables___binding)

    BINDINGS['cisco_nxos']['supervisor_reset_history'] = 'reset_reason'
    QUERY_PARSERS['cisco_nxos', 'supervisor_reset_history', 'reset_reason'] = _cisco_system.nxos_reset_history
    tables__CISCO_OPERATIONAL_TABLES.add(('cisco_nxos', 'supervisor_reset_history', 'reset_reason'))


def tables__capabilities(value):
    return _services.capabilities(value)


def tables__status_table(text):
    return _services.status_table(text)


def tables__vlan_sections(text, style):
    return _services.vlan_sections(text, style)


def tables__neighbor_line(value, style):
    return _services.neighbor_line(value, style)


def tables__ipv6_table(text):
    return _services.ipv6_table(text)


def tables__neighbors(text, style):
    return _services.neighbors(text, style)


def tables__arp_rows(text, style, *, nxos_bare_header=False):
    return _services.arp_rows(text, style, nxos_bare_header=nxos_bare_header)


def tables__ospf_neighbors(text, style, *, eos_details=False):
    return _services.ospf_neighbors(text, style, eos_details=eos_details)


def tables__bgp_peers(text, style):
    return _services.bgp_peers(text, style)


def tables__lag_summary(text, style):
    return _services.lag_summary(text, style)


def tables__stp_tree(text, style):
    return _services.stp_tree(text, style)
