"""EOS table declarations, parsers and request rules for the Helper."""

from __future__ import annotations

import ipaddress
import re
from functools import cache, partial
from types import SimpleNamespace

from netops_core.read.table_cells import columns, cut, mac_type, matches
from netops_core.read.tables import MAC

from .query_catalog.arista import QUERIES as ARISTA_EOS_QUERIES

READ_QUERIES = {
    "arista_eos": ARISTA_EOS_QUERIES,
}
STYLE = 'eos'


def switch_sources(profile, add):
    if profile == "arista_eos":
        add("interfaces_counters_discards", optional_query=True)


def services(validate_slot, port):
    from . import eos_ports

    return SimpleNamespace(FIELDS=eos_ports.FIELDS, request=partial(
        eos_ports.request, _validate_slot=validate_slot, port=port))


def address_family_served(ask, FAMILY_AF_TABLES):
    profile, table, family = ask.profile, ask.table, ask.address_family
    both = family in ('ipv4', 'ipv6')
    return profile == 'arista_eos' and table in FAMILY_AF_TABLES and both


def port_tables(eos_ports, ask):
    profile, table = ask.profile, ask.table
    vlan_id, mac, ip, interface, managed_switch = ask.vlan_id, ask.mac, ask.ip, ask.interface, ask.managed_switch
    if profile == 'arista_eos' and (table in eos_ports.FIELDS or table == 'mac_entry'):
        if ip is not None or managed_switch is not None:
            raise ValueError('filter does not apply to this table')
        selected = eos_ports.request(table, vlan_id, mac, interface, ask.enabled_queries)
        if selected is not None:
            return selected
    return None


def routing_query(ask):
    profile, table, family = ask.profile, ask.table, ask.address_family
    if family == 'ipv6' and profile == 'arista_eos':
        return ({'route': 'ipv6_route_lookup' if ask.ip else 'ipv6_route_table', 'neighbor_l3': 'ipv6_neighbors',
                 'bgp_peer': 'ipv6_bgp_summary', 'ospf_neighbor': 'ospfv3_neighbors'}[table],)
    return None


def parse_state(ctx):
    if ctx.profile != 'arista_eos':
        return False
    if ctx.facts['blank_lookup']:
        ctx.state = 'unparsed'
    return True


def partial_rows(ctx):
    return ctx.profile == 'arista_eos' and ctx.table == 'stp_port_counters'


def bind_parsers(*, scan_rows, make_record, port_name, mac_address, system_ports, capability_list,
                 parse_lldp, parse_cisco):
    """Bind the shared pure parsers once, before publishing the profile parser."""
    global scan, record, port, normalize_mac, SYSTEM_PORTS, capabilities, _lldp_summary, _cisco
    scan, record, port, normalize_mac = scan_rows, make_record, port_name, mac_address
    SYSTEM_PORTS, capabilities, _lldp_summary, _cisco = system_ports, capability_list, parse_lldp, parse_cisco


def neighbor_line(value, parts, mac_match, interface_cell):
    # "<MAC> <state> <Interface cell>": the cell may hold several interfaces ("Vlan10, Ethernet2"), same as in ARP.
    cell = value[mac_match.end():].split(None, 1)
    return interface_cell(cell[1]) if len(cell) > 1 else parts[-1]


def mac_eos(text):
    """`show mac address-table`: Type may hold two words and Ports a comma list, so the line is read from
    the left up to the first plain number (the Moves column of the unicast table)."""
    def handle(raw, value):
        if matches(value, (r'(?:Multicast )?Mac Address Table', r'Total Mac Addresses for this criterion:\s*\d+',
                           r'Vlan\s+Mac Address\s+Type\s+Ports(?:\s+Moves\s+Last Move)?')):
            return []
        m = re.fullmatch(r'(\d+)\s+(' + MAC + r')\s+([A-Z]+(?: [A-Z]+)*)\s+(\S.*)', value)
        if not m:
            return None
        cell = []
        for token in m[4].split():
            if token.isdigit():
                break
            cell.append(token)
        cell = ' '.join(cell)
        if SYSTEM_PORTS.fullmatch(cell):
            return []
        return [record('mac_entry', mac=normalize_mac(m[2]), vlan_id=int(m[1]), type=mac_type(m[3]), port=port(item))
                for item in re.split(r',\s*', cell)]
    return scan(text, handle)


# EOS prints a legend above the ARP and ND tables ("not learned" marks an entry without a MAC table row).
EOS_NEIGHBOR_LEGEND = (r'Legend:', r'not learned: .*', r'-: Static .*', r'\*: .*')


# Shared and NX-OS flag lines may precede either address family.
_FLAG_LEGEND = (r'Flags: .*', r'(?:G|R|CP|PS|RO|CC|#) - .*')


def ipv6_table():
    return neighbors()


def neighbors():
    return EOS_NEIGHBOR_LEGEND + _FLAG_LEGEND


def arp_rows(value):
    m = re.fullmatch(r'(\S+)\s+(\S+)\s+(' + MAC + r')\s+(\S.*)', value)
    fields = (m[1], m[3], m[4]) if m else None
    return fields


def eos_lldp_detail(text):
    """EOS `show lldp neighbors detail`: "Interface E detected N LLDP neighbors", then a block per `Neighbor`.
    TLVs are "  - Name: value" lines with attributes indented below; wrapped strings and hex dumps are not parsed."""
    rows, unknown = [], []
    local, current, tlv = None, None, None
    for number, raw in enumerate(text.splitlines(), 1):
        value = raw.strip()
        if not value:
            continue
        m = re.fullmatch(r'Interface (\S+) detected \d+ LLDP neighbors?:?', value)
        if m and not raw[:1].isspace():
            try:
                local = port(m[1])
            except ValueError:
                local = None
                unknown.append({'line': number, 'text': raw})
            current = tlv = None
            continue
        if local is None:
            unknown.append({'line': number, 'text': raw})
            continue
        if re.fullmatch(r'Neighbor \S+/".*", age \d+ seconds?', value) and re.match(r' {2}\S', raw):
            current = record('lldp_neighbor', local_port=local)
            rows.append(current)
            tlv = None
            continue
        if current is None:
            unknown.append({'line': number, 'text': raw})
            continue
        duration = r'(?:\d+ days?, )?\d+:\d{2}:\d{2}'
        if re.fullmatch(r' {2}Discovered ' + duration + r' ago; Last changed ' + duration + r' ago', raw):
            continue
        m = re.match(r' {2}- ([^:]+):\s*(.*)', raw)
        if m:
            tlv, argument = m[1].rstrip(), m[2].strip()
            if tlv == 'System Name':
                current['neighbor'] = argument.strip('"') or None
            elif tlv.startswith('Unknown organizationally-defined TLV'):
                tlv = None
            continue
        m = re.match(r' {2}- (\S.*)', raw)
        if m:                         # a TLV header without a value ("- IEEE802.3 MAC/PHY Configuration/Status")
            tlv = m[1].rstrip(':')
            continue
        m = re.match(r' {4}(\S[^:]*):\s*(.*)', raw)
        if m and tlv is not None:
            key, argument = m[1].rstrip(), m[2].strip()
            if key == 'Port ID' and tlv.startswith('Port ID type'):
                current['neighbor_port'] = argument.strip('"') or None
            elif key == 'Enabled Capabilities' and tlv.startswith('System Capabilities'):
                current['capabilities'] = capabilities(argument)
            elif key == 'Management Address' and tlv.startswith('Management Address') and current['management_ip'] is None:
                try:
                    current['management_ip'] = str(ipaddress.ip_address(argument))
                except ValueError:
                    pass            # a MAC or other address subtype is not a management IP
            continue
        if re.match(r' {5,}\S', raw) or (tlv is not None and re.match(r' {4}\S', raw)):
            continue                # wrapped values, hex dumps, MAU type lists
        unknown.append({'line': number, 'text': raw})
    return rows, unknown


def lldp_summary(raw, value, starts):
    if re.match(r'Port\s+Neighbor Device ID\s+Neighbor Port ID\s+TTL', value):
        starts[:] = columns(raw, 'Neighbor Device ID', 'Neighbor Port ID', 'TTL')
        return []
    if not starts:
        return None
    name, remote_port = cut(raw, starts, 0), cut(raw, starts, 1)
    return name, remote_port


EOS_OSPF_HEADER = re.compile(r'Neighbor ID\s+Instance\s+VRF\s+Pri\s+State\s+Dead Time\s+Address\s+Interface')


@cache
def _EOS_OSPF_ROW(OSPF_STATE_CELL):
    return re.compile(r'(\d+\.\d+\.\d+\.\d+)\s+(\S+)\s+(\S+)\s+(\d+)\s+' + OSPF_STATE_CELL
                           + r'\s+(\S+)\s+(\d+\.\d+\.\d+\.\d+)\s+(\S+)')


def ospf_neighbors(value, state_cell):
    if EOS_OSPF_HEADER.fullmatch(value):
        return []
    m = _EOS_OSPF_ROW(state_cell).fullmatch(value)
    vrf = m[3] if m else None
    fields = (m[1], m[5], m[7], m[8]) if m else None
    return m, vrf, fields


def ospf_details(row, m):
    if not re.fullmatch(r'\d\d:\d\d:\d\d', m[6]):
        return None
    row.update(instance=int(m[2]), priority=int(m[4]), dead_time=m[6])
    return row


def bind_bgp(style, summary):
    """The advertised-prefix column is optional and applies only under its own heading."""
    if style != STYLE:
        return None
    summary.vrf = 'default'

    def header(raw, value):
        advertised = bgp_header(value)
        if advertised is None:
            return False
        summary.columns = advertised
        return True

    return header, lambda value: bgp_peers(value, summary.columns)


def bgp_header(value):
    if re.match(r'Neighbor\s+V\s+AS\s+', value):
        eos_advertised_column = bool(re.fullmatch(
            r'Neighbor\s+V\s+AS\s+MsgRcvd\s+MsgSent\s+InQ\s+OutQ\s+Up/Down\s+State\s+PfxRcd\s+PfxAcc\s+PfxAdv', value))
        return eos_advertised_column
    return None


def bgp_peers(value, eos_advertised_column):
    counters = r'(?:\s+(\d+)\s+\d+\s+\d+)?' if eos_advertised_column else r'(?:\s+(\d+)\s+\d+)?'
    m = re.fullmatch(r'(\S+)\s+(\d)\s+(\d+(?:\.\d+)?)\s+\d+\s+\d+\s+\d+\s+\d+\s+\S+\s+(\S+(?:\s+\([^()\s]+\))?)'
                     + counters, value)
    fields = (m[1], m[3], m[4], m[5]) if m else None
    return fields


def route_eos(text, *, missing_hops=None):
    """Parse EOS route rows and report prefix lines with no continuation to a lookup caller."""
    state = {'vrf': None, 'prefix': None, 'protocol': None, 'in_codes': False, 'pending': False, 'attributes': {}}
    # Full source codes from the cEOS legend; L means VRF leaked, not local.
    codes = {'C': 'connected', 'S': 'static', 'K': 'kernel', 'B': 'bgp', 'B I': 'bgp', 'B E': 'bgp',
             'I': 'isis', 'I L1': 'isis', 'I L2': 'isis', 'R': 'rip',
             'A': 'aggregate', 'A B': 'aggregate', 'A O': 'aggregate', 'DH': 'dhcp'}
    codes.update({base + suffix: 'ospf' for base in ('O', 'O3')
                  for suffix in ('', ' IA', ' E1', ' E2', ' N1', ' N2')})

    def route(prefix, hop, interface, code):
        return record('route', prefix=prefix, next_hop=hop, interface=port(interface) if interface else None,
                      protocol=codes.get(code, code.lower()), vrf=state['vrf'], **state['attributes'])

    def close_prefix():
        if state['pending'] and missing_hops is not None:
            missing_hops.append(state['prefix'])
        state.update(prefix=None, protocol=None, pending=False, attributes={})

    def handle(raw, value):
        m = re.fullmatch(r'VRF:\s*(\S+)', value)
        if m:
            close_prefix()
            state['vrf'] = m[1]
            return []
        if re.fullmatch(r'(?:Displaying [0-9]+ of [0-9]+ IPv6 routing table entries|IPv6 Routing Table - [0-9]+ entries)', value):
            return []
        if value.startswith(('Codes:', 'Source Codes:')):
            close_prefix()
            state['in_codes'] = True
            return []
        if state['in_codes'] and (re.match(r'\s+\S.* - ', raw) or value == 'Aggregate'):
            return []
        state['in_codes'] = False
        if matches(value, (r'Gateway of last resort(?: is not set|:)?', r'Gateway of last resort is .*', r'Routing entry for .*')):
            close_prefix()
            return []
        m = re.fullmatch(r'directly connected, (\S+)', value)       # 4.36: the interface is on the line below the prefix
        if m and state['prefix']:
            row = route(state['prefix'], None, m[1], state['protocol'])
            state['pending'] = False
            return row
        m = re.fullmatch(r'([A-Z]{1,2}\d?(?: [A-Z]{1,2}\d?)?)\s+([0-9a-fA-F:.]+/\d+)'
                         r'(?: \[(\d+)/(\d+)\])?'
                         r'(?: is directly connected, (\S+)|(?: via ([0-9a-fA-F:.]+)(?:, (\S+))?)?(?:,? .*)?)', value)
        if m:
            close_prefix()
            code, network, preference, metric, direct, hop, interface = m.groups()
            prefix = str(ipaddress.ip_network(network, strict=False))
            if preference is not None:
                state['attributes'] = {'preference': int(preference), 'metric': int(metric)}
            if direct:
                return route(prefix, None, direct, code)
            state.update(prefix=prefix, protocol=code, pending=not hop)
            return route(prefix, str(ipaddress.ip_address(hop)), interface, code) if hop else []
        m = re.fullmatch(r'via ([0-9a-fA-F:.]+)(?:, (\S+))?', value)
        if m and state['prefix']:
            row = route(state['prefix'], str(ipaddress.ip_address(m[1])), m[2], state['protocol'])
            state['pending'] = False
            return row
        return None
    parsed = scan(text, handle)
    close_prefix()
    return parsed


def cisco(table, text):
    return _cisco(table, text, style='eos')


def eos(table, text):
    if table == 'lldp_neighbor':
        return eos_lldp_detail(text) if re.search(r'detected \d+ LLDP neighbors?', text) else _lldp_summary(text, 'eos')
    if table == 'route':
        return route_eos(text)
    if table == 'mac_entry':
        return mac_eos(text)
    return cisco(table, text)


def BINDINGS(ios):
    return {'arista_eos': {**ios, 'lldp_neighbor': 'lldp_neighbors_detail'}}


PARSERS = {'arista_eos': eos}


def register_ipv6_routes(QUERY_PARSERS, eos_routes):
    for _query in ('ipv6_route_table', 'ipv6_route_table_vrf', 'ipv6_route_lookup', 'ipv6_route_lookup_vrf'):
        QUERY_PARSERS[('arista_eos', 'route', _query)] = eos_routes


def register_eos_ports(*, fields, bindings, query_parsers, profile_optional_fields, scan, port, record):
    from . import eos_ports

    eos_ports.register(fields=fields, bindings=bindings, query_parsers=query_parsers,
                       profile_optional_fields=profile_optional_fields, scan=scan, port=port, record=record)
