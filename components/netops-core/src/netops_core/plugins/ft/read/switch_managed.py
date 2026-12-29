"""FortiLink selectors and captured FortiOS MAC/LLDP output variants."""
from __future__ import annotations

import re

from . import fortiswitch_ports

TABLES = {'mac_entry': 'managed_switch_mac', 'lldp_neighbor': 'managed_switch_lldp',
          'interface': 'managed_switch_port_stats', 'interface_errors': 'managed_switch_port_stats',
          'port_vlan': 'managed_switch_port_vlans'}
SERIAL = r'S[A-Z0-9]{11,15}'


def parameters(profile, table, managed_switch, *, validate_slot):
    if profile == 'fortinet' and table in TABLES:
        if managed_switch is None:
            raise ValueError('managed_switch is required for FortiSwitch tables')
        return {'managed_switch': validate_slot(managed_switch, 'managed_switch_serial')}
    if managed_switch is not None:
        raise ValueError('managed_switch applies only to FortiOS managed-switch tables')
    return {}


def parse(table, text, *, tables, port_vlan):
    # Keep the documented parser, including its MAC flag continuation handling.
    # Blank only known transcript metadata, preserving original line numbers.
    if table in ('interface', 'interface_errors', 'port_vlan'):
        return fortiswitch_ports.parse(table, text, tables=tables, port_vlan=port_vlan)
    if table == 'route':
        return routes(table, text, tables=tables)
    if table not in TABLES:
        return tables.fortinet(table, text)
    metadata = (
        r'Vdom:\s*[A-Za-z0-9_-]+',
        r'Total Displayed:\s*\d+',
        r'diagnose switch-controller switch-info mac-table(?: ' + SERIAL + r')?',
        r'diagnose switch-controller switch-info lldp (?:neighbors-summary|neighbor (?:\x08)?s-summary) ' + SERIAL,
        r'[A-Za-z0-9_-]+(?:\((?:Primary|Secondary)\))?\s*[#$]',
    )
    raw_lines = text.splitlines()
    totals = [int(match[1]) for raw in raw_lines
              if (match := re.fullmatch(r'Total Displayed:\s*(\d{1,9})', raw.strip()))]
    text = '\n'.join('' if any(re.fullmatch(pattern, raw.strip()) for pattern in metadata) else raw
                     for raw in raw_lines)
    if table != 'lldp_neighbor' or not re.search(r'Portname\s+Status\s+Device-name\s+TTL\s+Capability\s+MED-type\s+Port-ID', text):
        rows, unknown = tables.fortinet(table, text)
        if table == 'mac_entry' and totals and sum(totals) != len(rows):
            unknown.append({'line': len(raw_lines), 'text': 'FortiSwitch MAC table count does not match the rows'})
        return rows, unknown

    def row(value):
        match = re.fullmatch(r'(port\d+(?:\.\d+)?)\s++(?:Up|Down)\s++(\S(?:.*?\S)?)\s++(\d+|-)\s++([A-Z]+|-)\s++(\S+)\s++(\S+)', value)
        if match:
            if all(match[index] == '-' for index in range(2, 7)):
                return []  # An empty LLDP slot is no neighbour or interface-state evidence.
            return tables.record(table, local_port=match[1], neighbor=match[2] if match[2] != '-' else None,
                                 neighbor_port=match[6] if match[6] != '-' else None,
                                 capabilities=tables.capabilities(','.join(match[4])) if match[4] != '-' else None)
        return None

    return tables.lines(text, row, (
        r'Managed Switch\s*:\s*' + SERIAL + r'\s+\d+',
        r'Capability codes:', r'R:Router, B:Bridge, T:Telephone, C:DOCSIS Cable Device',
        r'W:WLAN Access Point, P:Repeater, S:Station, O:Other', r'MED type codes:',
        r'Generic:Generic Endpoint \(Class 1\), Media:Media Endpoint \(Class 2\)',
        r'Comms:Communications Endpoint \(Class 3\), Network:Network Connectivity Device',
        r'Portname\s+Status\s+Device-name\s+TTL\s+Capability\s+MED-type\s+Port-ID', r'[_ ]+',
    ))


def supported_tables(*, tables):
    return sorted(key for key in tables.BINDINGS['fortinet'] if key in tables.FIELDS)


def routes(table, text, *, tables, lookup=False, route_lookup=None, Unparsed=None):
    """Adapt the existing FortiOS lookup parser and the compact IPv4 table."""
    import ipaddress

    vrf = 'default'
    numbered = []
    for number, raw in enumerate(text.splitlines(), 1):
        value = raw.strip()
        match = re.fullmatch(r'Routing table for VRF=(\S+)', value)
        if match:
            vrf = match[1].split('(')[0]
            vrf = 'default' if vrf == '0' else vrf
        numbered.append((number, raw))
    if lookup:
        if route_lookup is None or Unparsed is None:
            raise TypeError("lookup requires route_lookup and Unparsed")
        try:
            route = route_lookup(text)
        except (Unparsed, ValueError):
            return [], [{'line': n, 'text': raw} for n, raw in numbered if raw.strip()]
        return ([tables.record('route', prefix=route['prefix'], next_hop=hop['gateway'],
                               interface=hop['interface'], protocol=route['protocol'], vrf=vrf,
                               preference=route['distance'], metric=route['metric'], best=route['best'])
                 for hop in route['next_hops']] if route else []), []

    vrf = 'default'
    rows, unknown, prefix, protocol = [], [], None, None
    codes = {'K': 'kernel', 'C': 'connected', 'S': 'static', 'R': 'rip', 'B': 'bgp',
             'O': 'ospf', 'i': 'isis', 'V': 'bgp', 'E': 'bgp', 'L': 'leaked', 'D': 'leaked'}
    headings = (r'Routing table for VRF=\S+',)
    # FortiOS versions wrap and extend the code legend differently. Match
    # comma-separated code/description items instead of whole fixed lines.
    legend_item = r'(?:[A-Za-z][A-Za-z0-9]*|\*) - [A-Za-z][A-Za-z0-9 /-]*'
    for number, raw in numbered:
        value = raw.strip()
        vrf_heading = re.fullmatch(r'Routing table for VRF=(\S+)', value)
        if vrf_heading:
            vrf = vrf_heading[1].split('(')[0]
            vrf = 'default' if vrf == '0' else vrf
        legend = value.removeprefix('Codes: ')
        if (not value or any(re.fullmatch(h, value) for h in headings)
                or all(re.fullmatch(legend_item, item.strip()) for item in legend.split(','))):
            continue
        head = re.fullmatch(r'([KCSRBOVELDi](?:\*| [A-Za-z0-9]+)?)\s+(\d+(?:\.\d+){3}/\d+)\s+(.+)', value)
        if head:
            try:
                prefix = str(ipaddress.IPv4Network(head[2], strict=False))
            except ValueError:
                prefix = None
            protocol, rest = codes[head[1][0]], head[3]
        elif raw[:1].isspace() and value.startswith('[') and prefix:
            rest = value
        else:
            prefix = None
            unknown.append({'line': number, 'text': raw})
            continue
        connected = re.fullmatch(r'is directly connected, ([^,\s]+)(?:, .*)?', rest)
        # Only the leading pair describes distance and metric, even on a continuation.
        pair = re.match(r'\[(\d+)/(\d+)\] ', rest)
        path = rest[pair.end():] if pair else ''
        hop = re.fullmatch(r'via (\d+(?:\.\d+){3}), ([^,\s]+)(?:, .*)?', path)
        recursive = re.fullmatch(r'via (\d+(?:\.\d+){3}) '
                                 r'\(recursive is directly connected, ([^,\s()]+)\)(?:, .*)?', path)
        summary = re.fullmatch(r'is a summary, (Null|blackhole)(?:, .*)?', path)
        tunnel = re.fullmatch(r'via ([^,\s]+) tunnel (\d+(?:\.\d+){3})(?:, .*)?', path)
        try:
            preference, metric = (int(pair[1]), int(pair[2])) if pair else (None, None)
            gateway = str(ipaddress.IPv4Address(hop[1] if hop else recursive[1] if recursive else tunnel[2])) if hop or recursive or tunnel else None
            interface = (connected[1] if connected else hop[2] if hop else recursive[2] if recursive
                         else summary[1] if summary else tunnel[1] if tunnel else None)
            if prefix is None or interface is None:
                raise ValueError()
        except ValueError:
            unknown.append({'line': number, 'text': raw})
        else:
            rows.append(tables.record('route', prefix=prefix, next_hop=gateway, interface=interface,
                                      protocol=protocol, vrf=vrf, preference=preference, metric=metric))
    return rows, unknown
