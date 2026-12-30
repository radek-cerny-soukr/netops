"""Port VLAN membership of Switch Engine (EXOS) from `show vlan detail`, with the port state from the port table."""
from __future__ import annotations

import re

MEMBERSHIP_QUERY = 'vlan_detail'

# The second read of the shared `port_vlan` table: its records supply the state of a port.
STATUS_QUERY = 'ports'


def exos(text, *, port, scan, row):
    from ipaddress import IPv6Interface
    ports = {}
    current_vlan, membership, in_flags = None, None, False
    block = ipv6_metadata = False
    expected = None
    counted = {}
    incomplete = []

    def close():
        if block and (current_vlan is None or expected != (len(counted), sum(counted.values()))):
            incomplete.append('VLAN membership port count missing or mismatched')

    # These are metadata fields of show vlan detail, not arbitrary lines to discard.
    metadata = re.compile(r'(?:Admin State|Description|Virtual router|IP Anycast|IPv[46](?: MC)? Forwarding|'
                          r'Primary IP|Secondary IP|IPv6|STPD|Layer 2 Forwarding|Protocol|Loopback|NetLogin|'
                          r'QosProfile|Flood Rate Limit QosProfile|Suppress ARP|Suppress ND|Proxy ARP):')

    def handle(raw, value):
        nonlocal current_vlan, membership, in_flags, block, expected, ipv6_metadata
        if ipv6_metadata:
            address = re.fullmatch(r'([\da-fA-F:]+/\d{1,3})(?: \(Tentative\))?', value)
            if address and raw.startswith(('\t\t', '        ')):
                try:
                    IPv6Interface(address[1])
                except ValueError:
                    return None
                return []
            ipv6_metadata = False
        if value.startswith('VLAN Interface with name '):
            close()
            block, expected = True, None
            counted.clear()
            current_vlan, membership, in_flags = None, None, False
            return []
        if 'Tagging:' in value:
            match = re.search(r'802\.1Q Tag\s+(\d+)\b', value)
            if not match:
                return None
            current_vlan = int(match[1])
            return []
        if value.startswith('Ports:'):
            match = re.fullmatch(r'Ports:\s+(\d+)\.\s+\(Number of active ports=(\d+)\)', value)
            if not match or expected is not None:
                return None
            expected = (int(match[1]), int(match[2]))
            membership = None
            return []
        if value.startswith('Flags:'):
            membership, in_flags = None, True
            return []
        if in_flags and re.match(r'\([A-Za-z*!]\) ', value):
            return []
        if value == '#':
            return []
        if metadata.match(value):
            membership = None
            ipv6_metadata = value.startswith('IPv6:')
            return []
        match = re.match(r'(Tag|Untag):\s*(.*)', value)
        if match:
            membership, value = match[1], match[2]
        if membership:
            if current_vlan == 4095 and value in ('Mgmt-port on Mgmt is active', 'Mgmt-port on Mgmt is down'):
                counted['Mgmt-port'] = value.endswith('active')
                return []
            if not current_vlan or not 1 <= current_vlan <= 4094:
                return None
            if value in ('None', 'none', ''):
                return []
            for token in value.split(','):
                if not token.strip():
                    continue
                match = re.fullmatch(r'\s*([*!]*)(\d+(?::\d+)?)(?:-([0-9:]+))?([A-Za-z]*)(?:\([^)]*\))?[A-Za-z]*\s*', token)
                if not match:
                    return None
                first, last = match[2], match[3] or match[2]
                prefix = first.rsplit(':', 1)[0] + ':' if ':' in first else ''
                low, high = int(first.split(':')[-1]), int(last.split(':')[-1])
                if not 1 <= low <= high <= 4096:
                    return None
                for number in range(low, high + 1):
                    name = port(prefix + str(number))
                    if name in counted:
                        return None
                    counted[name] = '*' in match[1]
                    item = ports.setdefault(name, row(name, tagged=[]))
                    if '*' in match[1]:
                        item['oper_status'] = 'up'
                    # Lack of an active VLAN flag does not prove physical link down.
                    if membership == 'Tag':
                        item['tagged_vlans'].append(current_vlan)
                    else:
                        item['access_vlan'] = current_vlan
            return []
        return None

    _, unknown = scan(text, handle)
    close()
    if incomplete:
        unknown.append({'line': len(text.splitlines()), 'text': incomplete[0]})
    for item in ports.values():
        item['tagged_vlans'] = sorted(set(item['tagged_vlans']))
        item['mode'] = 'trunk' if item['tagged_vlans'] else 'access'
        if item['mode'] == 'trunk':
            item['native_vlan'], item['access_vlan'] = item['access_vlan'], None
    return list(ports.values()), unknown


def join_status(ports, item):
    if item['name'] in ports:
        ports[item['name']]['oper_status'] = item['oper_status']


def join_interfaces(result, *, read_enabled, combine):
    """EXOS tagging comes from VLAN membership, never from a count of VLANs."""
    descriptions = read_enabled('ports_description', 'interface')
    if descriptions is not None:
        named = {row['name']: row['description'] for row in descriptions['records']}
        for row in result['records']:
            if row['name'] in named:
                row['description'] = named[row['name']]
        # This auxiliary query intentionally supplies descriptions only.
        descriptions['coverage']['missing_fields'] = []
        descriptions['coverage']['complete'] = descriptions['status'] in ('ok', 'empty') and not descriptions['unparsed']
        descriptions['warnings'] = [w for w in descriptions['warnings'] if w != 'fields_absent_in_catalogue_output']
        combine(result, descriptions)
    else:
        result['warnings'].append('interface_description_join_not_enabled')
    membership = read_enabled(MEMBERSHIP_QUERY, 'port_vlan')
    if membership is None:
        for row in result['records']:
            row['trunk'] = None
        result['warnings'].append('interface_vlan_join_not_enabled')
        result['coverage']['complete'] = False
        return result
    members = {row['port']: row for row in membership['records']}
    for row in result['records']:
        item = members.get(row['name'])
        row['trunk'] = bool(item['tagged_vlans']) if item else None
        row['vlan_id'] = (item['native_vlan'] if item['mode'] == 'trunk' else item['access_vlan']) if item else None
    combine(result, membership)
    result['coverage']['parsed_records'] = len(result['records'])
    result['coverage']['missing_fields'] = [field for field in result['coverage']['missing_fields']
        if all(row.get(field) is None for row in result['records'])]
    result['coverage']['complete'] = (result['status'] in ('ok', 'empty') and not result['unparsed']
        and not result['coverage']['missing_fields'] and membership['coverage']['complete'])
    if not result['coverage']['missing_fields']:
        result['warnings'] = [w for w in result['warnings'] if w != 'fields_absent_in_catalogue_output']
    return result
