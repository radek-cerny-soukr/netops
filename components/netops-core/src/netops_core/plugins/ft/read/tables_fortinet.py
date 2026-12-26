"""FortiOS and FortiSwitch neighbor, MAC and LLDP tables, the FortiADC IPv6 neighbors and the FortiOS lines of a BGP summary.

`tables` is the table module of the role (the record shape and the line scanners)."""
from __future__ import annotations

import ipaddress
import re

from netops_core.read.tables import MAC, vlan

# Layouts of the common BGP summary parser that FortiOS prints: the IOS columns under a VRF heading.
BGP_STYLES = ('fortinet',)


def bgp_neighbor_total(style, value):
    """True for the FortiOS line that closes a BGP summary."""
    return bool(style in BGP_STYLES and re.fullmatch(r'Total number of neighbors \d+', value))


def fortinet(table, text, *, tables):
    pending = [None]
    def row(value):
        if table == 'neighbor_l3':
            m = re.fullmatch(r'ifindex=\d+ ifname=(\S+) (\S+) ('+MAC+r') state=\S+.*', value)
            if m:
                return tables.record(table, ip=str(ipaddress.ip_address(m[2])), mac=tables.normalize_mac(m[3]), interface=m[1], vlan_id=vlan(m[1]))
            return tables.neighbor_line(value, 'fortinet')
        if table == 'mac_entry':
            m = re.fullmatch(r'MAC:\s*('+MAC+r')\s+VLAN:\s*(\d+)\s+(Port|Trunk):\s*([^\s(]+)\s*\((?:port|trunk)-id\s+\d+\)', value)
            if m:
                r = tables.record(table, mac=tables.normalize_mac(m[1]), vlan_id=int(m[2]), port=m[4],
                           type='trunk' if m[3] == 'Trunk' else None)
                pending[0] = r
                return r
            m = re.fullmatch(r'Flags:\s*0x[0-9a-fA-F]+\s*\[([^\]]*)\]', value)
            if m and pending[0]:
                if pending[0]['type'] != 'trunk':
                    flags = m[1].split()
                    pending[0]['type'] = 'dynamic' if 'dynamic' in flags else 'static' if 'static' in flags else None
                return []
        if table == 'lldp_neighbor':
            m = re.fullmatch(r'(port\d+(?:\.\d+)?)\s+(\S+)\s+(\S+)\s+(\S+)\s*(.*)', value)
            if m:
                return tables.record(table, local_port=m[1], neighbor=m[4], neighbor_port=m[3], capabilities=m[5] or None)
        return None
    return tables.lines(text, row, (r'Address\s+Age\(min\)\s+Hardware Addr\s+Interface',
                            r'Managed Switch\s*:\s*[A-Z0-9]+\s+\d+', r'flag bit (?:pattern|Mask):\s*0x[0-9a-fA-F]+',
                            r'(?:vlan|port-id|trunk-id) map:\s*\d+-\d+',
                            r'Port\s+Chassis ID\s+Port ID\s+System Name(?:\s+Capabilities)?', r'No LLDP neighbors found\.?'))


def _fortiadc_ipv6_neighbors(table, text, *, tables):
    header = r'Address\s+Age\(min\)\s+Hardware Addr\s+Interface'
    row_pattern = re.compile(r'(\S+)\s+(\d{1,9}|-)\s+(' + MAC + r')\s+([A-Za-z0-9][A-Za-z0-9_.-]{0,62})')

    def row(value):
        match = row_pattern.fullmatch(value)
        if match is None:
            return None
        try:
            address = ipaddress.IPv6Address(match[1])
        except ValueError:
            return None
        if address.scope_id is not None and not address.is_link_local:
            return None
        return {
            **tables.record(table, ip=str(address).partition('%')[0], mac=tables.normalize_mac(match[3]), interface=match[4]),
            'age_minutes': None if match[2] == '-' else int(match[2]),
        }

    first = next((line.strip() for line in text.splitlines() if line.strip()), '')
    if re.fullmatch(header, first) is None:
        return [], [{'line': 1, 'text': 'missing IPv6 Neighbor Discovery table header'}]
    return tables.lines(text, row, (header,))
