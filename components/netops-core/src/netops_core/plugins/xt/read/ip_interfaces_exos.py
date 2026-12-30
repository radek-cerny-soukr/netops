"""IPv4 interfaces of Switch Engine (EXOS)."""
from __future__ import annotations

import re

QUERIES = {'exos': 'ipconfig'}


def parsers(parse):
    return dict.fromkeys(QUERIES, parse)


def exos(table, text, *, scan, address, name):
    """EXOS `show ipconfig`: settings, the routed VLANs (flag E = enabled, U = up) and the flag legend."""
    def handle(raw, value):
        if (re.fullmatch(r'[A-Za-z][A-Za-z0-9()/-]*(?: [A-Za-z0-9()/-]+)* +: .*|IRDP:|Flags: .*|\(\w+\) .*', value)
                or re.fullmatch(r'(?:Advertisement Address|Minimum Interval): .*', value)
                or re.fullmatch(r'Interface\s+IP Address\s+Flags\s+nSIA', value)):
            return []
        m = re.fullmatch(r'(\S+)\s+(\d+\.\d+\.\d+\.\d+)\s+/(\d+)\s+([A-Za-z-]{8,})\s+\d+', value)
        if not m:
            return None
        row = {'interface': name(m[1]), 'admin_status': 'up' if 'E' in m[4] else 'down',
               'oper_status': 'up' if 'U' in m[4] else 'down'}
        return address(row, m[2] + '/' + m[3])
    return scan(text, handle)


def tags(rows, vlans):
    """EXOS: the routed interface is the VLAN itself; its tag comes from the VLAN table by name."""
    for row in rows:
        ids = {vlan['vlan_id'] for vlan in vlans if vlan['name'] == row['interface']}
        if len(ids) == 1 and row['vlan_id'] is None:
            row['vlan_id'] = ids.pop()


JOINS = {'exos': ('vlan_summary', 'vlan', tags)}
