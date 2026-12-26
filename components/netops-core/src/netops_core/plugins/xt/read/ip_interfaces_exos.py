"""IPv4 interfaces of Switch Engine (EXOS)."""
from __future__ import annotations

import re


def exos(table, text, *, tables, address, name):
    """EXOS `show ipconfig`: settings, the routed VLANs (flag E = enabled, U = up) and the flag legend."""
    t = tables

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
    return t.scan(text, handle)
