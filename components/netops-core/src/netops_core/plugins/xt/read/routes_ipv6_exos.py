"""IPv6 routes of Switch Engine (EXOS)."""
from __future__ import annotations

import ipaddress
import re


def exos_routes(table, text, *, tables):
    """EXOS IPv6 two-line routes; a header and final route count prove completion.

    Live empty captures: EXOS-VM 33.6.1.14 and X440/X435 33.7.1.6-patch1-11.
    Populated shape: vendor show_iproute_ipv6.shtml example (switch routing evidence).
    """
    numbered = [(n, raw) for n, raw in enumerate(text.splitlines(), 1) if raw.strip()]
    rows, unknown = [], []
    pending = None
    header = False
    count = None
    for number, raw in numbered:
        value = raw.strip()
        if re.fullmatch(r'Ori Destination\s+Mtr\s+Flags\s+Duration', value):
            header = True
            continue
        if re.fullmatch(r'Gateway\s+Interface', value):
            continue
        total = re.fullmatch(r'Total number of routes\s*=\s*(\d+)', value)
        if total:
            count = int(total[1])
            continue
        head = re.fullmatch(r'[#*@]?([a-z0-9]{1,3})\s+(\S+/\d+)\s+(\d+)\s+\S+\s+\S+', value)
        if head and header:
            if pending is not None:
                unknown.append({'line': pending[0], 'text': pending[1]})
            pending = (number, raw, head[1], head[2], head[3], value.startswith(('*', '#')))
            continue
        hop = re.fullmatch(r'([0-9a-fA-F:]+(?:%[A-Za-z0-9_.:-]+)?)\s+(\S+)', value)
        if hop and pending is not None:
            try:
                prefix = pending[3].split('%')[0] + ('/' + pending[3].rsplit('/', 1)[1] if '%' in pending[3] else '')
                prefix = str(ipaddress.IPv6Network(prefix, strict=False))
                gateway = str(ipaddress.IPv6Address(hop[1].split('%')[0]))
                origin = pending[2]
                protocol = {'d': 'connected', 's': 'static', 'or': 'ospfv3', 'oa': 'ospfv3', 'o': 'ospfv3',
                            'o1': 'ospfv3', 'o2': 'ospfv3', 'oe': 'ospfv3', 'be': 'bgp', 'bi': 'bgp', 'bg': 'bgp'}.get(origin, origin)
                rows.append(tables.record('route', prefix=prefix, next_hop=None if origin == 'd' else gateway,
                                          interface=hop[2], protocol=protocol, vrf='VR-Default',
                                          metric=int(pending[4]), best=pending[5]))
            except ValueError:
                unknown.extend([{'line': pending[0], 'text': pending[1]}, {'line': number, 'text': raw}])
            pending = None
            continue
        if tables.matches(value, tables.EXOS_HEADINGS['route']):
            continue
        if pending is not None:
            unknown.append({'line': pending[0], 'text': pending[1]})
            pending = None
        unknown.append({'line': number, 'text': raw})
    if pending is not None:
        unknown.append({'line': pending[0], 'text': pending[1]})
    if not header or count is None or count != len(rows):
        # No optimistic empty/complete result from a partial capture.
        return [], [{'line': n, 'text': raw} for n, raw in numbered]
    return rows, sorted(unknown, key=lambda item: item['line'])
