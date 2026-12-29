"""IOS and NX-OS IPv6 routing tables."""
from __future__ import annotations

import ipaddress
import re

from netops_core import prompt as core_prompt


def bind(tables):
    """Resolve the role's table services only when a registered parser runs."""
    global _tables
    _tables = tables


def route_ipv6__ios_table(table, text):
    """IOS IPv6 RIB: validate the printed entry count and emit one record per next hop."""
    t = _tables()
    current = None
    rows, unknown = [], []
    numbered = list(enumerate(core_prompt.cleaned(text, 'cisco_ios').splitlines(), 1))
    pending = []
    header = None
    expected_entries = parsed_entries = 0
    legend = False
    for number, raw in numbered:
        value = raw.strip()
        if not value:
            continue
        heading = re.fullmatch(r'IPv6 Routing Table - (?:(\S+) - )?(\d+) entr(?:y|ies)', value)
        if heading:
            if header is not None and expected_entries != parsed_entries:
                unknown.append(header)
            unknown.extend(pending)
            current, pending, legend = None, [], False
            header = {'line': number, 'text': raw}
            vrf = heading[1] or 'default'
            expected_entries, parsed_entries = int(heading[2]), 0
            continue
        if value.startswith('Codes:'):
            legend = True
            continue
        if legend and re.match(r'\s{5,}\S+ - ', raw):
            continue
        legend = False
        # IOS XE 17.18.2 appends the route tag to BGP/redistributed entries:
        # "B   2001:DB8::/64 [20/0], tag 65001" (measured, xe routing verification).
        entry = re.fullmatch(r'([A-Z][A-Za-z0-9]*)\s+([0-9A-Fa-f:]+/\d+)\s+\[(\d+)/(\d+)\](?:, tag \d+)?', value)
        if entry:
            if pending:
                unknown.extend(pending)
            current = None
            pending = [{'line': number, 'text': raw}]
            protocol = {'C': 'connected', 'L': 'local', 'LC': 'local', 'S': 'static', 'B': 'bgp', 'R': 'rip',
                        'O': 'ospf', 'OI': 'ospf', 'OE1': 'ospf', 'OE2': 'ospf', 'ON1': 'ospf', 'ON2': 'ospf',
                        'D': 'eigrp', 'EX': 'eigrp', 'I1': 'isis', 'I2': 'isis', 'IA': 'isis',
                        'ND': 'nd', 'NDp': 'nd'}.get(entry[1])
            try:
                if header is None or protocol is None:
                    raise ValueError
                current = dict(prefix=str(ipaddress.IPv6Network(entry[2], strict=False)), protocol=protocol,
                               vrf=vrf, preference=int(entry[3]), metric=int(entry[4]))
            except ValueError:
                pass
            continue
        hop = re.fullmatch(r'via (\S+), (\S+(?: connected)?)', value)
        if current and hop:
            try:
                if hop[2] in ('directly connected', 'receive'):
                    interface = 'SR0' if hop[1] == 'SR0' else t.port(hop[1])
                    gateway = None
                else:
                    gateway, interface = str(ipaddress.IPv6Address(hop[1])), ('Null0' if hop[2] == 'Null' else route_ipv6___ios_port(hop[2]))
                    if gateway == '::':
                        gateway = None
                rows.append(t.record('route', **current, next_hop=gateway, interface=interface))
                if pending:
                    parsed_entries += 1
                pending = []
                continue
            except ValueError:
                pass
        unknown.extend(pending)
        pending = []
        current = None
        unknown.append({'line': number, 'text': raw})
    unknown.extend(pending)
    if header is None:
        return rows, [{'line': n, 'text': raw} for n, raw in numbered if raw.strip()]
    if expected_entries != parsed_entries:
        unknown.append(header)
    return rows, sorted(unknown, key=lambda item: item['line'])


def route_ipv6___ios_port(value):
    t = _tables()
    if re.fullmatch(r'(?:Serial|Se|POS|ATM)[0-9]+(?:/[0-9]+){0,3}(?:\.[0-9]+)?', value):
        return value
    return t.port(value)


def route_ipv6__nxos(table, text):
    """Measured NX-OS IPv6 RIB grammar, including an explicitly empty RIB.

    A prefix without a next hop is an incomplete capture, never an empty RIB.
    """
    from .tables import tables__route_nxos
    if not re.search(r'^IPv6 Routing Table for VRF "[^\"]+"', text, re.M):
        return [], [{'line': n, 'text': raw} for n, raw in enumerate(text.splitlines(), 1) if raw.strip()]
    return tables__route_nxos(text)
