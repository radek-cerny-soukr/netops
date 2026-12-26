"""IPv6 route parsing: EXOS and EOS route tables and one FortiOS IPv6 route lookup ("get router info6 routing-table <address>") as route records.

For FortiOS, only the grammar measured on FortiGate-60F 7.6.8 build 3744 (VDOM disabled, VRF 0) is recognized:
one "Routing entry for <IPv6 prefix>" block of a best connected route whose next hop is
"* directly connected, <interface>" (one next hop), and the exact answer "% Network not in table" (no route).
Every other shape (gateways, several entries, non-best or other protocols, another VRF, IPv4 or mixed
notation, refusals, a lone header) is returned whole as unparsed lines with no records, so it is
never reported as an empty table. This is no qualification of IPv6 forwarding, static, BGP, ECMP,
recursive routes or multi-VDOM operation.
"""
from __future__ import annotations

import ipaddress
import re

from netops_core import prompt as core_prompt


# (profile, table, query) whose blank capture is not the recognized no-route answer.
QUERIES = frozenset({('fortinet', 'route', 'ipv6_route_lookup'),
                     ('exos', 'route', 'ipv6_route_table'),
                     ('exos', 'route', 'ipv6_route_table_vr')} | {
    ('arista_eos', 'route', query) for query in
    ('ipv6_route_table', 'ipv6_route_table_vrf', 'ipv6_route_lookup', 'ipv6_route_lookup_vrf')
})


def _plugin(name, **request):
    from . import plugin_host
    return plugin_host.plugin_call('fortios_routes.' + name, 'fortinet', request)


def blank(text):
    """True when nothing but the known CLI prompt framing and blank lines remains: no answer at all."""
    return _plugin('blank', text=text)


def routes(table, text):
    """(rows, unparsed) of one FortiOS lookup (the rule is `fortios_routes.routes` of the plugin)."""
    return _plugin('routes', table=table, text=text)


def exos_routes(table, text):
    from . import plugin_host, tables
    return plugin_host.xt_layer('read.routes_ipv6_exos').exos_routes(table, text, tables=tables)


def ios_table(table, text):
    """IOS IPv6 RIB: validate the printed entry count and emit one record per next hop."""
    from . import tables as t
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
            current, pending = None, []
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
        entry = re.fullmatch(r'([A-Z][A-Za-z0-9]*)\s+([0-9A-Fa-f:]+/\d+)\s+\[\d+/\d+\](?:, tag \d+)?', value)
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
                current = (str(ipaddress.IPv6Network(entry[2], strict=False)), protocol, vrf)
            except ValueError:
                pass
            continue
        hop = re.fullmatch(r'via (\S+), (\S+(?: connected)?)', value)
        if current and hop:
            try:
                if hop[2] in ('directly connected', 'receive'):
                    interface, gateway = t.port(hop[1]), None
                else:
                    gateway, interface = str(ipaddress.IPv6Address(hop[1])), ('Null0' if hop[2] == 'Null' else _ios_port(hop[2]))
                    if gateway == '::':
                        gateway = None
                rows.append(t.record('route', prefix=current[0], protocol=current[1], vrf=current[2],
                                     next_hop=gateway, interface=interface))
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


def _ios_port(value):
    from . import tables as t
    if re.fullmatch(r'(?:Serial|Se|POS|ATM)[0-9]+(?:/[0-9]+){0,3}(?:\.[0-9]+)?', value):
        return value
    return t.port(value)


def nxos(table, text):
    """Measured NX-OS IPv6 RIB grammar, including an explicitly empty RIB.

    A prefix without a next hop is an incomplete capture, never an empty RIB.
    """
    from . import tables
    rows, unknown = tables.route_nxos(text)
    if not re.search(r'^IPv6 Routing Table for VRF "[^\"]+"', text, re.M):
        return [], [{'line': n, 'text': raw} for n, raw in enumerate(text.splitlines(), 1) if raw.strip()]
    prefixes = {row['prefix'] for row in rows}
    for number, raw in enumerate(text.splitlines(), 1):
        match = re.match(r'([0-9a-fA-F:]+/\d+), ubest/mbest:', raw.strip())
        if match and str(ipaddress.IPv6Network(match[1], strict=False)) not in prefixes:
            unknown.append({'line': number, 'text': raw})
    return rows, unknown


def eos_routes(table, text):
    """Reuse EOS multipath records; a header or an unfinished route is not an empty RIB."""
    from . import tables
    rows, unknown = tables.route_eos(text)
    if not rows and not unknown and not re.search(r'Displaying 0 of [0-9]+ IPv6 routing table entries', text):
        unknown = [{'line': n, 'text': line} for n, line in enumerate(text.splitlines(), 1) if line.strip()]
    # A trailing prefix without its forwarding line is a cut capture, even after valid records.
    numbered = [(n, line) for n, line in enumerate(text.splitlines(), 1) if line.strip()]
    if numbered and re.fullmatch(r'[A-Z][A-Z0-9 ]*\s+[0-9A-Fa-f:]+/[0-9]+(?: \[\d+/\d+\])?', numbered[-1][1].strip()):
        n, line = numbered[-1]
        if not any(item['line'] == n for item in unknown):
            unknown.append({'line': n, 'text': line})
    return rows, unknown


def fortios_table(table, text):
    from . import plugin_host
    return plugin_host.plugin_call('fortios_routes.fortios_table', 'fortinet', dict(table=table, text=text))
