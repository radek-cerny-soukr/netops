"""FortiOS IPv4 interfaces, IPv6 connected route lookup and IPv6 routing table."""
from __future__ import annotations

import ipaddress
import re

from netops_core import prompt as core_prompt
from netops_core.read.ip_interfaces import address, canonical_ipv6_prefix

NAME = re.compile(r'[A-Za-z0-9_][A-Za-z0-9_.:/-]{0,63}')


def name(value, *, tables):
    """Canonical interface name: the shared port normalizer, else the safe name as printed."""

    try:
        return tables.port(value)
    except ValueError:
        if NAME.fullmatch(value):
            return value
        raise


def fortinet(table, text, *, tables):
    """FortiOS `get system interface`: one `== [ name ]` heading and one attribute line per interface.
    `status` is the configured (administrative) state; the output has no link state and no VLAN ID."""

    def handle(raw, value):
        if re.fullmatch(r'== \[ \S+ \]', value):
            return []
        if not value.startswith('name: '):
            return None
        fields = dict(part.split(': ', 1) for part in re.split(r'\s{2,}', value))
        if fields.get('status') not in ('up', 'down'):
            return None
        ip = fields.get('ip')
        if ip is None or ip.split()[0] == '0.0.0.0':
            return []
        return address({'interface': name(fields['name'], tables=tables), 'admin_status': fields['status'], 'oper_status': None},
                       ip, tables=tables)
    return tables.scan(text, handle)


NO_ROUTE = '% Network not in table'
_VRF = re.compile(r'Routing table for VRF=(?:0|default\(0\))')
_ENTRY = re.compile(r'Routing entry for ([0-9A-Fa-f:]+/[0-9]{1,3})')
_KNOWN = re.compile(r'Known via "connected", distance ([0-9]+), metric ([0-9]+), best')
_UPDATE = re.compile(r'Last update [0-9A-Za-z:]+ ago')
_CONNECTED = re.compile(r'\* directly connected, ([A-Za-z0-9_][A-Za-z0-9_.-]{0,14})')


def blank(text):
    """True when nothing but the known CLI prompt framing and blank lines remains: no answer at all."""
    return not core_prompt.cleaned(text, 'fortinet').strip()


def routes(table, text, *, tables):
    """(rows, unparsed) of one lookup; unparsed holds every non-blank line when the shape is not recognized."""

    numbered = [(number, raw) for number, raw in
                enumerate(core_prompt.cleaned(text, 'fortinet').splitlines(), 1) if raw.strip()]
    unknown = [{'line': number, 'text': raw} for number, raw in numbered]
    body = [raw.strip() for _, raw in numbered]
    if body == [NO_ROUTE]:
        return [], []
    if body[:1] and _VRF.fullmatch(body[0]):
        body = body[1:]
    if len(body) < 3:
        return [], unknown
    entry, known = _ENTRY.fullmatch(body[0]), _KNOWN.fullmatch(body[1])
    if not entry or not known:
        return [], unknown
    rest = body[2:]
    if rest and _UPDATE.fullmatch(rest[0]):
        rest = rest[1:]
    hop = _CONNECTED.fullmatch(rest[0]) if len(rest) == 1 else None
    if hop is None:
        return [], unknown
    try:
        prefix = canonical_ipv6_prefix(entry[1])
        preference, metric = int(known[1]), int(known[2])
    except ValueError:
        return [], unknown
    # VRF 0 is "default", as in the IPv4 route records; a connected route has no gateway.
    return [tables.record(table, prefix=prefix, next_hop=None, interface=hop[1], protocol='connected', vrf='default',
                          preference=preference, metric=metric, best=True)], []


FORTIOS_CODES = {'K': 'kernel', 'C': 'connected', 'S': 'static', 'R': 'rip', 'O': 'ospf', 'B': 'bgp', 'i': 'isis',
                 'V': 'bgp', 'L': 'leaked', 'D': 'leaked'}
_FORTIOS_LEGEND_ITEM = re.compile(r'(?:[A-Za-z][A-Za-z0-9]*|\*|>) - [A-Za-z][A-Za-z0-9 /-]*')
_FORTIOS_HEADINGS = re.compile(r'IPv6 Routing Table|Timers: Uptime')
_FORTIOS_ROW = re.compile(
    r'(?:(?P<code>[KCSROBiVLD])\*?(?: (?:IA|N1|N2|E1|E2|L1|L2|ia))?\s+(?P<prefix>[0-9A-Fa-f:]+/\d{1,3})\s+)?'
    r'(?:\[(?P<distance>\d+)/(?P<metric>\d+)\] )?via (?P<via>[0-9A-Fa-f:]+)'
    r'(?:, (?P<interface>[A-Za-z0-9_][A-Za-z0-9_.-]{0,15})'
    r'| +\(recursive via (?P<resolved>[0-9A-Fa-f:]+), (?P<egress>[A-Za-z0-9_][A-Za-z0-9_.-]{0,15})\)), [^,\s]+'
    r'(?:, \[\d+/\d+\])?')


def fortios_table(table, text, *, tables):
    """(rows, unparsed) of the whole FortiOS IPv6 routing table; an unknown line is kept as unparsed."""

    rows, unknown, vrf, prefix, protocol = [], [], 'default', None, None
    for number, raw in enumerate(core_prompt.cleaned(text, 'fortinet').splitlines(), 1):
        value = raw.strip()
        heading = re.fullmatch(r'Routing table for VRF=(\S+)', value)
        if heading:
            name = heading[1].split('(')[0]
            vrf = 'default' if name in ('0', 'default') else name
            prefix = None
            continue
        items = [item.strip() for item in value.removeprefix('Codes: ').split(',') if item.strip()]
        # The IPv6 legend lines end with "," (measured), so an empty last item is no legend item.
        if not value or _FORTIOS_HEADINGS.fullmatch(value) or items and all(
                _FORTIOS_LEGEND_ITEM.fullmatch(item) for item in items):
            continue
        row = _FORTIOS_ROW.fullmatch(value)
        continuation = row is not None and row['prefix'] is None and raw[:1].isspace() and prefix is not None
        if row is None or (row['prefix'] is None and not continuation):
            prefix = None
            unknown.append({'line': number, 'text': raw})
            continue
        try:
            if row['prefix'] is not None:
                if '.' in row['prefix']:
                    raise ValueError('not an IPv6 prefix')
                prefix, protocol = str(ipaddress.IPv6Network(row['prefix'], strict=True)), FORTIOS_CODES[row['code']]
            gateway = ipaddress.IPv6Address(row['via'])
            preference = int(row['distance']) if row['distance'] else None
            metric = int(row['metric']) if row['metric'] else None
            if row['resolved']:
                ipaddress.IPv6Address(row['resolved'])
        except ValueError:
            prefix = None
            unknown.append({'line': number, 'text': raw})
            continue
        connected = gateway == ipaddress.IPv6Address('::')
        rows.append(tables.record(table, prefix=prefix, next_hop=None if connected else str(gateway),
                                  interface=row['interface'] or row['egress'], protocol=protocol, vrf=vrf,
                                  preference=preference, metric=metric))
    return rows, unknown
