"""Small pure helpers of the table parsers: fixed-width columns, pattern match, MAC type, route protocol, cell port.

The functions are the shared part of the table parsers of the device families; they know no device family. What the
caller owns is handed in: `port` (the port-name check of the role, raising ValueError for a non-port), the
system-port pattern and the optional-field registries (the role extends them while it registers its families).
The module imports no role and no plugin and keeps the behaviour of 1.0.23.
"""
from __future__ import annotations

import re


def columns(header, *names):
    """Start offsets of fixed-width columns, taken from the header line the device printed."""
    return [header.index(name) for name in names]


def cut(raw, starts, index):
    end = starts[index + 1] if index + 1 < len(starts) else None
    return raw[starts[index]:end].strip()


def matches(value, patterns):
    return any(re.fullmatch(pattern, value, re.I) for pattern in patterns)


def mac_type(word):
    word = word.lower()
    return 'dynamic' if word in ('dynamic', 'd', 'learn', 'learned') else 'static' if 'static' in word or word in ('s', 'secure') else word


def protocol_of(via):
    word = via.split()[0].lower() if via else None
    return {'connected': 'connected', 'static': 'static', 'rip': 'rip', 'ospf': 'ospf', 'bgp': 'bgp', 'eigrp': 'eigrp',
            'isis': 'isis', 'local': 'local'}.get(word, word)


def optional_fields(optional, profile_optional, profile, table):
    """Fields a table may leave empty for a profile; `optional` and `profile_optional` are the registries of the role."""
    return set(optional.get(table, ())) | profile_optional.get(profile, {}).get(table, set())


def port_list(text, port, system_ports):
    """Comma separated ports of a VLAN or MAC row; the CPU/system pseudo ports are not member ports."""
    return [port(item) for item in re.split(r'[,\s]+', text) if item and not system_ports.fullmatch(item.rstrip(',*'))]


def interface_cell(cell, port):
    """First interface of an ARP interface cell ("Vlan10, Ethernet1", "irb.10 [ge-0/0/1.0]"); None if blank."""
    cell = (cell or '').strip()
    if not cell:
        return None
    return port(re.split(r'[,\s]', cell)[0])
