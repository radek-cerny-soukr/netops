"""Switch Engine (EXOS) port error counters: the port selector, the RX and TX tables and their join.

The Helper keeps the common steps and asks this module for the platforms of PROFILES."""
from __future__ import annotations

import re

from . import exos_ports

PROFILES = ('exos',)
# The first of the two reads; `read_errors` fetches the other one.
QUERY = 'ports_rx_errors'


def port(interface):
    if not isinstance(interface, str) or not re.fullmatch(r'[1-9]\d*(?::[1-9]\d*){0,2}', interface):
        raise ValueError('invalid Switch Engine port')
    return interface


def request(interface, *, normalize_port):
    filters = {}
    if interface is not None:
        filters['port'] = normalize_port(port(interface))['name']
    return QUERY, {}, filters


def read_cost(profile):
    """Reserve the complementary TX read even if RX eventually fails."""
    return profile in PROFILES


_EXOS_PROMPT = re.compile(r'(?:\* )?[\w.-]+\.\d+ [#>]\s*')


def metadata(value, *, other):
    return value.startswith('show ') or _EXOS_PROMPT.fullmatch(value) or other(value)


def optics_payload(platform, query, text, parameters, *, transceiver, environment):
    if platform not in PROFILES:
        return {}
    if query == "interface_transceiver":
        return {"optics": transceiver(text, str((parameters or {}).get("interface", "")))}
    if query == "temperature":
        return {"environment": environment(text)}
    return {}


def read_errors(result, fetch, counters):
    return exos_ports.read_errors(result, fetch, counters)


def exos(text, *, record, _metadata):
    rows, unknown, direction = [], [], None
    for number, raw in enumerate(text.splitlines(), 1):
        value = re.sub(r'\x1b\[[0-9;]*[A-Za-z]', '', raw).strip()
        if value == 'Port Rx Error Monitor':
            direction = 'rx'
            continue
        if value == 'Port Tx Error Monitor':
            direction = 'tx'
            continue
        if (not value or re.fullmatch(r'[= -]+', value) or _metadata(value) or
                re.fullmatch(r'Port\s+Link\s+(?:Rx\s+){6}Rx|Port\s+Link\s+(?:Tx\s+){5}Tx', value) or
                re.fullmatch(r'State\s+Crc\s+Over\s+Under\s+Frag\s+Jabber\s+Align\s+Lost', value) or
                re.fullmatch(r'State\s+Coll\s+Late coll\s+Deferred\s+Errors\s+Lost\s+Parity', value) or
                value.startswith(('Link State: ', '> indicates Port Display Name ')) or
                value == 'Press <SPACE> to continue or <Q> to quit:'):
            continue
        m = re.fullmatch(r'(\d+(?::\d+){0,2})\s+(?:\S+\s+)?(?:A|R|NP|L)\s+((?:\d+\s+){5,6}\d+)', value)
        if m and direction:
            counts = [int(c) for c in m[2].split()]
            if len(counts) == (7 if direction == 'rx' else 6):
                row = record(m[1])
                if direction == 'rx':
                    row['crc'] = counts[0]
                else:
                    row['tx_errors'] = counts[3]
                rows.append(row)
                continue
        unknown.append({'line': number, 'text': raw})
    return rows, unknown
