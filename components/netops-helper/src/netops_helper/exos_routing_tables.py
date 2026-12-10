"""Neighbor tables from the ExtremeXOS SSH catalogue."""
from __future__ import annotations

import ipaddress
import re

from . import tables


_OSPF_HEADER = r'Neighbor ID\s+Pri State\s+Up/Dead Time\s+'
_OSPF_HEADERS = {
    'ipv4': _OSPF_HEADER + r'Address\s+Interface',
    'ipv6': _OSPF_HEADER + r'Interface\s+InstanceID',
}
_OSPF_TAIL = {
    'ipv4': r'\d+:\d{2}:\d{2}:\d{2}\s+(?P<address>\S+)\s+(?P<interface>\S+)',
    'ipv6': r'\d+:\d{2}:\d{2}\s+(?P<interface>\S+)\s+\d{1,3}',
}
_OSPF_ROW = {
    family: re.compile(
        r'(?P<router_id>\S+)\s+\d{1,3}\s+'
        r'(?P<state>DOWN|ATTEMPT|INIT|2WAY|EXSTART|EXCHANGE|LOADING|FULL)'
        r'\s*/(?P<role>DR|BDR|DROTHER|DOTHER|-)\s+'
        r'\d+:\d{2}:\d{2}:\d{2}/' + tail
    )
    for family, tail in _OSPF_TAIL.items()
}
_OSPF_TOTAL = re.compile(r'Total number of neighbors:\s+(\d+)(?: \(All neighbors in Full state\))?')
_BFD_STATE = re.compile(r'(?:None|Disabled|Active|Down|Up|Init|AdminDown|Error \(Session Limit Exceeded\))')
_BGP_HEADER = r'Peer\s+AS\s+Weight State\s+InMsgs OutMsgs\(InQ\)\s+Up/Down'
_BGP_ROW = re.compile(
    r'[EI][de][r-][m-]\s+(?P<peer>\S+)\s+(?P<asn>\d{1,10}(?:\.\d{1,5})?)\s+'
    r'\d+\s+(?P<state>\S+)\s+\d+\s+\d+\s*\(\s*\d+\s*\)\s+\d+:\d+:\d{2}:\d{2}'
)
_BGP_TOTAL = re.compile(r'Total Peers\s*:\s*(\d+)')
_BGP_LEGEND = (
    r'Flags: \(d\) disabled, \(e\) enabled, \(E\) external peer, \(I\) internal peer',
    r'\(m\) EBGP multihop, \(r\) route reflector client',
    r'BGP Peer Statistics',
)
_BGP_STATISTICS = (
    r'EBGP Peers\s*:\s*\d+\s+IBGP Peers\s*:\s*\d+',
    r'RR Client\s*:\s*\d+\s+EBGP Multihop\s*:\s*\d+',
    r'Enabled\s*:\s*\d+\s+Disabled\s*:\s*\d+',
)


def _lines(text):
    return [(number, line.strip()) for number, line in enumerate(text.splitlines(), 1) if line.strip()]


def _matches(lines, patterns):
    return len(lines) == len(patterns) and all(
        re.fullmatch(pattern, value) for (_, value), pattern in zip(lines, patterns)
    )


def _unknown(line, value):
    return [], [{'line': line, 'text': value}]


def ospf_neighbors(table, text, *, family):
    lines = _lines(text)
    if not _matches(lines[:3], (_OSPF_HEADERS[family], r'BFD Session State', r'={3,}')):
        return _unknown(1, 'Unrecognized Switch Engine OSPF table header')
    entries = lines[3:]
    if family == 'ipv4':
        total = _OSPF_TOTAL.fullmatch(entries[-1][1]) if entries else None
        if total is None or int(total[1]) * 2 != len(entries) - 1:
            return _unknown(lines[-1][0], 'Missing or inconsistent Switch Engine OSPF neighbor count')
        entries = entries[:-1]
    if len(entries) % 2:
        return _unknown(*entries[-1])

    rows = []
    for (number, value), (bfd_number, bfd) in zip(entries[::2], entries[1::2]):
        row = _OSPF_ROW[family].fullmatch(value)
        if row is None:
            return _unknown(number, value)
        if not _BFD_STATE.fullmatch(bfd):
            return _unknown(bfd_number, bfd)
        try:
            router_id = str(ipaddress.IPv4Address(row['router_id']))
            address = str(ipaddress.IPv4Address(row['address'])) if family == 'ipv4' else None
        except ValueError:
            return _unknown(number, value)
        role = {'DOTHER': 'DROTHER', '-': None}.get(row['role'], row['role'])
        rows.append(tables.record(table, neighbor_id=router_id, address=address, interface=row['interface'],
                                  state=row['state'].lower(), role=role) | {'address_family': family})
    return rows, []


def _asn(value):
    high, dot, low = value.partition('.')
    if dot:
        if int(high) > 65535 or int(low) > 65535:
            raise ValueError('ASDOT component out of range')
        return int(high) * 65536 + int(low)
    if int(high) > 4294967295:
        raise ValueError('ASN out of range')
    return int(high)


def bgp_peers(table, text):
    lines = _lines(text)
    if not _matches(lines[:2], (_BGP_HEADER, r'-{3,}')):
        return _unknown(1, 'Unrecognized Switch Engine BGP table header')
    entries, footer = lines[2:-7], lines[-7:]
    if (not _matches(footer[:3], _BGP_LEGEND) or not _matches(footer[4:], _BGP_STATISTICS)
            or not (total := _BGP_TOTAL.fullmatch(footer[3][1])) or int(total[1]) != len(entries)):
        return _unknown(lines[-1][0], 'Missing or inconsistent Switch Engine BGP statistics')

    rows = []
    for number, value in entries:
        row = _BGP_ROW.fullmatch(value)
        if row is None:
            return _unknown(number, value)
        try:
            peer = ipaddress.ip_address(row['peer'])
            asn = _asn(row['asn'])
            state = tables.BGP_STATE_NAMES[row['state'].lower()]
        except (ValueError, KeyError):
            return _unknown(number, value)
        rows.append(tables.record(table, neighbor=str(peer), remote_as=asn, state=state)
                    | {'address_family': f'ipv{peer.version}'})
    return rows, []
