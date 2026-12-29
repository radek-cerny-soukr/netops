"""SPAN and autonomous IOS Aironet operational tables."""
from __future__ import annotations

import ipaddress
import re

from .ios_ports import current_tables


def span_sessions(table, text):
    t = current_tables()

    sessions = {}
    row = None
    section = None
    source_sections = {'source ports': 'source_ports', 'source intf': 'source_ports',
                       'source vlans': 'source_vlans', 'source vsans': 'source_vsans'}
    fields = {'type': 'type', 'state': 'state', 'destination ports': 'destination_ports',
              'dest rspan vlan': 'destination_vlan', 'description': 'description',
              'encapsulation': 'encapsulation', 'ingress': 'ingress', 'ingress encap': 'ingress_encapsulation',
              'source rspan vlan': 'source_rspan_vlan', 'filter vlans': 'filter_vlans'}
    explicit_empty = False

    def handle(raw, value):
        nonlocal row, section, explicit_empty
        match = re.fullmatch(r'Session\s+(\d+)', value, re.I)
        if match:
            session = int(match[1])
            if session in sessions or explicit_empty:
                return None
            row = t.record(table, session=session, source_ports={}, source_vlans={}, source_vsans={})
            sessions[session] = row
            section = None
            return []
        if not sessions and value in ('No SPAN sessions configured', 'No monitor sessions configured',
                                      'No SPAN configuration is present in the system.',
                                      # NX-OS 9.3(12) on Nexus 9000v (measured).
                                      'Note: There are no sessions configured'):
            explicit_empty = True
            return []
        if row is None:
            return None
        if value == 'Legend: f = forwarding enabled, l = learning enabled':
            return []
        label, sep, body = value.partition(':')
        if not sep:
            return None
        label, body = label.strip().lower(), body.strip()
        if label in source_sections and not body:
            section = source_sections[label]
            return []
        if section and label in ('rx', 'rx only', 'tx', 'tx only', 'both'):
            direction = label.split()[0]
            if direction in row[section]:
                return None
            row[section][direction] = [cell for cell in re.split(r'[,\s]+', body) if cell]
            return []
        section = None
        if label in fields and row[fields[label]] is None:
            if label == 'destination ports':
                body = [cell for cell in re.split(r'[,\s]+', body) if cell]
            row[fields[label]] = body
            return []
        return None

    _, unknown = t.scan(text, handle)
    if any(not row['type'] or not (row['destination_ports'] or row['destination_vlan'] or row['state'])
           for row in sessions.values()):
        unknown.append({'line': 1, 'text': 'SPAN session type or destination evidence is missing'})
    return list(sessions.values()), unknown


def dot11_associations(table, text):
    t = current_tables()

    radio = ssid = None
    has_ipv6 = None

    def handle(raw, value):
        nonlocal radio, ssid, has_ipv6
        match = re.fullmatch(r'802\.11 Client Stations on (Dot11Radio\d+):?', value, re.I)
        if match:
            radio, ssid, has_ipv6 = match[1], None, None
            return []
        match = re.fullmatch(r'SSID \[(.*)\]\s*:', value)
        if match and radio:
            ssid, has_ipv6 = match[1], None
            return []
        if re.fullmatch(r'Others:\s*\(not related to any ssid\)?', value, re.I) and radio:
            ssid, has_ipv6 = None, None
            return []
        match = re.fullmatch(r'MAC Address\s+IP address\s+(?:(IPv6 address)\s+)?Device\s+Name\s+Parent\s+State', value, re.I)
        if match and radio:
            has_ipv6 = bool(match[1])
            return []
        cells = value.split()
        if has_ipv6 is None or len(cells) != (7 if has_ipv6 else 6):
            return None
        mac, ip, *rest = cells
        ipv6_cell = rest.pop(0) if has_ipv6 else '-'
        ipv6 = str(ipaddress.IPv6Address(ipv6_cell)) if ipv6_cell != '-' else None
        device, name, parent, state = rest
        return t.record(table, mac=t.normalize_mac(mac), radio=radio, ssid=ssid,
                        ip=str(ipaddress.IPv4Address(ip)) if ip != '-' else None,
                        ipv6=ipv6, device=device, name=name if name != '-' else None, parent=parent, state=state)

    return t.scan(text, handle)
