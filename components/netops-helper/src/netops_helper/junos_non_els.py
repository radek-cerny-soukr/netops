"""Documented non-ELS Junos sources for normalized switch tables."""
from __future__ import annotations

import re

PROFILE = 'juniper_junos'
# Only srx240, srx240b/b2, srx240h/h2 and ex4200-<n><letters> are covered. The -poe and -dc variants have no
# documentation evidence here and stop as source_limit (fail closed); tests/test_junos_non_els_tables.py has
# the PROVENANCE of the fixtures.
_SWITCH_MODEL = re.compile(r'(?:srx240(?:[bh]2?)?|ex4200(?:-\d+[a-z]+)?)', re.I)
_BRIDGE_MODEL = re.compile(r'(?:mx\d+|vmx)', re.I)


def matches_identity(query, identity):
    """Require the live model to agree with the source selected by enrollment."""
    model = identity.get('model') or ''
    if query == 'non_els_stp_ports':
        return bool(_SWITCH_MODEL.fullmatch(model) or _BRIDGE_MODEL.fullmatch(model))
    models = _BRIDGE_MODEL if query.startswith('non_els_mx_') else _SWITCH_MODEL
    return bool(models.fullmatch(model))


def _vlans(text, *, bridge=False):
    from .tables import port_list, record, scan, vlan

    header = (r'Routing instance\s+Bridge domain\s+VLAN ID\s+Interfaces' if bridge
              else r'Name\s+Tag\s+Interfaces')
    heading = re.compile(header, re.I)
    prefix = r'\S+\s+' if bridge else ''
    entry = re.compile(prefix + r'(\S+)\s+(\d+|NA|None)(?:\s+(.*))?')
    interface = r'(?:[a-z][a-z0-9]*-\d+/\d+/\d+(?::\d+)?|ae\d+|irb|lo\d+|vlan)(?:\.\d+)?\*?'
    port_sequence = re.compile(interface + r'(?:(?:\s*,\s*|\s+)' + interface + r')*', re.I)
    seen = False
    last = None

    def handle(raw, value):
        nonlocal seen, last
        if heading.fullmatch(value):
            seen, last = True, None
            return []
        if not seen:
            return None
        if match := entry.fullmatch(value):
            if match[3] and not port_sequence.fullmatch(match[3]):
                last = None
                return None
            ports = port_list(match[3] or '')
            last = record('vlan', name=match[1], vlan_id=vlan(match[2]), ports=ports)
            return last
        if last is not None and raw[:1].isspace() and port_sequence.fullmatch(value):
            last['ports'].extend(port_list(value))
            return []
        last = None
        return None

    return scan(text, handle)


def _switch_mac(_table, text):
    from .normalization import normalize_mac
    from .tables import MAC, port, record, scan

    heading = re.compile(r'VLAN\s+MAC(?: address)?\s+Type\s+Age\s+Interfaces?', re.I)
    count = re.compile(r'Ethernet-switching table:\s+(\d+) entr(?:y|ies),\s+(\d+) learned', re.I)
    entry = re.compile(r'(\S+)\s+(' + MAC + r')\s+(Learn|Static|Persistent)\s+(?:\d+|-)\s+(\S+)', re.I)
    flood = re.compile(r'\S+\s+\*\s+Flood\s+-\s+\S+', re.I)
    seen = False
    expected = None
    counted = learned = 0

    def handle(_raw, value):
        nonlocal seen, expected, counted, learned
        if heading.fullmatch(value):
            seen = True
            return []
        if match := count.fullmatch(value):
            if expected is not None:
                return None
            expected = (int(match[1]), int(match[2]))
            return []
        if not seen:
            return None
        if flood.fullmatch(value):
            counted += 1
            return []
        if match := entry.fullmatch(value):
            counted += 1
            learned += match[3].lower() == 'learn'
            return record('mac_entry', mac=normalize_mac(match[2]), vlan_name=match[1],
                          port=port(match[4]), type='dynamic' if match[3].lower() == 'learn' else 'static')
        return None

    rows, unknown = scan(text, handle)
    if expected is not None and expected != (counted, learned):
        unknown.append({'line': 1, 'text': 'Ethernet-switching table count does not match the rows'})
    return rows, unknown


def _bridge_mac(_table, text):
    from .normalization import normalize_mac
    from .tables import MAC, port, record, scan, vlan

    domain = re.compile(r'Bridging domain\s*:\s*(\S+?),\s*VLAN\s*:\s*(\S+)')
    heading = re.compile(r'MAC address\s+MAC flags\s+Logical interface(?:\s+NH Index\s+RTR ID)?')
    entry = re.compile(r'(' + MAC + r')\s+([A-Z,]+)\s+(\S+)(?:\s+\d+(?:\s+\S+)?)?')
    context = None
    seen = False

    def handle(_raw, value):
        nonlocal context, seen
        if re.fullmatch(r'Routing instance\s*:\s*\S+', value):
            context, seen = None, False
            return []
        if match := domain.fullmatch(value):
            context, seen = (match[1], vlan(match[2])), False
            return []
        if value.startswith('MAC flags:') or re.match(r'[A-Z]{1,2}\s*-\s*\S', value):
            return []
        if context is not None and heading.fullmatch(value):
            seen = True
            return []
        if seen and (match := entry.fullmatch(value)):
            flags = match[2].split(',')
            kind = 'dynamic' if 'D' in flags else 'static' if 'S' in flags else None
            return record('mac_entry', mac=normalize_mac(match[1]), vlan_name=context[0],
                          vlan_id=context[1], port=port(match[3]), type=kind)
        return None

    return scan(text, handle)


def register(register_private_table, stp_parser):
    vlan_docs = 'Juniper Bridging and VLANs / show bridge domain'
    mac_docs = 'Juniper show ethernet-switching table (non-ELS) / show bridge mac-table'
    for table, query, parser, evidence in (
        ('vlan', 'non_els_srx_vlans', lambda _table, text: _vlans(text), vlan_docs),
        ('vlan', 'non_els_mx_vlans', lambda _table, text: _vlans(text, bridge=True), vlan_docs),
        ('mac_entry', 'non_els_srx_mac', _switch_mac, mac_docs),
        ('mac_entry', 'non_els_mx_mac', _bridge_mac, mac_docs),
        ('stp_port', 'non_els_stp_ports', lambda _table, text: stp_parser(text),
         'Juniper show spanning-tree interface / Spanning-Tree Protocols User Guide'),
    ):
        register_private_table(PROFILE, table, query, parser=parser, evidence=evidence)
