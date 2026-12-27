"""Documented non-ELS Junos sources for normalized switch tables."""
from __future__ import annotations

from functools import partial
import re

from netops_core.read.tables import MAC, vlan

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


def _vlans(text, *, port_list, record, scan):

    heading = re.compile(r'Name\s+Tag\s+Interfaces', re.I)
    entry = re.compile(r'([A-Za-z0-9_.-]+)(?:\s+(\d+|NA|None))?(?:\s+(.*))?')
    interface = r'(?:[a-z][a-z0-9]*-\d+/\d+/\d+(?::\d+)?|ae\d+|irb|lo\d+|vlan|me\d+)(?:\.\d+)?\*?'
    port_sequence = re.compile(interface + r'(?:(?:\s*,\s*|\s+)' + interface + r')*,?', re.I)
    seen = False
    last = None
    continuation = False

    def handle(raw, value):
        nonlocal seen, last, continuation
        if heading.fullmatch(value):
            if seen:
                return None
            seen = True
            return []
        if not seen:
            return None
        if last is not None and raw[:1].isspace() and port_sequence.fullmatch(value):
            last['ports'].extend(port_list(value))
            continuation = value.endswith(',')
            return []
        pending, continuation = continuation, False
        last = None
        if not raw[0].isspace() and (match := entry.fullmatch(value)):
            if match[3] and not port_sequence.fullmatch(match[3]):
                return None
            ports = port_list(match[3] or '')
            last = record('vlan', name=match[1], vlan_id=vlan(match[2] or ''), ports=ports)
            continuation = bool(match[3] and match[3].endswith(','))
            if not pending:
                return last
            last = None
        return None

    rows, unknown = scan(text, handle)
    if continuation or not seen:
        unknown.append({'line': len(text.splitlines()), 'text': 'Incomplete VLAN table'})
    return rows, unknown


def _bridge_vlans(_table, text, *, port, record, scan):

    domains = []
    domain = None
    instance = None
    reading_interfaces = False

    def handle(raw, value):
        nonlocal instance, domain, reading_interfaces
        if match := re.fullmatch(r'Routing instance:\s+(\S+)', value):
            instance, domain, reading_interfaces = match[1], None, False
        elif instance is not None and (match := re.fullmatch(r'Bridge domain:\s+(\S+)', value)):
            domain = {'instance': instance, 'name': match[1], 'ports': []}
            domains.append(domain)
            reading_interfaces = False
        elif domain is not None and value == 'Interfaces:' and 'interfaces' not in domain:
            reading_interfaces = domain['interfaces'] = True
        elif domain is not None:
            labels = {'State': 'state', 'Bridge VLAN ID': 'tag', 'Total MAC count': 'mac_count'}
            label, _, field = value.partition(':')
            if label in labels and field.strip() and labels[label] not in domain:
                domain[labels[label]] = field.strip()
                reading_interfaces = False
            elif reading_interfaces and raw[0].isspace():
                domain['ports'].append(port(value))
            else:
                return None
        else:
            return None
        return []

    _, unknown = scan(text, handle)
    ids = {(row['instance'], row['name']) for row in domains}
    if not domains or len(ids) != len(domains) or any(
            not {'state', 'tag', 'interfaces', 'mac_count'} <= row.keys() for row in domains):
        unknown.append({'line': len(text.splitlines()), 'text': 'Incomplete bridge domain table'})
    return [dict(record('vlan', name=row['name'], vlan_id=vlan(row.get('tag', '')), ports=row['ports']),
                 routing_instance=row['instance'])
            for row in domains], unknown


def _switch_mac(_table, text, *, normalize_mac, port, record, scan):

    heading = re.compile(r'VLAN\s+MAC(?: address)?\s+Type\s+Age\s+Interfaces?', re.I)
    count = re.compile(r'Ethernet-switching table:\s+(\d+) entr(?:y|ies),\s+(\d+) learned', re.I)
    entry = re.compile(r'(\S+)\s+(' + MAC + r')\s+(Learn|Static|Persistent|Replicated)\s+(?:\d+|-)\s+(\S+)', re.I)
    flood = re.compile(r'\S+\s+\*\s+Flood\s+-\s+\S+', re.I)
    types = {'learn': 'dynamic', 'static': 'static', 'persistent': 'static'}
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
            entry_type = match[3].lower()
            learned += entry_type == 'learn'
            return record('mac_entry', mac=normalize_mac(match[2]), vlan_name=match[1],
                          port=None if match[4] == 'Router' else port(match[4]), type=types.get(entry_type))
        return None

    rows, unknown = scan(text, handle)
    if expected != (counted, learned):
        unknown.append({'line': 1, 'text': 'Ethernet-switching table count does not match the rows'})
    return rows, unknown


def _bridge_mac(_table, text, *, normalize_mac, port, record, scan):

    domain = re.compile(r'Bridging domain\s*:\s*(\S+?),\s*VLAN\s*:\s*(\S+)')
    heading = re.compile(r'MAC address\s+MAC flags\s+Logical interface(?:\s+NH Index\s+RTR ID)?')
    entry = re.compile(r'(' + MAC + r')\s+([A-Z,]+)\s+(\S+)(?:\s+\d+(?:\s+\S+)?)?')
    context = None
    seen = first_header = seen_table = False

    def handle(_raw, value):
        nonlocal context, seen, first_header, seen_table
        if re.fullmatch(r'Routing instance\s*:\s*\S+', value):
            context, seen, first_header = None, False, False
            return []
        if match := domain.fullmatch(value):
            context, seen, first_header = (match[1], vlan(match[2])), False, False
            return []
        if re.match(r'MAC flags\s*[:(]|[A-Z]{1,2}\s*-\s*\S', value):
            return []
        if context is not None and re.fullmatch(r'MAC\s+MAC\s+Logical(?:\s+NH\s+RTR)?', value):
            first_header = True
            return []
        if context is not None and (heading.fullmatch(value) or first_header and re.fullmatch(
                r'address\s+flags\s+interface(?:\s+Index\s+ID)?', value)):
            seen = seen_table = True
            return []
        if seen and (match := entry.fullmatch(value)):
            flags = match[2].split(',')
            kind = 'dynamic' if 'D' in flags else 'static' if 'S' in flags else None
            return record('mac_entry', mac=normalize_mac(match[1]), vlan_name=context[0],
                          vlan_id=context[1], port=None if match[3] == 'NULL' else port(match[3]), type=kind)
        return None

    rows, unknown = scan(text, handle)
    if not seen_table or not seen:
        unknown.append({'line': len(text.splitlines()), 'text': 'Incomplete bridge MAC table'})
    return rows, unknown


def register(register_private_table, stp_parser, *, port_list, port, record, scan, normalize_mac):
    vlan_docs = 'Juniper Bridging and VLANs / show bridge domain'
    mac_docs = 'Juniper show ethernet-switching table (non-ELS) / show bridge mac-table'
    for table, query, parser, evidence in (
        ('vlan', 'non_els_srx_vlans', lambda _table, text: _vlans(
            text, port_list=port_list, record=record, scan=scan), vlan_docs),
        ('vlan', 'non_els_mx_vlans', partial(_bridge_vlans, port=port, record=record, scan=scan), vlan_docs),
        ('mac_entry', 'non_els_srx_mac', partial(
            _switch_mac, normalize_mac=normalize_mac, port=port, record=record, scan=scan), mac_docs),
        ('mac_entry', 'non_els_mx_mac', partial(
            _bridge_mac, normalize_mac=normalize_mac, port=port, record=record, scan=scan), mac_docs),
        ('stp_port', 'non_els_stp_ports', lambda _table, text: stp_parser(text),
         'Juniper show spanning-tree interface / Spanning-Tree Protocols User Guide'),
    ):
        register_private_table(PROFILE, table, query, parser=parser, evidence=evidence)
