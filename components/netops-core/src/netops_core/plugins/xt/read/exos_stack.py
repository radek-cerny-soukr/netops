"""Operational SummitStack slot and link observations."""
import re

from netops_core.read.tables import MAC

_NODE = re.compile(r'Stacking Node (' + MAC + r') information:')
_PORT = re.compile(r'\*?(\d+|-)\s+([12])\s+(\S+)\s+(' + MAC +
                   r')\s+(Link Down|No Neighbor|\S+)\s+([CB-]{2})\s+(\S+)')
_SLOT = re.compile(r'Slot-(\d+) information:')
_DETAIL_FIELDS = frozenset({
    'Stacking', 'Role', 'Priority', 'Slot number', 'Stack state', 'Master capable?', 'Stacking protocol',
    'License level restriction', 'In active topology?', 'Factory MAC address', 'Stack MAC address',
    'Alternate IP address', 'Alternate gateway', 'State', 'Blocked?', 'Control path active?', 'Selection',
})
_SLOT_FIELDS = frozenset({
    'State', 'Download %', 'Restart count', 'Serial number', 'Hw Module Type', 'SW Version', 'SW Build',
    'Configured Type', 'Ports available', 'Recovery Mode', 'Node MAC', 'Current State', 'Image Selected',
    'Image Booted', 'Primary ver', 'Secondary ver', 'Config Selected', 'Description', 'Flags', 'Debug Data',
})


def _fields_complete(fields, required):
    return fields is not None and required <= fields.keys()


def details(text, record_lines, *, scan, normalize_mac):
    node = section = fields = None

    def handle(_raw, value):
        nonlocal node, section, fields
        if match := _NODE.fullmatch(value):
            node = {'node_mac': normalize_mac(match[1])}
            section = fields = None
            return node
        elif node is not None and value in {'Current:', 'Configured:'}:
            name = value[:-1].lower()
            if name in node:
                return None
            section = fields = node[name] = {}
        elif section is not None and (match := re.fullmatch(r'Stack Port ([12]):', value)):
            ports = section.setdefault('ports', {})
            if match[1] in ports:
                return None
            fields = ports[match[1]] = {}
        else:
            key, separator, field = value.partition(':')
            key = key.strip()
            if fields is None or not separator or key not in _DETAIL_FIELDS or key in fields or not field.strip():
                return None
            fields[key] = field.strip()
        return []

    nodes, unknown = scan(text, handle, record_lines=record_lines)
    ids = {node['node_mac'] for node in nodes}
    complete = bool(nodes) and len(ids) == len(nodes)
    for node in nodes:
        current, configured = node.get('current', {}), node.get('configured', {})
        complete &= _fields_complete(current, {'Slot number', 'Stacking', 'Role', 'Stack state'})
        complete &= _fields_complete(configured, {'Slot number', 'Stacking'})
        for section, required in ((current, {'State', 'Blocked?', 'Control path active?', 'Selection'}),
                                  (configured, {'Selection'})):
            complete &= all(_fields_complete(section.get('ports', {}).get(port), required) for port in ('1', '2'))
    return nodes, complete and not unknown


def ports(text, record_lines, *, scan, normalize_mac):
    header = False

    def handle(_raw, value):
        nonlocal header
        if re.fullmatch(r'Slot\s+Port\s+Select\s+Node MAC Address\s+Port State\s+Flags\s+Speed', value):
            header = True
        elif header and (match := _PORT.fullmatch(value)):
            return {'slot': None if match[1] == '-' else int(match[1]), 'port': int(match[2]), 'selection': match[3],
                    'node_mac': normalize_mac(match[4]), 'state': match[5], 'flags': match[6], 'speed': match[7]}
        elif not re.fullmatch(r'Stack Topology is a (?:Ring|Daisy[- ]Chain)|\*\s*-\s*Indicates this node|'
                              r'Flags:\s+\(C\) Control path is active, \(B\) Port is Blocked', value, re.I):
            return None
        return []

    rows, unknown = scan(text, handle, record_lines=record_lines)
    pairs = {(row['node_mac'], row['slot'], row['port']) for row in rows}
    return rows, bool(rows) and not unknown and len(pairs) == len(rows) and all(
        (node, slot, 3 - port) in pairs for node, slot, port in pairs)


def slots(text, record_lines, *, scan):
    current = None

    def handle(_raw, value):
        nonlocal current
        if match := _SLOT.fullmatch(value):
            current = {'slot': int(match[1])}
            return current
        else:
            key, separator, field = value.partition(':')
            if current is None or not separator or key not in _SLOT_FIELDS or key in current:
                return None
            current[key] = field.strip() or None
        return []

    records, unknown = scan(text, handle, record_lines=record_lines)
    identifiers = {row['slot'] for row in records}
    complete = bool(records) and len(identifiers) == len(records) and all(
        row.get('State') and row.get('Ports available') is not None
        and (row['State'] != 'Operational' or all(row.get(field) for field in
             ('SW Version', 'Image Selected', 'Image Booted', 'Config Selected'))) for row in records)
    return records, complete and not unknown


PARSERS = {'stacking_detail': details, 'stacking_ports': ports, 'stack_slot_detail': slots}
