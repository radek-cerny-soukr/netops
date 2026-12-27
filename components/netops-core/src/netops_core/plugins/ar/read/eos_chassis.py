"""Operational supervisor, chassis module, and replication observations."""
import re

_STATUS_FIELDS = {
    'my state': 'local_state', 'peer state': 'peer_state', 'Unit': 'unit', 'Unit ID': 'unit_id',
    'Redundancy Protocol (Operational)': 'operational_protocol',
    'Redundancy Protocol (Configured)': 'configured_protocol', 'Communications': 'communications',
    'Last operational redundancy mode change time': 'mode_change_time',
    'Last operational redundancy mode change reason': 'mode_change_reason',
    'Last peer switchover time': 'last_switchover_time', 'Last peer switchover cause': 'last_switchover_cause',
}


def status(text, record_lines, *, scan):
    fields = {}

    def handle(_raw, value):
        if value in {'Ready for switchover', 'Not ready for switchover'} and 'ready_for_switchover' not in fields:
            fields['ready_for_switchover'] = value == 'Ready for switchover'
            return []
        name, separator, field = value.partition('=')
        key = _STATUS_FIELDS.get(name.strip())
        if not separator or not key or key in fields or not field.strip():
            return None
        fields[key] = field.strip()
        return []

    _, unknown = scan(text, handle)
    if fields:
        record_lines.append(1)
    required = {'local_state', 'peer_state', 'operational_protocol', 'configured_protocol', 'communications'}
    return [fields] if fields else [], required <= fields.keys() and not unknown


def modules(text, record_lines, *, scan):
    inventory = {}
    states = {}
    columns = None
    status_header = False

    def handle(raw, value):
        nonlocal columns, status_header
        if match := re.fullmatch(r'(Module)\s+(Ports)\s+(Card Type)\s+(Model)\s+(Serial No\.)', raw.rstrip()):
            columns = [match.start(i) for i in range(1, 6)]
            status_header = False
        elif match := re.fullmatch(r'(Module)\s+(MAC addresses)\s+(Hw)\s+(Sw)\s+(Status)', raw.rstrip()):
            columns = [match.start(i) for i in range(1, 6)]
            status_header = True
        elif columns is not None:
            module, first, second, third, fourth = [
                raw[start:end].strip() for start, end in zip(columns, columns[1:] + [None])
            ]
            if not re.fullmatch(r'(?:Fabric)?\d+', module) or not fourth:
                return None
            new_module = module not in inventory and module not in states
            if status_header:
                if module in states:
                    return None
                states[module] = {'mac_range': first or None, 'hardware_revision': second or None,
                                  'software_version': third or None, 'status': fourth}
            elif module not in inventory and first.isdecimal() and second and third:
                inventory[module] = {'module': module, 'ports': int(first), 'card_type': second,
                                     'model': third, 'serial': fourth}
            else:
                return None
            if new_module:
                return module
        else:
            return None
        return []

    module_ids, unknown = scan(text, handle, record_lines=record_lines)
    rows = [dict(inventory.get(module, {'module': module}), **states.get(module, {})) for module in module_ids]
    return rows, bool(rows) and inventory.keys() == states.keys() and not unknown


def replication(text, record_lines, *, scan):
    expected = None
    counts = dict.fromkeys(('Unsynchronized', 'Synchronized', 'Failed'), 0)
    files = set()
    header = False

    def handle(_raw, value):
        nonlocal expected, header
        if match := re.fullmatch(r'(\d+) files unsynchronized, (\d+) files synchronized, (\d+) files failed, (\d+) files total\.', value):
            if expected is not None:
                return None
            expected = tuple(map(int, match.groups()))
            return []
        if re.fullmatch(r'File\s+Status\s+Last Synchronized', value):
            header = True
            return []
        if header and (match := re.fullmatch(r'(\S+)\s+(Unsynchronized|Synchronized|Failed)(?:\s+(.+))?', value)):
            if match[1] in files:
                return None
            files.add(match[1])
            counts[match[2]] += 1
            return {'file': match[1], 'status': match[2], 'last_synchronized': match[3]}
        return None

    rows, unknown = scan(text, handle, record_lines=record_lines)
    return rows, expected == (*counts.values(), len(rows)) and not unknown


PARSERS = {'supervisor_redundancy': status, 'chassis_modules': modules, 'supervisor_file_replication': replication}
