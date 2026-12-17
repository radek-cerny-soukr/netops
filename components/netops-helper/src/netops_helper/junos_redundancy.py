"""Operational Junos redundancy and replication observations."""
import re

_FIELDS = {
    'Graceful switchover': 'graceful_switchover',
    'Configuration database': 'configuration_database',
    'Kernel database': 'kernel_database',
    'Peer state': 'peer_state',
    'Switchover Status': 'switchover_status',
}
_ICCP_PEER_FIELDS = {
    'TCP Connection': 'tcp_connection', 'Liveliness Detection': 'liveness_detection',
    'Liveness Detection': 'liveness_detection', 'Backup liveness peer status': 'backup_liveness_peer_status',
}
_SIMULATION = re.compile(r"(?m)^JUNOS Simulation Package \[")
NO_VIRTUAL_CHASSIS = "error: the virtual-chassis-control subsystem is not running"
SIMULATION_REFUSALS = {
    'virtual_chassis': NO_VIRTUAL_CHASSIS,
    'virtual_chassis_ports': NO_VIRTUAL_CHASSIS,
    'routing_engine_switchover': "error: syntax error, expecting <command>: switchover",
}
_ICCP_WITHOUT_PEERS = (
    'Client Application: l2ald_iccpd_client',
    'Redundancy Group IDs Joined: None',
    'Client Application: mclag_cfgchkd',
    'Redundancy Group IDs Joined: 0',
)


def is_simulated(identity_output):
    return _SIMULATION.search(identity_output) is not None


def simulation_refused(query, rc, output):
    return rc == 0 and output.strip() == SIMULATION_REFUSALS.get(query)


def switchover(text, record_lines):
    from .tables import scan
    fields = {}

    def handle(_raw, value):
        name, separator, field = value.partition(':')
        key = _FIELDS.get(name)
        if not separator or not key or key in fields or not field.strip():
            return None
        fields[key] = field.strip()
        return []

    _, unknown = scan(text, handle)
    if fields:
        record_lines.append(1)
    required = {'graceful_switchover', 'configuration_database', 'kernel_database', 'peer_state'}
    return [fields] if fields else [], required <= fields.keys() and not unknown


def mc_ae(text, record_lines):
    from .tables import scan
    members = set()
    member = fields = None
    labels = {
        "Current State Machine's State": 'state_machine',
        'Configuration Consistency Check': 'consistency', 'Local Status': 'local_status',
        'Peer Status': 'peer_status', 'Local State': 'local_state', 'Peer State': 'peer_state',
        'Topology Type': 'topology', 'Peer Ip/MCP/State': 'peer_path', 'Peer Ip/ICL-PL/State': 'peer_path',
        'Core Facing Interface': 'core_facing_interface', 'ICL-PL': 'icl_pl',
    }

    def handle(_raw, value):
        nonlocal member, fields
        name, separator, field = value.partition(':')
        name, field = name.strip(), field.strip()
        if not separator or not field:
            return None
        if name in {'Member Link', 'Member Links'} and re.fullmatch(r'ae\d+', field):
            if field in members:
                return None
            members.add(field)
            member = fields = {'interface': field, 'logical_interfaces': {}}
            return member
        elif member is not None and name == 'Logical Interface' and re.fullmatch(r'ae\d+\.\d+', field):
            if field.split('.')[0] != member['interface'] or field in member['logical_interfaces']:
                return None
            fields = member['logical_interfaces'][field] = {}
        elif fields is not None and (key := labels.get(name)) is not None and key not in fields:
            fields[key] = field
        else:
            return None
        return []

    rows, unknown = scan(text, handle, record_lines=record_lines)
    return rows, bool(rows) and not unknown and all({'local_status', 'peer_status'} <= row.keys() for row in rows)



def iccp(text, record_lines):
    from .tables import scan
    # These internal clients report no peer or configured redundancy group.
    # Missing fields, other groups and additional output still go through the parser.
    if tuple(line.strip() for line in text.splitlines() if line.strip()) == _ICCP_WITHOUT_PEERS:
        return [], True
    seen = set()
    system = None
    peer = app = None

    def handle(_raw, value):
        nonlocal system, peer, app
        if match := re.fullmatch(r'Logical system\s*:\s*(\S+)', value):
            system, peer, app = match[1], None, None
        elif match := re.fullmatch(r'Redundancy Group Information for peer (\S+)', value):
            key = system, match[1]
            if key in seen:
                return None
            seen.add(key)
            peer = {'kind': 'peer', 'peer': match[1], 'logical_system': system, 'groups': {}}
            app = None
            return peer
        elif match := re.fullmatch(r'Client Application:\s+(\S+)', value):
            app = {'kind': 'application', 'name': match[1], 'logical_system': system, 'joined_groups': []}
            peer = None
            return app
        elif app is not None and (match := re.fullmatch(
                r'Redundancy Group IDs Joined:\s+(\d+(?:(?:\s*,\s*|\s+)\d+)*)', value)):
            app['joined_groups'].extend(int(group) for group in re.findall(r'\d+', match[1]))
        elif peer is not None and re.fullmatch(r'Redundancy Group ID\s+Status', value):
            return []
        elif peer is not None and (match := re.fullmatch(r'(\d+)\s+(Up|Down)', value)):
            if match[1] in peer['groups']:
                return None
            peer['groups'][match[1]] = match[2]
        elif peer is not None:
            label, _, field = value.partition(':')
            key = _ICCP_PEER_FIELDS.get(label.rstrip())
            if not key or key in peer or not field.strip():
                return None
            peer[key] = field.strip()
        else:
            return None
        return []

    rows, unknown = scan(text, handle, record_lines=record_lines)
    peers = [row for row in rows if row['kind'] == 'peer']
    complete = bool(peers) and not unknown and all({'tcp_connection', 'liveness_detection'} <= peer.keys() for peer in peers)
    return rows, complete


PARSERS = {'routing_engine_switchover': switchover, 'mclag_interfaces': mc_ae, 'mclag_iccp': iccp}
