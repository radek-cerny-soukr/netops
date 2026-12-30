"""FortiLink and FortiAP endpoint evidence within the caller's enrolled scope."""
from __future__ import annotations

from functools import partial
import ipaddress
import re
from types import SimpleNamespace

from netops_core.read.locate import peer_kind, profile_of, resolve_name, verify_lease  # noqa: F401

from . import fortilink_tables as fl, fortiswitch_ports
from .fortigate_tables import user_devices
from .switch_managed import TABLES

MANAGED_OWN_PORT = 'internal'


# FortiAP system names ("FortiAP-231K", "FAP-221E"); the LLDP tables carry no system description.
AP_NAME = re.compile(r'(?:fortiap|fap)(?![a-z])', re.IGNORECASE)


def ap_name(name):
    return bool(AP_NAME.match(name))


def serves_location(platform):
    return platform == 'fortinet'


def endpoint_target(target):
    return True


def enrolled_name_reads(auth, rule):
    # The proxy may still have an inventory section. Only forward policy fields.
    section = SimpleNamespace(ssh_platform='fortinet', device_types=auth.device_types,
                              enabled_queries=auth.enabled_queries,
                              read_inventory={'interfaces': auth.read_inventory.get('interfaces', ())})
    yield from rule('name_reads', auth=section)


def resolve_binding(evidence, leases, rule):
    try:
        return rule('resolve_name', evidence=evidence, leases=leases)
    except ValueError:
        return None


def verify_binding(evidence, mac, rule):
    return rule('verify_lease', evidence=evidence, mac=mac)


def connection_reader(auth, connections, capability, reader_services):
    return capability("exec.FortinetReader", "fortinet")(auth, connections, **reader_services(auth))


def firmware(status, planned):
    return planned("locate_firmware", status=status)


def read_scope(readers, inventory, query, table, status):
    holder = readers.holder
    holder.update(scope=None, extra=readers.membership(query, table))
    holder['scope'] = readers.read("locate_scope", table=table, status=status, inventory=inventory)
    return holder


def context_read(readers, command, capability):
    """One counted VDOM read. A non-contextual command stays with the common reader."""
    holder = readers.holder
    if not capability("fortios_vdom.contextual", "fortinet", services=())(holder.get('scope')):
        return None
    rc, output, index, extras = readers.vdom_read(holder['scope']['vdom'], (command,), extra=holder.get('extra', ()))
    holder.update(index=index, extras=extras)
    return rc, output


def port_vlan(auth, parameters, read, call):
    return call("fortiswitch_ports.read_vlan", "fortinet", dict(auth=auth, parameters=parameters, read=read))


def raw_text(output, command, planned):
    return planned("strip_redrawn_echo", output=output, command=command)


def refusals(capability):
    return capability("fortios_vdom.VdomRefused", "fortinet", services=())


def managed_switch_reader(target):
    return ('firewall' in target.device_types and profile_of(target) == 'fortinet'
            and TABLES['mac_entry'] in target.enabled_queries)


def _enrollment(target):
    """Only policy fields needed by FortiLink serve the managed switches."""
    keys = ('managed_switches', 'managed_switch_ports', 'managed_switch_trunks',
            'managed_switch_trunk_bindings')
    return SimpleNamespace(alias=target.alias, ssh_platform=profile_of(target), device_types=target.device_types,
                           enabled_queries=target.enabled_queries,
                           read_inventory={k: target.read_inventory.get(k, ()) for k in keys})


def controllers(auths):
    """Enrolled FortiOS targets that already carry a REST credential and a certificate pin or CA.

    `ssh_platform` of an enrolled target is the normalized profile: the inventory alias `fortios` is normalized to
    `fortinet` when the target is loaded (H/auth.py), so the exact comparison sees every FortiOS target. A caller
    that passes a raw inventory value must use `profile_of`."""
    return [a for a in auths if a.ssh_platform == 'fortinet' and a.fortios_rest_token
            and (a.fortios_rest_certificate_sha256 or a.tls_ca_certificate)]


def name_reads(auth):
    """FortiOS names come from enrolled tables, never from a hostname argument."""
    queries = auth.enabled_queries
    inventory = auth.read_inventory
    profile = profile_of(auth)
    if profile == 'fortinet' and 'firewall' in auth.device_types:
        if 'dhcp_leases' in queries:
            for interface in inventory.get('interfaces', ()):
                if interface != 'any':
                    yield 'dhcp_lease', 'dhcp_leases', {'interface': interface}
        if 'user_devices' in queries:
            yield 'device_name', 'user_devices', None


_LEASE_HEADER = re.compile(r'IP\s+MAC-Address\s+Hostname\s+VCI\s+SSID\s+AP\s+SERVER-ID\s+Expiry')
_LEASE_EXPIRY = re.compile(
    r'(?:Mon|Tue|Wed|Thu|Fri|Sat|Sun) (?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)'
    r' +\d{1,2} \d{2}:\d{2}:\d{2} \d{4}')


def _lease_rows(text, interface, normalize_mac):
    # The FortiOS 8.0.2 table uses tabs before the fixed-width hostname and VCI columns.
    lines = [line for line in text.splitlines() if line.strip()]
    if len(lines) < 2 or lines[0].strip() != interface or not _LEASE_HEADER.fullmatch(lines[1].strip()):
        return [], 1
    rows, unknown = [], 0
    for line in lines[2:]:
        fields = line.strip().split('\t', 2)
        try:
            address, mac, columns = fields
            if not columns[100:120].strip().isdigit() or not _LEASE_EXPIRY.fullmatch(columns[120:].strip()):
                raise ValueError('unrecognized lease columns')
            rows.append({'ip': str(ipaddress.IPv4Address(address.strip())), 'mac': normalize_mac(mac.strip()),
                         'hostname': columns[:30].strip() or None})
        except ValueError:
            unknown += 1
    return rows, unknown


def parse_name_read(text, table='device_name', parameters=None, normalize_mac=None):
    """The (records, unknown) pair of a lease table or of the user_devices listing."""
    if table == 'dhcp_lease':
        return _lease_rows(text, parameters['interface'], normalize_mac)
    found = user_devices(text, 0, len(text.encode()))
    records = [{k: row[k] for k in ('hostname', 'ip', 'ipv6', 'mac', 'interface')}
               for row in found['devices']]
    return records, found['unreadable_lines'] + found['devices_without_seen_line']


def managed_scopes(auth, remaining):
    """Return the permitted subset and whether the target budget cut it short."""
    auth = _enrollment(auth)
    scopes = []
    if managed_switch_reader(auth):
        for serial in auth.read_inventory.get('managed_switches', ()):
            if len(scopes) >= remaining:
                return scopes, True
            scopes.append((serial, auth.alias + '/' + serial))
    return scopes, False


def managed_matches(matches, complete):
    """Separate own static entries, all remaining matches and non-trunk ports."""
    own, remaining = [], []
    for row in matches:
        if complete and row['port'] == MANAGED_OWN_PORT and row.get('type') == 'static':
            own.append(row)
        else:
            remaining.append(row)
    return own, remaining, [row for row in remaining if row.get('type') != 'trunk']


def managed_detail(table, enabled_queries):
    """Called for candidate interfaces and, only after edge confirmation, VLAN membership."""
    if table == 'interface':
        if fortiswitch_ports.STATS in enabled_queries:
            return fortiswitch_ports.STATS, None
        return None, 'managed_switch_port_stats_not_enabled'
    if table == 'port_vlan':
        if all(q in enabled_queries for q in (fortiswitch_ports.CONFIG, fortiswitch_ports.VLAN_IDS)):
            return fortiswitch_ports.CONFIG, None
        return None, 'configured_vlan_reads_not_enabled'
    raise ValueError(table)


# Station fields that identify this client and its association; nothing else
# from the station or RF tables is copied.
_CLIENT_FIELDS = ('mac', 'ip', 'ssid')
WIFI_TABLE = 'wifi_station'
WIFI_ERROR = 'rest_unavailable'
WIFI_SOURCE = 'endpoint'


def wifi_failure(alias, step, status, miss):
    miss(alias, WIFI_TABLE, WIFI_ERROR, error_code=status, **({'failed_step': step} if step else {}))


def _candidate(alias, row, _management_ip, _text):
    detail = row.get('ap_detail') if isinstance(row.get('ap_detail'), dict) else None
    radio = row.get('radio')
    return {
        'controller': alias,
        'client': {key: row.get(key) for key in _CLIENT_FIELDS},
        'ap': {'id': _text(row.get('ap_id')),
               'serial': _text(detail.get('serial')) if detail else None,
               'name': _text(detail.get('name')) if detail else None,
               'management_ip': _management_ip(detail.get('local_addr')) if detail else None},
        # 0 is a valid radio identifier.
        'radio': radio if type(radio) is int and radio >= 0 else None,
        'band': row.get('band'),
        'joined': detail is not None,
    }


def _candidates(alias, row, candidate):
    """One candidate per AP the existing join matched for this station: several
    distinct matching APs stay visible instead of reading as an unjoined AP."""
    matches = row.get('ap_matches')
    if not (isinstance(matches, list) and len(matches) > 1):
        return [candidate(alias, row)]
    found = []
    for detail in matches:
        item = candidate(alias, {**row, 'ap_detail': detail})
        if item not in found:
            found.append(item)
    # Identical duplicates are not distinct APs: the original join outcome is kept.
    return found if len(found) > 1 else [candidate(alias, row)]


def wifi_candidates(alias, answer, kind, value, vantage, miss, *, rule, management_ip, text):
    records, warnings, gaps = rule('station_records', answer=answer, kind=kind, value=value)
    if gaps:
        vantage['status'] = 'partial'
    vantage['warnings'].extend(warnings)
    for table, reason, details in gaps:
        miss(alias, table, reason, **details)
    candidate = partial(_candidate, _management_ip=management_ip, _text=text)
    for row in records:
        items = _candidates(alias, row, candidate)
        yield candidate(alias, {**row, 'ap_detail': None}), items


def station_records(answer, kind, value):
    """Return matching rows, vantage warnings and ordered gaps for a REST response."""
    warnings, gaps = [], []
    identity = answer.get('identity_missing')
    if isinstance(identity, dict):
        warnings.append('device_identity_unavailable')
        gaps.append(('wifi_device_identity', identity.get('reason') or 'rest_unavailable',
                     {k: identity[k] for k in ('error_code', 'http_status', 'failed_step') if k in identity}))
    records = [r for r in answer.get('records', ())
               if (kind == 'mac' and r.get('mac') == value) or (kind == 'ip' and r.get('ip') == value)]
    if answer.get('unparsed_rows'):
        gaps.append(('wifi_station', 'unparsed_rows', {}))
    return records, warnings, gaps


def association(found, summary):
    controller = found['controller']
    gaps = []
    if not found['joined']:
        gaps.append(('wifi_ap', 'ap_not_joined'))
    if found['radio'] is None:
        gaps.append(('wifi_station', 'radio_absent'))
    ap_ip = found['ap']['management_ip']
    if found['joined'] and ap_ip is None:
        gaps.append(('wifi_ap', 'ap_management_ip_invalid'))
    wireless = {'status': 'associated', **summary, 'controller': controller,
                'client': found['client'], 'ap': found['ap'], 'radio': found['radio'], 'band': found['band'],
                'ap_location': None, 'ap_port': None}
    return wireless, ap_ip, gaps


def backhaul(location):
    """Only a single proven edge can be the AP's wired port."""
    edges = [f for f in location.get('findings', ()) if f.get('edge')]
    if location['verdict'] != 'located' or len(edges) != 1:
        return None, 'ap_location_' + location['verdict']
    edge = edges[0]
    return {'vantage': edge['vantage'], 'port': edge['port'],
            'vlan_id': edge.get('vlan_id'), 'role': edge.get('role')}, None


def follow_managed_trunks(captures, macs, capture, detail_capture, miss):
    """Resolve a trunk using scoped operational membership and a neighbour's explicit serial."""

    captures = [(_enrollment(auth), *data) for auth, *data in captures]
    required = {fl.TRUNK_STATUS, fl.LLDP_DETAIL, TABLES['lldp_neighbor']}
    fdb = {(auth.alias, serial): (rows, complete) for auth, serial, _, rows, complete, _ in captures if serial}
    paths, answers, details = [], {}, {}

    def peers(auth, serial, name):
        key = auth.alias, serial, name
        if key in answers:
            return answers[key]
        vantage = f'{auth.alias}/{serial}'
        params = {'managed_switch': serial}
        answers[key] = ([], False)
        if name not in fl.enrollments(auth.read_inventory, serial):
            miss(vantage, 'lag', 'permission_denied', name)
            return answers[key]
        trunks, complete = capture(auth, 'lag', fl.TRUNK_STATUS, {**params, 'mclag_trunk': name}, vantage)
        if not complete or len(trunks) != 1 or trunks[0]['status'] != 'up':
            miss(vantage, 'lag', 'trunk_membership_unverified', name)
            return answers[key]
        lldp, complete = detail_capture(auth, 'lldp_neighbor', TABLES['lldp_neighbor'], params, vantage)
        if not complete:
            return answers[key]
        eligible = {member['port'] for member in trunks[0]['members'] if member['status'] == 'up'}
        enrolled_ports = set(auth.read_inventory.get('managed_switch_ports', ()))
        enrolled_switches = set(auth.read_inventory.get('managed_switches', ()))
        hops = []
        for local in sorted(eligible):
            neighbors = {(row['neighbor'], row['neighbor_port']) for row in lldp if row['local_port'] == local}
            if not neighbors:
                continue
            if local not in enrolled_ports:
                miss(vantage, 'lldp_neighbor', 'permission_denied', local)
                continue
            detail_key = auth.alias, serial, local
            if detail_key not in details:
                details[detail_key] = capture(auth, 'lldp_neighbor', fl.LLDP_DETAIL,
                                              {**params, 'port': local}, vantage)
            detail, proven = details[detail_key]
            if not proven or len(detail) != 1:
                continue
            remote, remote_port = detail[0]['neighbor'], detail[0]['neighbor_port']
            if remote not in enrolled_switches:
                miss(vantage, 'lldp_neighbor', 'permission_denied', local)
                continue
            if neighbors == {(remote, remote_port)}:
                hops.append({'from_switch': serial, 'trunk': name, 'local_port': local,
                             'to_switch': remote, 'remote_port': remote_port})
        verified = bool(eligible) and len(hops) == len(eligible)
        if not verified:
            miss(vantage, 'lag', 'trunk_members_unverified', name)
        answers[key] = hops, verified
        return answers[key]

    ambiguous = False
    for auth, serial, vantage, rows, complete, _ in captures:
        if not serial or not complete or not required <= set(auth.enabled_queries):
            continue
        for row in rows:
            if row['type'] != 'trunk' or row['mac'] not in macs or row['vlan_id'] is None:
                continue
            path = {'vantage': vantage, 'mac': row['mac'], 'vlan_id': row['vlan_id'], 'hops': []}
            visited = {serial}
            current, trunks = serial, {row['port']}
            while trunks and len(path['hops']) < 4:
                results = [peers(auth, current, trunk) for trunk in sorted(trunks)]
                hops = [hop for observed, _ in results for hop in observed]
                targets = {hop['to_switch'] for hop in hops}
                if len(targets) > 1 or len(trunks) > 1 or targets & visited:
                    path.update(status='ambiguous', branches=hops,
                                reason='loop' if targets & visited else 'multiple_branches')
                    ambiguous = True
                    break
                if not targets or not all(verified for _, verified in results):
                    path.update(status='source_limit', branches=hops)
                    break
                current = next(iter(targets))
                visited.add(current)
                path['hops'].append(hops)
                remote_rows, verified = fdb.get((auth.alias, current), ([], False))
                matches = [r for r in remote_rows if r['mac'] == row['mac'] and r['vlan_id'] == row['vlan_id']]
                inbound = {hop['remote_port'] for hop in hops}
                trunks = {r['port'] for r in matches if r['type'] == 'trunk'}
                if not verified or not matches:
                    path['status'] = 'source_limit'
                    break
                ports = {r['port'] for r in matches if r['type'] != 'trunk' and r['port'] not in inbound}
                if ports:
                    conflict = len(ports) > 1 or bool(trunks)
                    path['status'] = 'ambiguous' if conflict else 'fdb_port_observed'
                    if conflict:
                        path['reason'] = 'multiple_branches'
                        path['observed_ports'] = sorted(ports)
                    ambiguous |= conflict
                    break
            else:
                path['status'] = 'read_limit' if trunks else 'source_limit'
            if path['status'] in ('read_limit', 'source_limit'):
                miss(vantage, 'lag', path['status'], row['port'])
            paths.append(path)
    return sorted(paths, key=lambda path: (path['vantage'], path['mac'], path['vlan_id'])), ambiguous
