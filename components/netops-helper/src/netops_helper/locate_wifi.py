"""Tunnelled Wi-Fi client -> AP/radio -> wired AP port.

Small orchestration over two existing pieces: the FortiOS REST station/AP join
(`stations`, i.e. engine._wifi_clients_result) and the existing wired
correlation (`wired`, i.e. one locate.run over the same enrolled targets,
callbacks and Budget). The AP's wired port is reported only as
`wireless.ap_location`; it is never the client's own physical port.
"""
from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from functools import partial
from types import ModuleType
import ipaddress

from netops_core import registry
from netops_core.api import Family

from . import locate


@dataclass(frozen=True, slots=True, repr=False)
class _Source:
    """One enrolled reader with its response format and optional wired AP policy."""
    auth: object
    reader: Callable
    steps: ModuleType
    candidates: Callable
    ap_options: Callable | None = None


def controllers(auths):
    """Enrolled targets with a verified wireless REST reader."""
    return registry.layer(Family.FORTINET, "read.locate").controllers(auths)


def _management_ip(value):
    """The AP management address as a canonical unicast IP literal, else None."""
    if not isinstance(value, str):
        return None
    try:
        address = ipaddress.ip_address(value)
    except ValueError:
        return None
    if (str(address) != value or address.is_unspecified or address.is_loopback
            or address.is_multicast or address.is_link_local):
        return None
    from . import tables
    try:
        kind, literal = tables.literal(value)
    except (ValueError, TypeError):
        return None
    return literal if kind == 'ip' else None


def _text(value):
    return value if isinstance(value, str) and value else None


def _limits(auths, budget):
    return {'targets': locate.MAX_TARGETS, 'reads': budget.max_reads, 'seconds': locate.MAX_SECONDS,
            'parallel': locate.MAX_PARALLEL,
            'target_reads': {a.alias: a.locate_read_limit for a in auths if hasattr(a, 'locate_read_limit')}}


def _coverage(auths, missing, extra_unfinished=()):
    unfinished = [a.alias for a in auths if a.alias in extra_unfinished or any(
        m.get('vantage') == a.alias or (m.get('vantage') or '').startswith(a.alias + '/') for m in missing)]
    return {'complete': not missing and not unfinished, 'requested_targets': [a.alias for a in auths],
            'completed_targets': [a.alias for a in auths if a.alias not in unfinished],
            'unfinished_targets': unfinished}


def run(auths, endpoint, budget, wired, stations, progress=lambda result: None, ruckus=None,
        c9800=None, c9800_port=None, *, expected_ip=None):
    """`stations(auth, mac, ip)` returns the joined station records of one controller;
    `wired(endpoint, progress)` is one run of the existing wired correlation;
    `ruckus(auth, mac, ip)` (wireless path) returns the client/AP join of one Ruckus Unleashed controller."""
    from . import tables
    kind, value = tables.literal(endpoint)
    if not 1 <= len(auths) <= locate.MAX_TARGETS or len({a.alias for a in auths}) != len(auths):
        raise ValueError(f'locate_endpoint requires 1 to {locate.MAX_TARGETS} distinct enrolled targets')
    clients = locate.family("ruckus_unleashed")
    bind_client = partial(_Source, steps=clients, candidates=clients.wifi_candidates)
    ruckus_sources = clients.controller_sources(auths, ruckus, bind_client)
    controller_steps = registry.layer(Family.CISCO, "read.hwifi")
    c9800_sources = controller_steps.controller_sources(auths, c9800, c9800_port, bind_client)
    fortios_sources = controllers(auths)
    if not (fortios_sources or ruckus_sources or c9800_sources):
        return wired(endpoint, progress)
    # Keep the reader, result format and AP policy together in read order.
    stations_format = registry.layer(Family.FORTINET, "read.locate")
    station_candidates = partial(stations_format.wifi_candidates, rule=locate.fortinet)
    sources = ([_Source(a, stations, stations_format, station_candidates) for a in fortios_sources]
               + ruckus_sources + c9800_sources)
    if kind == 'ip' and ':' in value:
        gaps = [source.steps.ipv6_gap(source.auth.alias) for source in sources if hasattr(source.steps, 'ipv6_gap')]
        if not gaps:
            return wired(endpoint, progress)
        def report(result):
            progress(_with_wireless_coverage(auths, result, gaps, ()))
        return _with_wireless_coverage(auths, wired(endpoint, report), gaps, ())
    # Wireless and wired reads share the same cap.
    budget.max_reads = locate.MAX_READS if len(auths) <= 8 else 8 * len(auths)

    missing, vantage, evidence, candidates = [], [], [], []
    checked, failed = [], []
    stations_seen, ap_ambiguous = [], False
    ap_options = {source.auth.alias: source.ap_options for source in sources}
    unfinished = set(ap_options)

    def miss(target, table, reason, **extra):
        item = {'vantage': target, 'table': table, 'reason': reason, **extra}
        if item not in missing:
            missing.append(item)

    def checkpoint(verdict='incomplete', wireless=None, ap_location=None):
        result = {'ok': True, 'endpoint': {kind: value}, 'verdict': verdict,
                  'findings': [], 'own_interfaces': [], 'neighbors_l3': [],
                  'missing': list(missing), 'vantage': list(vantage), 'reads': budget.reads,
                  'coverage': _coverage(auths, missing, unfinished.union(
                      ap_location['coverage']['unfinished_targets'] if ap_location else ())),
                  'limits': _limits(auths, budget),
                  'elapsed_seconds': round(budget.now() - budget.started, 3)}
        if wireless is not None:
            result['wireless'] = wireless
        return result

    budget.on_read = lambda reads: progress(checkpoint())
    mac, ip = (value, None) if kind == 'mac' else (None, value)
    for source in sources:
        auth, steps = source.auth, source.steps
        table = steps.WIFI_TABLE
        try:
            answer = source.reader(auth, mac, ip)
        except locate.LimitReached as exc:
            miss(auth.alias, 'budget', str(exc))
            failed.append(auth.alias)
            continue
        unfinished.discard(auth.alias)
        reads = answer.get('sources') or ()
        evidence.extend({'target': auth.alias, **item} for item in reads)
        status = 'ok' if answer.get('ok') else answer.get('error_code') or steps.WIFI_ERROR
        vantage.append({'target': auth.alias, 'profile': auth.ssh_platform, 'device_types': list(auth.device_types),
                        'table': table, 'status': status,
                        'captured_at': reads[0].get('captured_at') if reads else None,
                        'sources': [item.get(steps.WIFI_SOURCE) for item in reads],
                        'coverage': {}, 'warnings': []})
        if not answer.get('ok'):
            steps.wifi_failure(auth.alias, answer.get('failed_step'), status, miss)
            failed.append(auth.alias)
            continue
        checked.append(auth.alias)
        for station, items in source.candidates(auth.alias, answer, kind, value, vantage[-1], miss,
                                                management_ip=_management_ip, text=_text):
            if len(items) > 1:
                ap_ambiguous = True
            if station is not None and station not in stations_seen:
                stations_seen.append(station)
            for item in items:
                if item not in candidates:
                    candidates.append(item)

    summary = {'controllers_checked': checked, 'controllers_failed': failed, 'sources': evidence,
               'device_output_trust': 'untrusted'}
    station_table = sources[0].steps.WIFI_TABLE
    if not candidates:
        # A failed supplementary identity read does not make the full station read unverified.
        station_gaps = any(m['table'] != 'wifi_device_identity' for m in missing)
        wireless = {'status': 'not_in_station_table' if not failed and not station_gaps else 'not_verified', **summary}
        def report(result):
            progress(_with_wireless_coverage(auths, result, missing, vantage))
        result = _with_wireless_coverage(auths, wired(endpoint, report), missing, vantage)
        return {**result, 'wireless': wireless}

    if expected_ip and any(item['client']['ip'] not in (None, expected_ip) for item in candidates):
        miss(None, station_table, 'lease_station_address_mismatch')
        return checkpoint('ambiguous', {'status': 'ambiguous', **summary, 'candidates': candidates,
                                        'ap_location': None, 'ap_port': None})

    if len(candidates) > 1:
        if len(stations_seen) > 1 or any('channel' in item for item in candidates):
            miss(None, station_table, 'multiple_station_candidates')
        if ap_ambiguous:
            miss(None, 'wifi_ap', 'multiple_ap_matches')
        wireless = {'status': 'ambiguous', **summary, 'candidates': candidates, 'ap_location': None, 'ap_port': None}
        return checkpoint('ambiguous', wireless)

    found = candidates[0]
    controller = found['controller']
    if failed:
        miss(None, station_table, 'other_controller_unverified')
    options = ap_options[controller]
    if options is None:
        return _locate_station_ap(found, summary, wired, checkpoint, progress, miss, missing, station_table)
    return _locate_cli_ap(found, summary, wired, checkpoint, progress, miss, missing, **options(found))


def _locate_station_ap(found, summary, wired, checkpoint, progress, miss, missing, station_table):
    controller = found['controller']
    try:
        wireless, ap_ip, gaps = locate.fortinet('association', found=found, summary=summary)
    except ValueError:
        miss(controller, station_table, 'read_failed')
        return checkpoint(wireless={'status': 'not_verified', **summary})
    for table, reason in gaps:
        miss(controller, table, reason)
    if ap_ip is None:
        miss(None, 'wifi_ap_backhaul', 'ap_management_ip_unavailable')
        return checkpoint('incomplete', wireless)

    # One run of the existing wired correlation for the AP's own management address,
    # with the same targets, callbacks and Budget. It never re-enters this Wi-Fi phase.
    def nested(ap_result):
        progress(checkpoint('incomplete', {**wireless, 'ap_location': ap_result}, ap_result))
    location = wired(ap_ip, nested, ap_backhaul=True, client_mac=found['client']['mac'])
    wireless['ap_location'] = location
    wireless['ap_port'], reason = locate.fortinet('backhaul', location=location)
    if reason:
        miss(None, 'wifi_ap_backhaul', reason)
    if location['verdict'] == 'ambiguous':
        return checkpoint('ambiguous', wireless, location)
    return checkpoint('incomplete' if missing else 'located', wireless, location)


def _with_wireless_coverage(auths, result, missing, vantage):
    gaps = [*result['missing'], *(item for item in missing if item not in result['missing'])]
    verdict = result['verdict']
    if missing and verdict == 'not_found_in_checked_data':
        verdict = 'incomplete'
    return {**result, 'vantage': [*vantage, *result['vantage']], 'missing': gaps, 'verdict': verdict,
            'coverage': _coverage(auths, gaps, result['coverage']['unfinished_targets'])}


def _locate_cli_ap(found, summary, wired, checkpoint, progress, miss, missing, *, locally_switched, port_health):
    # The AP's Ethernet MAC is the endpoint of the wired lookup. The client's VLAN
    # is checked at that port only when the controller establishes local switching.
    client_vlan_id = found['client']['vlan_id']
    known_vlan = locally_switched and type(client_vlan_id) is int
    wireless = {'status': 'associated', **summary, 'controller': found['controller'], 'client': found['client'],
                'ap': found['ap'], 'radio': found['radio'], 'channel': found['channel'],
                'ap_location': None, 'ap_port': None,
                'ssid_binding': {'wlan': found['client']['wlan'], 'client_vlan_id': client_vlan_id,
                                 'ap_uplink_ports': found['ap']['uplink_ports']}}
    if locally_switched and not known_vlan:
        # The client record was read completely, it just prints no VLAN: the AP port check stays, the client VLAN
        # membership of that port cannot be judged and says why.
        miss(None, 'ssid_binding', 'client_vlan_not_reported', controller=found['controller'],
             detail='the controller printed no VLAN for this client; the AP switch port membership in the client '
                    'VLAN was not checked')
    if not found['joined']:
        miss(found['controller'], 'wifi_ap', 'ap_not_joined')
        return checkpoint('incomplete', wireless)

    def nested(ap_result):
        progress(checkpoint('incomplete', {**wireless, 'ap_location': ap_result}, ap_result))
    location = wired(found['ap']['mac'], nested, port_vlan_id=client_vlan_id if known_vlan else None,
                     ap_backhaul=True, client_mac=found['client']['mac'])
    wireless['ap_location'] = location
    edges = [f for f in location.get('findings', ()) if f.get('edge')]
    if location['verdict'] == 'ambiguous':
        miss(None, 'wifi_ap_backhaul', 'ap_location_ambiguous')
        return checkpoint('ambiguous', wireless, location)

    edge = edges[0] if len(edges) == 1 else None
    # VLAN membership is read separately from the FDB and LLDP evidence for this port.
    vlan_gaps = [gap for gap in location['missing'] if edge is not None
                 and gap['table'] == 'port_vlan' and gap['vantage'] == edge['vantage']
                 and gap.get('port', edge['port']) == edge['port']]
    only_vlan_missing = (known_vlan and location['verdict'] == 'incomplete'
                         and bool(vlan_gaps) and len(vlan_gaps) == len(location['missing']))
    if edge is None or (location['verdict'] != 'located' and not only_vlan_missing):
        miss(None, 'wifi_ap_backhaul', 'ap_location_' + location['verdict'])
        return checkpoint('incomplete', wireless, location)

    wireless['ap_port'] = {'vantage': edge['vantage'], 'port': edge['port'], 'vlan_id': edge.get('vlan_id'),
                           'role': edge.get('role'),
                           'lldp_neighbor': next((n.get('neighbor') for n in edge.get('lldp_neighbors') or ()), None)}
    membership = edge.get('requested_vlan_membership') if known_vlan else None
    wireless['ssid_binding']['switch_port_vlan_membership'] = membership
    if known_vlan and (membership is None or membership.get('tagging') == 'missing'):
        read_gap = next((gap for gap in vlan_gaps if 'port' not in gap), {})
        diagnostics = {key: read_gap[key] for key in ('error_code', 'error') if key in read_gap}
        if read_gap:
            diagnostics['read_status'] = read_gap['reason']
        miss(edge['vantage'], 'port_vlan', 'client_vlan_membership_missing', port=edge['port'],
             vlan_id=client_vlan_id,
             detail='the VLAN membership of the AP switch port was not read completely; whether it carries '
                    'the client VLAN is unknown',
             **diagnostics)
    registry.layer(Family.CISCO, "read.hwifi").locate_wifi___locate_cli_ap(
        edge, wireless, miss, port_health=port_health)
    return checkpoint('incomplete' if missing else 'located', wireless, location)
