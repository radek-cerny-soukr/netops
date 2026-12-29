"""Read-only port counters and flap evidence above the existing catalogue.

Counters are cumulative since the device last cleared them; absent totals stay
None. In particular EXOS categories overlap and must never be summed into a total.
"""
from __future__ import annotations

import re

from netops_core.api import Family
from netops_core.registry import layer
from netops_core.read import counter_join

from . import plugin_host
from .normalization import normalize_mac, normalize_port, output_status
from .query_catalog import READ_QUERIES
from .read_policy import _validate_slot, enrolled_interface

_ar = layer(Family.ARISTA, "read.hport")
_ju = layer(Family.JUNIPER, "read.hport")
_cs = plugin_host.cs_layer("read.hport")

FIELDS = ('port', 'rx_errors', 'crc', 'tx_errors', 'discards_in', 'discards_out',
          'last_flap', 'link_flaps', 'carrier_transitions')
PROFILES = (*_cs.port_errors__PROFILES, *_ar.PROFILES, 'exos', *_ju.PROFILES)
IGNORED_COLUMNS = {'Align-Err', 'UnderSize', 'Single-Col', 'Multi-Col', 'Late-Col',
                   'Excess-Col', 'Exces-Col', 'Carri-Sen', 'Runts', 'Giants', 'Symbol', 'Align',
                   'Stomped-CRC', 'SQETest-Err', 'Deferred-Tx', 'IntMacTx-Er', 'IntMacRx-Er', 'Symbol-Err'}
COLUMNS = {
    'FCS': 'crc', 'FCS-Err': 'crc', 'CRC': 'crc',
    'Rx': 'rx_errors', 'Rcv-Err': 'rx_errors', 'Rx-Err': 'rx_errors',
    'Tx': 'tx_errors', 'Xmit-Err': 'tx_errors', 'Tx-Err': 'tx_errors',
    'InDiscards': 'discards_in', 'OutDiscards': 'discards_out',
}


def record(name):
    return dict.fromkeys(FIELDS) | {'port': normalize_port(name)['name']}


def _extreme(profile):
    """The Switch Engine rules of the Extreme plugin, or None for another platform."""
    rules = plugin_host.xt_layer('read.port_errors_exos')
    return rules if profile in rules.PROFILES else None


def request(profile, interface):
    """Return the first binding and a local port filter; slots retain enrolment checks."""
    if profile not in PROFILES:
        if interface is not None:
            normalize_port(interface)
        return None, {}, {}
    extreme = _extreme(profile)
    if profile in _ar.PROFILES:
        return _ar.request(interface, normalize_port=normalize_port)
    if profile in _ju.PROFILES:
        def validate(value, query):
            return _validate_slot(value, READ_QUERIES[profile][query].slots['interface'].kind)
        return _ju.request(profile, interface, normalize_port=normalize_port, validate=validate)
    if not extreme:
        return _cs.port_errors__request(profile, interface)
    filters = {}
    if interface is not None:
        value = extreme.port(interface)
        filters['port'] = normalize_port(value)['name']
    return extreme.QUERY, {}, filters


def _metadata(value):
    # Transport captures can include command echo and a terminal prompt. Never
    # discard an arbitrary indented line: unknown data must affect coverage.
    return (value.startswith('show ') or
            re.fullmatch(r'(?:[\w.-]+@)?[\w.-]+> (?:show |\.\.\.).*', value) or
            re.fullmatch(r'(?:\* )?[\w.-]+\.\d+ [#>]\s*', value) or
            re.fullmatch(r'(?:[\w.-]+@)?[\w.-]+[#>]\s*', value))


# Private key of a parsed row: the counters whose table rows conflict. finalize() turns it into warnings.
_CONFLICTS = counter_join.CONFLICTS_KEY


def tabular(profile, text):
    join, unknown = _tabular(profile, text)
    return list(join.rows.values()), unknown


def _tabular(profile, text):
    join, unknown, header = counter_join.Join(), [], None
    for number, raw in enumerate(text.splitlines(), 1):
        value = re.sub(r'\x1b\[[0-9;]*[A-Za-z]', '', raw).strip()
        if not value or re.fullmatch(r'[-= ]+', value) or _metadata(value):
            continue
        cells = value.split()
        if cells[0] in ('Port', 'Interface') and cells[1:] and set(cells[1:]) <= set(COLUMNS) | IGNORED_COLUMNS:
            header = cells[1:]
            continue
        if header and cells[0] == 'Totals' and all(c.isdigit() for c in cells[1:]):
            continue
        if header and len(cells) == len(header) + 1 and all(re.fullmatch(r'\d+|--?|N/A', c) for c in cells[1:]):
            try:
                row = record(cells[0])
            except ValueError:
                row = None
            if row:
                # A dash is an unknown value of a counter this table contains, not its absence.
                join.add(row, [(COLUMNS[label], int(item) if item.isdigit() else None)
                               for label, item in zip(header, cells[1:]) if label in COLUMNS])
                continue
        unknown.append({'line': number, 'text': raw})
    return join, unknown


def parse(profile, text, command=None):
    parsed = _cs.port_errors__parse(profile, text, command)
    if parsed is not None:
        return parsed
    if extreme := _extreme(profile):
        return extreme.exos(text, record=record, _metadata=_metadata)
    parsed = _ju.port_errors_parse(profile, text, command, record=record, normalize_port=normalize_port, _metadata=_metadata)
    if parsed is not None:
        return parsed
    join, unknown = _tabular(profile, text)
    for port, counter in join.conflicts:
        join.rows[port].setdefault(_CONFLICTS, []).append(counter)
    return list(join.rows.values()), unknown


def register(fields, optional, bindings, parsers):
    fields['interface_errors'] = FIELDS
    optional['interface_errors'] = set(FIELDS) - {'port'}
    parsers['interface_errors'] = parse
    for profile in PROFILES:
        # Catalogue registration has no caller-supplied selector to validate.
        query = _ju.register(profile) or request(profile, None)[0]
        bindings[profile]['interface_errors'] = query


def finalize(result):
    """No ports means no counter evidence, even after a local port filter; conflicting rows are no evidence either."""
    conflicts = [(row['port'], counter) for row in result['records'] for counter in row.pop(_CONFLICTS, ())]
    if conflicts:
        result['coverage']['complete'] = False
        for pair in conflicts:
            warning = counter_join.conflict_warning(*pair)
            if warning not in result['warnings']:
                result['warnings'].append(warning)
    if not result['records']:
        result['ok'] = False
        result['coverage']['complete'] = False
        if result['status'] in ('ok', 'empty'):
            result['status'] = 'empty'
            if 'no_counter_records' not in result['warnings']:
                result['warnings'].append('no_counter_records')
    elif result['status'] == 'ok' and not any(
            row[field] is not None for row in result['records'] for field in FIELDS[1:]):
        result['status'] = 'unparsed'
        result['ok'] = result['coverage']['complete'] = False
        result['warnings'].append('counter_values_absent')
    _ju.finalize(result)
    return _cs.port_errors__finalize(result)


def read(auth, interface, query_read):
    from . import tables
    profile = auth.ssh_platform
    if profile in _cs.port_errors__PROFILES:
        return _cs.port_errors__read(auth, interface, query_read)
    query, parameters, filters = request(profile, interface)

    def fetch(name, params=None):
        if name not in auth.enabled_queries:
            return tables.parse(profile, 'interface_errors', name, '', status='permission_denied')
        return query_read(auth, profile, name, 'interface_errors', params)

    if query is None:
        return tables.parse(profile, 'interface_errors', None, '', status='unsupported')
    result = fetch(query, parameters)
    if extreme := _extreme(profile):
        result = extreme.read_errors(result, fetch, COUNTERS + TRAFFIC_FIELDS)
    elif profile in _ar.PROFILES:
        secondary, warning = _ar.port_errors_read(profile, result['status'], auth.enabled_queries)
        if secondary:
            result = counter_join.merge([result, fetch(secondary)], COUNTERS + TRAFFIC_FIELDS)
        elif warning:
            result['warnings'].append(warning)
    result['records'] = [row for row in result['records'] if all(row.get(k) == v for k, v in filters.items())]
    return finalize(result)


def read_cost(profile, interface, enabled_queries):
    return 1 + (_extreme(profile) is not None or
                _ar.read_cost(profile, enabled_queries) or
                _cs.port_errors__read_cost(profile, interface, enabled_queries))


def output_state(profile, query, text, state, rc):
    return _cs.port_errors__output_state(profile, query, text, state, rc)


# Counter deltas and short output modes (1.0.12 X-08). The Helper keeps no state
# between calls: an `ok` result carries `counter_baseline`, an opaque token with its
# own capture time and counters; a later call of the same target and port selection
# passes it back as `baseline`. The token is compressed, base64url text that the
# engine builds from already redacted, parsed integers and port names.
COUNTERS = ('rx_errors', 'crc', 'tx_errors', 'discards_in', 'discards_out', 'link_flaps', 'carrier_transitions')
TRAFFIC_FIELDS = ('rx_octets', 'tx_octets', 'link_speed_bps')
SUMMARY_MODES = ('counts', 'changes')
BASELINE_PREFIX = 'nb1.'
BASELINE_MAX_CHARS = 32_000
from .page_metadata import BASELINE_PATTERN  # noqa: E402  one pattern for engine and proxy
_BASELINE_MAX_JSON = 1_000_000


def _key(alias, profile, interface, managed_switch=None):
    import hashlib
    import json
    return hashlib.sha256(json.dumps([alias, profile, interface, managed_switch]).encode()).hexdigest()[:24]


def _epoch(captured_at):
    from datetime import datetime
    return datetime.fromisoformat(captured_at).timestamp()


def encode_baseline(key, captured_at, records):
    """Opaque token of one complete read, or None when it would exceed BASELINE_MAX_CHARS."""
    import base64
    import json
    import zlib
    document = {'v': 1, 'k': key, 't': round(_epoch(captured_at), 3),
                'r': {row['port']: [row.get(field) for field in COUNTERS + (
                    TRAFFIC_FIELDS if 'rx_octets' in row else ())] for row in records}}
    clearing = {row['port']: row['last_counter_clear'] for row in records if 'last_counter_clear' in row}
    if clearing:
        document['c'] = clearing
    raw = zlib.compress(json.dumps(document, separators=(',', ':'), sort_keys=True).encode(), 9)
    token = BASELINE_PREFIX + base64.urlsafe_b64encode(raw).decode().rstrip('=')
    return token if len(token) <= BASELINE_MAX_CHARS else None


def decode_baseline(token, key):
    """Validated baseline of this target and selection; ValueError before any device read."""
    import base64
    import json
    import math
    import zlib
    if not isinstance(token, str) or not re.fullmatch(BASELINE_PATTERN, token):
        raise ValueError('baseline must be the counter_baseline of an earlier interface_errors result')
    body = token[len(BASELINE_PREFIX):]
    try:
        raw = base64.urlsafe_b64decode(body + '=' * (-len(body) % 4))
        inflater = zlib.decompressobj()
        text = inflater.decompress(raw, _BASELINE_MAX_JSON)
        if inflater.unconsumed_tail or not inflater.eof:
            raise ValueError
        document = json.loads(text)
    except (ValueError, zlib.error, RecursionError):
        raise ValueError('baseline must be the counter_baseline of an earlier interface_errors result') from None
    rows = document.get('r') if isinstance(document, dict) else None
    clearing = document.get('c', {}) if isinstance(document, dict) else None
    if (not isinstance(document, dict) or set(document) - {'c'} != {'v', 'k', 't', 'r'} or document['v'] != 1
            or not isinstance(document['k'], str) or type(document['t']) not in (int, float)
            or not math.isfinite(document['t']) or not isinstance(rows, dict)
            or not isinstance(clearing, dict)
            or not _cs.port_errors__decode_baseline(clearing, rows)
            or not all(isinstance(port, str) and isinstance(values, list) and len(values) in (len(COUNTERS), len(COUNTERS + TRAFFIC_FIELDS))
                       and all(value is None or type(value) is int and value >= 0 for value in values)
                       for port, values in rows.items())):
        raise ValueError('baseline must be the counter_baseline of an earlier interface_errors result')
    if document['k'] != key:
        raise ValueError('baseline belongs to another target, platform, interface selection or managed_switch; '
                         'pass the counter_baseline of the same switch_read')
    decoded = {port: dict(zip(COUNTERS + TRAFFIC_FIELDS, values)) for port, values in rows.items()}
    for port, value in clearing.items():
        decoded[port]['last_counter_clear'] = value
    return document['t'], decoded


def _nonzero(row):
    return [field for field in COUNTERS if isinstance(row.get(field), int) and row[field] > 0]


def shape(result, key, baseline=None, summary=None):
    """Add counter_baseline, a summary and, with a baseline, per-port deltas; then apply the mode.

    Runs on the complete, filtered read before paging. `counts` drops record and
    unparsed lists (coverage keeps their counts); `changes` keeps only ports whose
    counters increased or went down (reset_or_wrap), new ports, or without a
    baseline ports with any nonzero counter. Statuses and coverage never change.
    """
    from datetime import datetime, timezone
    from .normalization import counter_delta
    if summary is not None and summary not in SUMMARY_MODES:
        raise ValueError('summary is counts or changes')
    records = result.get('records', [])
    # Only a complete read issues a baseline or proves a port vanished: a status of `ok`
    # can still join an empty source (EXOS RX rows, empty TX answer) with incomplete coverage.
    complete = (result.get('status') == 'ok' and bool(records)
                and (result.get('coverage') or {}).get('complete') is True)
    result['counter_baseline'] = (encode_baseline(key, result['captured_at'], records)
                                  if complete and result.get('captured_at') else None)
    if complete and result['counter_baseline'] is None:
        result['warnings'].append('counter_baseline_too_large')
    nonzero = {field: sum(1 for row in records if field in _nonzero(row)) for field in COUNTERS}
    report = {'mode': summary or 'full', 'ports': len(records),
              'ports_with_nonzero_counters': sum(1 for row in records if _nonzero(row)),
              'nonzero_ports_by_counter': nonzero,
              # Ports with a value per counter: 0 nonzero ports of 0 measured means "not measured".
              'measured_ports_by_counter': {field: sum(1 for row in records if type(row.get(field)) is int)
                                            for field in COUNTERS}}
    changed = []
    if baseline is not None:
        started, previous = baseline
        captured = result.get('captured_at')
        interval = _epoch(captured) - started if captured else None
        increased = dict.fromkeys(COUNTERS, 0)
        comparable = dict.fromkeys(COUNTERS, 0)
        resets = new = 0
        for row in records:
            before = previous.get(row['port'])
            if before is None:
                row['delta'], row['counter_reset_or_wrap'] = None, []
                new += 1
                changed.append(row)
                continue
            clearing_changed = _cs.port_errors___ios_clearing_changed(before.get('last_counter_clear'),
                                                                      row.get('last_counter_clear'), interval)
            if clearing_changed:
                row['counter_status'] = 'counters_reset'
            delta, reset = {}, []
            for field in COUNTERS:
                delta[field], state = counter_delta(before[field], row.get(field))
                if clearing_changed and state != 'absent':
                    delta[field], state = None, 'reset_or_wrap'
                if state == 'ok':
                    comparable[field] += 1
                if state == 'reset_or_wrap':
                    reset.append(field)
                elif delta[field]:
                    increased[field] += 1
            row['delta'], row['counter_reset_or_wrap'] = delta, reset
            resets += bool(reset or clearing_changed)
            if reset or clearing_changed or any(delta.values()):
                changed.append(row)
        if _ju.shape(result.get('profile')) or _cs.port_errors__shape(result.get('profile')):
            for row in records:
                delta = row['delta'] or {}
                row['errors_per_minute'] = {
                    field: round(delta[field] * 60 / interval, 3) if interval and interval > 0
                    and delta.get(field) is not None else None
                    for field in ('rx_errors', 'tx_errors', 'crc')
                }
        for row in records:
            if 'rx_octets' not in row or _cs.port_errors__shape__skipped(result.get('profile'), complete):
                continue
            before = previous.get(row['port'], {})
            speed = row['link_speed_bps']
            stable_speed = speed if speed and speed == before.get('link_speed_bps') else None
            sample = {'interval_seconds': round(interval, 3) if interval is not None else None,
                      'flap_observed_since_baseline': _cs.port_errors___nxos_flap_in_interval(row['last_flap'], interval)}
            clearing_changed = row.get('counter_status') == 'counters_reset'
            if clearing_changed:
                sample['status'] = 'counters_reset'
            for direction in ('rx', 'tx'):
                field = direction + '_octets'
                delta, status = counter_delta(before.get(field), row[field])
                if clearing_changed and status != 'absent':
                    delta, status = None, 'reset_or_wrap'
                if delta is not None and delta > 0 and row not in changed:
                    changed.append(row)
                if status == 'reset_or_wrap':
                    if row not in changed:
                        changed.append(row)
                    row['counter_reset_or_wrap'].append(field)
                rate = delta * 8 / interval if delta is not None and interval and interval > 0 else None
                sample[direction] = {'octets_delta': delta, 'bits_per_second': round(rate, 3) if rate is not None else None,
                                     'utilization_percent': round(rate * 100 / stable_speed, 6)
                                     if rate is not None and stable_speed else None}
            if sample['flap_observed_since_baseline'] is True and row not in changed:
                changed.append(row)
            row['interval_traffic'] = sample
        current = {row['port'] for row in records}
        report['baseline'] = {
            'captured_at': datetime.fromtimestamp(started, timezone.utc).isoformat(),
            'interval_seconds': round(interval, 1) if interval is not None else None,
            'ports_compared': len(records) - new,
            'ports_increased': sum(1 for row in records if row['delta'] and any(row['delta'].values())),
            'increased_ports_by_counter': increased,
            # Ports with a computed delta per counter; absent values and reset_or_wrap are not comparable.
            'compared_ports_by_counter': comparable,
            'ports_reset_or_wrap': resets,
            'new_ports': [row['port'] for row in records if row['delta'] is None],
            # Only a complete read can show that a port disappeared.
            'missing_ports': sorted(set(previous) - current) if complete else None,
        }
    else:
        changed = [row for row in records if _nonzero(row)]
    if summary == 'changes':
        result['records'] = changed
    elif summary == 'counts':
        result['records'], result['unparsed'] = [], []
    report['ports_listed'] = len(result['records'])
    result['summary'] = report
    return result


# One binding serves every module of the role whose Cisco part is in the plugin. The table registry imports this
# module, so the layer asks for it at each parse.
from . import ip_interfaces, optics, port_vlan, switch_dhcp  # noqa: E402


def _tables():
    from . import tables
    return tables


_cs.bind_tables(_tables)
_cs.bind_normalization(normalize_port, normalize_mac, output_status)
_cs.bind_policy(_validate_slot, enrolled_interface, READ_QUERIES)
_cs.bind_port_errors(record, tabular, _metadata, finalize, COUNTERS, TRAFFIC_FIELDS)
_cs.bind_port_vlan(port_vlan.row, port_vlan.campus_interfaces, port_vlan.trunks, port_vlan.membership, port_vlan.combine)
_cs.bind_ip_interfaces(ip_interfaces.name, ip_interfaces.address, ip_interfaces.SVI)
_cs.bind_optics(optics._empty, optics._blank_metric, optics._number)
_cs.bind_dhcp(switch_dhcp._IPV4, switch_dhcp._ipv4)
plugin_host.cs_layer("read.cdp").bind_parsers(_tables, normalize_port)

# The names whose code is in the plugin, for the modules that read them here.
IOS_DETAIL_HEADER = _cs.port_errors__IOS_DETAIL_HEADER
ios_details = _cs.port_errors__ios_details
nxos_details = _cs.port_errors__nxos_details
nxos_detail_scope = _cs.port_errors__nxos_detail_scope
bounded_queries = _cs.port_errors__bounded_queries
