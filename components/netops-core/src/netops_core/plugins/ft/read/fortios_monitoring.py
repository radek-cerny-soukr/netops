"""Allowlisted projections of FortiOS operational replies."""
from datetime import datetime, timezone
from collections import defaultdict, deque
from ipaddress import ip_address
import json
import re


_NAME = r'[A-Za-z0-9_.@+-]{1,128}'
_LOCAL_DATE = r'[A-Z][a-z]{2}\s+[A-Z][a-z]{2}\s+[0-9]{1,2}\s+[0-9:]{8}\s+[0-9]{4}'
_ISO_DATE = r'[0-9]{4}-[0-9]{2}-[0-9]{2} [0-9]{2}:[0-9]{2}:[0-9]{2}'

FIRMWARE_QUERIES = frozenset({'firmware_image_list', 'firmware_upgrade_matrix'})
_IMAGE_ID = r'[0-9]{8}FIMG[0-9]{10}'
_IMAGE_HEADER = re.compile(r'Last update: ([0-9]{1,10}) secs? ago\. Total: ([0-9]{1,5})')
_OFFER = re.compile(
    rf'({_IMAGE_ID})\s+v([0-9]{{1,3}})\.([0-9]{{1,3}}) (?:MR([0-9]{{1,3}})-)?GA-([MF]?)'
    r'(?: P([0-9]{1,4}))? b([0-9]{4,6}) \((upgrade|downgrade)\)'
)
_RELEASE = r'v([0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,4})\.([MF]?)\(b([0-9]{1,6})\)'
_TRANSITION = re.compile(rf'{_RELEASE} -> {_RELEASE}\s+\(id:({_IMAGE_ID})?\)')


def _offer(line):
    match = _OFFER.fullmatch(line)
    if match is None:
        return None
    image, major, minor, mr, maturity, patch, build, direction = match.groups()
    if mr is not None and mr != minor:
        return None
    return {'version': f'{major}.{minor}.{patch or "0"}', 'build': build,
            'maturity': maturity or None, 'direction': direction, 'image_id': image}


def _transition(line):
    match = _TRANSITION.fullmatch(line)
    if match is None:
        return None
    source, source_maturity, source_build, target, maturity, target_build, image = match.groups()
    return {'from_version': source, 'from_build': source_build.zfill(4), 'from_maturity': source_maturity or None,
            'to_version': target, 'to_build': target_build.zfill(4), 'to_maturity': maturity or None, 'image_id': image}


def _upgrade_paths(records, identity):
    if not isinstance(identity, tuple) or len(identity) != 3:
        return None
    start = (identity[1], identity[2])
    graph = defaultdict(list)
    for row in records:
        if row['image_id'] is not None:
            graph[row['from_version'], row['from_build']].append(
                (row['to_version'], row['to_build'], row['image_id']))
    reachable = deque([(start, [])])
    visited = {start}
    paths = []
    while reachable:
        source, steps = reachable.popleft()
        for version, build, image in graph[source]:
            target = (version, build)
            if target in visited:
                continue
            visited.add(target)
            chain = steps + [{'version': version, 'build': build, 'image_id': image}]
            paths.append({'target_version': version, 'target_build': build, 'steps': chain})
            reachable.append((target, chain))
    return {'current_version': start[0], 'current_build': start[1], 'paths': paths}


def _firmware_images(query, lines, identity, unparsed):
    header = _IMAGE_HEADER.fullmatch(lines[0]) if lines else None
    if header is None:
        unparsed.extend(range(len(lines)))
        return [], max(1, len(lines)), {}
    matrix = query == 'firmware_upgrade_matrix'
    parse = _transition if matrix else _offer
    records = []
    for index, line in enumerate(lines[1:], 1):
        if (row := parse(line)) is None:
            unparsed.append(index)
        else:
            records.append(row)
    age, total = map(int, header.groups())
    unknown = len(lines) - 1 - len(records)
    if len(records) != total or len({tuple(row.values()) for row in records}) != len(records):
        unknown = max(1, unknown)
    fields = {'fortiguard_cache_age_seconds': age, 'device_reported_records': total}
    if matrix and not unknown:
        paths = _upgrade_paths(records, identity)
        if paths is not None:
            fields['firmware_upgrade_paths'] = paths
        else:
            unknown = 1
    return records, unknown, fields


def _admin(line):
    match = re.fullmatch(
        rf'({_NAME})\s+(ssh|https?|telnet|console|api|jsconsole|fgfm)\s+\S+\s+'
        rf'({_NAME})\s+{_NAME}\s+\S+\s+({_ISO_DATE})', line, re.I,
    )
    if match:
        return {'username': match[1], 'transport': match[2].lower(), 'vdom': match[3],
                'started_at': datetime.fromisoformat(match[4]).isoformat()}


def _banned(line):
    match = re.fullmatch(
        rf'(\S+)\s+({_LOCAL_DATE})\s+({_LOCAL_DATE}|indefinite)\s+'
        r'(Administrative|IPS|APP|DLP|AV|DOS)', line, re.I,
    )
    if match:
        date = '%a %b %d %H:%M:%S %Y'
        return {'address': str(ip_address(match[1])), 'created_at': datetime.strptime(match[2], date).isoformat(),
                'expires_at': (None if match[3].lower() == 'indefinite'
                               else datetime.strptime(match[3], date).isoformat()),
                'cause': match[4].lower()}


def _partition(line):
    match = re.fullmatch(r'([1-9][0-9]{0,2})\s+([A-Za-z0-9_.-]{1,80})\s+'
                         r'([0-9]{1,12})\s+([0-9]{1,12})\s+([0-9]{1,3})%\s+(Yes|No)', line)
    if match and int(match[4]) <= int(match[3]) and int(match[5]) <= 100:
        return {'partition': int(match[1]), 'image': match[2], 'total_kb': int(match[3]),
                'used_kb': int(match[4]), 'used_percent': int(match[5]), 'active': match[6] == 'Yes'}


_TABLES = {
    'admin_sessions': (r'username\s+local\s+device\s+vdom\s+profile\s+remote\s+started', _admin),
    'banned_ip_list': (r'src-ip-addr\s+created\s+expires\s+cause', _banned),
    'firmware_partitions': (r'Partition\s+Image\s+TotalSize\(KB\)\s+Used\(KB\)\s+Use%\s+Active', _partition),
}


def _table(query, lines, unparsed):
    header, parse = _TABLES[query]
    if not lines or not re.fullmatch(header, lines[0]):
        unparsed.extend(range(len(lines)))
        return [], max(1, len(lines))
    records, unknown = [], 0
    for index, line in enumerate(lines[1:], 1):
        if query == 'firmware_partitions' and re.fullmatch(
                r'Image was built at [A-Z][a-z]{2} +\d{1,2} \d{4} \d\d:\d\d:\d\d for b\d{4,6}', line):
            continue
        try:
            row = parse(line)
        except ValueError:
            row = None
        if row is None:
            unknown += 1
            unparsed.append(index)
        else:
            records.append(row)
    if query == 'firmware_partitions' and (
            sum(row['active'] for row in records) != 1
            or len({row['partition'] for row in records}) != len(records)):
        unknown += 1
    return records, unknown


_CERT_HEAD = re.compile(r'== \[ (.{1,128}) \]')
_CERT_FIELDS = {'Name': 'name', 'Valid from': 'valid_from', 'Valid to': 'valid_to'}
_CERT_OTHER = frozenset({'Subject', 'Issuer', 'Fingerprint', 'Serial Num', 'Serial Number', 'Serial No'})


def _certificate(block):
    record = {}
    unparsed = []
    for index, line in block[1:]:
        field, colon, value = line.partition(':')
        if colon and field in _CERT_OTHER:
            continue
        key = _CERT_FIELDS.get(field)
        if not colon or key is None or key in record:
            unparsed.append(index)
            continue
        value = value.strip()
        if key == 'name':
            if value != _CERT_HEAD.fullmatch(block[0][1])[1] or not re.fullmatch(_NAME, value):
                unparsed.append(index)
                continue
        else:
            match = re.fullmatch(rf'({_ISO_DATE})\s+GMT', value)
            if match is None:
                unparsed.append(index)
                continue
            try:
                value = datetime.fromisoformat(match[1]).replace(tzinfo=timezone.utc).isoformat()
            except ValueError:
                unparsed.append(index)
                continue
        record[key] = value
    if not unparsed and len(record) == len(_CERT_FIELDS) and record['valid_from'] <= record['valid_to']:
        return record, unparsed
    return None, unparsed


def _certificates(lines, unparsed):
    blocks, records, unknown = [], [], 0
    for index, line in enumerate(lines):
        if _CERT_HEAD.fullmatch(line):
            blocks.append([])
        if blocks:
            blocks[-1].append((index, line))
        else:
            unknown += 1
            unparsed.append(index)
    for block in blocks:
        record, rejected = _certificate(block)
        if record is None:
            unknown += 1
            unparsed.extend(rejected)
        else:
            records.append(record)
    return records, unknown if blocks or unknown else 1


_DNS_SECTIONS = {'DNS servers:': 'dns', 'SDNS servers:': 'sdns', 'ALT servers:': 'alternate'}
_DNS_SERVER = re.compile(
    r'(\[[0-9A-Fa-f:.]+\]|[0-9.]+):([0-9]{1,5}) vrf=([0-9]{1,3}) tz=-?[0-9]+ encrypt=(none|dot|doh)'
    r' req=([0-9]{1,20}) to=([0-9]{1,20}) res=([0-9]{1,20}) rt=([0-9]{1,12}) ready=([01])'
    r' timer=[0-9]+ probe=[0-9]+ failure=([0-9]{1,20}) last_failed=[0-9]+'
)


_DNS_VDOM_80 = re.compile(r'vfid=([0-9]{1,5}) name=([A-Za-z0-9_.-]{1,31}) dns=[01] pri=[01] nat64=[01] hostvis=[01]'
                          r' vrf=[0-9]{1,3} mthd=[a-z-]{1,20} intf=\S{1,63}')
_DNS_SERVER_80 = re.compile(
    r'(\[[0-9A-Fa-f:.]+\]|[0-9.]+):([0-9]{1,5}) vrf=([0-9]{1,3}) tz=-?[0-9]+ rtng=[01]'
    r' req=([0-9]{1,20}) to=([0-9]{1,20}) res=([0-9]{1,20}) rt=([0-9]{1,12}) rdy=([01])'
    r' timer=[0-9]+ probe=[0-9]+ fail=([0-9]{1,20}) last_failed=[0-9]+'
)


def _dns_proxy_80(lines, unparsed):
    """FortiOS 8.0 layout: per worker a VDOMS list, each VDOM line followed by its upstream servers.

    8.0 no longer prints the server group or the transport encryption; both stay null.
    """
    rows, unknown = [], 0
    worker = vdom = None
    state = None  # None before a worker, 'vdoms' inside the VDOM list, 'done' after it
    workers = []
    for index, line in enumerate(lines):
        if match := re.fullmatch(r'worker idx: ([0-9]{1,4})', line):
            if state == 'vdoms' or (workers and state is None):
                unknown += 1
            worker, vdom, state = int(match[1]), None, None
            workers.append(worker)
        elif worker is None:
            unknown += 1
            unparsed.append(index)
        elif state is None:
            if line == 'VDOMS:':
                state = 'vdoms'
            else:
                unknown += 1
                unparsed.append(index)
        elif state == 'done':
            if line == 'VDOMS:':
                unknown += 1
                unparsed.append(index)
            # Interface, cache, licence and descriptor lines carry no upstream counters.
        elif line == 'DNS INTF SVR:':
            state = 'done'
        elif match := _DNS_VDOM_80.fullmatch(line):
            vdom = match[2]
        elif vdom is not None and (match := _DNS_SERVER_80.fullmatch(line)):
            try:
                if not 1 <= int(match[2]) <= 65535:
                    raise ValueError()
                address = str(ip_address(match[1].strip('[]')))
            except ValueError:
                unknown += 1
                unparsed.append(index)
                continue
            rows.append({'worker': worker, 'group': None, 'address': address, 'port': int(match[2]),
                         'vrf': int(match[3]), 'encryption': None, 'requests': int(match[4]),
                         'timeouts': int(match[5]), 'responses': int(match[6]), 'rtt_ms': int(match[7]),
                         'ready': match[8] == '1', 'failures': int(match[9])})
        else:
            unknown += 1
            unparsed.append(index)
    return rows, unknown + int(not workers or state != 'done' or len(set(workers)) != len(workers))


def _dns_proxy(lines, unparsed):
    if len(lines) > 1 and lines[1] == 'VDOMS:':
        return _dns_proxy_80(lines, unparsed)
    rows, seen, unknown = [], [], 0
    worker = None
    section = None
    finished = False
    for index, line in enumerate(lines):
        if match := re.fullmatch(r'worker idx: ([0-9]{1,4})', line):
            if worker is not None and (not finished or seen != list(_DNS_SECTIONS)):
                unknown += 1
            worker, seen, section, finished = int(match[1]), [], None, False
        elif worker is None:
            unknown += 1
            unparsed.append(index)
        elif line in _DNS_SECTIONS:
            if finished:
                unknown += 1
                unparsed.append(index)
            seen.append(line)
            section = _DNS_SECTIONS[line]
        elif re.fullmatch(r'VRF selected: [0-9]{1,3}', line):
            finished = True
        elif not finished and section is None:
            if not (line.startswith('VDOM: ') or line in {'dns64 is disabled', 'dns64 is enabled'}):
                unknown += 1
                unparsed.append(index)
        elif not finished:
            match = _DNS_SERVER.fullmatch(line)
            try:
                if match is None or not 1 <= int(match[2]) <= 65535:
                    raise ValueError()
                address = str(ip_address(match[1].strip('[]')))
            except ValueError:
                unknown += 1
                unparsed.append(index)
                continue
            rows.append({'worker': worker, 'group': section, 'address': address, 'port': int(match[2]),
                         'vrf': int(match[3]), 'encryption': match[4], 'requests': int(match[5]),
                         'timeouts': int(match[6]), 'responses': int(match[7]), 'rtt_ms': int(match[8]),
                         'ready': match[9] == '1', 'failures': int(match[10])})
    return rows, unknown + int(not finished or seen != list(_DNS_SECTIONS))


_OPTICS_PORT = re.compile(r'Interface ([A-Za-z0-9_.-]{1,63})(?::| -) (.+)')
_OPTICS_ABSENT = {'Transceiver is not detected.', 'SFP or QSFP transceiver is not detected.'}
_OPTICS_PRESENT = re.compile(r'(?:SFP(?:/SFP\+)?(?:/SFP28)?|QSFP(?:\+|28)?)(?:, [A-Za-z0-9+ /._-]+)?')
_OPTICS_FIELDS = ('temperature_c', 'voltage_v', 'tx_bias_ma', 'tx_power_dbm', 'rx_power_dbm')
_OPTICS_CELL = r'(N/A|[+-]?[0-9]{1,5}(?:\.[0-9]{1,8})?)(?:[ \t]*([+?-]{1,2}))?'
_OPTICS_ROW = re.compile(r'([A-Za-z0-9_.-]{1,63})\s+' + r'\s+'.join([_OPTICS_CELL] * len(_OPTICS_FIELDS)))
_OPTICS_HEADER = re.compile(r'SFP/SFP\+\s+Temperature\s+Voltage\s+Tx Bias\s+Tx Power\s+Rx Power')
_OPTICS_UNITS = re.compile(r'Interface\s+\(Celsius\)\s+\(Volts\)\s+\(mA\)\s+\(dBm\)\s+\(dBm\)')


def _transceivers(lines, unparsed):
    ports, unknown = {}, 0
    current = None
    measurements = False
    for index, line in enumerate(lines):
        if match := _OPTICS_PORT.fullmatch(line):
            name, description = match.groups()
            if name in ports or measurements or (
                    description not in _OPTICS_ABSENT and not _OPTICS_PRESENT.fullmatch(description)):
                unknown += 1
                unparsed.append(index)
                current = None
                continue
            current = ports[name] = {'port': name, 'present': description not in _OPTICS_ABSENT}
        elif line.startswith(('Vendor Name', 'Part No.', 'Serial No.')) and current and current['present']:
            continue
        elif _OPTICS_HEADER.fullmatch(line):
            if measurements:
                unknown += 1
                unparsed.append(index)
            measurements = True
        elif (re.fullmatch(r'Optical\s+Optical\s+Optical', line)
              or measurements and (_OPTICS_UNITS.fullmatch(line) or re.fullmatch(r'(?:-+\s+){5}-+', line)
                                    or line.startswith('++ : high alarm,'))):
            continue
        elif measurements and (match := _OPTICS_ROW.fullmatch(line)):
            row = ports.get(match[1])
            if row is None or not row['present'] or 'alarm_flags' in row:
                unknown += 1
                unparsed.append(index)
                continue
            values = zip(_OPTICS_FIELDS, match.groups()[1::2], match.groups()[2::2])
            alarms = {}
            for key, value, flag in values:
                row[key] = None if value == 'N/A' else float(value)
                if flag:
                    alarms[key] = flag
            row['alarm_flags'] = alarms
        else:
            unknown += 1
            unparsed.append(index)
    unknown += sum(row['present'] and 'alarm_flags' not in row for row in ports.values())
    return list(ports.values()), unknown if ports or unknown else 1


_REVISION_HEADER = re.compile(r'ID\s+TIME\s+ADMIN\s+FIRMWARE VERSION\s+COMMENT')
_REVISION_ROW = re.compile(rf'([0-9]{{1,10}})\s+({_ISO_DATE})\s+\S+\s+\S+(?:\s+.*)?')


def _revisions(lines, unparsed):
    header = int(bool(lines and re.fullmatch(r'Last Firmware Version: [A-Za-z0-9.-]{1,64}', lines[0])))
    if header == len(lines) or not _REVISION_HEADER.fullmatch(lines[header]):
        unparsed.extend(range(header, len(lines)))
        return [], 1
    rows, seen, unknown = [], set(), 0
    for index, line in enumerate(lines[header + 1:], header + 1):
        match = _REVISION_ROW.fullmatch(line)
        try:
            if match is None or int(match[1]) in seen:
                raise ValueError()
            rows.append({'revision_id': int(match[1]),
                         'created_at_device_local': datetime.fromisoformat(match[2]).isoformat()})
            seen.add(int(match[1]))
        except ValueError:
            unknown += 1
            unparsed.append(index)
    return rows, unknown


_LOG_PREFIXES = {
    'log_pipeline_stats': r'mem disk alert alarm sys faz faz-cloud webt fds',
    'fortianalyzer_delivery_stats': r'faz faz_cloud fds_log',
    'syslog_delivery_stats': r'syslog nulldev webtrends localout_ioc alarms',
}
_COUNTER = r'[0-9]{1,20}'
_LOG_DELIVERY = re.compile(
    rf'sent=({_COUNTER}), failed=({_COUNTER}), cached=({_COUNTER}), dropped=({_COUNTER})')


def _log_stats(query, lines, unparsed):
    keys = _LOG_PREFIXES[query].split()
    summary = re.compile(r', '.join(rf'{key}=({_COUNTER})' for key in keys))
    rows, seen, unknown = [], set(), 0
    destination = None
    destination_index = None
    for index, line in enumerate(lines):
        if match := summary.fullmatch(line):
            kind = 'aggregate'
            fields = dict(zip(keys, map(int, match.groups())))
        elif query == 'log_pipeline_stats' and (match := re.fullmatch(rf'interface-missed=({_COUNTER})', line)):
            kind, fields = 'interface', {'missed': int(match[1])}
        elif query == 'fortianalyzer_delivery_stats' and (match := re.fullmatch(
                rf'Queues in all miglogds: cur:({_COUNTER}) +total-so-far:({_COUNTER})', line)):
            kind, fields = 'queue', {'current': int(match[1]), 'total': int(match[2])}
        elif line == 'global log dev statistics:' and query != 'log_pipeline_stats':
            continue
        elif query == 'fortianalyzer_delivery_stats' and re.fullmatch(r'Num of REST URLs: [0-9]+', line):
            # The remainder contains internal REST metadata, outside the delivery summary.
            break
        elif query == 'fortianalyzer_delivery_stats' and (match := re.fullmatch(
                rf'faz ([0-9]{{1,4}}): {_LOG_DELIVERY.pattern}', line)):
            kind = 'fortianalyzer'
            fields = dict(zip(('index', 'sent', 'failed', 'cached', 'dropped'), map(int, match.groups())))
        elif query == 'syslog_delivery_stats' and (match := re.fullmatch(
                r'(syslog[1-4]?|localout-ioc) statistics in ([A-Za-z0-9_.-]{1,31}):', line)):
            if destination is not None:
                unknown += 1
                unparsed.append(destination_index)
            destination = match.groups()
            destination_index = index
            continue
        elif destination and (match := _LOG_DELIVERY.fullmatch(line)):
            kind = destination[0]
            fields = {'vdom': destination[1], **dict(zip(('sent', 'failed', 'cached', 'dropped'),
                                                        map(int, match.groups())))}
            destination = None
        else:
            unknown += 1
            unparsed.append(index)
            continue
        identity = (kind, fields.get('index'), fields.get('vdom'))
        if identity in seen:
            unknown += 1
            unparsed.append(index)
            continue
        seen.add(identity)
        rows.append({'kind': kind, **fields})
    required = {'aggregate'}
    if query == 'log_pipeline_stats':
        required.add('interface')
    elif query == 'fortianalyzer_delivery_stats':
        required.add('queue')
    if destination is not None:
        unknown += 1
        unparsed.append(destination_index)
    return rows, unknown + len(required - {row['kind'] for row in rows})


_LICENSE_HEADER = re.compile(r'NAME\s+VERSION\s+LAST UPDATE\s+METHOD\s+EXPIRE')
_LICENSE_ROW = re.compile(
    rf'([A-Za-z0-9/(). -]{{1,70}}?)\s{{2,}}([0-9.]+)(?: signed)?\s+({_ISO_DATE})\s+(manual|scheduled)\s+({_ISO_DATE}|N/A)')


def _license_services(lines, unparsed):
    if not lines or not _LICENSE_HEADER.fullmatch(lines[0]):
        unparsed.extend(range(len(lines)))
        return [], 1
    rows, unknown = [], 0
    for index, line in enumerate(lines[1:], 1):
        match = _LICENSE_ROW.fullmatch(line)
        try:
            if not match:
                raise ValueError()
            expiry = None if match[5] == 'N/A' else datetime.fromisoformat(match[5]).isoformat()
            rows.append({'service': match[1], 'version': match[2], 'expires_at_device_local': expiry})
        except ValueError:
            unknown += 1
            unparsed.append(index)
    return rows, unknown


def _support_contracts(lines, unparsed):
    rows, seen, unknown = [], set(), 0
    for index, line in enumerate(lines):
        match = re.fullmatch(r'(FMWR),([A-Z][a-z]{2} [A-Z][a-z]{2} +[0-9]{1,2} [0-9]{4})', line)
        if not line.startswith('FMWR,'):
            continue  # The diagnostic also includes account and support metadata.
        try:
            if match is None or match[1] in seen:
                raise ValueError()
            expiry = datetime.strptime(match[2], '%a %b %d %Y').date().isoformat()
        except ValueError:
            unknown += 1
            unparsed.append(index)
            continue
        seen.add(match[1])
        rows.append({'contract': match[1], 'expires_on': expiry})
    return rows, unknown + int(not rows)


def _switch_dom(lines, parameters, vdom, unparsed):
    serial, port = parameters['managed_switch'], parameters['port']
    scope = [m[1] for line in lines if (m := re.fullmatch(r'Vdom: ([A-Za-z0-9_.-]{1,31})', line))]
    switches = [line.rstrip(':') for line in lines if re.fullmatch(r'S[A-Z0-9]{11,15}:', line)]
    ports = [m[1] for line in lines if (m := re.fullmatch(r'Port\((port[0-9]{1,3})\)', line))]
    if switches != [serial] or ports != [port] or (vdom and scope != [vdom]):
        return [], 1
    if [line for line in lines if not re.fullmatch(r'Vdom: \S+|S[A-Z0-9]{11,15}:|_+|Port\(port[0-9]{1,3}\)', line)] == ['Empty']:
        # FortiOS 8.0.2 with FortiSwitch 8.0.1 prints only "Empty" for a slot without a module.
        return [{'switch': serial, 'port': port, 'present': False, 'channels': []}], 0
    row = {'switch': serial, 'port': port, 'present': True, 'channels': []}
    lanes, unknown = {}, 0
    for index, line in enumerate(lines):
        if match := re.fullmatch(r'(temperature|voltage)\s+(-?[0-9]{1,6}\.[0-9]{1,8})\s+(C|volts)', line):
            field, unit = {'temperature': ('temperature_c', 'C'), 'voltage': ('voltage_v', 'volts')}[match[1]]
            if field in row or unit != match[3]:
                unknown += 1
                unparsed.append(index)
            else:
                row[field] = float(match[2])
        elif match := re.fullmatch(r'(tx_power|rx_power)(?:\[([0-3])\])?\s+(-?[0-9]{1,6}\.[0-9]{1,8}) dBm', line):
            lane = lanes.setdefault(int(match[2] or 0), {'lane': int(match[2] or 0)})
            field = match[1] + '_dbm'
            if field in lane:
                unknown += 1
                unparsed.append(index)
            else:
                lane[field] = float(match[3])
        elif not (line.rstrip(':') in switches or re.fullmatch(
                r'(?:Vdom: \S+|Port\(port[0-9]{1,3}\)|_+|'
                r'(?:alarm_flags|warning_flags|laser_bias|options(?:_status)?)(?:\[[0-3]\])?\s+.+)', line)):
            unknown += 1
            unparsed.append(index)
    row['channels'] = [lanes[index] for index in sorted(lanes)]
    return [row], unknown + int('temperature_c' not in row or not lanes or any(len(lane) != 3 for lane in lanes.values()))


_UNIT_TEMPERATURE = re.compile(r'Unit Temperature: (-?[0-9]{1,6}\.[0-9]{1,8}) Centigrade')


def _switch_temperature(lines, parameters, vdom, unparsed):
    serial = parameters['managed_switch']
    switches = [m[1] for line in lines if (m := re.fullmatch(r'Managed Switch\s*:\s*(S[A-Z0-9]{11,15})\s+[0-9]+', line))]
    scopes = [m[1] for line in lines if (m := re.fullmatch(r'Vdom: ([A-Za-z0-9_.-]{1,31})', line))]
    if switches != [serial] or (vdom and scopes != [vdom]):
        return [], 1
    values = []
    rejected = []
    for index, line in enumerate(lines):
        if match := _UNIT_TEMPERATURE.fullmatch(line):
            values.append((index, match[1]))
        elif re.match(r'Unit\s*Temperature\b', line, re.IGNORECASE):
            rejected.append(index)
    if len(values) > 1 or rejected:
        # A unit temperature line in another form (e.g. '45 Centigrade') is unparsed, never 'not reported'.
        unparsed.extend(rejected)
        unparsed.extend(index for index, _ in values)
        return [], 1
    if not values:
        # Some models (224E-POE with FortiOS 8.0.2) print the PoE budget without a unit temperature line.
        budget = [line for line in lines if re.fullmatch(r'Unit Power Budget: [0-9]{1,5}\.[0-9]{1,4}W', line)]
        header = [line for line in lines if re.fullmatch(r'Interface\s+Status\s+State(?:\s.*)?', line)]
        if len(budget) != 1 or len(header) != 1:
            return [], 1
        return [{'switch': serial, 'temperature_c': None, 'temperature_reported': False, 'source': 'poe_unit'}], 0
    return [{'switch': serial, 'temperature_c': float(values[0][1]), 'temperature_reported': True, 'source': 'poe_unit'}], 0


_LOG_QUERIES = frozenset(_LOG_PREFIXES)
_SWITCH_QUERIES = {'switch_module_dom': _switch_dom, 'switch_poe_unit_temperature': _switch_temperature}
ADMIN_REQUIRED = frozenset({
    'configuration_revisions', 'dns_proxy_status', 'wifi_client_signal', 'wifi_access_points', *_LOG_QUERIES,
})
WIFI_PERMISSION_ADVICE = (
    "Wi-Fi diagnostics require an admin-bounded account with wifi read-write and cli-diagnose enable. "
    "You can also remove the query from the target's enabled_queries."
)
REFUSED_61 = re.compile(r'(?mi)^\s*Command fail\. Return code -61[^\S\n]*$')
_PARSE_ERROR = re.compile(r"(?m)^\s*command parse error before '([^'\s]{1,64})'\s*$")


# Command forms that a measured firmware build lacks, by (command, rejected token): FortiOS 8.0.2 build0251 lists
# only image revisions ('execute revision list ?' offers only 'image'), and super_admin is rejected at 'config';
# super_admin on 8.0.3 build0253 (FortiGate-80F, 2026-12-05) was rejected at 'config' the same way.
_UNAVAILABLE_FORMS = {('execute revision list config', 'config'): frozenset({('8.0.2', '0251'), ('8.0.3', '0253')})}
# Queries whose read records the FortiOS version and build for syntax_unavailable.
UNAVAILABLE_FORM_QUERIES = frozenset({'configuration_revisions'})


def syntax_unavailable(command, body, identity):
    """A -61 parse error that is a measured missing command form of this firmware build.

    Only the documented combination of command, rejected token and build qualifies; any other -61 keeps the
    profile classification, because the token position alone does not prove the cause. identity is the
    (model, version, build) record of 'get system status'; anything else (not read) never qualifies.
    """
    tokens = _PARSE_ERROR.findall(body)
    if not isinstance(identity, tuple) or len(identity) != 3 or len(tokens) != 1:
        return False
    builds = _UNAVAILABLE_FORMS.get((' '.join(command.split()), tokens[0]))
    return builds is not None and tuple(identity[1:3]) in builds


# DHCP server reservations: `show system dhcp server` of the session VDOM (measured on FortiGate-60F 7.6.9
# build3752 with a read-only profile, tests/fixtures/real/fortinet/fortigate60f_7.6.9_dhcp_reservations). The
# reply is configuration text; only the server ID, interface, status, netmask, gateway, IP and exclude ranges and
# the MAC reservations are projected, one JSON line per server followed by one per reservation, so a page holds
# whole records. `show` omits default values (FortiOS 7.6.9 CLI Reference, config system dhcp server): a server
# without `set status` is enabled, a reservation without `set action` has the action `reserved`. A reply that
# does not end with the closing `end`, a reservation key outside the reviewed ones or a malformed value makes the
# result incomplete; such an entry is not returned.
DHCP_RESERVATIONS_QUERY = 'dhcp_reservations'
_DHCP_HEADER = 'config system dhcp server'
_DHCP_EDIT = re.compile(r'edit ([0-9]{1,10})')
_DHCP_SET = re.compile(r'set ([a-z][a-z0-9-]{0,63})(?: (.*))?')
_DHCP_CONFIG = re.compile(r'config ([a-z][a-z0-9-]{0,63})')
_DHCP_QUOTED = re.compile(r'"((?:[^"\\]|\\.)*)"')
_DHCP_TABLES = {'ip-range': 'ip_ranges', 'exclude-range': 'exclude_ranges', 'reserved-address': 'reservations'}
_DHCP_RESERVATION_KEYS = frozenset({'ip', 'mac', 'description', 'action', 'type'})
_DHCP_ACTIONS = frozenset({'assign', 'block', 'reserved'})
_DHCP_MAC = re.compile(r'[0-9A-Fa-f]{2}(?::[0-9A-Fa-f]{2}){5}')


def _dhcp_ipv4(value, *, netmask=False):
    try:
        address = ip_address(value)
    except ValueError:
        return None
    if address.version != 4 or str(address) != value:
        return None
    if netmask:
        # Inverting a prefix mask leaves only consecutive low bits set, including none for /32.
        host_bits = 0xffffffff ^ int(address)
        if host_bits & (host_bits + 1):
            return None
    return value


def _dhcp_string(value):
    match = _DHCP_QUOTED.fullmatch(value or '')
    return None if match is None else re.sub(r'\\(.)', r'\1', match[1])


def _dhcp_value(table, key, value):
    """The projected (field, value) of one `set` line; (None, None) for a key that is not projected, False when the
    value of a projected key is malformed."""
    if table is None:
        if key == 'interface':
            return 'interface', _dhcp_string(value) or False
        if key == 'status':
            return 'status', value if value in ('enable', 'disable') else False
        if key in ('netmask', 'default-gateway'):
            return key.replace('-', '_'), _dhcp_ipv4(value, netmask=key == 'netmask') or False
        return None, None
    if table != 'reserved-address':
        if key in ('start-ip', 'end-ip'):
            return key.replace('-', '_'), _dhcp_ipv4(value) or False
        return None, None
    if key not in _DHCP_RESERVATION_KEYS:
        return key, False
    if key == 'ip':
        return 'ip', _dhcp_ipv4(value) or False
    if key == 'mac':
        return 'mac', value.lower() if _DHCP_MAC.fullmatch(value or '') else False
    if key == 'description':
        text = _dhcp_string(value)
        return 'description', False if text is None else text
    if key == 'action':
        return 'action', value if value in _DHCP_ACTIONS else False
    return 'type', value if value == 'mac' else False


def _dhcp_reservations(lines, unparsed, *, capacity=False):
    """Servers and reservations of `show system dhcp server`; the structure is config / edit / next / end."""
    records, unknown = [], 0
    if not lines or lines[0] != _DHCP_HEADER:
        return [], 1
    server = table = entry = None
    skip = 0
    closed = False

    def reject(index):
        nonlocal unknown
        unknown += 1
        unparsed.append(index)

    for index, line in enumerate(lines[1:], 1):
        if closed:
            reject(index)
            continue
        if skip:
            # A nested block that is not projected (options, VCI strings, ...): only its structure is followed.
            if _DHCP_CONFIG.fullmatch(line):
                skip += 1
            elif line == 'end':
                skip -= 1
            continue
        if entry is not None:
            if line == 'next':
                fields = entry['fields']
                # An assign/block rule may have no IP. Only the capacity projection counts such rules.
                if capacity and table == 'reserved-address' and fields.get('action') in ('assign', 'block'):
                    fields.setdefault('ip', None)
                if entry['bad'] or (table == 'reserved-address' and not {'ip', 'mac'} <= fields.keys()) or (
                        table != 'reserved-address' and not {'start_ip', 'end_ip'} <= fields.keys()):
                    reject(entry['index'])
                else:
                    server[_DHCP_TABLES[table]].append({'id': entry['id'], **fields})
                entry = None
            elif _DHCP_CONFIG.fullmatch(line):
                if table == 'reserved-address':
                    entry['bad'] = True
                    reject(index)
                skip = 1
            elif match := _DHCP_SET.fullmatch(line):
                name, value = _dhcp_value(table, match[1], match[2])
                if value is False or name in entry['fields']:
                    entry['bad'] = True
                    reject(index)
                elif name is not None:
                    entry['fields'][name] = value
            else:
                entry['bad'] = True
                reject(index)
            continue
        if table is not None:
            if line == 'end':
                table = None
            elif (match := _DHCP_EDIT.fullmatch(line)) and int(match[1]) not in server['ids'][table]:
                server['ids'][table].add(int(match[1]))
                entry = {'index': index, 'id': int(match[1]), 'fields': {}, 'bad': False}
            else:
                reject(index)
                server['bad'] = True
            continue
        if server is not None:
            if line == 'next':
                if server['bad'] or server['fields'].get('interface') is None:
                    reject(server['index'])
                else:
                    reservations = server['reservations']
                    records.append({'record': 'server', 'server_id': server['id'],
                                    'interface': server['fields']['interface'],
                                    'status': server['fields'].get('status', 'enable'),
                                    'netmask': server['fields'].get('netmask'),
                                    'default_gateway': server['fields'].get('default_gateway'),
                                    'ip_ranges': server['ip_ranges'], 'exclude_ranges': server['exclude_ranges'],
                                    'reservations': len(reservations)})
                    records.extend({'record': 'reservation', 'server_id': server['id'],
                                    'interface': server['fields']['interface'], 'id': item['id'], 'ip': item['ip'],
                                    'mac': item['mac'], 'action': item.get('action', 'reserved'),
                                    'description': item.get('description')}
                                   for item in reservations)
                server = None
            elif match := _DHCP_CONFIG.fullmatch(line):
                if match[1] in _DHCP_TABLES and match[1] not in server['tables']:
                    server['tables'].add(match[1])
                    table = match[1]
                elif match[1] in _DHCP_TABLES:
                    # A repeated projected block is not merged: the server is incomplete.
                    server['bad'] = True
                    reject(index)
                    skip = 1
                else:
                    skip = 1
            elif match := _DHCP_SET.fullmatch(line):
                name, value = _dhcp_value(None, match[1], match[2])
                if value is False or name in server['fields']:
                    server['bad'] = True
                    reject(index)
                elif name is not None:
                    server['fields'][name] = value
            else:
                server['bad'] = True
                reject(index)
            continue
        if line == 'end':
            closed = True
        elif (match := _DHCP_EDIT.fullmatch(line)) and int(match[1]) not in {
                row['server_id'] for row in records if row['record'] == 'server'}:
            server = {'index': index, 'id': int(match[1]), 'fields': {}, 'bad': False, 'tables': set(),
                      'ids': {name: set() for name in _DHCP_TABLES}, 'ip_ranges': [], 'exclude_ranges': [],
                      'reservations': []}
        else:
            reject(index)
    if not closed:
        # Cut short (no closing `end`): an open server is not returned.
        unknown += 1
    return records, unknown


_PARSERS = {'certificate_inventory': _certificates,
            'dns_proxy_status': _dns_proxy, 'local_transceivers': _transceivers,
            'configuration_revisions': _revisions, 'fortiguard_service_expiries': _license_services,
            'forticare_contract_expiries': _support_contracts, DHCP_RESERVATIONS_QUERY: _dhcp_reservations}
QUERIES = frozenset((*_TABLES, *_PARSERS, *_LOG_QUERIES, *_SWITCH_QUERIES, *FIRMWARE_QUERIES,
                     'lldp_details', 'wifi_client_signal'))


def project(query, output, *, owners=None, vdom=None, vdom_index=None, parameters=None, identity=None,
            station_signal=None, lldp_details=None, assign=None):
    """Bind the FortiOS station, LLDP and VDOM parsers for their respective branches."""
    # The caller supplies already-redacted output. Match stripped rows but return their original text.
    raw_lines = [line for line in output.splitlines() if line.strip()]
    lines = [line.strip() for line in raw_lines]
    unparsed: list[int] = []
    label = {}
    if query in FIRMWARE_QUERIES:
        records, unknown, label = _firmware_images(query, lines, identity, unparsed)
    elif query in _LOG_QUERIES:
        records, unknown = _log_stats(query, lines, unparsed)
    elif query in _SWITCH_QUERIES:
        records, unknown = _SWITCH_QUERIES[query](lines, parameters, vdom, unparsed)
    elif query == 'wifi_client_signal':
        records, unknown = station_signal(
            lines, parameters['mac'], vdom_index if vdom else 0, unparsed)
    elif query == 'lldp_details':
        allowed_ports = None if owners is None else {port for port, owner in owners.items() if owner == vdom}
        records, unknown = lldp_details(lines, unparsed, allowed_ports=allowed_ports)
    elif query in _PARSERS:
        records, unknown = _PARSERS[query](lines, unparsed)
    else:
        records, unknown = _table(query, lines, unparsed)
    scope = {'session_visibility': 'account-visible', 'device_wide_visibility_verified': False} if query == 'admin_sessions' else {}
    if owners is not None:
        records, other = assign(records, 'local_port', owners, vdom)
        label.update(data_scope='vdom', other_vdom_records=other)
    status = 'unparsed' if unknown else 'ok' if records else 'empty'
    metadata = {**label, 'status': status, 'coverage': {'complete': not unknown, 'parsed_records': len(records),
                'unparsed_entries': unknown, 'unparsed_lines_text': [raw_lines[index] for index in sorted(unparsed)],
                **scope}}
    return ''.join(json.dumps(row, ensure_ascii=False) + '\n' for row in records), metadata
