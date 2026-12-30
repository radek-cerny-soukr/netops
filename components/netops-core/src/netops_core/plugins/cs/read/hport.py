"""Cisco rules of the port, optics, DHCP and address reads that share a module of the Helper.

A name is `<module of the Helper>__<name in it>`. The Helper binds its shared parsers once, before the first read."""
from __future__ import annotations

import ipaddress
import re
from functools import partial
from types import SimpleNamespace
from typing import Any

from netops_core.read import counter_join
from netops_core.read.ip_interfaces import TABLE, masks


def bind_tables(load_tables):
    """The table registry of the role, asked for at each parse because it registers these parsers itself."""
    global _tables
    _tables = load_tables


def bind_normalization(port_parts, mac_address, status):
    global normalize_port, normalize_mac, output_status
    normalize_port, normalize_mac, output_status = port_parts, mac_address, status


def bind_policy(validate, enrolled, queries):
    """Slot validation and the read catalogue, never a target or an authorized read."""
    global _validate_slot, enrolled_interface, READ_QUERIES
    _validate_slot, enrolled_interface, READ_QUERIES = validate, enrolled, queries


def bind_port_errors(new_record, parse_tabular, metadata, complete, counters, traffic):
    global record, tabular, _metadata, finalize, COUNTERS, TRAFFIC_FIELDS
    record, tabular, _metadata, finalize = new_record, parse_tabular, metadata, complete
    COUNTERS, TRAFFIC_FIELDS = counters, traffic


def bind_port_vlan(new_row, parse_status, parse_trunks, vlan_membership, join_result):
    global row, campus_interfaces, trunks, membership, combine
    row, campus_interfaces, trunks, membership, combine = new_row, parse_status, parse_trunks, vlan_membership, join_result


def bind_ip_interfaces(interface_name, new_address, svi):
    global name, address, SVI
    name, address, SVI = interface_name, new_address, svi


def bind_optics(new_result, new_metric, parse_number):
    global _empty, _blank_metric, _number
    _empty, _blank_metric, _number = new_result, new_metric, parse_number


def bind_dhcp(pattern, check):
    global _IPV4, _ipv4
    _IPV4, _ipv4 = pattern, check


# The NX-OS MAC table names the peer link of a vPC pair instead of its port-channel, the port of the LAG table.
clients_report__VPC_PEER_LINK = "vPC Peer-Link"


def clients_report___aggregate(port):
    return port == clients_report__VPC_PEER_LINK


def ip_interfaces___queries():
    return {'cisco_ios': 'ip_interfaces', 'cisco_xe': 'ip_interfaces', 'cisco_nxos': 'ip_interfaces'}


# Profiles whose `interface` table comes from `ip_interfaces` on a target declared as router (not switch).
ip_interfaces__ROUTER_INTERFACES = ('cisco_ios', 'cisco_xe')


def ip_interfaces__ios__handle(raw, value, *, table, t):
    if re.fullmatch(r'Interface\s+IP-Address\s+OK\?\s+Method\s+Status\s+Protocol', value):
        return []
    m = re.fullmatch(r'(\S+)\s+(\S+)\s+(?:YES|NO)\s+\S+\s+(up|down|administratively down|deleted)\s+(up|down)', value)
    if not m:
        return None
    if m[3] == 'deleted':
        return []
    row = {'interface': name(m[1]), 'admin_status': 'down' if m[3].startswith('admin') else 'up',
           'oper_status': m[4]}
    if table == 'interface':
        return t.record('interface', name=row['interface'], admin_status=row['admin_status'], oper_status=row['oper_status'])
    return [] if m[2] == 'unassigned' else address(row, m[2])


def ip_interfaces__ios(table, text):
    """IOS / IOS XE `show ip interface brief`: Status is the administrative and link state, Protocol the line protocol."""
    t = _tables()
    return t.scan(text, partial(ip_interfaces__ios__handle, table=table, t=t))


def ip_interfaces__nxos__handle(raw, value, *, state):
    m = re.fullmatch(r'IP Interface Status for VRF "([^"]+)"(?:\(\d+\))?', value)
    if m:
        state['vrf'] = m[1]
        return []
    if re.fullmatch(r'Interface\s+IP Address\s+Interface Status', value):
        return []
    m = re.fullmatch(r'(\S+)\s+(\d+\.\d+\.\d+\.\d+)\s+protocol-(up|down)/link-(?:up|down)/admin-(up|down)', value)
    if not m or state['vrf'] is None:
        return None
    return address({'interface': name(m[1]), 'admin_status': m[4], 'oper_status': m[3]}, m[2], vrf=state['vrf'])


def ip_interfaces__nxos(table, text):
    """NX-OS `show ip interface brief`: one section per VRF, state as protocol-/link-/admin-."""
    t = _tables()

    state = {'vrf': None}
    return t.scan(text, partial(ip_interfaces__nxos__handle, state=state))


def ip_interfaces___parsers():
    return {'cisco_ios': ip_interfaces__ios, 'cisco_xe': ip_interfaces__ios, 'cisco_nxos': ip_interfaces__nxos}


# The second read that supplies what the main output lacks: (query, table, fill).
ip_interfaces__JOINS = {'cisco_ios': ('route_table', 'route', masks), 'cisco_xe': ('route_table', 'route', masks),
                        'cisco_nxos': ('route_table', 'route', masks)}


def ip_interfaces__ios_addresses(table, text):
    """Addresses actually printed by IOS IPv4/IPv6 interface detail, including secondary/link-local."""
    t = _tables()

    rows, unknown = [], []
    current = None
    for number, raw in enumerate(text.splitlines(), 1):
        value = raw.strip()
        if not value:
            continue
        header = re.fullmatch(r'(\S+) is (up|down|administratively down), line protocol is (up|down)', value)
        if header:
            current = {'interface': name(header[1]), 'admin_status': 'down' if header[2].startswith('admin') else 'up',
                       'oper_status': header[3]}
            continue
        candidates = []
        v4 = re.fullmatch(r'(?:Internet address is|Secondary address) (\S+)', value)
        link = re.search(r'link-local address is ([0-9A-Fa-f:]+)', value)
        v6 = re.fullmatch(r'([0-9A-Fa-f:]+), subnet is ([0-9A-Fa-f:]+/\d+)(?: \[\w+(?:/\w+)*\])?', value)
        if v4:
            candidates = [v4[1]]
        elif link:
            candidates = [link[1]]
        elif v6:
            candidates = [v6[1] + '/' + v6[2].rsplit('/', 1)[1]]
        for candidate in candidates:
            try:
                if current is None:
                    raise ValueError
                ip = ipaddress.ip_interface(candidate)
                svi = SVI.fullmatch(current['interface'])
                # The link-local line supplies no prefix length; do not infer /64 or /128.
                rows.append(t.record(TABLE, **current, ip=str(ip.ip),
                                     prefix_length=ip.network.prefixlen if '/' in candidate else None,
                                     vlan_id=int(svi[1]) if svi else None))
            except ValueError:
                unknown.append({'line': number, 'text': raw})
        if not candidates:
            metadata = re.match(r'(?:Broadcast address|Address determined|MTU is|Helper address|Directed broadcast|'
                                r'Multicast reserved|Outgoing access|Inbound +access|Proxy ARP|Local Proxy ARP|'
                                r'Security level|Split horizon|ICMP |IP |TCP/IP |RTP/IP |Router Discovery|'
                                r'Policy routing|Network address|BGP Policy|Input features|IPv4 WCCP|'
                                r'Outgoing Common access list|Inbound Common access list|'
                                r'Associated unicast routing topologies:|Topology "base", operation state is (?:UP|DOWN)$|'
                                r'Probe proxy name replies are disabled$|'
                                r'IPv6 is disabled|No [Vv]irtual|Virtual link-local|Global unicast|'
                                r'No global unicast|Joined group|ND |Hosts |Description:|Internet protocol processing disabled)', value)
            group = False
            try:
                group = ipaddress.IPv6Address(value).is_multicast
            except ValueError:
                pass
            if current is None or not (metadata or group):
                unknown.append({'line': number, 'text': raw})
    if current is not None and not rows and not unknown and not re.search(r'IPv6 is disabled|Internet protocol processing disabled', text):
        unknown = [{'line': n, 'text': raw} for n, raw in enumerate(text.splitlines(), 1) if raw.strip()]
    return rows, unknown


ip_interfaces__NXOS_ADDRESS_TABLES = {'ip_interface_addresses': 'ip_address_inventory',
                                      'ip_interface_v6_addresses': 'ipv6_address_inventory'}
ip_interfaces__NXOS_ADDRESS_HEADING = re.compile(r'(IP|IPv6) Interface Status for VRF "([^"]+)"(?:\(\d+\))?')


def ip_interfaces__nxos_address_inventory__address_record(candidate, *, state, family, table, t):
    if candidate in ('unassigned', 'unnumbered', '--', 'none'):
        return []
    parsed = ipaddress.ip_interface(candidate)
    if parsed.version != family:
        raise ValueError('unexpected address family')
    return t.record(table, **state.current, address_family=f'ipv{family}', ip=str(parsed.ip), vrf=state.vrf,
                    prefix_length=parsed.network.prefixlen if '/' in candidate else None)


def ip_interfaces__nxos_address_inventory__handle(raw, value, *, state, family, table, t):
    address_record = partial(ip_interfaces__nxos_address_inventory__address_record, state=state, family=family,
                             table=table, t=t)
    match = ip_interfaces__NXOS_ADDRESS_HEADING.fullmatch(value)
    if match and (match[1] == 'IPv6') == (family == 6):
        state.vrf, state.current, state.header = match[2], None, False
        return []
    if state.vrf and re.fullmatch(r'Interface\s+(?:(?:IP )?Address|IPv6 Address/Link-local Address)\s+Interface Status', value):
        state.header = True
        return []
    if state.header and family == 4 and state.current and re.fullmatch(r'\(\S+\)', value):
        return []
    if state.header and value == 'prot/link/admin' and family == 6:
        return []
    match = re.fullmatch(r'(\S+)\s+(\S+)\s+(?:protocol-)?(up|down)/(?:link-)?(?:up|down)/(?:admin-)?(up|down)', value)
    if match and state.header:
        state.current = None
        state.current = {'interface': name(match[1]), 'admin_status': match[4], 'oper_status': match[3]}
        return address_record(match[2])
    # Include-secondary and IPv6 link-local continuations have no interface or status columns.
    match = re.fullmatch(r'([\da-fA-F.:]+(?:/\d+)?)(?:\s+\(secondary\))?', value)
    if match and state.current and raw[0].isspace():
        return address_record(match[1])
    return None


def ip_interfaces__nxos_address_inventory(table, text):
    """Preserve each address in the NX-OS include-secondary inventory and its reported VRF."""
    t = _tables()

    family = 4 if table == 'ip_interface_addresses' else 6
    state = SimpleNamespace(vrf=None, current=None, header=False)
    rows, unknown = t.scan(text, partial(ip_interfaces__nxos_address_inventory__handle, state=state, family=family, table=table, t=t))
    if not state.header:
        unknown.append({'line': 1, 'text': 'NX-OS interface address heading is missing'})
    return rows, unknown


# IOS `show interfaces <if> transceiver detail`: one table per metric, the value followed by
# the four thresholds; the device may mark the value (++ high alarm, + high warning, - low warning, -- low alarm).
optics___IOS_METRICS = (("temperature", "Temperature", "C"), ("voltage", "Voltage", "V"), ("tx_bias_current", "Current", "mA"),
                        ("tx_power", "Transmit Power", "dBm"), ("rx_power", "Receive Power", "dBm"))
optics___IOS_FLAGS = {"++": "high_alarm", "+": "high_warning", "-": "low_warning", "--": "low_alarm"}
optics___IOS_PREAMBLE = (r"ITU Channel .*", r"Transceiver is (?:internally|externally) calibrated\.",
                         r"mA: ?milliamperes, dBm: ?decibels \(milliwatts\),.*", r"\+\+ ?: ?high alarm, .*",
                         r"A2D readouts \(if they differ\),? are reported in parentheses\.",
                         r"The threshold values are (?:un)?calibrated\.")
optics___IOS_HEAD = re.compile(r"High Alarm\s+High Warn\s+Low Warn\s+Low Alarm")
optics___IOS_VALUE = r"(-?[0-9]+(?:\.[0-9]+)?|N/A)"
optics___IOS_ROW = re.compile(r"(\S+)\s+" + optics___IOS_VALUE + r"(?:\s+(\+\+|--|\+|-))?(?:\s+\([^)]*\))?"
                              + r"\s+" + r"\s+".join([optics___IOS_VALUE] * 4))


def optics___ios_evaluate(value, thresholds):
    """Alarm/warning from the device's own thresholds; a boundary value counts as reached."""
    if value is None:
        return None
    for name, test in (("high_alarm", lambda limit: value >= limit), ("low_alarm", lambda limit: value <= limit),
                       ("high_warn", lambda limit: value >= limit), ("low_warn", lambda limit: value <= limit)):
        limit = thresholds.get(name)
        if limit is not None and test(limit):
            return {"high_warn": "high_warning", "low_warn": "low_warning"}.get(name, name)
    return "normal" if any(limit is not None for limit in thresholds.values()) else None


def optics__ios_transceiver(text: str, interface: str, *, xe: bool = False) -> dict[str, Any]:
    if not text.strip():
        return _empty("empty", interface)
    readings: dict[str, Any] = {}
    unknown: list[dict[str, Any]] = []
    metric = None
    port = None
    lines = text.splitlines()
    for number, raw in enumerate(lines, 1):
        value = raw.strip()
        if not value or re.fullmatch(r"[- ]+", value) or any(re.fullmatch(p, value) for p in optics___IOS_PREAMBLE):
            continue
        if optics___IOS_HEAD.search(value):
            metric = None
            continue
        found = [key for key, word, _ in optics___IOS_METRICS if word in value]
        if found and "Threshold" in value:
            metric = found[0]
            continue
        if re.fullmatch(r"Port\s+\(\S+\)(?:\s+\(\S+\)){4}", value):
            continue
        match = optics___IOS_ROW.fullmatch(value)
        if match and metric is not None and metric not in readings:
            try:
                name = normalize_port(match[1])["name"]
            except ValueError:
                unknown.append({"line": number, "text": raw})
                continue
            if port not in (None, name):
                return _empty("unparsed", interface)  # one port per read; two ports are never mixed
            port = name
            unit = next(unit for key, _, unit in optics___IOS_METRICS if key == metric)
            numbers = [None if token == "N/A" else float(token) for token in match.group(2, 4, 5, 6, 7)]
            thresholds = dict(zip(("high_alarm", "high_warn", "low_warn", "low_alarm"), numbers[1:]))
            readings[metric] = {"value": numbers[0], "unit": unit, "thresholds": thresholds,
                                "device_flag": optics___IOS_FLAGS.get(match[3]), "status": optics___ios_evaluate(numbers[0], thresholds),
                                "availability": "available" if numbers[0] is not None else "not_applicable"}
            continue
        unknown.append({"line": number, "text": raw})
    if port is None:
        return {**_empty("unparsed", interface), "unparsed": unknown}
    if interface and normalize_port(interface)["name"] != port:
        return _empty("unparsed", interface)
    # The Catalyst 9300 XE output may omit the bias-current table entirely.
    missing = [key for key, _, _ in optics___IOS_METRICS if key not in readings and not (xe and key == "tx_bias_current")]
    for key, _, unit in optics___IOS_METRICS:
        readings.setdefault(key, {**_blank_metric(unit), "device_flag": None})
    if unknown:
        missing.append("unparsed_lines")
    alarms = [f"{key}: {item['status']}" for key, item in readings.items() if item["status"] not in (None, "normal")]
    return {"state": "partial" if missing else "measured", "interface": port, "readings": readings,
            "alarms": alarms, "missing_fields": missing, "unparsed": unknown}


optics___NUMBER = r"-?[0-9]+(?:\.[0-9]+)?"
optics___NXOS_METRICS = {
    "Temperature": ("temperature", "C"),
    "Voltage": ("voltage", "V"),
    "Current": ("tx_bias_current", "mA"),
    "Tx Power": ("tx_power", "dBm"),
    "Rx Power": ("rx_power", "dBm"),
}
optics___NXOS_PORT = re.compile(r"(?m)^Ethernet[0-9]{1,3}/[0-9]{1,3}(?:/[0-9]{1,3})?[ \t]*$")
optics___NXOS_DOM_HEADING = re.compile(r"(?m)^[ \t]*SFP (?:Detail )?Diagnostics Information(?: \([^\n]+\))?[ \t]*$")
optics___NXOS_VALUE = rf"(?:{optics___NUMBER}[ \t]+(?:C|V|mA|dBm)|N/?A)"
optics___NXOS_METRIC = re.compile(
    r"^(Temperature|Voltage|Current|Tx Power|Rx Power)[ \t]+"
    + rf"({optics___NXOS_VALUE})(?:[ \t]+(\+\+?|--?))?[ \t]+"
    + r"[ \t]+".join([rf"({optics___NXOS_VALUE})"] * 4) + r"[ \t]*$"
)


def optics__nxos_dom_not_applicable(text: str) -> bool:
    lines = text.strip().splitlines()
    return (len(lines) == 2 and optics___NXOS_PORT.fullmatch(lines[0]) is not None
            and lines[1].strip() == "transceiver is not applicable")


optics___NXOS_LANE = re.compile(r"(?m)^[ \t]*Lane Number:[ \t]*([0-9]{1,2})[ \t]+Network Lane[ \t]*$")
optics___NXOS_LANE_COUNT = re.compile(r"(?mi)^[ \t]*number of lanes[ \t]+([0-9]{1,2})[ \t]*$")
optics___NXOS_MODULE_METRICS = ("temperature", "voltage")


def optics___nxos_dom_block(text: str, first_line: int):
    """Rows of one DOM table (one lane); None when a row repeats or carries another unit."""
    heading = optics___NXOS_DOM_HEADING.search(text)
    if heading is None:
        return None
    readings = {key: _blank_metric(unit) for key, unit in optics___NXOS_METRICS.values()}
    seen, unknown = set(), []
    thresholds_order = ("high_alarm", "low_alarm", "high_warn", "low_warn")
    for index, line in enumerate(text[heading.end():].splitlines(), first_line + text.count("\n", 0, heading.end())):
        value = line.strip()
        if re.fullmatch(r'Current[ \t]+Alarms[ \t]+Warnings', value) or not value.startswith(tuple(optics___NXOS_METRICS)):
            continue
        match = optics___NXOS_METRIC.fullmatch(value)
        if match is None:
            unknown.append({"line": index, "text": line})
            continue
        key, unit = optics___NXOS_METRICS[match[1]]
        tokens = [match[n].split() for n in (2, 4, 5, 6, 7)]
        if key in seen or any(len(token) == 2 and token[1] != unit for token in tokens):
            return None
        seen.add(key)
        measured, *limits = [_number(token[0]) for token in tokens]
        thresholds = dict(zip(thresholds_order, limits))
        status = optics___ios_evaluate(measured, thresholds)
        if status == "normal" and None in limits:
            status = None
        readings[key] = {"value": measured, "unit": unit, "thresholds": thresholds,
                         "device_flag": optics___IOS_FLAGS.get(match[3]), "status": status,
                         "availability": "available" if measured is not None else "not_applicable"}
    return readings, seen, unknown


def optics__nxos_transceiver(text: str, interface: str) -> dict[str, Any]:
    """Parse the single-interface NX-OS DOM table, in the units shown by the module.

    A multi-lane module (QSFP) prints one `Lane Number:<n> Network Lane` block per lane, each with the
    documented table (Cisco NX-OS 9.3(x)/10.6(x), see the nxos ports fixture PROVENANCE).  Every lane is kept in
    ``lanes``. If the device declares a lane count, it must match the number of lane blocks.
    A top-level reading summarizes identical values. Differing readings stay in ``lanes``.
    """
    ports = optics___NXOS_PORT.findall(text)
    if len(ports) != 1:
        return _empty("unparsed" if text.strip() else "empty", interface)
    port = ports[0].strip()
    if interface and normalize_port(interface)["name"] != port:
        return _empty("unparsed", interface)
    if optics__nxos_dom_not_applicable(text):
        return _empty("not_applicable", port)
    if re.search(r"(?mi)^[ \t]*(?:transceiver|sfp|qsfp) is not present[ \t]*$", text):
        return _empty("not_present", port)
    declarations = optics___NXOS_LANE_COUNT.findall(text)
    if len(declarations) > 1 or declarations and int(declarations[0]) == 0:
        return _empty("unparsed", port)
    lane_marks = list(optics___NXOS_LANE.finditer(text))
    if declarations and not lane_marks:
        return {**_empty("unparsed", port), "missing_fields": ["lanes"],
                "reason": f"NX-OS declares {declarations[0]} transceiver lanes but reports no DOM lane blocks"}
    lane_count_mismatch = bool(declarations) and len(lane_marks) != int(declarations[0])
    if len(lane_marks) <= 1 and not lane_count_mismatch:
        block = optics___nxos_dom_block(text, 1)
        if block is None:
            return _empty("unparsed", port)
        readings, seen, unknown = block
        missing = [key for key in readings if key not in seen]
        if unknown:
            missing.append("unparsed_lines")
        alarms = [f"{key}: {row['status']}" for key, row in readings.items() if row["status"] not in (None, "normal")]
        return {"state": "measured" if not missing else "partial" if seen else "unparsed",
                "interface": port, "readings": readings, "alarms": alarms, "missing_fields": missing,
                "unparsed": unknown}

    numbers = [int(mark[1]) for mark in lane_marks]
    if len(set(numbers)) != len(numbers):
        return _empty("unparsed", port)  # a repeated lane is never merged or guessed
    lanes, unknown, missing, alarms = [], [], [], []
    if lane_count_mismatch:
        missing.append("lanes")
    for mark, following in zip(lane_marks, lane_marks[1:] + [None]):
        segment = text[mark.end():following.start() if following else len(text)]
        line_number = text.count("\n", 0, mark.end()) + 1
        block = optics___nxos_dom_block(segment, line_number)
        if block is None:
            if not lane_count_mismatch:
                return _empty("unparsed", port)
            unknown.append({"line": line_number, "text": f"DOM table missing or unrecognized for lane {mark[1]}"})
            continue
        lane_readings, seen, lane_unknown = block
        unknown.extend(lane_unknown)
        lanes.append({"lane": int(mark[1]), "readings": lane_readings,
                      "missing_fields": [key for key in lane_readings
                                         if key not in seen and key not in optics___NXOS_MODULE_METRICS]})
        missing.extend(f"lane {mark[1]} {key}" for key in lanes[-1]["missing_fields"])
        alarms.extend(f"lane {mark[1]} {key}: {row['status']}" for key, row in lane_readings.items()
                      if row["status"] not in (None, "normal") and key not in optics___NXOS_MODULE_METRICS)
    readings = {}
    for key, unit in optics___NXOS_METRICS.values():
        shown = [lane["readings"][key] for lane in lanes if lane["readings"][key]["availability"] != "missing"]
        if shown and all(row == shown[0] for row in shown):
            readings[key] = shown[0]
            if key in optics___NXOS_MODULE_METRICS and shown[0]["status"] not in (None, "normal"):
                alarms.append(f"{key}: {shown[0]['status']}")
        else:
            readings[key] = _blank_metric(unit)
            if shown:
                readings[key]["availability"] = "per_lane"
            if key in optics___NXOS_MODULE_METRICS:
                if not shown:
                    missing.append(key)
                alarms.extend(f"lane {lane['lane']} {key}: {lane['readings'][key]['status']}" for lane in lanes
                              if lane["readings"][key]["status"] not in (None, "normal"))
    if unknown:
        missing.append("unparsed_lines")
    measured = any(row["availability"] != "missing" for lane in lanes for row in lane["readings"].values())
    return {"state": "incomplete" if lane_count_mismatch else "measured" if not missing else
            "partial" if measured else "unparsed",
            "interface": port, "readings": readings, "alarms": alarms, "missing_fields": missing,
            "unparsed": unknown, "lanes": lanes}


def optics__payload(platform: str, query: str, text: str, parameters: dict[str, str] | None) -> dict[str, Any]:
    if platform == "cisco_nxos" and query == "interface_transceiver":
        return {"optics": optics__nxos_transceiver(text, str((parameters or {}).get("interface", "")))}
    if platform in ("cisco_ios", "cisco_xe") and query == "interface_transceiver":
        return {"optics": optics__ios_transceiver(text, str((parameters or {}).get("interface", "")), xe=platform == "cisco_xe")}
    return {}


port_errors__PROFILES = ('cisco_ios', 'cisco_xe', 'cisco_nxos')


def port_errors__supports(profile):
    return profile in port_errors__PROFILES


def port_errors__request(profile, interface):
    query = 'interfaces_counters_errors'
    filters, parameters = {}, {}
    if interface is not None:
        slot_query = 'interface_errors'
        value = _validate_slot(normalize_port(interface)['name'], READ_QUERIES[profile][slot_query].slots['interface'].kind)
        filters['port'] = normalize_port(value)['name']
        if profile == 'cisco_nxos' and '.' in value:
            # NX-OS accepts the bounded counter command on configured Ethernet subinterfaces.
            # A switch-wide counter read cannot substitute for it.
            query = 'interface_errors'
            parameters['interface'] = value
    return query, parameters, filters


port_errors___IOS_CLEARING = re.compile(r'Last clearing of "show interface" counters (.+)')
port_errors___IOS_CLEARING_CLOCK = re.compile(r'([0-9]{1,8}):([0-5][0-9]):([0-5][0-9])')
port_errors___IOS_CLEARING_AGE = re.compile(r'(?:[0-9]{1,8}[ywdhms]){1,6}')
port_errors___IOS_CLEARING_UNITS = {'y': 31536000, 'w': 604800, 'd': 86400, 'h': 3600, 'm': 60, 's': 1}
port_errors__IOS_DETAIL_HEADER = re.compile(
    r'(\S+) is (up|down|administratively down|reset|deleted), line protocol is (?:up|down)'
    r'(?: \([\w -]+\))?(?:\s*, Autostate (?:Enabled|Disabled))?'
)


def port_errors___ios_clearing_value(value):
    return (isinstance(value, str) and (value == 'never' or port_errors___IOS_CLEARING_CLOCK.fullmatch(value)
                                       or port_errors___IOS_CLEARING_AGE.fullmatch(value)))


def port_errors___ios_clearing_age(value):
    """Age and display resolution of an IOS last-clearing duration."""
    if clock := port_errors___IOS_CLEARING_CLOCK.fullmatch(value):
        hours, minutes, seconds = map(int, clock.groups())
        return hours * 3600 + minutes * 60 + seconds, 1
    parts = [(int(count), port_errors___IOS_CLEARING_UNITS[unit])
             for count, unit in re.findall(r'([0-9]+)([ywdhms])', value)]
    return sum(count * unit for count, unit in parts), parts[-1][1]


def port_errors___ios_clearing_changed(before, after, interval):
    if before is None or after is None or interval is None or interval <= 0:
        return False
    if 'never' in (before, after):
        return before != after
    old_age, old_resolution = port_errors___ios_clearing_age(before)
    new_age, new_resolution = port_errors___ios_clearing_age(after)
    # The displayed durations are rounded down. Compare the possible clearing times
    # and allow one second for capture timing on opposite sides of a CLI refresh.
    shift = interval + old_age - new_age
    return shift > new_resolution + 1 or shift < -old_resolution - 1


def port_errors__ios_details(text, *, xe=False):
    """Whole `show interfaces`; resets and Last input/output are not flap evidence."""
    rows, unknown, current = [], [], None
    operational = False
    deleted = False
    metadata = (
        r'Hardware is .+', r'Description:.*', r'Internet address is \S+',
        r'MTU \d+ bytes, BW \d+ Kbit/sec, DLY \d+ usec,',
        r'reliability \d+/\d+, txload \d+/\d+, rxload \d+/\d+',
        r'Encapsulation .+', r'Keepalive (?:set \(.+\)|not supported)',
        r'(?:Auto|Full|Half)[ -]Duplex, .*', r'(?:Full|Half)-duplex, .*',
        r'(?:output flow-control is \w+, input flow-control is \w+|input flow-control is \w+, output flow-control is \w+)',
        r'ARP type: .+', r'Last input .+, output .+, output hang .+',
        r'Queueing strategy: .+',
        r'Output queue: \d+/\d+(?:/\d+/\d+)? \(size/max(?: total/threshold/drops)?\)',
        r'\d+ minute (?:input|output) rate \d+ bits/sec, \d+ packets/sec',
        r'\d+ packets (?:input|output), \d+ bytes(?:, \d+ (?:no buffer|underruns))?',
        r'(?:Received|Output) \d+ broadcasts \(\d+ (?:IP )?multicasts\)',
        r'\d+ runts, \d+ giants, \d+ throttles',
        r'\d+ watchdog, \d+ multicast, \d+ pause input',
        r'\d+ input packets with dribble condition detected', r'\d+ unknown protocol drops',
        r'\d+ babbles, \d+ late collision, \d+ deferred',
        r'\d+ lost carrier, \d+ no carrier(?:, \d+ pause output)?',
        r'\d+ output buffer failures, \d+ output buffers swapped out',
        r'Restart-Delay is \d+ secs', r'Conversations\s+\d+/\d+/\d+ \(active/max active/max total\)',
        r'Reserved Conversations \d+/\d+ \(allocated/max allocated\)',
        r'Available Bandwidth \d+ kilobits/sec',
    )
    for number, raw in enumerate(text.splitlines(), 1):
        value = re.sub(r'\x1b\[[0-9;]*[A-Za-z]', '', raw).strip()
        if not value or _metadata(value):
            continue
        match = port_errors__IOS_DETAIL_HEADER.fullmatch(value)
        if match:
            deleted = match[2] == 'deleted'
            if deleted:
                current = None
                continue
            current = record(match[1])
            operational = match[2] == 'up'
            rows.append(current)
            if xe:
                current.update(dict.fromkeys(TRAFFIC_FIELDS))
            continue
        if deleted and raw[:1].isspace():
            continue
        if current is not None:
            if clearing := port_errors___IOS_CLEARING.fullmatch(value):
                if port_errors___ios_clearing_value(clearing[1]):
                    current['last_counter_clear'] = clearing[1]
                continue
            if xe:
                packets = re.fullmatch(r'\d+ packets (input|output), (\d+) bytes(?:, \d+ (?:no buffer|underruns))?', value)
                if packets:
                    current['rx_octets' if packets[1] == 'input' else 'tx_octets'] = int(packets[2])
                    continue
                speed = re.fullmatch(r'(?:Full|Half)-duplex, (\d+(?:\.\d+)?)\s*(Mb/s|Gb/s)(?:, .*)?', value)
                if speed and operational:
                    current['link_speed_bps'] = int(float(speed[1]) * (1_000_000 if speed[2] == 'Mb/s' else 1_000_000_000))
                    continue
            match = re.fullmatch(r'(\d+) input errors, (\d+) CRC(?:, \d+ (?:frame|overrun|ignored|abort))*', value)
            if match:
                current.update(rx_errors=int(match[1]), crc=int(match[2]))
                continue
            match = re.fullmatch(r'(\d+) output errors(?:, \d+ collisions)?, \d+ interface resets', value)
            if match:
                current['tx_errors'] = int(match[1])
                continue
            match = re.fullmatch(r'Input queue: \d+/\d+/(\d+)/\d+ \(size/max/drops/flushes\)(?:; Total output drops: (\d+))?', value)
            if match:
                current['discards_in'] = int(match[1])
                if match[2] is not None:
                    current['discards_out'] = int(match[2])
                continue
            match = re.fullmatch(r'(\d+) carrier transitions\s+DCD=\w+\s+DSR=\w+\s+DTR=\w+\s+RTS=\w+\s+CTS=\w+', value)
            if match:
                current['carrier_transitions'] = int(match[1])
                continue
            if any(re.fullmatch(pattern, value) for pattern in metadata):
                continue
        unknown.append({'line': number, 'text': raw})
    return rows, unknown


def port_errors__nxos_details(text):
    """Read the cumulative counters and operational speed of one Ethernet port."""
    header = re.findall(r'(?m)^(Ethernet[0-9/]+) is (up|down)(?:[ \t]+[^\n]*)?[ \t]*$', text)
    if len(header) != 1:
        return [], [{'line': 1, 'text': 'missing or ambiguous NX-OS interface header'}]
    name, state = header[0]
    row = record(name)
    row.update(dict.fromkeys(TRAFFIC_FIELDS))
    patterns = {
        'rx_octets': r'[0-9]+ input packets[ \t]+([0-9]+) bytes',
        'tx_octets': r'[0-9]+ output packets[ \t]+([0-9]+) bytes',
        'rx_errors': r'([0-9]+) input errors?[ \t]+[0-9]+ short frame',
        'tx_errors': r'([0-9]+) output errors?[ \t]+[0-9]+ collision',
        'crc': r'[0-9]+ runts[ \t]+[0-9]+ giants[ \t]+([0-9]+) CRC',
        'discards_in': r'[0-9]+ input with dribble[ \t]+([0-9]+) input discard',
        'discards_out': r'[0-9]+ lost carrier[ \t]+[0-9]+ no carrier[ \t]+[0-9]+ babble[ \t]+([0-9]+) output discard',
    }
    unknown = []
    for field, pattern in patterns.items():
        hits = re.findall(r'(?m)^[ \t]+' + pattern + r'(?:[ \t].*)?$', text)
        if len(hits) == 1:
            row[field] = int(hits[0])
        else:
            unknown.append({'line': 1, 'text': 'missing or ambiguous NX-OS counter: ' + field})
    speeds = re.findall(r'(?m)^[ \t]+(?:full|half)-duplex, ([0-9]+) (Mb|Gb)/s(?:,.*)?[ \t]*$', text)
    if state == 'up' and len(speeds) == 1:
        value, scale = speeds[0]
        row['link_speed_bps'] = int(value) * (1_000_000 if scale == 'Mb' else 1_000_000_000)
    flaps = re.findall(r'(?m)^[ \t]+Last link flapped[ \t]+([^\r\n]*\S)[ \t]*$', text)
    if len(flaps) == 1:
        row['last_flap'] = flaps[0]
    return [row], unknown


def port_errors__parse(profile, text, command=None):
    """The rows of an interface detail; None leaves the reply to the counter tables of the role."""
    # Whole `show interfaces` or the bounded `show interfaces <if>` (router ports); not `... counters errors`.
    if profile in ('cisco_ios', 'cisco_xe') and command and re.fullmatch(r'show interfaces(?: \S+)?', command):
        return port_errors__ios_details(text, xe=profile == 'cisco_xe' and command != 'show interfaces')
    if profile == 'cisco_nxos' and command and re.fullmatch(r'show interface Ethernet[0-9/]+', command):
        return port_errors__nxos_details(text)
    return None


def port_errors__finalize(result):
    if result.get('profile') == 'cisco_xe' and any(
            'rx_octets' in row and any(row.get(field) is None for field in ('rx_octets', 'tx_octets', 'rx_errors', 'tx_errors'))
            for row in result['records']):
        result['coverage']['complete'] = False
        if 'interface_sample_incomplete' not in result['warnings']:
            result['warnings'].append('interface_sample_incomplete')
    return result


def port_errors__read(auth, interface, query_read):
    tables = _tables()
    profile = auth.ssh_platform
    query, parameters, filters = port_errors__request(profile, interface)

    def fetch(name, params=None):
        if name not in auth.enabled_queries:
            return tables.parse(profile, 'interface_errors', name, '', status='permission_denied')
        return query_read(auth, profile, name, 'interface_errors', params)

    primary, fallback_query, fallback_parameters = query, 'interfaces_details', {}
    bounded = {}
    if profile == 'cisco_nxos' and interface is not None:
        scope = port_errors__nxos_detail_scope(interface, auth.enabled_queries, auth.read_inventory)
        if scope is not None:
            primary, parameters = 'interface_details', scope
    if profile == 'cisco_xe' and interface is not None:
        bounded = port_errors__bounded_queries(profile, interface, auth.enabled_queries, auth.read_inventory)
        if bounded:
            if 'interface_details' in bounded:
                primary, parameters = 'interface_details', bounded['interface_details']
                fallback_query, fallback_parameters = 'interface_errors', bounded.get('interface_errors', {})
            else:
                primary, parameters = 'interface_errors', bounded['interface_errors']
                fallback_query = 'interface_details'
    if profile == 'cisco_ios' and interface is not None:
        # router ports (IOS only, verified on IOSvL2): an enrolled port with a slot query enabled is read only with its per-port
        # queries (`show interfaces <if> counters errors`, then `show interfaces <if>`), exactly the set the proxy
        # authorizes for it (proxy.py, bounded_queries); a missing one is skipped, never replaced by a whole-switch read.
        # Without any usable per-port query the whole tables stay the source.
        bounded = port_errors__bounded_queries(profile, interface, auth.enabled_queries, auth.read_inventory)
        if bounded:
            primary, parameters = 'interface_errors', bounded.get('interface_errors', {})
            fallback_query, fallback_parameters = 'interface_details', bounded.get('interface_details', {})
    if bounded and primary not in bounded:
        result = tables.parse(profile, 'interface_errors', primary, '', status='permission_denied')
    else:
        result = fetch(primary, parameters)
    if bounded and fallback_query not in bounded and result['status'] in ('unsupported', 'permission_denied', 'empty'):
        result['warnings'].append('one_port_details_query_not_enabled')
        result['hint'] = ('interface_details is not enabled for this port; the whole-switch `show interfaces` '
                          'is not read for a one-port request, so the counters are incomplete')
    elif profile in ('cisco_ios', 'cisco_xe') and result['status'] in ('unsupported', 'permission_denied', 'empty'):
        fallback = fetch(fallback_query, fallback_parameters)
        if fallback['status'] in ('ok', 'empty', 'unparsed'):
            fallback['sources'] = result['sources'] + fallback['sources']
            fallback['warnings'].append('counters_unavailable_used_interfaces_details'
                                        if fallback_query != 'interface_errors' else 'details_unavailable_used_interface_errors')
            result = fallback
        else:
            result = counter_join.merge([result, fallback], COUNTERS + TRAFFIC_FIELDS)
    if profile == 'cisco_xe' and bounded and any(row['port'] != filters['port'] for row in result['records']):
        result.update(status='unparsed', ok=False)
        result['coverage']['complete'] = False
        result['warnings'].append('answer_for_another_interface')
    result['records'] = [row for row in result['records'] if all(row.get(k) == v for k, v in filters.items())]
    return finalize(result)


def port_errors__nxos_detail_scope(interface, enabled_queries, inventory):
    if 'interface_details' not in enabled_queries:
        return None
    kind = READ_QUERIES['cisco_nxos']['interface_errors'].slots['interface'].kind
    port = _validate_slot(normalize_port(interface)['name'], kind)
    listed = inventory.get('interfaces', ())
    if '.' not in port and port in listed:
        return {'interface': port}
    return None


def port_errors__bounded_queries(profile, interface, enabled_queries, inventory):
    """IOS/IOS XE per-port slot queries usable for an enrolled interface, with their parameters."""
    listed = set((inventory or {}).get('interfaces', ()))
    found = {}
    for name in ('interface_errors', 'interface_details'):
        if name not in enabled_queries:
            continue
        try:
            value = _validate_slot(interface, READ_QUERIES[profile][name].slots['interface'].kind)
        except (ValueError, TypeError):
            continue
        kind = READ_QUERIES[profile][name].slots['interface'].kind
        enrolled = [item for item in (interface, value) if enrolled_interface(item, kind, listed)]
        if enrolled:
            found[name] = {'interface': enrolled[0]}
    return found


def port_errors__read_cost(profile, interface, enabled_queries):
    """Whether a refused counter query is replaced by a second read."""
    return profile in ('cisco_ios', 'cisco_xe')


def port_errors__output_state(profile, query, text, state, rc):
    # IOS hides commands behind syntax errors too. For this optional switch
    # counter table report unsupported; the fallback is separately authorized.
    if (profile in ('cisco_ios', 'cisco_xe') and query in ('interfaces_counters_errors', 'interface_errors')
            and state == 'permission_denied' and rc in (0, None)):
        if output_status(text) == 'unsupported':
            return 'unsupported'
    return state


def port_errors__decode_baseline(clearing, rows):
    """Whether the clearing times of a baseline belong to its ports and have a form that IOS prints."""
    return all(port in rows and port_errors___ios_clearing_value(value) for port, value in clearing.items())


def port_errors___nxos_flap_in_interval(age, interval):
    """One observed flap is possible evidence; NX-OS supplies no cumulative flap count."""
    if interval is None or interval <= 0 or age is None:
        return None
    if age.lower() == 'never':
        return False
    from .ios_ports import _seconds
    weeks = re.fullmatch(r'([0-9]{1,6})week\(s\)[ \t]+([0-9]{1,6})day\(s\)', age)
    if weeks:  # NX-OS ages over a week, e.g. `1week(s) 0day(s)`, have a resolution of one day
        seconds, resolution = (int(weeks[1]) * 7 + int(weeks[2])) * 86400, 86400
    else:
        seconds = _seconds(age)
        if seconds is None:
            return None
        resolution = 1 if ':' in age else 3600 if age.endswith('h') else 86400 if age.endswith('d') else 604800
    if seconds >= interval:
        return False
    return True if seconds + resolution <= interval else None


def port_errors__shape(profile):
    return profile in ('cisco_nxos', 'cisco_xe')


def port_errors__shape__skipped(profile, complete):
    """An incomplete IOS XE sample gives no interval traffic."""
    return profile == 'cisco_xe' and not complete


port_vlan___CISCO_CAMPUS = frozenset({'cisco_ios', 'cisco_xe', 'cisco_nxos'})


def port_vlan___campus():
    return port_vlan___CISCO_CAMPUS


port_vlan__IOS_VOICE_PROFILES = frozenset({'cisco_ios', 'cisco_xe'})
port_vlan__SWITCHPORT = 'interface_switchport'


def port_vlan___bindings():
    return dict.fromkeys(port_vlan___campus(), 'interfaces_trunk')


def port_vlan___status_joins():
    return dict.fromkeys(port_vlan___CISCO_CAMPUS, ('interfaces', 'port_vlan'))


def port_vlan__trunks__handle(section, cell):
    """NX-OS prints its VTP notice in the cell of the first forwarding list."""
    return section == 'other' and cell == 'Feature VTP is not enabled'


def port_vlan__parse(profile, query, text):
    if profile in port_vlan__IOS_VOICE_PROFILES and query == port_vlan__SWITCHPORT:
        return port_vlan__access_switchport(text)
    if profile in port_vlan___campus():
        return campus_interfaces(text) if query == 'interfaces' else trunks(text)
    return None


def port_vlan__access_switchport(text):
    tables = _tables()
    names = ('Name', 'Switchport', 'Operational Mode', 'Access Mode VLAN', 'Voice VLAN')
    fields = {name: re.findall(rf'^[ \t]*{name}:[ \t]*(.*)$', text, re.M) for name in names}
    if all(len(values) == 1 for values in fields.values()):
        name, switchport, mode, access, voice = (fields[key][0].strip() for key in names)
        access_id = port_vlan___switchport_vlan_id(access)
        voice_id = port_vlan___switchport_vlan_id(voice)
        if (switchport == 'Enabled' and mode in ('static access', 'down') and access_id is not None
                and (voice == 'none' or voice_id is not None)):
            try:
                return [row(tables.port(name), 'access', access=access_id, tagged=[] if voice_id is None else [voice_id])], []
            except ValueError:
                pass
    return [], [{'line': 1, 'text': 'Access switchport or voice VLAN not verified'}]


def port_vlan___switchport_vlan_id(value):
    tables = _tables()
    match = re.fullmatch(r'(\d+)(?:\s+\([^)]*\))?', value)
    return tables.vlan(match[1]) if match else None


def port_vlan__read(auth, read_query, interface=None, *, result):
    """Verify the voice VLAN of the selected access port in the joined result."""
    tables = _tables()
    if auth.ssh_platform in port_vlan__IOS_VOICE_PROFILES and interface is not None:
        for item in result['records']:
            if item['port'] == tables.port(interface) and item['mode'] == 'access':
                port_vlan___join_access_voice(auth, read_query, result, item, interface)


def port_vlan___join_access_voice(auth, read_query, result, item, interface):
    # The status table alone cannot establish which VLANs the port tags.
    item['tagged_vlans'] = None
    if port_vlan__SWITCHPORT in auth.enabled_queries:
        try:
            detail = read_query(port_vlan__SWITCHPORT, 'port_vlan', {'interface': interface})
        except ValueError:
            # The table may list ports which the scoped catalogue query cannot address.
            pass
        else:
            result['sources'].extend(detail['sources'])
            rows = detail['records']
            coverage = detail['coverage']
            if (detail['status'] == 'ok' and not detail['unparsed'] and not coverage.get('warnings')
                    and coverage['missing_fields'] == ['oper_status'] and len(rows) == 1
                    and rows[0]['port'] == item['port'] and rows[0]['access_vlan'] == item['access_vlan']):
                item['tagged_vlans'] = rows[0]['tagged_vlans']
                return
    result['warnings'].append('port_vlan_voice_unverified')


def port_vlan__join_vlans(auth, result, read_query):
    """IOS show vlan brief omits trunks; unavailable membership stays unknown."""
    if auth.ssh_platform not in ('cisco_ios', 'cisco_xe') or not result['records']:
        return result
    if 'interfaces_trunk' not in auth.enabled_queries:
        result['warnings'].append('trunk_vlan_join_not_enabled')
        result['coverage']['complete'] = False
        return result
    trunks_result = read_query('interfaces_trunk', 'port_vlan')
    complete = (trunks_result['status'] in ('ok', 'empty') and not trunks_result['unparsed']
                and 'refusal_like_line_in_data' not in trunks_result['warnings']
                and all(item['tagged_vlans'] is not None for item in trunks_result['records']))
    for item in result['records']:
        members = set(item['ports'] or [])
        for trunk in trunks_result['records']:
            if membership(trunk, item['vlan_id'])['carries_vlan']:
                members.add(trunk['port'])
        item['ports'] = sorted(members) if members or complete else None
    combine(result, trunks_result)
    if not complete:
        result['coverage']['complete'] = False
    if complete:
        result['coverage']['missing_fields'] = [field for field in result['coverage']['missing_fields']
                                                 if field != 'ports' or all(item['ports'] is None for item in result['records'])]
        result['coverage']['complete'] = (result['status'] in ('ok', 'empty') and not result['unparsed']
                                          and not result['coverage']['missing_fields'] and not result['coverage'].get('warnings'))
        if not result['coverage']['missing_fields']:
            result['warnings'] = [w for w in result['warnings'] if w != 'fields_absent_in_catalogue_output']
    return result


switch_dhcp___SNOOPING_BINDING_HEADER = re.compile(r"MacAddress\s+IpAddress\s+Lease(?:\(Sec\)|Sec)\s+Type\s+(?:BD|VLAN)\s+Interface", re.I)
switch_dhcp___SNOOPING_BINDING_TOTAL = re.compile(r"Total (?:number of )?(?:(?:DHCP snooping )?bindings|entries):\s*(\d+)", re.I)


def switch_dhcp__nxos_bindings(text, normalize_port):
    return switch_dhcp___snooping_bindings(text, normalize_port, require_total=False, platform="NX-OS")


def switch_dhcp__ios_snooping_bindings(text, normalize_port):
    return switch_dhcp___snooping_bindings(text, normalize_port, require_total=True, platform="IOS")


def switch_dhcp___snooping_bindings(text, normalize_port, *, require_total, platform):
    rows, unknown = [], []
    header = None
    total = None
    for number, raw in enumerate(text.splitlines(), 1):
        line = raw.strip()
        if not line or re.fullmatch(r"[- ]+", line):
            continue
        if switch_dhcp___SNOOPING_BINDING_HEADER.fullmatch(line):
            header = number
            continue
        count = switch_dhcp___SNOOPING_BINDING_TOTAL.fullmatch(line)
        if count:
            if require_total and total is not None:
                unknown.append({"line": number, "text": raw})
            total = int(count[1])
            continue
        try:
            mac, ip, lease, kind, vlan, interface = line.split()
            static = kind.lower() == "static"
            infinite = static and lease.lower() == "infinite"
            if header is None or not ((lease.isdecimal() or infinite) and vlan.isdecimal() and 1 <= int(vlan) <= 4094):
                raise ValueError
            row = {"mac": normalize_mac(mac), "ip": str(ipaddress.IPv4Address(ip)), "type": kind,
                   "vlan_id": int(vlan), "lease_seconds": None if infinite else int(lease),
                   "interface": normalize_port(interface)}
            if static:
                row["static"] = True
            rows.append(row)
        except ValueError:
            unknown.append({"line": number, "text": raw})
    if header is None or require_total and total is None or total is not None and total != len(rows):
        unknown.append({"line": 1, "text": f"{platform} binding header or row total could not be verified"})
    return rows, unknown


def switch_dhcp__nxos_snooping(text):
    patterns = {
        "enabled": r"^Switch DHCP snooping is (enabled|disabled)$",
        "configured_vlans": r"^DHCP snooping is configured on the following VLANs:\n([0-9,-]+|none)$",
        "operational_vlans": r"^DHCP snooping is operational on the following VLANs:\n([0-9,-]+|none)$",
        "option_82": r"^Insertion of Option 82 is (enabled|disabled)$",
        "verify_mac": r"^Verification of MAC address is (enabled|disabled)$",
    }
    clean = "\n".join(line.strip() for line in text.splitlines())
    fields = {}
    for name, pattern in patterns.items():
        match = re.search(pattern, clean, re.M)
        if match:
            value = match[1]
            fields[name] = value == "enabled" if name in {"enabled", "option_82", "verify_mac"} else value
    header = re.search(r"(?m)^Interface\s+Trusted$", clean)
    trusted = []
    if header:
        for line in clean[header.end():].splitlines():
            if not line or re.fullmatch(r"[- ]+", line):
                continue
            match = re.fullmatch(r"(\S+)\s+(Yes|No)", line)
            if not match:
                return fields | {"trusted_interfaces": trusted}, False
            if match[2] == "Yes":
                trusted.append(match[1])
    return fields | {"trusted_interfaces": trusted}, bool(header and len(fields) == len(patterns))


def switch_dhcp__nxos_relay(text):
    enabled = re.search(r"(?m)^DHCP relay service is (enabled|disabled)\s*$", text)
    header = re.search(r"(?m)^[ \t]*Interface[ \t]+Relay Address[ \t]+VRF Name[ \t]*$", text)
    fields = {"enabled": enabled[1] == "enabled" if enabled else None, "helpers": []}
    if not enabled or not header:
        return fields, False
    for raw in text[header.end():].splitlines():
        line = raw.strip()
        if not line or re.fullmatch(r"[- ]+", line):
            continue
        match = re.fullmatch(rf"(\S+)\s+({_IPV4})(?:\s+(\S+))?", line)
        if not match or not _ipv4(match[2]):
            return fields, False
        fields["helpers"].append({"interface": match[1], "address": match[2], "vrf": match[3]})
    return fields, True


switch_dhcp___NXOS_DHCP_MESSAGES = {"Discover", "Offer", "Request", "Ack", "Release", "Decline", "Inform", "Nack"}
switch_dhcp___NXOS_DHCP_SECTIONS = {"DHCP L2 Forwarding:", "DHCP L3 FWD:", "Non DHCP:", "DROP:"}
switch_dhcp___NXOS_DHCP_TOTALS = {"Total Packets Received", "Total Packets Forwarded", "Total Packets Dropped"}
switch_dhcp___NXOS_SNOOPING_DROPS = {"Received on untrusted port", "Source mac validation failed",
                                     "Binding entry validation Failed", "Packet Malformed"}
switch_dhcp___NXOS_RELAY_DROPS = {"DHCP Relay not enabled", "Interface error", "Tx failure towards server",
                                  "Tx failure towards client", "Packet Malformed", "Relay Trusted port not configured"}


def switch_dhcp__nxos_dhcp_counters(text, *, relay):
    messages, sections = {}, {}
    section = None
    complete = True
    matrix = False
    for raw in text.splitlines():
        line = raw.strip()
        if not line or re.fullmatch(r"-+", line) or line in {
            "receives DHCP request packet with destination ip as broadcast",
            "address. If request is unicast it will be HW switched",
        } or line.startswith("*  -  These counters will show correct value"):
            continue
        if re.fullmatch(r"Message Type\s+Rx\s+Tx\s+Drops", line):
            matrix = True
            continue
        if line in switch_dhcp___NXOS_DHCP_SECTIONS and line not in sections:
            section = line
            sections[section] = {}
            continue
        message = re.fullmatch(r"([A-Za-z]+)(?:\(\*?\))?\s+(\d+)\s+(\d+)\s+(\d+)", line)
        if section is None and matrix and message and message[1] not in messages and (
            message[1] in switch_dhcp___NXOS_DHCP_MESSAGES or message[1] == "Total"
        ):
            messages[message[1]] = dict(zip(("received", "forwarded", "dropped"), map(int, message.groups()[1:])))
            continue
        label, separator, count = line.partition(":")
        label, count = label.rstrip(), count.strip()
        if (section is not None and separator and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9 /()-]*", label)
                and re.fullmatch(r"[0-9]{1,20}", count) and label not in sections[section]):
            sections[section][label] = int(count)
        else:
            complete = False
    total = messages.pop("Total", None)
    complete = (
        complete and set(messages) == switch_dhcp___NXOS_DHCP_MESSAGES and total is not None
        and all(sum(row[key] for row in messages.values()) == value for key, value in total.items())
        and switch_dhcp___NXOS_DHCP_TOTALS <= sections.get("DHCP L3 FWD:" if relay else "DHCP L2 Forwarding:", {}).keys()
        and switch_dhcp___NXOS_DHCP_TOTALS <= sections.get("Non DHCP:", {}).keys()
        and (switch_dhcp___NXOS_RELAY_DROPS if relay else switch_dhcp___NXOS_SNOOPING_DROPS) <= sections.get("DROP:", {}).keys()
    )
    return {"messages": messages, "total": total, "forwarding": sections.get("DHCP L3 FWD:" if relay else "DHCP L2 Forwarding:", {}),
            "non_dhcp": sections.get("Non DHCP:", {}), "drop_reasons": sections.get("DROP:", {})}, complete


switch_dhcp___NXOS_DAI_REQUIRED = {
    "ARP Req Forwarded", "ARP Res Forwarded", "ARP Req Dropped", "ARP Res Dropped", "DHCP Drops", "DHCP Permits",
    "SMAC Fails-ARP Req", "SMAC Fails-ARP Res", "DMAC Fails-ARP Res", "IP Fails-ARP Req", "IP Fails-ARP Res",
}


def switch_dhcp__nxos_dai(text, vlan_id):
    rows = {}
    counters = None
    complete = True
    for raw in text.splitlines():
        line = raw.strip()
        if not line or re.fullmatch(r"-+", line):
            continue
        header = re.fullmatch(r"Vlan\s*:\s*(\d+)", line)
        if header:
            vlan = int(header[1])
            if not 1 <= vlan <= 4094 or vlan in rows or vlan_id is not None and vlan != int(vlan_id):
                complete = False
                counters = None
            else:
                counters = rows[vlan] = {}
            continue
        label, separator, count = line.partition("=")
        label, count = label.rstrip(), count.strip()
        if (counters is not None and separator and re.fullmatch(r"[A-Za-z][A-Za-z -]*", label)
                and re.fullmatch(r"[0-9]{1,20}", count) and label not in counters):
            counters[label] = int(count)
        else:
            complete = False
    result = [{"vlan_id": vlan, "counters": counters} for vlan, counters in rows.items()]
    return result, complete and bool(rows) and all(switch_dhcp___NXOS_DAI_REQUIRED <= row.keys() for row in rows.values())
