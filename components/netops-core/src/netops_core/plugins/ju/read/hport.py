"""Junos interface, identity, counter, optics and DHCP rules."""
from __future__ import annotations

import ipaddress
import re
from typing import Any

from netops_core.read.normalization import IdentityError, _one, _optional

QUERIES = {'juniper_junos': 'interfaces', 'juniper_junos_els': 'interfaces'}

JUNOS_FAMILIES = r'inet6?|iso|mpls|eth-switch|tnp|multiservice|vpls|ccc|bridge|aenet'
JUNOS_ADDRESS = re.compile(r'([0-9a-fA-Fx:.]+(?:/\d+)?)?(?:\s*-->\s*\S+)?')


def ip_interfaces_junos(table, text, *, scan, address, name, record, JUNOS_NAME):
    """Junos `show interfaces terse`: the `inet` addresses of each logical interface, continuation lines included."""

    state = {'row': None, 'family': None}
    family = 'inet6' if table == 'ip_interface_v6' else 'inet'

    def addresses(cell):
        if not cell:
            return []
        m = JUNOS_ADDRESS.fullmatch(cell)
        if not m:
            raise ValueError('not an address')
        if state['family'] != family or not m[1]:
            return []
        if family == 'inet':
            return [address(state['row'], m[1])]
        interface = ipaddress.IPv6Interface(m[1])
        return [record(table, **state['row'], ip=str(interface.ip), address_family='ipv6',
                         prefix_length=interface.network.prefixlen if '/' in m[1] else None)]

    def handle(raw, value):
        if re.match(r'Interface\s+Admin\s+Link\s+Proto\s+Local\s+Remote', value):
            return []
        if raw[:1].isspace():
            if state['row'] is None:
                return None
            m = re.fullmatch(r'(' + JUNOS_FAMILIES + r')(?:\s+(.*))?', value)
            if m:
                state['family'] = m[1]
                return addresses(m[2])
            return addresses(value)
        m = re.fullmatch(r'(' + JUNOS_NAME + r')\s+(up|down)\s+(up|down)(?:\s+(' + JUNOS_FAMILIES + r')(?:\s+(.*))?)?', value)
        if not m:
            return None
        state.update(row={'interface': name(m[1]), 'admin_status': m[2], 'oper_status': m[3]}, family=m[4])
        return addresses(m[5])
    return scan(text, handle)


PARSERS = {'juniper_junos': ip_interfaces_junos, 'juniper_junos_els': ip_interfaces_junos}


def junos_ospfv3(table, text, *, record, name):
    """Pair each router ID with its IPv6 Neighbor-address continuation."""

    pending = None
    rows, unknown = [], []
    for number, raw in enumerate(text.splitlines(), 1):
        value = raw.strip()
        if not value or re.fullmatch(r'ID\s+Interface\s+State\s+Pri\s+Dead', value):
            continue
        evidence = {'line': number, 'text': raw}
        row = re.fullmatch(
            r'(\d+\.\d+\.\d+\.\d+)\s+(\S+)\s+(Down|Attempt|Init|2Way|ExStart|Exchange|Loading|Full)\s+\d+\s+\d+',
            value,
        )
        if row:
            if pending:
                unknown.append(pending[1])
            pending = (row, evidence)
            continue
        address = re.fullmatch(r'Neighbor-address\s+([a-fA-F0-9:.]+)', value)
        if address and pending:
            peer, previous = pending
            try:
                rows.append(record(table, neighbor_id=str(ipaddress.IPv4Address(peer[1])),
                                     address=str(ipaddress.IPv6Address(address[1])), interface=name(peer[2]),
                                     state=peer[3].lower()) | {'address_family': 'ipv6'})
            except ValueError:
                unknown.extend((previous, evidence))
            pending = None
            continue
        unknown.append(evidence)
    if pending:
        unknown.append(pending[1])
    return rows, unknown


def _junos_first_member(output: str) -> str:
    """Virtual chassis / dual RE print one block per member; use the first (fpc0/re0)."""
    parts = re.split(r"(?mi)^(?:fpc|re)[0-9]+:[ \t]*\r?$", output)
    return next((part for part in parts[1:] if part.strip()), output) if len(parts) > 1 else output


def parse_identity(profile, record, output, warnings):
    if profile.startswith("juniper_junos"):
        member = _junos_first_member(output)
        record.update(
            hostname=_optional(member, r"^Hostname:[ \t]*(\S+)", "hostname", warnings),
            model=_optional(member, r"^Model:[ \t]*(\S+)", "model", warnings),
            os_version=_one(member, r"^Junos:[ \t]*(\S+)"),
        )
        if not record["os_version"]:
            record["os_version"] = _one(output, r"^JUNOS (?:Software Release|Base OS boot)[ \t]+\[([^\]]+)\]")
        if not record["os_version"]:
            raise IdentityError("identity_os_mismatch")
        return True
    return False


identity_supplements = {
    "juniper_junos": ("hardware", "uptime"),
    "juniper_junos_els": ("hardware", "uptime"),
}
supplement_identity = {
    "hardware": {"serial_number": r"^Chassis[ \t]+(\S+)[ \t]+.+$"},
    "uptime": {"uptime": r"^System booted:.*?\((.+?) ago\)"},
}

_JUNOS_OSPF_ABSENT = re.compile(r"(?i)OSPF instance is not running")
_JUNOS_RO_REFUSAL = re.compile(r"(?mi)^[ \t]*error: permission denied(?::[^\r\n]*)?[ \t]*\r?$")


_BGP_SUMMARY = 'show bgp summary | no-more'


def confirmed_bgp_disabled(output: str, profile: str | None, command: str | None) -> bool:
    """Match an entire qualified BGP summary reply, including its scope."""
    if profile in ('juniper_junos', 'juniper_junos_els') and command == _BGP_SUMMARY:
        lines = [line.strip() for line in output.splitlines() if line.strip()]
        return lines in (['BGP is not running'],
                         ["Warning: License key missing; requires 'BGP' license", 'BGP is not running'])
    return False


_OSPF_NOT_RUNNING = "OSPF instance is not running"
# The whole reply of a table read whose function the configuration does not use, by command (vJunos-switch 26.2R1.7).
_NOT_CONFIGURED = {
    "show lacp interfaces | no-more": "warning: lacp subsystem not running - not needed by configuration.",
    "show ospf neighbor | no-more": _OSPF_NOT_RUNNING,
    "show ospf3 neighbor | no-more": _OSPF_NOT_RUNNING,
}
_STATED_BY = frozenset({*_NOT_CONFIGURED, _BGP_SUMMARY})


def states_not_configured(profile: str | None, command: str | None) -> bool:
    """Whether a whole reply to this command can state that its function is not configured."""
    return profile in ('juniper_junos', 'juniper_junos_els') and command in _STATED_BY


def confirmed_not_configured(output: str, profile: str | None, command: str | None) -> bool:
    """Match an entire reply that states that the function of this very command is not configured."""
    return (profile in ('juniper_junos', 'juniper_junos_els')
            and command in _NOT_CONFIGURED and output.strip() == _NOT_CONFIGURED[command])


def output_status(profile, rc, output):
    if (profile in {'juniper_junos', 'juniper_junos_els'} and rc in (0, None)
            and _JUNOS_OSPF_ABSENT.fullmatch(output.strip())):
        return 'not_applicable'
    return None


def permission_refused(profile, output):
    if profile.startswith("juniper_junos"):
        return _JUNOS_RO_REFUSAL.search(output) is not None
    return False


def payload(platform, query, text, parameters, *, _empty, _NUMBER, _number):
    if platform.startswith("juniper_junos") and query == "interface_optics":
        return {"optics": junos_transceiver(text, (parameters or {}).get("interface", ""),
                                            _empty=_empty, _NUMBER=_NUMBER, _number=_number)}
    return {}


_JUNOS_DOM = {
    'Laser bias current': ('tx_bias_current', 'mA'),
    'Laser output power': ('tx_power', 'dBm'),
    'Module temperature': ('temperature', 'degrees C'),
    'Module voltage': ('voltage', 'V'),
    'Receiver signal average optical power': ('rx_power', 'dBm'),
    'Laser rx power': ('rx_power', 'dBm'),
}


def junos_transceiver(text: str, interface: str, *, _empty, _NUMBER, _number) -> dict[str, Any]:
    """Read module-wide DOM values in the units printed by Junos."""
    if not text.strip():
        return _empty('empty', interface)
    if re.findall(r'(?m)^Physical interface:\s*(\S+)\s*$', text) != [interface]:
        return _empty('unparsed', interface)
    readings = {}
    alarms = []
    for line in text.splitlines():
        label, colon, value = line.strip().partition(':')
        label = label.rstrip()
        if re.fullmatch(r'Lane \d+.*', label):
            break   # lane-specific values are not module-wide values
        if not colon:
            continue
        if label.endswith((' alarm', ' warning')) and value.strip().lower() == 'on':
            alarms.append(label)
        if label not in _JUNOS_DOM:
            continue
        field, unit = _JUNOS_DOM[label]
        measurement = re.search(rf'(?<!\S)({_NUMBER})\s+{re.escape(unit)}(?:\s|$)', value)
        if measurement and (number := _number(measurement[1])) is not None:
            readings[field] = {'value': number, 'unit': 'C' if unit == 'degrees C' else unit}
    missing = sorted({field for field, _ in _JUNOS_DOM.values()} - readings.keys())
    return {'state': 'partial' if missing else 'measured', 'interface': interface,
            'readings': readings, 'missing_fields': missing, 'alarms': alarms}


PROFILES = ('juniper_junos', 'juniper_junos_els')
# `show lacp interfaces` is the only source of the `lag` table: a static aggregate has no row in it.
LACP_ONLY_LAG = frozenset(PROFILES)

# Junos port overview fields are present in every row, None when the device did not state them.
JUNOS_STATUS_FIELDS = ('admin_status', 'oper_status', 'description', 'speed', 'mtu')
# First field of the `Physical interface:` header (Junos Common Output Fields, "Enabled").
JUNOS_ADMIN_STATES = {'Enabled': 'up', 'Disabled': 'down', 'Administratively down': 'down'}


def junos_record(name, *, record):
    return record(name) | dict.fromkeys(JUNOS_STATUS_FIELDS)


def register(profile):
    return 'interface_details' if profile.startswith('juniper_') else None


def request(profile, interface, *, normalize_port, validate):
    query = register(profile)
    filters, parameters = {}, {}
    if interface is not None:
        value = validate(normalize_port(interface)['name'], query)
        filters['port'] = normalize_port(value)['name']
        parameters['interface'] = value
    if not parameters:
        raise ValueError('interface is required for Junos interface_errors; provide an enrolled interface')
    return query, parameters, filters


_JUNOS_ECHO = re.compile(r'(?:[\w.-]+@)?[\w.-]+> (?:show |\.\.\.).*')
_JUNOS_PROMPT = re.compile(r'(?:[\w.-]+@)?[\w.-]+[#>]\s*')


def port_errors_metadata(value):
    return _JUNOS_ECHO.fullmatch(value) or _JUNOS_PROMPT.fullmatch(value)


def port_errors_junos(text, interface=None, *, record, normalize_port, _metadata):
    current = junos_record(interface, record=record) if interface else None
    rows, unknown, direction = ([current] if current else []), [], None
    for number, raw in enumerate(text.splitlines(), 1):
        value = re.sub(r'\x1b\[[0-9;]*[A-Za-z]', '', raw).strip()
        m = re.match(r'Physical interface: (\S+),', value)
        if m:
            if not current or current['port'] != normalize_port(m[1])['name']:
                current = junos_record(m[1], record=record)
                rows.append(current)
            state = re.fullmatch(r'Physical interface: \S+, (Enabled|Disabled|Administratively down), '
                                 r'Physical link is (Up|Down)', value)
            current.update(dict.fromkeys(JUNOS_STATUS_FIELDS))
            if state:
                current.update(admin_status=JUNOS_ADMIN_STATES[state[1]], oper_status=state[2].lower())
            direction = None
            continue
        if not value or _metadata(value):
            continue
        # Descriptions are arbitrary device text, including counter-like strings.
        if value.startswith('Description:'):
            if current is not None and len(raw) - len(raw.lstrip()) == 2:
                current['description'] = value.partition(':')[2].strip() or None
            continue
        if current is not None and value.startswith('Link-level type:'):
            mtu = re.search(r', MTU: (\d+)(?=,|$)', value)
            speed = re.search(r', Speed: ([^,]+)', value)
            current.update(mtu=int(mtu[1]) if mtu else None, speed=speed[1].strip() if speed else None)
            continue
        if current is None:
            unknown.append({'line': number, 'text': raw})
            continue
        m = re.fullmatch(r'Last flapped\s*:\s*(.+)', value)
        if m:
            current['last_flap'] = m[1]
            continue
        if value in ('Input errors:', 'Output errors:'):
            direction = 'in' if value.startswith('Input') else 'out'
            continue
        # Split at the delimiter, then validate each complete item once. Neither
        # an unanchored label search nor repeated, overlapping groups are needed.
        pairs = ([re.fullmatch(r'([A-Za-z0-9 /-]+):\s*(\d+)', item.strip())
                  for item in value.removesuffix(',').split(',')] if direction else [])
        if pairs and all(pairs):
            for pair in pairs:
                label, count = pair.groups()
                field = {'Errors': 'rx_errors' if direction == 'in' else 'tx_errors',
                         'Drops': 'discards_' + direction, 'Carrier transitions': 'carrier_transitions',
                         'CRC errors': 'crc'}.get(label.strip())
                if field:
                    current[field] = int(count)
            continue
        # Extensive output contains unrelated nested sections. Recognize only
        # known labels/structures, and keep unknown lines visible.
        if re.match(r'(?:Enabled,|Link-level type:|Description:|Interface index:|Link flags\s*:|'
                    r'Current address:|Last cleared\s*:|Statistics last cleared:|'
                    r'Traffic statistics:|Input\s+(?:bytes|packets|rate)\s*:|Output\s+(?:bytes|packets|rate)\s*:|'
                    r'Active alarms\s*:|Active defects\s*:|PCS statistics|Ethernet FEC statistics|'
                    r'MAC statistics:|Filter statistics:|Policer:|Logical interface |Flags:|Encapsulation:|'
                    r'Protocol |Addresses,|Destination:|Local:|Input Filters:|Output Filters:|'
                    r'Device flags\s*:|Interface Specific flags:|Interface flags:|CoS queues\s*:|Hold-times\s*:|'
                    r'Dropped traffic statistics due to STP State:|Autonegotiation information:|'
                    r'Negotiation status:|Packet Forwarding Engine configuration:|Destination slot:|'
                    r'CoS information:|Direction\s*:|CoS transmit queue\s+|%\s+bps\s+%\s+usec|'
                    r'Interface transmit statistics:|Local statistics:|Transit statistics:|CAM destination filters:)', value):
            continue
        crc = re.fullmatch(r'CRC/Align errors\s+(\d+)\s+\d+', value)
        if crc:
            current['crc'] = int(crc[1])
            continue
        if re.fullmatch(r'(?:Bit|FIFO|Total) errors\s+\d+(?:\s+\d+)?', value):
            continue  # MAC/PCS counters are not the interface aggregate.
        if re.fullmatch(r'(?:Errored blocks|Total octets|Total packets|Unicast packets|Broadcast packets|'
                        r'Multicast packets|MAC control frames|MAC pause frames|Oversized frames|Jabber frames|'
                        r'Fragment frames|VLAN tagged frames|Code violations|Input packet count|Input packet rejects|'
                        r'Input DA rejects|Input SA rejects|Output packet count|Output packet pad count|'
                        r'Output packet error count)\s+\d+(?:\s+\d+)?', value):
            continue
        if re.fullmatch(r'\d+ [\w-]+\s+\d+\s+\d+\s+\d+\s+\d+\s+\w+\s+\w+', value):
            continue
        unknown.append({'line': number, 'text': raw})
    return rows, unknown


def port_errors_parse(profile, text, command, *, record, normalize_port, _metadata):
    if profile.startswith('juniper_'):
        match = re.match(r'show interfaces (\S+) extensive', command or '')
        return port_errors_junos(text, match[1] if match else None, record=record,
                                 normalize_port=normalize_port, _metadata=_metadata)
    return None


def finalize(result):
    if (result.get('profile') in ('juniper_junos', 'juniper_junos_els') and result['records']
            and any(row['rx_errors'] is None or row['tx_errors'] is None for row in result['records'])):
        result['coverage']['complete'] = False


def shape(profile):
    return profile in PROFILES


port_vlan_BINDINGS = {'juniper_junos_els': 'ethernet_switching_interfaces'}
port_vlan_read = dict.fromkeys(port_vlan_BINDINGS, (None, None))


def port_vlan_junos(text, *, columns, port, vlan, scan, row):
    ports = {}
    starts, current, in_legend = None, None, False

    def handle(raw, value):
        nonlocal starts, current, in_legend
        if value.startswith('Logical Interface flags ('):
            in_legend = True
            return []
        if in_legend:
            if value.endswith(')'):
                in_legend = False
            return []
        if value.startswith('Routing') and 'Tagging' in value:
            starts = columns(raw, 'Logical', 'Vlan', 'TAG', 'MAC', 'STP', 'Logical          Tagging')
            return []
        if value.startswith('Instance') and 'interface' in value:
            return []
        if starts is None:
            return None
        name = raw[starts[0]:starts[1]].strip()
        if name:
            current = row(port(name), tagged=[], status='down' if re.search(r'\bDN\b', raw) else 'up')
            ports[current['port']] = current
        if current is None:
            return None
        tagging = raw.split()[-1]
        if tagging not in ('tagged', 'untagged'):
            return None
        tag = raw[starts[2]:starts[3]].strip()
        if tag:
            number = vlan(tag)
            if number is None:
                return None
            if tagging == 'tagged':
                current['tagged_vlans'].append(number)
            else:
                current['access_vlan'] = number
        current['mode'] = 'trunk' if current['mode'] == 'trunk' or tagging == 'tagged' or current['tagged_vlans'] else 'access'
        if current['mode'] == 'trunk' and current['access_vlan'] is not None:
            current['native_vlan'], current['access_vlan'] = current['access_vlan'], None
        return []

    _, unknown = scan(text, handle)
    for item in ports.values():
        item['tagged_vlans'] = sorted(set(item['tagged_vlans']))
    return list(ports.values()), unknown


def port_vlan_parse(profile, text, *, columns, port, vlan, scan, row):
    if profile == 'juniper_junos_els':
        return port_vlan_junos(text, columns=columns, port=port, vlan=vlan, scan=scan, row=row)
    return None


def junos_dhcp_status(query: str, text: str) -> str | None:
    """Distinguish a Junos DHCP refusal, an empty table and an incomplete listing."""
    from netops_core.disclosure.strict_log import IPV4 as _IPV4
    from .junos_management import _address as _ipv4

    if query not in {"dhcp_server_bindings", "dhcp_relay_bindings",
                     "dhcp_server_statistics", "dhcp_relay_statistics"}:
        return None
    output = text.strip()
    if re.fullmatch(r"error: the (?:dhcp|jdhcp) subsystem is not running", output, re.I):
        return "not_applicable"
    if query.endswith("_statistics"):
        lines = [line.strip() for line in output.splitlines() if line.strip()]
        sections = {}
        current = None
        for line in lines:
            if line == "Offer Delay:" or re.fullmatch(r"(?:Packets|Messages) (?:dropped|received|sent|forwarded):", line):
                if line in sections:
                    return "unparsed"
                current = line
                sections[current] = set()
                continue
            cells = line.rsplit(maxsplit=1)
            if current is None or len(cells) != 2 or not re.fullmatch(r"[0-9]{1,20}", cells[1]):
                return "unparsed"
            label = cells[0].removesuffix(":")
            if not re.fullmatch(r"[A-Za-z][A-Za-z0-9 /()._-]{0,95}", label):
                return "unparsed"
            sections[current].add(label)
        received = sections.get("Messages received:", sections.get("Packets received:", set()))
        sent_section = next((name for name in ("Messages sent:", "Packets sent:", "Packets forwarded:")
                             if name in sections), "")
        sent = sections.get(sent_section, set())
        required_received = {"BOOTREQUEST", "DHCPDECLINE", "DHCPDISCOVER", "DHCPINFORM", "DHCPRELEASE", "DHCPREQUEST"}
        required_sent = {"BOOTREPLY", "DHCPOFFER", "DHCPACK", "DHCPNAK"}
        force_renew = {"DHCPFORCERENEW"}
        lease_responses = {"DHCPLEASEACTIVE", "DHCPLEASEUNASSIGNED", "DHCPLEASEUNKNOWN", "DHCPLEASEQUERYDONE"}
        lease_requests = {"DHCPLEASEQUERY", "DHCPBULKLEASEQUERY"}
        if query == "dhcp_server_statistics":
            required_received |= lease_requests
            required_sent |= force_renew | lease_responses
        else:
            required_received |= lease_responses
        if ("Total" not in sections.get("Packets dropped:", ()) or not required_received <= received
                or not required_sent <= sent):
            return "unparsed"
        if "Offer Delay:" in sections and not {"DELAYED", "INPROGRESS", "TOTAL"} <= sections["Offer Delay:"]:
            return "unparsed"
        if (sent_section != "Packets forwarded:" and "Packets forwarded:" in sections
                and not {"Total", "BOOTREQUEST", "BOOTREPLY"} <= sections["Packets forwarded:"]):
            return "unparsed"
        if query == "dhcp_relay_statistics":
            extended_sent = force_renew | lease_requests
            if "DHCPACTIVELEASEQUERY" in received:
                extended_sent |= lease_responses | {"DHCPACTIVELEASEQUERY"}
            if not extended_sent <= sent:
                # The short EX listing and a clipped extended listing can have the same counters.
                return "needs_count"
    elif query == "dhcp_relay_bindings" and output:
        lines = output.splitlines()
        if not re.fullmatch(r"IP address\s+Session [Ii][Dd]\s+Hardware address\s+Expires\s+State\s+Interface(?:\s+.*)?",
                            lines[0].strip(), re.I):
            return "unparsed"
        for line in lines[1:]:
            if line.strip() and not re.fullmatch(
                rf"[ \t]*{_IPV4}\s+\d+\s+[0-9a-f:]+\s+\d+\s+[A-Z][A-Z_-]+\s+\S+(?:\s+\S+)*[ \t]*",
                line, re.I,
            ):
                return "unparsed"
    elif output:
        blocks = re.split(r"(?mi)(?=^[ \t]*Client IP Address:[ \t]+\S+)", output)
        for block in filter(str.strip, blocks):
            address = re.match(rf"(?i)^[ \t]*Client IP Address:[ \t]+({_IPV4})[ \t]*\r?\n", block)
            state = re.search(r"(?mi)^[ \t]*State:[ \t]+(\w+)(?:\([^\r\n()]+\))?[ \t]*$", block)
            if not address or not _ipv4(address[1]) or not state:
                return "unparsed"
            if state[1].upper() == "BOUND" and not all(
                re.search(rf"(?mi)^[ \t]*{field}:[ \t]+\S", block)
                for field in ("Lease Expires", "Session Id", "Client Pool Name")
            ):
                return "unparsed"
    return None
