"""Dependency-free operational records above the canonical read catalogue.

Only explicitly recognized headings/metadata are skipped. Every other line is
retained with its line number in unparsed, including unsupported output variants.
"""
from __future__ import annotations

import ipaddress
import re
import sys
from functools import cache, partial
from types import SimpleNamespace

from netops_core import registry
from netops_core.api import Family
from netops_core.read import table_cells, tables as _tables
from netops_core.read.table_cells import columns, cut, matches
from netops_core.read.tables import MAC, longest_prefix, vlan

from . import plugin_host
from .query_catalog.table_sources import CANDIDATES
from .normalization import (confirmed_bgp_disabled, confirmed_not_configured, normalize_mac, normalize_port,
                            exos_exit_250, output_status, refusal_hint, response_envelope, source_record)
from .query_catalog import READ_QUERIES
from .read_policy import _validate_slot, read_query_definition
from . import port_vlan
from . import switch_dhcp
from . import route_ipv6 as _route_ipv6

# The Cisco query parsers call the IPv6 layer directly and need its table services.
_route_ipv6._route_parsers()
_catalogue = plugin_host.read_catalogue()
_family = _catalogue.family
_link = _catalogue.link
FIELDS = _tables.fields(port_vlan.FIELDS)
FIELDS['system_support'] = ('system', 'version', 'major', 'base', 'build', 'network_manager', 'problem',
                            'admin_support', 'tested_operations')
# Parser bindings reference catalogue names, never CLI strings or permissions.
BINDINGS = {}
# FortiSwitch tables read through FortiLink beyond switch_managed.TABLES. A request with managed_switch takes the
# explicit branch in request() and never the FortiGate-local BINDINGS['fortinet']. A table is served only when
# MANAGED_BINDINGS names its catalogue query and either QUERY_PARSERS[('fortinet', table, query)] parses it or
# MANAGED_READERS[table](auth, parameters, read) runs its reads; MANAGED_STEP_QUERIES[table] lists the further
# catalogue queries such a reader may run, each authorized by the proxy before the call. Until then the table is
# refused exactly as before.
MANAGED_TABLES = _family.MANAGED_TABLES
MANAGED_BINDINGS = {'lag': _link.CONFIG, 'stp_port': _link.STP,
                    'stp_bridge': _link.STP, 'transceiver': _link.MODULES}
MANAGED_READERS = {
    'lag': lambda auth, parameters, read: plugin_host.plugin_call(
        "table.link.read_lag", "fortinet", dict(auth=auth, parameters=parameters, read=read)),
    'vlan': lambda auth, parameters, read: plugin_host.plugin_call(
        "table.link.unavailable_vlan", "fortinet", dict(auth=auth, parameters=parameters, read=read)),
}
PRIVATE_BINDINGS = {}
PRIVATE_QUERIES = {}
MANAGED_STEP_QUERIES = {'lag': (_link.TRUNK_STATUS,)}
# Reads (rate-limit slots) of a multi-read FortiLink table: MANAGED_COSTS[table](read_inventory) -> int.
MANAGED_COSTS = {}
# Rules of the Extreme and Fortinet plugins; each function gets this module as its table services.
_exos_tables = plugin_host.family_layer('exos', 'read.tables_exos')
_fortinet_tables = plugin_host.family_layer('fortinet', 'read.tables_fortinet')
_ar = registry.layer(Family.ARISTA, 'read.htab')
_ju = registry.layer(Family.JUNIPER, 'read.htab')
EXOS_ROUTING_QUERIES = _exos_tables.EXOS_ROUTING_QUERIES


def exos_routing_query(table, address_family=None):
    return _exos_tables.exos_routing_query(table, address_family, tables=sys.modules[__name__])


PARSERS = {}
TABLE_PARSERS = {}
# Parsers of one (profile, table, query) output and the bindings of a target declared as router
# without switch; both are registered by the table modules (ip_interfaces.py) at the end of this file.
QUERY_PARSERS = {
    ('fortinet', 'stp_port', _link.STP): lambda table, text: plugin_host.plugin_call(
        "table.link.spanning_tree", "fortinet", dict(table=table, text=text)),
    ('fortinet', 'stp_bridge', _link.STP): lambda table, text: plugin_host.plugin_call(
        "table.link.spanning_tree", "fortinet", dict(table=table, text=text)),
    ('fortinet', 'transceiver', _link.MODULES): lambda table, text: plugin_host.plugin_call(
        "table.link.transceivers", "fortinet", dict(table=table, text=text)),
}
ROUTER_BINDINGS = {}
# These registries are populated in place, including by private parsers during import.
S = SimpleNamespace(
    FIELDS=FIELDS, BINDINGS=BINDINGS, PARSERS=PARSERS, TABLE_PARSERS=TABLE_PARSERS,
    QUERY_PARSERS=QUERY_PARSERS, ROUTER_BINDINGS=ROUTER_BINDINGS, PRIVATE_BINDINGS=PRIVATE_BINDINGS,
    PRIVATE_QUERIES=PRIVATE_QUERIES, MANAGED_BINDINGS=MANAGED_BINDINGS, MANAGED_READERS=MANAGED_READERS,
    MANAGED_STEP_QUERIES=MANAGED_STEP_QUERIES, CANDIDATES=CANDIDATES, READ_QUERIES=READ_QUERIES,
    validate_slot=_validate_slot, read_query_definition=read_query_definition,
    normalize_port=normalize_port, normalize_mac=normalize_mac, output_status=output_status,
    response_envelope=response_envelope, source_record=source_record, refusal_hint=refusal_hint,
    confirmed_bgp_disabled=confirmed_bgp_disabled, confirmed_not_configured=confirmed_not_configured,
    exos_exit_250=exos_exit_250,
)


@cache
def _cs():
    return registry.layer(Family.CISCO, "read.tables")


@cache
def services():
    """Bind the host only after all families have registered their parsers."""
    from . import optics, tables_families

    ft = plugin_host.table_services()
    cs = _cs()
    vars(S).update(
        families=(ft.family, tables_families.OtherFamilies()), VR_REFUSAL=tables_families.VR_REFUSAL,
        VRF_REFUSAL=tables_families.VRF_REFUSAL, fortigate_tables=ft.fortigate_tables,
        fortilink_tables=ft.fortilink_tables, fortiswitch_ports=ft.fortiswitch_ports,
        switch_managed=ft.switch_managed, parse_leases=ft.parse_leases,
        **cs.tables__services(), optional_fields=optional_fields, ios_forwarding_scope=cs.tables___ios_forwarding_scope,
        nxos_dom_not_applicable=optics.nxos_dom_not_applicable, fabric_engine_tables=SimpleNamespace(request=partial(
            plugin_host.xt_layer('read.fabric_engine_tables').request, _validate_slot=_validate_slot)),
        switch_dhcp=switch_dhcp, port_errors=_port_errors, port_vlan=port_vlan, linux_tables=_linux_tables,
        ip_interfaces=ip_interfaces, eos_ports=_ar.services(_validate_slot, port), exos_ports=plugin_host.xt_layer('read.exos_ports'),
        ios_ports=_ios_ports,
        route_ipv6=_route_ipv6, cisco_multicast=_cisco_multicast, exos_routing_query=exos_routing_query,
        ios_forwarding_request=cs.tables___ios_forwarding_request)
    return S


def record(table, **values):
    return _tables.record(S, table, **values)


def port(value):
    return _tables.port(S, value)


def literal(value):
    return _tables.literal(S, value)


def request(profile, table, vlan_id=None, mac=None, ip=None, device_types=None, interface=None, managed_switch=None, vr=None,
            vrf=None, address_family=None, *, enabled_queries=None):
    with plugin_host.converting():
        return _tables.request(services(), profile, table, vlan_id, mac, ip, device_types, interface, managed_switch,
                               vr, vrf, address_family, enabled_queries=enabled_queries)


def register_private_table(profile, table, query, *, parser, evidence, fields=None):
    """Activate one private candidate in a build that supplies a parser and its qualification reference."""
    candidate = CANDIDATES[profile][query]
    if not callable(parser) or not isinstance(evidence, str) or not evidence.strip():
        raise ValueError("the table source needs a parser and qualification reference")
    managed = _family.qualifies_profile(profile)
    if table not in FIELDS:
        if not managed or not _family.managed_shape_allowed(table, fields):
            raise ValueError("the table source needs a registered result shape")
        FIELDS[table] = tuple(fields)
    QUERY_PARSERS[profile, table, query] = parser
    if managed:
        MANAGED_BINDINGS[table] = query
    else:
        PRIVATE_QUERIES[profile, query] = candidate
        PRIVATE_BINDINGS.setdefault((profile, table), set()).add(query)


def private_query_definition(profile, name):
    if _family.qualifies_profile(profile):
        return CANDIDATES[profile].get(name) if _family.managed_candidate_qualified(S, profile, name) else None
    return PRIVATE_QUERIES.get((profile, name))


def managed_sources(table, serial, inventory):
    """The allowed inputs of the FortiLink reader, bound to the selected serial."""
    with plugin_host.converting():
        return _family.managed_sources(services(), table, serial, inventory)


def managed_served(table):
    return _family.managed_served(S, table)


def managed_request(table, managed_switch, vlan_id=None, mac=None, ip=None, interface=None):
    with plugin_host.converting():
        return _family.managed_request(S, table, managed_switch, vlan_id, mac, ip, interface)


def parse(profile, table, query, text, *, rc=0, status=None, filters=None, command=None, refused=False, identity=None):
    with plugin_host.converting():
        return _tables.parse(services(), profile, table, query, text, rc=rc, status=status, filters=filters,
                             command=command, refused=refused, identity=identity)


def lines(text, parse_line, headings=()):
    rows, unknown = [], []
    for number, raw in enumerate(text.splitlines(), 1):
        value = raw.strip()
        if not value or re.fullmatch(r'[-=+ ]+', value) or any(re.fullmatch(h, value, re.I) for h in headings):
            continue
        try:
            parsed = parse_line(value)
        except (ValueError, IndexError):
            parsed = None
        if parsed is None:
            unknown.append({'line': number, 'text': raw})
        else:
            rows.extend(parsed if isinstance(parsed, list) else [parsed])
    return rows, unknown


def neighbor_line(value, style):
    parts = value.split()
    mac_match = re.search(MAC, value)
    addresses = []
    for item in parts:
        try:
            addresses.append(str(ipaddress.ip_address(item)))
        except ValueError:
            pass
    if not addresses:
        return None
    address = addresses[0]
    if style == _ju.STYLE:
        interface = _ju.neighbor_line(parts, address)
    elif (exos_interface := _exos_tables.neighbor_interface(style, parts)) is not None:
        interface = exos_interface
    elif style == _ar.STYLE and mac_match:
        interface = _ar.neighbor_line(value, parts, mac_match, interface_cell)
    else:
        interface = parts[-1]
    cs = _cs()
    incomplete = cs.incomplete_neighbor(style, parts, address)
    # Incomplete ARP/ND is a useful record, never a made-up MAC.
    if not mac_match and not incomplete and not re.search(r'\b(?:Incomplete|INCOMPLETE|FAILED)\b', value):
        return None
    if interface == 'Incomplete':
        interface = None
    elif interface:
        try:
            interface = port(interface)
        except ValueError:
            if not re.fullmatch(r'[A-Za-z0-9_.:-]{1,64}', interface):
                return None
    row = record('neighbor_l3', ip=address, mac=normalize_mac(mac_match[0]) if mac_match else None,
                 interface=interface, vlan_id=vlan(interface or ''))
    cs.mark_incomplete(row, incomplete)
    return row


CAPABILITY_CODES = (('O', 'other'), ('P', 'repeater'), ('B', 'bridge'), ('W', 'wlan ap'), ('R', 'router'),
                    ('T', 'telephone'), ('C', 'docsis'), ('S', 'station'))
_CAPABILITY_WORDS = {'other': 'O', 'repeater': 'P', 'bridge': 'B', 'switch': 'B', 'wlan ap': 'W', 'wlan access point': 'W',
                     'access point': 'W', 'router': 'R', 'telephone': 'T', 'phone': 'T', 'docsis cable device': 'C',
                     'docsis': 'C', 'cable device': 'C', 'station only': 'S', 'station': 'S'}


def capabilities(value):
    """IEEE 802.1AB capability set as one canonical string ("B,W"); None when nothing was advertised.

    Accepts the letter form (Cisco "B,T") and the word form (EXOS "Bridge, WLAN AP").
    """
    text = (value or '').strip().strip('"')
    letters = re.fullmatch(r'[A-Za-z](?:\s*,\s*[A-Za-z]|\s+[A-Za-z])*', text)
    items = [item.lower() for item in (re.split(r'[,\s]+', text) if letters else (part.strip() for part in text.split(','))) if item]
    if not items:
        return None
    found = set()
    for item in items:
        code = item.upper() if len(item) == 1 and item.upper() in dict(CAPABILITY_CODES) else _CAPABILITY_WORDS.get(item, 'O')
        found.add(code)
    return ','.join(code for code, _ in CAPABILITY_CODES if code in found)


EXOS_HEADINGS = _exos_tables.EXOS_HEADINGS


def exos(table, text):
    return _exos_tables.exos(table, text, tables=sys.modules[__name__])


BINDINGS['exos'] = {'interface': 'ports', 'vlan': 'vlan_summary', 'mac_entry': 'mac_table',
                            'neighbor_l3': 'arp_table', 'neighbor_l3_v6': 'ipv6_neighbors',
                            'lldp_neighbor': 'lldp_neighbors_detail', 'route': 'route_table', 'route_all': 'route_table', 'route_v6': 'ipv6_route_table',
                            'aggregate': 'lacp', 'lag': 'lag_summary'}
PARSERS['exos'] = exos


# --- shared scanning helpers for the table-shaped OS outputs ---------------------------------

SYSTEM_PORTS = _cs().tables__SYSTEM_PORTS
# Fields a table may legitimately leave empty without the output being incomplete.
OPTIONAL_FIELDS = {'mac_entry': {'vlan_name'}, 'neighbor_l3': {'vrf', 'type'}, 'ospf_neighbor': {'role', 'vrf'}, 'bgp_peer': {'prefixes', 'vrf'},
                   'port_vlan': {'access_vlan', 'native_vlan'},
                   'lldp_neighbor': {'neighbor_port_subtype'},
                   'lag': {'protocol'}, 'stp_port': {'cost'},
                   'route': {'next_hop', 'interface', 'vrf', *_tables.ROUTE_ATTRIBUTES},
                   'interface': {'description', 'speed', 'admin_status', 'mac', 'mtu'}, 'ip_interface': {'vlan_id', 'vrf', 'mac', 'gateway'}}


# Only catalogue fields unavailable on this profile; other platforms keep their coverage.
PROFILE_OPTIONAL_FIELDS = {'fortinet': {'ip_interface_v6': {'admin_status', 'oper_status'}},
                           'fortiadc': {'neighbor_l3': {'vlan_id'}},
                           'linux': {'interface': {'vlan_id', 'trunk'},
                                    'ip_interface': {'admin_status'},
                                    'neighbor_l3': {'vlan_id'},
                                    'system_support': {'system', 'version', 'major', 'base', 'build',
                                                       'network_manager', 'problem'}}}


def optional_fields(profile, table):
    return table_cells.optional_fields(OPTIONAL_FIELDS, PROFILE_OPTIONAL_FIELDS, profile, table)


def scan(text, handle, *, record_lines=None):
    """Scan lines with handle(raw, value), optionally collecting each returned record's line number.

    The handler returns a record or list of records, [] for a recognized line, or None for an unknown line.
    """
    rows, unknown = [], []
    for number, raw in enumerate(text.splitlines(), 1):
        value = raw.strip()
        if not value or re.fullmatch(r'[-=+ ]+', value):
            continue
        try:
            parsed = handle(raw, value)
        except (ValueError, IndexError, KeyError):
            parsed = None
        if parsed is None:
            unknown.append({'line': number, 'text': raw})
        else:
            records = parsed if isinstance(parsed, list) else [parsed]
            rows.extend(records)
            if record_lines is not None:
                record_lines.extend([number] * len(records))
    return rows, unknown


def port_list(text):
    return table_cells.port_list(text, port, SYSTEM_PORTS)


STATUS_UP = {'connected', 'monitoring'}
STATUS_DOWN = {'notconnect', 'notconnec', 'disabled', 'err-disabled', 'errdisabled', 'inactive', 'sfpabsent', 'xcvrabsen',
               'xcvrabsent', 'noopermem', 'down', 'suspended', 'faulty', 'linkflape', 'sfpinvali', 'xcvrinval', 'channeldo',
               'suspndbyv', 'sfpinvalid', 'noconnect', 'err-disabl'}


def status_table(text):
    """`show interface(s) status` (IOS/XE/NX-OS/EOS): columns are cut where the header prints them."""
    starts = []

    def handle(raw, value):
        if re.match(r'Port\s+Name\s+Status\s+Vlan\s+Duplex\s+Speed', value):
            starts[:] = columns(raw, 'Name', 'Status', 'Vlan', 'Duplex', 'Speed')
            return []
        if not starts:
            return None
        name = raw[:starts[0]].strip()
        state = cut(raw, starts, 1)
        vlan_cell = cut(raw, starts, 2)
        if not name or ' ' in name or not state or ' ' in state and not state.startswith('in '):
            return None
        status = state.lower()
        if status not in STATUS_UP | STATUS_DOWN:
            return None
        description = raw[starts[0]:starts[1]].strip()
        speed = raw[starts[4]:].split()
        trunk = True if vlan_cell == 'trunk' else False if vlan(vlan_cell) or vlan_cell in ('routed', '--') or vlan_cell.startswith('in ') else None
        return record('interface', name=port(name), description=None if description in ('', '--') else description,
                      admin_status='down' if status == 'disabled' else None,
                      oper_status='up' if status in STATUS_UP else 'down',
                      speed=speed[0] if speed else None, vlan_id=vlan(vlan_cell), trunk=trunk)
    return scan(text, handle)


def vlan_sections(text, style):
    """`show vlan [brief]` (IOS/XE/NX-OS/EOS): the VLAN/Name/Status/Ports table plus its continuation lines;
    NX-OS also prints Type, Remote SPAN and Private-VLAN sections, which carry no ports of the main table."""
    state = {'section': None, 'last': None}
    active = r'(?:active|act/unsup|act/lshut|sus/lshut|suspend|shutdown|act/ishut|sus/ishut)'

    def handle(raw, value):
        if re.match(r'VLAN\s+Name\s+Status\s+Ports', value):
            state['section'] = 'vlan'
            return []
        if re.match(r'VLAN\s+Type\s+Vlan-mode', value):
            state['section'] = 'type'
            return []
        if re.match(r'Primary\s+Secondary\s+Type\s+Ports', value):
            state['section'] = 'private'
            return []
        if re.fullmatch(r'Remote SPAN VLANs', value):
            state['section'] = 'remote'
            return []
        section = state['section']
        if section == 'vlan':
            m = re.fullmatch(r'(\d+)\s++(\S(?:.*?\S)?)\s++(' + active + r')(?:\s+(.*))?', value)
            if m:
                result = record('vlan', vlan_id=int(m[1]), name=m[2], ports=port_list(m[4] or ''))
                state['last'] = result
                return result
            if state['last'] is not None and re.fullmatch(r'[A-Za-z][A-Za-z0-9/.,\- ]*', value) and raw.startswith(' '):
                state['last']['ports'].extend(port_list(value))
                return []
        elif section == 'type':
            if re.fullmatch(r'\d+\s+\S+\s+\S+', value):
                return []
        elif section == 'remote':
            if re.fullmatch(r'[\d,\- ]+|-', value):
                return []
        elif section == 'private':
            if re.fullmatch(r'\d+\s+\d+\s+\S+(?:\s+.*)?', value):
                return []
        return None
    return scan(text, handle)


# --- ARP -----------------------------------------------------------------------------------

# Shared and NX-OS flag legend above ARP and ND.
EOS_NEIGHBOR_LEGEND = (r'Flags: .*', r'(?:G|R|CP|PS|RO|CC|#) - .*')


def ipv6_table(text):
    legend = _ar.ipv6_table(EOS_NEIGHBOR_LEGEND) + (_cs().tables__IOS_ND_CACHE_TIMER,)
    first = next((line.strip() for line in text.splitlines() if line.strip() and not matches(line.strip(), legend)), '')
    if first.startswith('IPv6 '):
        return True
    try:
        return ipaddress.ip_address(first.split()[0]).version == 6
    except (ValueError, IndexError):
        return False


def neighbors(text, style):
    """ARP (IPv4) or ND (IPv6) cache: the two queries share the normalized table, the header tells them apart."""
    if ipv6_table(text):
        legend = _ar.neighbors(EOS_NEIGHBOR_LEGEND)
        return scan(text, lambda raw, value: [] if matches(value, (r'IPv6 Address.*', r'IPv6 Adjacency Table.*', _cs().tables__IOS_ND_CACHE_TIMER, r'Address\s+Age\s+MAC Address\s+Pref.*', r'Total number of entries:\s*\d+', r'Flags:.*', r'[*+#]\s*-\s.*') + legend)
                    else neighbor_line(value, style))
    return arp_rows(text, style)


def interface_cell(cell):
    return table_cells.interface_cell(cell, port)


def arp_rows(text, style, *, nxos_bare_header=False):
    legend = _ar.neighbors(EOS_NEIGHBOR_LEGEND)
    cs = _cs()
    vrf = [None]
    arp_fields = cs.tables__arp_rows__handle(style)

    def handle(raw, value):
        m = cs.arp_context(style, value)
        if m:
            vrf[0] = m[1]
            return []
        if cs.bare_arp_header(nxos_bare_header, value):
            return []
        if matches(value, (r'Protocol\s+Address\s+Age.*', r'Address\s+Age.*', r'MAC Address\s+Address\s+Name.*', r'MAC Address\s+Address\s+Interface.*',
                           r'IP ARP Table for context.*', r'Total number of entries:\s*\d+', r'Total entries:\s*\d+', r'Flags:.*',
                           r'[*+#]\s*-\s.*', r'(?:CP|PS|RO|D)\s*-\s.*') + legend):
            return []
        parsed = arp_fields(raw, value)
        if parsed is not None:
            m, fields = parsed
        elif style == _ar.STYLE:
            fields = _ar.arp_rows(value)
        else:
            fields = _ju.arp_rows(value)
        if not fields:
            return None
        address = str(ipaddress.ip_address(fields[0]))
        interface = interface_cell(fields[2])
        known = re.fullmatch(MAC, fields[1])
        return record('neighbor_l3', ip=address, mac=normalize_mac(fields[1]) if known else None, interface=interface, vrf=vrf[0],
                      vlan_id=vlan(interface or ''),
                      type=cs.arp_type(style, m, interface, known))
    return scan(text, handle)


# --- LLDP ---------------------------------------------------------------------------------

def lldp_summary(text, style):
    """EOS / Junos `show lldp neighbors`: fixed columns taken from the header, so names may hold spaces."""
    starts = []

    def handle(raw, value):
        if matches(value, (r'Last table change time.*', r'Number of table (?:inserts|deletes|drops|age-outs)\s*:.*')):
            return []
        if style not in (_ar.STYLE, _ju.STYLE):
            return None
        cells = (_ar if style == _ar.STYLE else _ju).lldp_summary(raw, value, starts)
        if not cells:
            return cells
        local = raw[:starts[0]].strip()
        name, remote_port = cells
        return record('lldp_neighbor', local_port=port(local), neighbor=name or None, neighbor_port=remote_port or None)
    return scan(text, handle)


# --- routing peers, port-channels, spanning tree -------------------------------------------

OSPF_ROLES = {'DR', 'BDR', 'DROTHER', '-'}
# EOS separates the words in `2 WAYS`; the slash/role is a separate optional cell part.
OSPF_STATE_CELL = r'(\S+(?:[ \t]+WAYS)?(?:[ \t]*/[ \t]*\S+)?)'


def ospf_neighbors(text, style, *, eos_details=False):
    """IOS `show ip ospf neighbor` (Neighbor ID, Pri, State, Dead Time, Address, Interface), EOS (Instance and VRF added),
    NX-OS (Up Time instead of Dead Time, VRF in the process line) and Junos (Address first, state without a DR role)."""
    cs = _cs()
    nx_vrf = [None]
    ospf_nxos = cs.tables__ospf_neighbors__handle(nx_vrf, OSPF_STATE_CELL)

    def handle(raw, value):
        if cs.nxos_style(style):
            parsed = ospf_nxos(raw, value)
            if not parsed:
                return parsed
            m, vrf, fields = parsed
        elif style in (_ju.STYLE, _ar.STYLE):
            parsed = (_ju.ospf_neighbors(value) if style == _ju.STYLE
                      else _ar.ospf_neighbors(value, OSPF_STATE_CELL))
            if not parsed:
                return parsed
            m, vrf, fields = parsed
        else:
            parsed = cs.ospf_ios(value, OSPF_STATE_CELL)
            if not parsed:
                return parsed
            m, vrf, fields = parsed
        if not fields:
            return None
        state, _, role = re.sub(r'\s+', '', fields[1]).partition('/')
        state = {'twoway': '2way', '2ways': '2way'}.get(state.lower(), state.lower())
        role = role or None
        if role is not None and role not in OSPF_ROLES:
            return None
        address = ipaddress.ip_address(fields[2])
        row = record('ospf_neighbor', neighbor_id=str(ipaddress.ip_address(fields[0])), address=str(address),
                     interface=port(fields[3]), state=state, role=None if role == '-' else role, vrf=vrf)
        if style == _ju.STYLE:
            return _ju.ospf_details(row)
        if style == _ar.STYLE and eos_details:
            return _ar.ospf_details(row, m)
        return row
    return scan(text, handle)


BGP_STATE_NAMES = {word.lower(): word for word in ('Idle', 'Connect', 'Active', 'OpenSent', 'OpenConfirm', 'Established',
                                                'Idle(admin)', 'Idle(prefixlimit)')}
BGP_STATE_NAMES.update({'estab': 'Established', 'establ': 'Established', 'idle (admin)': 'Idle(admin)',
                        'shut (admin)': 'Idle(admin)', 'shut(admin)': 'Idle(admin)',
                        'idle (pfxct)': 'Idle(prefixlimit)', 'idle(pfxct)': 'Idle(prefixlimit)',
                        'idle (prefixlimit)': 'Idle(prefixlimit)'})
BGP_STATES = set(BGP_STATE_NAMES)


def bgp_peers(text, style):
    """Parse IOS State/PfxRcd and EOS summaries with separate state and prefix counters."""
    cs = _cs()
    vrf = ['default'] if style in (_ar.STYLE, *_fortinet_tables.BGP_STYLES) else [None]
    eos_advertised_column = False
    text = cs.bgp_text(text, style)
    bgp_peak = cs.tables__bgp_peers__handle(style)

    def handle(raw, value):
        nonlocal eos_advertised_column
        m = re.fullmatch(r'BGP summary information for VRF (\S+?)(?:, address family .*)?', value)
        if m:
            vrf[0] = m[1]
            eos_advertised_column = False
            return []
        if style == _ar.STYLE and (advertised := _ar.bgp_header(value)) is not None:
            eos_advertised_column = advertised
            return []
        # FortiOS (80F 8.0.2): `VRF default(0) BGP router identifier ..., local AS number ...`; VRF 0 is default.
        m = re.fullmatch(r'VRF (\S+?)(?:\((\d+)\))? BGP router identifier .*', value) if style in _fortinet_tables.BGP_STYLES else None
        if m:
            vrf[0] = 'default' if m[1] in ('0', 'default') else m[1]
            return []
        if _fortinet_tables.bgp_neighbor_total(style, value):
            return []
        if bgp_peak(raw, value):
            return []
        if matches(value, (r'BGP router identifier .*', r'BGP table version .*', r'BGP (?:attribute|community) entries .*', r'Router identifier .*', r'Neighbor\s+V\s+AS\s+.*',
                           r'\d+(?:/\d+)? .* (?:using|entries) .*', r'BGP using .*', r'BGP activity .*', r'Dampening .*', r'% BGP (?:not active|inactive)', r'(?:\d+ )?Neighbor.*')) or matches(value, (r'.*, local AS number \d+',)):
            return []
        if style == _ar.STYLE:
            fields = _ar.bgp_peers(value, eos_advertised_column)
        else:
            m = re.fullmatch(r'(\S+)\s+(\d)\s+(\d+(?:\.\d+)?)\s+\d+\s+\d+\s+\d+\s+\d+\s+\d+\s+\S+\s+(\S+(?:\s+\([^()\s]+\))?)', value)
            fields = (m[1], m[3], m[4], None) if m else None
        if not fields:
            return None
        address = str(ipaddress.ip_address(fields[0].split('%')[0]))
        state, prefixes = re.sub(r'\s+', ' ', fields[2]), fields[3]
        if cs.bgp_count(style, _fortinet_tables.BGP_STYLES):
            prefixes = state if state.isdigit() else None
            state = 'Established' if state.isdigit() else state
        elif state.lower() == 'estab':
            state = 'Established'
        if state.lower() not in BGP_STATES:
            return None
        return record('bgp_peer', neighbor=address, remote_as=fields[1], state=BGP_STATE_NAMES[state.lower()],
                      prefixes=int(prefixes) if prefixes else None, vrf=vrf[0])
    return scan(text, handle)


LAG_FLAGS = (('P', 'bundled'), ('D', 'down'), ('I', 'standalone'), ('H', 'hot-standby'), ('s', 'suspended'), ('w', 'waiting'), ('u', 'unsuitable'),
             ('d', 'default'), ('m', 'min-links'), ('M', 'min-links'), ('f', 'failed'), ('N', 'not-in-use'), ('i', 'incompatible'),
             ('C', 'transmit-disabled'), ('U', 'in-use'), ('b', 'bfd-wait'), ('r', 'module-removed'))
LAG_FLAG_CHARS = set('PDIHswudmMfNiCURSAGEFapbr+-^*')


def lag_state(flags):
    """Member state from the flag letters ("P", "PG+"); a flag letter this parser does not know is an unrecognized line."""
    if not set(flags) <= LAG_FLAG_CHARS:
        raise ValueError
    return next((name for letter, name in LAG_FLAGS if letter in flags), None) or 'unknown'


def lag_summary(text, style):
    """IOS `show etherchannel summary` / EOS `show port-channel dense`: legend, counters, then `Po1(SU) proto Gi0/1(P) ...`
    with the member list wrapped onto indented continuation lines."""
    state = {'lag': None}

    def members(items):
        out = []
        for item in items:
            m = re.fullmatch(r'([A-Za-z]+[0-9/.]+)\(([A-Za-z+^*-]+)\)', item)
            if m is None:
                raise ValueError
            out.append({'port': port(m[1]), 'state': lag_state(m[2])})
        return out

    lag_fields = _cs().tables__lag_summary__handle(style)

    def handle(raw, value):
        if matches(value, (r'Flags:.*', r'Flags', r'Number of (?:channel-groups|aggregators|channels)(?: in use)?:\s*\d+', r'Group\s+Port-channel\s+Protocol\s+Ports',
                           r'Port-Channel\s+Protocol\s+Ports', r'Group\s+Port-\s+Type\s+Protocol\s+Member Ports', r'Channel',
                           r'E - Inactive.*', r'[A-Za-z*^+-] - [A-Za-z].*', r'\s*\S ?-\s.*')) and not re.match(r'\s*\d', value):
            return []
        m = lag_fields(raw, value)
        if m:
            flags = m[3]
            if not set(flags) <= LAG_FLAG_CHARS:
                return None
            status = 'down' if 'D' in flags else 'up' if 'U' in flags else 'not in use' if 'N' in flags else None
            protocol = re.sub(r'\(.\)$', '', m[4])
            protocol = {'-': None, 'none': None, 'lacp': 'LACP', 'pagp': 'PAgP', 'static': 'Static'}.get(protocol.lower(), protocol)
            state['lag'] = record('lag', name=port(m[2]), protocol=protocol, status=status, members=members(m[5].split()))
            return state['lag']
        if state['lag'] is not None and re.match(r'\s+\S', raw):
            state['lag']['members'].extend(members(value.split()))
            return []
        return None
    return scan(text, handle)


STP_ROLE = {'desg': 'designated', 'root': 'root', 'altn': 'alternate', 'back': 'backup', 'mstr': 'master', 'dis': 'disabled', 'bdrg': 'boundary',
            'designated': 'designated', 'alternate': 'alternate', 'backup': 'backup', 'master': 'master', 'disabled': 'disabled'}
STP_STATE = {'fwd': 'forwarding', 'blk': 'blocking', 'lrn': 'learning', 'lis': 'listening', 'bkn': 'broken', 'dis': 'disabled', 'off': 'disabled',
             'forwarding': 'forwarding', 'discarding': 'discarding', 'blocking': 'blocking', 'learning': 'learning', 'listening': 'listening',
             'disabled': 'disabled'}


def stp_tree(text, style):
    """IOS `show spanning-tree` / EOS: one block per VLAN or MST instance; only the port table is a record."""
    state = {'instance': None, 'ports': False}

    def handle(raw, value):
        m = re.fullmatch(r'(VLAN\d{4}|MST\d+|Vlan\d+|RSTP\d*|PVST\d*)', value)
        if m and not raw[:1].isspace():
            state.update(instance=m[1], ports=False)
            return []
        if value in ('No spanning tree instances exist.', 'No spanning tree instance exists.'):
            return []
        if state['instance'] is None:
            return None
        if re.fullmatch(r'Interface\s+Role\s+(?:Sts|State)\s+Cost\s+Prio\.Nbr\s+Type', value):
            state['ports'] = True
            return []
        if not state['ports']:
            if matches(value, (r'Spanning tree enabled protocol \S+', r'Root ID\s+Priority\s+\d+', r'Bridge ID\s+Priority\s+\d+.*', r'Address\s+[0-9a-fA-F.:]+',
                               r'This bridge is the root', r'Hello Time\s+.*', r'Aging Time\s+.*', r'Port\s+\d+ \(.*\) of \S+ is .*', r'Port path cost.*',
                               r'Designated .*', r'Number of transitions .*', r'Spanning tree.*', r'Bridge Identifier .*', r'Configured hello .*',
                               r'Current root .*', r'Root port .*', r'Cost\s+\d+.*', r'Port\s+\d+.*')):
                return []
            return None
        m = re.fullmatch(r'(\S+)\s+(\S+)\s+(\S+)\s+(\d+)\s+(\d+\.\d+)\s+(.+)', value)
        if m is None:
            return None
        role, status = STP_ROLE.get(m[2].lower()), STP_STATE.get(m[3].lower())
        if role is None or status is None:
            return None
        return record('stp_port', instance=state['instance'], port=port(m[1]), role=role, state=status, cost=int(m[4]))
    return scan(text, handle)


_ju.bind_parsers(scan_rows=scan, make_record=record, port_name=port, mac_address=normalize_mac, ports=port_list,
                 capability_codes=CAPABILITY_CODES, bgp_states=BGP_STATES, bgp_state_names=BGP_STATE_NAMES,
                 is_ipv6=ipv6_table, parse_neighbor=neighbor_line, parse_arp=arp_rows, parse_ospf=ospf_neighbors,
                 parse_lldp=lldp_summary, envelope=response_envelope)
_ju.register_non_els(register_private_table, port_list=port_list, port=port, record=record, scan=scan,
                     normalize_mac=normalize_mac)


# --- per-OS entry points --------------------------------------------------------------------

_cs().register_parsers(sys.modules[__name__])
cisco = _cs().tables__cisco
_ar.bind_parsers(scan_rows=scan, make_record=record, port_name=port, mac_address=normalize_mac,
                 system_ports=SYSTEM_PORTS, capability_list=capabilities, parse_lldp=lldp_summary, parse_cisco=cisco)
BINDINGS.update(_ar.BINDINGS(_cs().ios_bindings(sys.modules[__name__])))
PARSERS.update(_ar.PARSERS)
_ar.register_ipv6_routes(QUERY_PARSERS, plugin_host.ar_diagnostics().eos_routes)
_ju.register_tables(BINDINGS, PARSERS)


def fortinet(table, text):
    return _fortinet_tables.fortinet(table, text, tables=sys.modules[__name__])


BINDINGS['fortinet'] = {'neighbor_l3': 'arp_table', 'neighbor_l3_v6': 'ipv6_neighbors', 'route': 'route_lookup',
                        'route_v6': 'ipv6_route_lookup', 'route_all': 'routing_table', **_catalogue.managed_tables}
from . import port_errors as _port_errors  # noqa: E402
with plugin_host.converting():
    _catalogue.register(QUERY_PARSERS, tables=sys.modules[__name__], port_vlan=port_vlan, port_errors=_port_errors)
QUERY_PARSERS[('fortinet', 'route', 'route_lookup')] = lambda table, text: plugin_host.plugin_call(
    "switch_managed.routes", "fortinet", dict(table=table, text=text, lookup=True))
QUERY_PARSERS[('fortinet', 'route', 'ipv6_route_lookup')] = _route_ipv6.routes
QUERY_PARSERS[('fortinet', 'route', 'ipv6_routing_table')] = _route_ipv6.fortios_table
# firewall routing: FortiGate-local routing and aggregate tables (requests are built by fortigate_tables.request).
BINDINGS['fortinet'].update(ospf_neighbor='ospf_neighbors', bgp_peer='bgp_summary', lag='lacp_detail',
                           stp_port='local_stp_ports', port_vlan='local_switch_vlans',
                           ip_interface_v6='ipv6_interface_addresses')
PARSERS['fortinet'] = lambda table, text: plugin_host.plugin_call(
    "switch_managed.parse", "fortinet", dict(table=table, text=text))


BINDINGS.setdefault('fortiadc', {}).update(neighbor_l3_v6='ipv6_neighbors')
QUERY_PARSERS[('fortiadc', 'neighbor_l3', 'ipv6_neighbors')] = (
    lambda table, text: _fortinet_tables._fortiadc_ipv6_neighbors(table, text, tables=sys.modules[__name__]))


for _profile, _query in port_vlan.BINDINGS.items():
    BINDINGS[_profile]['port_vlan'] = _query


# --- ip_interface: parsers and the second read live in ip_interfaces.py -----------------------

from . import ip_interfaces  # noqa: E402  (imports this module; everything above is defined)

for _profile, _query in ip_interfaces.QUERIES.items():
    BINDINGS[_profile]['ip_interface'] = _query
    QUERY_PARSERS[(_profile, 'ip_interface', _query)] = ip_interfaces.PARSERS[_profile]
_ju.register_ip_ospf(BINDINGS, QUERY_PARSERS, ip_interfaces.PARSERS, record=record, name=ip_interfaces.name)
for _profile in ip_interfaces.ROUTER_INTERFACES:
    ROUTER_BINDINGS[_profile] = {'interface': 'ip_interfaces'}
    QUERY_PARSERS[(_profile, 'interface', 'ip_interfaces')] = ip_interfaces.PARSERS[_profile]

# Registration only: parsers and multi-source reads live in their own module.
_port_errors.register(FIELDS, OPTIONAL_FIELDS, BINDINGS, TABLE_PARSERS)

_cdp = plugin_host.cs_layer("read.cdp")
_cdp.register(FIELDS, OPTIONAL_FIELDS, BINDINGS, QUERY_PARSERS)

from . import normalization as _normalization
_linux_tables = plugin_host.lx_layer('read.linux_tables')
_linux_tables.register(__import__(__name__, fromlist=['']), normalization=_normalization)


for _query in ('ipv6_route_table', 'ipv6_route_table_vr'):
    QUERY_PARSERS[('exos', 'route', _query)] = _route_ipv6.exos_routes

# Switch Engine (EXOS) parsers of the Extreme plugin's read layer; this module passes itself as their table services.
QUERY_PARSERS[('exos', 'ospf_neighbor', 'ospf_neighbors')] = (
    lambda table, text: plugin_host.xt_layer('read.exos_routing_tables').ospf_neighbors(
        table, text, family='ipv4', tables=__import__(__name__, fromlist=[''])))
QUERY_PARSERS[('exos', 'ospf_neighbor', 'ospfv3_neighbors')] = (
    lambda table, text: plugin_host.xt_layer('read.exos_routing_tables').ospf_neighbors(
        table, text, family='ipv6', tables=__import__(__name__, fromlist=[''])))
QUERY_PARSERS[('exos', 'bgp_peer', 'bgp_summary')] = (
    lambda table, text: plugin_host.xt_layer('read.exos_routing_tables').bgp_peers(
        table, text, tables=__import__(__name__, fromlist=[''])))

from . import optics as _optics  # noqa: E402
plugin_host.xt_layer('read.exos_ports').register(__import__(__name__, fromlist=['']), transceiver=_optics.transceiver)
_ar.register_eos_ports(fields=FIELDS, bindings=BINDINGS, query_parsers=QUERY_PARSERS,
                       profile_optional_fields=PROFILE_OPTIONAL_FIELDS, scan=scan, port=port, record=record)

# Register ports before routes and operational tables, in catalogue order.
_ios_ports = plugin_host.cs_layer("read.ios_ports")
_cs().register_ports(sys.modules[__name__])

from . import triage_routing as _triage_routing  # noqa: E402
_cs().register_routes(sys.modules[__name__])

_cisco_monitoring = plugin_host.cs_layer("read.cisco_monitoring")
_cisco_multicast = plugin_host.cs_layer("read.cisco_multicast")
_cisco_system = plugin_host.cs_layer("read.cisco_system_state")
_cs().register_operational(sys.modules[__name__])


BINDINGS["fabric_engine"] = dict(plugin_host.xt_layer("read.fabric_engine_tables").BINDINGS)

# Direct imports by the existing table consumers share the layer's objects.
IOS_FORWARDING_PROFILES = _cs().tables__IOS_FORWARDING_PROFILES
IOS_FORWARDING_TABLES = _cs().tables__IOS_FORWARDING_TABLES
NXOS_LOOKUPS = _cs().tables__NXOS_LOOKUPS
NXOS_SCOPED_TABLES = _cs().tables__NXOS_SCOPED_TABLES
cisco_lldp = _cs().tables__cisco_lldp
route_ios = _cs().tables__route_ios
route_nxos = _cs().tables__route_nxos
_ios_acl_rows = _cs().tables___ios_acl_rows
parse_nxos_forwarding = _cs().tables__parse_nxos_forwarding
parse_nxos_qos_hardware = _cs().tables__parse_nxos_qos_hardware
nxos_overlay_diagnostics = _cs().tables__nxos_overlay_diagnostics
ios_security_diagnostic = _cs().tables__ios_security_diagnostic
ios_qos_nat_vpn_diagnostics = _cs().tables__ios_qos_nat_vpn_diagnostics
ios_xe_qfp_diagnostic = _cs().tables__ios_xe_qfp_diagnostic
