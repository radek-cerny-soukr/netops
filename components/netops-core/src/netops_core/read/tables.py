"""Table requests and parses of the read tools: the record shape, the common routing and the table registry.

This module is the general dispatcher. It holds what every table shares (the record shape, the filter checks, the
catalogue lookup, the states, coverage and the response) and decides nothing for a device family. Every decision of a
family is asked of the families the caller supplies in `s.families`, an ordered sequence of objects that implement
the hooks below they take part in; a family without a hook is simply not asked. The Fortinet family is the plugin
module `plugins/ft/read/fortigate_tables.py`, the other families are served by an adapter object of the role, which asks
the plugins of the other vendors at the place of each rule (`plugins/xt/read/tables_hooks_extreme.py`,
`plugins/lx/read/tables_hooks_linux.py`). The Fortinet module is listed first: where
hooks are asked in turn, the first answer other than None wins. The module never imports a role, a plugin or a vendor
module and keeps the behaviour, the refusals and the quirks of 1.0.23.

Services `s` (a namespace the caller supplies):
  families         the ordered family objects
  registry dicts   FIELDS BINDINGS PARSERS TABLE_PARSERS QUERY_PARSERS ROUTER_BINDINGS PRIVATE_BINDINGS
                   PRIVATE_QUERIES MANAGED_BINDINGS MANAGED_READERS MANAGED_STEP_QUERIES, CANDIDATES (private table
                   candidates by profile and query), READ_QUERIES (the catalogue)
  texts            VR_REFUSAL VRF_REFUSAL: the refusals that name the families which take vr and vrf
  functions        validate_slot read_query_definition normalize_port normalize_mac output_status response_envelope
                   source_record refusal_hint confirmed_bgp_disabled confirmed_not_configured optional_fields
  modules          port_errors ip_interfaces port_vlan (generic table modules with the call signatures of the role)
The families take what they need besides these from `s` too (their vendor modules and query sets).

Request hooks, in the order they are asked (`ask` is the `Ask` of the call, `s` the services):
  claim(s, ask)                           whole request of a family; first answer wins
  vr_applies(ask) -> bool                 any family that takes vr for this table
  local_request(s, ask)                   request answered before the filters are interpreted
  address_family_served(ask) -> bool      any family that takes address_family for this table
  vrf_applies(ask) -> bool                any family that takes vrf for this table
  table_request(s, ask)                   request of a table that has its own selectors (leases, managed switches)
  parameters(s, ask) -> dict              the fixed parameters of the query (default: none)
  ports_request(s, ask, parameters)       port tables before the common interface_errors
  port_tables(s, ask)                     port tables after it
  forwarding(ask) -> bool                 table whose lookups the family scopes itself
  forwarding_filter(s, ask) -> (field, value)    the interface filter of such a lookup
  interface_namer(s, ask) -> callable     the interface name check of the profile (default: ip_interfaces.name)
  forwarding_request(s, ask, filters, ipv6)      the scoped query of such a lookup
  scoped_query(s, ask, query, key, filters) -> (query, parameters)    narrower device-side query
  enabled_request(s, ask, key, filters, ipv6)    request chosen from the enabled queries
  routing_query(s, ask, query, filters) -> (query,)    query of an address family; first answer wins
  query_override(s, ask, query, filters) -> (query,)   query that replaces the chosen one
  vr_query(s, ask, query, parameters) -> (query, template)    VR-qualified query

Parse hooks (`ctx` is the `Parsing` of the call; a family keeps its own facts in `ctx.facts`):
  parse_state(s, ctx)                     adjust the state of the output before anything is parsed
  early_answer(s, ctx) / late_answer(s, ctx)    complete answer without rows, before / after the interface_errors state
  accepted_exit(s, ctx) -> bool           an exit code that still admits refusal data
  parser_for(s, ctx, parser) -> parser    the parser of this query
  parse_rows(s, ctx, parser) -> (rows, unknown)    own parser call; first answer wins
  rows_fixup(s, ctx)                      edit the parsed rows
  incomplete(s, ctx) -> bool              rows that make the state incomplete
  scope_checks(s, ctx)                    check the rows against the scope of the query
  partial_rows(s, ctx) -> bool            a field counts as missing when any row lacks it
  optional(s, ctx, optional)              add the fields that may be absent
  missing(s, ctx, missing) -> missing     adjust the missing fields
  result_early / result_mid / result_late (s, ctx, result)    adjust the response at three points
  finalize(s, ctx, result) -> result      final response of a family; first answer wins
"""
from __future__ import annotations

import ipaddress
import re

MAC = r'(?:[0-9a-fA-F]{4}\.){2}[0-9a-fA-F]{4}|(?:[0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}'


ROUTE_ATTRIBUTES = ('preference', 'metric', 'best', 'selected')


def fields(port_vlan_fields):
    """The normalized record shape of each table; `port_vlan_fields` is the port_vlan field tuple of the role."""
    return {
        'interface': ('name', 'description', 'admin_status', 'oper_status', 'speed', 'vlan_id', 'trunk', 'mac', 'mtu'),
        'vlan': ('vlan_id', 'name', 'ports'),
        'mac_entry': ('mac', 'vlan_id', 'port', 'type', 'vlan_name'),
        'neighbor_l3': ('ip', 'mac', 'interface', 'vlan_id', 'vrf', 'type'),
        'dhcp_binding': ('ip', 'mac', 'interface', 'vlan_id', 'lease_seconds', 'type'),
        'lldp_neighbor': ('local_port', 'neighbor', 'neighbor_port', 'management_ip', 'capabilities', 'neighbor_port_subtype'),
        'route': ('prefix', 'next_hop', 'interface', 'protocol', 'vrf', *ROUTE_ATTRIBUTES),
        'ospf_neighbor': ('neighbor_id', 'address', 'interface', 'state', 'role', 'vrf'),
        'bgp_peer': ('neighbor', 'remote_as', 'state', 'prefixes', 'vrf'),
        'lag': ('name', 'protocol', 'status', 'members'),
        'stp_port': ('instance', 'port', 'role', 'state', 'cost'),
        'stp_bridge': ('bridge_id', 'root_id', 'root_port', 'root_cost'),
        'transceiver': ('port', 'vendor', 'part_number', 'temperature_c', 'voltage_v',
                        'tx_power_dbm', 'rx_power_dbm', 'alarm'),
        'aggregate': ('name', 'member_count'),
        'port_vlan': port_vlan_fields,
        'ip_interface': ('interface', 'ip', 'prefix_length', 'vlan_id', 'admin_status', 'oper_status', 'vrf', 'mac', 'gateway'),
        'ip_interface_v6': ('interface', 'ip', 'prefix_length', 'admin_status', 'oper_status', 'address_family'),
        'nd_neighbor': ('vrf', 'ip', 'mac', 'interface', 'state', 'age', 'flags'),
    }


def record(s, table, **values):
    row = {}
    for key in s.FIELDS[table]:
        route_attribute = table == 'route' and key in ROUTE_ATTRIBUTES
        if (key == 'neighbor_port_subtype' or route_attribute) and key not in values:
            continue
        value = values.get(key)
        if route_attribute:
            if key in ('preference', 'metric'):
                if type(value) is not int or value < 0:
                    continue
            elif type(value) is not bool:
                continue
        row[key] = value
    return row


def port(s, value):
    value = value.rstrip(',*')
    # normalize_port returns any safe name as kind "other"; a table cell is a
    # port only when it is physical/aggregate or a known logical interface name.
    try:
        found = s.normalize_port(value)
    except ValueError:
        found = None
    if found and found['kind'] != 'other':
        return found['name']
    if found:
        value = found['name']
    if re.fullmatch(r'(?:Vlan|Vl|vlan|irb\.|lo|Lo|Loopback|Null|mgmt|Ma|Management|Vxlan|Vx|Tunnel|Tu|nve|BDI|PEt|fxp|em|me|bme|jsrv)[0-9]+(?:[./][0-9]+)*|vme(?:\.[0-9]+)?', value):
        return value
    raise ValueError('not a port name')


def vlan(value):
    match = re.fullmatch(r'(?:Vlan|Vl|vlan|irb\.)?([0-9]+)', value)
    return int(match[1]) if match and 1 <= int(match[1]) <= 4094 else None


def literal(s, value):
    try:
        return 'ip', s.validate_slot(value, 'ip_literal')
    except ValueError:
        return 'mac', s.validate_slot(value, 'mac_literal')


class Ask:
    """The arguments of one `request` call, as the family hooks see them."""

    __slots__ = ("profile", "table", "vlan_id", "mac", "ip", "device_types", "interface", "managed_switch", "vr", "vrf",
                 "address_family", "enabled_queries")

    def __init__(self, profile, table, vlan_id, mac, ip, device_types, interface, managed_switch, vr, vrf,
                 address_family, enabled_queries):
        self.profile, self.table, self.vlan_id, self.mac, self.ip = profile, table, vlan_id, mac, ip
        self.device_types, self.interface, self.managed_switch = device_types, interface, managed_switch
        self.vr, self.vrf, self.address_family, self.enabled_queries = vr, vrf, address_family, enabled_queries


class Parsing:
    """The state of one `parse` call, as the family hooks see and edit it."""

    def __init__(self, profile, table, query, text, rc, filters, command, refused, identity, entry, state):
        self.profile, self.table, self.query, self.text, self.rc = profile, table, query, text, rc
        self.filters, self.command, self.refused, self.identity = filters, command, refused, identity
        self.entry, self.state = entry, state
        self.rows: list = []
        self.unknown: list = []
        self.facts: dict = {}


def _hooks(s, name):
    return [hook for family in s.families if (hook := getattr(family, name, None)) is not None]


def _first(s, name, *args):
    """The first answer other than None among the families that implement the hook."""
    for hook in _hooks(s, name):
        answer = hook(*args)
        if answer is not None:
            return answer
    return None


def _any(s, name, *args) -> bool:
    return any(hook(*args) for hook in _hooks(s, name))


def _each(s, name, *args) -> None:
    for hook in _hooks(s, name):
        hook(*args)


def answer(s, ctx, state):
    """A complete response without rows (the table does not apply, or nothing is to be parsed)."""
    result = s.response_envelope(ctx.profile, state, [s.source_record(ctx.query, ctx.text, state)])
    result.update(ok=True, table=ctx.table, records=[], unparsed=[],
                  coverage={'complete': True, 'parsed_records': 0, 'unparsed_lines': 0, 'missing_fields': []})
    return result

def request(s, profile, table, vlan_id=None, mac=None, ip=None, device_types=None, interface=None, managed_switch=None, vr=None,
            vrf=None, address_family=None, *, enabled_queries=None):
    ask = Ask(profile, table, vlan_id, mac, ip, device_types, interface, managed_switch, vr, vrf, address_family,
              enabled_queries)
    claimed = _first(s, 'claim', s, ask)
    if claimed is not None:
        return claimed
    if vr is not None:
        if not _any(s, 'vr_applies', ask):
            raise ValueError(s.VR_REFUSAL)
        s.validate_slot(vr, 'vr')
    local = _first(s, 'local_request', s, ask)
    if local is not None:
        return local
    if address_family is not None:
        if not _any(s, 'address_family_served', ask):
            raise ValueError('address_family must be ipv4 or ipv6 on a supported routing or neighbor table')
        if ip is not None and ipaddress.ip_address(ip).version != (6 if address_family == 'ipv6' else 4):
            raise ValueError('ip and address_family disagree')
    if vrf is not None:
        if not _any(s, 'vrf_applies', ask):
            raise ValueError(s.VRF_REFUSAL)
        s.validate_slot(vrf, 'vrf')
    if table not in s.FIELDS:
        raise ValueError('unknown normalized table')
    selected = _first(s, 'table_request', s, ask)
    if selected is not None:
        return selected
    parameters = _first(s, 'parameters', s, ask)
    if parameters is None:
        parameters = {}
    selected = _first(s, 'ports_request', s, ask, parameters)
    if selected is not None:
        return selected
    if table == 'interface_errors':
        if any(value is not None for value in (vlan_id, mac, ip)):
            raise ValueError('filter does not apply to this table')
        return s.port_errors.request(profile, interface)
    selected = _first(s, 'port_tables', s, ask)
    if selected is not None:
        return selected
    forwarding = _any(s, 'forwarding', ask)
    filters = {}
    if interface is not None and forwarding:
        field, value = _first(s, 'forwarding_filter', s, ask)
        filters[field] = value
    elif interface is not None and table == 'port_vlan':
        if not isinstance(interface, str):
            raise ValueError('interface only filters interface, port_vlan, ip_interface and interface_errors')
        filters['port'] = port(s, interface)
    elif interface is not None:
        validate_name = _first(s, 'interface_namer', s, ask) or s.ip_interfaces.name
        filters['name' if table == 'interface' else 'interface'] = validate_name(s.validate_slot(interface, 'interface'))
    if vlan_id is not None:
        filters['vlan_id'] = int(s.validate_slot(vlan_id, 'vlan_id'))
    if mac is not None:
        filters['mac'] = s.validate_slot(mac, 'mac_literal')
    if ip is not None:
        filters['ip'] = s.validate_slot(ip, 'ip_literal')
    if (mac is not None and table not in ('mac_entry', 'neighbor_l3')
            or ip is not None and table not in ('neighbor_l3', 'route')
            or vlan_id is not None and table not in ('interface', 'vlan', 'mac_entry', 'neighbor_l3')
            or interface is not None and not forwarding
            and table not in ('interface', 'port_vlan', 'ip_interface', 'ip_interface_v6')):
        raise ValueError('filter does not apply to this table')
    ipv6 = address_family == 'ipv6' or ip is not None and ':' in ip
    if forwarding:
        selected = _first(s, 'forwarding_request', s, ask, filters, ipv6)
        if selected is not None:
            return selected
    key = 'neighbor_l3_v6' if table == 'neighbor_l3' and ipv6 else table
    if table == 'route':
        if ip is None:
            # the whole table, where the catalogue has a plain table template (route_all)
            if 'route_all' not in s.BINDINGS.get(profile, {}):
                raise ValueError('route requires ip (an enrolled address for catalogue lookup)')
            key = 'route_all'
        else:
            key = 'route_v6' if ':' in ip else 'route'
    query = s.BINDINGS.get(profile, {}).get(key)
    scoped_parameters = {}
    scoped = _first(s, 'scoped_query', s, ask, query, key, filters)
    if scoped is not None:
        query, scoped_parameters = scoped
    selected = _first(s, 'enabled_request', s, ask, key, filters, ipv6)
    if selected is not None:
        return selected
    if device_types and 'router' in device_types and 'switch' not in device_types:
        query = s.ROUTER_BINDINGS.get(profile, {}).get(key, query)
    routed = _first(s, 'routing_query', s, ask, query, filters)
    if routed is not None:
        query = routed[0]
    if vrf is not None and query is not None:
        query += '_vrf'
        parameters['vrf'] = vrf
    replaced = _first(s, 'query_override', s, ask, query, filters)
    if replaced is not None:
        query = replaced[0]
    template = s.read_query_definition(profile, query)
    if template is None:
        return None, {}, filters
    # L2 and routing templates are template groups: a group needs the matching
    # device type on the target. A template without a group serves any type.
    if device_types is not None and template.group is not None and template.group not in device_types:
        return None, {}, filters
    # A lookup template takes the address as a slot; a plain route table is read whole
    # and narrowed to the longest matching prefix by longest_prefix().
    address = filters.pop('ip', None) if table == 'route' else None
    qualified = _first(s, 'vr_query', s, ask, query, parameters)
    if qualified is not None:
        query, template = qualified
    return query, {**parameters, **scoped_parameters, **({'address': address} if '{address}' in template.command else {})}, filters



def longest_prefix(records, ip):
    """The routes that win a lookup of `ip` in a whole table: all entries of the longest matching prefix."""
    address = ipaddress.ip_address(ip)
    matches = []
    for row in records:
        try:
            network = ipaddress.ip_network(row['prefix'])
        except (TypeError, ValueError):
            continue
        if address in network:
            matches.append((network.prefixlen, row))
    best = max((length for length, _ in matches), default=None)
    return [row for length, row in matches if length == best]


def parse(s, profile, table, query, text, *, rc=0, status=None, filters=None, command=None, refused=False, identity=None):
    entry = s.read_query_definition(profile, query)
    if command is None and entry is not None and not entry.slots:
        command = entry.command
    state = status or s.output_status(text, rc=rc, profile=profile, command=command)
    ctx = Parsing(profile, table, query, text, rc, filters, command, refused, identity, entry, state)
    _each(s, 'parse_state', s, ctx)
    early = _first(s, 'early_answer', s, ctx)
    if early is not None:
        return early
    if table == 'interface_errors':
        ctx.state = s.port_errors.output_state(profile, query, text, ctx.state, rc)
    late = _first(s, 'late_answer', s, ctx)
    if late is not None:
        return late
    if (ctx.state == 'not_applicable' and rc in (0, None)
            and table == 'bgp_peer' and s.confirmed_bgp_disabled(text, profile, command)
            or ctx.state in ('not_applicable', 'unsupported') and s.confirmed_not_configured(text, profile, command, rc)):
        return answer(s, ctx, 'not_applicable')
    refusal_states = {'permission_denied', 'unsupported', 'not_applicable'}
    refusal_like = refused or s.output_status(text, profile=profile) in refusal_states
    parser = s.QUERY_PARSERS.get((profile, table, query), s.PARSERS.get(profile))
    for hook in _hooks(s, 'parser_for'):
        parser = hook(s, ctx, parser)
    if table in s.TABLE_PARSERS and profile in s.port_errors.PROFILES:
        parser = lambda selected, output: s.TABLE_PARSERS[selected](profile, output, command=command)
    protected = False
    # Refusal data cannot turn a failed command/transport into a successful read.
    guard_allowed = ctx.state in refusal_states and (rc in (0, None) or _any(s, 'accepted_exit', s, ctx))
    if parser and (ctx.state == 'ok' or refusal_like and guard_allowed):
        parsed = _first(s, 'parse_rows', s, ctx, parser)
        ctx.rows, ctx.unknown = parsed if parsed is not None else parser(table, text)
        _each(s, 'rows_fixup', s, ctx)
        protected = bool(ctx.rows) and refusal_like and guard_allowed
        if protected:
            ctx.state = 'unparsed' if ctx.unknown else 'ok'
        elif ctx.state != 'ok':
            ctx.rows, ctx.unknown = [], []
        elif _any(s, 'incomplete', s, ctx):
            ctx.state = 'incomplete'
        elif ctx.unknown:
            ctx.state = 'unparsed'
        elif not ctx.rows:
            ctx.state = 'empty'
    elif ctx.state == 'ok':
        ctx.state = 'unsupported'
    _each(s, 'scope_checks', s, ctx)
    # A field counts as missing when the catalogue output never supplies it; a value that is
    # absent in some rows (no description on a port, no speed on a down link) is normal.
    absent = any if _any(s, 'partial_rows', s, ctx) else all
    optional = s.optional_fields(profile, table)
    _each(s, 'optional', s, ctx, optional)
    rows, unknown = ctx.rows, ctx.unknown
    missing = sorted(field for field in (s.FIELDS[table] if rows else ())
                     if field not in optional and absent(row.get(field) is None for row in rows))
    for hook in _hooks(s, 'missing'):
        missing = hook(s, ctx, missing)
    state = ctx.state
    result = s.response_envelope(profile, state, [s.source_record(query, text, state)] if query else [])
    result.update(ok=state in ('ok', 'empty'), table=table, records=[row for row in rows if all(row.get(k) == v for k, v in (filters or {}).items())],
                  unparsed=unknown)
    result['coverage'] = {'complete': state in ('ok', 'empty') and not missing and not unknown and not protected,
                          'parsed_records': len(rows), 'unparsed_lines': len(unknown), 'missing_fields': missing}
    _each(s, 'result_early', s, ctx, result)
    if protected:
        result['coverage']['warnings'] = ['refusal_like_line_in_data']
        result['warnings'].append('refusal_like_line_in_data')
    _each(s, 'result_mid', s, ctx, result)
    if missing:
        result['warnings'].append('fields_absent_in_catalogue_output')
    if unknown:
        result['warnings'].append('unrecognized_output_lines')
    _each(s, 'result_late', s, ctx, result)
    hint = s.refusal_hint(profile, text, command=command) if state == 'permission_denied' else None
    if hint:
        result['hint'] = hint
    final = _first(s, 'finalize', s, ctx, result)
    if final is not None:
        return final
    return s.port_errors.finalize(result) if table == 'interface_errors' else result
