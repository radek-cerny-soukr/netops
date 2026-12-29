"""Cisco identity, output classification and hooks for normalized table reads."""
from __future__ import annotations

import ipaddress
import re
from types import SimpleNamespace

from netops_core.read import tables as k
from netops_core.read.normalization import IDENTITY_FIELDS, IdentityError, _one, _optional

normalization__IDENTITY_PROFILES = frozenset({"cisco_ios", "cisco_xe", "cisco_nxos"})
registry__CONFIGURATION_PLATFORMS = frozenset({"cisco_ios", "cisco_xe", "cisco_nxos"})


def normalization___nxos_sku(chassis: str | None) -> str | None:
    """Keep the SKU only: 'Nexus9000 C9336C-FX2' -> 'C9336C-FX2'; 'Nexus5548' stays."""
    match = re.match(r"(?i)nexus[ \t]*[0-9]*[ \t]+(\S+)", chassis or "")
    return match[1] if match else chassis


def normalization__parse_identity(profile: str, output: str, warnings: list[str] | None = None) -> dict | None:
    record = dict.fromkeys(IDENTITY_FIELDS)
    if profile in {"cisco_ios", "cisco_xe"}:
        from ..identity.cisco_identity import is_ios_xe
        xe = is_ios_xe(output)
        ios = re.search(r"(?mi)^Cisco IOS Software,", output)
        if not (xe if profile == "cisco_xe" else ios and not xe):
            raise IdentityError("identity_os_mismatch")
        record.update(
            os_version=_one(output, r"^Cisco IOS XE Software, Version[ \t]+(\S+)" ) if xe else None,
            model=_optional(output, r"^cisco[ \t]+(\S+)[ \t]+\([^)\r\n]*\)[ \t]+(?:processor|with)\b", "model", warnings),
            serial_number=_optional(output, r"^Processor [Bb]oard ID[ \t]+(\S+)", "serial_number", warnings),
            hostname=_optional(output, r"^[ \t]*(\S+)[ \t]+uptime is .+$", "hostname", warnings),
            uptime=_optional(output, r"^[ \t]*\S+[ \t]+uptime is (.+)$", "uptime", warnings),
        )
        if not record["os_version"]:
            record["os_version"] = _one(output, r"^Cisco IOS Software(?:,| \[[^\]\r\n]+\],).*?\bVersion[ \t]+([^, \t\r\n]+)")
    elif profile == "cisco_nxos":
        if not re.search(r"(?mi)^Cisco (?:Nexus Operating System \(NX-OS\) Software|NX-OSv)", output):
            raise IdentityError("identity_os_mismatch")
        record.update(
            os_version=_one(output, r"^[ \t]*(?:NXOS|system):[ \t]+version[ \t]+(\S+)"),
            model=normalization___nxos_sku(_optional(output, r"^[ \t]*cisco[ \t]++(\S(?:.*?\S)?)[ \t]++[Cc]hassis\b", "model", warnings)),
            serial_number=_optional(output, r"^[ \t]*Processor Board ID[ \t]+(\S+)", "serial_number", warnings),
            hostname=_optional(output, r"^[ \t]*Device name:[ \t]*(\S+)", "hostname", warnings),
            uptime=_optional(output, r"^Kernel uptime is (.+)$", "uptime", warnings),
        )
    else:
        return None
    return record


# IOS/IOS XE hide commands outside the read-only view behind a plain syntax error.
normalization___IOS_INVALID_INPUT = re.compile(r'(?mi)^[^\S\n]*%\s*Invalid input')
normalization___IOS_TACACS_DENIED = re.compile(r'(?mi)^[ \t]*Command authorization failed\.[ \t]*\r?$')


# NX-OS does not know the commands of a feature that is off and names the whole command in its refusal (Nexus 9300v
# 9.3(12), exit status 16; a command above the role has another text and exit status 30). An unknown command is refused
# the same way, so only table reads that NX-OS has once the feature is on are listed.
normalization___NXOS_FEATURE_READS = frozenset({
    'show bgp ipv4 unicast summary', 'show bgp ipv6 unicast summary', 'show ip ospf neighbors',
    'show ipv6 ospfv3 neighbors', 'show ip dhcp snooping binding',
})
normalization___IOS_BGP_SUMMARY = 'show ip bgp summary'


def normalization__states_not_configured(profile: str | None, command: str | None) -> bool:
    return (profile in {'cisco_ios', 'cisco_xe'} and command == normalization___IOS_BGP_SUMMARY
            or profile == 'cisco_nxos' and command in normalization___NXOS_FEATURE_READS)


def normalization___cisco_not_configured(output: str, profile: str | None, command: str | None, rc: int | None) -> bool:
    if profile in {'cisco_ios', 'cisco_xe'}:
        return command == normalization___IOS_BGP_SUMMARY and rc in (0, None) and output.strip() == '% BGP not active'
    return (profile == 'cisco_nxos' and command in normalization___NXOS_FEATURE_READS and rc == 16
            and [line for line in output.splitlines() if line.strip()]
            == [f"Syntax error while parsing '{command}'", 'Cmd exec error.'])


normalization__confirmed_not_configured = normalization___cisco_not_configured


def invalid_input(profile, output):
    return profile in {'cisco_ios', 'cisco_xe'} and (normalization___IOS_INVALID_INPUT.search(output) or normalization___IOS_TACACS_DENIED.search(output))


def snmp_disabled(profile, command, rc, output):
    return (profile in {'cisco_ios', 'cisco_xe'} and command in {'show snmp', 'show snmp engineID'} and rc in (0, None)
            and output.strip() == '%SNMP agent not enabled')


def normalization__output_status(output: str, *, rc: int | None = 0, truncated: bool = False, profile: str | None = None, command: str | None = None) -> str | None:
    if profile == 'cisco_nxos' and command and command.startswith(
            ('show spanning-tree mst', 'show lldp neighbors interface ', 'show cdp neighbors interface ')):
        answer = ' '.join(output.split())
        if rc == 244 and command == 'show spanning-tree mst' and answer == 'ERROR: Switch is not in mst mode Cmd exec error.':
            return 'not_applicable'
        if (rc == 244 and command.startswith('show lldp neighbors interface ')
                and answer == 'ERROR: No neighbour information Cmd exec error.'):
            return 'empty'
        if (rc in (0, None) and command.startswith('show cdp neighbors interface ')
                and answer == 'Note: CDP Neighbor entry not found'):
            return 'empty'
    return None


_EXPLICIT_RO_REFUSAL = r"(?:Authorization failed|Authorization denied|Permission denied|Access denied)"
normalization___CISCO_RO_REFUSAL = re.compile(r"(?mi)^[ \t]*%[ \t]*" + _EXPLICIT_RO_REFUSAL + r"[^\r\n]*\r?$")
# IOS/IOS XE read-only views answer a hidden command with "% Invalid input".
normalization___IOS_RO_REFUSAL = re.compile(r"(?mi)^[ \t]*%[ \t]*(?:Invalid input|" + _EXPLICIT_RO_REFUSAL + r")[^\r\n]*\r?$")


# IOS/IOS XE answer a command outside the account's view and a command the image does not have (a router image
# without switching commands) with the same line. The status stays permission_denied; the hint names both causes.
normalization___IOS_REFUSED_OR_ABSENT = re.compile(r'(?mi)^[ \t]*(?:Line has invalid autocommand|%[ \t]*Invalid input)')
normalization__IOS_REFUSAL_HINT = ('The command was refused by the account or does not exist on this image'
                    ' (for example a router image without switching commands)')


def normalization__refusal_hint(profile: str | None, output: str, command: str | None = None) -> str | None:
    """Explains a permission_denied that may also mean the command is absent on this image."""
    if profile in {"cisco_ios", "cisco_xe"} and normalization___IOS_REFUSED_OR_ABSENT.search(output):
        return normalization__IOS_REFUSAL_HINT
    return None


def normalization__permission_refused(profile: str, output: str, command: str | None = None) -> bool | None:
    """Extra RO-account refusals, scoped to the OS that emits them."""
    if profile in {"cisco_ios", "cisco_xe"}:
        return normalization___IOS_RO_REFUSAL.search(output) is not None or normalization___IOS_TACACS_DENIED.search(output) is not None
    if profile == "cisco_nxos":
        return normalization___CISCO_RO_REFUSAL.search(output) is not None
    return None


_TEMPLATE_ERROR = re.compile(r"(?mi)^[ \t]*%[ \t]*(?:Incomplete command|Ambiguous command|Invalid command\b)[^\r\n]*\r?$")


def normalization__template_refused(profile: str, output: str, command: str | None = None) -> bool:
    return profile in {"cisco_ios", "cisco_xe", "cisco_nxos"} and _TEMPLATE_ERROR.search(output) is not None


# The role binds the same profile set used for parser registration.
def bind_tables(role):
    global tables_families__IOS
    tables_families__IOS = role.IOS_FORWARDING_PROFILES


tables_families__VRF_REFUSAL = 'vrf applies only to IOS and IOS XE neighbor_l3 and NX-OS L3 tables'
tables_families__DHCP_REFUSAL = 'dhcp_binding requires a local IOS, IOS XE or NX-OS switch'


def tables_families__OtherFamilies__local_request(self, s, ask):
    profile, table = ask.profile, ask.table
    if profile == 'cisco_nxos' and table in s.NXOS_VRF_TABLE_QUERIES:
        if any(value is not None for value in (ask.vlan_id, ask.mac, ask.ip, ask.managed_switch, ask.address_family)):
            raise ValueError('filter does not apply to this table')
        if ask.vrf is not None and s.validate_slot(ask.vrf, 'vrf').casefold() == 'all':
            raise ValueError('vrf must name one enrolled routing instance')
        query = s.BINDINGS[profile][table]
        filters = ({'interface': s.ip_interfaces.name(s.validate_slot(ask.interface, 'interface'))}
                   if ask.interface is not None else {})
        return (query + '_vrf', {'vrf': ask.vrf}, filters) if ask.vrf is not None else (query, {}, filters)
    if profile == 'cisco_nxos' and table == 'ip_interface_v6':
        if ask.vrf is not None or ask.managed_switch is not None or ask.address_family not in (None, 'ipv6'):
            raise ValueError('ip_interface_v6 reads IPv6 in the default VRF')
        filters = {}
        if ask.interface is not None:
            filters['interface'] = s.ip_interfaces.name(s.validate_slot(ask.interface, 'interface'))
        if ask.ip is not None:
            filters['ip'] = str(ipaddress.IPv6Address(s.validate_slot(ask.ip, 'ip_literal')))
        if ask.mac is not None:
            filters['mac'] = s.validate_slot(ask.mac, 'mac_literal')
        if ask.vlan_id is not None:
            filters['vlan_id'] = int(s.validate_slot(ask.vlan_id, 'vlan_id'))
        return 'ipv6_interfaces', {}, filters
    return None


def tables_families__OtherFamilies__address_family_served(self, ask):
    profile, table, family = ask.profile, ask.table, ask.address_family
    both = family in ('ipv4', 'ipv6')
    return profile in tables_families__IOS and table == 'neighbor_l3' and both


def nxos_address_family_served(ask, family_af_tables):
    profile, table, family = ask.profile, ask.table, ask.address_family
    both = family in ('ipv4', 'ipv6')
    return profile == 'cisco_nxos' and table in family_af_tables and both


def tables_families__OtherFamilies__vrf_applies(self, ask):
    return bool(ask.profile in tables_families__IOS and ask.table == 'neighbor_l3'
                or ask.profile == 'cisco_nxos'
                and ask.table in ('route', 'neighbor_l3', 'ospf_neighbor', 'bgp_peer', 'ip_interface'))


def tables_families__OtherFamilies__table_request(self, s, ask):
    profile, table = ask.profile, ask.table
    if table == 'dhcp_binding':
        if profile not in tables_families__IOS | {'cisco_nxos'} or ask.managed_switch is not None:
            raise ValueError(tables_families__DHCP_REFUSAL)
        selectors = {}
        if ask.interface is not None:
            selectors['interface'] = k.port(s, s.validate_slot(ask.interface, 'interface'))
        if ask.mac is not None:
            selectors['mac'] = s.validate_slot(ask.mac, 'mac_literal')
        if ask.ip is not None:
            selectors['ip'] = s.validate_slot(ask.ip, 'ipv4_neighbor')
        if ask.vlan_id is not None:
            selectors['vlan_id'] = int(s.validate_slot(ask.vlan_id, 'vlan_id'))
        return 'dhcp_snooping_binding', {}, selectors


def tables_families__OtherFamilies__port_tables(self, s, ask):
    profile, table = ask.profile, ask.table
    vlan_id, mac, ip, interface, managed_switch = ask.vlan_id, ask.mac, ask.ip, ask.interface, ask.managed_switch
    if profile in s.ios_ports.PROFILES and table in s.ios_ports.TABLES:
        if ip is not None or managed_switch is not None:
            raise ValueError('filter does not apply to this table')
        selected = s.ios_ports.request(table, vlan_id, mac, interface, profile=profile)
        if selected is not None:
            return selected
    if profile == 'cisco_nxos':
        default = {'stp_topology': 'stp_detail', 'stp_port_counters': 'stp_detail'}
        scoped = {'stp_port_counters': 'stp_interface_detail', 'lag_member': 'lacp_interface',
                  'optics_port': 'interface_transceiver', 'cdp_neighbor': 'cdp_neighbor_interface',
                  'lldp_neighbor': 'lldp_neighbor_interface'}
        if table in default or table in scoped and (interface is not None or table in ('lag_member', 'optics_port')):
            if any(value is not None for value in (vlan_id, mac, ip, managed_switch)):
                raise ValueError('filter does not apply to this table')
            if interface is None and table in default:
                return default[table], {}, {}
            if table not in scoped or interface is None:
                raise ValueError('interface is required for NX-OS lag_member and optics_port, or selects a port detail')
            query = scoped[table]
            value = s.validate_slot(interface, s.READ_QUERIES[profile][query].slots['interface'].kind)
            return query, {'interface': value}, {('local_port' if table.endswith('_neighbor') else 'port'): k.port(s, value)}
    return None


def tables_families__OtherFamilies__forwarding(self, ask):
    return ask.profile in tables_families__IOS and ask.table in ('mac_entry', 'neighbor_l3')


def tables_families__OtherFamilies__forwarding_filter(self, s, ask):
    query, field = ('mac_table_interface', 'port') if ask.table == 'mac_entry' else ('ipv6_neighbors_interface', 'interface')
    kind = s.READ_QUERIES[ask.profile][query].slots['interface'].kind
    return field, k.port(s, s.validate_slot(ask.interface, kind))


def tables_families__OtherFamilies__forwarding_request(self, s, ask, filters, ipv6):
    return s.ios_forwarding_request(ask.table, filters, ask.interface, ask.vrf, ask.address_family, ipv6,
                                    ask.enabled_queries)


def tables_families__OtherFamilies__enabled_request(self, s, ask, key, filters, ipv6):
    if ask.profile == 'cisco_nxos' and ask.table in ('mac_entry', 'neighbor_l3') and ask.enabled_queries is not None:
        scope = {'vrf': ask.vrf} if ask.vrf is not None else {}
        if ask.table == 'mac_entry':
            options = [(name, {field: str(filters[field])}) for field, name in
                       (('mac', 'mac_table_address'), ('vlan_id', 'mac_table_vlan')) if field in filters]
        elif ask.ip is not None:
            lookup = 'ipv6_neighbor_lookup' if ipv6 else 'arp_lookup'
            options = [(lookup + ('_vrf' if scope else ''), {**scope, 'address': filters['ip']})]
        else:
            options = []
        # Existing enrollments with only whole-table queries can still use local filters.
        for selected, selected_parameters in options:
            if selected in ask.enabled_queries:
                return selected, selected_parameters, filters
    return None


def tables_families__OtherFamilies__routing_query(self, s, ask, query, filters):
    profile, table, family = ask.profile, ask.table, ask.address_family
    if family == 'ipv6' and table != 'neighbor_l3':
        return ({'route': 'ipv6_route_lookup' if ask.ip else 'ipv6_route_table',
                 'bgp_peer': 'bgp_ipv6_summary', 'ospf_neighbor': 'ospfv3_neighbors'}[table],)
    return None


def tables_families__OtherFamilies__parse_state(self, s, ctx):
    profile, table, query, text, rc = ctx.profile, ctx.table, ctx.query, ctx.text, ctx.rc
    if (profile, table, query) in s.CISCO_OPERATIONAL_TABLES and ctx.state == 'empty' and not ctx.entry.empty_allowed:
        ctx.state = 'unparsed'


def ios_parse_state(s, ctx, profile, table, query, text, rc, facts):
    facts['ios_scoped'] = ios_scoped = profile in tables_families__IOS and query in s.IOS_FORWARDING_TABLES
    if ios_scoped and ctx.state == 'empty' and table in ('mac_entry', 'dhcp_binding'):
        # A successful IOS MAC/snooping read prints a header even when no rows match.
        ctx.state = 'unparsed'
    if ios_scoped and ctx.state == 'ok' and rc in (0, None) and ctx.command:
        scope = re.search(r'\bvrf (\S+)', ctx.command)
        if scope and text.strip() == f'% VRF {scope[1]} does not exist.':
            ctx.state = 'not_applicable'


def scoped_parse_state(s, ctx, profile, table, query):
    if profile == 'cisco_nxos' and table == 'route' and query in ('ipv6_route_table', 'ipv6_route_table_vrf', 'ipv6_route_lookup', 'ipv6_route_lookup_vrf') and ctx.state == 'empty':
        ctx.state = 'unparsed'
    if profile == 'cisco_xe' and ctx.state == 'empty' and query in (
            'stp_detail', 'stp_interface_detail', 'cdp_neighbor_interface', 'lldp_neighbor_interface',
            'power_inline_detail', 'interface_transceiver'):
        ctx.state = 'unparsed'
    if profile == 'cisco_nxos' and query in s.NXOS_SCOPED_TABLES and ctx.state == 'empty':
        # These commands display a header even when no rows match.
        ctx.state = 'unparsed'


def optics_state(facts, profile, table, query):
    facts['cisco_optics'] = profile in ('cisco_nxos', 'cisco_xe') and table == 'optics_port' and query == 'interface_transceiver'


def tables_families__OtherFamilies__early_answer(self, s, ctx):
    if ctx.profile == 'cisco_nxos' and ctx.query == 'interface_transceiver' and ctx.state == 'ok':
        if s.nxos_dom_not_applicable(ctx.text) and (
                not ctx.filters or ctx.filters.get('port') == ctx.text.strip().splitlines()[0].strip()):
            return k.answer(s, ctx, 'not_applicable')
    return None


def tables_families__OtherFamilies__rows_fixup(self, s, ctx):
    if ctx.table == 'vlan' and ctx.profile in ('cisco_ios', 'cisco_xe'):
        for row in ctx.rows:
            if not row['ports']:
                row['ports'] = None


def tables_families__OtherFamilies__incomplete(self, s, ctx):
    rows = ctx.rows
    if ctx.facts['cisco_optics'] and rows and rows[0]['state'] in ('partial', 'incomplete'):
        return True
    return bool(rows and ctx.unknown and ctx.profile in ('cisco_ios', 'cisco_xe') and ctx.table == 'flash_capacity')


def tables_families__OtherFamilies__scope_checks(self, s, ctx):
    profile, table, query, command = ctx.profile, ctx.table, ctx.query, ctx.command
    facts = ctx.facts
    rows = ctx.rows
    if profile == 'cisco_nxos' and query in s.NXOS_SCOPED_TABLES and ctx.state in ('ok', 'empty'):
        if query in s.NXOS_LOOKUPS and table == 'neighbor_l3':
            parts = (command or '').split()
            selected_vrf = parts[-1] if len(parts) > 4 and parts[-2] == 'vrf' else 'default'
            for row in rows:
                # The default IPv4 heading sometimes omits the context.
                if row['vrf'] is None and selected_vrf == 'default':
                    row['vrf'] = 'default'
            if rows and selected_vrf != 'all' and any(row['vrf'] != selected_vrf for row in rows):
                ctx.unknown.append({'line': 1, 'text': 'NX-OS response identifies a different VRF'})
        selector = None
        if command:
            value = command.split()[3 if query in s.NXOS_LOOKUPS else -1]
            if query in s.NXOS_LOOKUPS:
                selector = ('ip', str(ipaddress.ip_address(value)))
            elif query == 'mac_table_address':
                selector = ('mac', s.normalize_mac(value))
            elif query == 'mac_table_vlan':
                selector = ('vlan_id', int(value))
        if selector and any(row[selector[0]] != selector[1] for row in rows):
            ctx.unknown.append({'line': 1, 'text': 'NX-OS response does not match the lookup selector'})
        if ctx.unknown:
            ctx.state = 'unparsed'
    if (profile == 'cisco_nxos' and (table in s.NXOS_VRF_TABLE_QUERIES or table == 'ip_interface_v6')
            and (rows or ctx.state in ('ok', 'empty'))):
        pattern = (s.cisco_multicast.NXOS_ND_HEADING if table == 'nd_neighbor'
                   else s.ip_interfaces.NXOS_ADDRESS_HEADING)
        vrfs = set()
        for line in ctx.text.splitlines():
            match = re.fullmatch(pattern, line.strip())
            if match:
                vrfs.add(match[1] if table == 'nd_neighbor' else match[2])
        selected_vrf = command.rsplit(' vrf ', 1)[-1] if command and ' vrf ' in command else 'default'
        if vrfs != {selected_vrf}:
            ctx.state = 'unparsed'
            ctx.rows = rows = []
            ctx.unknown = [{'line': 1, 'text': 'NX-OS response VRF does not match the query scope'}]
    if facts['ios_scoped'] and ctx.rows and command:
        ctx.unknown.extend(s.ios_forwarding_scope(query, command, ctx.rows))
        if ctx.unknown:
            ctx.state = 'unparsed'


def interface_scope(s, ctx, profile, table, query):
    scoped_cisco = profile == 'cisco_nxos' or (
        profile == 'cisco_xe' and s.ios_ports.INTERFACE_QUERIES.get(table) == query and query is not None)
    if scoped_cisco and table not in s.NXOS_VRF_TABLE_QUERIES and ctx.filters and ctx.state in ('ok', 'incomplete') and any(
            row.get(key) != value for row in ctx.rows for key, value in ctx.filters.items()):
        ctx.state = 'unparsed'
        platform_name = 'NX-OS' if profile == 'cisco_nxos' else 'IOS XE'
        ctx.unknown.append({'line': 1, 'text': f'{platform_name} response identifies a different interface'})


def tables_families__OtherFamilies__partial_rows(self, s, ctx):
    profile, table = ctx.profile, ctx.table
    return bool(profile in ('cisco_nxos', 'cisco_xe') and table == 'stp_port_counters'
                or profile == 'cisco_xe' and table == 'stp_topology')


def tables_families__OtherFamilies__optional(self, s, ctx, optional):
    profile, table, query, facts = ctx.profile, ctx.table, ctx.query, ctx.facts
    if ((profile == 'cisco_nxos' and query in s.NXOS_NEIGHBOR_QUERIES)
            or (facts['ios_scoped'] and table == 'neighbor_l3')):
        optional.add('vlan_id')
    if profile in tables_families__IOS and table == 'neighbor_l3' and ctx.rows and all(row.get('state') == 'INCMP' for row in ctx.rows):
        optional.add('mac')
    if profile == 'cisco_nxos' and query == 'dhcp_snooping_binding':
        # A documented infinite static lease has no duration in seconds.
        optional.add('lease_seconds')


def tables_families__OtherFamilies__missing(self, s, ctx, missing):
    if ctx.facts['cisco_optics'] and ctx.rows:
        row = ctx.rows[0]
        if 'temperature_c' in missing and any(lane['temperature_c'] is not None for lane in row.get('lanes', [])):
            missing.remove('temperature_c')
        missing = sorted(set(missing) | set(row.get('missing_fields', [])))
    return missing


def tables_families__OtherFamilies__result_mid(self, s, ctx, result):
    if ctx.profile == 'cisco_ios' and ctx.table == 'lag_member' and ctx.state == 'empty':
        # An empty `show lacp internal` confirms that no channel groups are configured.
        # Member coverage remains incomplete for this response.
        result['coverage']['complete'] = False
        result['warnings'].append('no_channel_groups')


_query_source = None


def bind_engine(steps, *, family, family_step, table_step, join_early, join_late, narrow,
                normalized_query=None, query_source=None):
    """Expose the actual shared dispatchers, including the audited query, without copying their control flow."""
    global _table_steps, engine_tables___family, engine_tables___family_step, engine_tables___table_step
    global _query_source, engine_tables___table_join_early, engine_tables___table_join_late
    global engine_tables___table_narrow
    if query_source is None and normalized_query is None:
        raise TypeError("a normalized query is required")
    _table_steps = steps
    engine_tables___family = family
    engine_tables___family_step = family_step
    engine_tables___table_step = table_step
    _query_source = query_source if query_source is not None else SimpleNamespace(normalized_query=normalized_query)
    engine_tables___table_join_early = join_early
    engine_tables___table_join_late = join_late
    engine_tables___table_narrow = narrow


def __getattr__(name):
    if name == "engine_tables__normalized_query" and _query_source is not None:
        return _query_source.normalized_query
    raise AttributeError(name)


def engine_tables___role_steps():
    return _table_steps
