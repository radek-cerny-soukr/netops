"""Family-specific hooks for the Helper table dispatcher outside the Fortinet plugin."""
from __future__ import annotations

import ipaddress
import re

from netops_core.read import tables as k
from . import plugin_host, tables as role

IOS = role.IOS_FORWARDING_PROFILES
VR_REFUSAL = 'vr only selects Switch Engine route and neighbor_l3 tables'
VRF_REFUSAL = 'vrf applies only to IOS and IOS XE neighbor_l3 and NX-OS L3 tables'
DHCP_REFUSAL = 'dhcp_binding requires a local IOS, IOS XE or NX-OS switch'
# The hooks of the Extreme and Linux plugins, asked at the place of each rule.
_extreme = plugin_host.family_layer('exos', 'read.tables_hooks_extreme')
_linux = plugin_host.family_layer('linux', 'read.tables_hooks_linux')
FAMILY_AF_TABLES = ('route', 'bgp_peer', 'ospf_neighbor', 'neighbor_l3')


class OtherFamilies:
    # ---- request ----------------------------------------------------------------------------------------------

    def claim(self, s, ask):
        return _extreme.claim(s, ask)

    def vr_applies(self, ask):
        return _extreme.vr_applies(ask)

    def local_request(self, s, ask):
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

    def address_family_served(self, ask):
        profile, table, family = ask.profile, ask.table, ask.address_family
        both = family in ('ipv4', 'ipv6')
        return bool(
            profile.startswith('juniper_junos') and table in ('ospf_neighbor', 'bgp_peer') and both
            or profile == 'arista_eos' and table in FAMILY_AF_TABLES and both
            or profile in IOS and table == 'neighbor_l3' and both
            or _extreme.address_family_served(ask, routing_query=role.exos_routing_query)
            or profile == 'cisco_nxos' and table in FAMILY_AF_TABLES and both
        )

    def vrf_applies(self, ask):
        return bool(ask.profile in IOS and ask.table == 'neighbor_l3'
                    or ask.profile == 'cisco_nxos'
                    and ask.table in ('route', 'neighbor_l3', 'ospf_neighbor', 'bgp_peer', 'ip_interface'))

    def table_request(self, s, ask):
        profile, table = ask.profile, ask.table
        if table == 'dhcp_binding':
            selected = _extreme.lease_request(s, ask)
            if selected is not None:
                return selected
            if profile not in IOS | {'cisco_nxos'} or ask.managed_switch is not None:
                raise ValueError(DHCP_REFUSAL)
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
        return _linux.table_request(s, ask)

    def port_tables(self, s, ask):
        profile, table = ask.profile, ask.table
        vlan_id, mac, ip, interface, managed_switch = ask.vlan_id, ask.mac, ask.ip, ask.interface, ask.managed_switch
        selected = _extreme.port_tables(s, ask)
        if selected is not None:
            return selected
        if profile == 'arista_eos' and (table in s.eos_ports.FIELDS or table == 'mac_entry'):
            if ip is not None or managed_switch is not None:
                raise ValueError('filter does not apply to this table')
            selected = s.eos_ports.request(table, vlan_id, mac, interface, ask.enabled_queries)
            if selected is not None:
                return selected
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

    def forwarding(self, ask):
        return ask.profile in IOS and ask.table in ('mac_entry', 'neighbor_l3')

    def forwarding_filter(self, s, ask):
        query, field = ('mac_table_interface', 'port') if ask.table == 'mac_entry' else ('ipv6_neighbors_interface', 'interface')
        kind = s.READ_QUERIES[ask.profile][query].slots['interface'].kind
        return field, k.port(s, s.validate_slot(ask.interface, kind))

    def interface_namer(self, s, ask):
        return _linux.interface_namer(s, ask)

    def forwarding_request(self, s, ask, filters, ipv6):
        return s.ios_forwarding_request(ask.table, filters, ask.interface, ask.vrf, ask.address_family, ipv6,
                                        ask.enabled_queries)

    def scoped_query(self, s, ask, query, key, filters):
        return _extreme.scoped_query(ask, query, key, filters)

    def enabled_request(self, s, ask, key, filters, ipv6):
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

    def routing_query(self, s, ask, query, filters):
        profile, table, family = ask.profile, ask.table, ask.address_family
        if family and profile.startswith('juniper_junos'):
            if table == 'ospf_neighbor' and family == 'ipv6':
                query = 'ospfv3_neighbors'
            if table == 'bgp_peer':
                filters['address_family'] = family
            return (query,)
        selected = _extreme.routing_query(s, ask)
        if selected is not None:
            return selected
        if family == 'ipv6' and profile == 'arista_eos':
            return ({'route': 'ipv6_route_lookup' if ask.ip else 'ipv6_route_table', 'neighbor_l3': 'ipv6_neighbors',
                     'bgp_peer': 'ipv6_bgp_summary', 'ospf_neighbor': 'ospfv3_neighbors'}[table],)
        if family == 'ipv6' and table != 'neighbor_l3':
            return ({'route': 'ipv6_route_lookup' if ask.ip else 'ipv6_route_table',
                     'bgp_peer': 'bgp_ipv6_summary', 'ospf_neighbor': 'ospfv3_neighbors'}[table],)
        return None

    def query_override(self, s, ask, query, filters):
        profile, table = ask.profile, ask.table
        if profile == 'juniper_junos' and (profile, table) in s.PRIVATE_BINDINGS:
            matches = [name for name in s.PRIVATE_BINDINGS[profile, table] if name in (ask.enabled_queries or ())]
            query = matches[0] if len(matches) == 1 else None
            if query == 'non_els_srx_mac' and 'vlan_id' in filters:
                # The documented source prints VLAN names only.
                raise ValueError('vlan_id filter does not apply to this source: the Junos non-ELS SRX/EX MAC table reports VLAN names, not ids')
            return (query,)
        return _linux.query_override(s, ask)

    def vr_query(self, s, ask, query, parameters):
        return _extreme.vr_query(s, ask, query, parameters)

    # ---- parse ------------------------------------------------------------------------------------------------

    def parse_state(self, s, ctx):
        profile, table, query, text, rc = ctx.profile, ctx.table, ctx.query, ctx.text, ctx.rc
        facts = ctx.facts
        if (profile, table, query) in s.CISCO_OPERATIONAL_TABLES and ctx.state == 'empty' and not ctx.entry.empty_allowed:
            ctx.state = 'unparsed'
        _extreme.parse_state(ctx)
        facts['ios_scoped'] = ios_scoped = profile in IOS and query in s.IOS_FORWARDING_TABLES
        if ios_scoped and ctx.state == 'empty' and table in ('mac_entry', 'dhcp_binding'):
            # A successful IOS MAC/snooping read prints a header even when no rows match.
            ctx.state = 'unparsed'
        if ios_scoped and ctx.state == 'ok' and rc in (0, None) and ctx.command:
            scope = re.search(r'\bvrf (\S+)', ctx.command)
            if scope and text.strip() == f'% VRF {scope[1]} does not exist.':
                ctx.state = 'not_applicable'
        facts['blank_lookup'] = blank_lookup = (profile, table, query) in s.route_ipv6.QUERIES and (
            ctx.state == 'empty' or ctx.state == 'ok' and s.route_ipv6.blank(text))
        if profile == 'cisco_nxos' and table == 'route' and query in ('ipv6_route_table', 'ipv6_route_table_vrf', 'ipv6_route_lookup', 'ipv6_route_lookup_vrf') and ctx.state == 'empty':
            ctx.state = 'unparsed'
        if profile == 'cisco_xe' and ctx.state == 'empty' and query in (
                'stp_detail', 'stp_interface_detail', 'cdp_neighbor_interface', 'lldp_neighbor_interface',
                'power_inline_detail', 'interface_transceiver'):
            ctx.state = 'unparsed'
        if profile == 'cisco_nxos' and query in s.NXOS_SCOPED_TABLES and ctx.state == 'empty':
            # These commands display a header even when no rows match.
            ctx.state = 'unparsed'
        if blank_lookup:
            # A blank capture, or one holding only the prompt framing, is not the recognized
            # "% Network not in table" answer: no route is shown.
            ctx.state = 'unparsed'
        facts['cisco_optics'] = profile in ('cisco_nxos', 'cisco_xe') and table == 'optics_port' and query == 'interface_transceiver'

    def early_answer(self, s, ctx):
        if ctx.profile == 'cisco_nxos' and ctx.query == 'interface_transceiver' and ctx.state == 'ok':
            if s.nxos_dom_not_applicable(ctx.text) and (
                    not ctx.filters or ctx.filters.get('port') == ctx.text.strip().splitlines()[0].strip()):
                return k.answer(s, ctx, 'not_applicable')
        return None

    def late_answer(self, s, ctx):
        return _extreme.late_answer(s, ctx)

    def accepted_exit(self, s, ctx):
        return s.exos_exit_250(ctx.profile, ctx.rc, ctx.text)

    def parser_for(self, s, ctx, parser):
        return _extreme.parser_for(s, ctx, parser)

    def parse_rows(self, s, ctx, parser):
        if ctx.table == 'port_vlan':
            return s.port_vlan.parse(ctx.profile, ctx.query, ctx.text)
        return None

    def rows_fixup(self, s, ctx):
        _extreme.rows_fixup(ctx)
        if ctx.table == 'vlan' and ctx.profile in ('cisco_ios', 'cisco_xe'):
            for row in ctx.rows:
                if not row['ports']:
                    row['ports'] = None

    def incomplete(self, s, ctx):
        rows = ctx.rows
        if ctx.facts['cisco_optics'] and rows and rows[0]['state'] in ('partial', 'incomplete'):
            return True
        return bool(rows and ctx.unknown and ctx.profile in ('cisco_ios', 'cisco_xe') and ctx.table == 'flash_capacity')

    def scope_checks(self, s, ctx):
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
        _extreme.scope_checks(ctx)
        scoped_cisco = profile == 'cisco_nxos' or (
            profile == 'cisco_xe' and s.ios_ports.INTERFACE_QUERIES.get(table) == query and query is not None)
        if scoped_cisco and table not in s.NXOS_VRF_TABLE_QUERIES and ctx.filters and ctx.state in ('ok', 'incomplete') and any(
                row.get(key) != value for row in ctx.rows for key, value in ctx.filters.items()):
            ctx.state = 'unparsed'
            platform_name = 'NX-OS' if profile == 'cisco_nxos' else 'IOS XE'
            ctx.unknown.append({'line': 1, 'text': f'{platform_name} response identifies a different interface'})

    def partial_rows(self, s, ctx):
        profile, table = ctx.profile, ctx.table
        return bool(profile in ('arista_eos', 'cisco_nxos', 'cisco_xe') and table == 'stp_port_counters'
                    or profile == 'cisco_xe' and table == 'stp_topology')

    def optional(self, s, ctx, optional):
        profile, table, query, facts = ctx.profile, ctx.table, ctx.query, ctx.facts
        _extreme.optional(ctx, optional)
        if ((profile == 'cisco_nxos' and query in s.NXOS_NEIGHBOR_QUERIES)
                or (facts['ios_scoped'] and table == 'neighbor_l3')):
            optional.add('vlan_id')
        if profile in IOS and table == 'neighbor_l3' and ctx.rows and all(row.get('state') == 'INCMP' for row in ctx.rows):
            optional.add('mac')
        if profile == 'cisco_nxos' and query == 'dhcp_snooping_binding':
            # A documented infinite static lease has no duration in seconds.
            optional.add('lease_seconds')

    def missing(self, s, ctx, missing):
        if ctx.facts['cisco_optics'] and ctx.rows:
            row = ctx.rows[0]
            if 'temperature_c' in missing and any(lane['temperature_c'] is not None for lane in row.get('lanes', [])):
                missing.remove('temperature_c')
            missing = sorted(set(missing) | set(row.get('missing_fields', [])))
        return missing

    def result_early(self, s, ctx, result):
        _extreme.result_early(ctx, result)

    def result_mid(self, s, ctx, result):
        if ctx.profile == 'cisco_ios' and ctx.table == 'lag_member' and ctx.state == 'empty':
            # An empty `show lacp internal` confirms that no channel groups are configured.
            # Member coverage remains incomplete for this response.
            result['coverage']['complete'] = False
            result['warnings'].append('no_channel_groups')

    def result_late(self, s, ctx, result):
        if ctx.facts['blank_lookup']:
            result['warnings'].append('blank_output_not_a_route_answer')
