"""Family-specific hooks for the Helper table dispatcher outside the Fortinet plugin."""
from __future__ import annotations

from netops_core import registry
from netops_core.api import Family
from netops_core.registry import layer
from . import plugin_host, tables as role


def _hfam():
    return registry.layer(Family.CISCO, "read.hfam")


_hfam().bind_tables(role)
VR_REFUSAL = 'vr only selects Switch Engine route and neighbor_l3 tables'
VRF_REFUSAL = _hfam().tables_families__VRF_REFUSAL
DHCP_REFUSAL = _hfam().tables_families__DHCP_REFUSAL
# The hooks of the Extreme and Linux plugins, asked at the place of each rule.
_extreme = plugin_host.family_layer('exos', 'read.tables_hooks_extreme')
_linux = plugin_host.family_layer('linux', 'read.tables_hooks_linux')
FAMILY_AF_TABLES = ('route', 'bgp_peer', 'ospf_neighbor', 'neighbor_l3')
_ar = layer(Family.ARISTA, 'read.htab')
_ju = layer(Family.JUNIPER, 'read.htab')


class OtherFamilies:
    # ---- request ----------------------------------------------------------------------------------------------

    def claim(self, s, ask):
        return _extreme.claim(s, ask)

    def vr_applies(self, ask):
        return _extreme.vr_applies(ask)

    def local_request(self, s, ask):
        return _hfam().tables_families__OtherFamilies__local_request(self, s, ask)

    def address_family_served(self, ask):
        return bool(
            _ju.address_family_served(ask)
            or _ar.address_family_served(ask, FAMILY_AF_TABLES)
            or _hfam().tables_families__OtherFamilies__address_family_served(self, ask)
            or _extreme.address_family_served(ask, routing_query=role.exos_routing_query)
            or _hfam().nxos_address_family_served(ask, FAMILY_AF_TABLES)
        )

    def vrf_applies(self, ask):
        return _hfam().tables_families__OtherFamilies__vrf_applies(self, ask)

    def table_request(self, s, ask):
        if ask.table == 'dhcp_binding':
            selected = _extreme.lease_request(s, ask)
            if selected is not None:
                return selected
            return _hfam().tables_families__OtherFamilies__table_request(self, s, ask)
        return _linux.table_request(s, ask)

    def port_tables(self, s, ask):
        selected = _extreme.port_tables(s, ask)
        if selected is not None:
            return selected
        selected = _ar.port_tables(s.eos_ports, ask)
        if selected is not None:
            return selected
        return _hfam().tables_families__OtherFamilies__port_tables(self, s, ask)

    def forwarding(self, ask):
        return _hfam().tables_families__OtherFamilies__forwarding(self, ask)

    def forwarding_filter(self, s, ask):
        return _hfam().tables_families__OtherFamilies__forwarding_filter(self, s, ask)

    def interface_namer(self, s, ask):
        return _linux.interface_namer(s, ask)

    def forwarding_request(self, s, ask, filters, ipv6):
        return _hfam().tables_families__OtherFamilies__forwarding_request(self, s, ask, filters, ipv6)

    def scoped_query(self, s, ask, query, key, filters):
        return _extreme.scoped_query(ask, query, key, filters)

    def enabled_request(self, s, ask, key, filters, ipv6):
        return _hfam().tables_families__OtherFamilies__enabled_request(self, s, ask, key, filters, ipv6)

    def routing_query(self, s, ask, query, filters):
        selected = _ju.routing_query(ask, query, filters)
        if selected is not None:
            return selected
        selected = _extreme.routing_query(s, ask)
        if selected is not None:
            return selected
        selected = _ar.routing_query(ask)
        if selected is not None:
            return selected
        return _hfam().tables_families__OtherFamilies__routing_query(self, s, ask, query, filters)

    def query_override(self, s, ask, query, filters):
        selected = _ju.query_override(s.PRIVATE_BINDINGS, ask, filters)
        if selected is not None:
            return selected
        return _linux.query_override(s, ask)

    def vr_query(self, s, ask, query, parameters):
        return _extreme.vr_query(s, ask, query, parameters)

    # ---- parse ------------------------------------------------------------------------------------------------

    def parse_state(self, s, ctx):
        profile, table, query, text, rc = ctx.profile, ctx.table, ctx.query, ctx.text, ctx.rc
        facts = ctx.facts
        _hfam().tables_families__OtherFamilies__parse_state(self, s, ctx)
        _extreme.parse_state(ctx)
        _hfam().ios_parse_state(s, ctx, profile, table, query, text, rc, facts)
        facts['blank_lookup'] = blank_lookup = (profile, table, query) in s.route_ipv6.QUERIES and (
            ctx.state == 'empty' or ctx.state == 'ok' and s.route_ipv6.blank(text))
        _hfam().scoped_parse_state(s, ctx, profile, table, query)
        if not _ar.parse_state(ctx) and blank_lookup:
            # A blank capture, or one holding only the prompt framing, is not the recognized
            # "% Network not in table" answer: no route is shown.
            ctx.state = 'unparsed'
        _hfam().optics_state(facts, profile, table, query)

    def early_answer(self, s, ctx):
        return _hfam().tables_families__OtherFamilies__early_answer(self, s, ctx)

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
        _hfam().tables_families__OtherFamilies__rows_fixup(self, s, ctx)

    def incomplete(self, s, ctx):
        return _hfam().tables_families__OtherFamilies__incomplete(self, s, ctx)

    def scope_checks(self, s, ctx):
        profile, table, query = ctx.profile, ctx.table, ctx.query
        _hfam().tables_families__OtherFamilies__scope_checks(self, s, ctx)
        _extreme.scope_checks(ctx)
        _hfam().interface_scope(s, ctx, profile, table, query)

    def partial_rows(self, s, ctx):
        return bool(_ar.partial_rows(ctx) or _hfam().tables_families__OtherFamilies__partial_rows(self, s, ctx))

    def optional(self, s, ctx, optional):
        _extreme.optional(ctx, optional)
        _hfam().tables_families__OtherFamilies__optional(self, s, ctx, optional)

    def missing(self, s, ctx, missing):
        return _hfam().tables_families__OtherFamilies__missing(self, s, ctx, missing)

    def result_early(self, s, ctx, result):
        _extreme.result_early(ctx, result)

    def result_mid(self, s, ctx, result):
        _hfam().tables_families__OtherFamilies__result_mid(self, s, ctx, result)

    def result_late(self, s, ctx, result):
        if ctx.facts['blank_lookup']:
            result['warnings'].append('blank_output_not_a_route_answer')
