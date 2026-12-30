"""FortiOS and FortiSwitch neighbor, MAC and LLDP tables, the FortiADC IPv6 neighbors and the FortiOS lines of a BGP summary.

`tables` provides the record shape and line scanners of the role."""
from __future__ import annotations

import ipaddress
import re
from functools import partial

from netops_core.read.tables import MAC, vlan

IPV6_ROUTE_QUERIES = (('fortinet', 'route', 'ipv6_route_lookup'),)


def optional_fields():
    return {'fortinet': {'ip_interface_v6': {'admin_status', 'oper_status'}},
            'fortiadc': {'neighbor_l3': {'vlan_id'}}}


def register_bindings(bindings, managed_tables):
    bindings['fortinet'] = {'neighbor_l3': 'arp_table', 'neighbor_l3_v6': 'ipv6_neighbors', 'route': 'route_lookup',
                            'route_v6': 'ipv6_route_lookup', 'route_all': 'routing_table', **managed_tables}


def register_parsers(bindings, parsers, queries, *, lookup, lookup_v6, routes_v6, parse, table_parsers):
    """Complete the local catalogue after registration of the managed table sources."""
    queries['fortinet', 'route', 'route_lookup'] = lookup
    queries[IPV6_ROUTE_QUERIES[0]] = lookup_v6
    queries['fortinet', 'route', 'ipv6_routing_table'] = routes_v6
    bindings['fortinet'].update(ospf_neighbor='ospf_neighbors', bgp_peer='bgp_summary', lag='lacp_detail',
                                stp_port='local_stp_ports', port_vlan='local_switch_vlans',
                                ip_interface_v6='ipv6_interface_addresses')
    parsers['fortinet'] = parse
    bindings.setdefault('fortiadc', {}).update(neighbor_l3_v6='ipv6_neighbors')
    queries['fortiadc', 'neighbor_l3', 'ipv6_neighbors'] = (
        lambda table, text: _fortiadc_ipv6_neighbors(table, text, tables=table_parsers()))


# Layouts of the common BGP summary parser that FortiOS prints: the IOS columns under a VRF heading.
BGP_STYLES = ('fortinet',)


def bind_bgp(style, summary, parse_peer):
    """FortiOS uses State/PfxRcd below its own VRF heading and ends with a neighbor count."""
    if style not in BGP_STYLES:
        return None
    summary.vrf = 'default'

    def header(raw, value):
        match = re.fullmatch(r'VRF (\S+?)(?:\((\d+)\))? BGP router identifier .*', value)
        if match:
            summary.vrf = 'default' if match[1] in ('0', 'default') else match[1]
            return True
        return bgp_neighbor_total(style, value)

    return header, partial(parse_peer, count=True)


def bgp_neighbor_total(style, value):
    """True for the FortiOS line that closes a BGP summary."""
    return bool(style in BGP_STYLES and re.fullmatch(r'Total number of neighbors \d+', value))


def fortinet(table, text, *, tables):
    pending = [None]
    def row(value):
        if table == 'neighbor_l3':
            m = re.fullmatch(r'ifindex=\d+ ifname=(\S+) (\S+) ('+MAC+r') state=\S+.*', value)
            if m:
                return tables.record(table, ip=str(ipaddress.ip_address(m[2])), mac=tables.normalize_mac(m[3]), interface=m[1], vlan_id=vlan(m[1]))
            return tables.neighbor_line(value, 'fortinet')
        if table == 'mac_entry':
            m = re.fullmatch(r'MAC:\s*('+MAC+r')\s+VLAN:\s*(\d+)\s+(Port|Trunk):\s*([^\s(]+)\s*\((?:port|trunk)-id\s+\d+\)', value)
            if m:
                r = tables.record(table, mac=tables.normalize_mac(m[1]), vlan_id=int(m[2]), port=m[4],
                           type='trunk' if m[3] == 'Trunk' else None)
                pending[0] = r
                return r
            m = re.fullmatch(r'Flags:\s*0x[0-9a-fA-F]+\s*\[([^\]]*)\]', value)
            if m and pending[0]:
                if pending[0]['type'] != 'trunk':
                    flags = m[1].split()
                    pending[0]['type'] = 'dynamic' if 'dynamic' in flags else 'static' if 'static' in flags else None
                return []
        if table == 'lldp_neighbor':
            m = re.fullmatch(r'(port\d+(?:\.\d+)?)\s+(\S+)\s+(\S+)\s+(\S+)\s*(.*)', value)
            if m:
                return tables.record(table, local_port=m[1], neighbor=m[4], neighbor_port=m[3], capabilities=m[5] or None)
        return None
    return tables.lines(text, row, (r'Address\s+Age\(min\)\s+Hardware Addr\s+Interface',
                            r'Managed Switch\s*:\s*[A-Z0-9]+\s+\d+', r'flag bit (?:pattern|Mask):\s*0x[0-9a-fA-F]+',
                            r'(?:vlan|port-id|trunk-id) map:\s*\d+-\d+',
                            r'Port\s+Chassis ID\s+Port ID\s+System Name(?:\s+Capabilities)?', r'No LLDP neighbors found\.?'))


def _fortiadc_ipv6_neighbors(table, text, *, tables):
    header = r'Address\s+Age\(min\)\s+Hardware Addr\s+Interface'
    row_pattern = re.compile(r'(\S+)\s+(\d{1,9}|-)\s+(' + MAC + r')\s+([A-Za-z0-9][A-Za-z0-9_.-]{0,62})')

    def row(value):
        match = row_pattern.fullmatch(value)
        if match is None:
            return None
        try:
            address = ipaddress.IPv6Address(match[1])
        except ValueError:
            return None
        if address.scope_id is not None and not address.is_link_local:
            return None
        return {
            **tables.record(table, ip=str(address).partition('%')[0], mac=tables.normalize_mac(match[3]), interface=match[4]),
            'age_minutes': None if match[2] == '-' else int(match[2]),
        }

    first = next((line.strip() for line in text.splitlines() if line.strip()), '')
    if re.fullmatch(header, first) is None:
        return [], [{'line': 1, 'text': 'missing IPv6 Neighbor Discovery table header'}]
    return tables.lines(text, row, (header,))


# Each step runs only at its named point in the authorized normalized read.
PLATFORMS = frozenset({"fortinet", "fortios", "fortiadc"})
_FORTIOS = frozenset({"fortinet"})
STEPS = {
    "refusals": PLATFORMS, "refused_result": PLATFORMS, "cli_refusal": frozenset({"fortiadc"}),
    "managed_identity": _FORTIOS, "read_state": _FORTIOS, "companion_read": _FORTIOS,
}


def refusals(s, p):
    return s.refusal_type()


def refused_result(s, p, exc):
    return s.refused_table(p.profile, p.table, p.query, exc)


def cli_refusal(s, p):
    if s.diagnose_refused(p.command, p.cleaned):
        result = p.tables.parse(p.profile, p.table, p.query, '', status='permission_denied')
        return dict(result, error_code='permission_denied', reason='diagnose_not_permitted',
                    error=s.diagnose_advice())
    return None


def managed_identity(s, p):
    """Refuse a planned read when the answer does not prove both the serial and the VDOM."""
    if p.state in ('ok', 'empty') and s.planned_active():
        verdict = s.planned("managed_identity", table=p.table, query=p.query,
                            serial=(p.parameters or {}).get('managed_switch'),
                            found=p.holder.get('scope'), cleaned=p.cleaned)
        if verdict == 'identity_unverified':
            result = p.tables.parse(p.profile, p.table, p.query, '', status='unparsed')
            result['warnings'].append(verdict)
            return dict(result, error_code=verdict)
        if verdict == 'vdom_membership_unverified':
            refused = s.refusal_type()
            return refused_result(s, p, refused(verdict, p.holder.get('scope') or {}))
    return None


def read_state(s, p):
    return s.planned("local_stp_state", query=p.query, state=p.state, rc=p.rc)


def companion_read(s, p):
    """Complete local VLANs with the verified interface read, subject to the combined capture limit."""
    if p.query == 'local_switch_vlans' and p.state == 'ok':
        companion = s.catalogue().family.LOCAL_SWITCH_INTERFACE_COMMAND
        interface_rc, interface_output = s.read_companion(companion)
        p.cleaned = s.planned(
            "local_switch_text", cleaned=p.cleaned, interface_output=interface_output,
            interface_ok=lambda: s.output_status(
                interface_output, rc=interface_rc, profile=p.profile, command=companion) == 'ok',
            max_bytes=s.capture_limit())
        if p.cleaned is None:
            return p.tables.parse(p.profile, p.table, p.query, '', status='truncated')
    return None
