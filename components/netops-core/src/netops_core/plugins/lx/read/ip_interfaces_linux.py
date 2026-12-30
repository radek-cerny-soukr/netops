"""The additional reads of the `ip_interface` table of a Linux host."""
from __future__ import annotations

import ipaddress
import re

from netops_core.read.ip_interfaces import gateways

# The read of the links goes before the read of the routes: (query, table).
LINKS = ('links', 'interface')
# Routes that cannot all be parsed still supply the gateways that were recognized.
PARTIAL_QUERY = 'routes'
JOINS = {'linux': (PARTIAL_QUERY, 'route', gateways)}


def join_queries(enabled_queries):
    return tuple(query for query in (LINKS[0], PARTIAL_QUERY) if query in enabled_queries)


def link_addresses(rows, links):
    """Join the printed MAC and administrative state by the Linux interface name."""
    for row in rows:
        matches = [link for link in links if link['name'] == row['interface']]
        if len(matches) == 1:
            row['mac'] = matches[0]['mac']
            row['admin_status'] = matches[0]['admin_status']


def joins(routes):
    return ((*LINKS, link_addresses), routes)


def partial_routes(result, unparsed):
    """Only unknown defaults can affect the gateway join."""
    defaults = [line['text'].strip() for line in unparsed
                if re.match(r'default(?:\s|$)', line['text'].strip())]
    if defaults:
        result['warnings'].append('routes_partial')
        devices = [set(re.findall(r'(?:^|\s)dev\s+(\S+)', line)) for line in defaults]
        affected = set().union(*devices)
        # A multipath default has no device in its header. Its unreadable hop
        # can affect any IPv4 interface, including one with a known next hop.
        unscoped = any(not names for names in devices)
        ipv4_rows = [row for row in result['records'] if ipaddress.ip_address(row['ip']).version == 4]
        if unscoped:
            for row in ipv4_rows:
                row['gateway'] = None
        if any(row['gateway'] is None and (unscoped or row['interface'] in affected) for row in ipv4_rows):
            result['coverage'].setdefault('warnings', []).append('routes_partial')
