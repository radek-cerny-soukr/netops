"""The additional reads of the `ip_interface` table of a Linux host."""
from __future__ import annotations

# The read of the links goes before the read of the routes: (query, table).
LINKS = ('links', 'interface')
# Routes that cannot all be parsed still supply the gateways that were recognized.
PARTIAL_QUERY = 'routes'


def join_queries(enabled_queries):
    return tuple(query for query in ('links', 'routes') if query in enabled_queries)
