"""The part of the endpoint location that only Linux has: its catalogue names and the edge of a bridge.

The Helper asks for a property or a step by its name at a fixed point."""

from __future__ import annotations

# The catalogue equivalents of the ARP/ND caches and of the MAC table of a network device.
L3_QUERY = 'neighbors'
L3_QUERIES = (L3_QUERY,)
MAC_QUERY = 'bridge_fdb'


def edge_unobserved(auth, mac_reader, findings, observations, macs):
    # A Linux neighbor cache names the host-facing interface, not a bridge
    # egress port. A self/static-only FDB cannot turn that observation into
    # proof that the endpoint is absent from the attached network. An edge
    # established on another switch already supplies that missing location.
    return (mac_reader(auth)
            and not any(item['edge'] for item in findings)
            and any(o['vantage'] == auth.alias and o.get('mac') in macs for o in observations)
            and not any(f['vantage'] == auth.alias for f in findings))
