"""Arista EOS: the step of the normalized table reads that only EOS has.

engine_tables.py asks for a step by its name at a fixed point and hands over the engine, the services `s` and the request
`ask` of a whole table. STEPS lists the platforms that each step serves. Only engine_tables.py imports this module."""

from __future__ import annotations

PLATFORMS = frozenset({"arista_eos"})
STEPS = {"preflight": PLATFORMS}


def preflight(engine, s, ask):
    if ask.table == 'mac_entry' and ask.query not in ask.auth.enabled_queries:
        from .eos_ports import mac_queries
        raise engine.PolicyScopeError('SSH query is not enabled for this target; the MAC read needs one of: '
                                      + ', '.join(mac_queries(ask.vlan_id, ask.mac, ask.interface)))
