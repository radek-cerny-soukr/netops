"""Arista EOS: the step of the normalized table reads that only EOS has.

engine_tables.py asks for a step by its name at a fixed point and hands over the request `ask`, the refusal type
and the MAC query selector. STEPS lists the platforms that each step serves."""

from __future__ import annotations

PLATFORMS = frozenset({"arista_eos"})
STEPS = {"preflight": PLATFORMS}


def preflight(ask, *, policy_scope_error, mac_queries):
    if ask.table == 'mac_entry' and ask.query not in ask.auth.enabled_queries:
        raise policy_scope_error('SSH query is not enabled for this target; the MAC read needs one of: '
                                 + ', '.join(mac_queries(ask.vlan_id, ask.mac, ask.interface)))
