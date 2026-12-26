"""Junos: the steps of the diagnostics that only Junos has.

engine_triage.py asks for a step by its name at a fixed point and hands over the engine, whose names are read at each
use. Only engine_triage.py imports this module."""

from __future__ import annotations

from .query_catalog.junos import PROFILES

PLATFORMS = PROFILES
DIAGNOSTICS = {
    "triage_health": PLATFORMS,
    "triage_routing": PLATFORMS,
    "triage_port": frozenset({"juniper_junos_els"}),
}
CLASSIFIED_OUTPUT = True


def vantage_scope(tool, sees, does_not_see):
    if tool == "triage_health":
        sees = "Junos routing-engine resources, environment, active alarms and NTP state"
        does_not_see = "client traffic and the path beyond the device"
    elif tool == "triage_routing":
        sees = "Junos active routes for the selected address and reported OSPF and BGP neighbor state"
        does_not_see = "packets on the path"
    return sees, does_not_see


def triage_health(engine, auth, triage, clock):
    return engine._junos_triage(auth, "triage_health", lambda read: triage.run_junos(
        auth.ssh_platform, read, clock), total=6)


def triage_routing(engine, auth, triage, clock, address):
    auth.require_ssh_query(auth.ssh_platform, "route_lookup")
    return engine._junos_triage(auth, "triage_routing", lambda read: triage.run_junos(
        auth.ssh_platform, read, clock, address), total=4)


def triage_port(engine, auth, triage, interface, domain):
    platform = auth.ssh_platform
    if domain != 's0':
        raise ValueError('domain applies only to Switch Engine triage_port')
    from .read_policy import _validate_slot
    _validate_slot(interface, 'junos_physical_interface')
    engine._ssh_read_state(auth, platform, 'interface_details', {'interface': interface})

    def read_raw(query, parameters):
        if query not in auth.enabled_queries:
            return {'ok': False, 'status': 'permission_denied', 'query': query}
        max_bytes = 48000 if query == 'interface_details' else 16000
        return engine.ssh_read(auth, platform, query, parameters, 0, max_bytes)

    return {'target': auth.alias, 'platform': platform, **triage.run_junos(interface, read_raw)}
