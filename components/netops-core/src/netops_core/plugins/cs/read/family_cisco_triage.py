"""Cisco: the steps of the diagnostics that only IOS, IOS XE and NX-OS have.

The role asks for a step by its name at a fixed point and hands over the engine, whose names are read at each use."""

from __future__ import annotations

PLATFORMS = frozenset({"cisco_ios", "cisco_xe", "cisco_nxos"})
CLASSIFIED_OUTPUT = True


def __getattr__(name):
    # The runbooks load with the first read of this name, not with the module.
    if name != "DIAGNOSTICS":
        raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
    from . import hdiag
    DIAGNOSTICS = {
        "triage_health": PLATFORMS,
        "triage_routing": frozenset(hdiag.triage_routing__CISCO_RUNBOOK_TESTED),
        "triage_flow": frozenset(hdiag.triage_routing__CISCO_RUNBOOK_TESTED),
        "wifi_triage": frozenset({"cisco_xe"}),
        "triage_port": frozenset(hdiag.triage_routing__CISCO_RUNBOOK_TESTED),
    }
    return globals().setdefault(name, DIAGNOSTICS)


def vantage_name(platform, tool):
    if tool == "triage_health":
        tool += "_" + platform.removeprefix("cisco_")
    return tool


def health_profile(auth, triage, clock):
    """The number of planned reads and the run of the health check."""
    profile = auth.ssh_platform
    queries = {
        "cisco_ios": triage.IOS_HEALTH_QUERIES,
        "cisco_xe": triage.XE_HEALTH_QUERIES,
        "cisco_nxos": triage.NXOS_HEALTH_QUERIES,
    }[profile]
    check_ha = profile == "cisco_xe" and any(query in auth.enabled_queries for query in triage.C9800_HA_QUERIES)
    total = len(queries) + (len(triage.C9800_HA_QUERIES) if check_ha else 0)
    if profile == "cisco_nxos":
        return total, lambda read: triage.run_nxos(read, clock)
    return total, lambda read: triage.run_ios_health(profile, read, clock, check_c9800_ha=check_ha)


def routing_runbook(engine, auth, address, vrf, sla_id):
    if sla_id is not None and (type(sla_id) is not int or not 1 <= sla_id <= 2147483647):
        raise ValueError("sla_id must be a positive operation identifier")
    return engine._cisco_runbook(auth, "triage_routing", address=address, vrf=vrf, sla_id=sla_id)


def triage_flow(engine, auth, interface, flow):
    if interface is None:
        raise ValueError("interface is required for Cisco triage_flow")
    return engine._cisco_runbook(auth, "triage_flow", interface=interface, **flow)


def triage_wifi(engine, auth, triage, mac, ip, summary, name, history_limit, history_offset):
    triage.validate_history(history_limit, history_offset)
    if not triage.valid_mac(mac) or ip is not None or name is not None:
        raise ValueError("invalid_argument: Catalyst 9800 wifi_triage requires one client MAC")
    return triage.run_c9800(lambda query, parameters: engine._c9800_triage_read(auth, query, parameters),
                           mac, auth.alias, summary=summary)


def triage_port(engine, auth, triage, interface, domain):
    if domain != 's0':
        raise ValueError('domain applies only to Switch Engine triage_port')
    return engine._cisco_runbook(auth, "triage_port", interface=interface)
