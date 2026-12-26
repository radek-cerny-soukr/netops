"""Fortinet: the steps of the normalized and planned reads that only FortiOS and FortiADC have.

engine_tables.py and engine_overview.py ask for a step by its name at a fixed point and hand over the engine, whose names
are read at each use, and the state `p` of one normalized read. STEPS lists the platforms that each step serves. Only
these two files import this module."""

from __future__ import annotations

from . import plugin_host

PLATFORMS = frozenset({"fortinet", "fortios", "fortiadc"})
_FORTIOS, _FORTIADC = frozenset({"fortinet"}), frozenset({"fortiadc"})
STEPS = {
    # one normalized read
    "refusals": PLATFORMS, "refused_result": PLATFORMS, "cli_refusal": _FORTIADC, "managed_identity": _FORTIOS,
    "read_state": _FORTIOS, "companion_read": _FORTIOS,
    # planned and overview reads
    "record_planned_scope": _FORTIOS, "overview_ssh": PLATFORMS, "planned_scope": _FORTIOS,
    "planned_result": _FORTIOS, "planned_membership": _FORTIOS,
}


def refusals(engine, p):
    return plugin_host.capability("fortios_vdom.VdomRefused", "fortinet", services=())


def refused_result(engine, p, exc):
    return engine._vdom_refused_table(p.profile, p.table, p.query, exc)


def cli_refusal(engine, p):
    if engine._fortiadc_diagnose_refused(p.command, p.cleaned):
        result = p.tables.parse(p.profile, p.table, p.query, '', status='permission_denied')
        return dict(result, error_code='permission_denied', reason='diagnose_not_permitted',
                    error=engine._fortiadc_diagnose_advice())
    return None


def managed_identity(engine, p):
    """A planned read of a managed switch whose answer does not belong to the planned switch or VDOM is refused."""
    if p.state in ('ok', 'empty') and engine._PLANNED_SOURCES.get() is not None:
        verdict = engine._planned_ft("managed_identity", table=p.table, query=p.query,
                                     serial=(p.parameters or {}).get('managed_switch'),
                                     found=p.holder.get('scope'), cleaned=p.cleaned)
        if verdict == 'identity_unverified':
            result = p.tables.parse(p.profile, p.table, p.query, '', status='unparsed')
            result['warnings'].append(verdict)
            return dict(result, error_code=verdict)
        if verdict == 'vdom_membership_unverified':
            refused = plugin_host.capability("fortios_vdom.VdomRefused", "fortinet", services=())
            return engine._vdom_refused_table(p.profile, p.table, p.query, refused(verdict, p.holder.get('scope') or {}))
    return None


def read_state(engine, p):
    return engine._planned_ft("local_stp_state", query=p.query, state=p.state, rc=p.rc)


def companion_read(engine, p):
    """Complete the VLANs of the local switch by its interface read; a finished result ends the read."""
    if p.query == 'local_switch_vlans' and p.state == 'ok':
        companion = plugin_host.read_catalogue().family.LOCAL_SWITCH_INTERFACE_COMMAND
        with engine._scope_capture():
            interface_rc, interface_output = engine._verified_read(p.auth, p.profile, companion)
        interface_output = engine._redact_output(interface_output, p.auth)
        p.cleaned = engine._planned_ft(
            "local_switch_text", cleaned=p.cleaned, interface_output=interface_output,
            interface_ok=lambda: engine.normalization.output_status(
                interface_output, rc=interface_rc, profile=p.profile, command=companion) == 'ok',
            max_bytes=engine._SSH_CAPTURE_MAX_BYTES)
        if p.cleaned is None:
            return p.tables.parse(p.profile, p.table, p.query, '', status='truncated')
    return None


def record_planned_scope(engine, active, profile, query, parameters, result, transport):
    engine._triage_plan("record_planned_scope", active=active, profile=profile, query=query,
                        parameters=parameters, result=result, transport=transport)


def overview_ssh(engine, auth, spec, scope, host):
    return engine._triage_plan("overview_ssh", auth=auth, spec=spec, scope=scope, host=host)


def planned_scope(engine, auth, query, status):
    """The verified scope of a planned read and a finished refusal, or None in its place."""
    return engine._planned_ft("planned_scope", status=status, inventory=auth.read_inventory, query=query)


def planned_result(engine, result, found):
    return engine._planned_ft("disabled_vdom_result", result=result, found=found)


def planned_membership(engine, profile, result):
    if (membership := engine._planned_ft("membership_record", result=result)) is not None:
        membership_query = plugin_host.capability("fortios_vdom.MEMBERSHIP_QUERY", "fortinet", services=())
        engine._check_planned_source(profile, membership_query, {})
        engine._record_planned_scope(profile, membership_query, {}, membership)
