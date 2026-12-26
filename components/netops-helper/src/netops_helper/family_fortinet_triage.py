"""Fortinet: the steps of one diagnostic read that only FortiOS has, and those of FortiADC (FORTIADC).

engine_triage.py asks for a step by its name at a fixed point and hands over the engine, whose names are read at each
use, and the state `p` of the read. Only engine_triage.py imports this module."""

from __future__ import annotations

from types import SimpleNamespace

from . import plugin_host, wifi_parse

PLATFORMS = frozenset({"fortinet"})
# They run the common plan of engine_triage.py, so this file has no step of these names.
DIAGNOSTICS = dict.fromkeys(("triage_health", "triage_routing", "triage_flow", "wifi_triage"), PLATFORMS)


def prepare(engine, p):
    """The verified scope of the read; a finished refusal ends the read before the device is contacted."""
    p.index, p.extras, p.context_read = None, (), False
    p.found = engine._triage_plan("scope_found", holder=p.holder, normalized=p.normalized, query=p.query)
    p.global_read = engine._triage_plan("global_context_read", found=p.found, query=p.query, sequence=p.sequence)
    p.membership = engine._membership_commands(p.auth, p.normalized, p.query, None) if not p.sequence else ()
    if engine._triage_plan("admin_refused", holder=p.holder, found=p.found, query=p.query, membership=p.membership,
                           refused_commands=engine._vdom_admin_refused_commands()):
        advice = plugin_host.capability("fortios_vdom.ADVICE", "fortinet", services=())
        code = plugin_host.capability("fortios_vdom.VDOM_ADMIN_GLOBAL", "fortinet", services=())
        return engine._triage_plan("vdom_admin_refusal", normalized=p.normalized, query=p.query, found=p.found,
                                   global_read=p.global_read, error=advice[code])
    return None


def scoped_read(engine, p):
    """The exit status and output of a read inside a VDOM or global context; None leaves the read to the common step."""
    scoped = engine._triage_plan(
        "context_read", holder=p.holder, found=p.found, global_read=p.global_read, command=p.command,
        commands=p.commands, sequence=p.sequence, membership=p.membership,
        global_reader=lambda vdom: engine._global_context_read(p.auth, p.normalized, p.command, vdom),
        vdom_reader=lambda vdom, parts, extra: engine._vdom_context_read(
            p.auth, p.normalized, vdom, parts, sequence=p.sequence, extra=extra))
    if scoped is None:
        return None
    rc, output, p.index, p.extras, p.context_read = scoped
    return rc, output


def refusals():
    return plugin_host.capability("fortios_vdom.VdomRefused", "fortinet", services=())


def refused_result(engine, p, refused):
    return engine._triage_plan("refused_result", refused=refused, holder=p.holder, found=p.found,
                               normalized=p.normalized, query=p.query, global_read=p.global_read)


def raw_text(engine, p):
    return engine._triage_plan("redact_ipsec", normalized=p.normalized, query=p.query, output=p.output)


def cli_refusal(engine, p):
    return engine._triage_plan("diagnose_refusal", normalized=p.normalized, query=p.query, rc=p.rc, command=p.command,
                               cleaned=p.cleaned, found=p.found, index=p.index, global_read=p.global_read,
                               in_context=p.context_read)


def cleaned_text(engine, p):
    from .read_policy import render_read_sequence

    cleaned = p.cleaned
    if p.query in wifi_parse.PARSERS:
        sequence_filter = render_read_sequence(p.normalized, p.query, p.parameters, engine._read_inventory(p.auth))[2] \
            if p.sequence else {}
        if sequence_filter.get("mac_literal") and cleaned.strip():
            cleaned = plugin_host.family_layer("fortinet", "read.wifi_parsers").filter_events_by_mac(
                cleaned, sequence_filter["mac_literal"])[0]
        if p.query == "wifi_ap_status" and engine._OVERVIEW_BUDGET.get() is None:
            engine._remember_wtp_ids(p.auth, [item["serial"] for item in wifi_parse.summarize(p.query, cleaned)["records"]])
    return cleaned


def result_fields(engine, p):
    owners = engine._triage_plan("vdom_owners", extras=p.extras, redact=lambda text: engine._redact_output(text, p.auth),
                                 refused_text=lambda text: engine._cli_refused(p.normalized, text))
    return engine._triage_plan("vdom_result_fields", found=p.found, query=p.query, index=p.index,
                               global_read=p.global_read, in_context=p.context_read, owners=owners)


def _adc_cli_refusal(engine, p):
    """A refused command that the account may not run; None leaves any other refusal to the common step."""
    refused = {"ok": False, "platform": p.normalized, "query": p.query, "rc": p.rc, "reason": "permission_denied",
               "error_code": "permission_denied"}
    if engine._fortiadc_diagnose_refused(p.command, p.cleaned):
        return {**refused, "detail": "diagnose_not_permitted"}
    if p.auth.account_role == "read-only":
        with plugin_host.converting():
            if plugin_host.read_catalogue().adc_interface_exec_refusal(p.command, p.cleaned) is not None:
                return refused
    return None


# FortiADC runs the common course of every diagnostic; triage_slb has its own run in the plugin.
FORTIADC = SimpleNamespace(PLATFORMS=frozenset({"fortiadc"}), DIAGNOSTICS={}, cli_refusal=_adc_cli_refusal)
