"""Junos decisions in the Helper's reads, configuration captures and diagnostics."""

from functools import partial
from types import SimpleNamespace

from netops_core.transport_lanes import TRANSPORT_EXEC as _TRANSPORT_EXEC

from . import family_junos_config, family_junos_engine, family_junos_page, family_junos_tables
from . import family_junos_transport, family_junos_triage, junos_poe, junos_redundancy
from .family_junos_config_rules import PLATFORMS
from .family_junos_engine import _is_junos_traceroute, _junos_traceroute_summary, _JUNOS_TRACEROUTE_TIMEOUT_SECONDS
from .family_junos_transport import _JUNOS_REFUSAL
from .query_catalog import junos

_SSH_TRANSPORTS = {
    "juniper_junos": _TRANSPORT_EXEC,
    "juniper_junos_els": _TRANSPORT_EXEC,
}
_CLI_REFUSALS = {
    "juniper_junos": _JUNOS_REFUSAL,
    "juniper_junos_els": _JUNOS_REFUSAL,
}
_OTHER_DIFF_PLATFORMS = ('juniper_junos', 'juniper_junos_els')
_MARKER_DIFF_PLATFORMS = frozenset(_OTHER_DIFF_PLATFORMS)
_FAMILIES = (family_junos_page,)
_TABLE_STEPS = family_junos_tables
_TRIAGE_STEPS = family_junos_triage


def _exec_command(platform, command, stream_options, timeout):
    return family_junos_transport.trace_timeout(
        _is_junos_traceroute(platform, command), stream_options, timeout,
        trace_seconds=_JUNOS_TRACEROUTE_TIMEOUT_SECONDS)


def _exec_read(platform, command, text, stderr):
    return family_junos_transport.trace_text(_is_junos_traceroute(platform, command), text, stderr)


def read_from_device(normalized):
    return normalized in family_junos_transport.CAPTURE_PLATFORMS


def _verified_read(platform, command, holder, rc, status, *, refusal, clock, parse_identity):
    family_junos_transport.confirm_identity(platform, command, holder, rc, status, refusal=refusal,
                                            clock=clock, parse_identity=parse_identity)


def _ssh_read_state(normalized, query, auth, *, refusal):
    family_junos_transport.require_read_access(normalized, query, auth, refusal=refusal)


def _config_read(platform, family_rule):
    return family_rule(platform, 'CLI_CONFIG_READ', False)


def config_diff(auth, stored, base_snapshot, other_snapshot, offset, limit, secret_offset, *, _junos_live_diff):
    return family_junos_config.live_diff(auth, stored, base_snapshot, other_snapshot, offset, limit, secret_offset,
                                         _junos_live_diff=_junos_live_diff)


def _ios_family_adapter(platform):
    if platform in ('juniper_junos', 'juniper_junos_els'):
        from . import config_junos_adapter as adapter
        return adapter


def _ios_family_redactor(platform):
    if platform in ('juniper_junos', 'juniper_junos_els'):
        from .config_junos_adapter import JunosSetRedactor
        return JunosSetRedactor


def empty_allowed(p):
    return (p.empty_allowed or p.junos_labels.get("status") == "not_applicable"
            or p.junos_labels.get("session_count") == 0)


def _page_refusal(p):
    traceroute = _is_junos_traceroute(p.normalized, p.command)
    p.trace_summary = _junos_traceroute_summary(p.command, p.cleaned) if traceroute else None
    return traceroute and not p.empty_output and p.trace_summary is None


def unavailable(p):
    return p.junos_els_redundancy and p.labels.get("status") == "not_applicable"


def refused(p):
    p.junos_unavailable = unavailable(p)
    return p.refused and not p.junos_unavailable


def failed_empty(p):
    return p.junos_labels.get("status") != "not_applicable"


def _page_structured(scan):
    parsers = {name: partial(parser, scan=scan) for name, parser in junos_redundancy.PARSERS.items()}
    return {"juniper_junos": parsers, "juniper_junos_els": parsers}


def include_identity(p):
    return not (p.junos_security or p.junos_platform)


def _page_response(p, *, _number):
    return junos_poe.payload(p.normalized, p.query, p.cleaned, p.capture_state, _number=_number)


def triage_health(services, auth, clock):
    from .hdiag import run_junos_health
    return _TRIAGE_STEPS.triage_health(services, auth, SimpleNamespace(run_junos=run_junos_health), clock)


def triage_routing(services, auth, clock, address):
    from .hdiag import run_junos_routing
    return _TRIAGE_STEPS.triage_routing(services, auth, SimpleNamespace(run_junos=run_junos_routing), clock, address)


def triage_port(services, auth, interface, domain):
    from .hdiag import run_junos_port
    return _TRIAGE_STEPS.triage_port(services, auth, SimpleNamespace(run_junos=run_junos_port), interface, domain)
