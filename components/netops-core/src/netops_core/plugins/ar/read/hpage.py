"""EOS decisions in the Helper's reads, configuration captures and diagnostics."""

from functools import partial
import re

from netops_core.transport_lanes import TRANSPORT_EXEC as _TRANSPORT_EXEC

from . import eos_chassis, family_eos_engine, family_eos_page, family_eos_tables, family_eos_triage
from .family_eos_config_rules import PLATFORMS
from .query_catalog.arista import LOG_WINDOW_QUERIES
from .switch_mlag_eos import payload as mlag_eos_payload

_SSH_TRANSPORTS = {
    "arista_eos": _TRANSPORT_EXEC,
}
_OTHER_DIFF_PLATFORMS = ('arista_eos',)
_MARKER_DIFF_PLATFORMS = frozenset(_OTHER_DIFF_PLATFORMS)
_HOSTNAME_SUPPLEMENTS = {"arista_eos": "hostname"}
_FAMILIES = (family_eos_page,)
_TABLE_STEPS = family_eos_tables
_TRIAGE_STEPS = family_eos_triage


def read_from_device(normalized):
    return normalized == "arista_eos"


def _CLI_REFUSALS():
    from . import hport
    return {
        "arista_eos": re.compile(
            r"(?mi)^[ \t]*(?:% Invalid input(?: \([^)\r\n]*\))? at line [0-9]+|"
            + hport.EOS_UNAVAILABLE_LINE + r")[ \t]*\r?$"
        ),
    }


def _load_continuation(eos_log_metadata):
    return getattr(eos_log_metadata[1], "lines", ()) if eos_log_metadata else ()


def _config_read(platform, family_rule):
    return family_rule(platform, 'CLI_CONFIG_READ', False)


def config_diff(platform, base_snapshot, other_snapshot, startup):
    return (platform in startup
            and (base_snapshot, other_snapshot) == ('startup', 'running'))


def _ios_family_adapter(platform):
    if platform == 'arista_eos':
        from . import config_arista_eos_adapter as adapter
        return adapter


def _ios_family_redactor(platform):
    if platform == 'arista_eos':
        from .hcfg import EosStreamRedactor
        return EosStreamRedactor


def _ios_capture(platform, comparison_view):
    if comparison_view is not None and platform == 'arista_eos':
        from .hcfg import EosComparisonRedactor
        return EosComparisonRedactor


def masked_text(p, *, output_status, cli_refused):
    from .hcfg import eos_filter_log_interface
    return family_eos_page.masked_text(
        p, log_window_queries=LOG_WINDOW_QUERIES, output_status=output_status,
        cli_refused=cli_refused, eos_filter_log_interface=eos_filter_log_interface)


def _page_refusal(p, *, output_status):
    return ({"status": output_status(p.cleaned, rc=p.rc, profile=p.normalized, command=p.command),
             "complete": False} if p.normalized == "arista_eos" and p.refused else {})


def _page_structured(scan):
    return {"arista_eos": {name: partial(parser, scan=scan) for name, parser in eos_chassis.PARSERS.items()}}


def _page_response(p):
    if p.normalized != "arista_eos":
        return {}
    from .hdiag import eos_health_payload, eos_routing_payload
    from .hport import eos_relay_counters
    return {
        **mlag_eos_payload(p.normalized, p.query, p.cleaned, p.capture_state),
        **family_eos_engine._eos_management_payload(p.query, p.cleaned, p.parameters,
                                                  eos_relay_counters=eos_relay_counters),
        **family_eos_engine._eos_health_routing_payload(
            p.query, p.cleaned, p.parameters, p.capture_state, p.page,
            p.eos_log_metadata[1] if p.eos_log_metadata else 0,
            eos_health_payload=eos_health_payload, eos_routing_payload=eos_routing_payload),
    }


def preflight(ask, *, policy_scope_error):
    from .eos_ports import mac_queries
    return _TABLE_STEPS.preflight(ask, policy_scope_error=policy_scope_error, mac_queries=mac_queries)


def triage_port(auth, interface, domain, *, ssh_read_state, request, parse, record_table, switch_read, ssh_read):
    from .hdiag import run_eos
    return _TRIAGE_STEPS.triage_port(auth, interface, domain, triage_port_eos=partial(
        family_eos_engine._triage_port_eos, ssh_read_state=ssh_read_state, request=request, parse=parse,
        record_table=record_table, switch_read=switch_read, ssh_read=ssh_read, run_eos=run_eos))
