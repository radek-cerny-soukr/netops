"""Juniper: the steps of an SSH read page that only Junos has.

engine_page.py asks for a step by its name at a fixed point and hands over the state `p` of the read. The names of the
engine are read through `_engine` at each use. Only engine_page.py imports this module."""

from __future__ import annotations

import re

from netops_core.read import normalization

from .family_junos_config_rules import PLATFORMS as JUNOS_PROFILES
from .family_junos_engine import _JUNOS_LAST_PAGER_MARK, _junos_traceroute_rows_complete

PLATFORMS = JUNOS_PROFILES


def query_flags(p):
    from . import junos_redundancy
    from .query_catalog.junos import JUNOS_PLATFORM_QUERIES, JUNOS_SECURITY_QUERIES
    p.junos_security = p.normalized in JUNOS_PROFILES and p.query in JUNOS_SECURITY_QUERIES
    p.junos_platform = p.normalized in JUNOS_PROFILES and p.query in JUNOS_PLATFORM_QUERIES
    p.junos_els_redundancy = p.normalized == "juniper_junos_els" and p.query in junos_redundancy.SIMULATION_REFUSALS


def continuation(p):
    if p.junos_platform:
        p.junos_labels, p.labels = p.labels, {}


def prepare(p):
    if p.junos_security or p.junos_platform:
        p.holder["junos_firmware"] = True
    if p.junos_els_redundancy:
        p.holder["junos_redundancy"] = True


def firmware(p):
    if p.junos_security or p.junos_platform:
        p.identity_response = p.holder.get("junos_identity")


def vendor_text(p):
    from . import junos_redundancy
    if (p.holder.get("junos_simulated") and not p.holder.get("unexpected_stderr")
            and junos_redundancy.simulation_refused(p.query, p.rc, p.output)):
        p.labels["status"] = "not_applicable"
    if p.normalized == "juniper_junos" and p.query in {"ike_security_associations", "ipsec_security_associations"}:
        from .hcfg import redact_junos_sa_keys
        p.output = redact_junos_sa_keys(p.output)


def classified_text(p, *, _engine):
    """The masked text of a platform read, set in `p.cleaned`; the common masking is then skipped."""
    if p.junos_platform:
        from .query_catalog.junos import LOG_HISTORY_QUERY
        p.cleaned, p.junos_labels, state = _engine._junos_platform_output(
            p.auth, p.normalized, p.query, p.output, p.rc, p.parameters or {}, p.holder.get("junos_log_clock"))
        if state == "not_applicable":
            p.junos_labels["status"] = state
        elif state:
            known_status = ("timeout" if state == "dns_timeout" else
                            state if state in normalization.RESULT_STATES else "unparsed")
            return {
                "ok": False, "target": p.auth.alias, "platform": p.normalized, "query": p.query,
                "transport": p.transport, "rc": p.rc, "status": known_status, "complete": False,
                "error_code": ("incomplete_output" if state in {"unparsed", "truncated"} else state),
                "error": ("The device's DNS lookup timed out without reaching a resolver"
                          if state == "dns_timeout" else
                          "The device did not provide a complete, recognized output"
                          if state in {"unparsed", "truncated"} else
                          "The device command failed or was refused; check command support and account permissions"),
                **({"archive_correlation": "external_archive_unavailable"}
                   if p.query == LOG_HISTORY_QUERY and state == "permission_denied" else {}),
            }


def mask_check(p):
    """Refuses filter bindings of an unknown form, before the size limit."""
    from .query_catalog.junos import FILTER_BINDING_QUERY
    if p.query == FILTER_BINDING_QUERY:
        from .htab import junos_firewall_bindings
        if not (re.fullmatch(r"\s*error: (?:permission denied(?:: [\w-]+)?|unknown command)[^\S\n]*\s*", p.cleaned)
                or junos_firewall_bindings(p.cleaned)["complete"]):
            return {
                "ok": False, "target": p.auth.alias, "platform": p.normalized, "query": p.query,
                "transport": p.transport, "rc": p.rc, "status": "unparsed",
                "error_code": "incomplete_output", "error": "Unrecognized IPv4 firewall filter binding output",
            }


def masked_text(p):
    if p.normalized in JUNOS_PROFILES and p.query in {"log_messages", "log_interactive_commands"}:
        p.cleaned = _JUNOS_LAST_PAGER_MARK.sub("", p.cleaned)


def text_state(p):
    """What the text says about the state of the capture, before the common checks of the page."""
    if p.junos_platform:
        coverage = p.junos_labels.get("log_history")
        if coverage is not None and not coverage["complete"]:
            p.page["complete"] = False
            p.junos_labels["status"] = "unparsed"
        p.junos_labels.setdefault("status", "empty" if p.empty_output else "ok")
    if p.junos_unavailable:
        p.capture_state = "not_applicable"
    if p.trace_summary is not None:
        if (p.capture_state == "ok" and (p.trace_summary["destination_reached"] or p.trace_summary["hop_limit_reached"])
                and _junos_traceroute_rows_complete(p.cleaned)):
            p.labels["status"] = "ok"
        else:
            p.page["complete"] = False


def structured(p, *, _engine):
    if (p.junos_security or p.junos_platform) and p.identity_response is not None:
        from netops_core import tested
        from .query_catalog.junos import TESTED_JUNOS_PLATFORM
        p.firmware = _engine._firmware_fields(tested.support(
            "Junos", p.identity_response["os_version"], TESTED_JUNOS_PLATFORM,
            model=p.identity_response["model"], function="Junos platform diagnostics" if p.junos_platform else "Junos security diagnostics",
        ))
    if p.junos_security and not p.offset and p.page["next_offset"] is None:
        from .htab import junos_firewall_diagnostics
        count_verified = True
        if p.query == "security_policies" and p.capture_state == "ok":
            headers = len(re.findall(r"(?m)^[ \t]*Policy:", p.cleaned))
            count_verified = _engine._junos_count_matches(p.auth, p.normalized, p.query, headers, pattern="^[[:space:]]*Policy:")
        p.diagnostics = junos_firewall_diagnostics(
            p.normalized, p.query, p.cleaned, p.capture_state, p.parameters, count_verified=count_verified)
