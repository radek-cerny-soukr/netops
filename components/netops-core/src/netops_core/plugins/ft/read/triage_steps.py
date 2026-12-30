"""FortiOS and FortiADC steps of a single diagnostic read.

The role binds the plan operations and readers to this request. A step returning
None leaves the decision to the common read path.
"""

from __future__ import annotations

from types import SimpleNamespace

PLATFORMS = frozenset({"fortinet"})
DIAGNOSTICS = dict.fromkeys(("triage_health", "triage_routing", "triage_flow", "wifi_triage"), PLATFORMS)


def prepare(p, *, scope_found, global_context_read, membership, admin_refused, refused_commands,
            vdom_admin_refusal, advice):
    """Stop a verified local administrator before any read outside the account's scope."""
    p.index, p.extras, p.context_read = None, (), False
    p.found = scope_found(holder=p.holder, normalized=p.normalized, query=p.query)
    p.global_read = global_context_read(found=p.found, query=p.query, sequence=p.sequence)
    p.membership = membership() if not p.sequence else ()
    if admin_refused(holder=p.holder, found=p.found, query=p.query, membership=p.membership,
                     refused_commands=refused_commands()):
        return vdom_admin_refusal(normalized=p.normalized, query=p.query, found=p.found,
                                  global_read=p.global_read, error=advice())
    return None


def scoped_read(p, *, context_read, readers):
    scoped = context_read(holder=readers.holder, found=p.found, global_read=p.global_read, command=p.command,
                          commands=p.commands, sequence=p.sequence, membership=p.membership,
                          global_reader=readers.global_read, vdom_reader=readers.vdom_read)
    if scoped is None:
        return None
    rc, output, p.index, p.extras, p.context_read = scoped
    return rc, output


def refused_result(p, refused, *, result):
    return result(refused=refused, holder=p.holder, found=p.found, normalized=p.normalized, query=p.query,
                  global_read=p.global_read)


def raw_text(p, *, redact_ipsec):
    return redact_ipsec(normalized=p.normalized, query=p.query, output=p.output)


def cli_refusal(p, *, diagnose_refusal):
    return diagnose_refusal(normalized=p.normalized, query=p.query, rc=p.rc, command=p.command,
                            cleaned=p.cleaned, found=p.found, index=p.index, global_read=p.global_read,
                            in_context=p.context_read)


def cleaned_text(p, *, has_wifi, filters, filter_events_by_mac, outside_overview, summarize, remember_wtp_ids):
    cleaned = p.cleaned
    if has_wifi():
        sequence_filter = filters() if p.sequence else {}
        if sequence_filter.get("mac_literal") and cleaned.strip():
            cleaned = filter_events_by_mac(cleaned, sequence_filter["mac_literal"])[0]
        if p.query == "wifi_ap_status" and outside_overview():
            remember_wtp_ids([item["serial"] for item in summarize(cleaned)["records"]])
    return cleaned


def result_fields(p, *, vdom_owners, redact, refused_text, vdom_result_fields):
    owners = vdom_owners(extras=p.extras, redact=redact, refused_text=refused_text)
    return vdom_result_fields(found=p.found, query=p.query, index=p.index,
                              global_read=p.global_read, in_context=p.context_read, owners=owners)


def _adc_cli_refusal(p, *, diagnose_refused, adc_interface_exec_refusal):
    refused = {"ok": False, "platform": p.normalized, "query": p.query, "rc": p.rc, "reason": "permission_denied",
               "error_code": "permission_denied"}
    if diagnose_refused():
        return {**refused, "detail": "diagnose_not_permitted"}
    if p.auth.account_role == "read-only" and adc_interface_exec_refusal() is not None:
        return refused
    return None


# FortiADC runs its own SLB diagnostic and shares the read path for individual commands.
FORTIADC = SimpleNamespace(PLATFORMS=frozenset({"fortiadc"}), DIAGNOSTICS={}, cli_refusal=_adc_cli_refusal)
