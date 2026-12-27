"""Arista: the steps of an SSH read page that only EOS has.

engine_page.py asks for a step by its name at a fixed point and hands over the state `p` of the read. The host supplies
the masking, status and refusal callbacks at each use."""

from __future__ import annotations

from .sanitize_eos import eos_management_status

PLATFORMS = frozenset({"arista_eos"})


def vendor_text(p, *, mask_log_values):
    if p.normalized == "arista_eos":
        projected = eos_management_status(p.query, p.output, mask_log_values=mask_log_values)
        if p.output.strip() and not projected.strip():
            return {
                "ok": False, "target": p.auth.alias, "platform": p.normalized, "query": p.query,
                "transport": p.transport, "rc": p.rc, "status": "unparsed",
                "error_code": "incomplete_output",
                "error": "The device response did not contain recognized operational fields",
            }
        p.output = projected


def masked_text(p, *, log_window_queries, output_status, cli_refused, eos_filter_log_interface):
    if p.normalized == "arista_eos" and p.query in log_window_queries:
        state = output_status(p.cleaned, rc=p.rc, profile=p.normalized, command=p.command)
        unreadable = 0
        interface = (p.parameters or {}).get("interface")
        if interface and p.rc in (None, 0) and state in {"ok", "empty", "truncated"} and not cli_refused(
                p.normalized, p.cleaned, command=p.command):
            p.cleaned, unreadable = eos_filter_log_interface(p.cleaned, interface)
        p.eos_log_metadata = (state, unreadable)


def text_state(p):
    """What the text says about the state of the capture, before the common checks of the page."""
    if p.eos_log_metadata and p.eos_log_metadata[0] not in {"ok", "empty"}:
        p.capture_state = p.eos_log_metadata[0]
