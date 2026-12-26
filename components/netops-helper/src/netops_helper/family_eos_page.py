"""Arista: the steps of an SSH read page that only EOS has.

engine_page.py asks for a step by its name at a fixed point and hands over the state `p` of the read. The names of the
engine are read through `_engine` at each use. Only engine_page.py imports this module."""

from __future__ import annotations

from . import engine as _engine
from . import normalization
from .query_catalog.arista import LOG_WINDOW_QUERIES as EOS_LOG_WINDOW_QUERIES
from .sanitize import eos_management_status

PLATFORMS = frozenset({"arista_eos"})


def vendor_text(p):
    if p.normalized == "arista_eos":
        projected = eos_management_status(p.query, p.output)
        if p.output.strip() and not projected.strip():
            return {
                "ok": False, "target": p.auth.alias, "platform": p.normalized, "query": p.query,
                "transport": p.transport, "rc": p.rc, "status": "unparsed",
                "error_code": "incomplete_output",
                "error": "The device response did not contain recognized operational fields",
            }
        p.output = projected


def masked_text(p):
    if p.normalized == "arista_eos" and p.query in EOS_LOG_WINDOW_QUERIES:
        state = normalization.output_status(p.cleaned, rc=p.rc, profile=p.normalized, command=p.command)
        unreadable = 0
        interface = (p.parameters or {}).get("interface")
        if interface and p.rc in (None, 0) and state in {"ok", "empty", "truncated"} and not _engine._cli_refused(
                p.normalized, p.cleaned, command=p.command):
            from .triage_health import eos_filter_log_interface
            p.cleaned, unreadable = eos_filter_log_interface(p.cleaned, interface)
        p.eos_log_metadata = (state, unreadable)


def text_state(p):
    """What the text says about the state of the capture, before the common checks of the page."""
    if p.eos_log_metadata and p.eos_log_metadata[0] not in {"ok", "empty"}:
        p.capture_state = p.eos_log_metadata[0]
