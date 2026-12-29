"""Extreme: the steps of an SSH read page that only Switch Engine (EXOS) has, and the read of Fabric Engine.

engine_page.py asks for a step by its name at a fixed point and hands over the state `p` of the read; the code of the
steps is in the Extreme plugin. Only engine_page.py imports this module."""

from __future__ import annotations

from . import engine as _engine
from . import plugin_host

PLATFORMS = frozenset({"exos"})
EMPTY_RECORDS_PLATFORMS = PLATFORMS
STANDALONE_PLATFORMS = frozenset({"fabric_engine"})
# Called in each step: importing the module loads no plugin.
_PAGE = lambda: plugin_host.xt_layer("read.page_exos")


def prepare(p):
    return _PAGE().prepare(p)


def firmware(p):
    return _PAGE().firmware(p)


def read_failed(p, status, failure):
    return _PAGE().read_failed(p, status, failure)


def vendor_text(p):
    from .sanitize import _mask_log_values
    return _PAGE().vendor_text(_engine, p, _mask_log_values)


def masked_text(p):
    return _PAGE().masked_text(p)


def capture_state(p):
    return _PAGE().capture_state(p)


def response(p, result):
    if p.query not in {"route_table", "route_table_vr", "ipv6_route_table", "ipv6_route_table_vr"}:
        return
    # A cached final page is complete but contains only the tail of the capture.
    if p.offset or not result["complete"] or not result["ok"] or p.capture_state != "ok":
        return
    from . import tables

    parsed = tables.parse(p.normalized, "route", p.query, p.cleaned, rc=p.rc, command=p.command)
    if parsed["ok"] and parsed["coverage"]["complete"]:
        result["normalized"] = parsed


def answered(result, state, body):
    return _PAGE().answered(result, state, body)


def standalone_read(auth, query, parameters, offset, max_bytes, content_sha256):
    """Fabric Engine has its own read, without the common steps."""
    return _engine._fabric_engine_ssh_read(auth, query, parameters, offset, max_bytes, content_sha256)
