"""Fortinet: the steps of an SSH read page that only FortiOS and FortiADC have.

engine_page.py asks for a step by its name at a fixed point and hands over the state `p` of the read; the code of the
steps is in the Fortinet plugin. Only engine_page.py imports this module."""

from __future__ import annotations

from . import engine as _engine
from . import plugin_host
from .sanitize import redact_log_secrets, strip_terminal_controls

PLATFORMS = frozenset({"fortinet", "fortiadc"})
# Called in each step: importing the module loads no plugin.
_PAGE = lambda: plugin_host.family_layer("fortinet", "read.page_fortinet")


def query_flags(p):
    return _PAGE().query_flags(_engine, p)


def prepare(p):
    return _PAGE().prepare(_engine, p)


def after_command(p):
    return _PAGE().after_command(_engine, p)


def firmware(p):
    return _PAGE().firmware(_engine, p)


def vendor_text(p):
    return _PAGE().vendor_text(_engine, p, redact_log_secrets, strip_terminal_controls)


def masked_text(p):
    return _PAGE().masked_text(p)


def refusal(p):
    return _PAGE().refusal(_engine, p)


def payload(p):
    return _PAGE().payload(_engine, p)


def composed_read(auth, platform, query, parameters, offset, max_bytes, content_sha256):
    """A query that has its own read; None leaves it to the common page."""
    return _PAGE().composed_read(
        _engine, auth, platform, query, parameters, offset, max_bytes, content_sha256)


def statistics(platform, query, parameters, offset, result):
    """The result of a FortiADC statistics query with its parsed records, any other result unchanged."""
    return _PAGE().statistics(_engine, platform, query, parameters, offset, result)
