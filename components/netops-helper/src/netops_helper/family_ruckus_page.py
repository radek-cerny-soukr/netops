"""Ruckus: the steps of an SSH read page that only Ruckus has.

engine_page.py asks for a step by its name at a fixed point and hands over the state `p` of the read; the code of the
steps is in the Ruckus plugin. Only engine_page.py imports this module."""

from __future__ import annotations

from . import engine as _engine
from . import plugin_host
from .sanitize import redact_log_secrets

PLATFORMS = frozenset({"ruckus_unleashed", "ruckus_zoneflex"})
STANDALONE_PLATFORMS = frozenset({"ruckus_zoneflex"})
# Called in each step: importing the module loads no plugin.
_PAGE = lambda: plugin_host.ru_layer("read.page_ruckus")


def vendor_text(p):
    from .sanitize import ruckus_config_allowlist
    return _PAGE().vendor_text(_engine, p, ruckus_config_allowlist)


def mask(p):
    """The masked text of a settings listing; None leaves the text to the common masking."""
    return _PAGE().mask(_engine, p, redact_log_secrets)


def masked_text(p):
    return _PAGE().masked_text(_engine, p)


def refused_text(p):
    """The error text of an answer that the object does not exist, None for any other refusal."""
    if p.normalized == "ruckus_unleashed" and _engine._ruckus_parse().RUCKUS_NOT_FOUND.search(p.cleaned):
        return "The device has no access point, WLAN or client with that MAC address or name"
    return None


def identity(p):
    return _PAGE().identity(_engine, p)


def response(p, result):
    from .proxy_sanitize import sanitize_object
    return _PAGE().response(_engine, p, result, sanitize_object)


def cache_labels(p, cache_labels):
    return _PAGE().cache_labels(p, cache_labels)


def standalone_read(auth, query, parameters, offset, max_bytes, content_sha256):
    """ZoneFlex has its own read, without the common steps."""
    return _PAGE().standalone_read(_engine, auth, query, parameters, offset, max_bytes, content_sha256)
