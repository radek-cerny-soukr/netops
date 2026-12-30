"""Token and indentation parser shared by IOS, NX-OS and EOS."""
from __future__ import annotations

from netops_core.formats import Command, Configuration, ParseError, SECTIONS, TOKEN, family, parse


def __getattr__(name):
    """Keep the collector's injectable defaults lazy when only the parser is needed."""
    from . import plugin_host

    return plugin_host.cisco_audit().collection_default(name)
