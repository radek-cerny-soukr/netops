"""Linux: the steps of an SSH read page that only Linux has.

engine_page.py asks for a step by its name at a fixed point and hands over the state `p` of the read; the code of the
steps is in the Linux plugin. Only engine_page.py imports this module."""

from __future__ import annotations

from . import plugin_host

PLATFORMS = frozenset({"linux"})
# Called in each step: importing the module loads no plugin.
_PAGE = lambda: plugin_host.lx_layer("read.page_linux")


def vendor_text(p):
    return _PAGE().vendor_text(p)
