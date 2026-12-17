"""Temporary alias of ``netops_core.disclosure.pseudonyms`` (1.0.24): the pseudonym key moved there.

The old import path stays the same module object (also its key cache and lock) until the integrators switch the
callers; then this module is removed.
"""
import sys

from .disclosure import pseudonyms as _pseudonyms

sys.modules[__name__] = _pseudonyms
