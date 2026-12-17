"""Temporary alias of ``netops_core.disclosure.classes`` (1.0.24): the secret classes moved there.

The old import path stays the same module object (also its private names and module state) until the integrators
switch the callers; then this module is removed.
"""
import sys

from .disclosure import classes as _classes

sys.modules[__name__] = _classes
