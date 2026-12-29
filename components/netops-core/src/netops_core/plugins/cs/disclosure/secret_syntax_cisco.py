"""IOS free-text masking and the shared command syntax of indented configurations."""

import sys
from types import ModuleType

from netops_core.disclosure import secret_syntax_indented as _shared
from netops_core.disclosure.secret_syntax_indented import REDACTED


def mask_text(line, secrets=(), *, marker=REDACTED):
    """Mask known secrets, crypt hashes, URL passwords and PEM private keys in free text; (line, masks)."""
    from netops_core.disclosure.secret_syntax_indented import Masker

    return Masker('ios', secrets, marker=marker).text(line)


# When this layer is imported first, disclosure initializes the hook on the
# partially loaded module through the old path. Keep only the Core binding.
if "_dialect_rules" in globals():
    _shared._dialect_rules = globals().pop("_dialect_rules")
del REDACTED  # Subsequent lookups must see the shared value too.

_SHARED = {name for name in vars(_shared) if not name.startswith("__")} | {"_dialect_rules"}


def __getattr__(name):
    return getattr(_shared, name)


class _SyntaxModule(ModuleType):
    """Forward assignments and patch restoration to the globals used by Masker."""

    def __setattr__(self, name, value):
        if name in _SHARED:
            setattr(_shared, name, value)
        else:
            super().__setattr__(name, value)

    def __delattr__(self, name):
        if name in _SHARED:
            delattr(_shared, name)
        else:
            super().__delattr__(name)


sys.modules[__name__].__class__ = _SyntaxModule
