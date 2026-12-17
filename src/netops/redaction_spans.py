"""Carry original credential ranges through the existing text substitutions.

The operations are the Core's (`netops_core.disclosure.spans`, the code of this module in 1.0.23): one `Marked` class
for the product redaction (`netops.redaction`), the Helper response chain and the Core response chain, so that
`isinstance` holds across them. The names stay importable from here."""
from __future__ import annotations

from netops_core.disclosure.spans import (  # noqa: F401
    _JSON_STRING, Marked, _boundaries, _touching, dumps, edits, loads, mask, replace, sub,
)
