"""Test helpers that prove the strict view is a subset of the standard text.

``assert_subset(std, strict, provenance, platform=...)`` checks every output line of a strict projection
against the standard text it came from and against the provenance the projection recorded for it:

* the source ranges are disjoint and monotonic and, with the dropped ranges, cover the standard text;
* ``same``: the line equals its source line;
* ``marker``: the line is exactly a marker line of the platform registry (a class marker or a placeholder
  line of the standard redaction), alone or after the indentation of its source line; a line that also holds
  a command or a field name (a 1.0.17 marker line) must have those fragments in its source line in the same
  order, like ``values``;
* ``values``: the fragments between the value markers occur in the source line in the same order, the first as
  its prefix and the last as its suffix, and at least one value is replaced;
* ``withheld``: ``[section withheld] <name>`` where the name comes from the header of the source block;
* ``record``: a JSON Lines record whose fields equal the source record or are ``[redacted]`` and whose
  ``command`` is one of the public ``verbs``;
* ``dropped``: the dropped ranges add up to the expected number of unparsed lines.

``same`` only proves the line equals its source line; whether the line may be disclosed at all is decided by
the grammar and checked by the grammar check, not here.

``assert_idempotent`` checks ``S(S(x)) == S(x)`` and ``assert_stored_v1`` checks ``S(x) == x`` for a stored
version 1 record.  ``assert_projection`` runs all of them for one standard text.  ``subset_violations`` returns
the findings as a list instead of raising, for scripts.

The checks are the Core module ``netops_core.disclosure.strict_subset``; these wrappers bind them to the 1.0.17
marker registry and the default layer of the product.
"""

from __future__ import annotations

from typing import Any, Mapping, Sequence

from netops_core.disclosure import strict_subset as _subset
from netops_core.disclosure.strict_subset import SubsetError  # noqa: F401  (re-exported)

from . import markers
from .projection import Layer, Projection, Provenance, default_layer


def subset_violations(std: str, strict: str, provenance: Projection | Sequence[Provenance], *, platform: str,
                      verbs: Sequence[str] | None = None, dropped: Sequence[Provenance] | None = None,
                      unparsed_lines: int | None = None) -> list[str]:
    """The violations of strict ⊆ std over the 1.0.17 marker registry (see the Core check)."""
    return _subset.subset_violations(std, strict, provenance, platform=platform, markers=markers.REGISTRY,
                                     verbs=verbs, dropped=dropped, unparsed_lines=unparsed_lines)


def assert_subset(std: str, strict: str, provenance: Projection | Sequence[Provenance], *, platform: str,
                  verbs: Sequence[str] | None = None, dropped: Sequence[Provenance] | None = None,
                  unparsed_lines: int | None = None) -> None:
    """Raise SubsetError listing every violation of strict ⊆ std (see ``subset_violations``)."""
    _subset.assert_subset(std, strict, provenance, platform=platform, markers=markers.REGISTRY, verbs=verbs,
                          dropped=dropped, unparsed_lines=unparsed_lines)


def assert_idempotent(platform: str, kind: str, std: str, *, layer: Layer | None = None,
                      meta: Mapping[str, Any] | None = None) -> Projection:
    """S(S(x)) == S(x), and the second pass is itself a subset of the first.  Returns S(x)."""
    return _subset.assert_idempotent(platform, kind, std, layer=layer or default_layer(), meta=meta)


def assert_stored_v1(platform: str, kind: str, stored: str, *, layer: Layer | None = None,
                     meta: Mapping[str, Any] | None = None) -> Projection:
    """S(x) == x for a stored version 1 record, with a refusal-free projection that is a subset of it."""
    return _subset.assert_stored_v1(platform, kind, stored, layer=layer or default_layer(), meta=meta)


def assert_projection(platform: str, kind: str, std: str, *, layer: Layer | None = None,
                      meta: Mapping[str, Any] | None = None, stored_v1: bool = False) -> Projection:
    """Project the standard text and check the subset, the idempotence and, for a stored version 1 record,
    that the projection returns the record unchanged.  Returns the projection."""
    return _subset.assert_projection(platform, kind, std, layer=layer or default_layer(), meta=meta,
                                     stored_v1=stored_v1)
