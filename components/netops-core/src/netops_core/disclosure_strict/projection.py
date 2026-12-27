"""The strict projection S(platform, kind, standard text) with provenance.

The engine (decisions, contract, provenance, layer and its id) is the Core module
``netops_core.disclosure.strict_projection`` and is re-exported here; this module composes the default layer of
the product from the platform grammars and the 1.0.17 marker registry.

The projection only replaces or drops content of the standard text; it never adds or unmasks anything.  A
platform grammar decides, line by line, what the 1.0.17 allowlist of the platform kept; this module applies
the decisions, enforces their contract and records for every output line which source lines it stands for
and why.  A platform without a grammar (or a kind its grammar does not cover) is hidden line by line.

Decisions a grammar may return (the 1.0.17 allowlist actions):

* ``keep``: the line passes unchanged;
* ``hide``: every line of the range becomes a marker line of the platform (by default the line marker, after
  one space for an indented line where the 1.0.17 projection did so);
* ``values``: one line with hidden values replaced by markers (FortiOS/FortiADC, Junos diff signs);
* ``withhold``: a range becomes one ``[section withheld] <name>`` line (Ruckus Unleashed);
* ``record``: one JSON Lines record of the standard becomes its projected record (Fabric Engine): every field
  equals the source field or is ``[redacted]``, an argument list may collapse into ``["[redacted]"]``, nothing is
  added, and the ``command`` is a verb of the grammar table ``verbs`` (also after a leading ``no``/``default``);
* ``drop``: a range is left out and counted as unparsed (Fabric Engine);
* a ``Refusal`` instead of decisions refuses the stream: every line becomes the line marker and the result
  names the reason; the standard text stays stored, so a refusal is not an error.

Rules applied over every grammar: a line that is already a marker line (stored 1.0.17 records) or a bare
placeholder of the standard redaction passes unchanged; a kept line that holds a placeholder among other text
is hidden whole.  A decision list that breaks the contract (gaps, overlaps, a values line that is not a
masked form of its source, a withheld name that is not the section header, a record that is not a projection of
its source record) refuses the stream (``grammar-contract``).  An exception raised by the grammar refuses the
stream as well (``grammar-error``); it never reaches the caller, so no caller can fall back to the standard text.

A grammar keeps the projection idempotent: applied to its own output (an already projected record, a masked
value, a withheld line) it decides the same text again.
"""

from __future__ import annotations

from functools import lru_cache
from typing import Any, Iterable, Mapping

from netops_core.disclosure import strict_projection as _engine
from netops_core.disclosure.strict_projection import (  # noqa: F401  (re-exported)
    COVERAGE_ALLOWLIST, COVERAGE_NONE, COVERAGES, DECISION_ACTIONS, LAYER_SCHEMA, PROVENANCE_KINDS, RECORD_VERBS,
    REFUSED_CONTRACT, REFUSED_ERROR, Decision, Grammar, Projection, Provenance, Refusal, _ContractError, _canonical,
    _json_object, _masked_form, _projected_record, _within, drop, hide, keep, record, split_lines, values,
    withhold,
)

from . import markers


def layer_id(tables: Mapping[str, Any]) -> str:
    """``strict-allowlist-1:<12 hex>`` of the tables over the 1.0.17 marker registry (see the Core engine)."""
    return _engine.layer_id(tables, markers.REGISTRY)


class Layer(_engine.Layer):
    """A Core layer over the 1.0.17 marker registry of the product."""

    def __init__(self, grammars: Iterable[Grammar] = ()):
        super().__init__(grammars, markers=markers.REGISTRY)


# Platform grammars of the default layer (imported here: they build on the decisions above).
from .grammars import cisco_ios, cisco_nxos, log_cisco_ios, log_cisco_nxos  # noqa: E402


def default_grammars() -> tuple[Grammar, ...]:
    from netops_core.api import Family
    from netops_core.registry import layer, strict_grammars

    def extreme(name):
        # The Switch Engine (EXOS) and Fabric Engine grammars of the Extreme plugin, at their place in the order.
        return layer(Family.EXTREME, "disclosure." + name).GRAMMAR

    return (
        cisco_ios.GRAMMAR,
        cisco_nxos.GRAMMAR,
        layer(Family.ARISTA, "disclosure.disclosure_strict.grammars.arista_eos").GRAMMAR,
        extreme("grammar_exos"),
        layer(Family.JUNIPER, "disclosure.disclosure_strict.grammars.junos").JUNOS,
        layer(Family.RUCKUS, "disclosure.grammar_ruckus").GRAMMAR,
        extreme("grammar_fabric_engine"),
        log_cisco_ios.GRAMMAR,
        log_cisco_nxos.GRAMMAR,
        layer(Family.ARISTA, "disclosure.disclosure_strict.grammars.log_arista_eos").GRAMMAR,
        layer(Family.JUNIPER, "disclosure.disclosure_strict.grammars.log_junos").GRAMMAR,
        extreme("grammar_log_exos"),
        *strict_grammars(),
    )


@lru_cache(maxsize=1)
def default_layer() -> Layer:
    return Layer(default_grammars())


def project(platform: str, kind: str, text: str, meta: Mapping[str, Any] | None = None, *,
            layer: Layer | None = None) -> Projection:
    """S(platform, kind, text): the strict view of a standard text, with provenance."""
    return (layer or default_layer()).project(platform, kind, text, meta)


def strict_layer() -> str:
    """The strict_layer id of the default layer."""
    return default_layer().strict_layer
