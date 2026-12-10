"""The strict disclosure layer: the 1.0.17 allowlists as a projection over the standard redaction.

``project(platform, kind, text)`` returns the strict view of a standard text with the provenance of every output
line; ``strict_layer()`` names the tables the view was computed with.  The platform grammars plug in through
the ``Grammar`` interface.
"""

from .markers import line_marker, marker_line, marker_lines
from .projection import (
    COVERAGES, LAYER_SCHEMA, Decision, Grammar, Layer, Projection, Provenance, Refusal, default_layer, drop, hide,
    keep, layer_id, project, record, strict_layer, values, withhold,
)
from .subset import (
    SubsetError, assert_idempotent, assert_projection, assert_stored_v1, assert_subset, subset_violations,
)

__all__ = (
    "COVERAGES", "LAYER_SCHEMA", "Decision", "Grammar", "Layer", "Projection", "Provenance", "Refusal",
    "default_layer", "drop", "hide", "keep", "layer_id", "line_marker", "marker_line", "marker_lines",
    "project", "record", "strict_layer", "values", "withhold",
    "SubsetError", "assert_idempotent", "assert_projection", "assert_stored_v1", "assert_subset", "subset_violations",
)
