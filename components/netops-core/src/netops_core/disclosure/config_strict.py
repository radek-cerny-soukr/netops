"""Strict views of ``config_read`` and ``config_backup``: the pure part of ``netops_helper.config_visibility``
(1.0.23).

The role keeps the flow of the three tools (the snapshot store, the capture budget, the strict-view store, the
engine callbacks, the disclosure mode of the target) and calls these functions with already decided inputs.
``strict_fields(projection)`` of the role is ``netops_core.disclosure_channels.strict_fields``; the Cisco section,
NX-OS frame and Junos comparison parts are other families and stay in the role.
"""
from __future__ import annotations

from typing import Any

from .. import disclosure_strict
from ..disclosure_strict.projection import split_lines
from ..platforms import PlatformError, normalize as core_platform

KIND = "config"
# Fields of a standard result that carry or derive from the standard text; the strict result has its own.
TEXT_FIELDS = frozenset({
    "untrusted_device_output", "content_sha256", "total_bytes", "returned_bytes", "offset", "next_offset",
    "snapshot_sha256", "total_lines", "matched_lines", "filter_sha256", "unverified_fields", "section_matches",
})
BACKUP_FIELDS = frozenset({"ok", "target", "platform", "status", "snapshot_id", "error_code", "reason",
                           "retry_after_seconds"})
STRICT_VIEW_EXPIRED = "configuration strict view expired; take a new capture at offset 0"
CAPTURE_FIELDS = ("base_capture", "other_capture")
# The changed hidden records of a comparison (their identifiers, pages and count).
SECRET_FIELDS = frozenset({"secrets_changed", "secret_offset", "next_secret_offset", "secrets_changed_count"})


def coverage(platform: str) -> str:
    try:
        grammar = disclosure_strict.default_layer().grammar(core_platform(platform), KIND)
    except PlatformError:
        return "none"
    return getattr(grammar, "coverage", "allowlist") if grammar is not None else "none"


def project(platform: str, text: str, firmware, origin: str):
    return disclosure_strict.project(core_platform(platform), KIND, text,
                                     {"firmware": list(firmware), "origin": origin})


def whole_text(content) -> str:
    return content.page(0, content.total)[0]


def device_counts(projection) -> dict[str, int]:
    """The line counts of a projected comparison: its signed lines, those of them that the view hides, and the lines
    the grammar left out."""
    counts = {"added_lines": 0, "removed_lines": 0, "hidden_added_lines": 0, "hidden_removed_lines": 0,
              "unparsed_lines": projection.unparsed_lines}
    for (body, _), origin in zip(split_lines(projection.text), projection.provenance):
        if body[:1] in ("+", "-"):
            key = "added_lines" if body[:1] == "+" else "removed_lines"
            counts[key] += 1
            if origin.kind != "same":
                counts["hidden_" + key] += 1
    return counts


def backup_view(result: Any) -> Any:
    """The ``config_backup`` reply in the strict mode (the role decides the mode): the archive only."""
    if not isinstance(result, dict):
        return result
    platform = result.get("platform")
    return {**{key: value for key, value in result.items() if key in BACKUP_FIELDS},
            "strict_layer": disclosure_strict.strict_layer(),
            "strict_coverage": coverage(platform if isinstance(platform, str) else "")}
