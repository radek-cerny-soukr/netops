"""The strict view of a Ruckus finding's evidence value.

The Auditor (disclosure.project_value) reaches this module through the registry (ru_layer("audit.disclosure_ruckus"))
and passes its platform names of the strict layer at call time.
"""
from __future__ import annotations

from typing import Any, Mapping

from netops_core.disclosure_channels import CONFIG, OPAQUE, UNCLASSIFIED, opaque as _opaque, same as _same
from netops_core.disclosure_strict import Projection, Provenance, markers, project

from . import l1_ruckus


def _ruckus_value(finding: Mapping[str, Any], value: str, core_platforms: Mapping[str, str]) -> Projection:
    heading = l1_ruckus.evidence_heading(finding.get("section"), finding.get("rule_id"))
    if heading is None or any(not char.isprintable() for char in value):
        return _opaque(value, UNCLASSIFIED)
    if value == markers.withheld_line(heading):
        return _same(value, "allowlist", "section-not-allowlisted")
    # The parser stores typed sections. Frame this scalar with its CLI heading so the same grammar
    # decides it as a configuration read. The empty Identity section lets the grammar read an excerpt.
    anchor = "Identity:\n"
    block = f"{heading}:\n  {value}"
    projected = project(core_platforms["ruckus"], CONFIG, anchor + block)
    shown = projected.text.removeprefix(anchor)
    if shown == block:
        return _same(value, "allowlist", "allowlist")
    if shown == markers.withheld_line(heading):
        item = projected.provenance[-1]
        return Projection(shown, (Provenance(item.kind, (0, 2), item.reason),), (), projected.strict_layer,
                          projected.coverage)
    return _opaque(value, OPAQUE)
