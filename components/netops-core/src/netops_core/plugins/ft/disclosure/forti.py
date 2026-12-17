"""Fortinet strict grammars and markers, shared with the product disclosure layer."""

from netops_core.disclosure.strict_markers import MarkerRegistry
from netops_core.disclosure_strict.grammars.forti import (
    GRAMMARS, KINDS, POLICY_TABLES, REFUSED_FIRMWARE, REFUSED_INCOMPLETE, REFUSED_SYNTAX,
    UNCLASSIFIED, UNSUPPORTED, FortiGrammar, fortios_policy_version,
)
from netops_core.disclosure_strict.markers import FORTI_EDIT as EDIT, REGISTRY as _all

REGISTRY = MarkerRegistry(
    {"forti": _all.family_markers["forti"]},
    {platform: _all.families[platform] for platform in ("fortios", "fortiadc")},
    v1_lines={"forti": _all.v1_lines["forti"]},
    value_prefixes=("edit ",),
)
