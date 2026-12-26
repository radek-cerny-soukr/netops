"""Strict disclosure of Auditor findings returned to an MCP client.

The store keeps the standard evidence; the verdicts, their counts and the fingerprints are computed from it in
both modes.  In the strict mode the read tools project the evidence of every finding they return, field by field,
by the visibility class the field declares (the classes of the ``ssh_read`` reads):

* ``facts``: a value the Auditor parsed from a known setting or derived itself (a state, a reason, a count, an
  identity that the object key carries as well); the strict view equals the standard view;
* ``config``: a configuration value of the device.  FortiOS and FortiADC values go through the field tables of
  the strict layer (the value of a public field of its configuration context stays, any other value becomes
  ``<UNVERIFIED:unclassified-field>``); every other configuration excerpt goes through the allowlist grammar of
  its platform, line by line, and becomes the line marker of a platform without one;
* ``log``: reserved for log excerpts; no evidence field holds one, it is hidden like ``opaque``;
* ``opaque``: free device text; every line becomes ``<UNVERIFIED:opaque-line>``.

A field without a declared class is hidden like ``opaque`` and the response reports the coverage
``unclassified``.  Integers and booleans are typed values of the Auditor and stay.  Nothing else of a finding is
projected: rule, severity, state, object key, section, line and fingerprint identify the verdict.

The mode of a call comes from the gateway (``security_modes`` of the worker message); only an explicit
``standard`` returns the stored evidence, a call without a mode (the stand-alone stdio server) is answered in the
strict mode.
"""

from __future__ import annotations

from contextlib import contextmanager
from typing import Any, Mapping

from netops_core.disclosure_channels import (
    CLASSES, CONFIG, COVERAGE_ORDER, FACTS, LOG, MODES, OPAQUE, STANDARD, STRICT, UNCLASSIFIED,
    Scope, annotate, opaque as _opaque, requested_mode, same as _same, weakest as _weakest,
)
from netops_core.disclosure_channels import replaced as _replaced  # noqa: F401 (the channel primitives of the Auditor)
from netops_core.disclosure_strict import Projection, markers, project
from netops_core.platforms import MANIFEST

from .plugin_host import family_layer, lx_layer

l1_linux = lx_layer("audit.l1_linux")

NO_DEVICE_TEXT_TOOLS = frozenset({"audit_status", "list_rules", "rule_detail", "findings_summary"})
STRICT_TOOLS = NO_DEVICE_TEXT_TOOLS | {"audit_collect", "list_findings", "finding_detail", "compare", "schema_report"}

# The platform names of the strict layer for the Auditor catalogs (catalogue key -> the first inventory OS of that
# catalogue in the one platform table).
CORE_PLATFORMS = dict(sorted({spec.auditor: os for os, spec in reversed(MANIFEST.items()) if spec.auditor}.items()))

# What differs by vendor in the disclosure: the module of the plugin that serves the platform. None for a family without
# a plugin. Every name of a module except its EVIDENCE_CLASSES is optional; the shared answer holds without it.
DISCLOSURE_ROLE = {platform: family_layer(platform, "audit.disclosure_role") for platform in CORE_PLATFORMS}

# The class of every evidence field a catalog declares, for the platforms without a plugin.
_ROLE_CLASSES: dict[str, dict[str, str]] = {
    "arista-eos": dict.fromkeys(("count", "expected_vlan", "level", "reason", "vlan"), FACTS),
    "cisco-ios": dict.fromkeys(
        ("count", "expected", "level", "protocol", "seconds", "state", "storage_type", "version", "vlan"), FACTS),
    "cisco-nxos": dict.fromkeys(
        ("count", "expected", "level", "minutes", "port", "privacy", "protocols", "state", "vlan"), FACTS),
    "juniper-junos": dict.fromkeys(("count", "state"), FACTS),
}

# The class of every evidence field a catalog declares, per platform.
EVIDENCE_CLASSES: dict[str, dict[str, str]] = {
    platform: (_ROLE_CLASSES if role is None else role.EVIDENCE_CLASSES)[platform]
    for platform, role in DISCLOSURE_ROLE.items()
}

# Rules whose field means something else than the platform default, from the plugins.
RULE_CLASSES: dict[str, dict[str, str]] = {
    rule_id: fields for role in dict.fromkeys(DISCLOSURE_ROLE.values())
    for rule_id, fields in getattr(role, "RULE_CLASSES", {}).items()
}

# The references between configuration objects (the schema report and the comparison) are findings of FortiOS.
_references = DISCLOSURE_ROLE["fortios"]

_MODE = Scope("netops_auditor_disclosure", default=STRICT)


@contextmanager
def disclosure_scope(security_modes: Mapping[str, Any] | None):
    with _MODE.use(requested_mode(security_modes)):
        yield


def mode() -> str:
    return _MODE.current()


def _own(platform: str, name: str):
    """What the plugin of the platform has under the name in its disclosure_role module; None without it."""
    return getattr(DISCLOSURE_ROLE.get(platform), name, None)


def _declared_class(platform: str, rule_id: str, field: str) -> str | None:
    override = RULE_CLASSES.get(rule_id, {}).get(field)
    return override if override is not None else EVIDENCE_CLASSES.get(platform, {}).get(field)


def evidence_class(platform: str, rule_id: str, field: str) -> str | None:
    """The declared class of an evidence field; None for a field without one."""
    own = _own(platform, "evidence_class")
    return _declared_class(platform, rule_id, field) if own is None else own(platform, rule_id, field, _declared_class)


def project_value(platform: str, finding: Mapping[str, Any], field: str, value: str) -> Projection:
    """The strict view of one string evidence value of a finding (with its provenance)."""
    if value == "":
        return _same(value, FACTS, FACTS)
    visibility = evidence_class(platform, finding.get("rule_id", ""), field)
    if visibility == FACTS:
        return _same(value, FACTS, FACTS)
    if visibility == CONFIG:
        own = _own(platform, "config_value")
        shown = None if own is None else own(platform, finding, field, value, CORE_PLATFORMS)
        if shown is not None:
            return shown
        return project(CORE_PLATFORMS.get(platform, platform), "config", value)
    return _opaque(value, OPAQUE if visibility in (OPAQUE, LOG) else UNCLASSIFIED)


def project_evidence(platform: str, finding: Mapping[str, Any]) -> tuple[dict, dict[str, Projection]]:
    """The strict evidence of a finding and the projection of each string field."""
    evidence = finding.get("evidence") or {}
    shown, projections = {}, {}
    for field, value in evidence.items():
        if isinstance(value, str):
            projections[field] = project_value(platform, finding, field, value)
            shown[field] = projections[field].text
        else:
            shown[field] = value
    return shown, projections


def _projected_entry(platform: str, entry: Mapping[str, Any], coverages: list) -> dict:
    if not isinstance(entry.get("evidence"), Mapping):
        return entry
    evidence, projections = project_evidence(platform, entry)
    coverages.extend(item.coverage for item in projections.values())
    return {**entry, "evidence": evidence}


def annotate_entries(result: dict, coverages: list) -> dict:
    return annotate(result, _weakest(coverages))


def compare_entry(finding: dict, entry: dict, coverages: list) -> dict:
    """The comparison carries no evidence, but a dangling reference key embeds its value."""
    if finding["rule_id"] != _references.DANGLING_REFERENCE:
        return entry
    value = finding["evidence"].get("value")
    if not isinstance(value, str):
        coverages.append(UNCLASSIFIED)
        return {**entry, "object_key": _opaque(entry["object_key"], UNCLASSIFIED).text}
    projected = project_value("fortios", finding, "value", value)
    coverages.append(projected.coverage)
    return {**entry, "object_key": _references._reference_key(finding, projected.text)}


def project_schema_report(report: dict) -> dict:
    """Project the returned page after the pinned report has been read and paginated."""
    if mode() != STRICT:
        return report
    if report["view"] != "findings":
        return annotate(report)
    coverages = []
    items = []
    for item in report["items"]:
        entry = _projected_entry("fortios", item, coverages)
        if (item.get("rule_id") in (_references.SCHEMA_REFERENCE, _references.DANGLING_REFERENCE)
                and "object_key" in item):
            shown = (entry.get("evidence") or {}).get("value")
            value = shown if isinstance(shown, str) else markers.OPAQUE_LINE
            entry = {**entry, "object_key": _references._reference_key(item, value)}
        items.append(entry)
    return annotate_entries({**report, "items": items}, coverages)


def project_listing(platform: str, listing: dict) -> dict:
    """list_findings in the current mode: the evidence of every finding projected in the strict mode."""
    if mode() != STRICT:
        return listing
    coverages: list = []
    findings = tuple(_projected_entry(platform, entry, coverages) for entry in listing.get("findings", ()))
    return annotate_entries({**listing, "findings": findings}, coverages)


def project_detail(platform: str, detail: dict | None) -> dict | None:
    """finding_detail in the current mode (no finding stays None)."""
    if mode() != STRICT or detail is None:
        return detail
    coverages: list = []
    entry = _projected_entry(platform, detail, coverages)
    return annotate_entries(entry, coverages)


def project_collection(result: dict) -> dict:
    """audit_collect in the current mode: its answer holds no device text, the strict mode only marks it."""
    if mode() != STRICT or not isinstance(result, dict):
        return result
    return annotate(result)
