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
from contextvars import ContextVar
import json
from typing import Any, Mapping

from netops_core.disclosure_strict import Projection, Provenance, markers, project, strict_layer
from netops_core.disclosure_strict.projection import split_lines
from netops_core.disclosure_strict.tables.forti import TABLES as FORTI_TABLES

from . import l1_linux, l1_ruckus

STRICT = "strict"
STANDARD = "standard"
MODES = (STRICT, STANDARD)

NO_DEVICE_TEXT_TOOLS = frozenset({"audit_status", "list_rules", "rule_detail", "findings_summary"})
STRICT_TOOLS = NO_DEVICE_TEXT_TOOLS | {"audit_collect", "list_findings", "finding_detail", "compare", "schema_report"}

FACTS = "facts"
CONFIG = "config"
LOG = "log"
OPAQUE = "opaque"
CLASSES = (FACTS, CONFIG, LOG, OPAQUE)
UNCLASSIFIED = "unclassified"
SCHEMA_REFERENCE = "fortios.schema.reference"
DANGLING_REFERENCE = "fortios.ref.dangling"

# Coverage of a response: the weakest coverage of any projected field, weakest first.
COVERAGE_ORDER = (UNCLASSIFIED, "none", OPAQUE, LOG, "allowlist", FACTS)

# The platform names of the strict layer for the Auditor catalogs.
CORE_PLATFORMS = {
    "arista-eos": "arista_eos",
    "cisco-ios": "cisco_ios",
    "cisco-nxos": "cisco_nxos",
    "exos": "exos",
    "fabric-engine": "fabric_engine",
    "fortiadc": "fortiadc",
    "fortios": "fortios",
    "fortiswitch": "fortiswitch",
    "juniper-junos": "juniper_junos",
    "linux": "linux",
    "ruckus": "ruckus_unleashed",
}

# The class of every evidence field a catalog declares, per platform.
EVIDENCE_CLASSES: dict[str, dict[str, str]] = {
    "arista-eos": dict.fromkeys(("count", "expected_vlan", "level", "reason", "vlan"), FACTS),
    "cisco-ios": dict.fromkeys(
        ("count", "expected", "level", "protocol", "seconds", "state", "storage_type", "version", "vlan"), FACTS),
    "cisco-nxos": dict.fromkeys(
        ("count", "expected", "level", "minutes", "port", "privacy", "protocols", "state", "vlan"), FACTS),
    "exos": {
        **dict.fromkeys(("code", "count", "dictionary", "field", "reason", "state"), FACTS),
        "command": CONFIG,
    },
    "fabric-engine": {"code": FACTS},
    "fortiadc": {
        **dict.fromkeys(("admin", "binding_count", "bindings", "build", "expired", "expires_at", "group",
                         "interface", "kind", "platform", "pool", "profile", "reason", "service", "vdoms",
                         "version", "versions", "warning_days"), FACTS),
        "trusted_hosts": CONFIG,
    },
    "fortios": {
        **dict.fromkeys(("account", "admin", "aspect", "attempts", "attribute", "code", "community", "count",
                         "enabled", "event_type", "interface", "ip6_trusthost_count", "issue", "kind", "minutes",
                         "object", "origin", "policies", "policy", "profile", "reason", "required", "server",
                         "services", "ssh_version", "target", "trusthost_count", "unrestricted", "vdoms",
                         "versions", "wan_via"), FACTS),
        **dict.fromkeys(("dstintf", "name", "security_level", "setting", "severity", "status", "value"), CONFIG),
    },
    "fortiswitch": {
        **dict.fromkeys(("access_mode", "admin", "attribute", "bpdu_guard", "build", "command", "destination",
                         "edge_port", "entry", "flag", "host", "hosts", "interface", "ip", "link", "med_policy",
                         "minimum", "mode", "model", "policy", "port", "profile", "remote_log", "serial", "server",
                         "source", "switch_log", "user", "value", "version", "vlan_id"), FACTS),
        "body": CONFIG,
        "description": OPAQUE,
    },
    "juniper-junos": dict.fromkeys(("count", "state"), FACTS),
    "linux": dict.fromkeys(("algorithms", "chains", "count", "mode", "owner", "process", "seconds", "service",
                            "state", "tries", "uid", "value"), FACTS),
    "ruckus": {"code": CONFIG},
}

# Rules whose field means something else than the platform default.
RULE_CLASSES: dict[str, dict[str, str]] = {
    # The name of a leftover NetOps safeguard object (its edit name, also in the object key).
    "fortios.mgmt.netops-safeguard-leftover": {"name": FACTS},
    # The name of the antivirus setting; its value is the config field "value".
    "fortios.av.detection-disabled": {"setting": FACTS},
}

# The configuration field a Forti config value comes from, per rule and evidence field: a field name, or
# ("evidence", key) for the field the evidence names, ("object_key",) for the field the object key names, or
# ("aspect", {aspect: field}).  The configuration context is the section of the finding.
FORTI_FIELDS: dict[str, dict[str, Any]] = {
    DANGLING_REFERENCE: {"value": ("evidence", "attribute")},
    "fortios.policy.utm-without-ssl": {"name": "name"},
    "fortios.policy.service-all": {"name": "name"},
    "fortios.policy.logging-disabled": {"name": "name"},
    "fortios.crypto.static-key-ciphers": {"setting": "ssl-static-key-ciphers"},
    "fortios.crypto.strong-crypto-disabled": {"setting": "strong-crypto"},
    "fortios.auth.ldap-without-tls": {"setting": "secure"},
    "fortios.mgmt.password-policy": {"value": ("aspect", {"status": "status", "scope": "apply-to",
                                                          "length": "minimum-length"})},
    "fortios.logging.single-cpu-high": {"value": ("object_key",)},
    "fortios.mgmt.gui-display-hostname": {"value": ("object_key",)},
    "fortios.logging.faz-unencrypted": {"value": ("aspect", {"reliable": "reliable",
                                                             "enc-algorithm": "enc-algorithm"})},
    "fortios.vpn.ssl-legacy-tls": {"value": ("aspect", {"min-version": "ssl-min-proto-ver",
                                                        "max-version": "ssl-max-proto-ver",
                                                        "algorithm": "algorithm"})},
    "fortios.av.detection-disabled": {"value": ("evidence", "setting")},
    "fortios.policy.wan-missing-profile": {"dstintf": "dstintf"},
    "fortios.snmp.v3-auth-priv": {"security_level": "security-level"},
    "fortios.logging.syslog-level": {"severity": "severity"},
    "fortios.ports.unused-up": {"status": "status"},
    "fortiadc.mgmt.trusted-hosts-open": {"trusted_hosts": "trusted-hosts"},
}

# Forti firmware whose field policy decides a value: a value stays only when every tested policy of the platform
# shows it (the firmware of a stored run is not recorded).
_FORTIOS_MODEL = "FortiGate-60F"
FORTI_FIRMWARE = {
    "fortios": tuple((_FORTIOS_MODEL, version, build)
                     for version, build in sorted(FORTI_TABLES["fortios"]["builds"].items())),
    "fortiadc": (tuple(FORTI_TABLES["fortiadc"]["supported_firmware"]),),
}

_MODE: ContextVar[str] = ContextVar("netops_auditor_disclosure", default=STRICT)


def requested_mode(security_modes: Mapping[str, Any] | None) -> str:
    """The disclosure mode of a worker message: standard only when it says so, strict otherwise."""
    if not isinstance(security_modes, Mapping):
        return STRICT
    return STANDARD if security_modes.get("disclosure") == STANDARD else STRICT


@contextmanager
def disclosure_scope(security_modes: Mapping[str, Any] | None):
    """Answer the calls inside the scope in the disclosure mode of ``security_modes``."""
    token = _MODE.set(requested_mode(security_modes))
    try:
        yield
    finally:
        _MODE.reset(token)


def mode() -> str:
    return _MODE.get()


def evidence_class(platform: str, rule_id: str, field: str) -> str | None:
    """The declared class of an evidence field; None for a field without one."""
    if platform == "linux" and field == l1_linux.RAW_FILE_EVIDENCE:
        return OPAQUE
    if platform == "fortios" and rule_id.startswith("fortios.schema."):
        return {"attribute": FACTS, "reason": FACTS, "vdom": FACTS, "value": CONFIG}.get(field)
    override = RULE_CLASSES.get(rule_id, {}).get(field)
    return override if override is not None else EVIDENCE_CLASSES.get(platform, {}).get(field)


def _same(text: str, coverage: str, reason: str) -> Projection:
    lines = split_lines(text)
    return Projection(text, tuple(Provenance("same", (number, number + 1), reason) for number in range(len(lines))),
                      (), strict_layer(), coverage)


def _opaque(text: str, coverage: str) -> Projection:
    """Every line becomes the opaque line marker; a line that is already hidden stays."""
    out, provenance = [], []
    for number, (body, ending) in enumerate(split_lines(text)):
        hidden = markers.is_placeholder_line(body) or body in markers.CLASS_MARKERS
        out.append((body if hidden or not body.strip() else markers.OPAQUE_LINE) + ending)
        provenance.append(Provenance("same", (number, number + 1), "blank") if not body.strip() and not hidden
                          else Provenance("marker", (number, number + 1), "placeholder" if hidden else coverage))
    return Projection("".join(out), tuple(provenance), (), strict_layer(), coverage)


def _forti_field(source: Any, finding: Mapping[str, Any], evidence: Mapping[str, Any]) -> str | None:
    if isinstance(source, str):
        return source
    if source[0] == "evidence":
        value = evidence.get(source[1])
        return value if isinstance(value, str) else None
    if source[0] == "object_key":
        value = finding.get("object_key")
        return value if isinstance(value, str) else None
    if source[0] == "aspect":
        aspect = evidence.get("aspect")
        return source[1].get(aspect) if isinstance(aspect, str) else None
    return None


def _forti_line(field: str, value: str) -> str | None:
    words = value.split(" ")
    if not field or any(character.isspace() for character in field) or not all(words):
        return None
    return "set %s %s" % (field, " ".join(json.dumps(word) for word in words))


def _forti_value(platform: str, section: Any, field: str | None, value: str) -> Projection:
    """The value of a Forti configuration field: unchanged when the field policy of every tested firmware keeps
    the value of the field in its context, else the marker the policy put in its place."""
    marker = markers.FORTI_UNCLASSIFIED
    line = None if field is None else _forti_line(field, value)
    if (line is None or not isinstance(section, str) or not section.strip() or "\n" in value or "\r" in value
            or "\n" in section or "\r" in section):
        return _replaced(value, marker)
    stream = "config %s\n    %s\nend\n" % (section.strip(), line)
    for firmware in FORTI_FIRMWARE[platform]:
        projected = project(CORE_PLATFORMS[platform], "config", stream, {"firmware": firmware})
        shown = split_lines(projected.text)[1][0] if projected.refused is None else None
        if shown != "    " + line:
            prefix = "    set %s " % field
            if shown is not None and shown.startswith(prefix) and shown[len(prefix):] in markers.markers(platform):
                marker = shown[len(prefix):]
            return _replaced(value, marker)
    return _same(value, "allowlist", "allowlist")


def _replaced(value: str, marker: str) -> Projection:
    """Every line of the value becomes the marker; a line that is only a placeholder stays."""
    out, provenance = [], []
    for number, (body, ending) in enumerate(split_lines(value)):
        hidden = markers.is_placeholder_line(body)
        out.append((body if hidden or not body.strip() else marker) + ending)
        provenance.append(Provenance("same", (number, number + 1), "blank") if not body.strip() and not hidden
                          else Provenance("marker", (number, number + 1),
                                          "placeholder" if hidden else "not-allowlisted"))
    return Projection("".join(out), tuple(provenance), (), strict_layer(), "allowlist")


def _ruckus_value(finding: Mapping[str, Any], value: str) -> Projection:
    heading = l1_ruckus.evidence_heading(finding.get("section"), finding.get("rule_id"))
    if heading is None or any(not char.isprintable() for char in value):
        return _opaque(value, UNCLASSIFIED)
    if value == markers.withheld_line(heading):
        return _same(value, "allowlist", "section-not-allowlisted")
    # The parser stores typed sections. Frame this scalar with its CLI heading so the same grammar
    # decides it as a configuration read. The empty Identity section lets the grammar read an excerpt.
    anchor = "Identity:\n"
    block = f"{heading}:\n  {value}"
    projected = project(CORE_PLATFORMS["ruckus"], CONFIG, anchor + block)
    shown = projected.text.removeprefix(anchor)
    if shown == block:
        return _same(value, "allowlist", "allowlist")
    if shown == markers.withheld_line(heading):
        item = projected.provenance[-1]
        return Projection(shown, (Provenance(item.kind, (0, 2), item.reason),), (), projected.strict_layer,
                          projected.coverage)
    return _opaque(value, OPAQUE)


def project_value(platform: str, finding: Mapping[str, Any], field: str, value: str) -> Projection:
    """The strict view of one string evidence value of a finding (with its provenance)."""
    if value == "":
        return _same(value, FACTS, FACTS)
    visibility = evidence_class(platform, finding.get("rule_id", ""), field)
    if visibility == FACTS:
        return _same(value, FACTS, FACTS)
    if visibility == CONFIG:
        if platform == "ruckus":
            return _ruckus_value(finding, value)
        if platform in FORTI_FIRMWARE:
            rule = finding.get("rule_id", "")
            source = ("evidence", "attribute") if rule == SCHEMA_REFERENCE else FORTI_FIELDS.get(rule, {}).get(field)
            evidence = finding.get("evidence") or {}
            # Scoped catalog findings wrap the rule's original key with its VDOM.
            if source == ("object_key",) and (key := _key_parts(finding, 2)) is not None:
                finding = {**finding, "object_key": key[1]}
            name = None if source is None else _forti_field(source, finding, evidence)
            return _forti_value(platform, finding.get("section"), name, value)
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


def _weakest(coverages) -> str:
    present = set(coverages)
    return next((name for name in COVERAGE_ORDER if name in present), FACTS)


def _projected_entry(platform: str, entry: Mapping[str, Any], coverages: list) -> dict:
    if not isinstance(entry.get("evidence"), Mapping):
        return entry
    evidence, projections = project_evidence(platform, entry)
    coverages.extend(item.coverage for item in projections.values())
    return {**entry, "evidence": evidence}


def annotate(result: dict, coverage: str = FACTS) -> dict:
    """The strict layer markers of a strict response."""
    return {**result, "strict_layer": strict_layer(), "strict_coverage": coverage}


def annotate_entries(result: dict, coverages: list) -> dict:
    return annotate(result, _weakest(coverages))


def _key_parts(finding, size):
    try:
        parts = json.loads(finding["object_key"])
    except (ValueError, KeyError, TypeError):
        return None
    return parts if isinstance(parts, list) and len(parts) == size else None


def _reference_key(finding, value):
    """Project a configuration value repeated in a reference finding's display key."""
    if finding["rule_id"] == SCHEMA_REFERENCE:
        parts = _key_parts(finding, 5)
        if parts is not None:
            return json.dumps([*parts[:-1], value], ensure_ascii=False, separators=(",", ":"))
    else:
        evidence = finding["evidence"]
        prefix = "%s/%s/%s/" % (finding["section"], evidence.get("policy"), evidence.get("attribute"))
        parts = _key_parts(finding, 2)
        key = finding["object_key"] if parts is None else parts[1]
        if isinstance(key, str) and key.startswith(prefix):
            shown = prefix + value
            return shown if parts is None else json.dumps([parts[0], shown], separators=(",", ":"))
    return _opaque(finding["object_key"], UNCLASSIFIED).text


def compare_entry(finding: dict, entry: dict, coverages: list) -> dict:
    """The comparison carries no evidence, but a dangling reference key embeds its value."""
    if finding["rule_id"] != DANGLING_REFERENCE:
        return entry
    value = finding["evidence"].get("value")
    if not isinstance(value, str):
        coverages.append(UNCLASSIFIED)
        return {**entry, "object_key": _opaque(entry["object_key"], UNCLASSIFIED).text}
    projected = project_value("fortios", finding, "value", value)
    coverages.append(projected.coverage)
    return {**entry, "object_key": _reference_key(finding, projected.text)}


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
        if item.get("rule_id") in (SCHEMA_REFERENCE, DANGLING_REFERENCE) and "object_key" in item:
            shown = (entry.get("evidence") or {}).get("value")
            value = shown if isinstance(shown, str) else markers.OPAQUE_LINE
            entry = {**entry, "object_key": _reference_key(item, value)}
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
