"""Fortinet in the strict disclosure of the Auditor: the classes of the evidence fields, the configuration field a value
comes from and the field policies of the tested firmware.

The Auditor (netops_auditor.disclosure) asks these functions through the registry and passes its platform names of the
strict layer at call time.
"""
from __future__ import annotations

import json
from typing import Any, Mapping

from netops_core.disclosure_channels import (
    CONFIG, FACTS, OPAQUE, UNCLASSIFIED, opaque as _opaque, replaced as _replaced, same as _same,
)
from netops_core.disclosure_strict import Projection, markers, project
from netops_core.disclosure_strict.projection import split_lines

from ..disclosure.tables.forti import TABLES as POLICY_TABLES

SCHEMA_REFERENCE = "fortios.schema.reference"
DANGLING_REFERENCE = "fortios.ref.dangling"

# The class of every evidence field a catalog declares, per platform.
EVIDENCE_CLASSES: dict[str, dict[str, str]] = {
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
FORTI_TABLES = {os: POLICY_TABLES[os] for os in ("fortios", "fortiadc")}
FORTI_FIRMWARE = {
    "fortios": tuple((_FORTIOS_MODEL, version, build)
                     for version, build in sorted(FORTI_TABLES["fortios"]["builds"].items())),
    "fortiadc": (tuple(FORTI_TABLES["fortiadc"]["supported_firmware"]),),
}


def evidence_class(platform, rule_id, field, declared):
    """The findings of the schema check have their own fields; `declared` reads the class tables."""
    if platform == "fortios" and rule_id.startswith("fortios.schema."):
        return {"attribute": FACTS, "reason": FACTS, "vdom": FACTS, "value": CONFIG}.get(field)
    return declared(platform, rule_id, field)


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


def _forti_value(platform: str, section: Any, field: str | None, value: str,
                 core_platforms: Mapping[str, str]) -> Projection:
    """The value of a Forti configuration field: unchanged when the field policy of every tested firmware keeps
    the value of the field in its context, else the marker the policy put in its place."""
    marker = markers.FORTI_UNCLASSIFIED
    line = None if field is None else _forti_line(field, value)
    if (line is None or not isinstance(section, str) or not section.strip() or "\n" in value or "\r" in value
            or "\n" in section or "\r" in section):
        return _replaced(value, marker)
    stream = "config %s\n    %s\nend\n" % (section.strip(), line)
    for firmware in FORTI_FIRMWARE[platform]:
        projected = project(core_platforms[platform], "config", stream, {"firmware": firmware})
        shown = split_lines(projected.text)[1][0] if projected.refused is None else None
        if shown != "    " + line:
            prefix = "    set %s " % field
            if shown is not None and shown.startswith(prefix) and shown[len(prefix):] in markers.markers(platform):
                marker = shown[len(prefix):]
            return _replaced(value, marker)
    return _same(value, "allowlist", "allowlist")


def config_value(platform, finding, field, value, core_platforms) -> Projection | None:
    """The strict view of a configuration value; None for a platform without field tables (the shared grammar)."""
    if platform not in FORTI_FIRMWARE:
        return None
    rule = finding.get("rule_id", "")
    source = ("evidence", "attribute") if rule == SCHEMA_REFERENCE else FORTI_FIELDS.get(rule, {}).get(field)
    evidence = finding.get("evidence") or {}
    # Scoped catalog findings wrap the rule's original key with its VDOM.
    if source == ("object_key",) and (key := _key_parts(finding, 2)) is not None:
        finding = {**finding, "object_key": key[1]}
    name = None if source is None else _forti_field(source, finding, evidence)
    return _forti_value(platform, finding.get("section"), name, value, core_platforms)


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


def compare_entry(finding, entry, project_value, record_coverage) -> dict:
    """Rebuild the comparison key without returning the underlying evidence."""
    if finding["rule_id"] != DANGLING_REFERENCE:
        return entry
    value = finding["evidence"].get("value")
    if not isinstance(value, str):
        record_coverage(UNCLASSIFIED)
        return {**entry, "object_key": _opaque(entry["object_key"], UNCLASSIFIED).text}
    projected = project_value("fortios", finding, "value", value)
    record_coverage(projected.coverage)
    return {**entry, "object_key": _reference_key(finding, projected.text)}


def schema_entry(item, entry) -> dict:
    """Use only the projected evidence for the value embedded in a report key."""
    if item.get("rule_id") not in (SCHEMA_REFERENCE, DANGLING_REFERENCE) or "object_key" not in item:
        return entry
    shown = (entry.get("evidence") or {}).get("value")
    value = shown if isinstance(shown, str) else markers.OPAQUE_LINE
    return {**entry, "object_key": _reference_key(item, value)}
