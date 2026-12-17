"""Shared schema loading, section visibility, findings and device overview contracts."""

from __future__ import annotations

import hashlib
import json
import math
import re
from dataclasses import dataclass, field
from datetime import date, datetime, timezone
from typing import Any, Literal, Mapping

from .inputs import InputError, read_regular
from .platforms import DeviceIdentity

MAX_BYTES = 16 * 1024 * 1024


class SchemaError(ValueError):
    pass


def _unique(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise SchemaError("schema contains duplicate fields")
        result[key] = value
    return result


@dataclass(frozen=True)
class ConfigInstance:
    path: str
    scope: str | None
    owners: tuple
    node: object

    @property
    def key(self):
        return self.owners[-1][1] if self.owners and self.owners[-1][0] == self.path else ""


def _finite(text):
    value = float(text)
    if not math.isfinite(value):
        raise SchemaError("nonfinite schema value")
    return value


def load_schema(path, library, expected_sha256=None):
    """Pass the bounded document and its original digest to the platform validator."""
    try:
        raw = read_regular(path, MAX_BYTES)
        document = json.loads(raw.decode("utf-8"), object_pairs_hook=_unique, parse_float=_finite,
                              parse_constant=lambda _: (_ for _ in ()).throw(SchemaError("nonfinite schema value")))
        digest = hashlib.sha256(raw).hexdigest()
        if expected_sha256 is not None and digest != expected_sha256:
            raise SchemaError("schema content does not match the configured digest")
        return library(document, digest)
    except SchemaError:
        raise
    except (OSError, InputError, UnicodeError, ValueError, TypeError, RecursionError):
        raise SchemaError("schema cannot be read as a bounded UTF-8 JSON document") from None


VISIBLE = "visible"
HIDDEN = "hidden"
UNPROVEN = "unproven"
INCOMPLETE = "incomplete"
NOT_SUPPORTED = "not-supported"

REASONS = {
    VISIBLE: frozenset({"content", "verified-profile", "auxiliary-output"}),
    HIDDEN: frozenset({"access-denied", "permission-denied"}),
    UNPROVEN: frozenset({"visibility-unproven", "inheritance-unresolved", "admin-visibility-unproven"}),
    INCOMPLETE: frozenset({"pager", "timeout", "output-limit", "truncated", "invalid-utf8", "admin-profile-mismatch",
                           "authentication-failed", "transport-error", "command-rejected", "unrecognized-output"}),
    NOT_SUPPORTED: frozenset({"command-unavailable", "platform-not-supported"}),
}


@dataclass(frozen=True)
class SectionVisibility:
    state: str
    reason: str

    def __post_init__(self):
        if self.reason not in REASONS.get(self.state, ()):
            raise ValueError("invalid section visibility or reason")


@dataclass(frozen=True)
class SSHStep:
    command: str
    field: str = ""
    expect: str = ""
    known: tuple = ()
    remedy: str = ""
    snapshot: bool = False
    prompt: bool = False
    section: str = ""
    # A required first step whose answer must prove the device identity before any further command.
    identity: bool = False


SEVERITIES = ("high", "medium", "low", "info")
CLASSES = ("fakt", "usudek")
EVIDENCE_TYPES = (str, int, bool)
FINGERPRINT_VERSION = 2
FINGERPRINT_SEPARATOR = "\x1f"


class FingerprintError(ValueError):
    pass


def checked_component(name: str, value: str) -> str:
    if FINGERPRINT_SEPARATOR in value:
        raise FingerprintError("%s holds U+001F, the separator of the finding fingerprint" % name)
    return value


def _digest(*components) -> str:
    values = tuple(checked_component(name, value) for name, value in components)
    return hashlib.sha256(FINGERPRINT_SEPARATOR.join(values).encode("utf-8")).hexdigest()


def fingerprint_of(rule_id, rule_version, tenant, device, object_key) -> str:
    return _digest(
        ("rule_id", rule_id),
        ("rule_version", str(rule_version)),
        ("tenant", tenant),
        ("device", device),
        ("object_key", object_key),
    )


@dataclass(frozen=True)
class Finding:
    rule_id: str
    rule_version: int
    tenant: str
    device: str
    object_key: str
    severity: str
    rule_class: str
    section: str
    line: int
    evidence: tuple = field(default_factory=tuple)
    identity_fingerprint: str | None = field(default=None, repr=False)

    def fingerprint(self) -> str:
        if self.identity_fingerprint is not None:
            return self.identity_fingerprint
        return fingerprint_of(
            self.rule_id, self.rule_version, self.tenant, self.device, self.object_key
        )

    def as_dict(self) -> dict:
        return {
            "rule_id": self.rule_id,
            "rule_version": self.rule_version,
            "tenant": self.tenant,
            "device": self.device,
            "object_key": self.object_key,
            "severity": self.severity,
            "class": self.rule_class,
            "section": self.section,
            "line": self.line,
            "evidence": dict(self.evidence),
            "fingerprint": self.fingerprint(),
        }


@dataclass(frozen=True)
class Scope:
    platform: str
    enabled_queries: tuple[str, ...]
    read_inventory: Mapping[str, tuple[str, ...]]
    device_types: tuple[str, ...] = ()
    https_enrolled: bool = False


@dataclass(frozen=True)
class ReadSpec:
    """Fixed read declaration. Dependencies name earlier steps in the same plan.

    The frame determines the minimum command cost from the catalog and scope.
    A declared cost can reserve more for a step with additional scope work.
    """

    id: str
    query: str
    fields: tuple[str, ...]
    parameters: Mapping[str, str] = field(default_factory=dict)
    requires: tuple[str, ...] = ()
    cost: int = 1
    transport: Literal["ssh", "https"] = "ssh"

    def wire(self) -> dict[str, Any]:
        return {"id": self.id, "query": self.query, "fields": self.fields, "parameters": dict(self.parameters),
                "requires": self.requires, "cost": self.cost, "transport": self.transport}

    def source(self, platform: str) -> dict[str, str]:
        if self.transport == "https":
            return {"transport": "https", "monitor": self.query}
        return {"transport": "ssh", "platform": platform, "query": self.query}


@dataclass(frozen=True)
class ReadResult:
    """Redacted parser input. Document is the original structure of a verified HTTPS GET."""

    spec: ReadSpec
    status: str
    duration_ms: int | None = None
    observed_at: str | None = None
    reason: str | None = None
    text: str | None = None
    document: dict[str, Any] | None = None
    retry_after_seconds: int | None = None
    reachability: str = "unknown"
    scope: Mapping[str, Any] = field(default_factory=dict)
    # Exit status of the SSH read when the transport reported one; adapters may require the measured
    # status before they recognize a device answer. It is not part of the public read record.
    rc: int | None = None
    identity: DeviceIdentity | None = field(default=None, repr=False)

    def public(self, platform: str) -> dict[str, Any]:
        return {"id": self.spec.id, "source": self.spec.source(platform), "status": self.status,
                "duration_ms": self.duration_ms, "observed_at": self.observed_at, "fields": list(self.spec.fields)}


@dataclass
class DeviceFacts:
    """Normalized fields and evidence. Read and missing records from the frame are added separately.

    Adapters may downgrade a read to incomplete when their parser detects missing coverage.
    `answered_reads` maps a read whose device answer the frame could not classify (reason
    `unparsed`) to `empty` (a valid answer without data, e.g. no managed access point) or
    `not_applicable` (the device explicitly states that the capability is absent or not
    configured). The adapter recognizes only exact, measured device answers; refusals,
    timeouts and authorization reasons are never changed.
    """

    fields: dict[str, Any] = field(default_factory=dict)
    missing: list[dict[str, Any]] = field(default_factory=list)
    findings: list[dict[str, Any]] = field(default_factory=list)
    incomplete_reads: tuple[str, ...] = ()
    answered_reads: Mapping[str, str] = field(default_factory=dict)


def refused_lines(read: ReadResult | None) -> list[str] | None:
    """Stripped non-blank lines of a captured answer the frame left unparsed, else None.

    Adapters compare them with exact, measured device answers before naming the read in
    `DeviceFacts.answered_reads`.
    """
    if read is None or read.reason != "unparsed" or read.text is None:
        return None
    return [line.strip() for line in read.text.splitlines() if line.strip()]


def missing(field: str, reason: str, **details: Any) -> dict[str, Any]:
    return {"field": field, "reason": reason, **details}


def with_identity(query: str, specs: tuple[ReadSpec, ...]) -> tuple[ReadSpec, ...]:
    if not isinstance(specs, tuple):
        raise ValueError("overview plan must be a tuple")
    if specs and not isinstance(specs[0], ReadSpec):
        raise ValueError("invalid overview identity declaration")
    if (specs and specs[0].transport == "ssh" and specs[0].query == query
            and not specs[0].parameters and not specs[0].requires):
        plan = specs
    else:
        plan = (ReadSpec("identity", query, ("identity",)), *specs)
    seen = set()
    for spec in plan:
        if (not isinstance(spec, ReadSpec) or not re.fullmatch(r"[a-zA-Z0-9_:.\-]{1,128}", spec.id)
                or spec.id in seen
                or not spec.fields or not set(spec.requires) <= seen
                or spec.transport not in ("ssh", "https")
                or type(spec.cost) is not int or not 1 <= spec.cost <= 30):
            raise ValueError("invalid overview read declaration")
        seen.add(spec.id)
    return plan


def expiry_state(expires_on: str, *, today: date | None = None) -> str:
    """Classify a confirmed calendar expiry against the current UTC date."""
    remaining = (date.fromisoformat(expires_on) - (today or datetime.now(timezone.utc).date())).days
    return "expired" if remaining < 0 else "expiring" if remaining <= 30 else "valid"
