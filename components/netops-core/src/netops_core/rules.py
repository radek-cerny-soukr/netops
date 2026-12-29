"""Shared audit rules. Callers supply fixed catalogs, checks and the finding schema."""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from types import MappingProxyType

from . import api
from .domain_schema import UNPROVEN, VISIBLE, SectionVisibility
from .platforms import DeviceIdentity


TAXONOMY = frozenset({"mgmt", "aaa", "snmp", "time", "logging", "services", "l2", "l3", "ports", "fabric",
                      "scope", "stp", "lldp", "nac", "dhcp", "poe"})


@dataclass(frozen=True)
class SnapshotMetadata:
    inventory_platform: str
    sections: dict = field(default_factory=dict)
    auxiliary: dict = field(default_factory=dict, repr=False)
    complete: bool = False
    integrity_reason: str = ""
    tree: object | None = field(default=None, repr=False)
    # A platform's verified live audit context.
    audit_context: object | None = field(default=None, repr=False, compare=False)
    identity: DeviceIdentity | None = field(default=None, repr=False, compare=False)
    controller: DeviceIdentity | None = field(default=None, repr=False, compare=False)

    def visibility(self, section):
        return self.sections.get(section, SectionVisibility(UNPROVEN, "visibility-unproven"))


@dataclass(frozen=True)
class AuditContext:
    intent: dict = field(default_factory=dict)
    snapshot: SnapshotMetadata | None = None
    live: bool = False
    management_policy: dict | None = None
    # False for a caller that reads no audit intent (the Admin audit gate): checks the intent would
    # request stay evaluated there instead of not-evaluated with policy-not-configured.
    intent_read: bool = True

    @property
    def identity(self) -> DeviceIdentity | None:
        return self.snapshot.identity if self.live and self.snapshot is not None else None

    def visibility(self, section):
        if self.snapshot is not None:
            return self.snapshot.visibility(section)
        return SectionVisibility(UNPROVEN, "visibility-unproven")


EVALUATED = "evaluated"
NOT_EVALUATED = "not-evaluated"
UNSUPPORTED = "unsupported"
RULE_STATES = (EVALUATED, NOT_EVALUATED, UNSUPPORTED)
SECTION_MISSING = "section-missing"
POLICY_NOT_CONFIGURED = "policy-not-configured"


class CatalogError(Exception):
    pass


class CheckError(Exception):
    pass


@dataclass(frozen=True)
class Rule:
    id: str
    version: int
    check: str
    rule_class: str
    severity: str
    evidence_fields: tuple
    title: str
    remediation: str
    refs: tuple
    known_false_positives: str
    scope_gate: bool = False
    sections: tuple = ()
    default_sections: tuple = ()


def section_missing(name: str) -> str:
    return "%s: %s" % (SECTION_MISSING, name)


RULE_ID = re.compile(r"([a-z0-9-]+)\.([a-z0-9-]+)\.([a-z0-9-]+)")
VERSION = re.compile(r"([a-z0-9-]+):[1-9][0-9]*:[a-f0-9]{64}(?::[a-f0-9]{64})?")


@dataclass(frozen=True)
class Check:
    name: str
    function: Callable
    contextual: bool = False
    status: Callable | None = None
    audit_context: bool = False
    applies: Callable | None = None
    partial: bool = False
    offline_scope: Callable | None = None
    unconfigured: str | None = None

    def __post_init__(self):
        if (self.applies is not None or self.partial or self.offline_scope is not None
                or self.unconfigured) and not self.audit_context:
            raise CheckError("Auditor context is required for applicability or partial evaluation")
        if self.partial and self.status is None:
            raise CheckError("partial evaluation requires a status callback")


def rule_handler(check: Check, resources, request):
    if not isinstance(request, api.RuleRequest):
        raise TypeError("invalid Auditor rule request")
    if check.audit_context or check.contextual:
        return check.function(request.tree, request.argument)
    return check.function(request.tree)


@dataclass(frozen=True)
class Catalog:
    path: Path
    legacy: bool = False
    scope_markers: tuple[str, ...] = ()
    inherent_gap: Callable | None = None


# The placeholder of a value that class credential-attribute masks in the evidence.
EVIDENCE_REDACTED = "NETOPS_REDACTED"


def _credential_evidence(raw: dict) -> dict:
    """Class credential-attribute (1.0.19, netops_core.credential_attributes) as the last step of the evidence: the
    value of an attribute named like a credential (an ``attribute``/``field`` and its ``value``) and of every ``set``
    line inside a text. The checks have decided before, on the configuration itself."""
    from netops_core import credential_attributes

    masked = dict(raw)
    name = raw.get("attribute", raw.get("field"))
    value = raw.get("value")
    if isinstance(name, str) and isinstance(value, str) and credential_attributes.attribute_masked(
            name, value.split() or [""]):
        masked["value"] = EVIDENCE_REDACTED
    for key, item in masked.items():
        if not isinstance(item, str) or "set" not in item:
            continue
        if "\n" in item:
            masked[key] = credential_attributes.mask_credential_attributes(item, lambda: EVIDENCE_REDACTED)[0]
        else:
            # One configuration line without its block: the attribute is the word before the value either way.
            line = item.strip()
            shown, count = credential_attributes.mask_set_line(line, lambda: EVIDENCE_REDACTED)
            if count:
                masked[key] = item.replace(line, shown, 1)
    return masked


def _ordered(findings) -> tuple:
    return tuple(sorted(findings, key=lambda f: (f.rule_id, f.object_key)))


def _present(tree, name) -> bool:
    modules = getattr(tree, "modules", None)
    if modules is not None:
        return name in modules
    return tree.section(name) is not None


def is_not_applicable(reason) -> bool:
    return reason.partition(":")[0] == "not-applicable"


def unevaluated_rules(statuses) -> frozenset:
    return frozenset(rule for rule, item in (statuses or {}).items() if item["status"] != EVALUATED)


def missing_required(statuses) -> dict:
    """Reasons for mandatory gaps after the caller applies its tolerance policy."""
    return {rule: item["reason"] or item["status"] for rule, item in statuses.items()
            if item["required"] and item["status"] != EVALUATED}


def signature(evidence) -> str:
    return hashlib.sha256(json.dumps(dict(evidence), sort_keys=True).encode()).hexdigest()


class RuleEngine:
    """Bind the host's finding schema and explicit contributions without import-time registration."""

    def __init__(self, catalogs: Mapping[str, Catalog], checks: Iterable[Check], findings):
        self.catalogs = MappingProxyType(dict(catalogs))
        by_name = {}
        for check in checks:
            if check.name in by_name:
                raise CheckError("duplicate check %s" % check.name)
            by_name[check.name] = check
        self.checks = MappingProxyType(by_name)
        self.schema = findings
        self.markers = frozenset(
            marker for key, catalog in self.catalogs.items()
            for marker in (key + ".snapshot.incomplete", *catalog.scope_markers)
        )

    def registered_checks(self) -> tuple:
        return tuple(sorted(self.checks))

    def catalog_path(self, platform):
        if not isinstance(platform, str) or platform not in self.catalogs:
            raise CatalogError("unknown Auditor catalog")
        return self.catalogs[platform].path

    def run_platform(self, rules_version):
        match = VERSION.fullmatch(rules_version) if isinstance(rules_version, str) else None
        return match[1] if match and match[1] in self.catalogs else None

    def available_platforms(self, *, require_all=False, logger=None):
        available = []
        for platform in self.catalogs:
            try:
                if not require_all and not self.catalogs[platform].legacy and not self.catalog_path(platform).exists():
                    continue
                self.load_catalog(platform)
            except (CatalogError, OSError) as error:
                if require_all:
                    raise
                reason = (error.strerror or type(error).__name__) if isinstance(error, OSError) else str(error)
                import logging

                (logger or logging.getLogger(__name__)).warning("Auditor catalog %s is unavailable: %s", platform, reason)
                continue
            available.append(platform)
        return tuple(available)

    def load_catalog(self, platform: str) -> tuple:
        return self.load_catalog_digest(platform)[0]

    def load_catalog_digest(self, platform: str) -> tuple:
        """The rules of a catalog and the sha256 of the very bytes they were read from."""
        path = self.catalog_path(platform)
        try:
            data = path.read_bytes()
            digest = hashlib.sha256(data).hexdigest()
            document = json.loads(data.decode("utf-8"))
        except FileNotFoundError:
            raise CatalogError("rules are unavailable for %s: catalog is missing" % platform) from None
        except (ValueError, RecursionError):
            raise CatalogError("catalog is not readable JSON") from None
        rows = document.get("rules") if isinstance(document, dict) else None
        if not isinstance(rows, list) or not rows:
            raise CatalogError("catalog has no rule definitions")
        rules, seen = [], set()
        for item in rows:
            required = ("id", "version", "check", "class", "severity", "evidence_fields", "title", "remediation")
            if (not isinstance(item, dict) or any(key not in item for key in required)
                    or any(not isinstance(item[key], str) or not item[key].strip()
                           for key in required if key not in ("version", "evidence_fields"))
                    or type(item["version"]) is not int or item["version"] <= 0
                    or not isinstance(item["evidence_fields"], list) or not item["evidence_fields"]
                    or not all(isinstance(key, str) and key for key in item["evidence_fields"])
                    or not isinstance(item.get("refs", []), list)
                    or not all(isinstance(ref, str) for ref in item.get("refs", []))
                    or not isinstance(item.get("known_false_positives", ""), str)
                    or type(item.get("scope_gate", False)) is not bool):
                raise CatalogError("incomplete or invalid rule definition")
            try:
                self.schema.checked_component("id", item["id"])
            except self.schema.FingerprintError as error:
                raise CatalogError("%r: %s" % (item["id"], error)) from None
            match = RULE_ID.fullmatch(item["id"])
            if not match or match[1] != platform or not self.catalogs[platform].legacy and match[2] not in TAXONOMY:
                raise CatalogError("invalid rule ID for catalog %s" % platform)
            sections = item.get("sections")
            if not isinstance(sections, list) or not all(isinstance(name, str) and name for name in sections):
                raise CatalogError("%s: sections are not declared" % item["id"])
            defaults = item.get("default_sections", [])
            if not isinstance(defaults, list) or not all(isinstance(name, str) and name for name in defaults):
                raise CatalogError("%s: default sections are not a list of names" % item["id"])
            if set(sections) & set(defaults):
                raise CatalogError("%s: a section is both required and default" % item["id"])
            rule = Rule(
                id=item["id"],
                version=item["version"],
                check=item["check"],
                rule_class=item["class"],
                severity=item["severity"],
                evidence_fields=tuple(item["evidence_fields"]),
                title=item["title"],
                remediation=item["remediation"],
                refs=tuple(item.get("refs", ())),
                known_false_positives=item.get("known_false_positives", ""),
                scope_gate=bool(item.get("scope_gate", False)),
                sections=tuple(sections),
                default_sections=tuple(defaults),
            )
            if rule.id in seen:
                raise CatalogError("duplicate rule id %s" % rule.id)
            if rule.severity not in self.schema.SEVERITIES:
                raise CatalogError("%s: unknown severity %s" % (rule.id, rule.severity))
            if rule.rule_class not in self.schema.CLASSES:
                raise CatalogError("%s: unknown class %s" % (rule.id, rule.rule_class))
            if rule.rule_class == "usudek" and rule.severity == "high":
                raise CatalogError("%s: class usudek must not be high severity" % rule.id)
            if rule.check not in self.checks:
                raise CatalogError("%s: check %s is not implemented" % (rule.id, rule.check))
            seen.add(rule.id)
            rules.append(rule)
        return tuple(rules), digest

    def _evidence(self, rule: Rule, raw: dict) -> tuple:
        unknown = set(raw) - set(rule.evidence_fields)
        if unknown:
            raise CheckError("%s: evidence fields not declared: %s" % (rule.id, ", ".join(sorted(unknown))))
        for key, value in raw.items():
            if not isinstance(value, self.schema.EVIDENCE_TYPES):
                raise CheckError("%s: evidence %s is not a scalar" % (rule.id, key))
        return tuple(sorted(_credential_evidence(raw).items()))

    def _collect(self, tree, tenant: str, device: str, rules, policy=None, context=None) -> list:
        findings = []
        for rule in rules:
            check = self.checks[rule.check]
            if check.audit_context:
                arguments = (tree, context or AuditContext(management_policy=policy))
            else:
                arguments = (tree, policy) if check.contextual else (tree,)
            for hit in check.function(*arguments):
                # A redacted display key can keep the identity of an existing offline finding.
                identity_key = hit.get("identity_key")
                identity = (None if identity_key is None else
                            self.schema.fingerprint_of(rule.id, rule.version, tenant, device, identity_key))
                findings.append(
                    self.schema.Finding(
                        rule_id=rule.id,
                        rule_version=rule.version,
                        tenant=tenant,
                        device=device,
                        object_key=hit["object_key"],
                        severity=rule.severity,
                        rule_class=rule.rule_class,
                        section=hit["section"],
                        line=hit["line"],
                        evidence=self._evidence(rule, hit.get("evidence", {})),
                        identity_fingerprint=identity,
                    )
                )
        return findings

    def _status(self, rule, tree, policy, context) -> tuple:
        check = self.checks[rule.check]
        probe = check.status
        argument = (context or AuditContext(management_policy=policy)) if check.audit_context else policy
        state, reason = (EVALUATED, "") if probe is None else probe(tree, argument)
        if state not in RULE_STATES:
            raise CheckError("%s: unknown rule state %s" % (rule.id, state))
        missing = state == NOT_EVALUATED and reason.startswith(SECTION_MISSING)
        if (state == EVALUATED or missing) and context is not None and context.snapshot is not None:
            # A live read that showed the primary path hidden or incomplete names the cause.
            gap = context.snapshot.auxiliary.get("evidence-gaps", {}).get(rule.check)
            if gap is not None:
                return NOT_EVALUATED, gap.reason
        if state == EVALUATED:
            for name in rule.sections:
                if context is not None and context.snapshot is not None and check.audit_context:
                    visibility = context.visibility(name)
                    if visibility.state != VISIBLE:
                        return NOT_EVALUATED, visibility.reason
                elif not _present(tree, name):
                    return NOT_EVALUATED, section_missing(name)
        return state, reason

    def _applies(self, rule, context):
        predicate = self.checks[rule.check].applies
        return predicate is None or context is not None and bool(predicate(context.intent))

    def is_required(self, rule, context):
        return self._applies(rule, context)

    def evaluate(self, tree, tenant: str, device: str, rules, policy=None, *, context=None, snapshot_gap=None) -> tuple:
        """Apply scope gates before any parser-supplied snapshot gap."""
        gates = [rule for rule in rules if rule.scope_gate]
        gated = _ordered(self._collect(tree, tenant, device, gates, policy, context))
        states = {rule.id: (EVALUATED, "") for rule in gates}
        if gated:
            for rule in rules:
                states.setdefault(rule.id, (UNSUPPORTED, gated[0].rule_id))
            return gated, states
        if snapshot_gap:
            for rule in rules:
                states.setdefault(rule.id, (NOT_EVALUATED, snapshot_gap))
            return (), states
        findings = []
        for rule in rules:
            if rule.scope_gate:
                continue
            if not self._applies(rule, context):
                # The Admin audit gate reads no intent (no context, or intent_read False) and keeps the check
                # evaluated; an Auditor run reports a check its intent does not request as not evaluated.
                reads_intent = context is not None and context.intent_read
                unconfigured = (self.checks[rule.check].unconfigured or POLICY_NOT_CONFIGURED) if reads_intent else None
                states[rule.id] = (NOT_EVALUATED, unconfigured) if unconfigured else (EVALUATED, "")
                continue
            states[rule.id] = self._status(rule, tree, policy, context)
            state = states[rule.id][0]
            check = self.checks[rule.check]
            if state == EVALUATED:
                findings.extend(self._collect(tree, tenant, device, [rule], policy, context))
            elif state == NOT_EVALUATED and check.audit_context:
                partial, offline_scope = check.partial, check.offline_scope
                if context is not None and context.live:
                    if partial and context.snapshot is not None and context.snapshot.complete:
                        findings.extend(self._collect(tree, tenant, device, [rule], policy, context))
                elif context is None or not context.intent:
                    reason = states[rule.id][1]
                    preserve = reason == "admin-visibility-unproven" or (
                        context is None and reason.startswith(SECTION_MISSING)
                    )
                    in_scope = (offline_scope(tree) if offline_scope is not None else
                                any(_present(tree, section) for section in rule.sections))
                    if not preserve and not in_scope:
                        findings.extend(self._collect(tree, tenant, device, [rule], policy, context))
                        states[rule.id] = (EVALUATED, "")
        return _ordered(findings), states

    def run(self, tree, tenant: str, device: str, rules, policy=None, *, snapshot_gap=None) -> tuple:
        return self.evaluate(tree, tenant, device, rules, policy, snapshot_gap=snapshot_gap)[0]

    def coverage(self, findings, statuses=None) -> dict:
        # Classification is derived from persisted rule IDs and reasons, so old runs
        # and every caller use the same interpretation without changing stored data.
        inherent, actionable = [], []
        failed = set()
        for item in findings:
            rule = item["rule_id"] if hasattr(item, "keys") else getattr(item, "rule_id", None)
            failed.add(rule)
            if rule in self.markers:
                actionable.append({"rule_id": rule, "reason": "snapshot-incomplete"})
        for rule, item in sorted((statuses or {}).items()):
            if item["required"] and item["status"] != EVALUATED:
                reason = item.get("reason", "")
                gap = {"rule_id": rule, "reason": reason}
                intrinsic = item["status"] == NOT_EVALUATED and self._inherent_gap(rule, reason)
                (inherent if intrinsic else actionable).append(gap)
        counts = None
        if statuses:
            counts = {name.replace("-", "_"): 0 for name in RULE_STATES}
            for item in statuses.values():
                counts[item["status"].replace("-", "_")] += 1
        result = {"complete": not inherent and not actionable, "inherent_gaps": inherent,
                  "actionable_gaps": actionable, "counts": counts}
        if statuses:
            outcomes = dict.fromkeys(("pass", "fail", "not_evaluated", "not_applicable"), 0)
            rule_outcomes = {}
            not_applicable_reasons = {}
            for rule, item in sorted(statuses.items()):
                if not item["required"] and is_not_applicable(item["reason"]):
                    outcome = "not_applicable"
                    not_applicable_reasons[rule] = item["reason"]
                elif item["status"] == EVALUATED:
                    outcome = "fail" if rule in failed else "pass"
                else:
                    outcome = "not_evaluated"
                outcomes[outcome] += 1
                rule_outcomes[rule] = outcome
            result["rule_outcomes"] = rule_outcomes
            result["outcomes"] = outcomes
            result["not_applicable_reasons"] = not_applicable_reasons
            evaluated = outcomes["pass"] + outcomes["fail"]
            if evaluated:
                result["score"] = round(100 * outcomes["pass"] / evaluated, 2)
        return result

    def evaluation_complete(self, findings, statuses=None) -> bool:
        return self.coverage(findings, statuses)["complete"]

    def _inherent_gap(self, rule, reason):
        catalog = self.catalogs.get(rule.partition(".")[0])
        return catalog and catalog.inherent_gap and catalog.inherent_gap(rule, reason)
