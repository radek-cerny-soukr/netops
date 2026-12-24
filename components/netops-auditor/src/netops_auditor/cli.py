from __future__ import annotations

import argparse
import hashlib
import json
import os
import sqlite3
import stat
import sys
from datetime import datetime, timezone
from pathlib import Path

from netops_core import formats, vault
from netops_core import firmware_warnings, tested
from netops_core.firmware_warnings import firmware_result
from netops_core.terminal_text import terminal_safe

from .store import DEFAULT_DISCLOSURE

# The Auditor's part of the fixed plugin list loads the audit modules. Build it
# here (the registry binds it on first use) to preserve the operator diagnostic
# if the FortiADC reader is missing from an installation.
_STARTUP_ERROR = None
try:
    from . import platforms
    from .plugin_host import native_registry

    native_registry()
except ImportError as error:
    module = (error.name or "").split(".")
    if module[-2:] != ["audit", "fortiadc_audit"] and not (
        module[-1] == "audit" and "fortiadc_audit" in str(error)
    ):
        raise
    _STARTUP_ERROR = "platform fortiadc needs its audit module, which is not installed"
else:
    from . import (
        collect, inventory, jsontext, l1_cli,
        management, sarif,
    )
    from .disclosure import requested_mode
    from .plugin_host import capability, lx_layer, plugin_call, ru_layer, xt_layer
    from .engine import (NOT_EVALUATED, POLICY_NOT_CONFIGURED, CatalogError, CheckError, evaluate, is_required,
                         load_catalog_digest)
    from .findings import Finding, FingerprintError, checked_component
    from .inputs import InputError, read_regular
    from .state import STATE_GONE, STATE_NEW, STATE_OPEN_KNOWN, STATE_SUPPRESSED, classify
    from .state import STATE_NOT_EVALUATED, coverage, evaluation_complete, is_not_applicable, last_evaluated, stored_statuses
    from .state import AGE_FRESH, AGE_STALE, age_state, suppressions_for_device
    from .store import Store, StoreError
    from .suppressions import MOMENT_FORMAT, SuppressionError, load_for_tenant

    checks_fortiadc = capability("checks_fortiadc", "fortiadc")
    # The Switch Engine (EXOS) parser of the Extreme plugin, through the registry.
    l1_exos = xt_layer("audit.l1_exos")
    # The Linux snapshot format of the Linux plugin, the same way.
    l1_linux = lx_layer("audit.l1_linux")
    # The Ruckus snapshot format of the Ruckus plugin, the same way.
    l1_ruckus = ru_layer("audit.l1_ruckus")
    # The FortiOS syntax (parser and its errors) of the Fortinet plugin, through the registry.
    l1_fortios = capability("fortiadc_audit", "fortiadc").l1_fortios
    PLATFORMS = platforms.PLATFORMS
    PARSE_ERRORS = (l1_exos.ParseError, l1_fortios.ParseError, l1_cli.ParseError, l1_linux.ParseError,
                    l1_ruckus.ParseError, formats.ParseError)

    STATE_ORDER = (STATE_NEW, STATE_OPEN_KNOWN, STATE_SUPPRESSED, STATE_GONE)

    PRESENT_STATES = (STATE_NEW, STATE_OPEN_KNOWN, STATE_SUPPRESSED)

    STATUS_FRESH = AGE_FRESH
    STATUS_STALE = AGE_STALE

    CHANNEL_KINDS = {
        inventory.CHANNEL_REST: ("api-token",),
        inventory.CHANNEL_SSH: ("password", "ssh-key"),
    }

# Platforms the auditor audits only from an exported file (none since live FortiADC collection).
RUN_ONLY_PLATFORMS = frozenset()

SEVERITY_ORDER = ("high", "medium", "low", "info")

SUPPRESSION_SECTIONS = ("orphaned", "expired")

FINDING_KEYS = (
    "rule_id",
    "severity",
    "class",
    "object_key",
    "section",
    "line",
    "fingerprint",
    "evidence",
    "state",
)

GONE_KEYS = ("rule_id", "severity", "object_key", "fingerprint")

SUPPRESSION_KEYS = ("rule_id", "object_key", "fingerprint", "author", "expires", "reason")

STATUS_NEVER = "never"

DEFAULT_STALE_AFTER_HOURS = 26.0

EXIT_OK = 0
EXIT_STALE = 1
EXIT_ERROR = 2
EXIT_INCOMPLETE = 3

COLLECTION_KEY = "collection"

COLLECTION_KEYS = (
    "channel",
    "source",
    "profile",
    "credential-kind",
    "snapshot_sha256",
    "legacy_ssh",
)

LEGACY_NONE = "none"

CREDENTIAL_NONE = "none"

COMPLETENESS_RULE = "%s.snapshot.incomplete"

COMPLETENESS_RULE_VERSION = 1

COMPLETENESS_SEVERITY = "high"

COMPLETENESS_CLASS = "fakt"

COMPLETENESS_REASON = "snapshot-incomplete"

DEFAULT_PROFILE = "unknown"

IDENTITY_ARGUMENTS = ("tenant", "device")


class Failure(Exception):
    pass


def _platform_argument(value):
    return platforms.rules_key(value) or value


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="netops-auditor")
    commands = parser.add_subparsers(dest="command", required=True)
    audit = commands.add_parser("run")
    # The public Auditor ID or an accepted alias; the command works with the rule-engine catalogue key.
    audit.add_argument("--platform", required=True, type=_platform_argument, choices=sorted(PLATFORMS),
                       metavar="{%s}" % ",".join(sorted(platforms.public_id(key) for key in PLATFORMS)))
    audit.add_argument("--tenant", required=True)
    audit.add_argument("--device", required=True)
    audit.add_argument("--config", required=True)
    # fortiswitch: the controller's `show full-configuration` and the serial of the audited switch.
    audit.add_argument("--serial")
    audit.add_argument("--policy")
    audit.add_argument("--snapshot-meta", dest="snapshot_meta")
    audit.add_argument("--store")
    audit.add_argument("--suppressions")
    audit.add_argument("--baseline-accept", action="store_true", dest="baseline_accept")
    audit.add_argument("--accepted-by", dest="accepted_by")
    audit.add_argument("--note")
    audit.add_argument("--json", action="store_true", dest="as_json")
    audit.add_argument("--sarif", action="store_true")
    audit.set_defaults(handler=_command_run)
    gather = commands.add_parser("collect")
    gather.add_argument("--inventory", required=True)
    gather.add_argument("--device", required=True)
    gather.add_argument("--tenant", required=True)
    gather.add_argument("--vault")
    gather.add_argument(
        "--max-response-bytes",
        dest="max_response_bytes",
        type=int,
        default=None,
    )
    gather.add_argument("--policy")
    gather.add_argument("--store")
    gather.add_argument("--suppressions")
    gather.add_argument("--baseline-accept", action="store_true", dest="baseline_accept")
    gather.add_argument("--accepted-by", dest="accepted_by")
    gather.add_argument("--note")
    gather.add_argument("--json", action="store_true", dest="as_json")
    gather.set_defaults(handler=_command_collect)
    freshness = commands.add_parser("status")
    freshness.add_argument("--tenant", required=True)
    freshness.add_argument("--device", required=True)
    freshness.add_argument("--store", required=True)
    freshness.add_argument(
        "--stale-after-hours",
        dest="stale_after_hours",
        type=float,
        default=DEFAULT_STALE_AFTER_HOURS,
    )
    freshness.add_argument("--json", action="store_true", dest="as_json")
    freshness.set_defaults(handler=_command_status)
    combined = commands.add_parser("merge-sarif")
    combined.add_argument("--output", required=True)
    combined.add_argument("inputs", nargs="+")
    combined.set_defaults(handler=_command_merge_sarif)
    schema = commands.add_parser("schema-check")
    schema.add_argument("--library", required=True)
    schema.add_argument("--schema-sha256")
    schema.add_argument("--hardware", required=True)
    schema.add_argument("--os-version", required=True)
    schema.add_argument("--build", required=True)
    schema.add_argument("--config", required=True)
    schema.add_argument("--full-snapshot", action="store_true")
    schema.add_argument("--catalog-vdoms", action="store_true")
    schema.add_argument("--policy")
    schema.add_argument("--upgrade-library")
    schema.add_argument("--upgrade-sha256")
    schema.add_argument("--tenant", required=True)
    schema.add_argument("--device", required=True)
    schema.set_defaults(handler=_command_schema_check)
    return parser


def _read_config(path: Path) -> tuple:
    try:
        data = read_regular(path, collect.MAX_SNAPSHOT_BYTES)
    except OSError as error:
        raise Failure("cannot read configuration: %s" % error)
    except InputError as error:
        raise Failure("cannot read configuration %s: %s" % (path, error))
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        raise Failure("configuration is not valid UTF-8: %s" % path)
    return text, hashlib.sha256(data).hexdigest()


def _load_rules(platform: str) -> tuple:
    """The rules of the catalog and their version, both from one read of the catalog file."""
    try:
        rules, digest = load_catalog_digest(platform)
    except CatalogError as error:
        raise Failure("catalog %s: %s" % (platform, error))
    except OSError as error:
        # The reason only: the OSError text also names the installed path of the catalog.
        raise Failure("cannot read catalog %s: %s" % (platform, error.strerror or type(error).__name__)) from None
    except ValueError as error:
        raise Failure("catalog %s is not readable JSON: %s" % (platform, error))
    return rules, "%s:%d:%s" % (platform, len(rules), digest)


def _with_context(args, policy, digest):
    path = getattr(args, "snapshot_meta", None)
    if args.platform != "fortiadc":
        if path:
            raise Failure("--snapshot-meta applies to platform fortiadc only")
        return policy
    context = None
    if path:
        try:
            context = plugin_call("fortiadc.load_context", "fortiadc", dict(path=path, text_sha256=digest))
        except checks_fortiadc.ContextError as error:
            raise Failure("snapshot metadata %s: %s" % (path, error)) from None
    return plugin_call("fortiadc.attach", "fortiadc", dict(policy=policy, context=context))


def _audit(platform: str, text: str, tenant: str, device: str, rules, policy=None, context=None) -> tuple:
    try:
        tree = context.snapshot.tree if context is not None and context.snapshot is not None else None
        if tree is None:
            tree = PLATFORMS[platform].parser.parse(text)
    except PARSE_ERRORS as error:
        raise Failure("cannot parse configuration: %s" % error)
    try:
        findings, states = evaluate(tree, tenant, device, rules, policy, context=context)
    except CheckError as error:
        raise Failure("catalog does not match the checks: %s" % error)
    for finding in findings:
        try:
            finding.fingerprint()
        except FingerprintError as error:
            raise Failure(
                "cannot parse configuration: rule %s, line %d: %s" % (finding.rule_id, finding.line, error)
            )
    return findings, states


def _rule_status(platform, rules, states, policy, context=None) -> dict:
    required = set((policy or {}).get("required_rules", []))
    prefix = "%s.management." % platform
    result = {}
    for rule in rules:
        state, reason = states[rule.id]
        name = rule.id[len(prefix):] if rule.id.startswith(prefix) else None
        optional_source = (rule.id == checks_fortiadc.CERTIFICATE_RULE
                           and reason == checks_fortiadc.CERTIFICATE_UNAVAILABLE
                           and checks_fortiadc.CERTIFICATE_WARNING_FIELD not in (policy or {}))
        optional_policy = platform == collect.PLATFORM_FABRIC_ENGINE and reason == POLICY_NOT_CONFIGURED
        not_applicable = is_not_applicable(reason)
        result[rule.id] = {"status": state, "reason": reason,
                           "required": (name is None or name in required) and not (optional_source or optional_policy)
                           and not not_applicable and is_required(rule, context)}
    return result


def _checked_options(args):
    if args.baseline_accept:
        if not args.store:
            raise Failure("--baseline-accept needs --store")
        if not args.accepted_by or not args.note:
            raise Failure("--baseline-accept needs --accepted-by and --note")
    elif args.accepted_by or args.note:
        raise Failure("--accepted-by and --note need --baseline-accept")


def _checked_budget(value) -> None:
    if value is not None and value <= 0:
        raise Failure("--max-response-bytes must be positive, got %r" % (value,))


def _load_suppressions(path, tenant):
    if path is None:
        return ()
    try:
        return load_for_tenant(path, tenant)[1]
    except SuppressionError as error:
        raise Failure("suppressions: %s" % error)


def _store_path(value, must_exist: bool) -> Path:
    path = Path(value)
    try:
        if path.is_dir():
            raise Failure("store path is a directory: %s" % path)
        if must_exist:
            if not path.is_file():
                raise Failure("store does not exist: %s" % path)
        elif not path.parent.is_dir():
            raise Failure("store directory does not exist: %s" % path.parent)
    except OSError as error:
        raise Failure("store path %s cannot be used: %s" % (path, error.strerror or error)) from None
    return path


def _database_failure(path, error) -> Failure:
    return Failure("store %s: %s" % (path, error))


def _unrecorded(path, error) -> Failure:
    if isinstance(error, StoreError):
        return Failure("store: %s; no run was recorded" % error)
    return Failure("%s; no run was recorded" % _database_failure(path, error))


def _written(store, path, args, arguments, options) -> tuple:
    try:
        if args.baseline_accept:
            return store.record_accepted_run(*arguments, args.accepted_by, args.note, **options)
        return store.record_run(*arguments, **options), None
    except (StoreError, sqlite3.Error) as error:
        raise _unrecorded(path, error) from None


def _previous(store, tenant: str, device: str) -> tuple:
    return last_evaluated(store, tenant, store.runs_for_device(tenant, device))[1]


def _policy_scope(rules_version):
    def admit(previous):
        if previous is not None and str(previous).split(":")[0] != str(rules_version).split(":")[0]:
            raise Failure("platform differs from this device history; use a new alias or a separate store for the new platform")
        if previous is not None and str(previous).split(":")[3:] != str(rules_version).split(":")[3:]:
            raise Failure("operator policy differs from this device history; use a separate store for the new policy")
    return admit


def _history(store, tenant: str, device: str, seen: dict):
    def observe():
        seen["baseline"] = store.baseline_fingerprints(tenant, device)
        seen["previous"] = _previous(store, tenant, device)
    return observe


def _record(args, digest: str, rules_version: str, findings, rule_status) -> tuple:
    path = _store_path(args.store, False)
    seen = {}
    try:
        with Store(path) as store:
            accepted = _written(
                store,
                path,
                args,
                (args.tenant, args.device, digest, args.config, rules_version, findings),
                dict(
                    rule_status=rule_status,
                    admit=_policy_scope(rules_version),
                    observe=_history(store, args.tenant, args.device, seen),
                ),
            )[1]
    except StoreError as error:
        raise Failure("store: %s" % error)
    except sqlite3.Error as error:
        raise _database_failure(path, error)
    return seen["previous"], seen["baseline"], accepted


def _finding_entry(finding, states) -> dict:
    item = finding.as_dict()
    item["state"] = states[item["fingerprint"]]
    return {key: item[key] for key in FINDING_KEYS}


def _gone_entry(item) -> dict:
    return {
        "rule_id": item.rule_id,
        "severity": item.severity,
        "object_key": item.object_key,
        "fingerprint": item.fingerprint,
    }


def _suppression_entry(item) -> dict:
    return {
        "rule_id": item.rule_id,
        "object_key": item.object_key,
        "fingerprint": item.fingerprint,
        "author": item.author,
        "expires": item.expires.strftime(MOMENT_FORMAT),
        "reason": item.reason,
    }


def _summary(findings) -> dict:
    counts = dict.fromkeys(SEVERITY_ORDER, 0)
    for finding in findings:
        counts[finding.severity] = counts.get(finding.severity, 0) + 1
    counts["total"] = len(findings)
    return counts


def _report(tenant, device, platform, digest: str, rules_version: str, findings, result, rule_status) -> dict:
    states = dict(result.states)
    report = {
        "tool": "netops-auditor",
        "platform": platforms.public_id(platform),
        "tenant": tenant,
        "device": device,
        "snapshot_sha256": digest,
        "rules_version": rules_version,
        "summary": _summary(findings),
        "states": {name: result.counts[name] for name in STATE_ORDER},
        "findings": [_finding_entry(finding, states) for finding in findings],
        "gone": [_gone_entry(item) for item in result.gone],
        "suppressions": {
            "orphaned": [_suppression_entry(item) for item in result.orphaned_suppressions],
            "expired": [_suppression_entry(item) for item in result.expired_suppressions],
        },
    }
    complete = evaluation_complete(findings, rule_status)
    report["rule_status"] = rule_status
    report["evaluation_complete"] = complete
    report["coverage"] = coverage(findings, rule_status)
    if not complete:
        report["evaluation"] = STATE_NOT_EVALUATED
    if not complete or result.not_evaluated:
        report["not_evaluated"] = [
            {**_gone_entry(item), "state": STATE_NOT_EVALUATED}
            for item in result.not_evaluated
        ]
    return report


def _exit_code(report) -> int:
    gaps = coverage(report["findings"], report.get("rule_status"))
    return EXIT_INCOMPLETE if gaps["actionable_gaps"] else EXIT_OK


def _scalar(value) -> str:
    return json.dumps(value, ensure_ascii=False)


def _finding_lines(item) -> list:
    evidence = item["evidence"]
    lines = [
        "",
        "[%s] %s (%s)" % (item["severity"], item["rule_id"], {"fakt": "fact", "usudek": "judgement"}.get(item["class"], item["class"])),
        "  object: %s" % item["object_key"],
        "  section: %s" % item["section"],
        "  line: %d" % item["line"],
        "  fingerprint: %s" % item["fingerprint"],
    ]
    if evidence:
        rendered = " ".join("%s=%s" % (key, _scalar(evidence[key])) for key in sorted(evidence))
        lines.append("  evidence: %s" % rendered)
    return lines


def _gone_lines(item, state) -> list:
    return [
        "",
        "[%s] %s (%s)" % (item["severity"], item["rule_id"], state),
        "  object: %s" % item["object_key"],
        "  fingerprint: %s" % item["fingerprint"],
    ]


def _suppression_lines(section: str, item) -> list:
    return [
        "",
        "[%s] %s" % (section, item["rule_id"]),
        "  object: %s" % item["object_key"],
        "  fingerprint: %s" % item["fingerprint"],
        "  author: %s" % item["author"],
        "  expires: %s" % item["expires"],
        "  reason: %s" % item["reason"],
    ]


def _text_coverage(value) -> list:
    if value is None:
        return ["coverage: unavailable"]
    lines = ["coverage complete: %s" % str(value["complete"]).lower()]
    if "outcomes" in value:
        counts = value["outcomes"]
        lines.append("rule outcomes: " + ", ".join(f"{name} {count}" for name, count in counts.items()))
        if "score" in value:
            lines.append("audit score: %g%%" % value["score"])
    for name in ("inherent_gaps", "actionable_gaps"):
        gaps = value[name]
        lines.append("coverage %s: %d" % (name, len(gaps)))
        lines.extend("  %s: %s" % (gap["rule_id"], gap["reason"]) for gap in gaps)
    return lines


def _text_report(report: dict) -> str:
    summary = report["summary"]
    states = report["states"]
    waivers = report["suppressions"]
    counted = ", ".join("%s %d" % (name, summary[name]) for name in SEVERITY_ORDER)
    lines = [
        "netops-auditor %s" % report["platform"],
        "tenant: %s" % report["tenant"],
        "device: %s" % report["device"],
        "snapshot-sha256: %s" % report["snapshot_sha256"],
        "rules-version: %s" % report["rules_version"],
    ]
    lines.extend(warning if isinstance(warning, str) else warning["message"]
                 for warning in report.get("warnings", ()))
    if COLLECTION_KEY in report:
        gathered = report[COLLECTION_KEY]
        lines.extend("collection-%s: %s" % (name, gathered[name]) for name in COLLECTION_KEYS)
        if "firmware_support" in gathered:
            lines.append("collection-firmware-support: %s" % gathered["firmware_support"]["status"])
    lines.extend(
        [
            "findings: %d (%s)" % (summary["total"], counted),
            "states: %s" % ", ".join("%s %d" % (name, states[name]) for name in STATE_ORDER),
            "suppressions: %s"
            % ", ".join("%s %d" % (name, len(waivers[name])) for name in SUPPRESSION_SECTIONS),
        ]
    )
    lines.extend(_text_coverage(report["coverage"]))
    for name in PRESENT_STATES:
        group = [item for item in report["findings"] if item["state"] == name]
        lines.append("")
        lines.append("state %s: %d" % (name, len(group)))
        for item in group:
            lines.extend(_finding_lines(item))
    lines.append("")
    lines.append("state %s: %d" % (STATE_GONE, len(report["gone"])))
    for item in report["gone"]:
        lines.extend(_gone_lines(item, STATE_GONE))
    for name in SUPPRESSION_SECTIONS:
        lines.append("")
        lines.append("%s suppressions: %d" % (name, len(waivers[name])))
        for item in waivers[name]:
            lines.extend(_suppression_lines(name, item))
    if "rule_coverage" in report:
        lines.extend("rule %s: %s" % item for item in sorted(report["rule_coverage"].items()))
    for rule_id, item in sorted(report["rule_status"].items()):
        if item["status"] != "evaluated":
            lines.append("rule-status %s: %s (%s%s)" % (
                rule_id, item["status"], item["reason"], ", required" if item["required"] else ""))
    if "evaluation" in report:
        lines.append("evaluation: not-evaluated")
    if "not_evaluated" in report:
        lines.append("state not-evaluated: %d" % len(report["not_evaluated"]))
        for item in report["not_evaluated"]:
            lines.extend(_gone_lines(item, STATE_NOT_EVALUATED))
    return "\n".join(map(terminal_safe, lines)) + "\n"


def _text_status(report: dict) -> str:
    age = report["age_hours"]
    lines = [
        "netops-auditor status",
        "tenant: %s" % report["tenant"],
        "device: %s" % report["device"],
        "state: %s" % report["state"],
        "last-audit: %s" % (STATUS_NEVER if report["last_audit"] is None else report["last_audit"]),
        "age-hours: %s" % ("unknown" if age is None else "%.2f" % age),
        "stale-after-hours: %.2f" % report["stale_after_hours"],
    ]
    lines.extend(_text_coverage(report["coverage"]))
    return "\n".join(map(terminal_safe, lines)) + "\n"


def _render(report: dict, as_json: bool, renderer) -> str:
    if as_json:
        return json.dumps(report, ensure_ascii=False, sort_keys=True, indent=2) + "\n"
    return renderer(report)


def _command_schema_check(args) -> int:
    from netops_core import schema
    from . import schema_checks, scoped_fortios
    catalog_coverage = None
    try:
        library = schema.load(args.library, args.schema_sha256)
        library.require_identity(args.hardware, args.os_version, args.build)
        text, digest = _read_config(Path(args.config))
        tree = l1_fortios.parse(text)
        findings, reference_coverage = schema_checks.references(library, tree, args.full_snapshot)
        upgrade_coverage = None
        target = None
        if args.upgrade_library:
            target = schema.load(args.upgrade_library, args.upgrade_sha256)
            upgrade_findings, upgrade_coverage = schema_checks.upgrade(library, target, tree)
            findings += upgrade_findings
        if args.catalog_vdoms:
            if not args.full_snapshot:
                raise Failure("--catalog-vdoms requires --full-snapshot")
            try:
                policy = management.load_policy(args.policy, "fortios") if args.policy else None
            except (OSError, ValueError):
                raise Failure("scoped catalog policy cannot be loaded") from None
            catalog_findings, catalog_states = scoped_fortios.run(library, tree, args.tenant, args.device, policy)
            findings += [finding.as_dict() for finding in catalog_findings]
            required = set((policy or {}).get("required_rules", []))
            catalog_coverage = {}
            for key, (status, reason) in catalog_states.items():
                _scope, rule = json.loads(key)
                name = rule[len("fortios.management."):] if rule.startswith("fortios.management.") else None
                catalog_coverage[key] = {"status": status, "reason": reason, "required": name is None or name in required}
            maximum = capability("schema_reports.MAX_CATALOG_COVERAGE", "fortios")
            if len(catalog_coverage) > maximum:
                raise Failure("coverage exceeds %d entries; narrow the VDOMs" % maximum)
    except CatalogError as error:
        raise Failure("catalog fortios: %s" % error) from None
    except CheckError as error:
        raise Failure("scoped catalog cannot be evaluated: %s" % error) from None
    except schema.SchemaError as error:
        raise Failure("schema audit cannot be evaluated: %s" % error) from None
    except PARSE_ERRORS:
        raise Failure("schema audit snapshot is incomplete or malformed") from None
    incomplete = any(v["status"] == "not-evaluated" for v in reference_coverage["fields"].values())
    incomplete = incomplete or bool(upgrade_coverage and upgrade_coverage["not_evaluated"])
    incomplete = incomplete or bool(catalog_coverage and any(value["required"] and value["status"] != "evaluated" for value in catalog_coverage.values()))
    report = {"tenant":args.tenant,"device":args.device,"platform":"fortios","snapshot_sha256":digest,
              "schema_sha256":library.sha256,"target_schema_sha256":target.sha256 if target else None,"identity":library.identity,
              "identity_assurance":"operator-declared","findings":findings,
              "reference_coverage":reference_coverage,"upgrade_coverage":upgrade_coverage}
    if catalog_coverage is not None:
        report["catalog_coverage"] = catalog_coverage
    sys.stdout.write(json.dumps(report,ensure_ascii=False,indent=2)+"\n")
    return EXIT_INCOMPLETE if incomplete else EXIT_STALE if findings else EXIT_OK


def _command_run(args) -> int:
    _checked_options(args)
    if args.as_json and args.sarif:
        raise Failure("--json and --sarif exclude each other")
    text, digest = _read_config(Path(args.config))
    if (args.serial is not None) != (args.platform == collect.PLATFORM_FORTISWITCH):
        raise Failure("platform fortiswitch needs --serial, which applies to platform fortiswitch only")
    if args.platform == collect.PLATFORM_RUCKUS:
        try:
            text = l1_ruckus.parse(text).text()
        except l1_ruckus.ParseError as error:
            raise Failure(str(error)) from None
        digest = hashlib.sha256(text.encode("utf-8")).hexdigest()
    if args.platform == collect.PLATFORM_FORTISWITCH:
        text = _fortiswitch_offline(text, args.serial)
        digest = hashlib.sha256(text.encode("ascii")).hexdigest()
    rules, rules_version = _load_rules(args.platform)
    suppression_items = suppressions_for_device(_load_suppressions(args.suppressions, args.tenant), args.device)
    policy, coverage, intent = _policy(args, args.platform, text, args.config)
    if policy:
        rules_version += ":" + management.policy_digest(policy)
    context = platforms.AuditContext(intent=intent, management_policy=policy)
    findings, states = _audit(args.platform, text, args.tenant, args.device, rules, _with_context(args, policy, digest), context)
    rule_status = _rule_status(args.platform, rules, states, policy, context)
    previous, baseline, accepted = (), frozenset(), None
    if args.store:
        previous, baseline, accepted = _record(args, digest, rules_version, findings, rule_status)
    result = classify(findings, baseline, suppression_items, previous, datetime.now(timezone.utc), rule_status)
    report = _report(
        args.tenant, args.device, args.platform, digest, rules_version, findings, result, rule_status
    )
    report["rule_coverage"] = coverage
    if args.sarif:
        sys.stdout.write(sarif.render(sarif.document(report, rules, args.config)))
    else:
        sys.stdout.write(_render(report, args.as_json, _text_report))
    if accepted is not None:
        sys.stderr.write("baseline: accepted %d of %d findings\n" % (accepted, len(findings)))
    return _exit_code(report)


def _fortiswitch_offline(text, serial) -> str:
    """The typed snapshot of one switch from its controller's configuration file (no operational state)."""
    try:
        snapshot = PLATFORMS["fortiswitch"].parser.offline(text, serial)
    except formats.ParseError as error:
        raise Failure("cannot parse configuration: %s" % error) from None
    if snapshot.gap("switch.serial") == "switch-not-managed":
        raise Failure("the configuration manages no switch %s (switch-not-managed); no audit was recorded" % serial)
    return snapshot.text()


def _moment(value) -> datetime:
    try:
        return datetime.strptime(value, MOMENT_FORMAT).replace(tzinfo=timezone.utc)
    except (TypeError, ValueError):
        raise Failure("store holds an unreadable timestamp: %r" % (value,))


def _status_report(args, last, now: datetime, coverage_report=None) -> dict:
    report = {
        "tool": "netops-auditor",
        "tenant": args.tenant,
        "device": args.device,
        "stale_after_hours": args.stale_after_hours,
        "last_audit": None,
        "age_hours": None,
        "state": STATUS_NEVER,
        "coverage": coverage_report,
    }
    if last is None:
        return report
    age = (now - _moment(last["started_at"])).total_seconds() / 3600.0
    report["last_audit"] = last["started_at"]
    report["age_hours"] = round(age, 2)
    report["state"] = age_state(age, args.stale_after_hours)
    return report


def _command_status(args) -> int:
    if not args.stale_after_hours > 0:
        raise Failure("--stale-after-hours must be positive, got %r" % (args.stale_after_hours,))
    path = _store_path(args.store, True)
    try:
        with Store(path) as store:
            last = store.last_run(args.tenant, args.device)
            gaps = None if last is None else coverage(
                store.findings_for_run(args.tenant, last["id"]), stored_statuses(store, args.tenant, last["id"])
            )
    except StoreError as error:
        raise Failure("store: %s" % error)
    except sqlite3.Error as error:
        raise _database_failure(path, error)
    report = _status_report(args, last, datetime.now(timezone.utc), gaps)
    if gaps is not None and not gaps["complete"]:
        report["state"] = "incomplete"
    sys.stdout.write(_render(report, args.as_json, _text_status))
    return EXIT_OK if report["state"] == STATUS_FRESH else EXIT_STALE


def _inventory_record(path, name) -> tuple:
    try:
        devices = inventory.load(path)
        record = inventory.device(devices, name)
        if record.auditor is None:
            raise inventory.InventoryError(
                "device %s carries no auditor section, the auditor reads only the devices whose"
                " entry names it" % record.name, field="inventory.devices[].auditor", code="required"
            )
        # A FortiSwitch comes back with the pinned SSH target of its FortiLink controller.
        return inventory.resolved(devices, record)
    except inventory.InventoryError as error:
        raise Failure("inventory: %s" % error) from error


def _catalog_platform(record) -> str:
    key = platforms.catalog_key(record.platform)
    if key is None:
        raise Failure(
            "device %s runs platform %s, the auditor holds no rule catalog for it"
            % (record.name, record.platform)
        )
    if record.platform in RUN_ONLY_PLATFORMS:
        error = Failure(
            "device %s runs platform %s, collect does not read it; audit an exported"
            " snapshot with run --platform %s" % (record.name, record.platform, record.platform)
        )
        error.diagnostic = ("inventory.devices[].platform", "auditor-run-only")
        raise error
    if key == collect.PLATFORM_FORTIADC and not platforms.has_collector(key):
        raise Failure(collect.FORTIADC_MODULE_REQUIRED)
    return key


def _credential(record, section, path):
    if record.credential is None:
        if path is not None:
            raise Failure(
                "device %s reads channel %s and takes no credential, drop --vault"
                % (record.name, section.channel)
            )
        return None
    if path is None:
        raise Failure(
            "device %s reads channel %s with a credential, name the store with --vault"
            % (record.name, section.channel)
        )
    try:
        credential = vault.load(path).credential(
            record.credential, where="the credential of device %s" % record.name
        )
    except vault.VaultError as error:
        raise Failure("vault: %s" % error) from error
    kinds = CHANNEL_KINDS[section.channel]
    if credential.kind not in kinds:
        raise Failure(
            "device %s reads channel %s with a credential of kind %s, channel %s takes a"
            " credential of kind %s"
            % (
                record.name,
                section.channel,
                credential.kind,
                section.channel,
                " or ".join(kinds),
            )
        )
    return credential


def _gathered(record, section, credential, max_response_bytes, *, exos_intent=None, authorize=None, delegated=False) -> tuple:
    key = platforms.catalog_key(record.platform)
    # --max-response-bytes applies to every remote channel; without it each keeps its own default.
    limit = {} if max_response_bytes is None else {"max_response_bytes": max_response_bytes}
    if section.channel == inventory.CHANNEL_FILE:
        snapshot, event = collect.collect_file(
            record.name, key, section.source, DEFAULT_PROFILE
        )
        return snapshot, (event,)
    if section.channel == inventory.CHANNEL_REST:
        snapshot, event = collect.collect_fortios_rest(
            record.name,
            section.source,
            credential,
            DEFAULT_PROFILE,
            tls_fingerprint=section.tls_fingerprint,
            **limit,
        )
        return snapshot, (event,)
    options = dict(limit)
    if authorize is not None:
        options["before_open"] = authorize
    if exos_intent:
        options["exos_intent"] = exos_intent
    if key in collect.EXEC_PLATFORMS or key in (collect.PLATFORM_FABRIC_ENGINE, collect.PLATFORM_LINUX,
                                                  collect.PLATFORM_RUCKUS):
        options["inventory_platform"] = record.platform
    if key == collect.PLATFORM_FABRIC_ENGINE:
        options["delegated"] = delegated
    if key == collect.PLATFORM_FORTISWITCH:
        options["fortilink"] = section.fortilink
        options["inventory_platform"] = record.platform
    if key == collect.PLATFORM_FORTIADC and section.tls_fingerprint is not None:
        options["fortiadc_tls_fingerprint"] = section.tls_fingerprint
    snapshot, events = collect.collect_ssh(
        record.name,
        key,
        record.address,
        record.port,
        credential,
        record.host_key_fingerprint,
        legacy_ssh=record.legacy_ssh,
        host_key=record.host_key,
        **options,
    )
    return snapshot, tuple(events)


def _traced(args, record, events, *, authorize=None) -> str:
    if not args.store or not events:
        return ""
    try:
        if authorize is not None:
            authorize()
        with Store(_store_path(args.store, False)) as store:
            store.record_channel_events(args.tenant, record.name, events, run_id=None, before_commit=authorize)
    except (Failure, StoreError) as error:
        return "; the channel events stayed unrecorded: %s" % error
    except sqlite3.Error as error:
        return "; the channel events stayed unrecorded: %s" % _database_failure(args.store, error)
    return ""


def _collected(args, record, section, credential, *, exos_intent=None, authorize=None, delegated=False) -> tuple:
    try:
        return _gathered(record, section, credential, args.max_response_bytes,
                         exos_intent=exos_intent, authorize=authorize, delegated=delegated)
    except collect.CollectError as error:
        raise Failure("channel %s: %s%s" % (section.channel, error, _traced(args, record, error.events, authorize=authorize)))


def _completeness(tenant, record, section, snapshot):
    metadata = snapshot.metadata
    # An incomplete EXOS or FortiADC read retains its captured bytes, which may end inside a quoted
    # command; the marker is reported without parsing them, also with required sections.
    validated_fortiadc = (snapshot.platform == collect.PLATFORM_FORTIADC and metadata is not None
                          and (metadata.tree is not None or metadata.integrity_reason))
    incomplete_raw = (snapshot.platform in (collect.PLATFORM_EXOS, collect.PLATFORM_FORTIADC, collect.PLATFORM_FABRIC_ENGINE,
                                            collect.PLATFORM_LINUX)
                      and metadata is not None and metadata.integrity_reason)
    try:
        if incomplete_raw:
            missing = ()
        elif snapshot.platform == collect.PLATFORM_FORTIADC and metadata is not None and metadata.tree is not None:
            present = plugin_call("fortiadc.present_sections", snapshot.platform, dict(tree=metadata.tree))
            missing = tuple(dict.fromkeys(name for name in section.required_sections
                                          if " ".join(name.split()) not in present))
        elif snapshot.platform == collect.PLATFORM_FORTISWITCH and metadata is not None:
            # Required sections name FortiSwitch steps; an unanswered or failed step is missing.
            missing = tuple(dict.fromkeys(name for name in section.required_sections
                                          if metadata.visibility(name).state != platforms.VISIBLE))
        elif (snapshot.platform in (collect.PLATFORM_FABRIC_ENGINE, collect.PLATFORM_RUCKUS)
              and metadata is not None and metadata.tree is not None):
            present = metadata.tree
            missing = tuple(dict.fromkeys(name for name in section.required_sections if present.section(name) is None))
        else:
            missing = collect.missing_sections(snapshot.text, section.required_sections, snapshot.platform)
        if metadata is not None:
            missing = tuple(name for name in missing if name not in metadata.sections
                            or metadata.visibility(name).state == platforms.INCOMPLETE)
            if metadata.complete and snapshot.platform not in (collect.PLATFORM_FABRIC_ENGINE, collect.PLATFORM_RUCKUS,
                                                                collect.PLATFORM_FORTISWITCH):
                parser = PLATFORMS[snapshot.platform].parser
                families = getattr(parser, "SECTIONS", ())
                missing = tuple(name for name in missing if name not in families)
        unterminated = (None if incomplete_raw or validated_fortiadc
                        else collect.unterminated_line(snapshot.text, snapshot.platform))
        item = collect.completeness_finding(record.name, missing, unterminated)
        if metadata is not None and metadata.integrity_reason:
            item = item or collect.completeness_finding(record.name, (), 0)
            item["evidence"].pop("unterminated_line", None)
            item["evidence"]["reason"] = metadata.integrity_reason
    except collect.CollectError as error:
        raise Failure("completeness: %s" % error)
    if item is None:
        return None
    return Finding(
        rule_id=COMPLETENESS_RULE % snapshot.platform,
        rule_version=COMPLETENESS_RULE_VERSION,
        tenant=tenant,
        device=record.name,
        object_key=item["object_key"],
        severity=COMPLETENESS_SEVERITY,
        rule_class=COMPLETENESS_CLASS,
        section=item["section"],
        line=item["line"],
        evidence=tuple(sorted(item["evidence"].items())),
    )


def _recorded(args, record, snapshot, rules_version, findings, events, rule_status, seen, *,
              authorize=None, disclosure_at_capture=DEFAULT_DISCLOSURE) -> tuple:
    path = _store_path(args.store, False)
    if authorize is not None:
        authorize()
    try:
        with Store(path) as store:
            seen["run_id"], accepted = _written(
                store,
                path,
                args,
                (args.tenant, record.name, snapshot.sha256, snapshot.source, rules_version, findings),
                dict(
                    rule_status=rule_status,
                    admit=_policy_scope(rules_version),
                    observe=_history(store, args.tenant, record.name, seen),
                    events=events,
                    disclosure_at_capture=disclosure_at_capture,
                    **({"before_commit": authorize} if authorize is not None else {}),
                ),
            )
    except StoreError as error:
        raise Failure("store: %s" % error)
    except sqlite3.Error as error:
        raise _database_failure(path, error)
    return seen["previous"], seen["baseline"], accepted


def _collection(snapshot, record, credential) -> dict:
    result = {
        "channel": snapshot.channel,
        "source": snapshot.source,
        "profile": snapshot.profile,
        "credential-kind": CREDENTIAL_NONE if credential is None else credential.kind,
        "snapshot_sha256": snapshot.sha256,
        "legacy_ssh": record.legacy_ssh if record.legacy_ssh else LEGACY_NONE,
    }
    if snapshot.platform == collect.PLATFORM_LINUX and snapshot.metadata is not None:
        result.update(snapshot.metadata.auxiliary.get("identity", {}))
    if snapshot.platform in (collect.PLATFORM_FABRIC_ENGINE, collect.PLATFORM_RUCKUS) and snapshot.metadata is not None:
        identity = (snapshot.metadata.tree.section("identity") if snapshot.platform == collect.PLATFORM_RUCKUS
                    else snapshot.metadata.auxiliary.get("identity"))
        result.update(identity or {})
        if "firmware_support" in snapshot.metadata.auxiliary:
            result["firmware_support"] = snapshot.metadata.auxiliary["firmware_support"]
        result["sections"] = {
            name: {"state": visible.state, "reason": visible.reason}
            for name, visible in snapshot.metadata.sections.items()
        }
    if snapshot.platform == collect.PLATFORM_EXOS and snapshot.channel == collect.CHANNEL_SSH:
        # the identity read of the collection (show version, show switch for the model) as
        # the Core firmware warning observed it, like the identity of Fabric Engine and Ruckus.
        version = firmware_warnings.observed_version(snapshot.device)
        if version:
            model = firmware_warnings.observed_model(snapshot.device)
            result.update(model=model, version=version,
                          firmware_support=tested.device_firmware("exos", version, model))
    return result


def _command_collect(args) -> int:
    report, accepted, _ = collection_report(args)
    sys.stdout.write(_render(report, args.as_json, _text_report))
    if accepted is not None:
        sys.stderr.write("baseline: accepted %d of %d findings\n" % (accepted, report["summary"]["total"]))
    return _exit_code(report)


_INSTANCE_COLLECTION = object()


def collection_report(args, *, delegated_catalog=_INSTANCE_COLLECTION, authorize=None, security_modes=None) -> tuple:
    disclosure = requested_mode(security_modes)
    with firmware_result() as finish:
        report, accepted, run_id = _collection_report(args, delegated_catalog, authorize, disclosure)
        return finish(report), accepted, run_id


def _collection_report(args, delegated_catalog, authorize, disclosure_at_capture):
    delegated = delegated_catalog is not _INSTANCE_COLLECTION
    _checked_options(args)
    _checked_budget(args.max_response_bytes)
    record, section = _inventory_record(args.inventory, args.device)
    platform = _catalog_platform(record)
    if delegated and platform != delegated_catalog:
        raise Failure("delegated device does not match the configured catalog")
    rules, rules_version = _load_rules(platform)
    suppression_items = suppressions_for_device(_load_suppressions(args.suppressions, args.tenant), record.name)
    loaded_policy = None
    if platform == collect.PLATFORM_EXOS and section.channel == inventory.CHANNEL_SSH:
        loaded_policy = _load_policy(args, platform)
    credential = _credential(record, section, args.vault)
    if delegated:
        collect.check_delegated_target(record, section, credential)
    snapshot, events = _collected(args, record, section, credential,
                                  exos_intent=loaded_policy[1] if loaded_policy else None,
                                  authorize=authorize, delegated=delegated)
    seen = {}
    try:
        gate = _completeness(args.tenant, record, section, snapshot)
        if delegated and (gate is not None or (
            platform == collect.PLATFORM_RUCKUS and not snapshot.metadata.complete
        )):
            raise Failure("delegated snapshot is incomplete")
        policy_tree = {}
        if platform == collect.PLATFORM_FORTIADC or (
            platform in (collect.PLATFORM_FABRIC_ENGINE, collect.PLATFORM_RUCKUS) and snapshot.metadata is not None
        ):
            policy_tree["tree"] = None if gate is not None else snapshot.metadata.tree
        policy, coverage, intent = _policy(args, platform, snapshot.text, snapshot.source, gate is not None,
                                           loaded=loaded_policy, **policy_tree)
        context = platforms.AuditContext(intent, snapshot.metadata, snapshot.channel != collect.CHANNEL_FILE, policy)
        if policy:
            rules_version += ":" + management.policy_digest(policy)
        if platform == collect.PLATFORM_FORTIADC:
            # The live context joins the policy only after its digest: rules_version equals that of run.
            live = snapshot.metadata.audit_context if snapshot.metadata is not None else None
            policy = plugin_call("fortiadc.attach", platform, dict(policy=policy, context=live))
        if gate is not None:
            findings, states = (gate,), {rule.id: (NOT_EVALUATED, COMPLETENESS_REASON) for rule in rules}
            if (platform == collect.PLATFORM_EXOS and snapshot.metadata is not None
                    and snapshot.metadata.integrity_reason == "permission-denied"):
                # Only checks whose evidence comes entirely from independent operational reads.
                readback_rules = [rule for rule in rules
                                  if rule.check in ("exos_saved_configuration", "exos_poe_admin_state")]
                hits, readback_states = _audit(platform, snapshot.text, args.tenant, record.name,
                                               readback_rules, policy, context)
                findings += hits
                states.update(readback_states)
        else:
            findings, states = _audit(platform, snapshot.text, args.tenant, record.name, rules, policy, context)
        rule_status = _rule_status(platform, rules, states, policy, context)
        previous, baseline, accepted = (), frozenset(), None
        if args.store:
            previous, baseline, accepted = _recorded(
                args, record, snapshot, rules_version, findings, events, rule_status, seen,
                authorize=authorize, disclosure_at_capture=disclosure_at_capture,
            )
    except Failure as error:
        if "run_id" in seen:
            raise
        raise Failure("%s%s" % (error, _traced(args, record, events, authorize=authorize))) from None
    result = classify(findings, baseline, suppression_items, previous, datetime.now(timezone.utc), rule_status)
    report = _report(
        args.tenant, record.name, platform, snapshot.sha256, rules_version, findings, result, rule_status
    )
    report[COLLECTION_KEY] = _collection(snapshot, record, credential)
    report["rule_coverage"] = coverage
    return report, accepted, seen.get("run_id")


def collect_for_delegate(inventory_path, vault_path, store_path, tenant, catalog, device, *,
                         authorize=None, security_modes=None):
    args = _parser().parse_args([
        "collect", "--inventory", str(inventory_path), "--vault", str(vault_path),
        "--store", str(store_path), "--tenant", tenant, "--device=" + device,
    ])
    report, _, run_id = collection_report(args, delegated_catalog=catalog, authorize=authorize,
                                          security_modes=security_modes)
    # A complete capture can commit with rule coverage gaps from restricted access.
    if run_id is None or _exit_code(report) not in (EXIT_OK, EXIT_INCOMPLETE):
        raise Failure("delegated collection could not confirm a committed run")
    return {"ok": True, "device": device, "run_id": run_id,
            "evaluation_complete": report["evaluation_complete"], "coverage": report["coverage"]}


def _write_regular(path, data: bytes) -> None:
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_NONBLOCK | os.O_CLOEXEC | os.O_NOFOLLOW, 0o600)
    try:
        if not stat.S_ISREG(os.fstat(descriptor).st_mode):
            raise InputError("not a regular file")
        info = os.fstat(descriptor)
        if info.st_uid != os.geteuid() or info.st_nlink != 1:
            raise InputError("output must be owned by the operator with a single hard link")
        os.fchmod(descriptor, 0o600)
        os.ftruncate(descriptor, 0)
        view = memoryview(data)
        while view:
            written = os.write(descriptor, view)
            if written <= 0:
                raise OSError("short write to the output file")
            view = view[written:]
    finally:
        os.close(descriptor)


def _command_merge_sarif(args) -> int:
    documents = []
    for source in args.inputs:
        try:
            documents.append((source, jsontext.loads(read_regular(source, sarif.MAX_SARIF_BYTES).decode("utf-8"))))
        except (OSError, UnicodeError, ValueError, InputError) as error:
            raise Failure("cannot read SARIF %s: %s" % (source, error))
    try:
        merged = sarif.merge(documents)
    except sarif.SarifError as error:
        raise Failure("merge-sarif: %s" % error)
    try:
        _write_regular(args.output, sarif.render(merged).encode("utf-8"))
    except OSError as error:
        raise Failure("cannot write SARIF: %s" % error)
    except InputError as error:
        raise Failure("cannot write SARIF %s: %s" % (args.output, error))
    results = len(merged["runs"][0]["results"])
    sys.stdout.write("merged %d results from %d files into %s\n" % (results, len(documents), args.output))
    return EXIT_OK


def _checked_arguments(args) -> None:
    for name, value in sorted(vars(args).items()):
        for item in value if isinstance(value, list) else (value,):
            if isinstance(item, str):
                try:
                    item.encode("utf-8")
                    if name in IDENTITY_ARGUMENTS:
                        checked_component("argument %s" % name, item)
                except UnicodeEncodeError:
                    raise Failure("argument %s is not valid UTF-8" % name) from None
                except FingerprintError as error:
                    raise Failure(str(error)) from None


def main(argv=None) -> int:
    if _STARTUP_ERROR:
        sys.stderr.write("error: %s\n" % _STARTUP_ERROR)
        return EXIT_ERROR
    args = _parser().parse_args(argv)
    try:
        _checked_arguments(args)
        return args.handler(args)
    except (Failure, CheckError, collect.CollectError) as error:
        sys.stderr.write("error: %s\n" % terminal_safe(error))
        return EXIT_ERROR



_UNPARSED = object()


def _load_policy(args, platform):
    path = getattr(args, "policy", None)
    try:
        return management.load_audit_policy(path, platform) if path else (None, {})
    except (OSError, ValueError, UnicodeError) as exc:
        raise Failure("policy %s cannot be loaded: %s" % (path, exc)) from None


def _policy(args, platform, text, source, incomplete=False, *, tree=_UNPARSED, loaded=None):
    policy, intent = loaded if loaded is not None else _load_policy(args, platform)
    if tree is _UNPARSED:
        try:
            tree = PLATFORMS[platform].parser.parse(text)
        except PARSE_ERRORS as exc:
            if not incomplete:
                raise Failure("cannot parse configuration %s: %s" % (source, exc)) from None
            tree = None
    try:
        known = management.RULES.get(platform, {})
        coverage = (management.coverage(platform, tree, policy) if tree is not None and known
                    else dict.fromkeys(known, "not-evaluated"))
    except ValueError as exc:
        raise Failure("policy cannot be evaluated over configuration %s: %s" % (source, exc)) from None
    missing = [name for name in (policy or {}).get("required_rules", []) if coverage[name] != "evaluated"]
    if missing:
        raise Failure("mandatory policy rules not evaluated: " + ", ".join(missing))
    return policy, coverage, intent

if __name__ == "__main__":
    sys.exit(main())
