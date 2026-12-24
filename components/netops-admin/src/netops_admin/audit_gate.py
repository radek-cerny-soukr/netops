from __future__ import annotations

import hashlib
from dataclasses import dataclass
from pathlib import Path

from netops_core import domain_schema
from netops_core.audit_management import ManagementRules, fortios_checks
from netops_core.config.audit_policy import PORT_PROTECTION_PLATFORMS, validate_policy
from netops_core.config.policy import PolicyError
from netops_core.rules import (AuditContext, Catalog, EVALUATED, NOT_EVALUATED, POLICY_NOT_CONFIGURED,
                               RuleEngine, SECTION_MISSING, signature)
from netops_admin import config, plugin_host
from netops_admin.errors import Rejected

checks_fortiadc = plugin_host.exports("checks_fortiadc", "fortiadc")
# The Switch Engine (EXOS) and Fabric Engine (VOSS) checks and parsers of the Extreme plugin's audit layer, through
# the registry.
checks_exos = plugin_host.xt_layer("audit.checks_exos")
checks_fabric_engine = plugin_host.xt_layer("audit.checks_fabric_engine")
management_exos = plugin_host.xt_layer("audit.management_exos")
l1_exos = plugin_host.xt_layer("audit.l1_exos")
l1_fabric_engine = plugin_host.xt_layer("audit.l1_fabric_engine")
checks_fortios = plugin_host.exports("checks_fortios")
l1_fortios = plugin_host.ConvertingObject(plugin_host.exports("fortios").l1_fortios, plugin_host.to_role)
# Each catalogue lives next to the module declaring its checks.
ENGINES = {os: plugin_host.ConvertingObject(plugin_host.native("audit.engine", os), plugin_host.to_role)
           for os in ("fortios", "fortiadc")}
for platform, key, module in (("exos", "exos", checks_exos), ("fabric_engine", "fabric-engine", checks_fabric_engine)):
    catalog = Catalog(Path(module.__file__).with_name("catalog") / f"{key}.json", legacy=key == "exos")
    checks = module.checks()
    if platform == "exos":
        checks = (*management_exos.declarations(), *checks)
    ENGINES[platform] = RuleEngine({key: catalog}, checks, domain_schema)
# The coverage of the policy rules: the checks come from this registry, the evaluation from Core.
MANAGEMENT = ManagementRules(fortios_checks(plugin_host.native("audit.engine", "fortios")), management_exos)
PARSERS = {"fortios": l1_fortios, "exos": l1_exos, "fortiadc": l1_fortios, "fabric_engine": l1_fabric_engine}
# These platforms use the port protection policy in Admin prechecks and have no Auditor rule catalog.
WITHOUT_RULES = PORT_PROTECTION_PLATFORMS
# Keep the check modules available for the snapshot context and rule contracts.
CHECKS = (checks_exos, checks_fortios, checks_fortiadc, checks_fabric_engine)
FABRIC_ENGINE = "fabric_engine"
# the FortiADC rules read the live export of the write account and its snapshot context; a text
# without the context of exactly that text is never evaluated
FORTIADC = "fortiadc"
AUDIT_UNREADABLE = "fortiadc_audit_unreadable"
TENANT = "netops-admin"
BLOCKING_SEVERITIES = ("high", "medium")
TABLE_RULES = {
    "firewall address": set(),
    "firewall addrgrp": {"group-empty", "group-dangling", "group-cycle"},
    "system dhcp server/reserved-address": {"dhcp-conflict", "dhcp-subnet"},
    "system dns-database/dns-entry": set(),
    "vlan": set(), "ports": set(), "inline-power": set(), "vlan-membership": {"port-native", "port-policy"},
}
LISTED_RULES = 8
UNEVALUATED = "not-evaluated:"
BASELINE = "baseline"
NOT_VISIBLE = "admin-visibility-unproven"
OWN_SAFEGUARD_RULE = "fortios.mgmt.netops-safeguard-leftover"
TRUSTHOST_RULE = "fortios.mgmt.admin-no-trusthost"


class Incomplete(Rejected):
    def __init__(self, reasons, codes):
        super().__init__(reasons)
        self.summary = "%d mandatory rules: %s" % (len(codes), ", ".join(sorted(set(codes.values()))))


def _required(policy, table) -> set:
    # firewall commit: a profile batch names every table of its steps
    rules = set((policy or {}).get("required_rules", []))
    for name in (table if isinstance(table, tuple) else (table,)):
        rules |= TABLE_RULES.get(name, set())
    return rules


def plan_tables(plan):
    """The table argument of evaluate: the table of the plan, or the tables of the steps of a batch."""
    if "batch_steps" in plan:
        return tuple(dict.fromkeys(step["table"] for step in plan["batch_steps"]))
    return plan["table"]


def unevaluated(before) -> dict:
    if not isinstance(before, dict):
        return {}
    return {value[0]: value[2] for key, value in before.items() if key.startswith(UNEVALUATED)}


def tolerated(before, rule, item) -> bool:
    reason = item["reason"] or item["status"]
    if item["status"] == NOT_EVALUATED and checks_fortiadc.inherent_gap(rule, reason):
        # the provenance of a factory certificate is learned from no export; its reason carries the bindings of the
        # SSL profiles, which change outside Admin, so no equality with the side before is asked
        return True
    fabric_engine_gap = (rule.startswith("fabric-engine.") and reason == checks_fabric_engine.UNKNOWN
                         and not item.get("required_by_policy"))
    if item["status"] != NOT_EVALUATED or not (
        reason == NOT_VISIBLE or reason.startswith(SECTION_MISSING + ": ") or fabric_engine_gap
    ):
        return False
    return before == BASELINE or unevaluated(before).get(rule) == reason


def _recorded_reason(rule, reason) -> str:
    # the journal and the preview keep the inherent reason without the bindings it names
    return checks_fortiadc.REASON_FACTORY if checks_fortiadc.inherent_gap(rule, reason) else reason


def _sha256(text) -> str:
    return hashlib.sha256(text.encode("utf-8", "surrogatepass")).hexdigest()


@dataclass(frozen=True)
class FabricEngineSnapshot:
    sha256: str
    model: str
    build: str | None


def fabric_engine_snapshot(text, identity):
    """Bind the defaults of a verified identity to this exact ACLI read or prediction."""
    return FabricEngineSnapshot(_sha256(text), identity.model, identity.build)


def _fabric_engine_tree(text, context):
    if not isinstance(context, FabricEngineSnapshot) or context.sha256 != _sha256(text):
        raise Rejected(["The Fabric Engine audit snapshot has no matching identity context"],
                       reason_codes=["fabric_engine_audit_unreadable"])
    defaults = (l1_fabric_engine.VM_DEFAULTS
                if (context.model, context.build) in l1_fabric_engine.DEFAULT_BUILDS else {})
    tree = l1_fabric_engine.parse(text, verified=True, defaults=defaults)
    if not tree.snapshot.complete:
        raise Incomplete(["The Fabric Engine audit snapshot is incomplete"], {"configuration": "truncated"})
    return tree


def _with_context(platform, text, policy, context):
    """The policy the FortiADC rules read: its snapshot context, which must belong to exactly this text."""
    if platform != FORTIADC:
        return policy
    if not isinstance(context, checks_fortiadc.SnapshotContext) or not isinstance(text, str) \
            or context.sha256 != _sha256(text):
        raise Rejected(["the FortiADC export has no snapshot context of its own; the auditor rules were not evaluated"],
                       reason_codes=[AUDIT_UNREADABLE],
                       reason_details=[{"code": AUDIT_UNREADABLE, "class": "context-missing"}])
    return checks_fortiadc.attach(policy, context)


def finding_count(before) -> int:
    return len(before) - len(unevaluated(before))


def unevaluated_note(before) -> str:
    reasons = sorted(set(unevaluated(before).values()))
    if not reasons:
        return ""
    listed = ", ".join(reasons[:2]) + (" and %d more" % (len(reasons) - 2) if len(reasons) > 2 else "")
    return "; %d not evaluated before and after: %s" % (len(unevaluated(before)), listed[:100])


def summary(before) -> str:
    return "%d findings on the current configuration%s" % (finding_count(before), unevaluated_note(before))


def _without_rules(platform, policy) -> bool:
    if platform not in WITHOUT_RULES:
        return False
    if policy:
        try:
            validate_policy(policy, platform, config.policy_facts())
        except PolicyError as exc:
            raise Rejected(["invalid port protection policy for %s: %s" % (platform, exc)]) from None
    return True


def _configuration_rules(platform):
    load = ENGINES[platform].load_catalog
    rules = load("fabric-engine" if platform == FABRIC_ENGINE else platform)
    if platform == FORTIADC:
        # The Admin gate compares configuration snapshots and has no HTTPS certificate inventory.
        return tuple(rule for rule in rules if rule.id != checks_fortiadc.CERTIFICATE_RULE)
    return rules


def rule_status(platform: str, text: str, device: str, policy=None, table=None, before=None, context=None) -> tuple:
    if _without_rules(platform, policy):
        return [], {}
    parser = PARSERS.get(platform)
    if parser is None:
        raise Rejected(["the auditor holds no rules for %s" % platform])
    rules_policy = _with_context(platform, text, policy, context)
    fabric = platform == FABRIC_ENGINE
    tree = _fabric_engine_tree(text, context) if fabric else parser.parse(text)
    rules = _configuration_rules(platform)
    context = AuditContext(management_policy=policy, intent_read=False) if fabric else None
    engine = ENGINES[platform]
    gap = "unterminated-upm-profile" if platform == "exos" and getattr(tree, "unterminated_upm", False) else None
    with plugin_host.converting():
        found, states = engine.evaluate(tree, TENANT, device, rules, rules_policy, context=context, snapshot_gap=gap)
    required, prefix = _required(policy, table), "%s.management." % platform
    statuses = {}
    for rule in rules:
        state, reason = states[rule.id]
        name = rule.id[len(prefix):] if rule.id.startswith(prefix) else None
        statuses[rule.id] = {"status": state, "reason": reason, "required": name is None or name in required}
        if fabric:
            statuses[rule.id]["required"] = reason != POLICY_NOT_CONFIGURED
            statuses[rule.id]["required_by_policy"] = bool(
                (policy or {}).get({"fabric-engine.ports.protected-disabled": "protected_ports",
                                    "fabric-engine.mgmt.management-vlan": "management_vlans"}.get(rule.id)))
    checked = {rule: dict(item, required=item["required"] and (rule.startswith(prefix)
                                                               or not tolerated(before, rule, item)))
               for rule, item in statuses.items()}
    if not engine.evaluation_complete(found, checked):
        codes = {rule: item["reason"] or item["status"] for rule, item in checked.items()
                 if item["required"] and item["status"] != EVALUATED}
        missing = ["%s (%s)" % (rule, code) for rule, code in sorted(codes.items())]
        listed = ", ".join(missing[:LISTED_RULES]) + (" and %d more" % (len(missing) - LISTED_RULES)
                                                       if len(missing) > LISTED_RULES else "")
        raise Incomplete(["the auditor evaluation is not complete: mandatory rules not evaluated: "
                        + (listed or "the snapshot is outside the evaluated scope")], codes)
    return found, statuses


def _own(finding, own) -> bool:
    return (own is not None and finding.rule_id == OWN_SAFEGUARD_RULE
            and dict(finding.evidence).get("name", "").startswith(own))


def findings(platform: str, text: str, device: str, policy=None, before=None, own=None, evidence=None, *, context=None) -> dict:
    found, statuses = rule_status(platform, text, device, policy, before=before, context=context)
    result = {}
    for finding in found:
        if _own(finding, own):
            continue
        result[finding.fingerprint()] = (finding.rule_id, finding.severity, signature(finding.evidence))
        if evidence is not None:
            evidence[finding.fingerprint()] = dict(finding.evidence)
    if before == BASELINE:
        prefix = "%s.management." % platform
        for rule, item in sorted(statuses.items()):
            if item["required"] and not rule.startswith(prefix) and tolerated(before, rule, item):
                result[UNEVALUATED + rule] = (rule, item["status"], _recorded_reason(rule, item["reason"] or item["status"]))
    return result


def baseline(platform: str, text: str, device: str, policy=None, context=None) -> dict:
    return findings(platform, text, device, policy, BASELINE, context=context)


def new_blocking(platform: str, before, after_text: str, device: str, policy=None, own=None, tolerated=None, *, context=None) -> list:
    """Rules of the blocking findings that are new or changed after the change. tolerated(before, after, evidence)
    may accept a changed finding the operation proves not to be worse (for example, the trusthost slots of one account)."""
    evidence = {}
    after = findings(platform, after_text, device, policy, before, own, evidence, context=context)
    result = set()
    for fingerprint, value in after.items():
        if value[1] not in BLOCKING_SEVERITIES:
            continue
        if fingerprint not in before:
            result.add(value[0])
        elif isinstance(before, dict) and tuple(before[fingerprint]) != tuple(value):
            if tolerated is not None and tolerated(tuple(before[fingerprint]), tuple(value), evidence[fingerprint]):
                continue
            result.add(value[0])
    return sorted(result)


def evaluate(platform, text, policy, table, before=None, context=None):
    if _without_rules(platform, policy):
        return {}
    if platform in (FORTIADC, FABRIC_ENGINE):
        # These catalogs report coverage directly for each rule.
        _found, statuses = rule_status(platform, text, TENANT, policy, table, before, context=context)
        return {rule: item["status"] for rule, item in statuses.items()}
    tree = PARSERS[platform].parse(text)
    coverage = MANAGEMENT.coverage(platform, tree, policy)
    missing = sorted(name for name in _required(policy, table) if coverage.get(name) != "evaluated")
    if missing:
        raise Incomplete(["mandatory audit rules were not evaluated: " + ", ".join(missing)],
                         {name: coverage.get(name, "not-evaluated") for name in missing})
    rule_status(platform, text, TENANT, policy, table, before)
    return coverage


def _member_refusal(policy, port, after):
    """Why the VLAN allowlist of a link aggregation member refuses the membership state of its master, or None."""
    if port in policy.get("protected_ports", []):
        return "the port is protected by the audit policy"
    allowed = policy.get("port_vlans", {}).get(port)
    if allowed is None:
        return "the port has no explicit VLAN allowlist"
    tagged, untagged = set(after.get("tagged", "").split()), after.get("untagged")
    outside = sorted(tagged - set(allowed["tagged"]))
    if outside:
        return "tagged VLAN %s outside its allowlist" % ", ".join(outside)
    if untagged and untagged not in allowed["untagged"]:
        return "native VLAN %s outside its allowlist" % untagged
    if not untagged and allowed["untagged"]:
        return "the allowlist expects a native VLAN"
    return None


def check_policy(plan, policy, text, prior=None):
    if not policy or plan.get("platform") == FORTIADC:
        # the Auditor supports no FortiADC policy
        return
    if "batch_steps" in plan:
        for step in plan["batch_steps"]:
            check_policy(step, policy, text, prior)
        return
    table, key = plan["table"], plan["key"]
    if plan["platform"] == "exos":
        exos = plugin_host.xt_layer("plan.exos")
    folded = key.casefold()
    if (table == "firewall addrgrp" and folded in {v.casefold() for v in policy.get("protected_groups", [])}) or (
        (table in ("ports", "vlan-membership", "inline-power")
         or (plan["platform"] == "exos" and table == exos.BOUNCE_TABLE)) and key in policy.get("protected_ports", [])
    ) or (table == "vlan" and folded in {v.casefold() for v in policy.get("management_vlans", [])}):
        raise Rejected(["the requested object is protected by the audit policy"])
    if plan["platform"] == "exos" and table == "vrrp" and key.split(":", 1)[0].casefold() in {
            v.casefold() for v in policy.get("management_vlans", [])}:
        # switch ip routing: VRRP on a management VLAN is a change of the management VLAN
        raise Rejected(["the requested object is protected by the audit policy"])
    if plan["platform"] == "exos" and table == "vrrp" and policy.get("protected_ports"):
        # switch ip routing: VRRP changes its VLAN; a protected member port of that VLAN protects it
        vlan = key.split(":", 1)[0]
        with plugin_host.converting():
            snapshot = exos.Snapshot(text, plan["firmware"])
        members = exos.vlan_ports(snapshot, vlan)
        ports = set(" ".join(members.values()).split())
        if ports.intersection(policy.get("protected_ports", [])):
            raise Rejected(["the requested object is protected by the audit policy"])
    if plan["platform"] == "exos" and table == "vlan-tag" and policy.get("protected_ports"):
        # a new tag changes the traffic of every port of the VLAN and of their link aggregations
        exos_vlan_vr = plugin_host.xt_layer("plan.exos_vlan_vr")
        with plugin_host.converting():
            snapshot = exos.Snapshot(text, plan["firmware"])
        ports = exos_vlan_vr.affected_ports(snapshot, exos_vlan_vr.vlan_ports(snapshot, key))
        if ports.intersection(policy.get("protected_ports", [])):
            raise Rejected(["the requested object is protected by the audit policy"], reason_codes=["port_protected"])
    if plan["platform"] == "exos" and table == "vlan":
        before, after = plan["predicted"]["before"], plan["predicted"]["after"]
        if exos.changed_vlan_ports(before, after).intersection(policy.get("protected_ports", [])):
            raise Rejected(["the requested object is protected by the audit policy"])
    target = {
        "firewall address": "firewall address/" + key,
        "firewall addrgrp": "firewall addrgrp/" + key,
        "ports": "ports/" + key,
        "inline-power": "ports/" + key,
        "vlan": "vlan/" + key,
        "vlan-membership": "ports/" + key,
        "system dhcp server/reserved-address": "system dhcp server/" + key.replace(":", "/reserved-address/"),
        "system dns-database/dns-entry": "system dns-database/" + key.replace(":", "/dns-entry/"),
    }.get("ports" if plan["platform"] == "exos" and table == exos.BOUNCE_TABLE else table)
    if table == "vlan-membership":
        if key not in policy.get("port_vlans", {}):
            raise Rejected(["the selected port has no explicit VLAN allowlist"])
        before, after = plan["predicted"]["before"], plan["predicted"]["after"]
        # the master of a link aggregation changes every port of its group: each member must allow the new state
        for member in plan.get("lag_members", ()):
            reason = _member_refusal(policy, member, after)
            if reason:
                raise Rejected(["the audit policy of link aggregation member port %s refuses the change: %s"
                                % (member, reason)])
        changed = set(before.get("tagged", "").split()) ^ set(after.get("tagged", "").split())
        # a tagged-only trunk has no native VLAN (1.0.16)
        if before.get("untagged") != after.get("untagged"):
            changed |= {name for name in (before.get("untagged"), after.get("untagged")) if name}
        if {v.casefold() for v in changed} & {v.casefold() for v in policy.get("management_vlans", [])}:
            raise Rejected(["the change touches a management VLAN"])
    for finding in rule_status(plan["platform"], text, plan["device"], policy, table, prior)[0]:
        if target and (finding.object_key == target or finding.object_key.startswith(target + "/")):
            if finding.severity in BLOCKING_SEVERITIES:
                raise Rejected(["the planned object violates " + finding.rule_id])


def rule_count(platform: str) -> int:
    if platform in WITHOUT_RULES:
        return 0
    return len(_configuration_rules(platform))
