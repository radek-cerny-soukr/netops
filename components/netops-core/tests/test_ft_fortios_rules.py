"""Use the Auditor catalog and its rule fixtures, with intent from test_fortios_taxonomy."""

import ast
import json
from importlib.resources import files
from pathlib import Path

import pytest

from netops_core import domain_schema, rules
from netops_core.plugins.ft.audit import checks_cis, checks_fortios
from netops_core.plugins.ft.identity.fortios import parse

AUDITOR = Path(__file__).resolve().parents[2] / "netops-auditor"
CATALOG = files("netops_core.plugins.ft.audit") / "fortios.json"
ENGINE = rules.RuleEngine({"fortios": rules.Catalog(CATALOG, legacy=True, scope_markers=checks_fortios.SCOPE_MARKERS)},
                          checks_fortios.checks(), domain_schema)
RULES = ENGINE.load_catalog("fortios")
INTENT = {"external_aaa_required": True, "ntp_auth_required": True, "syslog_severity": "notice",
          "ports": {"port-a": {"role": "unused"}}}


@pytest.mark.parametrize("rule", RULES, ids=lambda rule: rule.id)
@pytest.mark.parametrize("case", ("positive", "negative"))
def test_catalog_examples(rule, case):
    root = AUDITOR / "tests/fixtures/rules" / rule.id
    tree = parse((root / f"{case}.conf").read_text())
    path = root / f"{case}.policy.json"
    policy = json.loads(path.read_text()) if path.exists() else None
    findings, states = ENGINE.evaluate(tree, "tenant", "device", (rule,), policy,
                                       context=rules.AuditContext(INTENT, management_policy=policy))
    assert states[rule.id] == (rules.EVALUATED, "")
    assert bool(findings) == (case == "positive")


def test_management_exports_and_status():
    names = {"address_unused", "address_policy", "group_empty", "group_dangling", "group_cycle",
             "dhcp_conflict", "dhcp_subnet"}
    tree = parse("")
    scoped = parse("config vdom\nend\n")
    for suffix in names:
        name = "management_fortios_" + suffix
        check = ENGINE.checks[name]
        assert check.contextual and check.function is getattr(checks_fortios, name)
        assert check.status(scoped) == (rules.UNSUPPORTED, "fortios.scope.vdom-unsupported")
        if suffix == "address_policy":
            assert check.status(tree) == (rules.NOT_EVALUATED, rules.POLICY_NOT_CONFIGURED)
        else:
            assert check.status(tree) == (rules.EVALUATED, "")


def test_incomplete_snapshot():
    findings, states = ENGINE.evaluate(parse(""), "tenant", "device", RULES, snapshot_gap="truncated")
    assert not findings
    for rule in RULES:
        expected = (rules.EVALUATED, "") if rule.scope_gate else (rules.NOT_EVALUATED, "truncated")
        assert states[rule.id] == expected


@pytest.mark.parametrize("case", ("positive", "negative"))
def test_multi_vdom_snapshot_is_never_a_complete_audit(case):
    # The rule fixture of the VDOM gate: positive is a multi-VDOM export. In 1.0.23 its finding made the audit
    # incomplete (Auditor state.SCOPE_MARKER); the engine keeps that only when the catalog names the scope marker.
    scope = "fortios.scope.vdom-unsupported"
    assert checks_fortios.SCOPE_MARKERS == (scope,)
    tree = parse((AUDITOR / "tests/fixtures/rules" / scope / f"{case}.conf").read_text())
    context = rules.AuditContext(INTENT)
    findings, states = ENGINE.evaluate(tree, "tenant", "device", RULES, context=context)
    assert (scope in {finding.rule_id for finding in findings}) == (case == "positive")
    assert ENGINE.evaluation_complete(findings) == (case == "negative")
    if case == "positive":
        assert states["fortios.management.address-unused"] == (rules.UNSUPPORTED, scope)
        # Without the marker, as the former integration note read, the same multi-VDOM audit counts as complete.
        bare = rules.RuleEngine({"fortios": rules.Catalog(CATALOG, legacy=True)}, checks_fortios.checks(),
                                domain_schema)
        assert bare.evaluation_complete(bare.evaluate(tree, "tenant", "device", RULES, context=context)[0])


def test_global_numbers_use_the_cis_digit_limit():
    assert checks_cis._MAX_DIGITS == 10
    assert checks_fortios._numeric is checks_cis._numeric
    tree = ast.parse(Path(checks_fortios.__file__).read_text(encoding="utf-8"))
    assert not any(isinstance(node, ast.Name) and node.id == "_MAX_DIGITS" for node in ast.walk(tree))
    for value, expected in (("1234567890", 1234567890), ("12345678901", None)):
        section = parse(f"config system global\nset admintimeout {value}\nend\n").section("system global")
        assert checks_fortios._global_number(section, "admintimeout") == expected
