from types import SimpleNamespace

import pytest

from netops_core import rules
from netops_core.domain_schema import UNPROVEN, SectionVisibility


RULE = rules.Rule("example.ports.access", 1, "access", "fakt", "low", ("value",),
                  "Access", "Review", (), "", sections=("ports",))
ARGS = SimpleNamespace(modules={}), "tenant", "device", (RULE,)


def test_missing_visibility_uses_the_section_schema():
    expected = SectionVisibility(UNPROVEN, "visibility-unproven")
    assert rules.AuditContext().visibility("ports") == expected
    assert rules.SnapshotMetadata("example").visibility("ports") == expected


def test_partial_evaluation_and_visibility():
    calls = []

    def access(tree, context):
        calls.append(context)
        return ()

    check = rules.Check("access", access, audit_context=True, partial=True,
                        status=lambda tree, context: (rules.EVALUATED, ""))
    engine = rules.RuleEngine({}, [check], None)
    for complete in (False, True):
        snapshot = rules.SnapshotMetadata("example", complete=complete)
        context = rules.AuditContext(snapshot=snapshot, live=True)
        assert engine.evaluate(*ARGS, context=context) == (
            (), {RULE.id: ("not-evaluated", "visibility-unproven")})
        assert calls == ([context] if complete else [])
    snapshot.auxiliary["evidence-gaps"] = {"access": SimpleNamespace(reason="pager")}
    assert engine.evaluate(*ARGS, context=context)[1][RULE.id] == ("not-evaluated", "pager")


def test_intent_and_snapshot_gap():
    check = rules.Check("access", pytest.fail, audit_context=True, applies=lambda intent: bool(intent))
    engine = rules.RuleEngine({}, [check], None)
    assert engine.evaluate(*ARGS, context=rules.AuditContext())[1][RULE.id] == (
        "not-evaluated", "policy-not-configured")
    assert engine.evaluate(*ARGS, context=rules.AuditContext(intent_read=False))[1][RULE.id] == ("evaluated", "")
    assert engine.evaluate(*ARGS, snapshot_gap="incomplete")[1][RULE.id] == ("not-evaluated", "incomplete")
    assert engine.evaluate(*ARGS, context=rules.AuditContext(intent={"ports": True}))[1][RULE.id] == (
        "not-evaluated", "section-missing: ports")


def test_registration_and_catalog_errors(tmp_path):
    with pytest.raises(rules.CheckError, match="requires a status"):
        rules.Check("access", pytest.fail, audit_context=True, partial=True)
    check = rules.Check("access", pytest.fail)
    with pytest.raises(rules.CheckError, match="duplicate"):
        rules.RuleEngine({}, [check, check], None)
    path = tmp_path / "example.json"
    engine = rules.RuleEngine({"example": rules.Catalog(path)}, [check], None)
    with pytest.raises(rules.CatalogError, match="unknown"):
        engine.load_catalog("../unknown")
    with pytest.raises(rules.CatalogError, match="missing"):
        engine.load_catalog("example")
    path.write_text('{"rules": [{}]}')
    with pytest.raises(rules.CatalogError, match="invalid rule definition"):
        engine.load_catalog("example")


def test_mandatory_gaps():
    statuses = {
        "one": dict(status="unsupported", reason="", required=True),
        "two": dict(status="not-evaluated", reason="pager", required=True),
        "three": dict(status="not-evaluated", reason="optional", required=False),
    }
    assert rules.missing_required(statuses) == {"one": "unsupported", "two": "pager"}
    assert rules.signature({"b": 1, "a": 2}) == rules.signature((("a", 2), ("b", 1)))
