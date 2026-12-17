"""Derived examples from Auditor's fortiadc-collect and FortiADC rule fixtures."""
from datetime import datetime, timezone
import hashlib
from pathlib import Path
from types import SimpleNamespace

import pytest

from netops_core import domain_schema, rules
from netops_core.plugins.ft.audit import checks_fortiadc as checks
from netops_core.plugins.ft.audit import fortiadc_audit as audit
from netops_core.plugins.ft.audit import fortiadc_certificates as certificates
from netops_core.plugins.ft.identity.fortios import parse

from ft_parity import digest, rule_ids
from ft_parity_expected import FORTIADC

IDENTITY = ("FortiADC-KVM", "7.6.7", "0676")


def snapshot(raw):
    result = audit.audited(IDENTITY, raw, "reader")
    host = SimpleNamespace(platforms=rules)
    return audit.snapshot_metadata(None, {}, {}, audited=result, host=host)


@pytest.mark.parametrize("body, reason", [
    (b"config global\n", audit.TRUNCATED),
    (b"--More--\n", audit.PAGER),
    (b"\xff", audit.INVALID_UTF8),
])
def test_incomplete_snapshot(body, reason):
    metadata = snapshot(body)
    assert not metadata.complete
    assert metadata.integrity_reason == reason
    assert metadata.tree is metadata.audit_context is None


def test_wrapped_snapshot_is_complete_but_out_of_scope():
    metadata = snapshot(b"config global\nend\n")
    assert metadata.complete and metadata.audit_context.live
    engine = rules.RuleEngine({"fortiadc": checks.catalog()}, checks.checks(), domain_schema)
    catalog = engine.load_catalog("fortiadc")
    assert len(catalog) == len(engine.checks) == 9
    findings, states = engine.evaluate(metadata.tree, "tenant", "device", catalog,
                                       checks.attach(None, metadata.audit_context))
    gate = "fortiadc.scope.vdom-unsupported"
    assert [finding.rule_id for finding in findings] == [gate]
    assert states[checks.CERTIFICATE_RULE] == (rules.UNSUPPORTED, gate)


def test_certificate_inventory_and_expiry():
    data = {"system_certificate_local": {"example": {
        "validfrom": "2025-01-01 00:00:00 +0000", "validto": "2026-01-01 00:00:00 +0000"}}}
    rows = certificates._inventory(lambda endpoint: data.get(endpoint, {}))
    metadata = rules.SnapshotMetadata("fortiadc")
    context = rules.AuditContext(snapshot=metadata, live=True)
    check = next(c for c in checks.checks() if c.name == "fortiadc_certificate_expiry")
    assert check.status(None, context) == (rules.NOT_EVALUATED, checks.CERTIFICATE_UNAVAILABLE)
    metadata.auxiliary[checks.CERTIFICATE_AUXILIARY] = datetime(2026, 1, 1, tzinfo=timezone.utc), rows
    assert check.status(None, context) == (rules.EVALUATED, "")
    hit, = check.function(None, context)
    assert hit["evidence"]["expired"] is True
    assert "example" not in hit["object_key"]


def test_incomplete_certificate_group():
    def fetch(endpoint, **kwargs):
        return {"group": {"member_count": 1}} if endpoint == "system_certificate_local_cert_group" else {}

    with pytest.raises(ValueError, match="incomplete group"):
        certificates._inventory(fetch)


RULE_FIXTURES = Path(__file__).resolve().parents[2] / "netops-auditor/tests/fixtures/rules"
RULE_CASES = sorted("%s/%s" % (path.parent.name, path.stem) for path in RULE_FIXTURES.glob("fortiadc.*/*.conf"))


def test_every_fortiadc_rule_fixture_is_pinned():
    assert RULE_CASES == sorted(FORTIADC)
    # Findings that the positive fixtures give in this context (all states are compared by digest): the five
    # configuration rules and the VDOM gate; the version gate, the factory certificate and the certificate expiry
    # keep their pinned states.
    engine = rules.RuleEngine({"fortiadc": checks.catalog()}, checks.checks(), domain_schema)
    positive = {rule for case, expected in FORTIADC.items() if case.endswith("/positive")
                for rule in expected["findings"]}
    assert {rule.id for rule in engine.load_catalog("fortiadc")} - positive == {
        checks.CERTIFICATE_RULE, "fortiadc.scope.unsupported-version", "fortiadc.tls.factory-certificate"}


@pytest.mark.parametrize("case", RULE_CASES)
def test_rule_fixture_matches_auditor(case):
    # The Auditor rule fixtures evaluated as the Auditor of release 1.0.23 did (test_fortiadc_context: a complete
    # snapshot of the tested identity), compared with its pinned findings and rule states.
    text = (RULE_FIXTURES / (case + ".conf")).read_text(encoding="utf-8")
    sha = hashlib.sha256(text.encode()).hexdigest()
    meta = {"version": 1, "sha256": sha, "configuration_complete": True, "visibility_limitations": [],
            "identity": {"platform": IDENTITY[0], "version": IDENTITY[1], "build": IDENTITY[2]}}
    engine = rules.RuleEngine({"fortiadc": checks.catalog()}, checks.checks(), domain_schema)
    result = engine.evaluate(parse(text), "t", "d", engine.load_catalog("fortiadc"),
                             checks.attach(None, checks.build_context(meta, sha)))
    assert rule_ids(result[0]) == FORTIADC[case]["findings"]
    assert digest(result) == FORTIADC[case]["digest"]
