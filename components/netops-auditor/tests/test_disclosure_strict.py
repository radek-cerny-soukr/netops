"""Strict disclosure of Auditor findings: evidence classes, projection of the read tools, verdicts from the standard.

Every rule fixture of every catalog is audited, stored and read back through the MCP read tools in both modes:
the verdicts (rules, severities, states, counts, fingerprints, rule status) are equal, the strict evidence is a
subset of the standard evidence with provenance, the projection is idempotent and the strict answer is the
answer of a call without a mode.
"""

import hashlib
import json
import sqlite3
from collections import Counter
from dataclasses import replace
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

pytest.importorskip("fastmcp")

from netops_core.disclosure_strict import Projection, SubsetError, assert_subset, markers, strict_layer

from netops_auditor import cli, disclosure, management, mcp_server
from netops_auditor.engine import load_catalog
from netops_auditor.findings import fingerprint_of
from netops_auditor import platforms
from netops_auditor.platforms import PLATFORMS
from netops_auditor.plugin_host import family_layer, lx_layer, ru_layer
from netops_auditor.store import Store
from test_schema_checks import document as schema_document
from test_schema_checks import invoke as schema_check
from test_store import INSERT_FINDING, LEGACY_SCHEMA

fortinet = family_layer("fortios", "audit.disclosure_role")
l1_linux = lx_layer("audit.l1_linux")
l1_ruckus = ru_layer("audit.l1_ruckus")
RULE_FIXTURES = Path(__file__).parent / "fixtures" / "rules"
TENANT = "tenant-example"
STANDARD = {"disclosure": "standard"}
STRICT = {"disclosure": "strict"}
STRICT_KEYS = ("strict_layer", "strict_coverage")
# Tools without device text: the same answer in both modes.
NO_DEVICE_TEXT = ("audit_status", "findings_summary")


@pytest.fixture(autouse=True)
def clean_configuration():
    mcp_server._CONFIGURATION = None
    yield
    mcp_server._CONFIGURATION = None


def _catalog_fields():
    for platform in sorted(PLATFORMS):
        for rule in load_catalog(platform):
            for field in rule.evidence_fields:
                yield platform, rule.id, field


def test_every_evidence_field_of_every_catalog_declares_a_class():
    missing = [item for item in _catalog_fields() if disclosure.evidence_class(*item) not in disclosure.CLASSES]
    assert missing == []


def test_every_forti_config_value_names_its_configuration_field():
    unsourced = [(platform, rule_id, field) for platform, rule_id, field in _catalog_fields()
                 if platform in fortinet.FORTI_FIRMWARE
                 and disclosure.evidence_class(platform, rule_id, field) == disclosure.CONFIG
                 and field not in fortinet.FORTI_FIELDS.get(rule_id, {})]
    assert unsourced == []


def test_the_class_tables_name_only_declared_fields_of_existing_rules():
    declared = {(platform, rule_id, field) for platform, rule_id, field in _catalog_fields()}
    fields = {(platform, field) for platform, _rule, field in declared}
    rules = {rule_id: platform for platform, rule_id, _field in declared}
    assert {(platform, field) for platform, table in disclosure.EVIDENCE_CLASSES.items() for field in table} == fields
    for table in (disclosure.RULE_CLASSES, fortinet.FORTI_FIELDS):
        for rule_id, entries in table.items():
            for field in entries:
                assert (rules.get(rule_id), rule_id, field) in declared, (rule_id, field)
    assert set(disclosure.EVIDENCE_CLASSES) == set(PLATFORMS) == set(disclosure.CORE_PLATFORMS)


@pytest.mark.parametrize(("modes", "expected"), (
    (STANDARD, "standard"), (STRICT, "strict"), (None, "strict"), ({}, "strict"),
    ({"disclosure": "relaxed"}, "strict"), ({"disclosure": None}, "strict"), ("strict", "strict"),
    ("standard", "strict"),
))
def test_the_mode_of_a_call_is_standard_only_when_the_gateway_says_so(modes, expected):
    assert disclosure.requested_mode(modes) == expected
    with disclosure.disclosure_scope(modes):
        assert disclosure.mode() == expected
    assert disclosure.mode() == "strict"


def _finding(platform, rule_id, field, value, section="system global", object_key="key", **evidence):
    return {"rule_id": rule_id, "section": section, "object_key": object_key,
            "evidence": {field: value, **evidence}}


def _checked(platform, finding, field):
    value = finding["evidence"][field]
    projected = disclosure.project_value(platform, finding, field, value)
    assert_subset(value, projected.text, projected, platform=disclosure.CORE_PLATFORMS[platform])
    again = disclosure.project_value(platform, {**finding, "evidence": {**finding["evidence"], field: projected.text}},
                                     field, projected.text)
    assert again.text == projected.text
    return projected


def test_forti_values_follow_the_field_tables_of_every_tested_policy():
    public = _finding("fortios", "fortios.mgmt.gui-display-hostname", "value", "fw-example",
                      object_key="hostname")
    assert _checked("fortios", public, "value").text == "fw-example"
    unknown = _finding("fortios", "fortios.mgmt.gui-display-hostname", "value", "fw-example",
                       object_key="netops-not-a-field")
    hidden = _checked("fortios", unknown, "value")
    assert (hidden.text, hidden.coverage) == (markers.FORTI_UNCLASSIFIED, "allowlist")
    # A masked value of the standard stays masked, it is no device text.
    masked = _finding("fortios", "fortios.mgmt.gui-display-hostname", "value", "NETOPS_REDACTED",
                      object_key="netops-not-a-field")
    assert _checked("fortios", masked, "value").text == "NETOPS_REDACTED"
    # Without a known field the value is hidden.
    unsourced = _finding("fortios", "fortios.mgmt.password-policy", "value", "disable", aspect="unknown-aspect")
    assert _checked("fortios", unsourced, "value").text == markers.FORTI_UNCLASSIFIED


def test_facts_stay_and_free_text_and_unclassified_fields_are_hidden():
    fact = _finding("cisco-ios", "cisco-ios.any", "state", "telnet-enabled")
    assert _checked("cisco-ios", fact, "state").text == "telnet-enabled"
    described = _finding("fortiswitch", "fortiswitch.any", "description", "uplink to building B\nsecond line")
    opaque = _checked("fortiswitch", described, "description")
    assert (opaque.text, opaque.coverage) == (markers.OPAQUE_LINE + "\n" + markers.OPAQUE_LINE, "opaque")
    body = _finding("fortiswitch", "fortiswitch.any", "body", "config system interface\n    set mode static\nend")
    hidden = _checked("fortiswitch", body, "body")
    assert set(hidden.text.splitlines()) == {markers.OPAQUE_LINE} and hidden.coverage == "none"
    stray = _finding("linux", "linux.any", "not-declared", "PermitRootLogin yes")
    unclassified = _checked("linux", stray, "not-declared")
    assert (unclassified.text, unclassified.coverage) == (markers.OPAQUE_LINE, "unclassified")


def test_a_configuration_excerpt_goes_through_the_platform_grammar():
    excerpt = _finding("exos", "exos.snmp.default-community", "command", "configure snmpv3 add community")
    projected = _checked("exos", excerpt, "command")
    assert projected.strict_layer == strict_layer()
    assert projected.text in (excerpt["evidence"]["command"], markers.EXOS_MARKER)


def _rule_cases():
    for folder in sorted(path for path in RULE_FIXTURES.iterdir() if path.is_dir()):
        platform = folder.name.split(".", 1)[0]
        for path in sorted(folder.glob("*.conf")):
            yield platform, path


CASES = {}
for _platform, _path in _rule_cases():
    CASES.setdefault(_platform, []).append(_path)


def _record(store, platform, path, rules, rules_version):
    text = path.read_text(encoding="utf-8")
    policy_path = path.with_name(path.stem + ".policy.json")
    # As a file audit (run --config --policy): the operator policy and its audit intent.
    policy, intent = management.load_audit_policy(policy_path, platform) if policy_path.is_file() else (None, {})
    device = "%s-%s" % (path.parent.name, path.stem)
    findings, states = cli._audit(platform, text, TENANT, device, rules, policy,
                                  platforms.AuditContext(intent, None, False, policy))
    store.record_run(TENANT, device, hashlib.sha256(text.encode()).hexdigest(), path.name, rules_version,
                     findings, rule_status=cli._rule_status(platform, rules, states, policy))
    return device


def _configure(path, platform, tenant=TENANT):
    mcp_server.configure({mcp_server.STORE_VARIABLE: str(path), mcp_server.TENANT_VARIABLE: tenant,
                          mcp_server.CATALOG_VARIABLE: platform})


def test_linux_file_content_is_opaque_and_parsed_sshd_pair_stays(tmp_path):
    text = (RULE_FIXTURES / "linux.mgmt.ssh-password-auth" / "positive.conf").read_text()
    tree = l1_linux.parse(text)
    raw = tree.source("journald").text
    rules, version = cli._load_rules("linux")
    findings, _ = cli._audit("linux", text, TENANT, "host", rules)
    sshd = next(item for item in findings if item.rule_id == "linux.mgmt.ssh-password-auth")
    # Current checks emit facts. Put a file excerpt in the store to exercise the strict read boundary as well.
    quoted = replace(sshd, section="journald", object_key="journald", evidence=(("content", raw),))
    path = tmp_path / "store.sqlite"
    with Store(path) as store:
        store.record_run(TENANT, "host", hashlib.sha256(text.encode()).hexdigest(), "fixture.conf", version,
                         (sshd, quoted))
    _configure(path, "linux")
    with mcp_server.disclosure_scope(STANDARD):
        before = mcp_server.finding_detail("host", quoted.fingerprint())
    assert before["evidence"]["content"] == raw
    strict = mcp_server.finding_detail("host", quoted.fingerprint())
    assert strict["strict_coverage"] == "opaque"
    assert set(strict["evidence"]["content"].splitlines()) == {markers.OPAQUE_LINE}
    _compare_evidence("linux", before, strict, Counter())
    setting = mcp_server.finding_detail("host", sshd.fingerprint())
    assert (setting["object_key"], setting["evidence"]["state"]) == ("passwordauthentication", "yes")


def test_compare_projects_after_matching_the_two_runs(tmp_path):
    text = (RULE_FIXTURES / "fortios.ref.dangling" / "positive.conf").read_text()
    path = tmp_path / "store.sqlite"
    rules, version = cli._load_rules("fortios")
    ids = []
    raw_findings = {}
    with Store(path) as store:
        for value in ("first-missing", "second-missing"):
            snapshot = text.replace('"office-net-typo"', f'"shared-missing" "{value}"')
            findings, _ = cli._audit("fortios", snapshot, TENANT, "firewall", rules)
            ids.append(store.record_run(TENANT, "firewall", hashlib.sha256(snapshot.encode()).hexdigest(),
                                        "fixture.conf", version, findings))
            raw_findings.update((item.fingerprint(), item.as_dict()) for item in findings)
    _configure(path, "fortios")
    with mcp_server.disclosure_scope(STANDARD):
        standard = mcp_server.compare("firewall", *ids)
    strict = mcp_server.compare("firewall", *ids)
    assert strict["strict_layer"] == strict_layer()
    for key in set(standard) - {"added", "removed", "kept"}:
        assert strict[key] == standard[key]
    for group in ("added", "removed", "kept"):
        assert len(strict[group]) == len(standard[group]) > 0
        for before, after in zip(standard[group], strict[group], strict=True):
            assert {k: v for k, v in before.items() if k != "object_key"} == {
                k: v for k, v in after.items() if k != "object_key"}
            if before["rule_id"] == fortinet.DANGLING_REFERENCE:
                finding = raw_findings[before["fingerprint"]]
                value = finding["evidence"]["value"]
                projection = disclosure.project_value("fortios", finding, "value", value)
                assert after["object_key"].endswith("/" + projection.text)
                assert_subset(value, projection.text, projection, platform="fortios")


def test_schema_report_projects_pinned_findings_and_preserves_coverage(tmp_path, monkeypatch, capsys):
    text = ('config firewall addrgrp\n edit "g"\n set member "missing"\n'
            ' set external-label "configured-but-unlisted"\n next\nend\n')
    document = schema_document()
    attributes = document["config"]["firewall addrgrp"]["attrs"]
    attributes["external-label"] = attributes["member"]
    code, output = schema_check(tmp_path, capsys, ["--full-snapshot"], text, data=document)
    assert code == cli.EXIT_STALE
    report = tmp_path / "report.json"
    report.write_text(output.out)
    manifest = tmp_path / "manifest.json"
    manifest.write_text(json.dumps({"format": 1, "tenant": "example", "reports": {"example-device": {
        "file": report.name, "sha256": hashlib.sha256(report.read_bytes()).hexdigest()}}}))
    monkeypatch.setenv("NETOPS_AUDITOR_SCHEMA_REPORTS", str(manifest))
    store_path = tmp_path / "store.sqlite"
    with Store(store_path):
        pass
    _configure(store_path, "fortios", "example")
    before_bytes = report.read_bytes()
    for view in ("findings", "reference", "upgrade", "catalog"):
        with mcp_server.disclosure_scope(STANDARD):
            standard = mcp_server.schema_report("example-device", view, limit=1, offset=1)
        strict = mcp_server.schema_report("example-device", view, limit=1, offset=1)
        assert strict["strict_layer"] == strict_layer()
        assert {k: v for k, v in strict.items() if k not in (*STRICT_KEYS, "items")} == {
            k: v for k, v in standard.items() if k != "items"}
        if view == "findings":
            before, = standard["items"]
            after, = strict["items"]
            assert before["evidence"]["value"] == "configured-but-unlisted"
            assert after["evidence"]["value"] == markers.FORTI_UNCLASSIFIED
            assert json.loads(after["object_key"])[-1] == after["evidence"]["value"]
            assert {k: v for k, v in before.items() if k not in ("evidence", "object_key")} == {
                k: v for k, v in after.items() if k not in ("evidence", "object_key")}
            _compare_evidence("fortios", before, after, Counter())
        else:
            assert strict["items"] == standard["items"]
    assert report.read_bytes() == before_bytes


def _without_evidence(listing):
    shown = {key: value for key, value in listing.items() if key not in STRICT_KEYS}
    if "findings" in shown:
        shown["findings"] = [{**item, "evidence": sorted(item["evidence"])} for item in shown["findings"]]
    if "evidence" in shown:
        shown["evidence"] = sorted(shown["evidence"])
    return shown


def _compare_evidence(platform, standard, strict, stats):
    """The strict evidence of one finding against its standard evidence."""
    assert standard["evidence"].keys() == strict["evidence"].keys()
    core = disclosure.CORE_PLATFORMS[platform]
    for field, value in standard["evidence"].items():
        shown = strict["evidence"][field]
        if not isinstance(value, str):
            assert shown == value
            continue
        projected = disclosure.project_value(platform, standard, field, value)
        assert isinstance(projected, Projection) and projected.text == shown
        source = value
        if projected.provenance and projected.provenance[0].kind == "withheld":
            heading = l1_ruckus.evidence_heading(standard["section"], standard["rule_id"])
            source = f"{heading}:\n  {value}"
        try:
            assert_subset(source, shown, projected, platform=core)
        except SubsetError as error:
            raise AssertionError("%s %s %s: %s" % (standard["rule_id"], field, value, error)) from None
        again = disclosure.project_value(platform, {**standard, "evidence": strict["evidence"]}, field, shown)
        assert again.text == shown, (standard["rule_id"], field)
        stats[(projected.coverage, "same" if shown == value else "hidden")] += 1


@pytest.mark.parametrize("platform", sorted(CASES))
def test_verdicts_are_equal_in_both_modes_over_every_rule_fixture(platform, tmp_path, monkeypatch):
    moment = datetime.now(timezone.utc) + timedelta(hours=1)
    monkeypatch.setattr(mcp_server, "_now", lambda: moment)
    rules, rules_version = cli._load_rules(platform)
    path = tmp_path / "store.sqlite"
    devices, refused = [], []
    with Store(path) as store:
        for fixture in CASES[platform]:
            try:
                devices.append(_record(store, platform, fixture, rules, rules_version))
            except cli.Failure as error:
                # A fixture the parser refuses yields no verdict in either mode.
                refused.append((fixture.parent.name, fixture.name, str(error)[:80]))
    before = path.read_bytes()
    mcp_server.configure({mcp_server.STORE_VARIABLE: str(path), mcp_server.TENANT_VARIABLE: TENANT,
                          mcp_server.CATALOG_VARIABLE: platform})
    stats = Counter()
    findings = 0
    for device in devices:
        plain = mcp_server.list_findings(device)
        with mcp_server.disclosure_scope(STANDARD):
            standard = mcp_server.list_findings(device)
            standard_others = [getattr(mcp_server, name)(device=device) for name in NO_DEVICE_TEXT]
        with mcp_server.disclosure_scope(STRICT):
            strict = mcp_server.list_findings(device)
            strict_others = [getattr(mcp_server, name)(device=device) for name in NO_DEVICE_TEXT]
        assert strict == plain and not set(STRICT_KEYS) & set(standard)
        assert strict["strict_layer"] == strict_layer()
        assert strict["strict_coverage"] in disclosure.COVERAGE_ORDER
        assert _without_evidence(strict) == _without_evidence(standard)
        assert strict_others == standard_others
        for before_item, after_item in zip(standard["findings"], strict["findings"]):
            _compare_evidence(platform, before_item, after_item, stats)
            with mcp_server.disclosure_scope(STANDARD):
                detail = mcp_server.finding_detail(device, before_item["fingerprint"])
            with mcp_server.disclosure_scope(STRICT):
                strict_detail = mcp_server.finding_detail(device, before_item["fingerprint"])
            assert strict_detail == mcp_server.finding_detail(device, before_item["fingerprint"])
            assert _without_evidence(strict_detail) == _without_evidence(detail)
            assert strict_detail["evidence"] == after_item["evidence"]
            assert strict_detail["strict_layer"] == strict_layer()
        findings += len(standard["findings"])
    assert path.read_bytes() == before
    with mcp_server.disclosure_scope(STRICT):
        assert mcp_server.finding_detail(devices[0], "0" * 64) is None
    # Every catalog has fixtures with findings; refused fixtures are the malformed inputs of the parser tests.
    assert devices and findings
    assert len(refused) <= len(CASES[platform]) // 4, refused
    print("\n%s: fixtures %d, refused %d, findings %d, string evidence %s"
          % (platform, len(CASES[platform]), len(refused), findings, dict(sorted(stats.items()))))


def _legacy_store(path):
    """A store written by 1.0.19: schema version 2 without the disclosure column."""
    evidence = (("attribute", "srcaddr"), ("policy", "7"), ("value", "partner-net"))
    hidden = (("policy", "8"), ("name", "NETOPS_REDACTED"))
    with sqlite3.connect(path) as connection:
        for statement in LEGACY_SCHEMA:
            connection.execute(statement)
        connection.execute("PRAGMA user_version = 2")
        connection.execute("INSERT INTO runs VALUES (?, ?, ?, ?, ?, ?, ?)",
                           (1, TENANT, "fw-legacy", "2026-12-01T05:00:00Z", "0" * 64, "fw-legacy.conf",
                            "fortios:1:" + "a" * 64))
        for rule_id, object_key, items in (("fortios.ref.dangling", "firewall policy/7/srcaddr/partner-net", evidence),
                                           ("fortios.policy.service-all", "firewall policy/8", hidden)):
            connection.execute(INSERT_FINDING, (
                1, fingerprint_of(rule_id, 1, TENANT, "fw-legacy", object_key), rule_id, 1, "fw-legacy", object_key,
                "high", "fakt", "firewall policy", 12, json.dumps(dict(items), sort_keys=True)))


def test_a_store_of_1_0_19_is_read_and_projected(tmp_path):
    path = tmp_path / "legacy.sqlite"
    _legacy_store(path)
    before = path.read_bytes()
    mcp_server.configure({mcp_server.STORE_VARIABLE: str(path), mcp_server.TENANT_VARIABLE: TENANT,
                          mcp_server.CATALOG_VARIABLE: "fortios"})
    with mcp_server.disclosure_scope(STANDARD):
        standard = mcp_server.list_findings("fw-legacy")
    with mcp_server.disclosure_scope(STRICT):
        strict = mcp_server.list_findings("fw-legacy")
    assert path.read_bytes() == before
    assert sorted(json.dumps(item["evidence"], sort_keys=True) for item in standard["findings"]) == sorted(
        json.dumps(item, sort_keys=True) for item in ({"attribute": "srcaddr", "policy": "7", "value": "partner-net"},
                                                      {"name": "NETOPS_REDACTED", "policy": "8"}))
    assert _without_evidence(strict) == _without_evidence(standard)
    assert strict["strict_layer"] == strict_layer() and strict["strict_coverage"] == "allowlist"
    for before_item, after_item in zip(standard["findings"], strict["findings"]):
        _compare_evidence("fortios", before_item, after_item, Counter())
    # srcaddr of a firewall policy is a public field of the 1.0.17 FortiOS policies; a masked name stays masked.
    assert [item["evidence"] for item in strict["findings"]] == [item["evidence"] for item in standard["findings"]]
    for item in standard["findings"]:
        with mcp_server.disclosure_scope(STRICT):
            detail = mcp_server.finding_detail("fw-legacy", item["fingerprint"])
        assert detail["evidence"] == item["evidence"] and detail["run_id"] == 1


def test_audit_collect_marks_its_strict_answer(monkeypatch):
    receipt = {"ok": True, "device": "fw", "run_id": 3, "evaluation_complete": True, "coverage": {}}
    scope = mcp_server.Delegation(Path("/nonexistent"), frozenset({"fw"}), lambda device: dict(receipt))
    with mcp_server.delegation_scope(scope):
        with mcp_server.disclosure_scope(STANDARD):
            assert mcp_server._audit_collect("fw") == receipt
        assert mcp_server._audit_collect("fw") == {**receipt, "strict_layer": strict_layer(),
                                                  "strict_coverage": "facts"}
        with mcp_server.disclosure_scope(STRICT):
            assert mcp_server._audit_collect("fw") == {**receipt, "strict_layer": strict_layer(),
                                                      "strict_coverage": "facts"}


def test_a_call_without_a_mode_returns_the_strict_projection(tmp_path):
    path = tmp_path / "legacy.sqlite"
    _legacy_store(path)
    mcp_server.configure({mcp_server.STORE_VARIABLE: str(path), mcp_server.TENANT_VARIABLE: TENANT,
                          mcp_server.CATALOG_VARIABLE: "fortios"})
    with mcp_server.disclosure_scope(STANDARD):
        standard = mcp_server.list_findings("fw-legacy")
        detail = mcp_server.finding_detail("fw-legacy", standard["findings"][0]["fingerprint"])
    for scope in (None, {}, {"other": 1}):
        with mcp_server.disclosure_scope(scope):
            listing = mcp_server.list_findings("fw-legacy")
            assert mcp_server.finding_detail("fw-legacy", standard["findings"][0]["fingerprint"])[
                "strict_layer"] == strict_layer()
        assert listing["strict_layer"] == strict_layer()
        assert _without_evidence(listing) == _without_evidence(standard)
    # The stand-alone server opens no scope at all.
    assert mcp_server.list_findings("fw-legacy")["strict_layer"] == strict_layer()
    assert "strict_layer" not in detail
