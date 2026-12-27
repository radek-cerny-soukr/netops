import ast
import asyncio
import json
import sqlite3
import subprocess
import sys
from dataclasses import replace
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace

import pytest

from support.rule_engine import substitute

pytest.importorskip("fastmcp")

from fastmcp.exceptions import ToolError, ValidationError

from netops_auditor import mcp_server, query
from netops_auditor.engine import load_catalog
from netops_auditor.findings import Finding
from netops_auditor.state import STATE_GONE, STATE_NEW, STATE_OPEN_KNOWN, STATE_SUPPRESSED
from netops_auditor.findings import fingerprint_of
from netops_auditor.store import MOMENT_FORMAT, SCHEMA_VERSION, Store
from netops_auditor.suppressions import FILE_VERSION as SUPPRESSION_FILE_VERSION

TENANT = "tenant-a"
DEVICE = "fw-a.example.invalid"
OTHER_DEVICE = "fw-b.example.invalid"
PLATFORM = "fortios"
RULES_VERSION = "fortios:1:catalog"

COMPONENT_ROOT = Path(__file__).resolve().parents[1]
PACKAGE_ROOT = COMPONENT_ROOT / "src" / "netops_auditor"

DEVICE_REACHING_MODULES = ("collect", "inventory", "cli")
CORE_DEVICE_REACHING_MODULES = ("vault", "ssh", "session", "sftp", "hostkey")

BANNED_TOOL_NAMES = (
    "suppress",
    "suppress_finding",
    "collect",
    "run",
    "run_audit",
    "apply",
    "accept_baseline",
    "forget_baseline",
    "record_run",
    "get_config",
)

IMPORT_PROBE = """
import json
import sys

sys.path.insert(0, sys.argv[1])
import netops_auditor.mcp_server

print(json.dumps(sorted(name for name in sys.modules if name.startswith("netops_auditor"))))
"""


def _finding(rule_id, object_key, severity="high", device=DEVICE, rule_version=1, tenant=TENANT):
    return Finding(
        rule_id=rule_id,
        rule_version=rule_version,
        tenant=tenant,
        device=device,
        object_key=object_key,
        severity=severity,
        rule_class="fakt",
        section="firewall policy",
        line=12,
        evidence=(("attribute", "srcaddr"), ("value", "198.51.100.0/24")),
    )


def _moment(now, hours):
    return (now - timedelta(hours=hours)).strftime(MOMENT_FORMAT)


@pytest.fixture(autouse=True)
def clean_configuration():
    mcp_server._CONFIGURATION = None
    yield
    mcp_server._CONFIGURATION = None


@pytest.fixture
def audited(tmp_path):
    now = datetime.now(timezone.utc)
    path = tmp_path / "audit.db"
    first = (
        _finding("L1-001", "firewall policy/1"),
        _finding("L1-002", "system interface/wan1", severity="medium"),
    )
    second = (
        _finding("L1-001", "firewall policy/1"),
        _finding("L1-003", "system dns", severity="low"),
    )
    with Store(path) as store:
        first_run = store.record_run(
            TENANT, DEVICE, "sha-first", "history/first.conf", RULES_VERSION, first,
            started_at=_moment(now, 50),
        )
        store.accept_baseline(TENANT, DEVICE, first_run, "operator", "accepted at the first review")
        second_run = store.record_run(
            TENANT, DEVICE, "sha-second", "history/second.conf", RULES_VERSION, second,
            started_at=_moment(now, 2),
        )
        other_run = store.record_run(
            TENANT, OTHER_DEVICE, "sha-other", "history/other.conf", RULES_VERSION,
            (_finding("L1-001", "firewall policy/9", device=OTHER_DEVICE),),
            started_at=_moment(now, 3),
        )
    return SimpleNamespace(
        path=path,
        first_run=first_run,
        second_run=second_run,
        other_run=other_run,
        suppressed_fingerprint=fingerprint_of("L1-003", 1, TENANT, DEVICE, "system dns"),
    )


def _environment(audited, suppressions_path=None):
    values = {
        mcp_server.STORE_VARIABLE: str(audited.path),
        mcp_server.TENANT_VARIABLE: TENANT,
        mcp_server.CATALOG_VARIABLE: PLATFORM,
    }
    if suppressions_path is not None:
        values[mcp_server.SUPPRESSIONS_VARIABLE] = str(suppressions_path)
    return values


@pytest.fixture
def configured(audited):
    mcp_server.configure(_environment(audited))
    return audited


@pytest.fixture
def suppressed(audited, tmp_path):
    path = tmp_path / "suppressions.json"
    document = {
        "version": SUPPRESSION_FILE_VERSION,
        "tenant": TENANT,
        "suppressions": [
            {
                "fingerprint": audited.suppressed_fingerprint,
                "rule_id": "L1-003",
                "rule_version": 1,
                "device": DEVICE,
                "object_key": "system dns",
                "reason": "resolver moves during the next maintenance window",
                "author": "operator",
                "created": "2026-09-01T08:00:00Z",
                "expires": "2099-01-01T00:00:00Z",
            }
        ],
    }
    path.write_text(json.dumps(document), encoding="utf-8")
    mcp_server.configure(_environment(audited, path))
    return SimpleNamespace(audited=audited, path=path)


def _package_imports(module_name):
    tree = ast.parse((PACKAGE_ROOT / ("%s.py" % module_name)).read_text(encoding="utf-8"))
    found = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom):
            if node.level and node.module is None:
                found.update(alias.name for alias in node.names)
            elif node.level and node.module:
                found.add(node.module.split(".")[0])
            elif node.module and node.module.split(".")[0] == "netops_auditor":
                parts = node.module.split(".")
                if len(parts) > 1:
                    found.add(parts[1])
        elif isinstance(node, ast.Import):
            for alias in node.names:
                parts = alias.name.split(".")
                if parts[0] == "netops_auditor" and len(parts) > 1:
                    found.add(parts[1])
    return frozenset(name for name in found if (PACKAGE_ROOT / ("%s.py" % name)).is_file())


def _core_imports(module_name):
    tree = ast.parse((PACKAGE_ROOT / ("%s.py" % module_name)).read_text(encoding="utf-8"))
    found = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom) and not node.level and node.module:
            parts = node.module.split(".")
            if parts[0] == "netops_core":
                found.update(parts[1:2] or [alias.name for alias in node.names])
        elif isinstance(node, ast.Import):
            for alias in node.names:
                parts = alias.name.split(".")
                if parts[0] == "netops_core" and len(parts) > 1:
                    found.add(parts[1])
    return frozenset(found)


def _import_closure(module_name):
    seen, pending = set(), [module_name]
    while pending:
        current = pending.pop()
        if current in seen:
            continue
        seen.add(current)
        pending.extend(_package_imports(current))
    return frozenset(seen)


def test_the_surface_holds_exactly_eight_tools_with_the_agreed_names():
    tools = asyncio.run(mcp_server.mcp.list_tools())
    names = sorted(tool.name for tool in tools)
    assert len(mcp_server.TOOL_NAMES) == 8
    assert names == sorted(mcp_server.TOOL_NAMES)
    assert names == sorted(
        (
            "audit_status",
            "list_rules",
            "rule_detail",
            "list_findings",
            "finding_detail",
            "compare",
            "schema_report",
            "findings_summary",
        )
    )
    for banned in BANNED_TOOL_NAMES:
        assert banned not in names


def test_every_tool_carries_a_description():
    tools = asyncio.run(mcp_server.mcp.list_tools())
    for tool in tools:
        assert tool.description and tool.description.strip()


def test_the_module_imports_no_device_reaching_module_statically():
    closure = _import_closure("mcp_server")
    assert {"query", "store", "engine", "suppressions", "platforms"} <= closure
    for name in DEVICE_REACHING_MODULES:
        assert name not in closure
        assert (PACKAGE_ROOT / ("%s.py" % name)).is_file()
    reached = frozenset().union(*(_core_imports(name) for name in closure))
    for name in CORE_DEVICE_REACHING_MODULES:
        assert name not in reached
    assert _core_imports("collect") & {"ssh", "hostkey"}


def test_importing_the_server_loads_no_device_reaching_module():
    result = subprocess.run(
        [sys.executable, "-B", "-c", IMPORT_PROBE, str(COMPONENT_ROOT / "src")],
        capture_output=True,
        text=True,
        check=True,
    )
    loaded = json.loads(result.stdout)
    assert "netops_auditor.mcp_server" in loaded
    assert "netops_auditor.query" in loaded
    assert "netops_auditor.store" in loaded
    for name in DEVICE_REACHING_MODULES:
        assert ("netops_auditor.%s" % name) not in loaded
    for name in CORE_DEVICE_REACHING_MODULES:
        assert ("netops_core.%s" % name) not in loaded


def test_the_server_opens_the_store_read_only(configured, monkeypatch):
    seen = {}
    real_connect = sqlite3.connect

    def spy(target, *args, **keywords):
        seen["target"] = target
        seen["uri"] = keywords.get("uri")
        return real_connect(target, *args, **keywords)

    monkeypatch.setattr(mcp_server.sqlite3, "connect", spy)
    mcp_server.open_store().close()
    assert seen["uri"] is True
    assert seen["target"].startswith("file:")
    assert seen["target"].endswith("?mode=ro")


def test_a_write_over_the_server_connection_raises(configured):
    with mcp_server.open_store() as store:
        assert store._connection.execute("SELECT count(*) FROM runs").fetchone()[0] == 3
        with pytest.raises(sqlite3.OperationalError):
            store._connection.execute(
                "INSERT INTO runs (tenant, device, started_at, snapshot_sha256, snapshot_source,"
                " rules_version) VALUES (?, ?, ?, ?, ?, ?)",
                (TENANT, DEVICE, "2026-09-12T10:00:00Z", "x", "y", "z"),
            )
        with pytest.raises(sqlite3.OperationalError):
            store._connection.execute("DELETE FROM findings")
        with pytest.raises(sqlite3.OperationalError):
            store._connection.execute("UPDATE findings SET severity = 'info'")
        with pytest.raises(sqlite3.OperationalError):
            store._connection.execute("CREATE TABLE smuggled (id INTEGER PRIMARY KEY)")
    with Store(configured.path) as store:
        assert len(store.runs_for_device(TENANT, DEVICE)) == 2
        assert len(store.findings_for_run(TENANT, configured.second_run)) == 2


def test_store_write_methods_fail_over_the_server_connection(configured):
    with mcp_server.open_store() as store:
        with pytest.raises(sqlite3.OperationalError):
            store.record_run(
                TENANT, DEVICE, "sha-smuggled", "history/smuggled.conf", RULES_VERSION,
                (_finding("L1-009", "firewall policy/3"),),
            )
        with pytest.raises(sqlite3.OperationalError):
            store.accept_baseline(TENANT, DEVICE, configured.second_run, "someone", "note")
        with pytest.raises(sqlite3.OperationalError):
            store.forget_baseline(TENANT, DEVICE, configured.suppressed_fingerprint)
    with Store(configured.path) as store:
        assert len(store.runs_for_device(TENANT, DEVICE)) == 2
        assert len(store.baseline_entries(TENANT, DEVICE)) == 2


def test_audit_status_reads_the_tenant_and_takes_its_parameters(configured):
    status = mcp_server.audit_status()
    assert status["tenant"] == TENANT
    assert tuple(item["device"] for item in status["devices"]) == (DEVICE, OTHER_DEVICE)
    assert status["stale_after_hours"] == query.DEFAULT_STALE_AFTER_HOURS
    assert status["totals"]["devices"] == 2
    one = mcp_server.audit_status(device=DEVICE)
    assert tuple(item["device"] for item in one["devices"]) == (DEVICE,)
    assert one["devices"][0]["run_id"] == configured.second_run
    assert one["devices"][0]["state"] == query.STATUS_FRESH
    assert one["devices"][0]["findings_total"] == 2
    stale = mcp_server.audit_status(device=DEVICE, stale_after_hours=1.0)
    assert stale["stale_after_hours"] == 1.0
    assert stale["devices"][0]["state"] == query.STATUS_STALE
    unknown = mcp_server.audit_status(device="fw-z.example.invalid")
    assert unknown["never_audited"] == ("fw-z.example.invalid",)


@pytest.mark.parametrize("hours", [True, "6"])
def test_invalid_hours_cannot_be_coerced_by_mcp(configured, hours):
    with pytest.raises(ValidationError, match="stale_after_hours"):
        asyncio.run(mcp_server.mcp.call_tool("audit_status", {"stale_after_hours": hours}))


def test_valid_hours_accept_whole_numbers_over_mcp(configured):
    status = asyncio.run(mcp_server.mcp.call_tool("audit_status", {"stale_after_hours": 6}))
    assert status.structured_content["stale_after_hours"] == 6.0


@pytest.mark.parametrize("hours", [float("inf"), float("nan"), -1, True, "6", pytest.param(10**5000, id="overflow")])
def test_invalid_hours_do_not_open_the_store(configured, monkeypatch, hours):
    monkeypatch.setattr(mcp_server, "open_store", lambda: pytest.fail("unexpected store access"))
    with pytest.raises(ToolError, match="stale_after_hours"):
        mcp_server.audit_status(stale_after_hours=hours)


@pytest.mark.parametrize("case,expected", [
    ("active", STATE_SUPPRESSED), ("expired", STATE_NEW), ("foreign", STATE_NEW), ("none", STATE_NEW),
])
def test_three_views_share_the_suppression_file_and_expiry(suppressed, monkeypatch, case, expected):
    audited = suppressed.audited
    expires = datetime(2099, 1, 1, tzinfo=timezone.utc)
    now = expires if case == "expired" else expires - timedelta(seconds=1)
    monkeypatch.setattr(mcp_server, "_now", lambda: now)
    if case == "none":
        mcp_server.configure(_environment(audited))
    elif case == "foreign":
        document = json.loads(suppressed.path.read_text(encoding="utf-8"))
        entry = document["suppressions"][0]
        entry["device"] = OTHER_DEVICE
        entry["fingerprint"] = fingerprint_of("L1-003", 1, TENANT, OTHER_DEVICE, "system dns")
        suppressed.path.write_text(json.dumps(document), encoding="utf-8")
    finding = _finding("L1-003", "system dns", severity="low")
    with Store(audited.path) as store:
        latest = store.record_run(
            TENANT, DEVICE, "sha-third", "history/third.conf", RULES_VERSION,
            (finding, replace(finding, line=13)), started_at=_moment(now, 1),
        )

    def call(tool, **filters):
        response = asyncio.run(mcp_server.mcp.call_tool(tool, {"device": DEVICE, **filters}))
        assert response.structured_content["suppressions_configured"] is (case != "none")
        return response.structured_content

    status = call("audit_status")["devices"][0]
    listing = call("list_findings")
    summary = call("findings_summary", state=expected)
    assert status["run_id"] == listing["run_id"] == latest
    assert status["findings_total"] == len(listing["findings"]) == summary["total_matching"] == 2
    assert [row["line"] for row in listing["findings"]] == [12, 13]
    assert listing["counts"][expected] == 2
    assert listing["counts"][STATE_GONE] == 1
    assert summary["counts_before_filter"]["state"] == {**listing["counts"], "not-evaluated": 0}
    assert summary["counts_after_filter"]["state"][STATE_GONE] == 0
    assert status["state_counts"] == listing["counts"]


def test_audit_status_returns_what_query_returns(configured):
    with Store(configured.path) as store:
        expected = query.audit_status(
            store, TENANT, device=DEVICE, now=datetime.now(timezone.utc), suppressions_configured=False,
        )
    actual = mcp_server.audit_status(device=DEVICE)
    assert set(actual) == set(expected) == set(query.STATUS_KEYS) | {"suppressions_configured"}
    assert actual["suppressions_configured"] is False
    assert set(actual["devices"][0]) == set(query.DEVICE_STATUS_KEYS)
    for name in ("tenant", "stale_after_hours", "never_audited", "totals"):
        assert actual[name] == expected[name]
    for name in query.DEVICE_STATUS_KEYS:
        if name != "age_hours":
            assert actual["devices"][0][name] == expected["devices"][0][name]


def test_rule_tools_read_the_configured_catalog(configured):
    rules = load_catalog(PLATFORM)
    listed = mcp_server.list_rules()
    assert listed == query.list_rules(rules)
    assert len(listed) == len(rules)
    assert set(listed[0]) == set(query.RULE_KEYS)
    rule_id = listed[0]["id"]
    detail = mcp_server.rule_detail(rule_id)
    assert detail == query.rule_detail(rules, rule_id)
    assert set(detail) == set(query.RULE_DETAIL_KEYS)
    with pytest.raises(ToolError, match="the catalog holds no rule"):
        mcp_server.rule_detail("no.such.rule")


def test_list_findings_returns_what_query_returns(configured):
    with Store(configured.path) as store:
        expected = query.list_findings(
            store, TENANT, DEVICE, suppressions=(), now=datetime.now(timezone.utc),
            suppressions_configured=False,
        )
    with mcp_server.disclosure_scope({"disclosure": "standard"}):
        assert mcp_server.list_findings(DEVICE) == expected
    assert set(expected) == set(query.LISTING_KEYS) | {"suppressions_configured"}
    assert expected["suppressions_configured"] is False


def test_list_findings_passes_every_filter(configured):
    listing = mcp_server.list_findings(DEVICE)
    assert listing["run_id"] == configured.second_run
    assert listing["run_state"] == query.RUN_PRESENT
    assert listing["counts"][STATE_NEW] == 1
    assert listing["counts"][STATE_OPEN_KNOWN] == 1
    assert listing["counts"][STATE_GONE] == 1
    assert listing["groups"] == ()
    high = mcp_server.list_findings(DEVICE, severity="high")
    assert {item["severity"] for item in high["findings"]} == {"high"}
    assert high["total"] == 1
    new_only = mcp_server.list_findings(DEVICE, state=STATE_NEW)
    assert {item["state"] for item in new_only["findings"]} == {STATE_NEW}
    assert tuple(item["rule_id"] for item in new_only["findings"]) == ("L1-003",)
    gone_only = mcp_server.list_findings(DEVICE, state=STATE_GONE)
    assert tuple(item["rule_id"] for item in gone_only["gone"]) == ("L1-002",)
    grouped = mcp_server.list_findings(DEVICE, group_by="object")
    assert tuple(group["object_key"] for group in grouped["groups"])
    assert set(grouped["groups"][0]) == set(query.GROUP_KEYS)
    future = mcp_server.list_findings(DEVICE, since="2099-01-01T00:00:00Z")
    assert future["run_state"] == query.RUN_BEFORE_SINCE
    assert future["findings"] == ()
    other = mcp_server.list_findings(OTHER_DEVICE)
    assert other["device"] == OTHER_DEVICE
    assert other["run_id"] == configured.other_run
    with pytest.raises(ToolError, match="severity must be one of"):
        mcp_server.list_findings(DEVICE, severity="critical")


def test_list_findings_reads_the_configured_suppressions(suppressed):
    listing = mcp_server.list_findings(DEVICE)
    states = {item["rule_id"]: item["state"] for item in listing["findings"]}
    assert states["L1-003"] == STATE_SUPPRESSED
    assert states["L1-001"] == STATE_OPEN_KNOWN
    assert listing["counts"][STATE_SUPPRESSED] == 1
    assert listing["counts"][STATE_NEW] == 0
    assert listing["suppressions_configured"] is True
    assert mcp_server.audit_status()["suppressions_configured"] is True


def test_findings_summary_returns_what_query_returns(configured):
    with Store(configured.path) as store:
        expected = query.findings_summary(
            store, TENANT, load_catalog(PLATFORM), suppressions=(), now=datetime.now(timezone.utc),
        )
    actual = mcp_server.findings_summary()
    assert actual == expected
    assert set(actual) == set(query.SUMMARY_KEYS)
    assert actual["suppressions_configured"] is False
    for item in actual["items"]:
        assert set(item) == set(query.SUMMARY_ITEM_KEYS)
        assert "evidence" not in item


def test_findings_summary_spans_the_devices_and_matches_list_findings(configured):
    for filters in ({}, {"severity": "high"}, {"state": STATE_NEW}, {"state": STATE_GONE}):
        summary = mcp_server.findings_summary(**filters)
        listings = [mcp_server.list_findings(name, **filters) for name in (DEVICE, OTHER_DEVICE)]
        assert summary["total_matching"] == sum(item["total"] for item in listings), filters
    summary = mcp_server.findings_summary()
    assert {item["device"] for item in summary["items"]} == {DEVICE, OTHER_DEVICE}
    assert summary["total_matching"] == 4
    one = mcp_server.findings_summary(device=OTHER_DEVICE)
    assert {item["device"] for item in one["items"]} == {OTHER_DEVICE}
    cut = mcp_server.findings_summary(limit=1)
    assert (cut["returned"], cut["total_matching"], cut["truncated"]) == (1, 4, True)
    narrowed = mcp_server.findings_summary(state=STATE_NEW)
    assert narrowed["counts_before_filter"]["state"][STATE_NEW] == 2
    assert narrowed["counts_before_filter"]["state"][STATE_OPEN_KNOWN] == 1
    assert narrowed["counts_after_filter"]["state"][STATE_OPEN_KNOWN] == 0
    known_rule = load_catalog(PLATFORM)[0].id
    assert mcp_server.findings_summary(rule_id=known_rule)["total_matching"] == 0


def test_findings_summary_refuses_invalid_arguments(configured):
    with pytest.raises(ToolError, match="the catalog holds no rule"):
        mcp_server.findings_summary(rule_id="L1-001")
    with pytest.raises(ToolError, match="limit must be"):
        mcp_server.findings_summary(limit=0)
    with pytest.raises(ToolError, match="limit must be"):
        mcp_server.findings_summary(limit=201)
    with pytest.raises(ToolError, match="severity must be one of"):
        mcp_server.findings_summary(severity="critical")
    with pytest.raises(ToolError, match="state must be one of"):
        mcp_server.findings_summary(state="open")


def test_findings_summary_reads_the_configured_suppressions(suppressed):
    summary = mcp_server.findings_summary(device=DEVICE)
    states = {item["rule_id"]: item["state"] for item in summary["items"]}
    assert states["L1-003"] == STATE_SUPPRESSED
    assert summary["counts_before_filter"]["state"][STATE_SUPPRESSED] == 1
    assert summary["suppressions_configured"] is True


def test_finding_detail_passes_the_fingerprint_and_returns_what_query_returns(configured):
    listing = mcp_server.list_findings(DEVICE)
    entry = next(item for item in listing["findings"] if item["rule_id"] == "L1-001")
    with Store(configured.path) as store:
        expected = query.finding_detail(
            store, TENANT, DEVICE, entry["fingerprint"], suppressions=(),
            now=datetime.now(timezone.utc),
        )
    with mcp_server.disclosure_scope({"disclosure": "standard"}):
        detail = mcp_server.finding_detail(DEVICE, entry["fingerprint"])
    assert detail == expected
    assert set(detail) == set(query.DETAIL_KEYS)
    assert detail["tenant"] == TENANT
    assert detail["device"] == DEVICE
    assert detail["run_id"] == configured.second_run
    assert detail["baseline"]["accepted_by"] == "operator"
    assert detail["suppression"] is None
    assert mcp_server.finding_detail(DEVICE, "0" * 64) is None


def test_finding_detail_reports_the_suppression(suppressed):
    detail = mcp_server.finding_detail(DEVICE, suppressed.audited.suppressed_fingerprint)
    assert detail["state"] == STATE_SUPPRESSED
    assert set(detail["suppression"]) == set(query.SUPPRESSION_KEYS)
    assert detail["suppression"]["author"] == "operator"
    assert detail["suppression"]["active"] is True


def test_compare_passes_both_runs_and_returns_what_query_returns(configured):
    with Store(configured.path) as store:
        expected = query.compare(store, TENANT, DEVICE, configured.first_run, configured.second_run)
    with mcp_server.disclosure_scope({"disclosure": "standard"}):
        result = mcp_server.compare(DEVICE, configured.first_run, configured.second_run)
    assert result == expected
    assert set(result) == set(query.COMPARE_KEYS)
    assert result["counts"] == {"added": 1, "removed": 1, "kept": 1}
    assert tuple(item["rule_id"] for item in result["added"]) == ("L1-003",)
    assert tuple(item["rule_id"] for item in result["removed"]) == ("L1-002",)
    swapped = mcp_server.compare(DEVICE, configured.second_run, configured.first_run)
    assert tuple(item["rule_id"] for item in swapped["added"]) == ("L1-002",)
    assert tuple(item["rule_id"] for item in swapped["removed"]) == ("L1-003",)
    with pytest.raises(ToolError, match="does not belong to tenant"):
        mcp_server.compare(DEVICE, configured.first_run, configured.other_run)


def test_tools_answer_over_the_mcp_surface(configured):
    listed = asyncio.run(mcp_server.mcp.call_tool("list_rules", {}))
    assert len(listed.structured_content["result"]) == len(mcp_server.list_rules())
    findings = asyncio.run(mcp_server.mcp.call_tool("list_findings", {"device": DEVICE}))
    assert findings.structured_content["device"] == DEVICE
    assert findings.structured_content["run_id"] == configured.second_run
    status = asyncio.run(mcp_server.mcp.call_tool("audit_status", {"device": DEVICE}))
    assert status.structured_content["tenant"] == TENANT


def test_configure_names_every_missing_variable():
    with pytest.raises(mcp_server.ConfigurationError) as error:
        mcp_server.configure({})
    message = str(error.value)
    for name in mcp_server.REQUIRED_VARIABLES:
        assert name in message
    assert mcp_server._CONFIGURATION is None


def test_configure_names_the_one_missing_variable(audited):
    values = _environment(audited)
    del values[mcp_server.TENANT_VARIABLE]
    with pytest.raises(mcp_server.ConfigurationError) as error:
        mcp_server.configure(values)
    assert "missing: %s" % mcp_server.TENANT_VARIABLE in str(error.value)


def test_configure_rejects_a_store_that_is_not_a_file(tmp_path, audited):
    values = _environment(audited)
    values[mcp_server.STORE_VARIABLE] = str(tmp_path / "absent.db")
    with pytest.raises(mcp_server.ConfigurationError) as error:
        mcp_server.configure(values)
    assert "absent.db" in str(error.value)


def test_configure_rejects_an_unknown_platform(audited):
    values = _environment(audited)
    values[mcp_server.CATALOG_VARIABLE] = "junos"
    with pytest.raises(mcp_server.ConfigurationError) as error:
        mcp_server.configure(values)
    message = str(error.value)
    assert "unavailable platform" in message
    assert "junos" not in message.split("for:")[0]
    assert PLATFORM in message


def test_configure_loads_only_the_selected_catalog(audited, tmp_path, monkeypatch):
    from netops_auditor import engine

    (tmp_path / f"{PLATFORM}.json").write_bytes(engine.catalog_path(PLATFORM).read_bytes())
    (tmp_path / "arista-eos.json").write_text("{")
    substitute(monkeypatch, tmp_path)
    loaded = []

    def load(platform):
        loaded.append(platform)
        return engine.load_catalog(platform)

    monkeypatch.setattr(mcp_server, "load_catalog", load)
    values = _environment(audited)
    mcp_server.configure(values)
    assert loaded == [PLATFORM]
    values[mcp_server.CATALOG_VARIABLE] = "arista-eos"
    with pytest.raises(mcp_server.ConfigurationError, match="catalog arista-eos: catalog is not readable JSON"):
        mcp_server.configure(values)


def test_configure_reports_why_a_catalog_cannot_be_read_without_its_path(audited, tmp_path, monkeypatch):
    from netops_auditor import engine

    # A real OSError of the platform's catalog file: here the name holds a directory.
    (tmp_path / f"{PLATFORM}.json").mkdir()
    substitute(monkeypatch, tmp_path)
    with pytest.raises(mcp_server.ConfigurationError) as error:
        mcp_server.configure(_environment(audited))
    assert str(error.value) == "cannot read catalog %s: Is a directory" % PLATFORM
    assert str(tmp_path) not in str(error.value)


def test_configure_rejects_an_unreadable_suppression_file(audited, tmp_path):
    broken = tmp_path / "broken.json"
    broken.write_text("{}", encoding="utf-8")
    with pytest.raises(mcp_server.ConfigurationError) as error:
        mcp_server.configure(_environment(audited, broken))
    assert mcp_server.SUPPRESSIONS_VARIABLE in str(error.value)


def test_configure_rejects_a_suppression_file_bound_to_another_tenant(audited, tmp_path):
    bound = tmp_path / "suppressions.json"
    bound.write_text(
        json.dumps({"version": SUPPRESSION_FILE_VERSION, "tenant": "tenant-b", "suppressions": []}),
        encoding="utf-8",
    )
    with pytest.raises(mcp_server.ConfigurationError) as error:
        mcp_server.configure(_environment(audited, bound))
    message = str(error.value)
    assert TENANT in message
    assert "tenant-b" in message


def test_configure_rejects_a_suppression_file_without_a_tenant(audited, tmp_path):
    unbound = tmp_path / "suppressions.json"
    unbound.write_text(
        json.dumps({"version": SUPPRESSION_FILE_VERSION, "suppressions": []}), encoding="utf-8"
    )
    with pytest.raises(mcp_server.ConfigurationError) as error:
        mcp_server.configure(_environment(audited, unbound))
    assert "missing document fields: tenant" in str(error.value)
    assert "migrat" not in str(error.value)


def test_configure_rejects_a_version_1_suppression_file(audited, tmp_path):
    old = tmp_path / "suppressions.json"
    old.write_text(json.dumps({"version": 1, "suppressions": []}), encoding="utf-8")
    with pytest.raises(mcp_server.ConfigurationError) as error:
        mcp_server.configure(_environment(audited, old))
    assert "unknown suppression file version 1" in str(error.value)
    assert "migrat" not in str(error.value)


@pytest.mark.parametrize("version,reason", [
    (0, "without a schema version"),
    (1, "schema version 1 instead of %d" % SCHEMA_VERSION),
    (SCHEMA_VERSION + 1, "schema version %d instead of %d" % (SCHEMA_VERSION + 1, SCHEMA_VERSION)),
], ids=["unlabeled", "old", "unknown"])
def test_configure_rejects_an_unsupported_store_without_changing_it(audited, version, reason):
    connection = sqlite3.connect(str(audited.path), isolation_level=None)
    connection.execute("PRAGMA user_version = %d" % version)
    connection.close()
    before = audited.path.read_bytes()
    with pytest.raises(mcp_server.ConfigurationError) as error:
        mcp_server.configure(_environment(audited))
    assert reason in str(error.value)
    assert "not supported" in str(error.value)
    assert "migrat" not in str(error.value)
    assert audited.path.read_bytes() == before


def test_configure_accepts_a_suppression_file_bound_to_its_own_tenant(audited, tmp_path):
    bound = tmp_path / "suppressions.json"
    bound.write_text(
        json.dumps({"version": SUPPRESSION_FILE_VERSION, "tenant": TENANT, "suppressions": []}),
        encoding="utf-8",
    )
    mcp_server.configure(_environment(audited, bound))
    assert mcp_server.suppressions() == ()


def test_configure_accepts_the_full_environment(suppressed):
    current = mcp_server.configuration()
    assert current.tenant == TENANT
    assert current.platform == PLATFORM
    assert current.store_path == suppressed.audited.path
    assert current.suppressions_path == suppressed.path
    assert len(current.rules) == len(load_catalog(PLATFORM))
    assert len(mcp_server.suppressions()) == 1


def test_tools_refuse_to_answer_before_configuration():
    calls = (
        lambda: mcp_server.audit_status(),
        lambda: mcp_server.list_rules(),
        lambda: mcp_server.rule_detail("fortios.ref.dangling"),
        lambda: mcp_server.list_findings(DEVICE),
        lambda: mcp_server.finding_detail(DEVICE, "0" * 64),
        lambda: mcp_server.compare(DEVICE, 1, 2),
    )
    for call in calls:
        with pytest.raises(mcp_server.ConfigurationError) as error:
            call()
        assert mcp_server.STORE_VARIABLE in str(error.value)


def test_main_reports_the_missing_configuration_and_does_not_serve(monkeypatch, capsys):
    served = []
    monkeypatch.setattr(mcp_server.mcp, "run", lambda *args, **keywords: served.append(True))
    for name in mcp_server.REQUIRED_VARIABLES + (mcp_server.SUPPRESSIONS_VARIABLE,):
        monkeypatch.delenv(name, raising=False)
    assert mcp_server.main() == mcp_server.EXIT_ERROR
    assert served == []
    message = capsys.readouterr().err
    for name in mcp_server.REQUIRED_VARIABLES:
        assert name in message


def test_main_configures_before_it_serves(audited, monkeypatch):
    served = []
    monkeypatch.setattr(mcp_server.mcp, "run", lambda *args, **keywords: served.append(True))
    for name, value in _environment(audited).items():
        monkeypatch.setenv(name, value)
    monkeypatch.delenv(mcp_server.SUPPRESSIONS_VARIABLE, raising=False)
    assert mcp_server.main() == mcp_server.EXIT_OK
    assert served == [True]
    assert mcp_server.configuration().store_path == audited.path


def test_the_server_offers_a_catalog_for_both_platforms():
    from netops_auditor import engine
    assert mcp_server.available_platforms() == tuple(sorted(engine.rule_engine().catalogs))


def test_configure_accepts_the_exos_catalog(audited):
    values = _environment(audited)
    values[mcp_server.CATALOG_VARIABLE] = "exos"
    mcp_server.configure(values)
    current = mcp_server.configuration()
    assert current.platform == "exos"
    assert current.rules == load_catalog("exos")


def test_schema_report_without_operator_manifest_is_refused(configured, monkeypatch):
    monkeypatch.delenv("NETOPS_AUDITOR_SCHEMA_REPORTS", raising=False)
    with pytest.raises(ToolError, match="no operator schema report manifest"):
        mcp_server.schema_report(DEVICE)


def test_schema_report_binds_configured_tenant_and_explicit_page(configured, monkeypatch, tmp_path):
    from test_schema_reports import fixture, save_report

    manifest, path, report = fixture(tmp_path, tenant=TENANT)
    field = {"status": "evaluated", "checked_values": 1}
    report["reference_coverage"]["fields"] = {f"field-{i:02}": field for i in range(31)}
    save_report(manifest, path, report)
    monkeypatch.setenv("NETOPS_AUDITOR_SCHEMA_REPORTS", str(manifest))
    result = mcp_server.schema_report("device-a", "reference", 20, 10)
    assert result["untrusted_configuration_data"]
    assert (result["tenant"], result["device"], result["view"]) == (TENANT, "device-a", "reference")
    assert result["offset"] == 20 and result["next_offset"] == 30
    assert [item["field"] for item in result["items"]] == [f"field-{i}" for i in range(20, 30)]
    with pytest.raises(ToolError, match="cannot be verified"):
        mcp_server.schema_report(DEVICE)


def test_import_probe_preserves_a_clean_archive(tmp_path, monkeypatch):
    import shutil
    copied = tmp_path / "src" / "netops_auditor"
    shutil.copytree(PACKAGE_ROOT, copied, ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))
    monkeypatch.setattr(sys.modules[__name__], "COMPONENT_ROOT", tmp_path)
    monkeypatch.delenv("PYTHONDONTWRITEBYTECODE", raising=False)
    test_importing_the_server_loads_no_device_reaching_module()
    assert not list(copied.rglob("*.pyc"))
    assert not list(copied.rglob("__pycache__"))
