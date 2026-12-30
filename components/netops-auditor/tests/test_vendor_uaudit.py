"""Auditor contracts at the boundary between the role and its plugin layers."""
import json
import subprocess
import sys

import pytest

from netops_auditor import cli, management, plugin_host, scoped_fortios
from test_scoped_fortios import TEXT, library


@pytest.mark.parametrize("module, missing", [
    ("netops_core.plugins.ft.audit.fortiadc_audit", True),
    ("netops_core.plugins.ft.audit", True),
    ("another.dependency", False),
    ("netops_core.plugins.ft.audit.checks_fortios", False),
])
def test_startup_preserves_unrelated_import_errors(module, missing):
    child = """
import sys
from netops_auditor import plugin_host
error = ImportError("cannot import name 'fortiadc_audit'", name=sys.argv[1])
def fail():
    raise error
plugin_host.native_registry = fail
try:
    from netops_auditor import cli
except ImportError as raised:
    assert raised is error
    sys.exit(17)
sys.exit(cli.main([]))
"""
    result = subprocess.run([sys.executable, "-B", "-c", child, module], capture_output=True, text=True)
    assert result.stdout == ""
    assert result.stderr == ("error: platform fortiadc needs its audit module, which is not installed\n"
                             if missing else "")
    assert result.returncode == (2 if missing else 17)


def test_required_rules_are_scoped_in_catalog_order(tmp_path, capsys, monkeypatch):
    keys = ('["root","fortios.management.address-policy"]', '["other","fortios.management.address-unused"]',
            '[null,"fortios.ref.dangling"]', '["other","fortios.management.address-policy"]')
    states = dict.fromkeys(keys, ("not-evaluated", "missing"))
    monkeypatch.setattr(scoped_fortios, "run", lambda *args: ((), states))
    monkeypatch.setattr(management, "load_policy", lambda *args: {"required_rules": ["address-policy"]})
    lib = library()
    source = tmp_path / "schema.json"
    source.write_text(json.dumps(lib._document))
    snapshot = tmp_path / "snapshot.conf"
    snapshot.write_text(TEXT)
    code = cli.main(["schema-check", "--library", str(source), "--hardware", lib.identity[0],
                     "--os-version", lib.identity[1], "--build", lib.identity[2], "--config", str(snapshot),
                     "--tenant", "tenant", "--device", "device", "--full-snapshot", "--catalog-vdoms",
                     "--policy", "example.json"])
    out, err = capsys.readouterr()
    assert code == cli.EXIT_INCOMPLETE and not err
    coverage = json.loads(out)["catalog_coverage"]
    assert tuple(coverage) == keys
    assert [row["required"] for row in coverage.values()] == [True, False, True, True]
    assert all(list(row.items())[:2] == [("status", "not-evaluated"), ("reason", "missing")]
               for row in coverage.values())


def test_registry_views_and_scoped_run_agree():
    lib = library()
    tree = cli.l1_fortios.parse(TEXT)
    views, unknown = plugin_host.plugin_call("scoped_fortios.views", "fortios", dict(library=lib, tree=tree))
    assert tuple(views) == (None, "root", "VD1")
    assert unknown == {"root": False, "VD1": False}
    assert tuple(views["root"].section("system interface").entries) == ("root-port",)
    hits, states = scoped_fortios.run(lib, tree, "tenant", "device")
    assert states['["root","fortios.ref.dangling"]'] == ("evaluated", "")
    assert any(hit.rule_id == "fortios.ref.dangling" for hit in hits)
    mixed = TEXT.replace(" edit root\n", " edit root\n  config system global\n  end\n", 1)
    with pytest.raises(cli.CheckError, match="collides"):
        scoped_fortios.run(lib, cli.l1_fortios.parse(mixed), "tenant", "device")


@pytest.mark.parametrize("value", ["unlisted-value", 7, None])
def test_reference_keys_use_the_projected_value_only(value):
    from netops_auditor import disclosure
    from netops_core.disclosure_strict import markers

    prefix = "firewall policy/7/unlisted/"
    raw = "unlisted-value"
    evidence = {"attribute": "unlisted", "policy": "7"}
    if value is not None:
        evidence["value"] = value
    finding = dict(rule_id="fortios.ref.dangling", section="firewall policy",
                   object_key=json.dumps(["root", prefix + raw]), evidence=evidence)
    schema = dict(finding, rule_id="fortios.schema.reference", object_key=json.dumps(["root", 1, 2, 3, raw]),
                  evidence={k: v for k, v in evidence.items() if k != "policy"})
    report = {"view": "findings", "items": [finding, schema]}
    with disclosure.disclosure_scope({"disclosure": "standard"}):
        assert disclosure.project_schema_report(report) is report
    with disclosure.disclosure_scope({"disclosure": "strict"}):
        coverages = []
        entry = disclosure.compare_entry(finding, {"object_key": finding["object_key"]}, coverages)
        projected = disclosure.project_schema_report(report)
    text = isinstance(value, str)
    marker = markers.FORTI_UNCLASSIFIED if text else markers.OPAQUE_LINE
    assert coverages == ["allowlist" if text else "unclassified"]
    assert entry["object_key"] == (json.dumps(["root", prefix + marker], separators=(",", ":"))
                                   if text else markers.OPAQUE_LINE)
    assert projected["strict_coverage"] == ("allowlist" if text else "facts")
    dangling, reference = projected["items"]
    assert json.loads(dangling["object_key"]) == ["root", prefix + marker]
    assert json.loads(reference["object_key"]) == ["root", 1, 2, 3, marker]
    assert raw not in json.dumps(projected)
    assert raw in finding["object_key"]


@pytest.mark.parametrize("platform, legacy", [
    ("exos", True), ("fabric-engine", False), ("linux", False), ("ruckus", False),
    ("fortios", True), ("fortiadc", True), ("fortiswitch", False),
])
def test_catalog_format_order_digest_and_corruption(tmp_path, monkeypatch, platform, legacy):
    import hashlib
    from netops_auditor import engine
    from support.rule_engine import substitute

    original = json.loads(engine.catalog_path(platform).read_bytes())["rules"][0]
    substitute(monkeypatch, tmp_path)
    assert (platform in engine.LEGACY_CATALOGS) is legacy
    path = engine.catalog_path(platform)
    current = dict(original, id=platform + ".mgmt.sample")
    old = dict(original, id=platform + ".historical.sample")
    rows = [current, old]
    path.write_text(json.dumps({"rules": rows}))
    if not legacy:
        with pytest.raises(engine.CatalogError, match="invalid rule ID"):
            engine.load_catalog_digest(platform)
        rows.pop()
        path.write_text(json.dumps({"rules": rows}))
    rules, digest = engine.load_catalog_digest(platform)
    assert [rule.id for rule in rules] == [row["id"] for row in rows]
    assert digest == hashlib.sha256(path.read_bytes()).hexdigest()
    path.write_text("{")
    with pytest.raises(engine.CatalogError, match="catalog is not readable JSON"):
        engine.load_catalog_digest(platform)


def test_native_catalog_keeps_its_own_format_and_metadata():
    from netops_auditor import engine, platforms

    catalogs = engine.rule_engine().catalogs
    assert tuple(catalogs) == tuple(platforms.PLATFORMS)
    for name in ("fortios", "fortiadc", "fortiswitch"):
        native = plugin_host.capability("rule_engine", name)
        assert catalogs[name] is native.catalogs[name]


@pytest.mark.parametrize("platform, catalog", [
    ("fortiadc", "fortiadc"), ("fabric_engine", "fabric-engine"), ("ruckus_unleashed", "ruckus"),
    ("ruckus_zoneflex", "ruckus"), ("fortios", None), ("exos", None), ("linux", None),
])
def test_interactive_targets_need_an_enrolled_key(tmp_path, platform, catalog):
    from netops_auditor import inventory
    from test_inventory import ssh_item, write

    path = write(tmp_path, [ssh_item(platform=platform)])
    if catalog is None:
        device, = inventory.load(path)
        assert inventory.section(device).channel == "ssh"
    else:
        with pytest.raises(inventory.InventoryError) as caught:
            inventory.load(path)
        assert caught.value.diagnostic_index == 0
        assert caught.value.diagnostic == ("inventory.devices[].host_key", "pin-required")
        assert str(caught.value).endswith("platform %s over channel ssh" % catalog)


def test_switch_inherits_only_the_selected_controllers_target(tmp_path):
    from netops_auditor import inventory
    from test_1028_zverejneni import SERIALS, _device, _switch
    from test_inventory import write

    other = _device("other", "fortios")
    selected = _device("fgt", "fortios", address="192.0.2.2", port=2222)
    devices = inventory.load(write(tmp_path, [other, selected, _switch("access", SERIALS[0])]))
    target, section = inventory.resolved(devices, devices[-1])
    assert (target.name, target.address, target.port) == ("access", "192.0.2.2", 2222)
    assert (target.host_key_fingerprint, target.host_key) == (devices[1].host_key_fingerprint, devices[1].host_key)
    assert section.fortilink.controller == "fgt"


@pytest.mark.parametrize("marker, stored, expected", [
    ("fortios.scope.vdom-unsupported", False, ("unsupported", "fortios.scope.vdom-unsupported")),
    ("fortios.snapshot.incomplete", False, ("not-evaluated", "snapshot-incomplete")),
    ("exos.snapshot.incomplete", False, ("not-evaluated", "snapshot-incomplete")),
    ("fortios.scope.vdom-unsupported", True, ("not-evaluated", "stored reason")),
])
def test_stored_rule_status_precedes_the_marker_in_listing_and_detail(tmp_path, marker, stored, expected):
    from netops_auditor import query
    from netops_auditor.store import Store
    from test_query import DEVICE, NOW, RULES_VERSION, RUN_TWO_AT, SNAPSHOT, TENANT, make_finding

    finding = make_finding()
    gate = make_finding(rule_id=marker, object_key="scope")
    statuses = {finding.rule_id: {"status": expected[0], "reason": expected[1], "required": True}} if stored else None
    with Store(tmp_path / "history.sqlite") as store:
        store.record_run(TENANT, DEVICE, SNAPSHOT, "file", RULES_VERSION, [finding, gate],
                         started_at=RUN_TWO_AT, rule_status=statuses)
        listing = query.list_findings(store, TENANT, DEVICE, now=NOW)
        detail = query.finding_detail(store, TENANT, DEVICE, finding.fingerprint(), now=NOW)
    rows = {item["rule_id"]: item["rule_status"] for item in listing["findings"]}
    assert rows[marker] == {"status": "evaluated", "reason": ""}
    assert rows[finding.rule_id] == detail["rule_status"] == {"status": expected[0], "reason": expected[1]}
