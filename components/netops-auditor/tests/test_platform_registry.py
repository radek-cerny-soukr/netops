import json
from pathlib import Path

import pytest

from support.rule_engine import substitute

from netops_auditor import cli, engine, platforms, l1_cli


def test_registry_reserves_platforms_and_inventory_aliases():
    assert set(platforms.PLATFORMS) == {
        "arista-eos", "cisco-ios", "cisco-nxos", "exos", "fabric-engine", "fortiadc", "fortios", "fortiswitch",
        "juniper-junos", "linux", "ruckus",
    }
    assert platforms.catalog_key("cisco_ios") == platforms.catalog_key("cisco_xe") == "cisco-ios"
    assert platforms.catalog_key("juniper_junos_els") == "juniper-junos"
    assert platforms.catalog_key("ruckus_unleashed") == "ruckus"
    expected = tuple(key for key in platforms.PLATFORMS if engine.catalog_path(key).is_file())
    assert engine.available_platforms() == expected


def test_missing_optional_and_empty_catalog_fail_closed(tmp_path, monkeypatch):
    substitute(monkeypatch, tmp_path)
    with pytest.raises(engine.CatalogError, match="catalog is missing"):
        engine.load_catalog("cisco-ios")
    with pytest.raises(engine.CatalogError, match="unknown Auditor catalog"):
        engine.load_catalog("../fortios")
    (tmp_path / "fortios.json").write_text(json.dumps({"rules": []}))
    with pytest.raises(engine.CatalogError, match="no rule definitions"):
        engine.load_catalog("fortios")


def test_corrupt_catalog_is_skipped_with_a_diagnostic(tmp_path, monkeypatch, caplog):
    for path in (item.path for item in engine.rule_engine().catalogs.values()):
        (tmp_path / path.name).write_bytes(path.read_bytes())
    (tmp_path / "arista-eos.json").write_text("{")
    substitute(monkeypatch, tmp_path)
    assert engine.available_platforms() == tuple(key for key in platforms.PLATFORMS if key != "arista-eos")
    assert "Auditor catalog arista-eos is unavailable: catalog is not readable JSON" in caplog.text
    assert caplog.records[-1].name == "netops_auditor.engine"
    with pytest.raises(engine.CatalogError, match="not readable JSON"):
        engine.available_platforms(require_all=True)


def test_cli_parser_keeps_vrf_indentation_modes_and_repeated_values():
    tree = l1_cli.parse(
        "banner motd ^C\ninterface fake\n^C\n!\nmanagement ssh\n   vrf default\n"
        "      no shutdown\n      default shutdown\n!\nlogging host 192.0.2.1\nlogging host 192.0.2.2\n"
    )
    assert tree.section("interface") is None
    commands = tree.matching("shutdown")
    assert [item.mode for item in commands] == ["no", "default"]
    assert [item.line for item in commands] == [7, 8]
    assert commands[0].parents == (("management", "ssh"), ("vrf", "default"))
    assert len(tree.section("logging")) == 2


def test_unavailable_rules_prevent_healthy_cli_audit(tmp_path, monkeypatch, capsys):
    from netops_auditor import cli
    substitute(monkeypatch, tmp_path)
    config = tmp_path / "input.conf"
    config.write_text("version 15.9\n")
    store = tmp_path / "audit.sqlite"
    rc = cli.main(["run", "--platform", "cisco-ios", "--device", "example", "--tenant", "example",
                   "--config", str(config), "--store", str(store), "--json"])
    out, err = capsys.readouterr()
    assert rc == cli.EXIT_ERROR
    assert "rules are unavailable" in err
    assert not out and not store.exists()


def test_native_catalogs_use_plugin_resources_and_scope_markers():
    from importlib.resources import files
    from netops_auditor import plugin_host, state
    from support.fortinet import checks_fortios

    audit = files("netops_core.plugins.ft.audit")
    assert engine.catalog_path("fortios") == audit / "fortios.json"
    for name in ("fortiadc", "fortiswitch"):
        assert engine.catalog_path(name) == audit / "catalog" / (name + ".json")
    assert state.SCOPE_MARKER in checks_fortios.SCOPE_MARKERS
    assert not state.evaluation_complete([{"rule_id": state.SCOPE_MARKER}])
    for name in ("fortios", "fortiadc", "fortiswitch"):
        contribution = plugin_host.capability("rule_engine", name)
        assert engine.rule_engine().catalogs[name].scope_markers == contribution.catalogs[name].scope_markers
        for key, check in contribution.checks.items():
            assert engine.rule_engine().checks[key] is check


def test_check_refuses_registration_after_engine_assembly(monkeypatch):
    from netops_auditor import plugin_host
    from netops_core import rules

    audit = plugin_host.cisco_audit()
    monkeypatch.setattr(audit, "_ADAPTED", dict(audit._ADAPTED))
    assembled = engine.rule_engine()
    with pytest.raises(engine.CheckError, match="already assembled"):
        audit.check("late_check")(lambda tree: ())
    assert "late_check" not in audit._ADAPTED
    check = assembled.checks[engine.load_catalog("cisco-ios")[0].check]
    with pytest.raises(engine.CheckError, match="duplicate check " + check.name):
        rules.RuleEngine(assembled.catalogs, [check, check], assembled.schema)


FABRIC_ENGINE_CONFIG = Path(__file__).parent / "fixtures" / "fabric-engine" / "running-verbose-4220-fe9330.conf"


@pytest.mark.parametrize("given", ["voss", "fabric-engine", "fabric_engine"])
def test_fabric_engine_run_reports_the_public_id_and_keeps_the_rule_ids(given, capsys):
    """xt-id (b): a real Fabric Engine configuration evaluated through `run`; the old IDs are accepted on input, the
    report, its text form and SARIF carry fabric_engine, the rule IDs keep the catalogue prefix fabric-engine."""
    args = ["run", "--platform", given, "--config", str(FABRIC_ENGINE_CONFIG), "--tenant", "example",
            "--device", "example"]
    cli.main(args + ["--json"])
    report = json.loads(capsys.readouterr().out)
    assert report["platform"] == "fabric_engine"
    assert report["rules_version"].startswith("fabric-engine:")
    rules = {row["rule_id"] for row in report["findings"]} | set(report["rule_status"])
    assert rules and all(rule.startswith("fabric-engine.") for rule in rules)
    cli.main(args)
    assert capsys.readouterr().out.startswith("netops-auditor fabric_engine\n")
    cli.main(args + ["--sarif"])
    run, = json.loads(capsys.readouterr().out)["runs"]
    assert {rule["properties"]["tags"][1] for rule in run["tool"]["driver"]["rules"]} == {"fabric_engine"}
    assert [device["platform"] for device in run["properties"]["devices"]] == ["fabric_engine"]
    assert {result["ruleId"].partition(".")[0] for result in run["results"]} <= {"fabric-engine"}


def test_fabric_engine_collect_from_an_alias_inventory_reports_the_public_id(tmp_path, capsys):
    """xt-id (b): collect from a file inventory entry with the alias voss and an audit policy naming the former ID
    fabric-engine: the findings report fabric_engine, the rule IDs are unchanged."""
    policy = tmp_path / "policy.json"
    policy.write_text(json.dumps({"version": 1, "platform": "fabric-engine", "protected_ports": ["1/1"]}))
    snapshot = tmp_path / "example.conf"
    snapshot.write_text("config terminal\nno ip routing\ninterface GigabitEthernet 1/1\n shutdown\n"
                        " no auto-sense enable\n default-vlan-id 20\nexit\nend\n")
    inventory = tmp_path / "inventory.json"
    inventory.write_text(json.dumps({"version": 2, "devices": [{
        "name": "example-switch", "platform": "voss", "address": None, "port": None,
        "role": "internal", "credential": None, "host_key_fingerprint": None, "legacy_ssh": None,
        "auditor": {"channel": "file", "source": str(snapshot), "required_sections": ["ports"],
                    "tls_fingerprint": None}, "helper": None,
    }]}))
    cli.main(["collect", "--inventory", str(inventory), "--device", "example-switch", "--tenant", "example",
              "--policy", str(policy), "--json"])
    report = json.loads(capsys.readouterr().out)
    assert report["platform"] == "fabric_engine"
    assert "fabric-engine.ports.protected-disabled" in {row["rule_id"] for row in report["findings"]}
    assert all(row["rule_id"].startswith("fabric-engine.") for row in report["findings"])
    assert platforms.catalog_key("voss") == platforms.rules_key("fabric_engine") == "fabric-engine"
    assert platforms.public_id("fabric-engine") == "fabric_engine"
