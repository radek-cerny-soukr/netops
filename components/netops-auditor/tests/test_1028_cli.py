"""The run and collect commands: the shared order in cli, what one vendor adds in P/<family>/audit/cli_role."""
import ast
import hashlib
from pathlib import Path
from types import SimpleNamespace

import pytest

from netops_auditor import cli, collect, platforms
from netops_auditor.plugin_host import family_layer
from netops_core.api import PluginError

FAMILIES = {"fortios": "ft", "fortiadc": "ft", "fortiswitch": "ft", "exos": "xt", "fabric-engine": "xt",
            "linux": "lx", "ruckus": "ru"}
ROLE_ONLY = ("cisco-ios", "cisco-nxos", "arista-eos", "juniper-junos")
# The shared functions whose vendor branches left; the others keep a documented mention.
SHARED = ("_with_context", "_rule_status", "_command_run", "_gathered", "_completeness", "_collection",
          "_collection_report")
PROPERTIES = {
    "snapshot_context": {"fortiadc"},
    "needs_serial": {"fortiswitch"},
    "policy_before_login": {"exos"},
    "inventory_platform": {"fabric-engine", "linux", "ruckus"},
    "delegated_option": {"fabric-engine"},
    "raw_when_incomplete": {"exos", "fortiadc", "fabric-engine", "linux"},
    "tree_policy": {"fortiadc", "fabric-engine", "ruckus"},
    "collected_sections": {"fabric-engine", "ruckus", "fortiswitch"},
    "reported_sections": {"fabric-engine", "ruckus"},
    "delegated_complete": {"ruckus"},
}
HOOKS = {
    "ft": {"context", "live_context", "optional", "normalized", "_fortiswitch_offline", "collect_options",
           "validated", "present_sections"},
    "lx": {"identity_fields"},
    "ru": {"normalized", "identity_fields"},
    "xt": {"optional", "identity_fields", "readback_rules"},
}


def _tree(module):
    return ast.parse(Path(module.__file__).read_text(encoding="utf-8"))


def _functions(module):
    return {node.name: node for node in _tree(module).body if isinstance(node, ast.FunctionDef)}


def _layer(platform):
    return family_layer(platform, "audit.cli_role")


def _snapshot(platform, *, metadata=None, channel=collect.CHANNEL_SSH):
    return SimpleNamespace(platform=platform, metadata=metadata, channel=channel, device="d1", text="",
                           source="s", profile="p", sha256="0" * 64)


def _refusal(capsys, tmp_path, *arguments, text="x\n"):
    path = tmp_path / "config"
    path.write_text(text, encoding="utf-8")
    assert cli.main(["run", "--tenant", "t1", "--device", "d1", "--config", str(path), *arguments]) == cli.EXIT_ERROR
    return capsys.readouterr().err


@pytest.mark.parametrize("name", SHARED)
def test_the_shared_steps_name_no_vendor(name):
    node = _functions(cli)[name]
    constants = {item.value for item in ast.walk(node) if isinstance(item, ast.Constant)}
    attributes = {item.attr for item in ast.walk(node) if isinstance(item, ast.Attribute)}
    assert not constants & set(FAMILIES)
    assert not {item for item in attributes if item.startswith("PLATFORM_")}


@pytest.mark.parametrize("platform", ("fortios", "exos", "linux", "ruckus"))
def test_the_plugin_defines_its_steps_and_imports_no_role(platform):
    layer = _layer(platform)
    assert set(_functions(layer)) == HOOKS[FAMILIES[platform]]
    imported = {node.module or "" for node in ast.walk(_tree(layer)) if isinstance(node, ast.ImportFrom)}
    imported |= {item.name for node in ast.walk(_tree(layer)) if isinstance(node, ast.Import) for item in node.names}
    assert not {name for name in imported if name.startswith(("netops_auditor", "netops_core.plugins"))}
    assert "_fortiswitch_offline" not in _functions(cli)


@pytest.mark.parametrize("name", PROPERTIES)
def test_a_property_holds_for_its_platforms_only(name):
    assert {key for key in platforms.PLATFORMS if cli._has(key, name)} == PROPERTIES[name]


@pytest.mark.parametrize("platform", ROLE_ONLY)
def test_a_family_without_a_plugin_adds_nothing(platform):
    assert _layer(platform) is None
    assert cli._own(platform, "normalized") is None and not cli._has(platform, "tree_policy")


@pytest.mark.parametrize("platform", ("fortios", "exos", "cisco-ios"))
def test_the_options_of_one_platform_are_refused_elsewhere_with_the_same_text(capsys, tmp_path, platform):
    err = _refusal(capsys, tmp_path, "--platform", platform, "--serial", "S1")
    assert err == ("error: platform fortiswitch needs --serial, which applies to platform fortiswitch only\n")
    with pytest.raises(cli.Failure, match="^--snapshot-meta applies to platform fortiadc only$"):
        cli._with_context(SimpleNamespace(platform=platform, snapshot_meta="m.json"), None, "0" * 64)
    policy = {"a": 1}
    assert cli._with_context(SimpleNamespace(platform=platform), policy, "0" * 64) is policy


def test_a_refusal_of_a_plugin_is_the_refusal_of_the_command(capsys, tmp_path):
    err = _refusal(capsys, tmp_path, "--platform", "fortiswitch")
    assert err == "error: platform fortiswitch needs --serial, which applies to platform fortiswitch only\n"
    err = _refusal(capsys, tmp_path, "--platform", "fortiswitch", "--serial", "bad serial")
    assert err == "error: cannot parse configuration: invalid FortiSwitch serial number\n"
    with pytest.raises(PluginError) as raised:
        _layer("ruckus").normalized("ruckus", "x\n", "", None)
    assert _refusal(capsys, tmp_path, "--platform", "ruckus") == "error: %s\n" % raised.value
    meta = tmp_path / "meta.json"
    meta.write_text("{}", encoding="utf-8")
    with pytest.raises(cli.Failure, match="^snapshot metadata .*meta.json: snapshot metadata must carry exactly: "):
        cli._with_context(SimpleNamespace(platform="fortiadc", snapshot_meta=str(meta)), None, "0" * 64)


def test_only_the_file_of_a_fortiswitch_is_normalized_by_fortinet(monkeypatch):
    layer = _layer("fortiswitch")
    monkeypatch.setattr(layer, "_fortiswitch_offline", lambda text, serial: text + serial)
    assert layer.normalized("fortios", "a", "digest", None) == ("a", "digest")
    assert layer.normalized("fortiswitch", "a", "digest", "S") == ("aS", hashlib.sha256(b"aS").hexdigest())


def test_the_collection_options_of_fortinet():
    record = SimpleNamespace(platform="inventory-name")
    section = SimpleNamespace(fortilink="link", tls_fingerprint="pin")
    options = _layer("fortios").collect_options
    assert options("fortios", record, section) == {}
    assert options("fortiswitch", record, section) == {"fortilink": "link", "inventory_platform": "inventory-name"}
    assert options("fortiadc", record, section) == {"fortiadc_tls_fingerprint": "pin"}
    assert options("fortiadc", record, SimpleNamespace(tls_fingerprint=None)) == {}


def test_a_rule_is_optional_for_its_platform_only():
    extreme = _layer("exos").optional
    assert extreme("fabric-engine", "r", "policy-not-configured", None)
    assert not extreme("exos", "r", "policy-not-configured", None)
    assert not extreme("fabric-engine", "r", "other", None)
    fortinet = _layer("fortiadc").optional
    certificate = ("fortiadc", "fortiadc.tls.certificate-expiry", "certificate-validity-unavailable")
    assert fortinet(*certificate, None) and fortinet(*certificate, {})
    assert not fortinet(*certificate, {"certificate_expiry_warning_days": 30})
    assert not fortinet("fortiadc", "other", certificate[2], None)


def test_the_readback_rules_of_exos_need_a_refused_configuration():
    rules = [SimpleNamespace(check=name) for name in ("exos_saved_configuration", "other", "exos_poe_admin_state")]
    readback = _layer("exos").readback_rules
    denied = SimpleNamespace(integrity_reason="permission-denied")
    assert readback("exos", denied, rules) == [rules[0], rules[2]]
    assert readback("exos", SimpleNamespace(integrity_reason="truncated"), rules) is None
    assert readback("exos", None, rules) is None and readback("fabric-engine", denied, rules) is None


def test_the_identity_in_the_report_comes_from_the_family():
    record = SimpleNamespace(legacy_ssh=None)
    seen = {"model": "m", "version": "1"}
    auxiliary = SimpleNamespace(auxiliary={"identity": seen}, sections={},
                                tree=SimpleNamespace(section=lambda name: {"model": name}))
    plain = cli._collection(_snapshot("cisco-ios", metadata=auxiliary), record, None)
    assert cli._collection(_snapshot("linux", metadata=auxiliary), record, None) == {**plain, **seen}
    assert cli._collection(_snapshot("fabric-engine", metadata=auxiliary), record, None) == {
        **plain, **seen, "sections": {}}
    assert cli._collection(_snapshot("ruckus", metadata=auxiliary), record, None) == {
        **plain, "model": "identity", "sections": {}}
    for platform in FAMILIES:
        stored = _snapshot(platform, channel=collect.CHANNEL_FILE)
        assert cli._collection(stored, record, None) == {**plain, "channel": collect.CHANNEL_FILE}
