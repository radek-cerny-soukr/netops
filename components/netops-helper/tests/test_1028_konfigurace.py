"""config_read, config_diff and the stored snapshots by vendor: the family file or the plugin has the rule, the shared
step keeps the order."""

import ast
import importlib
from pathlib import Path
from types import SimpleNamespace

import pytest

from netops_core import registry
from netops_core.api import Family
from netops_helper import configuration, engine

SOURCE = Path(configuration.__file__).resolve().parent
PLATFORMS = frozenset({"fortios", "fortinet", "fortiadc", "exos", "ruckus_unleashed", "cisco_ios", "cisco_xe",
                       "cisco_nxos", "arista_eos", "juniper_junos", "juniper_junos_els"})
PLUGINS = {"fortinet": Family.FORTINET, "exos": Family.EXTREME, "ruckus": Family.RUCKUS}
SERVED = {
    "fortinet": {"fortios", "fortiadc"}, "exos": {"exos"}, "ruckus": {"ruckus_unleashed"},
    "cisco": {"cisco_ios", "cisco_xe", "cisco_nxos"}, "eos": {"arista_eos"},
    "junos": {"juniper_junos", "juniper_junos_els"},
}
RULES = {
    "fortinet": ("profile_redaction_version", "check_store", "comparable_identity", "refuse_incomparable",
                 "check_record_policy", "read_projection"),
    "exos": ("snapshot_profile", "version_module", "missing_version_layer", "require", "check_scope",
             "check_backup_record", "config_read", "live_diff"),
    "ruckus": ("response_text", "snapshot_profile", "version_module", "profile_redaction_version",
               "check_store", "comparable_identity", "check_record_version", "refuse_baseline_approval", "config_read",
               "refuse_baseline_comparison", "diff_firmware_fields"),
    "cisco": ("version_module", "firmware_record_valid"),
    "eos": ("version_module",),
    "junos": ("snapshot_profile", "version_module", "read_projection"),
}
STEPS = {
    "configuration.py": (
        "project_released", "response_content", "_snapshot_profile", "_version_module", "profile_redaction_version",
        "require", "_comparable_identity", "_compare_pair", "_decode_saved_snapshot", "_history_shape"),
    "engine_config.py": ("_diff_platforms", "config_diff"),
}


def rules(family):
    if family in PLUGINS:
        return registry.layer(PLUGINS[family], f"read.config_rules_{family}")
    packages = {"cisco": "netops_core.plugins.cs.read", "eos": "netops_core.plugins.ar.read",
                "junos": "netops_core.plugins.ju.read"}
    return importlib.import_module(f"{packages[family]}.family_{family}_config_rules")


def auth(platform, rights=("read", "compare")):
    return SimpleNamespace(ssh_platform=platform, read_inventory={"config_access": rights}, port=22,
                           require_tcp_port=lambda port: None)


@pytest.mark.parametrize(("family", "rule"), [(family, rule) for family, names in RULES.items() for rule in names])
def test_the_family_has_its_rule(family, rule):
    found = getattr(rules(family), rule)
    assert callable(found) and found.__module__ == rules(family).__name__


@pytest.mark.parametrize("family", SERVED)
def test_a_platform_has_the_rules_of_one_family(family):
    assert rules(family).PLATFORMS == SERVED[family]
    assert [name for name in SERVED if rules(name).PLATFORMS & SERVED[family]] == [family]


def test_the_layers_of_the_versions_are_only_in_the_plugin():
    assert set(rules("exos")._XT_VERSION_LAYERS) == {
        "config_exos", "config_exos_adapter", "config_fabric_engine_adapter"}
    assert not hasattr(configuration, "_XT_VERSION_LAYERS")


@pytest.mark.parametrize(("module", "function"), [(module, name) for module, names in STEPS.items() for name in names])
def test_the_shared_step_names_no_platform(module, function):
    found = [node for node in ast.parse((SOURCE / module).read_text(encoding="utf-8")).body
             if isinstance(node, ast.FunctionDef) and node.name == function]
    assert len(found) == 1
    named = {node.value for node in ast.walk(found[0])
             if isinstance(node, ast.Constant) and isinstance(node.value, str)}
    assert not named & PLATFORMS


@pytest.mark.parametrize(("name", "module"), [
    ("config_exos", "netops_core.plugins.xt.disclosure.config_exos"),
    ("config_exos_adapter", "netops_core.plugins.xt.disclosure.config_exos_adapter"),
    ("config_fabric_engine_adapter", "netops_core.plugins.xt.disclosure.config_fabric_engine_adapter"),
    ("ruckus_profile", "netops_core.plugins.ru.read.ruckus_profile"),
    ("config_cisco_ios_adapter", "netops_core.plugins.cs.read.config_cisco_ios_adapter"),
    ("config_cisco_xe_adapter", "netops_core.plugins.cs.read.config_cisco_xe_adapter"),
    ("config_cisco_nxos_adapter", "netops_core.plugins.cs.read.config_cisco_nxos_adapter"),
    pytest.param("config_arista_eos_adapter", "netops_core.plugins.ar.read.config_arista_eos_adapter",
                 id="config_arista_eos_adapter-netops_helper.config_arista_eos_adapter"),
    pytest.param("config_junos_adapter", "netops_core.plugins.ju.read.config_junos_adapter",
                 id="config_junos_adapter-netops_helper.config_junos_adapter"),
])
def test_every_version_module_is_found(name, module):
    assert configuration._version_module(name).__name__ == module


def test_an_unknown_version_module_is_none():
    assert configuration._version_module("config_unknown") is None


@pytest.mark.parametrize(("platform", "profile", "version"), [
    ("ruckus_unleashed", "ruckus_unleashed-allowlisted-1", 1), ("ruckus_unleashed", "ruckus_unleashed-full-2", 2),
    ("fortios", "fortios-minimal-4", 1), ("fortiadc", "fortiadc-full-3:" + "a" * 64, 2), ("unknown", "x", 1),
])
def test_the_redaction_version_of_a_profile(platform, profile, version):
    assert configuration.profile_redaction_version(platform, profile) == version


@pytest.mark.parametrize("platform", sorted(PLATFORMS - {"fortinet"}) + ["fabric_engine", "unknown"])
def test_a_foreign_profile_is_refused(platform):
    with pytest.raises(ValueError, match="^invalid configuration profile$"):
        configuration._snapshot_profile("foreign", platform)


@pytest.mark.parametrize(("platform", "message"), [
    ("exos", "configuration platform is outside target policy"),
    ("cisco_xe", "config_platform_not_supported: configuration platform is outside target policy"),
    ("ruckus_unleashed", "config_platform_not_supported: configuration platform is outside target policy"),
    ("fortinet", "configuration platform is outside target policy"),
    ("fabric_engine", "config_platform_not_supported"),
])
def test_a_target_of_another_platform_is_refused(platform, message):
    with pytest.raises(ValueError) as refused:
        configuration.require(auth("linux"), platform, "read")
    assert str(refused.value) == message


@pytest.mark.parametrize("platform", ["exos", "cisco_ios", "arista_eos", "juniper_junos_els", "ruckus_unleashed"])
def test_compare_needs_the_read_right(platform):
    configuration.require(auth(platform), platform, "compare")
    with pytest.raises(ValueError, match="config access is not enabled for this target"):
        configuration.require(auth(platform, ("compare",)), platform, "compare")


def test_ruckus_refuses_a_baseline_and_other_capture_options():
    device = auth("ruckus_unleashed")
    with pytest.raises(ValueError, match="Unleashed snapshots support in-memory comparison"):
        engine._config_read(device, "ruckus_unleashed", "all", True, approve_baseline=True)
    with pytest.raises(ValueError, match="Unleashed requires section all"):
        engine._config_read(device, "ruckus_unleashed", "all", False)


def test_the_plugin_reads_through_the_current_engine(monkeypatch):
    seen = []
    monkeypatch.setattr(engine, "_exos_config_read", lambda *args, **options: seen.append((args[1:], options)) or "page")
    assert engine._config_read(auth("exos"), "exos", "all", True, "", 0, 100) == "page"
    assert seen == [(("all", True, "", 0, 100, "full", False, (None, 0, None, None)), {"persist": False})]


def test_the_requested_names_of_a_comparison():
    assert {name: engine._diff_platform(name) for name in PLATFORMS} == {
        **{name: name for name in PLATFORMS}, "fortinet": "fortios"}
