"""Isolate catalog and callback substitutions from the installed rule engine."""
from dataclasses import replace

from netops_auditor import engine, plugin_host
from netops_core.rules import RuleEngine


def substitute(monkeypatch, directory=None, check=None):
    original = engine.rule_engine()
    catalogs = dict(original.catalogs)
    if directory is not None:
        catalogs = {key: replace(item, path=directory / f"{key}.json") for key, item in catalogs.items()}
    checks = dict(original.checks)
    if check is not None:
        checks[check.name] = check
    isolated = RuleEngine(catalogs, checks.values(), original.schema)
    monkeypatch.setattr(engine, "rule_engine", lambda: isolated)
    if directory is not None:
        # Scoped VDOM evaluation is bound to the plugin's own FortiOS engine.
        # Core host.ConvertingObject forwards reads only. Patch the underlying engine for this test.
        fortios = plugin_host.capability("rule_engine", "fortios")._target
        monkeypatch.setattr(fortios, "catalog_path", isolated.catalog_path)
