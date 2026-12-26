"""Isolate catalog and callback substitutions from the installed rule engine."""
from dataclasses import replace

from netops_auditor import engine, plugin_host
from netops_core.rules import RuleEngine


def substitute(monkeypatch, directory=None, check=None):
    # The static declarations and the process registry can hold two FortiOS engines (a test that reads the plugin list
    # of all roles builds new ones), and the registry reads the catalogs when it is built: take both beforehand.
    natives = [plugin_host.plugin_call("rule_engine", "fortios", static=static)._target for static in (True, False)]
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
        # Core host.ConvertingObject forwards reads only. Patch the underlying engines for this test.
        for fortios in natives:
            monkeypatch.setattr(fortios, "catalog_path", isolated.catalog_path)
