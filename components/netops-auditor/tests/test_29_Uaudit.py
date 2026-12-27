"""Audit declarations load in isolation and retain the original objects and rule options."""

import importlib
from pathlib import Path
import subprocess
import sys

import pytest


@pytest.mark.parametrize("package", ["ar", "ju"])
def test_audit_layer_in_isolation(package):
    result = subprocess.run([sys.executable, "-B", __file__, package], capture_output=True, text=True, timeout=120)
    assert result.returncode == 0, result.stderr


def _check_layer(package):
    from netops_core import domain_schema, plugins, rules
    from netops_core.disclosure_channels import FACTS
    from netops_core.platforms import MANIFEST

    root = f"netops_core.plugins.{package}"
    audit = importlib.import_module(root + ".audit.uaudit")
    if package == "ar":
        key, systems, count = "arista-eos", ("arista_eos",), 20
        family, parser = "family_eos", "netops_core.formats"
        fields = ("count", "expected_vlan", "level", "reason", "vlan")
    else:
        key, systems, count = "juniper-junos", ("juniper_junos", "juniper_junos_els"), 19
        family, parser = "family_junos", root + ".audit.l1_junos"
        fields = ("count", "state")

    assert tuple(os for os, spec in MANIFEST.items() if spec.auditor == key) == systems
    assert audit.FAMILY is importlib.import_module(root + ".audit." + family)
    assert audit.SSH_STEPS is audit.FAMILY.SSH_STEPS
    assert tuple(audit.SSH_STEPS) == (key,)
    assert audit.PARSER is importlib.import_module(parser)
    assert audit.EVIDENCE_CLASSES == {key: dict.fromkeys(fields, FACTS)}
    assert not hasattr(audit.FAMILY, "known_end")

    source = root + ".audit.checks_" + key.replace("-", "_")
    assert source not in sys.modules
    catalog, checks = audit.catalog_checks()
    assert catalog == rules.Catalog(Path(audit.__file__).parent / "catalog" / f"{key}.json")
    assert isinstance(checks, tuple) and len(checks) == count
    for actual, original in zip(checks, importlib.import_module(source).checks(), strict=True):
        assert actual is original
        assert actual.audit_context and actual.partial and callable(actual.status)
    engine = rules.RuleEngine({key: catalog}, checks, domain_schema)
    entries = engine.load_catalog(key)
    assert len(entries) == count
    assert {rule.check for rule in entries} == set(engine.checks)
    assert {field for rule in entries for field in rule.evidence_fields} == set(fields)

    assert not {"netops_auditor", "netops_admin", "netops_helper"}.intersection(sys.modules)
    assert not plugins._ROLES and "PACKAGES" not in vars(plugins) and "PLUGINS" not in vars(plugins)
    assert {name.split(".")[2] for name in sys.modules if name.startswith("netops_core.plugins.")} == {package}


if __name__ == "__main__":
    _check_layer(sys.argv[1])
