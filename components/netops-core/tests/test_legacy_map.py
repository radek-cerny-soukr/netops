"""Check the legacy map using only Core and synthetic catalogue entries."""

from types import SimpleNamespace

import pytest

from netops_core import legacy, plugins
from netops_core.api import CapabilityKind
from netops_core.domain import Role
from netops_core.platforms import MANIFEST


def test_auditor_declares_only_rules_and_disclosure():
    keys = {spec.auditor for spec in MANIFEST.values() if spec.auditor is not None}
    catalogs = legacy.auditor({key: [SimpleNamespace(id="example-rule")] for key in keys})
    plugins = legacy.declarations(Role.AUDITOR, catalogs)
    assert plugins
    for plugin in plugins:
        for system in plugin.systems:
            assert [(cap.kind, cap.operation) for cap in system.capabilities if cap.role == Role.AUDITOR] == [
                (CapabilityKind.DISCLOSURE, "disclosure"),
                (CapabilityKind.RULE, "example-rule"),
            ]


def test_catalogue_filter_follows_registration_for_all_roles(monkeypatch):
    queries = {key: {"read": SimpleNamespace(slots={})} for key in ("arista_eos", "juniper_junos", "juniper_junos_els")}
    rules = {key: [SimpleNamespace(id="rule")] for key in ("arista-eos", "juniper-junos")}
    profiles = [SimpleNamespace(platform=key, table="port", ops=("update",), undo_ops=()) for key in ("eos", "junos")]
    assert not legacy.helper(queries)
    assert not legacy.auditor(rules)
    assert not legacy.admin(profiles)

    # Without any native declarations the adapter must retain every key.
    monkeypatch.setitem(vars(plugins), "PACKAGES", ())
    assert legacy.helper(queries).keys() == queries.keys()
    assert legacy.auditor(rules).keys() == rules.keys()
    assert legacy.admin(profiles).keys() == {"eos", "junos"}


def test_shared_auditor_key_and_exact_catalogue_set():
    rules = {s.auditor: [SimpleNamespace(id="rule")] for s in MANIFEST.values() if s.auditor}
    catalogs = legacy.auditor(rules)
    assert set(catalogs) == {"cisco-ios", "cisco-nxos"}
    adapted = legacy.declarations(Role.AUDITOR, catalogs)
    assert [s.name for p in adapted for s in p.systems if s.role_keys.auditor == "cisco-ios"] == [
        "cisco_ios", "cisco_xe"]
    systems = [s for p in plugins.declarations(Role.AUDITOR) for s in p.systems
               if s.role_keys.auditor == "juniper-junos"]
    assert [s.name for s in systems] == ["juniper_junos", "juniper_junos_els"]
    assert systems[1].role_keys.admin is None
    with pytest.raises(ValueError, match="missing or invalid"):
        legacy.declarations(Role.AUDITOR, {"cisco-nxos": catalogs["cisco-nxos"]})
    with pytest.raises(ValueError, match="unexpected"):
        legacy.declarations(Role.AUDITOR, {**catalogs, "juniper-junos": catalogs["cisco-ios"]})
