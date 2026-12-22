"""Check the legacy map using only Core and synthetic catalogue entries."""

from types import SimpleNamespace

from netops_core import legacy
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
