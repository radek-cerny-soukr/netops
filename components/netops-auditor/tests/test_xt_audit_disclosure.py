"""Compare each Extreme rule with the Auditor across its platform's disclosure policy."""

from contextlib import nullcontext
import secrets

import pytest

from netops_auditor import disclosure, engine, plugin_host
from netops_core.api import AuditDisclosure, PluginResources
from netops_core.domain import Operation, Role
from netops_core.platforms import MANIFEST


@pytest.fixture(scope="module")
def registry():
    return plugin_host.registry()


def evidence_cases():
    plugin_fields = {"code", "count", "dictionary", "field", "reason", "state"}
    for os in ("exos", "fabric_engine"):
        rules = engine.load_catalog(MANIFEST[os].auditor)
        assert rules
        declared = {field for rule in rules for field in rule.evidence_fields}
        assert "opaque" not in declared
        # Keep the command probe even on platforms whose rules never emit it.
        fields = sorted(declared | plugin_fields | {"opaque", "command"})
        for rule in rules:
            for field in fields:
                yield os, rule.id, field


@pytest.mark.parametrize("os,rule_id,field", tuple(evidence_cases()))
@pytest.mark.parametrize("sample", ("empty", "ordinary", "sensitive", "command"))
def test_xt_audit_disclosure(registry, os, rule_id, field, sample):
    value = {
        "empty": "",
        "ordinary": "enabled",
        "sensitive": "password " + secrets.token_hex(12),
        "command": "enable ssh2" if os == "exos" else "vlan members add 10 1/1",
    }[sample]
    finding = {"rule_id": rule_id, "evidence": {field: value}}
    expected = disclosure.project_value(MANIFEST[os].auditor, finding, field, value)
    operation = Operation(Role.AUDITOR, os, "disclosure")
    with registry.pin(operation, nullcontext(PluginResources("device"))) as project:
        actual = project(AuditDisclosure(finding, field, value))
    if actual != expected:
        pytest.fail("Extreme projection differs from the Auditor", pytrace=False)
