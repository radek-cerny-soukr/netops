"""Exercise the fixed Auditor bindings with the released rule fixtures."""

from contextlib import nullcontext
from dataclasses import replace
from pathlib import Path

import pytest

from netops_auditor import disclosure, engine, findings, management, platforms
from netops_core import legacy as catalog_map, rules
from netops_core.api import MissingOperation, PluginResources
from netops_core.domain import Operation, Role
from netops_core.platforms import MANIFEST
from netops_core.registry import Registry
from support.rule_engine import substitute


TENANT = "tenant"
DEVICE = "device"
CANARY = "private-finding-value"
# Keep exercising the same released rules as families leave the adapter.
SYSTEMS = {spec.os: spec.auditor for spec in MANIFEST.values()
           if spec.auditor is not None and spec.vendor != "fortinet"}
FIXTURES = Path(__file__).parent / "fixtures" / "rules"
RESOURCES = PluginResources(DEVICE)


@pytest.fixture(scope="module")
def registry():
    from netops_auditor import legacy

    return legacy.start()


def invoke(registry, os, name, request):
    operation = Operation(Role.AUDITOR, os, name)
    with registry.pin(operation, nullcontext(RESOURCES)) as call:
        return call(request)


def test_exact_bindings_and_separate_roles(registry):
    assert isinstance(registry, Registry)
    expected = {Operation(Role.AUDITOR, os, name) for os, key in SYSTEMS.items()
                for name in ("disclosure", *(r.id for r in engine.load_catalog(key)))}
    actual = {op for op in registry.operations if op.os in SYSTEMS}
    adapted = catalog_map.auditor({key: engine.load_catalog(key) for key in SYSTEMS.values()})
    assert set(adapted) == {"cisco-ios", "cisco-nxos"}
    assert len(expected) == 238 + 11
    assert actual == expected
    assert all(callable(registry.select(op).handler) for op in expected)
    assert registry.systems["juniper_junos_els"].role_keys.admin is None
    with pytest.raises(MissingOperation):
        registry.select(Operation(Role.ADMIN, "juniper_junos_els", "vlan:create"))


def test_unavailable_catalog_lookup_stays_strict_for_every_shared_os(monkeypatch):
    from netops_auditor import legacy

    original = engine.load_catalog

    def load(key):
        if key == "cisco-ios":
            raise OSError("catalog offline")
        return original(key)

    monkeypatch.setattr(engine, "load_catalog", load)
    view = legacy.start()
    for os in ("cisco_ios", "cisco_xe"):
        assert {op.name for op in view.operations if op.os == os} == {"disclosure", "load_catalog"}
        with pytest.raises(OSError, match="catalog offline"):
            invoke(view, os, "load_catalog", None)
    assert view.select(Operation(Role.AUDITOR, "cisco_nxos", original("cisco-nxos")[0].id))


def test_discovery_does_not_hide_programming_errors(monkeypatch):
    from netops_auditor import legacy

    def broken(key):
        raise ValueError("unexpected failure")

    monkeypatch.setattr(engine, "load_catalog", broken)
    with pytest.raises(ValueError, match="unexpected failure"):
        legacy.start()


def test_incomplete_or_extra_binding_fails_start(monkeypatch):
    from netops_auditor import legacy

    rule = engine.load_catalog("cisco-ios")[0]
    with monkeypatch.context() as patch:
        substitute(patch, check=replace(engine.rule_engine().checks[rule.check], function=None))
        with pytest.raises(ValueError):
            legacy.start()
    with monkeypatch.context() as patch:
        patch.setattr(disclosure, "project_value", None)
        with pytest.raises(ValueError):
            legacy.start()
    original = catalog_map.auditor

    def missing_declaration(catalogs):
        declared = original(catalogs)
        declared["cisco-ios"] = declared["cisco-ios"][1:]
        return declared

    monkeypatch.setattr(catalog_map, "auditor", missing_declaration)
    with pytest.raises(ValueError, match="unexpected"):
        legacy.start()


@pytest.mark.parametrize("os", SYSTEMS)
def test_rule_engine_matches_original_findings_and_states(registry, os):
    from netops_auditor import legacy

    key = SYSTEMS[os]
    catalog = engine.load_catalog(key)
    original = engine.rule_engine().checks

    def bound(rule):
        def run(tree, argument=None):
            return invoke(registry, os, rule.id, legacy.RuleRequest(tree, argument))

        return replace(original[rule.check], function=run)

    shared = rules.RuleEngine({key: rules.Catalog(engine.catalog_path(key), key in engine.LEGACY_CATALOGS)},
                              map(bound, catalog), findings)
    for rule in shared.load_catalog(key):
        for path in sorted((FIXTURES / rule.id).glob("*.conf")):
            policy_file = path.with_suffix(".policy.json")
            policy, intent = management.load_audit_policy(policy_file, key) if policy_file.exists() else (None, {})
            tree = platforms.PLATFORMS[key].parser.parse(path.read_text())
            args = tree, TENANT, DEVICE, (rule,), policy
            expected = engine.evaluate(*args, context=platforms.AuditContext(intent, management_policy=policy))
            actual = shared.evaluate(*args, context=rules.AuditContext(intent, management_policy=policy))
            assert actual == expected, path


def test_rule_called_once_even_on_error(monkeypatch):
    from netops_auditor import legacy

    rule = engine.load_catalog("cisco-ios")[0]
    check = engine.rule_engine().checks[rule.check]
    assert check.audit_context or check.contextual
    calls = []

    def counted(*args):
        calls.append(args)
        return check.function(*args)

    substitute(monkeypatch, check=replace(check, function=counted))
    view = legacy.start()
    request = legacy.RuleRequest(None, rules.AuditContext())
    with pytest.raises(AttributeError):
        invoke(view, "cisco_ios", rule.id, request)
    assert calls == [(None, request.argument)]


@pytest.mark.parametrize("os", SYSTEMS)
def test_disclosure_preserves_projection_and_refuses_missing_binding(registry, os):
    from netops_auditor import legacy

    finding = {"rule_id": engine.load_catalog(SYSTEMS[os])[0].id}
    request = legacy.DisclosureRequest(finding, "unknown-field", CANARY)
    projected = invoke(registry, os, "disclosure", request)
    assert projected == disclosure.project_value(SYSTEMS[os], finding, request.field, CANARY)
    assert CANARY not in projected.text and CANARY not in repr(request)
    view = legacy.start()
    op = Operation(Role.AUDITOR, os, "disclosure")
    object.__setattr__(view, "operations", {**view.operations, op: (replace(view.select(op), handler=None),)})
    with pytest.raises(MissingOperation) as error:
        invoke(view, os, "disclosure", request)
    assert CANARY not in str(error.value)


def test_native_linux_disclosure_covers_every_evidence_field(registry):
    from netops_auditor import legacy

    fields = {*disclosure.EVIDENCE_CLASSES["linux"], disclosure.l1_linux.RAW_FILE_EVIDENCE, "unknown-field"}
    fields.update(field for rule in engine.load_catalog("linux") for field in rule.evidence_fields)
    for rule in engine.load_catalog("linux"):
        finding = {"rule_id": rule.id}
        for field in fields:
            for value in ("", CANARY, "first line\nsecond line\n"):
                projected = invoke(registry, "linux", "disclosure", legacy.DisclosureRequest(finding, field, value))
                assert projected == disclosure.project_value("linux", finding, field, value), (rule.id, field)


@pytest.mark.parametrize("os", ["ruckus_unleashed", "ruckus_zoneflex"])
def test_native_ruckus_disclosure_covers_every_evidence_field(registry, os):
    from netops_auditor import legacy

    catalog = engine.load_catalog("ruckus")
    fields = {*disclosure.EVIDENCE_CLASSES["ruckus"], "unknown-field"}
    fields.update(field for rule in catalog for field in rule.evidence_fields)
    assert fields == {"code", "unknown-field"}
    shown = set()
    for rule in catalog:
        for section in ("management", "identity", "wlan", "snmp", "unknown", None):
            finding = {"rule_id": rule.id, "section": section}
            for field in fields:
                for value in ("", CANARY, "telnet-enabled", "[section withheld] WLAN", "Name= x", "one\ntwo\n"):
                    projected = invoke(registry, os, "disclosure", legacy.DisclosureRequest(finding, field, value))
                    assert projected == disclosure.project_value("ruckus", finding, field, value), (rule.id, section)
                    shown.add(projected.provenance[0].reason if projected.provenance else None)
    assert len(shown) > 1
