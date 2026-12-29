"""The Auditor's production host reaches the Fortinet plugin through the Core registry and answers as 1.0.23.

`netops_auditor.plugin_host` assembles AuditorHost from the Auditor modules. The plugin's FortiOS snapshot metadata
(it builds the role's SnapshotMetadata through the host) and its rule catalogue, reached through the Auditor's
process registry, must equal the Auditor's own 1.0.23 implementation on the same snapshots.
"""
from __future__ import annotations

from contextlib import nullcontext
from copy import copy
import dataclasses
from dataclasses import replace
from functools import cache
import hashlib
import json
from pathlib import Path

import pytest

from netops_core import api, rules
from netops_core.api import MissingOperation, PluginResources
from netops_core.platforms import MANIFEST
from netops_core.registry import Registry
from netops_core.domain import Operation, Role
from netops_core.host import AuditorHost, ConvertingObject, missing_members, operation_context
from netops_auditor import collect, disclosure, engine, findings, management, platforms, plugin_host

FIXTURES = Path(__file__).parent / "fixtures"
CLEAN = (FIXTURES / "fortios_clean.conf").read_text()
TEXTS = {
    "clean": CLEAN,
    "delegated": (FIXTURES / "fortios-delegated" / "ltd-show.conf").read_text(),
    "paged": CLEAN[:200] + "\n--More-- \n" + CLEAN[200:],
    "truncated": CLEAN.rsplit("end", 1)[0],
    "empty": "",
}


def snapshot(text):
    return collect.Snapshot(device="fw", platform="fortios", channel=collect.CHANNEL_SSH, source="ssh", sha256="",
                            size_bytes=len(text.encode()), collected_at="2026-01-01T00:00:00Z", profile="fortios",
                            text=text)


# SHA-256 of the visibility and integrity results of the 1.0.23 Auditor.
METADATA = {
    "clean": "ef7cc7661a66e20da5f6581401a619be6f22a4d3f45d7e0c33bbda0e2ae052dd",
    "delegated": "dc55bd7369123e3c24b16b1fc1bb92669421304f64ba2fd09c4a2e26e274e529",
    "paged": "e240a4b310b97f632ec2617deb27f7fc2bb0eafce751985e4e4d68b5cee824dd",
    "truncated": "e46f2d9e87c1d256c380263caea90bd1709003599358ddca08499076d33d62f8",
    "empty": "e46f2d9e87c1d256c380263caea90bd1709003599358ddca08499076d33d62f8",
}


def digest(metadata):
    sections = {name: (type(item).__name__, item.state, item.reason) for name, item in metadata.sections.items()}
    values = (metadata.inventory_platform, sections, metadata.auxiliary, metadata.complete,
              metadata.integrity_reason, metadata.tree is None)
    return hashlib.sha256(json.dumps(values, sort_keys=True, default=dataclasses.asdict).encode()).hexdigest()


def test_host_is_complete_bound_to_the_auditor_modules_and_assembled_once():
    host = plugin_host.host()
    assert missing_members(AuditorHost, host) == []
    assert operation_context(Operation(Role.AUDITOR, "fortios", "collect_ssh"), host).host is host
    assert host.collect.Snapshot is collect.Snapshot and host.collect.finished is collect.finished
    assert host.collect.ssh_failure is collect.ssh_failure and host.collect.CHANNEL_SSH == collect.CHANNEL_SSH
    assert host.platforms.SnapshotMetadata is platforms.SnapshotMetadata
    assert plugin_host.host() is host and plugin_host.registry() is plugin_host.registry()


@pytest.mark.parametrize("name", sorted(TEXTS))
def test_snapshot_metadata_through_the_production_host_equals_the_auditor(name):
    taken = snapshot(TEXTS[name])
    got = plugin_host.plugin_call("snapshot_metadata", "fortios", dict(snapshot=taken, answers={}, visibility={}))
    assert type(got) is platforms.SnapshotMetadata
    assert digest(got) == METADATA[name]
    if name in ("truncated", "empty"):
        assert got.integrity_reason == "truncated"


def test_rule_catalogue_through_the_production_host_equals_the_auditor():
    rules = plugin_host.capability("rule_engine", "fortios").load_catalog("fortios")
    original = engine.load_catalog("fortios")
    assert [rule.id for rule in rules] == [rule.id for rule in original]
    assert [dataclasses.asdict(rule) for rule in rules] == [dataclasses.asdict(rule) for rule in original]
    for rule in rules:
        assert plugin_host.capability(rule.id, "fortios") == rule


def test_selection_errors_and_plugin_errors_become_auditor_errors():
    for name, platform in (("rule_engine", "no-such-os"), ("no-such-operation", "fortios")):
        with pytest.raises(collect.CollectError, match="^unsupported platform: '%s'$" % platform):
            plugin_host.plugin_call(name, platform)
    failed = plugin_host._role_error(api.CollectError("ssh failed", events=("a", "b")))
    assert type(failed) is collect.CollectError and (str(failed), failed.event, failed.events) == ("ssh failed", None, ("a", "b"))
    check = plugin_host._role_error(api.CheckError("unreadable"))
    assert type(check) is engine.CheckError and str(check) == "unreadable"


def test_plugin_errors_of_later_calls_on_a_returned_object_become_auditor_errors(monkeypatch):
    rule_engine = plugin_host.capability("rule_engine", "fortios")
    plugin_engine = getattr(rule_engine, "_target", rule_engine)      # the plugin's own object

    def unreadable(*args, **kwargs):
        raise api.CheckError("unreadable")

    def collect_failed(*args, **kwargs):
        raise api.CollectError("ssh failed", events=("a", "b"))

    def passes(*args, **kwargs):
        raise api.Unparsed("x")

    monkeypatch.setattr(plugin_engine, "registered_checks", unreadable)
    monkeypatch.setattr(plugin_engine, "load_catalog", collect_failed)
    monkeypatch.setattr(plugin_engine, "run_platform", passes)
    with pytest.raises(engine.CheckError, match="^unreadable$") as check:
        rule_engine.registered_checks()
    assert type(check.value) is engine.CheckError and isinstance(check.value.__cause__, api.CheckError)
    with pytest.raises(collect.CollectError) as failed:
        rule_engine.load_catalog("fortios")
    assert type(failed.value) is collect.CollectError and failed.value.events == ("a", "b")
    with pytest.raises(api.Unparsed):          # an error without a role counterpart passes unchanged
        rule_engine.run_platform("x")
    # the same through the block for calls on any other object
    with pytest.raises(engine.CheckError), plugin_host.converting():
        plugin_engine.registered_checks()
    assert isinstance(rule_engine, ConvertingObject) and plugin_engine is not rule_engine


def test_generic_error_from_returned_rule_engine_is_a_check_error(monkeypatch):
    engine_view = plugin_host.capability("rule_engine", "fortios")

    def fail():
        raise api.PluginError("unavailable")

    monkeypatch.setattr(engine_view._target, "registered_checks", fail)
    with pytest.raises(engine.CheckError, match="^unavailable$"):
        engine_view.registered_checks()


def test_calls_through_a_returned_object_keep_results_and_attributes():
    rule_engine = plugin_host.capability("rule_engine", "fortios")
    plugin_engine = getattr(rule_engine, "_target", rule_engine)
    assert rule_engine.registered_checks() == plugin_engine.registered_checks()
    assert rule_engine.catalogs is plugin_engine.catalogs


def _variants(monkeypatch, platform, change, *, aliases=()):
    """Exercise selection and pinning on isolated declarations, leaving the cached registry intact."""
    from netops_core import registry

    # Only the plugin declaring the platform changes; the other native families stay as declared.
    declarations = plugin_host.native_registry().plugins
    plugin, = (plugin for plugin in declarations if any(system.name == platform for system in plugin.systems))
    systems = tuple(dataclasses.replace(system, capabilities=change(system.capabilities),
                                        aliases=system.aliases + aliases)
                    if system.name == platform else system for system in plugin.systems)
    plugins = tuple(dataclasses.replace(plugin, systems=systems) if item is plugin else item
                    for item in declarations)
    monkeypatch.setitem(vars(registry), "PLUGINS", plugins)
    native = registry.Registry(Role.AUDITOR)
    monkeypatch.setattr(plugin_host, "native_registry", lambda: native)
    monkeypatch.setattr(plugin_host, "registry", lambda: native)


def test_registry_choice_is_independent_of_request(monkeypatch):
    # Give only the non-static view a handler that accepts None, even with Cisco registered.
    rule = next(rule for rule in engine.load_catalog("cisco-ios") if not engine.rule_engine().checks[rule.check].contextual)
    op = Operation(Role.AUDITOR, "cisco_ios", rule.id)
    full = copy(plugin_host.registry())
    native = copy(plugin_host.native_registry())
    calls = []

    def accept(resources, request):
        calls.append(request)
        return request

    cap = replace(full.select(op), handler=accept)
    object.__setattr__(full, "operations", {**full.operations, op: (cap,)})
    object.__setattr__(native, "operations", {key: value for key, value in native.operations.items() if key != op})
    monkeypatch.setattr(plugin_host, "native_registry", lambda: native)
    monkeypatch.setattr(plugin_host, "registry", lambda: full)
    assert plugin_host.plugin_call(rule.id, "cisco_ios") is None
    with pytest.raises(collect.CollectError, match="unsupported platform"):
        plugin_host.plugin_call(rule.id, "cisco_ios", object(), static=True)
    assert calls == [None]


def test_host_services_follow_the_selected_declaration(monkeypatch):
    def renamed(caps):
        return tuple(dataclasses.replace(cap, operation="renamed_metadata")
                     if cap.role == Role.AUDITOR and cap.operation == "snapshot_metadata" else cap for cap in caps)

    _variants(monkeypatch, "fortios", renamed)
    request = dict(snapshot=snapshot(CLEAN), answers={}, visibility={})
    assert digest(plugin_host.plugin_call("renamed_metadata", "fortios", request)) == METADATA["clean"]


@pytest.mark.parametrize("operation", [
    "fortios_delegated_target_allowed", "fortios_unterminated_line", "fortiadc_failure",
    "fortiadc.load_context", "fortiadc.attach", "fortiadc.present_sections",
])
def test_auditor_converts_failures_inside_pinned_operations(monkeypatch, operation):
    from types import SimpleNamespace
    from netops_auditor import cli

    platform = "fortios" if operation.startswith("fortios") else "fortiadc"

    def fail(*_args, **_kwargs):
        if operation == "fortiadc.attach":
            raise api.PluginError("unavailable")
        if operation.startswith("fortiadc."):
            raise api.CheckError("unavailable")
        raise api.CollectError("unavailable", events=("first", "last"))

    def replaced(caps):
        return tuple(dataclasses.replace(cap, handler=fail)
                     if cap.role == Role.AUDITOR and cap.operation == operation else cap for cap in caps)

    if operation.startswith("fortiadc."):
        # The commands reach these three through the plugin's cli_role module, not through the registry.
        layer = plugin_host.family_layer(platform, "audit.cli_role")
        module, name = {
            "fortiadc.load_context": (layer.checks_fortiadc, "load_context"),
            "fortiadc.attach": (layer.checks_fortiadc, "attach"),
            "fortiadc.present_sections": (layer.fortiadc_audit, "present_sections"),
        }[operation]
        monkeypatch.setattr(module, name, fail)
    else:
        _variants(monkeypatch, platform, replaced)
    record = SimpleNamespace(platform=platform, name="example", snapshot_meta=None)
    if operation == "fortiadc.load_context":
        record.snapshot_meta = "missing.json"
    taken = SimpleNamespace(platform=platform, metadata=platforms.SnapshotMetadata(platform, tree=object()))
    calls = {
        "fortios_delegated_target_allowed": lambda: collect.check_delegated_target(record, None, None),
        "fortios_unterminated_line": lambda: collect.unterminated_line("", platform),
        "fortiadc_failure": lambda: plugin_host.family_layer(platform, "audit.collect_role").fortiadc_failure(
            ValueError(), False, plugin_host.plugin_call),
        "fortiadc.load_context": lambda: cli._with_context(record, {}, ""),
        "fortiadc.attach": lambda: cli._with_context(record, {}, ""),
        "fortiadc.present_sections": lambda: cli._completeness("tenant", record, None, taken),
    }
    expected = {
        "fortiadc.load_context": engine.CheckError, "fortiadc.present_sections": engine.CheckError,
        "fortiadc.attach": cli.Failure,
    }.get(operation, collect.CollectError)
    with pytest.raises(expected, match="^unavailable$") as caught:
        calls[operation]()
    assert isinstance(caught.value.__cause__, api.PluginError)
    if not operation.startswith("fortiadc."):
        assert caught.value.events == ("first", "last")


@pytest.mark.parametrize("platform", ["exos", "fortios", "fortiswitch"])
def test_sarif_does_not_depend_on_another_platform(monkeypatch, platform):
    from netops_auditor import sarif

    _variants(monkeypatch, "fortiadc", lambda caps: tuple(c for c in caps if not c.operation.startswith("sarif.")))
    calls = []
    def record(name, platform, request):
        calls.append(name)
        return plugin_host.plugin_call(name, platform, request)

    monkeypatch.setattr(sarif, "plugin_call", record)
    device = {"platform": platform, "device": "example", "snapshot_sha256": "a" * 64}
    report = dict(device, findings=[], extra=True)
    document = sarif.document(report, (), "config")
    assert document["runs"][0]["properties"]["devices"] == [device]
    merged = sarif.merge([("one", document)])
    assert merged["runs"][0]["properties"]["devices"] == [device]
    assert calls == ([] if platform == "exos" else ["sarif.device_properties", "sarif.merged_device"])


def test_sarif_projects_fortiadc_alias_on_write_and_merge(monkeypatch):
    from netops_auditor import sarif

    _variants(monkeypatch, "fortiadc", lambda caps: caps, aliases=("adc-test",))
    monkeypatch.setattr(sarif, "native_registry", plugin_host.native_registry)
    device = {"platform": "adc-test", "device": "example"}
    report = dict(device, findings=[], snapshot_sha256="a" * 64)
    document = sarif.document(report, (), "config")
    devices = document["runs"][0]["properties"]["devices"]
    assert devices == [device]
    devices[0]["snapshot_sha256"] = "b" * 64
    merged = sarif.merge([("one", document)])
    assert merged["runs"][0]["properties"]["devices"] == [device]


def test_transport_error_reaches_the_role_before_connecting():
    assert collect.CollectError is plugin_host.CollectError
    with pytest.raises(collect.CollectError, match="host port") as caught:
        collect.collect_fortios_rest("fw", "fw.example.invalid:+443", None, "fortios")
    assert isinstance(caught.value.__cause__, api.CollectError)


@pytest.mark.parametrize("error", [api.CheckError, api.PluginError])
def test_plugin_callbacks_in_management_and_engine_convert_errors(monkeypatch, error):
    from netops_auditor import management
    from netops_core.plugins.ft.identity import fortios as l1_fortios
    from support.rule_engine import substitute

    def fail(*args):
        raise error("callback failed")

    def hits(*args):
        yield from fail()

    rule = next(rule for rule in engine.load_catalog("fortios") if rule.id == "fortios.management.address-unused")
    tree = l1_fortios.parse("")
    check = dataclasses.replace(engine.rule_engine().checks[rule.check], function=hits, status=fail)
    monkeypatch.setitem(management.MANAGEMENT.fortios, "address-unused", check)
    substitute(monkeypatch, check=check)
    with pytest.raises(engine.CheckError, match="callback failed"):
        tuple(management.hits("fortios", "address-unused", tree))
    with pytest.raises(engine.CheckError, match="callback failed"):
        management.rule_status("fortios", "address-unused", tree)
    with pytest.raises(engine.CheckError, match="callback failed"):
        engine.evaluate(tree, "t", "fw", (rule,))


def test_cli_handles_failure_of_a_pinned_context_operation(monkeypatch, tmp_path, capsys):
    from netops_auditor import cli

    def fail(policy, context):
        raise api.CheckError("context unavailable")

    monkeypatch.setattr(plugin_host.family_layer("fortiadc", "audit.cli_role").checks_fortiadc, "attach", fail)
    path = tmp_path / "export.conf"
    path.write_text("config system admin\nend\n")
    code = cli.main(["run", "--tenant", "example", "--device", "adc", "--platform", "fortiadc",
                     "--config", str(path), "--json"])
    out, err = capsys.readouterr()
    assert code == cli.EXIT_ERROR and not out
    assert err == "error: context unavailable\n"


def test_installed_plugin_without_an_ssh_collector_is_refused_before_collection(monkeypatch):
    from types import SimpleNamespace
    from netops_auditor import cli

    _variants(monkeypatch, "fortiadc", lambda caps: tuple(
        cap for cap in caps if cap.role != Role.AUDITOR or cap.operation != "collect_ssh"
    ))
    monkeypatch.setattr(platforms, "registry", plugin_host.registry)
    assert not platforms.has_collector("fortiadc")
    assert platforms.has_collector("fortios")
    with pytest.raises(cli.Failure, match="needs its audit module"):
        cli._catalog_platform(SimpleNamespace(platform="fortiadc", name="example"))


TENANT = "tenant"
DEVICE = "device"
CANARY = "private-finding-value"
# Keep exercising the same released rules as families leave the adapter.
SYSTEMS = {spec.os: spec.auditor for spec in MANIFEST.values()
           if spec.auditor is not None and spec.vendor != "fortinet"}
RULE_FIXTURES = FIXTURES / "rules"
RESOURCES = PluginResources(DEVICE)


@pytest.fixture(scope="module")
def registry():
    return plugin_host.registry()


def invoke(registry, os, name, request):
    operation = Operation(Role.AUDITOR, os, name)
    with registry.pin(operation, nullcontext(RESOURCES)) as call:
        return call(request)


def test_exact_bindings_and_separate_roles(registry):
    assert isinstance(registry, Registry)
    expected = {Operation(Role.AUDITOR, os, name) for os, key in SYSTEMS.items()
                for name in ("disclosure", *(r.id for r in engine.load_catalog(key)))}
    actual = {op for op in registry.operations if op.os in SYSTEMS}
    cisco = {system.role_keys.auditor for plugin in registry.plugins if plugin.id is api.Family.CISCO
             for system in plugin.systems}
    assert cisco == {"cisco-ios", "cisco-nxos"}
    assert len(expected) == 238 + 11
    assert actual == expected
    assert all(callable(registry.select(op).handler) for op in expected)
    assert registry.systems["juniper_junos_els"].role_keys.admin is None
    with pytest.raises(MissingOperation):
        registry.select(Operation(Role.ADMIN, "juniper_junos_els", "vlan:create"))


def _isolated_bindings(monkeypatch):
    from netops_core.registry import layer

    bindings = layer(api.Family.CISCO, "audit.bindings")
    isolated = copy(bindings._engine())
    monkeypatch.setattr(bindings, "_engine", lambda: isolated)
    monkeypatch.setattr(bindings, "_rules", cache(bindings._rules.__wrapped__))
    return bindings


def _cisco_registry(monkeypatch, extra=None):
    from netops_core import registry
    from netops_core.plugins import cs

    monkeypatch.setitem(vars(registry), "PLUGINS", (cs.declaration(Role.AUDITOR),))
    return Registry(Role.AUDITOR, extra)


def test_unavailable_catalog_lookup_stays_strict_for_every_shared_os(monkeypatch):
    isolated = _isolated_bindings(monkeypatch)._engine()
    original = isolated.load_catalog

    def load(key):
        if key == "cisco-ios":
            raise OSError("catalog offline")
        return original(key)

    monkeypatch.setattr(isolated, "load_catalog", load)
    view = _cisco_registry(monkeypatch)
    for os in ("cisco_ios", "cisco_xe"):
        assert {op.name for op in view.operations if op.os == os} == {"disclosure", "load_catalog"}
        with pytest.raises(OSError, match="catalog offline"):
            invoke(view, os, "load_catalog", None)
    assert view.select(Operation(Role.AUDITOR, "cisco_nxos", original("cisco-nxos")[0].id))


def test_discovery_does_not_hide_programming_errors(monkeypatch):
    def broken(key):
        raise ValueError("unexpected failure")

    monkeypatch.setattr(_isolated_bindings(monkeypatch)._engine(), "load_catalog", broken)
    with pytest.raises(ValueError, match="unexpected failure"):
        _cisco_registry(monkeypatch)


def test_incomplete_or_extra_binding_fails_start(monkeypatch):
    rule = engine.load_catalog("cisco-ios")[0]
    bindings = _isolated_bindings(monkeypatch)
    original = bindings.auditor

    def incomplete(os):
        for cap in original(os):
            yield replace(cap, handler=None) if cap.operation == missing else cap

    for missing in (rule.id, "disclosure"):
        with monkeypatch.context() as patch:
            patch.setattr(bindings, "auditor", incomplete)
            with pytest.raises(ValueError):
                _cisco_registry(patch)

    def missing_declaration(os):
        return (cap for cap in original(os) if cap.operation != rule.id)

    monkeypatch.setattr(bindings, "auditor", missing_declaration)
    op = Operation(Role.AUDITOR, "cisco_ios", rule.id)
    cap = plugin_host.registry().select(op)
    with pytest.raises(ValueError, match="unexpected"):
        _cisco_registry(monkeypatch, {(op, cap.variant.name): cap.handler})


@pytest.mark.parametrize("os", SYSTEMS)
def test_rule_engine_matches_original_findings_and_states(registry, os):
    key = SYSTEMS[os]
    catalog = engine.load_catalog(key)
    original = engine.rule_engine().checks

    def bound(rule):
        def run(tree, argument=None):
            return invoke(registry, os, rule.id, api.RuleRequest(tree, argument))

        return replace(original[rule.check], function=run)

    shared = rules.RuleEngine({key: rules.Catalog(engine.catalog_path(key), key in engine.LEGACY_CATALOGS)},
                              map(bound, catalog), findings)
    for rule in shared.load_catalog(key):
        for path in sorted((RULE_FIXTURES / rule.id).glob("*.conf")):
            policy_file = path.with_suffix(".policy.json")
            policy, intent = management.load_audit_policy(policy_file, key) if policy_file.exists() else (None, {})
            tree = platforms.PLATFORMS[key].parser.parse(path.read_text())
            args = tree, TENANT, DEVICE, (rule,), policy
            expected = engine.evaluate(*args, context=platforms.AuditContext(intent, management_policy=policy))
            actual = shared.evaluate(*args, context=rules.AuditContext(intent, management_policy=policy))
            assert actual == expected, path


def test_rule_called_once_even_on_error(monkeypatch):
    rule = engine.load_catalog("cisco-ios")[0]
    check = engine.rule_engine().checks[rule.check]
    assert check.audit_context or check.contextual
    calls = []

    def counted(*args):
        calls.append(args)
        return check.function(*args)

    isolated = _isolated_bindings(monkeypatch)._engine()
    monkeypatch.setattr(isolated, "checks", {**isolated.checks, rule.check: replace(check, function=counted)})
    view = _cisco_registry(monkeypatch)
    request = api.RuleRequest(None, rules.AuditContext())
    with pytest.raises(AttributeError):
        invoke(view, "cisco_ios", rule.id, request)
    assert calls == [(None, request.argument)]


@pytest.mark.parametrize("os", SYSTEMS)
def test_disclosure_preserves_projection_and_refuses_missing_binding(registry, os):
    finding = {"rule_id": engine.load_catalog(SYSTEMS[os])[0].id}
    request = api.AuditDisclosure(finding, "unknown-field", CANARY)
    projected = invoke(registry, os, "disclosure", request)
    assert projected == disclosure.project_value(SYSTEMS[os], finding, request.field, CANARY)
    assert CANARY not in projected.text and CANARY not in repr(request)
    view = copy(registry)
    op = Operation(Role.AUDITOR, os, "disclosure")
    object.__setattr__(view, "operations", {**view.operations, op: (replace(view.select(op), handler=None),)})
    with pytest.raises(MissingOperation) as error:
        invoke(view, os, "disclosure", request)
    assert CANARY not in str(error.value)


def test_native_linux_disclosure_covers_every_evidence_field(registry):
    fields = {*disclosure.EVIDENCE_CLASSES["linux"], disclosure.l1_linux.RAW_FILE_EVIDENCE, "unknown-field"}
    fields.update(field for rule in engine.load_catalog("linux") for field in rule.evidence_fields)
    for rule in engine.load_catalog("linux"):
        finding = {"rule_id": rule.id}
        for field in fields:
            for value in ("", CANARY, "first line\nsecond line\n"):
                projected = invoke(registry, "linux", "disclosure", api.AuditDisclosure(finding, field, value))
                assert projected == disclosure.project_value("linux", finding, field, value), (rule.id, field)


@pytest.mark.parametrize("os", ["ruckus_unleashed", "ruckus_zoneflex"])
def test_native_ruckus_disclosure_covers_every_evidence_field(registry, os):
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
                    projected = invoke(registry, os, "disclosure", api.AuditDisclosure(finding, field, value))
                    assert projected == disclosure.project_value("ruckus", finding, field, value), (rule.id, section)
                    shown.add(projected.provenance[0].reason if projected.provenance else None)
    assert len(shown) > 1
