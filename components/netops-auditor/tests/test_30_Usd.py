"""Cisco Auditor declarations and role wiring with native activation."""

from contextlib import nullcontext
from datetime import datetime, timezone
from pathlib import Path
import subprocess
import sys
from types import ModuleType, SimpleNamespace
from unittest.mock import patch

import pytest


def _isolated(*args):
    subprocess.run([sys.executable, "-B", str(Path(__file__).resolve()), *args], check=True, timeout=120)


def test_layer_and_registration():
    _isolated("layer")


def test_family_exports_and_check_order():
    _isolated("exports")


def test_collection_and_disclosure():
    _isolated("collection")


@pytest.mark.parametrize("module", ["family_cisco", "checks_cisco_ios"])
def test_missing_collection_or_check_module(module):
    _isolated("missing", module)


@pytest.mark.parametrize("fault", ["absent", "invalid"])
def test_one_broken_catalog(fault):
    _isolated(fault)


def _dependency(audit, name):
    package = sys.modules[audit.__package__]
    module = ModuleType(package.__name__ + "." + name)
    module.__package__ = audit.__package__
    sys.modules[module.__name__] = module
    setattr(package, name, module)
    return module


def _layer(audit):
    from netops_core import formats, plugins, registry, rules
    from netops_core.api import Family

    assert {"EVIDENCE_CLASSES", "FAMILY", "PARSER", "SSH_STEPS", "catalog_checks"} <= vars(audit).keys()
    assert audit.PARSER is formats
    assert tuple(audit.EVIDENCE_CLASSES) == ("cisco-ios", "cisco-nxos")
    assert not any(name.startswith(audit.__package__ + ".checks_") for name in sys.modules)
    assert audit.__package__ + ".family_cisco" not in sys.modules
    for name in ("checks_cisco_ios", "checks_cisco_nxos"):
        _dependency(audit, name)

    def probe(tree, context):
        return ()

    assert audit.check("probe", audit_context=True)(probe) is probe
    with pytest.raises(rules.CheckError, match="duplicate check probe"):
        audit.check("probe")(probe)
    with patch.object(registry, "layer", wraps=registry.layer) as layer:
        catalogs, checks = audit.catalog_checks()
    assert layer.call_args_list == [
        ((Family.CISCO, "audit.checks_cisco_ios"), {}),
        ((Family.CISCO, "audit.checks_cisco_nxos"), {}),
    ]
    assert checks == (rules.Check("probe", probe, audit_context=True),)
    assert tuple(catalogs) == ("cisco-ios", "cisco-nxos")
    for key, catalog in catalogs.items():
        assert catalog.path == Path(audit.__file__).parent / "catalog" / (key + ".json")
    with pytest.raises(rules.CheckError, match="rule engine already assembled, cannot register check late"):
        audit.check("late")(probe)
    assert not plugins._ROLES and "PACKAGES" not in vars(plugins)
    assert not {"netops_helper", "netops_admin", "netops_auditor"}.intersection(sys.modules)
    assert all(name.startswith("netops_core.plugins.cs") for name in sys.modules
               if name.startswith("netops_core.plugins."))


def _exports(audit):
    from netops_core import registry
    from netops_core.api import Family

    names = {"IOS_HEADER", "NXOS_END", "NXOS_FULL_ROLES", "NXOS_VERSION", "SSH_STEPS", "auxiliary",
             "frame", "ios_full_privilege", "known_end", "session_full", "verified", "visibility"}
    assert names <= vars(registry.layer(Family.CISCO, "audit.family_cisco")).keys()

    from netops_auditor import engine, platforms

    assembled = engine.rule_engine()
    assert tuple(assembled.catalogs) == tuple(platforms.PLATFORMS)
    groups = []
    for key in ("arista-eos", "cisco-ios", "cisco-nxos", "juniper-junos"):
        expected = {rule.check for rule in engine.load_catalog(key)}
        indices = [i for i, name in enumerate(assembled.checks) if name in expected]
        assert len(indices) == len(expected) and indices
        groups.append(indices)
    assert all(left[-1] < right[0] for left, right in zip(groups, groups[1:]))
    for index in groups[1] + groups[2]:
        check = tuple(assembled.checks.values())[index]
        assert check is audit._ADAPTED[check.name]
        assert check.audit_context and check.partial and callable(check.status)


def _collection(audit):
    from netops_core import ssh_collection
    from netops_core.domain_schema import SSHStep
    from netops_auditor import l1_cli

    calls = []
    running, users, privilege_test = audit.collection_defaults()
    family = _dependency(audit, "family_cisco")
    family.RUNNING, family.SNMP_USERS, family.ios_full_privilege = running, users, privilege_test
    assert l1_cli.ios_full_privilege is privilege_test
    privilege = "Current privilege level is 15\n"
    view = "Current view is root\n"

    def steps(*, RUNNING, SNMP_USERS):
        assert RUNNING is l1_cli.RUNNING and SNMP_USERS is l1_cli.SNMP_USERS
        calls.append("steps")
        return {
            "cisco-ios": (SSHStep(RUNNING, snapshot=True), SSHStep("show privilege", section="privilege"),
                          SSHStep("show parser view", section="cli view"), SNMP_USERS,
                          SSHStep("show ip ssh", section="ip ssh")),
            "cisco-nxos": (SSHStep(RUNNING, snapshot=True), SNMP_USERS),
        }

    def visibility(platform, tree, answers, proven, sections, *, ios_full_privilege):
        assert platform == "cisco-ios" and not proven
        assert ios_full_privilege is family.ios_full_privilege
        assert ios_full_privilege(answers["privilege"], answers["cli view"])
        assert "snmp users" not in sections
        calls.append("visibility")

    family.SSH_STEPS = steps
    family.frame = lambda platform, data, tree: calls.append("frame") or True
    family.known_end = lambda platform, text: calls.append("end") or True
    family.auxiliary = lambda step, tree, answers: calls.append(("auxiliary", step.section)) or True
    family.verified = lambda platform, tree, text: calls.append("verified") or True
    family.session_full = lambda answer, login: calls.append(("session", answer, login)) or False
    family.visibility = visibility

    from netops_auditor import collect, disclosure, platforms

    assert tuple(collect.SSH_STEPS) == ssh_collection.SSH_PLATFORMS
    assert tuple(collect.FAMILY) == ("cisco-ios", "cisco-nxos", "arista-eos", "juniper-junos")
    for key in audit.EVIDENCE_CLASSES:
        assert collect.SSH_STEPS[key] is collect.FAMILY[key].SSH_STEPS[key]
        assert collect.SECTION_PARSERS[key] is platforms.PLATFORMS[key].parser.parse is audit.PARSER.parse
        assert disclosure.EVIDENCE_CLASSES[key] is audit.EVIDENCE_CLASSES[key]
        assert disclosure.evidence_class(key, "", "state") == disclosure.FACTS
        assert disclosure.evidence_class(key, "", "unknown") is None

    def execute(command):
        calls.append(command)
        text = {"show running-config": "!\nversion 15\nend\n", "show privilege": privilege,
                "show parser view": view}.get(command, "ok\n")
        return SimpleNamespace(stdout=text.encode(), stderr=b"", rc=0)

    channel = ssh_collection.Channel(execute, "source", "operator", lambda: datetime.now(timezone.utc), None)
    with patch.object(ssh_collection, "open_channel", return_value=nullcontext(channel)):
        snapshot, events = collect.collect_ssh("device", "cisco-ios", "address", 22, None, None,
                                               inventory_platform="cisco_ios")
    assert len(events) == 5 and snapshot.metadata.complete
    assert calls == [
        "steps", "show running-config", "frame", "end", "show privilege",
        ("auxiliary", "cli view"), "show parser view", ("auxiliary", "snmp users"), "show snmp user",
        ("auxiliary", "ip ssh"), "show ip ssh", "verified", ("session", "", "operator"), "visibility",
    ]


def _missing(audit, module):
    from netops_core import registry
    from netops_core.api import Family

    dependency = ModuleNotFoundError(name="dependency")
    with patch.object(registry, "layer", side_effect=dependency):
        with pytest.raises(ModuleNotFoundError) as failure:
            audit.catalog_checks()
        assert failure.value is dependency
    # Neither check module accepts the other one as its own missing file.
    with patch.object(registry, "layer", side_effect=ModuleNotFoundError(name=audit.__package__ + ".checks_cisco_ios")):
        assert audit._check_module(Family.CISCO, "audit.checks_cisco_ios") is None
        with pytest.raises(ModuleNotFoundError):
            audit._check_module(Family.CISCO, "audit.checks_cisco_nxos")

    sys.modules[audit.__package__ + "." + module] = None

    from netops_auditor import collect, engine, plugin_host

    assert plugin_host.registry().operations
    assert ("cisco-ios" in collect.SSH_STEPS) == (module != "family_cisco") and "arista-eos" in collect.SSH_STEPS
    assert engine.load_catalog("arista-eos") and engine.load_catalog("cisco-nxos")
    with pytest.raises(engine.CatalogError, match="check .* is not implemented"):
        engine.load_catalog("cisco-ios")


def _catalog(fault):
    from netops_auditor import engine, plugin_host

    read = Path.read_bytes

    def broken(path):
        if path.name == "cisco-ios.json" and path.parent.name == "catalog":
            if fault == "absent":
                raise FileNotFoundError
            return b"{"
        return read(path)

    with patch.object(Path, "read_bytes", broken):
        operations = plugin_host.registry().operations
        for system in ("cisco_ios", "cisco_xe"):
            assert {op.name for op in operations if op.os == system} == {"disclosure", "load_catalog"}
        assert engine.load_catalog("cisco-nxos") and engine.load_catalog("arista-eos")
        assert engine.available_platforms() == tuple(key for key in engine.PLATFORMS if key != "cisco-ios")
        with pytest.raises(engine.CatalogError):
            engine.load_catalog("cisco-ios")
        with pytest.raises(engine.CatalogError):
            engine.available_platforms(require_all=True)


if __name__ == "__main__":
    from netops_core import plugins, registry
    from netops_core.api import Family

    audit = registry.layer(Family.CISCO, "audit.uaudit")
    fault = sys.argv[1]
    if fault in ("absent", "invalid"):
        _catalog(fault)
    else:
        {"layer": _layer, "exports": _exports, "collection": _collection,
         "missing": _missing}[fault](audit, *sys.argv[2:])
    assert Family.CISCO.value in plugins.PACKAGE_NAMES


@pytest.mark.parametrize("platform", ["cisco-ios", "arista-eos", "juniper-junos"])
def test_shared_auditor_layers(platform):
    from netops_auditor import plugin_host

    assert plugin_host.family_layer(platform, "audit.cli_role") is None
    assert plugin_host.family_layer(platform, "audit.collect_role") is None
    assert plugin_host.family_layer(platform, "audit.disclosure_role") is plugin_host.family_layer(
        platform, "audit.uaudit")


@pytest.mark.parametrize("level,view,complete", [
    (15, "Current view is root", True), (14, "Current view is root", False),
    (15, "Current view is operator", False), (15, "No view is active !", True),
])
def test_collection_visibility(level, view, complete):
    from netops_auditor import plugin_host
    from netops_core.formats import SECTIONS

    collector = plugin_host.cisco_collection()
    sections = {}
    collector.visibility("cisco-ios", None, {"privilege": f"Current privilege level is {level}", "cli view": view},
                         False, sections)
    assert sections.keys() == (SECTIONS if complete else set())


def test_collection_honors_only_explicit_overrides(monkeypatch):
    from netops_auditor import l1_cli, plugin_host
    from netops_core.domain_schema import SSHStep

    audit = plugin_host.cisco_audit()
    running, users, privilege = audit.collection_defaults()
    with pytest.raises(AttributeError):
        audit.collection_default("SSH_STEPS")
    assert (l1_cli.RUNNING, l1_cli.SNMP_USERS, l1_cli.ios_full_privilege) == (running, users, privilege)
    injected = SSHStep("show users", section="users")
    calls = []
    monkeypatch.setitem(vars(l1_cli), "SNMP_USERS", injected)
    monkeypatch.setitem(vars(l1_cli), "ios_full_privilege", lambda *args: calls.append(args))
    collector = plugin_host.cisco_collection()
    assert collector.SSH_STEPS["cisco-ios"][0].command == running
    assert collector.SSH_STEPS["cisco-ios"][3] is collector.SSH_STEPS["cisco-nxos"][1] is injected
    collector.visibility("cisco-ios", None, {"privilege": "level", "cli view": "view"}, False, {})
    assert calls == [("level", "view")]
    assert audit.collection_defaults() == (running, users, privilege)
