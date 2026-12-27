"""Inventory spellings of 1.0.23, with synthetic overlapping Auditor rules."""

from contextlib import nullcontext
from dataclasses import replace
from types import SimpleNamespace

import pytest

from netops_core import legacy, platforms, registry
from netops_core.api import AmbiguousOperation, Capability, CapabilityKind, MissingOperation, PluginResources
from netops_core.domain import Operation, Role, Variant


ALIASES = {
    "fortinet": "fortios",
    "extreme_exos": "exos",
    "extreme_switch_engine": "exos",
    "extreme_fabric_engine": "fabric_engine",
    "fabric engine": "fabric_engine",
    "voss": "fabric_engine",
    "vsp": "fabric_engine",
}


def branch(name):
    def identify(resources, request):
        return resources.target, resources.session, name
    return Capability(Role.AUDITOR, CapabilityKind.RULE, "probe", variant=name, handler=identify)


@pytest.fixture
def rules(monkeypatch):
    # Keep packaged OS names and aliases. The selectors exercise the registry,
    # including builds on the abstract operation, independent of OS version syntax.
    catalogs = legacy.auditor({spec.auditor: [SimpleNamespace(id="example")]
                               for spec in platforms.MANIFEST.values() if spec.auditor})
    packages = registry.PLUGINS + legacy.declarations(Role.AUDITOR, catalogs)
    variants = (branch(Variant("model", model="M")), branch(Variant("build", build="01")),
                branch(Variant("pair", model="N", build="02")))
    plugins = []
    for package in packages:
        systems = tuple(replace(system, capabilities=variants,
                                role_keys=replace(system.role_keys, helper=None, admin=None))
                        for system in package.systems if system.aliases)
        if systems:
            # The tested identities of a dropped OS (one without aliases) go with it.
            names = {system.name for system in systems}
            identities = tuple(identity for identity in package.identities if identity.os in names)
            plugins.append(replace(package, systems=systems, identities=identities))
    monkeypatch.setitem(vars(registry), "PLUGINS", tuple(plugins))
    return registry.Registry(Role.AUDITOR)


@pytest.mark.parametrize("alias,canonical", ALIASES.items())
def test_alias_and_pinned_branch(rules, alias, canonical):
    assert dict(rules.aliases) == ALIASES
    assert platforms.normalize(alias) == rules.aliases[alias] == canonical
    operation = Operation(Role.AUDITOR, platforms.normalize(alias), "probe")
    for model, build, expected in (("M", "02", "model"), ("N", "02", "pair"), ("N", "01", "build")):
        fields = dict(model=model, version="1", build=build)
        assert rules.select(operation, **fields).variant.name == expected
        resources = PluginResources(alias, session=object())
        with rules.pin(operation, nullcontext(resources), **fields) as invoke:
            target, session, selected = invoke(None)
            assert target == alias and session is resources.session and selected.name == expected
    for model, build, failure in ((None, None, MissingOperation), ("N", None, MissingOperation),
                                  ("X", "02", MissingOperation), ("M", "01", AmbiguousOperation)):
        with pytest.raises(failure) as caught:
            rules.select(operation, model=model, version="1", build=build)
        assert caught.value.operation == operation
