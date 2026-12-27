"""Fixed Auditor contributions for the adapted families. The role owns I/O and evaluation."""

from __future__ import annotations

from collections.abc import Callable
from functools import partial

from netops_core import api, legacy
from netops_core.api import Family, PluginResources
from netops_core.domain import Operation, Role, Variant
from netops_core.platforms import MANIFEST
from netops_core.registry import Handler, Registry

RuleRequest = api.RuleRequest
DisclosureRequest = api.AuditDisclosure


def _rule(function: Callable, takes_argument: bool, resources: PluginResources, request: RuleRequest):
    if takes_argument:
        return function(request.tree, request.argument)
    return function(request.tree)


def _project(function: Callable, key: str, resources: PluginResources, request: DisclosureRequest):
    return function(key, request.finding, request.field, request.value)


def _load_catalog(function: Callable, key: str, resources: PluginResources, request: object):
    return function(key)


def _bind(adapter: Callable, function: Callable, *arguments) -> Handler:
    if not callable(function):
        raise ValueError("missing Auditor implementation")
    return partial(adapter, function, *arguments)


def start() -> Registry:
    """Load each adapted catalog once and let Core check both sides of the binding set."""
    from . import disclosure, engine

    systems = {spec.os: spec.auditor for spec in MANIFEST.values()
               if spec.auditor is not None and Family[spec.vendor.upper()].adapted}
    catalogs = {}
    unavailable = {}
    for key in dict.fromkeys(systems.values()):
        try:
            catalogs[key] = engine.load_catalog(key)
        except (engine.CatalogError, OSError):
            # Core requires a nonempty declaration for each adapted key. Keep a strict catalog
            # lookup for this key, without advertising any rules that were not loaded.
            unavailable[key] = (api.Capability(Role.AUDITOR, api.CapabilityKind.QUERY, "load_catalog"),)
    bindings = {}
    variant = Variant().name
    for os, key in systems.items():
        bindings[Operation(Role.AUDITOR, os, "disclosure"), variant] = _bind(_project, disclosure.project_value, key)
        if key in unavailable:
            bindings[Operation(Role.AUDITOR, os, "load_catalog"), variant] = _bind(_load_catalog, engine.load_catalog, key)
            continue
        for rule in catalogs[key]:
            check = engine.rule_engine().checks[rule.check]
            takes_argument = check.audit_context or check.contextual
            bindings[Operation(Role.AUDITOR, os, rule.id), variant] = _bind(
                _rule, check.function, takes_argument,
            )
    return Registry(Role.AUDITOR, bindings, catalogs={**legacy.auditor(catalogs), **unavailable})
