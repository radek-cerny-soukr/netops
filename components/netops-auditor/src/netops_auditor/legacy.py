"""Fixed Auditor contributions for the adapted families. The role owns I/O and evaluation."""

from __future__ import annotations

from collections.abc import Callable, Mapping
from dataclasses import dataclass
from functools import partial

from netops_core import legacy, rules
from netops_core.api import Family, PluginResources
from netops_core.domain import Operation, Role, Variant
from netops_core.platforms import MANIFEST
from netops_core.registry import Handler, Registry

from . import disclosure, engine


@dataclass(frozen=True, slots=True, repr=False)
class RuleRequest:
    """RuleEngine already selected the policy or audit context for this check."""

    tree: object
    argument: rules.AuditContext | dict | None = None


@dataclass(frozen=True, slots=True, repr=False)
class DisclosureRequest:
    finding: Mapping[str, object]
    field: str
    value: str


def _rule(function: Callable, takes_argument: bool, resources: PluginResources, request: RuleRequest):
    if takes_argument:
        return function(request.tree, request.argument)
    return function(request.tree)


def _project(function: Callable, key: str, resources: PluginResources, request: DisclosureRequest):
    return function(key, request.finding, request.field, request.value)


def _bind(adapter: Callable, function: Callable, *arguments) -> Handler:
    if not callable(function):
        raise ValueError("missing Auditor implementation")
    return partial(adapter, function, *arguments)


def start() -> Registry:
    """Load each adapted catalog once and let Core check both sides of the binding set."""
    systems = {spec.os: spec.auditor for spec in MANIFEST.values()
               if spec.auditor is not None and Family[spec.vendor.upper()].adapted}
    catalogs = {key: engine.load_catalog(key) for key in dict.fromkeys(systems.values())}
    bindings = {}
    variant = Variant().name
    for os, key in systems.items():
        bindings[Operation(Role.AUDITOR, os, "disclosure"), variant] = _bind(_project, disclosure.project_value, key)
        for rule in catalogs[key]:
            check = engine.rule_engine().checks[rule.check]
            takes_argument = check.audit_context or check.contextual
            bindings[Operation(Role.AUDITOR, os, rule.id), variant] = _bind(
                _rule, check.function, takes_argument,
            )
    return Registry(Role.AUDITOR, bindings, catalogs=legacy.auditor(catalogs))
