"""One ordered set of Junos checks shared by both inventory systems."""

from collections.abc import Iterable
from contextlib import suppress
from functools import cache, partial
from pathlib import Path

from netops_core import api, domain_schema
from netops_core.domain import Operation, Role
from netops_core.platforms import MANIFEST
from netops_core.rules import Catalog, CatalogError, RuleEngine

from ..bindings import validate


@cache
def _rules(key):
    from .checks_juniper_junos import checks

    catalog = Catalog(Path(__file__).with_name("catalog") / f"{key}.json")
    engine = RuleEngine({key: catalog}, checks(), domain_schema)
    return tuple((rule.id, engine.checks[rule.check]) for rule in engine.load_catalog(key))


def _rule(operation, check, resources, request):
    validate(resources, operation)
    if not isinstance(request, api.RuleRequest):
        raise TypeError("invalid Auditor rule request")
    if check.audit_context or check.contextual:
        return check.function(request.tree, request.argument)
    return check.function(request.tree)


def _disclosure(operation, resources, request):
    validate(resources, operation)
    if not isinstance(request, api.AuditDisclosure):
        raise TypeError("invalid Auditor disclosure request")
    from netops_core.disclosure_channels import FACTS, UNCLASSIFIED, opaque, same

    if request.value == "" or request.field in {"count", "state"}:
        return same(request.value, FACTS, FACTS)
    return opaque(request.value, UNCLASSIFIED)


def auditor(os: str) -> Iterable[api.Capability]:
    role = Role.AUDITOR
    yield api.Capability(role, api.CapabilityKind.DISCLOSURE, "disclosure",
                         handler=partial(_disclosure, Operation(role, os, "disclosure")))
    # Only discovery is optional. The Auditor still loads requested catalogs and validates the full set.
    rules = ()
    with suppress(CatalogError, OSError):
        rules = _rules(MANIFEST[os].auditor)
    for name, check in rules:
        yield api.Capability(role, api.CapabilityKind.RULE, name,
                             handler=partial(_rule, Operation(role, os, name), check))
