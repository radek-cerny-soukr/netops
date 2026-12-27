"""EOS rules and strict projection of their evidence."""

from collections.abc import Iterable
from contextlib import suppress
from functools import cache, partial
from pathlib import Path

from netops_core import api, domain_schema
from netops_core.domain import Role
from netops_core.platforms import MANIFEST
from netops_core.rules import Catalog, CatalogError, RuleEngine

from .. import OS


@cache
def _rules(key):
    from .checks_arista_eos import checks

    catalog = Catalog(Path(__file__).with_name("catalog") / f"{key}.json")
    engine = RuleEngine({key: catalog}, checks(), domain_schema)
    return tuple((rule.id, engine.checks[rule.check]) for rule in engine.load_catalog(key))


def _rule(check, resources, request):
    if not isinstance(request, api.RuleRequest):
        raise TypeError("invalid Auditor rule request")
    if check.audit_context or check.contextual:
        return check.function(request.tree, request.argument)
    return check.function(request.tree)


def _disclosure(resources, request):
    if not isinstance(request, api.AuditDisclosure):
        raise TypeError("invalid Auditor disclosure request")
    from netops_core.disclosure_channels import FACTS, UNCLASSIFIED, opaque, same

    if request.value == "" or request.field in {"count", "expected_vlan", "level", "reason", "vlan"}:
        return same(request.value, FACTS, FACTS)
    return opaque(request.value, UNCLASSIFIED)


def auditor(os: str) -> Iterable[api.Capability]:
    if os != OS:
        raise KeyError(os)
    yield api.Capability(Role.AUDITOR, api.CapabilityKind.DISCLOSURE, "disclosure", handler=_disclosure)
    # Only discovery is optional. The Auditor still loads requested catalogs and validates the full set.
    rules = ()
    with suppress(CatalogError, OSError):
        rules = _rules(MANIFEST[os].auditor)
    for rule_id, check in rules:
        yield api.Capability(Role.AUDITOR, api.CapabilityKind.RULE, rule_id, handler=partial(_rule, check))
