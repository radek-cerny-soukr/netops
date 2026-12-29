"""Cisco audit rules, shared IOS catalogue and evidence projection."""

from collections.abc import Iterable
from functools import cache, partial

from netops_core import api, domain_schema
from netops_core.domain import Role
from netops_core.platforms import MANIFEST
from netops_core.rules import CatalogError, RuleEngine, rule_handler as _rule

from . import uaudit


@cache
def _engine():
    catalogs, checks = uaudit.catalog_checks()
    return RuleEngine(catalogs, checks, domain_schema)


@cache
def _rules(key):
    engine = _engine()
    return tuple((rule.id, engine.checks[rule.check]) for rule in engine.load_catalog(key))


def _load_catalog(key, resources, request):
    return _engine().load_catalog(key)


def _disclosure(key, resources, request):
    if not isinstance(request, api.AuditDisclosure):
        raise TypeError("invalid Auditor disclosure request")
    from netops_core.disclosure_channels import FACTS, UNCLASSIFIED, opaque, same

    if request.value == "" or uaudit.EVIDENCE_CLASSES[key].get(request.field) == FACTS:
        return same(request.value, FACTS, FACTS)
    return opaque(request.value, UNCLASSIFIED)


def auditor(os: str) -> Iterable[api.Capability]:
    key = MANIFEST[os].auditor
    yield api.Capability(Role.AUDITOR, api.CapabilityKind.DISCLOSURE, "disclosure",
                         handler=partial(_disclosure, key))
    try:
        rules = _rules(key)
    except (CatalogError, OSError):
        # Keep a strict lookup for unavailable catalogues without advertising their rules.
        yield api.Capability(Role.AUDITOR, api.CapabilityKind.QUERY, "load_catalog",
                             handler=partial(_load_catalog, key))
        return
    for name, check in rules:
        yield api.Capability(Role.AUDITOR, api.CapabilityKind.RULE, name, handler=partial(_rule, check))
