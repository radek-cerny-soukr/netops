"""Auditor declarations in rule catalogue order for Switch Engine (EXOS) and Fabric Engine (VOSS)."""

from contextlib import suppress
from functools import cache, partial
from pathlib import Path

from netops_core import domain_schema
from netops_core.api import Capability, CapabilityKind as Kind
from netops_core.domain import Role
from netops_core.platforms import MANIFEST
from netops_core.rules import Catalog, CatalogError, RuleEngine

# The operating systems of the audit layer (canonical OS names).
SYSTEMS = ("exos", "fabric_engine")
# Catalogues with rule ids of the legacy form (the Auditor reads the exos catalogue the same way).
LEGACY_CATALOGS = frozenset({"exos"})


@cache
def _engine(key):
    """The rule engine of one catalogue of the layer (Auditor catalogue key): its catalogue and its checks."""
    if key == "exos":
        from . import checks_exos, management_exos

        checks = (*management_exos.declarations(), *checks_exos.checks())
    elif key == "fabric-engine":
        from . import checks_fabric_engine

        checks = checks_fabric_engine.checks()
    else:
        raise KeyError(key)
    catalog = Catalog(Path(__file__).with_name("catalog") / f"{key}.json", legacy=key in LEGACY_CATALOGS)
    return RuleEngine({key: catalog}, checks, domain_schema)


@cache
def _rules(key):
    return {rule.id: rule for rule in _engine(key).load_catalog(key)}


def _rule(key, rule_id, resources, request):
    # The check of the rule on the tree, with the argument the rule engine selected (policy or audit context).
    check = _engine(key).checks[_rules(key)[rule_id].check]
    if check.audit_context or check.contextual:
        return check.function(request.tree, request.argument)
    return check.function(request.tree)


@cache
def _evidence_fields(key):
    return frozenset(field for rule in _rules(key).values() for field in rule.evidence_fields)


def _disclosure(key, resources, request):
    from netops_core.disclosure_channels import FACTS, UNCLASSIFIED, opaque, same
    from netops_core.disclosure_strict import project

    value, field = request.value, request.field
    if value == "":
        return same(value, FACTS, FACTS)
    if key == "exos" and field == "command":
        return project(key, "config", value)
    # Only the existing factual fields can be displayed verbatim, even if a future rule adds evidence.
    if field in {"code", "count", "dictionary", "field", "reason", "state"} and field in _evidence_fields(key):
        return same(value, FACTS, FACTS)
    return opaque(value, UNCLASSIFIED)


def auditor(os):
    """The Auditor capabilities of one OS of the audit layer: `disclosure`, then the rules of its catalogue."""
    key = MANIFEST[os].auditor
    yield Capability(Role.AUDITOR, Kind.DISCLOSURE, "disclosure", handler=partial(_disclosure, key))
    # Only discovery is optional. The Auditor still loads requested catalogs and validates the full set.
    rules = ()
    with suppress(CatalogError, OSError):
        rules = _rules(key)
    for rule_id in rules:
        yield Capability(Role.AUDITOR, Kind.RULE, rule_id, handler=partial(_rule, key, rule_id))
