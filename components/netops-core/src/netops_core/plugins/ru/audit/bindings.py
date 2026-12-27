"""Auditor declarations in rule catalogue order. Unleashed and ZoneFlex share one catalogue and its checks."""

from contextlib import suppress
from functools import cache, partial
from pathlib import Path

from netops_core import domain_schema
from netops_core.api import Capability, CapabilityKind as Kind
from netops_core.domain import Role
from netops_core.platforms import MANIFEST
from netops_core.rules import Catalog, CatalogError, RuleEngine


@cache
def _engine(key):
    """The rule engine of the layer (Auditor catalogue key): its catalogue and its checks."""
    from . import checks_ruckus

    catalog = Catalog(Path(__file__).with_name("catalog") / f"{key}.json")
    return RuleEngine({key: catalog}, checks_ruckus.checks(), domain_schema)


@cache
def _rules(key):
    return {rule.id: rule for rule in _engine(key).load_catalog(key)}


def _rule(key, rule_id, resources, request):
    # The check of the rule on the tree, with the argument the rule engine selected (policy or audit context).
    check = _engine(key).checks[_rules(key)[rule_id].check]
    if check.audit_context or check.contextual:
        return check.function(request.tree, request.argument)
    return check.function(request.tree)


def _disclosure(key, resources, request):
    from netops_core.disclosure_channels import FACTS, UNCLASSIFIED, opaque, same

    from .disclosure_ruckus import _ruckus_value

    if request.value == "":
        return same(request.value, FACTS, FACTS)
    # `code` is the one evidence field of the catalogue: a configuration value. The strict layer knows the shared
    # catalogue by the first inventory OS that uses it.
    if request.field == "code":
        first = next(os for os, spec in MANIFEST.items() if spec.auditor == key)
        return _ruckus_value(request.finding, request.value, {key: first})
    return opaque(request.value, UNCLASSIFIED)


def auditor(os):
    """The Auditor capabilities of one OS: `disclosure`, then the rules of the shared catalogue."""
    key = MANIFEST[os].auditor
    yield Capability(Role.AUDITOR, Kind.DISCLOSURE, "disclosure", handler=partial(_disclosure, key))
    # Only discovery is optional. The Auditor still loads requested catalogs and validates the full set.
    rules = ()
    with suppress(CatalogError, OSError):
        rules = _rules(key)
    for rule_id in rules:
        yield Capability(Role.AUDITOR, Kind.RULE, rule_id, handler=partial(_rule, key, rule_id))
