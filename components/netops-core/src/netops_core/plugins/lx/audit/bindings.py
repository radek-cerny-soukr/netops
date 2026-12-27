"""Auditor declarations in rule catalogue order for Linux."""

from contextlib import suppress
from functools import cache, partial
from pathlib import Path

from netops_core import domain_schema
from netops_core.api import Capability, CapabilityKind as Kind
from netops_core.domain import Role
from netops_core.platforms import MANIFEST
from netops_core.rules import Catalog, CatalogError, RuleEngine

# Evidence fields shown verbatim: values the Auditor parsed from a known setting or derived itself.
FACT_FIELDS = frozenset({"algorithms", "chains", "count", "mode", "owner", "process", "seconds", "service", "state",
                         "tries", "uid", "value"})


@cache
def _engine(key):
    """The rule engine of the layer (Auditor catalogue key): its catalogue and its checks."""
    from . import checks_linux

    catalog = Catalog(Path(__file__).with_name("catalog") / f"{key}.json")
    return RuleEngine({key: catalog}, checks_linux.checks(), domain_schema)


@cache
def _rules(key):
    return {rule.id: rule for rule in _engine(key).load_catalog(key)}


def _rule(key, rule_id, resources, request):
    # The check of the rule on the tree, with the argument the rule engine selected (policy or audit context).
    check = _engine(key).checks[_rules(key)[rule_id].check]
    if check.audit_context or check.contextual:
        return check.function(request.tree, request.argument)
    return check.function(request.tree)


def _disclosure(resources, request):
    from netops_core.disclosure_channels import FACTS, OPAQUE, UNCLASSIFIED, opaque, same

    from .l1_linux import RAW_FILE_EVIDENCE

    if request.value == "" or request.field in FACT_FIELDS:
        return same(request.value, FACTS, FACTS)
    return opaque(request.value, OPAQUE if request.field == RAW_FILE_EVIDENCE else UNCLASSIFIED)


def auditor(os):
    """The Auditor capabilities: `disclosure`, then the rules of the catalogue."""
    key = MANIFEST[os].auditor
    yield Capability(Role.AUDITOR, Kind.DISCLOSURE, "disclosure", handler=_disclosure)
    # Only discovery is optional. The Auditor still loads requested catalogs and validates the full set.
    rules = ()
    with suppress(CatalogError, OSError):
        rules = _rules(key)
    for rule_id in rules:
        yield Capability(Role.AUDITOR, Kind.RULE, rule_id, handler=partial(_rule, key, rule_id))
