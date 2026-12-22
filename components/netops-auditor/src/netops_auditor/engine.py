"""Bind the Auditor's adapted checks and native Fortinet catalogs to the shared rule engine."""
from __future__ import annotations

from functools import cache
import logging
from pathlib import Path

from netops_core import domain_schema, rules
from netops_core.domain import Operation, Role
from netops_core.rules import (
    EVALUATED, NOT_EVALUATED, POLICY_NOT_CONFIGURED, RULE_STATES, SECTION_MISSING, UNSUPPORTED,
    AuditContext, CatalogError, CheckError, Rule, section_missing,
)

from .platforms import PLATFORMS
from .plugin_host import capability, converting, native_registry, xt_layer

CATALOG_DIR = Path(__file__).parent / "catalog"
# The catalogues in the audit layer of the Extreme plugin, by the layer module next to them (through the registry).
XT_CATALOGS = {"exos": "audit.checks_exos", "fabric-engine": "audit.checks_fabric_engine"}
LEGACY_CATALOGS = frozenset({"exos", "fortiadc", "fortios"})
UNTERMINATED_UPM = "unterminated-upm-profile"
_ADAPTED = {}


def check(name, contextual=False, status=None, **options):
    """Record a declaration from a fixed, adapted platform module."""
    def register(function):
        if rule_engine.cache_info().currsize:
            raise CheckError("rule engine already assembled, cannot register check %s" % name)
        if name in _ADAPTED:
            raise CheckError("duplicate check %s" % name)
        _ADAPTED[name] = rules.Check(name, function, contextual, status, **options)
        return function

    return register


@cache
def rule_engine():
    # The adapted modules declare checks via @check. Import them only after the
    # role's policy and check registration functions are available.
    from . import (  # noqa: F401
        checks_arista_eos, checks_cisco_ios, checks_cisco_nxos,
        checks_juniper_junos, checks_linux, checks_ruckus, management,
    )

    registry = native_registry()
    catalogs = {}
    # The Switch Engine (EXOS) and Fabric Engine (VOSS) checks, the management_exos_* checks included, are declared
    # by the audit layer of the Extreme plugin (through the registry).
    checks = [*xt_layer("audit.management_exos").declarations(), *_ADAPTED.values(),
              *xt_layer("audit.checks_exos").checks(), *xt_layer("audit.checks_fabric_engine").checks()]
    for name in PLATFORMS:
        operation = Operation(Role.AUDITOR, name, "rule_engine")
        if operation in registry.operations:
            contribution = capability("rule_engine", name)
            catalogs[name] = contribution.catalogs[name]
            checks.extend(contribution.checks.values())
        else:
            directory = (Path(xt_layer(XT_CATALOGS[name]).__file__).parent / "catalog" if name in XT_CATALOGS
                         else CATALOG_DIR)
            catalogs[name] = rules.Catalog(directory / f"{name}.json", legacy=name in LEGACY_CATALOGS)
    return rules.RuleEngine(catalogs, checks, domain_schema)


def registered_checks():
    return rule_engine().registered_checks()


def catalog_path(platform):
    return rule_engine().catalog_path(platform)


def run_platform(rules_version):
    return rule_engine().run_platform(rules_version)


def available_platforms(*, require_all=False):
    return rule_engine().available_platforms(require_all=require_all, logger=logging.getLogger(__name__))


def load_catalog(platform):
    return load_catalog_digest(platform)[0]


def load_catalog_digest(platform):
    return rule_engine().load_catalog_digest(platform)


@converting(default=CheckError)
def is_required(rule, context):
    return rule_engine().is_required(rule, context)


@converting(default=CheckError)
def evaluate(tree, tenant, device, rules, policy=None, *, context=None):
    gap = UNTERMINATED_UPM if getattr(tree, "unterminated_upm", False) else None
    return rule_engine().evaluate(tree, tenant, device, rules, policy, context=context, snapshot_gap=gap)


def run(tree, tenant, device, rules, policy=None):
    return evaluate(tree, tenant, device, rules, policy)[0]
