from __future__ import annotations

from netops_core.config import audit_policy
from netops_core.config.audit_policy import (  # noqa: F401 (FORTISWITCH_INTENT, PORT_PROTECTION_PLATFORMS: callers)
    EXOS_RULES, FORTISWITCH_INTENT, PORT_PROTECTION_PLATFORMS,
)
from netops_core.config.policy import MAX_POLICY_BYTES, SYSLOG_LEVELS, PolicyError, policy_digest  # noqa: F401

from .engine import EVALUATED, NOT_EVALUATED, POLICY_NOT_CONFIGURED, CheckError
from .platforms import PLATFORMS, public_id, rules_key
from .plugin_host import capability, converting, xt_layer

FORTISWITCH_SERIAL = capability("serial", "fortiswitch")
checks_fortiadc = capability("checks_fortiadc", "fortiadc")
CERTIFICATE_WARNING_FIELD = checks_fortiadc.CERTIFICATE_WARNING_FIELD
MAX_CERTIFICATE_WARNING_DAYS = checks_fortiadc.MAX_CERTIFICATE_WARNING_DAYS
# The Switch Engine (EXOS) rules of this module and their checks management_exos_* are in the audit layer of the
# Extreme plugin (through the registry); the rule engine takes the checks from there (engine.rule_engine).
_management_exos = xt_layer("audit.management_exos")


def _fortios_checks():
    engine = capability("rule_engine", "fortios")
    prefix = "fortios.management."
    return {rule.id.removeprefix(prefix): engine.checks[rule.check] for rule in engine.load_catalog("fortios")
            if rule.id.startswith(prefix)}


_FORTIOS = _fortios_checks()
RULES = {
    "fortios": tuple(_FORTIOS),
    "exos": EXOS_RULES,
}


FACTS = audit_policy.PolicyFacts(
    frozenset(PLATFORMS), RULES, CERTIFICATE_WARNING_FIELD, MAX_CERTIFICATE_WARNING_DAYS, FORTISWITCH_SERIAL,
)


def _policy_platform(platform):
    """A rule-engine catalogue key, a public Auditor ID or an alias -> the public ID of the policy (others as given)."""
    return public_id(rules_key(platform) or platform)


def validate_policy(data, platform):
    return audit_policy.validate_policy(data, _policy_platform(platform), FACTS)


def validate_intent(intent, platform):
    return audit_policy.validate_intent(intent, _policy_platform(platform), FACTS)


def load_policy(path, platform):
    return audit_policy.load_policy(path, _policy_platform(platform), FACTS)


def load_audit_policy(path, platform):
    return audit_policy.load_audit_policy(path, _policy_platform(platform), FACTS)


def hits(platform, name, tree, policy=None):
    policy = policy or {}
    if platform == "fortios":
        with converting(default=CheckError):
            yield from _FORTIOS[name].function(tree, policy)
    else:
        yield from _management_exos._exos(name, tree, policy)


def rule_status(platform, name, tree, policy=None) -> tuple:
    if platform == "fortios":
        with converting(default=CheckError):
            return _FORTIOS[name].status(tree, policy or {})
    return _management_exos._exos_status(name, tree, policy or {})


def coverage(platform, tree, policy=None):
    result = {}
    for name in RULES[platform]:
        state, reason = rule_status(platform, name, tree, policy)
        if state == EVALUATED:
            result[name] = "evaluated"
        elif reason == POLICY_NOT_CONFIGURED:
            result[name] = "not-configured"
        else:
            result[name] = "not-evaluated"
    return result
