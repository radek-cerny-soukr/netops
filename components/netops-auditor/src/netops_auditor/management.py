from __future__ import annotations

from netops_core.audit_management import ManagementRules, fortios_checks
from netops_core.config import audit_policy
from netops_core.config.audit_policy import (  # noqa: F401 (FORTISWITCH_INTENT, PORT_PROTECTION_PLATFORMS: callers)
    FORTISWITCH_INTENT, PORT_PROTECTION_PLATFORMS,
)
from netops_core.config.policy import MAX_POLICY_BYTES, SYSLOG_LEVELS, PolicyError, policy_digest  # noqa: F401

from .platforms import PLATFORMS, public_id, rules_key
from .plugin_host import capability, xt_layer

FORTISWITCH_SERIAL = capability("serial", "fortiswitch")
checks_fortiadc = capability("checks_fortiadc", "fortiadc")
CERTIFICATE_WARNING_FIELD = checks_fortiadc.CERTIFICATE_WARNING_FIELD
MAX_CERTIFICATE_WARNING_DAYS = checks_fortiadc.MAX_CERTIFICATE_WARNING_DAYS
# The management rules run in Core (audit_management) over the checks of the plugins, taken through the registry.
MANAGEMENT = ManagementRules(fortios_checks(capability("rule_engine", "fortios")),
                             xt_layer("audit.management_exos"))
RULES = MANAGEMENT.names
hits, rule_status, coverage = MANAGEMENT.hits, MANAGEMENT.rule_status, MANAGEMENT.coverage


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
