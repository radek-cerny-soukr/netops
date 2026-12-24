"""The management rules of the audit policy: hits, states and coverage, shared by the Auditor and the Admin.

The roles supply the checks from their registry: the FortiOS checks of the Fortinet rule engine (`fortios_checks`)
and the Switch Engine module of the Extreme audit layer (`management_exos`). This module imports no plugin.
"""
from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from types import ModuleType

from . import api
from .config.audit_policy import EXOS_RULES
from .host import converting_errors
from .rules import EVALUATED, POLICY_NOT_CONFIGURED, CheckError

FORTIOS_PREFIX = "fortios.management."


def fortios_checks(engine) -> dict:
    """The management rule names of a FortiOS rule engine and their checks, in catalogue order."""
    return {rule.id.removeprefix(FORTIOS_PREFIX): engine.checks[rule.check] for rule in engine.load_catalog("fortios")
            if rule.id.startswith(FORTIOS_PREFIX)}


def _check_error(error):
    if isinstance(error, api.CheckError):
        return CheckError(*error.args)
    return CheckError(str(error)) if type(error) is api.PluginError else None


@dataclass(frozen=True)
class ManagementRules:
    fortios: Mapping     # rule name -> check
    exos: ModuleType     # the Extreme audit layer management_exos

    @property
    def names(self) -> dict:
        """Platform -> the management rules a policy may require."""
        return {"fortios": tuple(self.fortios), "exos": EXOS_RULES}

    def hits(self, platform, name, tree, policy=None):
        policy = policy or {}
        if platform == "fortios":
            with converting_errors(_check_error):
                yield from self.fortios[name].function(tree, policy)
        else:
            yield from self.exos._exos(name, tree, policy)

    def rule_status(self, platform, name, tree, policy=None) -> tuple:
        if platform == "fortios":
            with converting_errors(_check_error):
                return self.fortios[name].status(tree, policy or {})
        return self.exos._exos_status(name, tree, policy or {})

    def coverage(self, platform, tree, policy=None) -> dict:
        result = {}
        for name in self.names[platform]:
            state, reason = self.rule_status(platform, name, tree, policy)
            if state == EVALUATED:
                result[name] = "evaluated"
            elif reason == POLICY_NOT_CONFIGURED:
                result[name] = "not-configured"
            else:
                result[name] = "not-evaluated"
        return result
