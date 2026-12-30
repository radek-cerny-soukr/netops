"""The management rules of the audit policy: hits, states and coverage, shared by the Auditor and the Admin.

The roles supply the checks from their registry: the FortiOS checks of the Fortinet rule engine (`fortios_checks`)
and the Switch Engine module of the Extreme audit layer (`management_exos`). This module imports no plugin.
"""
from __future__ import annotations

from collections.abc import Mapping
from contextlib import nullcontext
from dataclasses import dataclass
from types import ModuleType

from . import api, registry
from .host import converting_errors
from .rules import EVALUATED, POLICY_NOT_CONFIGURED, CheckError

_ft = registry.layer(api.Family.FORTINET, "audit.management")
FORTIOS_PREFIX = _ft.FORTIOS_PREFIX


def fortios_checks(engine) -> dict:
    """The Admin gate and configuration validator use the same catalogue view."""
    return _ft.catalog_checks(engine)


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
        return _ft.rule_names(self.fortios) | self.exos.rule_names()

    def _binding(self, platform):
        # Only the native checks need error conversion. Keep it active while iterating hits.
        if _ft.handles(platform):
            return converting_errors(_check_error), self.fortios.__getitem__
        return nullcontext(), self.exos.management_check

    def hits(self, platform, name, tree, policy=None):
        policy = policy or {}
        context, check = self._binding(platform)
        with context:
            yield from check(name).function(tree, policy)

    def rule_status(self, platform, name, tree, policy=None) -> tuple:
        context, check = self._binding(platform)
        with context:
            return check(name).status(tree, policy or {})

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
