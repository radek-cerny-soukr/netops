"""Public limits and the contract between the overview coordinator and platform adapters.

The classes (`Scope`, `ReadSpec`, `ReadResult`, `DeviceFacts`), the reason codes, the fact fields and the limits of the
page are the Core's (`netops_core.domain_schema`, `netops_core.read.overview`): the Core functions of the overview
check `isinstance` against these very classes. The role defines the tool arguments and combines the identity
queries and REST tools declared by the plugins."""

from __future__ import annotations

import re

from netops_core.api import Family
from netops_core.registry import layer
from netops_core.domain_schema import (  # noqa: F401
    DeviceFacts, ReadResult, ReadSpec, Scope, expiry_state, missing, refused_lines,
)
from netops_core.read.overview import (  # noqa: F401
    FACT_FIELDS, MAX_DETAILS, MAX_OUTPUT, MAX_TARGETS, READ_SECONDS, REASONS, TARGET_SECONDS, blank_device,
    encoded_size, utc_now,
)

from .. import deferred, plugin_host

MAX_MESSAGE = 4 * 1024 * 1024
DEFAULT_TIMEOUT = 45
MAX_PARALLEL = 4
# Without an explicit limit one page runs at most one parallel round, so every target
# starts when the page starts and the page fits the default request budget.
DEFAULT_LIMIT = MAX_PARALLEL
ALIAS_PATTERN = r"^[^\x00-\x20\x7f]+$"

ARGUMENTS = frozenset({"targets", "groups", "inventory_groups", "limit", "after", "timeout_seconds"})


@deferred.once
def _identity_queries():
    return {
        **plugin_host.family_layer("linux", "read.overview_rules").IDENTITY_QUERIES,
        **plugin_host.family_layer("fortinet", "read.overview_rules").IDENTITY_QUERIES,
        **plugin_host.family_layer("ruckus_unleashed", "read.overview_rules").IDENTITY_QUERIES,
        **plugin_host.family_layer("exos", "read.overview_rules").IDENTITY_QUERIES,
        **plugin_host.family_layer("cisco_ios", "read.overview_rules").IDENTITY_QUERIES,
        **layer(Family.ARISTA, "read.hdiag").IDENTITY_QUERIES,
        **layer(Family.JUNIPER, "read.hdiag").IDENTITY_QUERIES,
    }


@deferred.once
def _rest_tools():
    return plugin_host.family_layer("fortinet", "read.overview_rules").REST_TOOLS


def with_identity(scope: Scope, specs: tuple[ReadSpec, ...]) -> tuple[ReadSpec, ...]:
    if not isinstance(specs, tuple):
        raise ValueError("overview plan must be a tuple")
    query = _identity_queries()[scope.platform]
    if specs and not isinstance(specs[0], ReadSpec):
        raise ValueError("invalid overview identity declaration")
    if (specs and specs[0].transport == "ssh" and specs[0].query == query
            and not specs[0].parameters and not specs[0].requires):
        plan = specs
    else:
        plan = (ReadSpec("identity", query, ("identity",)), *specs)
    seen = set()
    for spec in plan:
        if (not isinstance(spec, ReadSpec) or not re.fullmatch(r"[a-zA-Z0-9_:.\-]{1,128}", spec.id)
                or spec.id in seen
                or not spec.fields or not set(spec.requires) <= seen
                or spec.transport not in ("ssh", "https")
                or type(spec.cost) is not int or not 1 <= spec.cost <= 30):
            raise ValueError("invalid overview read declaration")
        seen.add(spec.id)
    return plan


__getattr__ = deferred.attributes(__name__, IDENTITY_QUERIES=_identity_queries, REST_TOOLS=_rest_tools)
