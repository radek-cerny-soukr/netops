"""Registration of the Helper tools that read many targets or the Helper's own snapshot store.

One table drives the proxy (planning, authorization, accounting, deadlines, cancellation, strict schemas), the
gateway worker and the server, so a branch that names a tool cannot forget a sibling of the same kind.

The six tools added for history, backups, topology and clients are implemented by their packages. A tool is
published (listed by tools/list and accepted by the proxy) only when the implementation and all required
scope planners accept the positional arguments below.

Implementation signatures:
    multi-target and disk tools: TOOLS[name](plan, arguments, cancelled, deadline) -> dict
        plan = {"remaining_ms", "started_at", "rows", "selection", "secrets"} built by the proxy; every row is
        {"target", "platform", "reason", "context", "steps"} and every step {"spec", "reason"[, "retry_after_seconds"]}
        with the spec as planned (below) plus the reserved "cost". Disk modes reserve nothing; their steps list the
        reads that the current policy would authorize, which is the scope a stored snapshot must still fall into.
    single-target tools (config_backup, config_drift): TOOLS[name](auth, arguments) -> dict
    planners: PLANNERS[name](scope, arguments) -> list of step specs {"id", "tool", "arguments"} where tool is
        "switch_read" (without target and paging), "ssh_read" (platform, query, parameters), or
        "wifi_clients" (empty arguments); scope is overview.model.Scope of the target.
    The proxy adds a concrete sources list and command cost to each accepted spec.
    Live consumers use engine.read_planned_step(auth, spec, cancelled, deadline). A caller that reads several
    steps for one target can group them within engine.planned_reads(auth, cancelled, deadline).
    Store consumers pass the current spec, including sources, to history.store.read. Store source_scope and
    the separate session count come from the live result.
"""

from __future__ import annotations

import re
from typing import Any

from netops_core import progress_tools, tools
from netops_core.platforms import MANIFEST
from netops_core.tools import (  # noqa: F401 (shared registration tables and planner error)
    CONFIGURATION_TOOLS, DISK_TOOLS, MULTI_TARGET, NEW_TOOLS, SCOPE_PLANNERS, PlanArgumentError,
)

from . import backup, clients, deferred, history, plugin_host, topology

# Multi-target device reads and the most device reads (rate-limit slots) one call reserves on one target.
if set(MULTI_TARGET) != progress_tools.TARGET_PROGRESS:
    raise RuntimeError("the multi-target tools differ from netops_core.progress_tools")


_CAP_LAYER_BY_VENDOR = {
    "arista": "read.hproxy",
    "cisco": "read.proxy",
    "extreme": "read.topology_exos",
    "fortinet": "read.topology_fortinet",
    "juniper": "read.hproxy",
}
_COMMAND_CAP_LAYERS = {
    spec.helper: _CAP_LAYER_BY_VENDOR[spec.vendor] for spec in MANIFEST.values()
    if spec.helper and spec.vendor in _CAP_LAYER_BY_VENDOR
}


def multi_target_command_cap(tool: str, platform: str) -> int:
    """Maximum reservation for one target, in commands including identity checks."""
    default = MULTI_TARGET[tool]
    name = _COMMAND_CAP_LAYERS.get(platform)
    if tool != "topology" or name is None:
        return default
    layer = plugin_host.family_layer(platform, name)
    if layer is None:
        raise KeyError((platform, name))
    # Cisco registers its proxy before it supplies the topology hook.
    if name == "read.proxy" and "command_cap" not in vars(layer):
        return default
    cap = layer.command_cap(tool, platform)
    return default if cap is None else cap


SNMP_TOOLS = frozenset({"snmp_get", "snmp_walk"})
PACKAGES = {
    "history_capture": history, "history_changes": history,
    "config_backup": backup, "config_drift": backup,
    "topology": topology, "client_inventory": clients,
}
# Store-backed multi-target tools: the proxy plans and authorizes every selected target, the server reads the store.
DISK_SELECTION_TOOLS = frozenset({"history_changes", "client_inventory"})
# Tools whose public input schema refuses undeclared properties in the proxy and in the gateway worker.
STRICT_SCHEMA_TOOLS = frozenset({"network_overview", "switch_read", "snmp_walk", *NEW_TOOLS})
# Tools that report progress per processed target or device read.
PROGRESS_TOOLS = progress_tools.TARGET_PROGRESS
# Calls that may run for minutes: device-wide configuration captures.
CONFIGURATION_CALL_SECONDS = 650
LONG_TOOLS = frozenset({"config_backup", "config_drift"})
TOPOLOGY_SOURCES = ("snapshot", "live")
STEP_TOOLS = frozenset({"switch_read", "ssh_read", "wifi_clients"})

INVENTORY_GROUP_PATTERN = r"^[a-z0-9][a-z0-9_.-]{0,31}$"
RESERVED_INVENTORY_GROUPS = frozenset({"switch", "router", "firewall"})
MAX_INVENTORY_GROUPS = 8
KIND_PATTERN = r"^[a-z0-9][a-z0-9_]{0,31}$"
MAX_KINDS = 16
MAX_MANAGED_SWITCHES = 16
UTC_PATTERN = r"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]{1,6})?Z$"
RELATIVE_PATTERN = r"^[1-9][0-9]{0,3}[mhd]$"
SINCE_PATTERN = "(?:" + UTC_PATTERN[1:-1] + ")|(?:" + RELATIVE_PATTERN[1:-1] + ")"
SINCE_PATTERN = "^(?:" + SINCE_PATTERN + ")$"
SHA256_PATTERN = r"^[0-9a-f]{64}$"
SNAPSHOT_ID_PATTERN = r"^cfg_[0-9a-f]{32}$"
MAX_TIMEOUT_SECONDS = 120
MIN_TIMEOUT_SECONDS = 5
DEFAULT_TIMEOUT_SECONDS = 45
MAX_AGE_SECONDS = 90 * 86400
MIN_AGE_SECONDS = 60
# Changes and client rows per page; a page of store results is at most this many records.
MAX_RECORDS = 500

_INVENTORY_GROUP = re.compile(INVENTORY_GROUP_PATTERN)
_KIND = re.compile(KIND_PATTERN)
_UTC = re.compile(UTC_PATTERN)
_SINCE = re.compile(SINCE_PATTERN)
_SHA256 = re.compile(SHA256_PATTERN)
_SNAPSHOT_ID = re.compile(SNAPSHOT_ID_PATTERN)


@deferred.once
def _configuration_platforms():
    """Platforms whose redacted config_read capture can be stored as a backup."""
    return frozenset().union(
        plugin_host.family_layer("fortinet", "read.tool_options").CONFIG_PLATFORMS,
        plugin_host.family_layer("exos", "read.proxy_extreme").CONFIG_PLATFORMS,
        plugin_host.cs_layer("read.hfam").registry__CONFIGURATION_PLATFORMS,
        plugin_host.family_layer("arista_eos", "read.family_eos_proxy").CONFIG_PLATFORMS,
        plugin_host.family_layer("juniper_junos", "read.family_junos_proxy").CONFIG_PLATFORMS,
        plugin_host.ru_layer("read.proxy_ruckus").CONFIG_PLATFORMS,
    )


__getattr__ = deferred.attributes(__name__, CONFIGURATION_PLATFORMS=_configuration_platforms)


def implementation(tool: str) -> Any:
    return tools.implementation(tool, PACKAGES)


def planner(tool: str) -> Any:
    return tools.planner(tool, PACKAGES)


def published() -> frozenset[str]:
    return tools.published(PACKAGES)


def unpublished() -> frozenset[str]:
    return tools.unpublished(PACKAGES)


def disk_mode(tool: str, arguments: dict[str, Any]) -> bool:
    """True when this call reads only the store: a disk tool or a topology from stored snapshots."""
    return tool in DISK_TOOLS or tool == "topology" and arguments.get("source", "snapshot") != "live"


def live_multi_target(tool: str, arguments: dict[str, Any]) -> bool:
    """True when this call reads several targets live: it needs a request ID, a deadline and a reservation."""
    return tool in MULTI_TARGET and not disk_mode(tool, arguments)


def selection_tool(tool: str) -> bool:
    """Tools whose targets come from targets, groups and inventory_groups (one shared selection)."""
    return tool in MULTI_TARGET or tool in DISK_SELECTION_TOOLS


def valid_inventory_group(value: object) -> bool:
    return (isinstance(value, str) and _INVENTORY_GROUP.fullmatch(value) is not None
            and value not in RESERVED_INVENTORY_GROUPS)


def valid_kind(value: object) -> bool:
    return isinstance(value, str) and _KIND.fullmatch(value) is not None


def _calendar(value: str) -> bool:
    """The date and time of an RFC 3339 UTC text exist (2025-02-30 does not)."""
    import time as _time
    try:
        _time.strptime(value[:19], "%Y-%m-%dT%H:%M:%S")
    except ValueError:
        return False
    return True


def valid_utc(value: object) -> bool:
    return isinstance(value, str) and _UTC.fullmatch(value) is not None and _calendar(value)


def valid_since(value: object) -> bool:
    return (isinstance(value, str) and _SINCE.fullmatch(value) is not None
            and (value[-1] in "mhd" or _calendar(value)))


def valid_sha256(value: object) -> bool:
    return isinstance(value, str) and _SHA256.fullmatch(value) is not None


def valid_snapshot_id(value: object) -> bool:
    return isinstance(value, str) and _SNAPSHOT_ID.fullmatch(value) is not None


def target_inventory_groups(helper: Any) -> frozenset[str] | None:
    """The inventory groups of one Helper inventory section; None when the section declares them wrongly.

    A section without the field is in no group. A wrong declaration never matches any group, so a target is not
    selected through a group it may not belong to.
    """
    if not isinstance(helper, dict) or "inventory_groups" not in helper:
        return frozenset()
    values = helper["inventory_groups"]
    if (not isinstance(values, list) or not 1 <= len(values) <= MAX_INVENTORY_GROUPS
            or len(set(map(str, values))) != len(values) or not all(map(valid_inventory_group, values))):
        return None
    return frozenset(values)
