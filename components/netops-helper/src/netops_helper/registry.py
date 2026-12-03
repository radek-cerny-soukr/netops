"""Registration of the Helper tools that read many targets or the Helper's own snapshot store.

One table drives the proxy (planning, authorization, accounting, deadlines, cancellation, strict schemas), the
gateway worker and the server, so a branch that names a tool cannot forget a sibling of the same kind.

The six tools added for history, backups, topology and clients are implemented by their packages. A tool is
published (listed by tools/list and accepted by the proxy) only when its package maps the name to the
implementation in its TOOLS table; until then the tool is neither visible nor callable.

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

from . import backup, clients, history, topology

# Multi-target device reads and the most device reads (rate-limit slots) one call reserves on one target.
MULTI_TARGET = {"network_overview": 30, "history_capture": 16, "topology": 10}


def multi_target_command_cap(tool: str, platform: str) -> int:
    if tool == "topology" and platform == "extreme_exos":
        # The full topology plan costs 27 commands (including identity checks).
        return 27
    return MULTI_TARGET[tool]


# Tools that read only the snapshot store: they never charge a rate-limit slot and never contact a device.
DISK_TOOLS = frozenset({"history_changes", "config_drift", "client_inventory"})
# Single-target configuration tools and the existing tool whose authorization they reuse.
CONFIGURATION_TOOLS = {"config_backup": "config_read", "config_drift": "config_diff"}
SNMP_TOOLS = frozenset({"snmp_get", "snmp_walk"})
PACKAGES = {
    "history_capture": history, "history_changes": history,
    "config_backup": backup, "config_drift": backup,
    "topology": topology, "client_inventory": clients,
}
NEW_TOOLS = frozenset(PACKAGES)
# Store-backed multi-target tools: the proxy plans and authorizes every selected target, the server reads the store.
DISK_SELECTION_TOOLS = frozenset({"history_changes", "client_inventory"})
# Tools whose public input schema refuses undeclared properties in the proxy and in the gateway worker.
STRICT_SCHEMA_TOOLS = frozenset({"network_overview", "switch_read", "snmp_walk", *NEW_TOOLS})
# Tools that report progress per processed target or device read.
PROGRESS_TOOLS = frozenset({"network_overview", "history_capture", "topology"})
# Calls that may run for minutes: device-wide configuration captures.
CONFIGURATION_CALL_SECONDS = 650
LONG_TOOLS = frozenset({"config_backup", "config_drift"})
TOPOLOGY_SOURCES = ("snapshot", "live")
# Platforms of config_read whose complete redacted capture can be stored as a backup.
CONFIGURATION_PLATFORMS = frozenset({"fortios", "fortinet", "fortiadc", "extreme_exos", "cisco_ios", "cisco_xe",
                                     "cisco_nxos", "arista_eos", "juniper_junos", "juniper_junos_els",
                                     "ruckus_unleashed"})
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

class PlanArgumentError(ValueError):
    """A planner refuses an argument of the whole call (for example an unknown snapshot kind)."""

    def __init__(self, field: str, hint: str | None = None):
        super().__init__(field)
        self.field, self.hint = field, hint


_INVENTORY_GROUP = re.compile(INVENTORY_GROUP_PATTERN)
_KIND = re.compile(KIND_PATTERN)
_UTC = re.compile(UTC_PATTERN)
_SINCE = re.compile(SINCE_PATTERN)
_SHA256 = re.compile(SHA256_PATTERN)
_SNAPSHOT_ID = re.compile(SNAPSHOT_ID_PATTERN)


def implementation(tool: str) -> Any:
    """The implementation of a new tool, or None while its package does not provide one."""
    package = PACKAGES.get(tool)
    return None if package is None else package.TOOLS.get(tool)


# The planner that lists the authorized reads of one target for a selection tool. The store-backed tools are
# scoped by the reads that history_capture would make now: a stored snapshot outside them is withheld.
SCOPE_PLANNERS = {"history_capture": "history_capture", "history_changes": "history_capture",
                  "client_inventory": "client_inventory", "topology": "topology"}


def planner(tool: str) -> Any:
    """The planner that scopes `tool`, or None while the package that plans it does not provide one."""
    name = SCOPE_PLANNERS.get(tool)
    package = PACKAGES.get(name) if name is not None else None
    return None if package is None else getattr(package, "PLANNERS", {}).get(name)


def published() -> frozenset[str]:
    """The new tools that this build serves: implemented, and planned where the tool selects targets."""
    return frozenset(tool for tool in NEW_TOOLS if implementation(tool) is not None
                     and (tool not in SCOPE_PLANNERS or planner(tool) is not None))


def unpublished() -> frozenset[str]:
    return NEW_TOOLS - published()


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
