"""Common argument validation of the proxy tools: the pure part of `Proxy._validate_tool_arguments`.

The function of the Helper proxy 1.0.23 is one long sequence of checks. Here it is cut at its seams, in the same
order: the shape of the call, the tools that select targets, the configuration tools, the catalogue tool, the
fields every tool shares, the configuration pages, the options of the families (a hook of the role) and the
common `ssh_read` and SNMP tools. The checks of one family live with the family (`plugins/ft/read/tool_options.py`
for Fortinet); the role composes them through `ArgumentRules` and keeps what is its own: the inventory, the roots
of paths, the session state and whether a tool is published.

Every refusal is a `netops_core.tools.PlanArgumentError(field, hint)`. A hint of `None` means the common hint of the
field (`ARGUMENT_HINTS`); `refusal_data` turns the error into the `data` of the -32602 answer. The role translates
the error into its own `ToolArgumentsError` with that data. Behaviour, including the original refusals, is that of
the Helper proxy 1.0.23.
"""

from __future__ import annotations

from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
import math
import re
import time
from typing import Any

from netops_core import tools, transport_snmp
from netops_core.config import valid_inventory_group
from netops_core.read.proxy_contract import SAFE_QUERY_NAME
from netops_core.tools import PlanArgumentError, check_limits  # noqa: F401  (check_limits is re-exported)

HINT_SHAPE = "Provide required fields only, plus documented optional fields"
HINT_TOOL = "Use a tool listed by tools/list"
GROUPS = frozenset({"switch", "router", "firewall"})
_QUERY_PREFIX = re.compile("[a-z0-9_]{0,64}")
MAX_SELECTION_TARGETS = 64


def refuse(field_name: str, hint: str | None = None) -> PlanArgumentError:
    return PlanArgumentError(field_name, hint)


def refusal_data(error: PlanArgumentError, hints: Mapping[str, str]) -> dict[str, str]:
    """The `data` of the -32602 answer: the field and the hint of the refusal, else the common hint of the field."""
    return {"field": error.field, "hint": error.hint or hints[error.field]}


def printable(value: str) -> bool:
    return not any(ord(char) < 32 or ord(char) == 127 for char in value)


def page_arguments(offset: object, limit: object) -> tuple[int, int]:
    if (type(offset) is not int or not 0 <= offset <= 1073741824
            or type(limit) is not int or not 1 <= limit <= 48000):
        raise ValueError("invalid configuration page")
    return offset, limit


@dataclass(frozen=True)
class SelectionRules:
    """What the selection tools need from the role: the alias and slot validators and the two time windows.

    valid_alias: an enrolled target alias is well formed.
    valid_slot: (value, kind) -> bool of a typed slot (mac_literal, managed_switch_serial).
    history_window, client_window: (arguments, now) -> window; refuse with PlanArgumentError.
    clock: the time of the windows.
    """

    valid_alias: Callable[[object], bool]
    valid_slot: Callable[[object, str], bool]
    history_window: Callable[[dict[str, Any], float], Any]
    client_window: Callable[[dict[str, Any], float], Any]
    max_targets: int = MAX_SELECTION_TARGETS
    clock: Callable[[], float] = time.time


@dataclass(frozen=True)
class ArgumentRules:
    """The facts and hooks the common validation takes from the role.

    selection: the rules of the selection tools.
    configuration_platforms: platforms of config_backup and config_drift.
    catalog_platform: the pattern of the read_query_catalog platform filter.
    valid_alias: an enrolled target alias is well formed.
    platform_map: ssh_read platform name -> inventory platform.
    config_branch: (tool, arguments) -> None, the platform branch of config_read and config_diff (the family checks).
    config_diff_mode: arguments -> "live" (no continuation pages), "startup_running" (offset 0 only) or "snapshots".
    family_checks: in order (tool, arguments) -> None, or the arguments to return at once.
    snapshot_aliases: base_snapshot values that need no stored snapshot id: (field, arguments) -> bool.
    family_checks: in order (tool, arguments) -> None, or the arguments to return at once.
    custom_limit_tools: tools whose timeout, count and max_bytes the family checks against its own bounds.
    """

    selection: SelectionRules
    configuration_platforms: frozenset[str]
    catalog_platform: re.Pattern
    valid_alias: Callable[[object], bool]
    platform_map: Mapping[str, str]
    config_branch: Callable[[str, dict[str, Any]], None] = lambda tool, arguments: None
    config_diff_mode: Callable[[dict[str, Any]], str] = lambda arguments: "snapshots"
    snapshot_aliases: Callable[[str, dict[str, Any]], bool] = lambda name, arguments: False
    family_checks: tuple[Callable[[str, dict[str, Any]], dict[str, Any] | None], ...] = field(default_factory=tuple)
    custom_limit_tools: frozenset[str] = frozenset()


def check_shape(tool: str, arguments: Mapping[str, Any], schemas: Mapping[str, tuple[frozenset, frozenset]],
                unpublished: frozenset[str]) -> None:
    """The tool is listed and published, the required keys are present and no key is undocumented."""
    schema = schemas.get(tool)
    if schema is None or tool in unpublished:
        raise refuse("tool", HINT_TOOL)
    required, optional = schema
    keys = set(arguments)
    if not required <= keys <= required | optional:
        missing = sorted(required - keys)
        raise refuse(missing[0] if missing else "arguments", HINT_SHAPE)


def check_selection(tool: str, args: dict[str, Any], rules: SelectionRules) -> dict[str, Any]:
    """The arguments of the tools that select targets by alias, device type and inventory group."""
    def is_int(value: object) -> bool:
        return type(value) is int

    lists = [
        ("targets", rules.valid_alias, rules.max_targets),
        ("groups", lambda value: isinstance(value, str) and value in GROUPS, 3),
        ("inventory_groups", valid_inventory_group, tools.MAX_INVENTORY_GROUPS),
        ("kinds", tools.valid_kind, tools.MAX_KINDS),
        ("managed_switches", lambda value: rules.valid_slot(value, "managed_switch_serial"), tools.MAX_MANAGED_SWITCHES),
    ]
    for name, validator, maximum in lists:
        if name in args:
            values = args[name]
            if (not isinstance(values, list) or not (0 if name == "managed_switches" else 1) <= len(values) <= maximum
                    or not all(map(validator, values)) or len(set(values)) != len(values)):
                raise refuse(name)
    if "after" in args and not rules.valid_alias(args["after"]):
        raise refuse("after")
    records = tool in tools.DISK_SELECTION_TOOLS
    bounds = (("limit", 1, tools.MAX_RECORDS if records else rules.max_targets),
              ("timeout_seconds", tools.MIN_TIMEOUT_SECONDS, tools.MAX_TIMEOUT_SECONDS),
              ("offset", 0, 8_000_000), ("max_bytes", 1_000, 48_000), ("vlan_id", 1, 4094),
              ("max_age_seconds", tools.MIN_AGE_SECONDS, tools.MAX_AGE_SECONDS))
    hints = {"limit": "Choose a whole number from 1 to %d" % bounds[0][2],
             "vlan_id": "vlan_id is one VLAN number from 1 to 4094 (an integer)"}
    for name, lower, upper in bounds:
        if name in args and (not is_int(args[name]) or not lower <= args[name] <= upper):
            raise refuse(name, hints.get(name))
    for name, validator in (("since", tools.valid_since), ("new_since", tools.valid_since),
                            ("until", tools.valid_utc), ("as_of", tools.valid_utc),
                            ("selection_sha256", tools.valid_sha256)):
        if name in args and not validator(args[name]):
            raise refuse(name)
    if "source" in args and args["source"] not in tools.TOPOLOGY_SOURCES:
        raise refuse("source")
    if "mac" in args and not rules.valid_slot(args["mac"], "mac_literal"):
        raise refuse("mac")
    if tool == "history_changes" and args.get("offset", 0) > 0 and (
            "selection_sha256" not in args or not tools.valid_utc(args["since"]) or "until" not in args):
        # A continuation repeats the absolute window and the selection token of the first page.
        raise refuse("selection_sha256", "Continue with since=since_at, until=as_of and selection_sha256 "
                                         "of the first page")
    if tool == "history_changes" and "since" in args:
        # The window is an argument of the whole call: refused here also when no target is selected (the
        # planner only runs per selected target).
        try:
            rules.history_window(args, rules.clock())
        except PlanArgumentError as error:
            raise refuse(error.field, error.hint) from None
    if tool == "client_inventory":
        if args.get("offset", 0) and not {"as_of", "selection_sha256"} <= args.keys():
            raise refuse("selection_sha256", "Continue with as_of and selection_sha256 of the first page")
        try:
            rules.client_window(args, rules.clock())
        except PlanArgumentError as error:
            raise refuse(error.field, error.hint) from None
    return args


def check_drift(args: Mapping[str, Any]) -> None:
    """config_drift: both stored snapshots or neither, and the page."""
    snapshots = [name for name in ("base_snapshot", "other_snapshot") if name in args]
    if len(snapshots) == 1:
        raise refuse(snapshots[0], "Give both base_snapshot and other_snapshot, or neither")
    for name in snapshots:
        if not tools.valid_snapshot_id(args[name]):
            raise refuse(name, "A stored backup ID cfg_ followed by 32 hex digits")
    if "offset" in args and (type(args["offset"]) is not int or not 0 <= args["offset"] <= 8_000_000):
        raise refuse("offset")
    if args.get("offset", 0) > 0 and not snapshots:
        raise refuse("base_snapshot", "A continuation repeats both snapshot IDs of the first page")
    if "limit" in args and (type(args["limit"]) is not int or not 1_000 <= args["limit"] <= 48_000):
        raise refuse("limit")


def check_catalog(arguments: Mapping[str, Any], platform_filter: re.Pattern) -> None:
    """read_query_catalog: the platform filter, the query prefix and the page."""
    if (not isinstance(arguments.get("platform", ""), str)
            or not platform_filter.fullmatch(arguments.get("platform", ""))
            or not isinstance(arguments.get("query_prefix", ""), str)
            or not _QUERY_PREFIX.fullmatch(arguments.get("query_prefix", ""))
            or type(arguments.get("offset", 0)) is not int
            or not 0 <= arguments.get("offset", 0) <= 1073741824
            or type(arguments.get("limit", 25)) is not int
            or not 1 <= arguments.get("limit", 25) <= 100):
        raise refuse("platform/query_prefix/offset/limit",
                     "platform and query_prefix must match the catalogue schema; offset: 0..1073741824; limit: 1..100")


def check_common_fields(tool: str, args: Mapping[str, Any], valid_alias: Callable[[object], bool],
                        custom_limit_tools: frozenset[str] = frozenset()) -> None:
    """The fields every tool shares: target, port, timeout, digest, page, count, flags, remote path, server name.

    A tool of `custom_limit_tools` checks timeout, max_bytes and count against its own bounds (a family check)."""
    if "target" in args and not valid_alias(args["target"]):
        raise refuse("target")
    if "port" in args:
        port = args["port"]
        if isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65_535:
            raise refuse("port", "port is a whole number from 1 to 65535")
    if "timeout" in args and tool not in custom_limit_tools:
        timeout = args["timeout"]
        minimum, maximum = (0.2, 15.0) if tool == "tcp_probe" else (1.0, 30.0)
        if (isinstance(timeout, bool) or not isinstance(timeout, (int, float))
                or not math.isfinite(timeout) or not minimum <= timeout <= maximum):
            raise refuse("timeout", "timeout must be a finite number within the tool bounds: "
                                    "tcp_probe 0.2..15, other tools 1..30")
    if "content_sha256" in args and args["content_sha256"] is not None and not (
            tools.valid_sha256(args["content_sha256"])):
        raise refuse("content_sha256")
    for name, maximum in (("offset", 8_000_000), ("max_bytes", 48_000)):
        if name not in args or (name == "max_bytes" and tool in custom_limit_tools):
            continue
        value = args[name]
        minimum = 0 if name == "offset" else 1_000
        if isinstance(value, bool) or not isinstance(value, int) or not minimum <= value <= maximum:
            raise refuse(name)
    if "count" in args and tool not in custom_limit_tools:
        count = args["count"]
        if isinstance(count, bool) or not isinstance(count, int) or not 1 <= count <= 8:
            raise refuse("count", "count is a whole number from 1 to 8")
    for name in ("use_tls", "acknowledge_unencrypted"):
        if name in args and not isinstance(args[name], bool):
            raise refuse(name, name + " must be true or false")
    if "remote_path" in args:
        value = args["remote_path"]
        if not isinstance(value, str) or not 1 <= len(value) <= 2_000 or not printable(value):
            raise refuse("remote_path", "remote_path is 1 to 2000 printable characters")
    if "server_name" in args:
        server_name = args["server_name"]
        if server_name is not None and (
                not isinstance(server_name, str) or not 1 <= len(server_name) <= 253 or not printable(server_name)):
            raise refuse("server_name", "server_name is null or 1 to 253 printable characters")


def check_config_head(tool: str, args: Mapping[str, Any]) -> None:
    """config_read and config_diff before the platform branch: baseline approval, page and snapshot id."""
    if tool == "config_read" and "approve_baseline" in args:
        if type(args["approve_baseline"]) is not bool:
            raise refuse("approve_baseline", "approve_baseline is a boolean")
        if args["approve_baseline"] and (
                not args.get("snapshot_id") or not args.get("content_sha256") or
                args.get("offset", 0) != 0 or args.get("contains") is not None or
                args.get("context", 0) != 0 or args.get("filter_sha256") is not None):
            raise refuse("approve_baseline", "Approve an existing unfiltered snapshot with its content_sha256")
    try:
        page_arguments(args.get("offset", 0), args.get("limit", 48000))
    except ValueError:
        raise refuse("limit", "limit is a whole number from 1 to 48000") from None
    if "snapshot_id" in args and not tools.valid_snapshot_id(args["snapshot_id"]):
        raise refuse("snapshot_id", "Copy snapshot_id from the first page (cfg_ and 32 lower-case hexadecimal characters)")
    if tool == "config_read" and args.get("offset", 0) and not args.get("snapshot_id"):
        raise refuse("snapshot_id", "A continuation requires snapshot_id from the first page")


def check_config_tail(tool: str, args: Mapping[str, Any], rules: ArgumentRules) -> None:
    """config_read and config_diff after the platform branch: the secret offset and the snapshots to compare."""
    if "secret_offset" in args and (type(args["secret_offset"]) is not int or
                                    not 0 <= args["secret_offset"] <= 1073741824):
        raise refuse("secret_offset", "secret_offset is a whole number from 0 to 1073741824")
    if tool != "config_diff":
        return
    mode = rules.config_diff_mode(dict(args))
    if mode == "live":
        for name in ("offset", "secret_offset"):
            if args.get(name, 0):
                raise refuse(name, "A live configuration comparison does not have continuation pages")
    elif mode == "startup_running":
        if args.get("offset", 0) or args.get("secret_offset", 0):
            raise refuse("offset", "Start at offset 0 and use the returned snapshot IDs for later pages")
    else:
        for name in ("base_snapshot", "other_snapshot"):
            if rules.snapshot_aliases(name, dict(args)):
                continue
            if not tools.valid_snapshot_id(args.get(name)):
                raise refuse(name, "Copy a snapshot identifier: cfg_ and 32 lower-case hexadecimal characters")


def check_ssh_read(args: dict[str, Any], platform_map: Mapping[str, str]) -> None:
    """ssh_read: the platform name is mapped in place; the query name and the parameters are bounded."""
    platform, query = args["platform"], args["query"]
    if not isinstance(platform, str) or platform not in platform_map:
        raise refuse("platform")
    args["platform"] = platform_map[platform]
    if not isinstance(query, str) or not SAFE_QUERY_NAME.fullmatch(query):
        raise refuse("query")
    if args.get("parameters") is not None:
        parameters = args["parameters"]
        if (not isinstance(parameters, dict) or len(parameters) > 16
                or any(not isinstance(name, str) or not 1 <= len(name) <= 128 or not printable(name)
                       or not isinstance(value, str) or len(value) > 128 or not printable(value)
                       for name, value in parameters.items())):
            raise refuse("parameters")


def check_snmp(tool: str, args: Mapping[str, Any]) -> None:
    if tool == "snmp_get":
        oids = args["oids"]
        if (not isinstance(oids, list) or not 1 <= len(oids) <= 20
                or any(not isinstance(oid, str) or not 1 <= len(oid) <= 200 or not printable(oid) for oid in oids)):
            raise refuse("oids", "oids lists 1 to 20 printable OID strings of 1 to 200 characters")
    if tool == "snmp_walk":
        try:
            transport_snmp.parse_subtree(args["subtree"])
        except ValueError as error:
            raise refuse("subtree", str(error)) from None
        try:
            transport_snmp.validate_rows(args.get("max_rows", transport_snmp.DEFAULT_ROWS))
        except ValueError as error:
            raise refuse("max_rows", str(error)) from None


def validate_tool_arguments(tool: str, arguments: Mapping[str, Any], schemas: Mapping[str, tuple[frozenset, frozenset]],
                            unpublished: frozenset[str], rules: ArgumentRules) -> dict[str, Any]:
    """The validated arguments of one call; the same order of checks as the Helper proxy 1.0.23."""
    check_shape(tool, arguments, schemas, unpublished)
    normalized = dict(arguments)
    if tools.selection_tool(tool):
        return check_selection(tool, normalized, rules.selection)
    if tool in tools.CONFIGURATION_TOOLS:
        if (not isinstance(normalized["platform"], str)
                or normalized["platform"] not in rules.configuration_platforms):
            raise refuse("platform", "Use a config_read platform of the target")
        if tool == "config_drift":
            check_drift(normalized)
    if tool == "read_query_catalog":
        check_catalog(normalized, rules.catalog_platform)
        return normalized
    check_common_fields(tool, normalized, rules.valid_alias, rules.custom_limit_tools)
    if tool in ("config_read", "config_diff"):
        check_config_head(tool, normalized)
        rules.config_branch(tool, normalized)
        check_config_tail(tool, normalized, rules)
    for family in rules.family_checks:
        result = family(tool, normalized)
        if result is not None:
            return result
    if tool == "ssh_read":
        check_ssh_read(normalized, rules.platform_map)
    check_snmp(tool, normalized)
    return normalized
