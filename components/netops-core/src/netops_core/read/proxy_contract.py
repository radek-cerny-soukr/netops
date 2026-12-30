"""Proxy read contracts shared by the roles: tool name tables, argument schemas and hints, slot-kind validation.

This module is the general registry and dispatcher. It holds the common tools and the common slot rules and knows no
device family: what a family adds comes in as data. The tools, schemas, hints and slot facts of Fortinet live in the
Fortinet plugin (`plugins/ft/read/proxy_tools.py`, `plugins/ft/read/slots.py`); those of the other families (NX-OS,
IOS, Junos, EXOS and the rest) stay in the role. The role composes the tables with `compose_tools` from the
`ToolFamily` objects of the plugin and of itself, and the slot rules with `SlotRules`, so this module imports no role
and no plugin. Behaviour, including the original refusals, is that of the Helper proxy 1.0.23.
"""

from __future__ import annotations

import ipaddress
import re
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from typing import Any

from netops_core import tools
from netops_core.tools import MULTI_TARGET, DISK_TOOLS, STRICT_SCHEMA_TOOLS  # noqa: F401  (re-exported tables)

# Tool name tables of the proxy: the common tools only. A family adds its own through `ToolFamily`.
SSH_TOOLS = {"network_overview", "history_capture", "topology", "config_backup", "locate_endpoint", "switch_read", "ssh_read",
             "sftp_stat", "triage_health", "triage_routing", "config_read", "config_diff", "wifi_triage"}
CONTROL_TOOLS = {"helper_status", "read_query_catalog", "target_scope"}
WIFI_REST_READS = 2
# Leave five seconds for SSH process and group cleanup and one for the response.
WIFI_TRIAGE_SECONDS = 55.0
WIFI_TRIAGE_READ_SECONDS = WIFI_TRIAGE_SECONDS - 6.0
LOCATE_MAX_READS = 40
LONG_CALL_SECONDS = 670.0
# A triage reserves its planned device reads on acceptance. They count against the target's total
# rate_limit, which manual queries share, and against the triage sublimit of the same size.
TRIAGE_READS = {**tools.TRIAGE_READS, "wifi_triage": 7}
TRIAGE_HEALTH_READS = TRIAGE_READS["triage_health"]
TRIAGE_ROUTING_READS = TRIAGE_READS["triage_routing"]
TRIAGE_WIFI_READS = TRIAGE_READS["wifi_triage"]
LONG_TOOLS = frozenset({"config_read", "config_diff", "triage_health", "triage_routing", "wifi_triage", *tools.LONG_TOOLS})
DEVICE_TOOLS = {"network_overview", "locate_endpoint", "switch_read",
    "dns_probe", "tcp_probe", "icmp_probe", "tls_probe", "ssh_read",
    *tools.SNMP_TOOLS, "sftp_stat", "ftp_list", "triage_health", "triage_routing",
    "config_read", "config_diff", "wifi_triage",
}

SAFE_QUERY_NAME = re.compile(r"[a-z][a-z0-9_]{0,127}")
SAFE_INTERFACE_VALUE = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.:/-]{0,63}")
SAFE_SERVICE_VALUE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.@-]{0,127}")
SAFE_SWITCH_VALUE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,63}")


def canonical_decimal(value: str, minimum: int, maximum: int) -> int | None:
    if not value.isascii() or not value.isdecimal():
        return None
    number = int(value)
    if not minimum <= number <= maximum or str(number) != value:
        return None
    return number


# Slot-kind patterns of the common kinds. Every device family declares its own through SlotRules.
COMMON_SLOT_KIND_PATTERNS = {
    "wifi_mac_literal": re.compile(r"[0-9a-f]{2}(?::[0-9a-f]{2}){5}"),
    "interface": SAFE_INTERFACE_VALUE,
    "service": SAFE_SERVICE_VALUE,
    "switch": SAFE_SWITCH_VALUE,
}
GENERIC_INVENTORY_KINDS = {
    "interfaces": "interface",
    "services": "service",
    "addresses": "address",
    "switches": "switch",
}
LOOKUP_SLOT_KINDS = {"ipv4_lookup": 4, "ipv6_lookup": 6}

# Kinds the template validator of the role checks: the common ones here, those of the families through SlotRules.
COMMON_TEMPLATE_KINDS = frozenset({"vlan_id", "mac_literal", "ip_literal"})


@dataclass(frozen=True)
class ToolFamily:
    """What one device family adds to the proxy tables; the plugin or the role of the family supplies it.

    ssh_tools, wifi_rest_tools, long_tools, device_tools: tool names added to the tables of the same name.
    triage_reads: planned device reads of the tools that reserve them on acceptance.
    schemas: whole tools of the family, tool -> (required argument names, optional argument names).
    options: optional argument names that the family adds to a common tool, tool -> names.
    hints: the `data.hint` of arguments whose rule is the family's; the full text.
    """

    ssh_tools: frozenset[str] = frozenset()
    wifi_rest_tools: frozenset[str] = frozenset()
    triage_reads: Mapping[str, int] = field(default_factory=dict)
    long_tools: frozenset[str] = frozenset()
    device_tools: frozenset[str] = frozenset()
    schemas: Mapping[str, tuple[frozenset[str], frozenset[str]]] = field(default_factory=dict)
    options: Mapping[str, frozenset[str]] = field(default_factory=dict)
    hints: Mapping[str, str] = field(default_factory=dict)


def tool_argument_schemas(overview_arguments: frozenset[str],
                          *families: ToolFamily) -> dict[str, tuple[frozenset[str], frozenset[str]]]:
    """Required and optional argument names of every proxied tool: the common tools, then what the families add.

    The role passes the overview argument names and the `ToolFamily` of every family it serves."""
    schemas = {
        "network_overview": (frozenset(), overview_arguments),
        "history_capture": (frozenset(), frozenset({"targets", "groups", "inventory_groups", "kinds",
                                                   "limit", "after", "timeout_seconds"})),
        "history_changes": (frozenset({"since"}), frozenset({"until", "targets", "groups", "inventory_groups", "kinds",
                                                            "selection_sha256", "limit", "offset", "max_bytes"})),
        "config_backup": (frozenset({"target", "platform"}), frozenset()),
        "config_drift": (frozenset({"target", "platform"}), frozenset({"base_snapshot", "other_snapshot", "offset", "limit"})),
        "topology": (frozenset(), frozenset({"targets", "groups", "inventory_groups", "source", "max_age_seconds", "limit",
                                            "timeout_seconds"})),
        "client_inventory": (frozenset(), frozenset({"targets", "groups", "inventory_groups", "new_since", "vlan_id", "mac",
                                                    "as_of", "selection_sha256", "limit", "offset", "max_bytes"})),
        "helper_status": (frozenset(), frozenset()),
        "read_query_catalog": (frozenset(), frozenset({"platform", "query_prefix", "offset", "limit"})),
        "target_scope": (frozenset({"target"}), frozenset()),
        "dns_probe": (frozenset({"target"}), frozenset()),
        "tcp_probe": (frozenset({"target", "port"}), frozenset({"timeout"})),
        "icmp_probe": (frozenset({"target"}), frozenset({"count"})),
        "tls_probe": (frozenset({"target"}), frozenset({"port", "server_name"})),
        "ssh_read": (
            frozenset({"target", "platform", "query"}),
            frozenset({"parameters", "offset", "max_bytes", "content_sha256"}),
        ),
        "locate_endpoint": (frozenset({"targets", "endpoint"}), frozenset()),
        "switch_read": (frozenset({"target", "table"}), frozenset({"vlan_id", "mac", "ip", "interface", "limit", "offset", "max_bytes", "baseline", "summary"})),
        "triage_health": (frozenset({"target"}), frozenset()),
        "triage_routing": (frozenset({"target", "address"}), frozenset()),
        "wifi_triage": (frozenset({"target"}), frozenset({"mac", "ip", "name", "summary", "history_limit", "history_offset"})),
        "config_read": (frozenset({"target","platform","section"}), frozenset({"include_all","snapshot_id","offset","limit","redaction","include_defaults","contains","context","content_sha256","filter_sha256","approve_baseline"})),
        "config_diff": (frozenset({"target","platform","base_snapshot","other_snapshot"}), frozenset({"offset","limit","secret_offset"})),
        "snmp_get": (frozenset({"target", "oids"}), frozenset({"port"})),
        "snmp_walk": (frozenset({"target", "subtree"}), frozenset({"port", "max_rows"})),
        "sftp_stat": (frozenset({"target", "remote_path"}), frozenset()),
        "ftp_list": (
            frozenset({"target", "remote_path"}),
            frozenset({"use_tls", "port", "acknowledge_unencrypted"}),
        ),
    }
    for family in families:
        for tool, names in family.options.items():
            required, optional = schemas[tool]
            schemas[tool] = (required, optional | names)
        schemas.update(family.schemas)
    return schemas


@dataclass(frozen=True)
class ToolTables:
    """The proxy tables composed from the common tools and the families."""

    SSH_TOOLS: set[str]
    WIFI_REST_TOOLS: set[str]
    TRIAGE_READS: dict[str, int]
    LONG_TOOLS: frozenset[str]
    DEVICE_TOOLS: set[str]
    ARGUMENT_HINTS: dict[str, str]
    TOOL_ARGUMENT_SCHEMAS: dict[str, tuple[frozenset[str], frozenset[str]]]
    REMOTE_SERVER_TOOLS: frozenset[str]


def compose_tools(overview_arguments: frozenset[str], *families: ToolFamily) -> ToolTables:
    """The tables the proxy uses: the common tools of this module plus those of every family given."""
    schemas = tool_argument_schemas(overview_arguments, *families)
    return ToolTables(
        SSH_TOOLS=SSH_TOOLS.union(*(family.ssh_tools for family in families)),
        WIFI_REST_TOOLS=set().union(*(family.wifi_rest_tools for family in families)),
        TRIAGE_READS={**TRIAGE_READS, **{tool: reads for family in families for tool, reads in family.triage_reads.items()}},
        LONG_TOOLS=LONG_TOOLS.union(*(family.long_tools for family in families)),
        DEVICE_TOOLS=DEVICE_TOOLS.union(*(family.device_tools for family in families)),
        ARGUMENT_HINTS={**ARGUMENT_HINTS, **{name: text for family in families for name, text in family.hints.items()}},
        TOOL_ARGUMENT_SCHEMAS=schemas,
        REMOTE_SERVER_TOOLS=remote_server_tools(schemas),
    )


def remote_server_tools(schemas: Mapping[str, Any]) -> frozenset[str]:
    return frozenset(schemas) - {"target_scope"}


# data.hint of a -32602 refusal: the rule of the named field, never the refused value. The common fields only; the
# fields whose rule belongs to a family come with its `ToolFamily`.
ARGUMENT_HINTS = {
    "target": "Provide one enrolled target alias: 1 to 128 printable characters without spaces",
    "content_sha256": "Copy content_sha256 of the first page: 64 lower-case hexadecimal characters",
    "offset": "offset is a whole number from 0 to 8000000; copy next_offset of the previous page",
    "max_bytes": "max_bytes is a whole number from 1000 to 48000",
    "platform": "Use a platform name listed by read_query_catalog",
    "query": "Use a query name listed by read_query_catalog for this platform",
    "parameters": "parameters holds at most 16 names of 1 to 128 printable characters with string values of at most 128",
    "vlan_id": "vlan_id is one VLAN number from 1 to 4094 written as a decimal string",
    "mac": "mac is one MAC address literal, for example 00:00:5e:00:53:01 or 0000.5e00.5301",
    "ip": "ip is one IPv4 or IPv6 address literal without prefix length or zone",
    "targets": "targets lists 1 to 64 distinct enrolled target aliases",
    "groups": "Choose distinct groups from switch, router and firewall",
    "after": "Copy selection.next_after from the previous overview page",
    "limit": "Choose a whole page size from 1 to 64",
    "timeout_seconds": "Choose a whole number of seconds from 5 to 120",
    "id": "Send overview as a JSON-RPC request with a string or integer id",
    "endpoint": "endpoint is one IPv4 or IPv6 address or MAC address literal, not a host name",
    "baseline": "baseline is the unchanged counter_baseline of an earlier interface_errors result of the same target, profile, interface selection and managed_switch",
    "summary": "summary is counts or changes and applies only to table interface_errors",
    "inventory_groups": "inventory_groups lists 1 to 8 distinct inventory group names: a lower-case letter or digit, then up to 31 of a-z, 0-9, _, . or -; not switch, router or firewall",
    "kinds": "kinds lists 1 to 16 distinct snapshot kinds: lower-case letters, digits and _",
    "since": "since is an RFC 3339 UTC time such as 2026-11-24T10:00:00Z or a relative age of 1 to 9999 m, h or d (at most 90 days)",
    "new_since": "new_since is an RFC 3339 UTC time such as 2026-11-24T10:00:00Z or a relative age of 1 to 9999 m, h or d",
    "until": "until is an RFC 3339 UTC time such as 2026-11-25T10:00:00Z; continue with as_of of the first page",
    "as_of": "as_of is an RFC 3339 UTC time such as 2026-11-25T10:00:00Z; copy as_of from the first page",
    "selection_sha256": "Continue with since=since_at, until=as_of and selection_sha256 of the first page (64 lower-case hexadecimal characters)",
    "source": "source is snapshot (stored snapshots, no device reads) or live",
    "max_age_seconds": "max_age_seconds is a whole number of seconds from 60 to 7776000",
    "base_snapshot": "Give both base_snapshot and other_snapshot as stored backup IDs (cfg_ and 32 hexadecimal digits), or neither",
    "other_snapshot": "Give both base_snapshot and other_snapshot as stored backup IDs (cfg_ and 32 hexadecimal digits), or neither",
}



@dataclass(frozen=True)
class SlotRules:
    """Facts of the device families that the proxy slot validation consults; the role gathers them.

    The role merges what each family supplies: the Fortinet plugin its own module (`plugins/ft/read/slots.py`), the
    role the other families.

    validate_slot: the template validator of the role (raises ValueError or TypeError for a refused value).
    validate_item: inventory item validator of the role (category, value) -> value.
    template_kinds: kinds that validator checks, including its log-window kinds. List the kinds of the role here;
        a kind that has an entry in `validators` is decided by that check and never reaches the template validator,
        so listing it here as well (the Fortinet `slots.TEMPLATE_KINDS`) changes nothing.
    validators: kinds with their own check, kind -> (value -> bool); asked before the template kinds and the patterns.
    canonicalizers: interface canonicalizers by kind.
    patterns: slot-kind patterns of the families.
    dns_kinds, plain_template_kinds: kinds checked as a DNS name and by `validate_slot` without `lookup_only`.
    refuse: (value, kind) -> True when a family refuses a value that matches its pattern (reserved words).
    """

    validate_slot: Callable[..., Any]
    validate_item: Callable[[str, Any], Any]
    template_kinds: frozenset[str] = frozenset()
    validators: Mapping[str, Callable[[str], bool]] = field(default_factory=dict)
    canonicalizers: Mapping[str, Callable[[str], str | None]] = field(default_factory=dict)
    patterns: Mapping[str, re.Pattern] = field(default_factory=dict)
    dns_kinds: frozenset[str] = frozenset()
    plain_template_kinds: frozenset[str] = frozenset()
    refuse: Callable[[str, str], bool] = lambda value, kind: False

    def all_canonicalizers(self) -> dict[str, Callable[[str], str | None]]:
        return dict(self.canonicalizers)

    def all_patterns(self) -> dict[str, re.Pattern]:
        return {**COMMON_SLOT_KIND_PATTERNS, **self.patterns}


def valid_typed_slot(value: object, kind: str, rules: SlotRules) -> bool:
    try:
        rules.validate_slot(value, kind)
    except (TypeError, ValueError):
        return False
    return True


def lookup_network(value: object, version: int) -> Any:
    """A canonical CIDR network, or None; refuse /0, multicast, unspecified and limited broadcast."""
    if not isinstance(value, str) or value.count("/") != 1 or "%" in value:
        return None
    try:
        network = ipaddress.ip_network(value, strict=True)
    except ValueError:
        return None
    if str(network) != value or network.prefixlen == 0 or network.version != version:
        return None
    address = network.network_address
    if address.is_multicast or address.is_unspecified or (network.version == 4 and int(address) == 4294967295):
        return None
    return network


def lookup_enrolled(value: object, version: int, inventory: Any) -> bool:
    """An enrolled address, or a prefix inside an enrolled lookup prefix; nothing else."""
    if not isinstance(value, str):
        return False
    if "/" not in value:
        return value in inventory.get("addresses", ())
    network = lookup_network(value, version)
    return network is not None and any(
        (outer := lookup_network(item, version)) is not None and network.subnet_of(outer)
        for item in inventory.get("lookup_prefixes", ())
    )


def valid_typed_inventory_value(value: object, kind: str, rules: SlotRules, *, lookup_only: bool = False) -> bool:
    if not isinstance(value, str):
        return False
    if kind == "lookup_prefix":
        return lookup_network(value, 4) is not None or lookup_network(value, 6) is not None
    if kind == "ipv4_prefix":
        return lookup_network(value, 4) is not None
    if kind in LOOKUP_SLOT_KINDS:
        version = LOOKUP_SLOT_KINDS[kind]
        if "/" in value:
            return lookup_network(value, version) is not None
        return valid_typed_inventory_value(value, "ipv%d_address" % version, rules)
    # A kind with its own check is decided by that check, also when the role lists it among its template kinds.
    validator = rules.validators.get(kind)
    if validator is not None:
        return validator(value)
    if kind in COMMON_TEMPLATE_KINDS or kind in rules.template_kinds:
        try:
            rules.validate_slot(value, kind, lookup_only=lookup_only)
        except ValueError:
            return False
        return True
    if kind in {"address", "ipv4_address", "ipv6_address"}:
        if "%" in value:
            return False
        try:
            address = ipaddress.ip_address(value)
        except ValueError:
            return False
        if str(address) != value:
            return False
        if kind == "ipv4_address":
            return isinstance(address, ipaddress.IPv4Address)
        if kind == "ipv6_address":
            return isinstance(address, ipaddress.IPv6Address)
        return True
    canonicalizer = rules.all_canonicalizers().get(kind)
    if canonicalizer is not None:
        return canonicalizer(value) is not None
    if kind in rules.dns_kinds:
        return len(value) <= 253 and re.fullmatch(r"(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z](?:[a-z0-9-]{0,61}[a-z0-9])?", value) is not None
    if kind in rules.plain_template_kinds:
        try:
            rules.validate_slot(value, kind)
        except ValueError:
            return False
        return True
    if rules.refuse(value, kind):
        return False
    pattern = rules.all_patterns().get(kind)
    return pattern is not None and pattern.fullmatch(value) is not None


def enrolled_interface(value: object, kind: str, listed: Any, rules: SlotRules,
                       canonical_kinds: frozenset[str]) -> bool:
    """Exact membership, or for the kinds in canonical_kinds a match after the canonicalizer of the kind."""
    if value in listed:
        return True
    if kind not in canonical_kinds or not isinstance(value, str):
        return False
    canonicalize = rules.all_canonicalizers()[kind]
    canonical = canonicalize(value)
    return canonical is not None and any(
        isinstance(item, str) and canonicalize(item) == canonical for item in listed
    )
