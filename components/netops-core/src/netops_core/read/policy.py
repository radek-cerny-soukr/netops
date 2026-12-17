"""General read-policy functions of the query catalogue: platform names, address canonicalization, log ranges and the
public views of a catalogue.

Every function is pure. The role keeps the locks, caches and the catalogue data and passes the catalogue in; the
functions import no role and no plugin and know no device family. A refusal is a `ValueError` with the text the
Helper read policy raised in 1.0.23, and the role translates it into its own error. What a family adds (the slot
kinds and command shapes of Fortinet) lives in the plugin of the family.
"""

from __future__ import annotations

from collections.abc import Callable, Mapping
import ipaddress
from typing import Any

from netops_core.platforms import HELPER_CATALOGS
from netops_core.read.query import LITERAL, Catalog, SequenceQuery, is_private_table_query

MAX_SHOWN_PLATFORM = 64
LOOKUP_KINDS = {"ipv4_lookup": 4, "ipv6_lookup": 6}
LOG_SEVERITIES = ("emergencies", "alerts", "critical", "errors", "warnings", "notifications", "informational",
                  "debugging")


def normalize_platform(platform: str) -> str:
    """The catalogue name of a platform or alias; refuse anything else (the shown name is cut at 64 characters)."""
    if not isinstance(platform, str):
        raise ValueError("platform must be a string")
    normalized = HELPER_CATALOGS.get(platform.strip().lower())
    if not normalized:
        shown = platform if len(platform) <= MAX_SHOWN_PLATFORM else platform[:MAX_SHOWN_PLATFORM] + "..."
        raise ValueError(f"unsupported platform: {shown}")
    return normalized


def canonical_address(value: str, kind: str) -> str:
    """A canonical IP address of the kind (address, ipv4_address, ipv6_address); the written form must be canonical."""
    if "%" in value:
        raise ValueError(f"invalid typed {kind} value")
    try:
        address = ipaddress.ip_address(value)
    except ValueError as exc:
        raise ValueError(f"invalid typed {kind} value") from exc
    if kind == "ipv4_address" and not isinstance(address, ipaddress.IPv4Address):
        raise ValueError("invalid typed ipv4_address value")
    canonical = str(address)
    if value != canonical:
        raise ValueError(f"invalid typed {kind} value")
    if kind == "ipv6_address" and not isinstance(address, ipaddress.IPv6Address):
        raise ValueError("invalid typed ipv6_address value")
    return canonical


def check_log_range(parameters: Mapping[str, str]) -> None:
    if (parameters["begin_date"], parameters["begin_time"]) > (parameters["end_date"], parameters["end_time"]):
        raise ValueError("log time range must not end before it begins")


def is_read_sequence(catalog: Catalog, platform: str, query_name: str) -> bool:
    return isinstance(catalog.get(normalize_platform(platform), {}).get(query_name), SequenceQuery)


def overview_read_cost(catalog: Catalog, platform: str, query: str, parameters: dict, read_inventory: Mapping, *,
                       render_sequence: Callable[..., Any], render_query: Callable[..., Any]) -> int:
    """Validate the exact read against enrolled slots and count its catalogue commands.

    The role passes its `render_read_sequence` and `render_read_query`; both take (platform, query, parameters,
    inventory)."""
    queries = catalog[normalize_platform(platform)]
    if query not in queries or any(
        name not in queries[query].slots or queries[query].slots[name].inventory in (None, LITERAL)
        for name in parameters
    ):
        raise ValueError("overview slots require enrolled inventory values")
    if is_read_sequence(catalog, platform, query):
        return len(render_sequence(platform, query, parameters, read_inventory)[1])
    render_query(platform, query, parameters, read_inventory)
    return 1


def read_query_definition(catalog: Catalog, candidates: Catalog, private_definition: Callable[[str, str], Any],
                          platform: str, name: str):
    """Resolve a public or qualified table source without merging the catalogues.

    candidates is the catalogue of private table sources; private_definition(platform, name) is the role's resolver of
    one of them."""
    if is_private_table_query(platform, name, candidates):
        return private_definition(platform, name)
    return catalog.get(platform, {}).get(name)


def public_query_catalog(catalog: Catalog, candidates: Catalog) -> dict[str, dict[str, list[str]]]:
    return {
        platform: {
            name: sorted(slot.inventory for slot in query.slots.values() if slot.inventory is not None)
            for name, query in sorted(queries.items()) if not is_private_table_query(platform, name, candidates)
        }
        for platform, queries in sorted(catalog.items())
    }


def public_query_metadata(catalog: Catalog, candidates: Catalog) -> dict[str, dict[str, dict[str, object]]]:
    return {
        platform: {
            name: {
                "command_template": query.command,
                "description": query.description,
                "high_volume": query.high_volume,
                **({"requires_device_permission": query.requires_device_permission,
                    "read_only_account": query.read_only_account} if query.requires_device_permission else {}),
                "parameters": {
                    slot_name: {
                        "inventory": slot.inventory,
                        "kind": slot.kind,
                        **({"optional": True} if slot_name in query.optional_slots else {}),
                        **({"lookup_only": True} if slot.lookup_only else {}),
                    }
                    for slot_name, slot in sorted(query.slots.items())
                },
            }
            for name, query in sorted(queries.items()) if not is_private_table_query(platform, name, candidates)
        }
        for platform, queries in sorted(catalog.items())
    }
