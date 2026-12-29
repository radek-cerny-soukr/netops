"""Immutable model and typed inventory slots shared by query catalogues."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field
from types import MappingProxyType
from typing import Mapping

from netops_core import api


# Device types are a per-target inventory attribute. A template with a group is
# usable only on targets declaring that type; no group means any device type.
DEVICE_TYPES = ("switch", "router", "firewall")


@dataclass(frozen=True, slots=True)
class Slots(api.Slots):
    """Return the slot contract of the bound query."""


@dataclass(frozen=True, slots=True)
class Slot:
    inventory: str | None
    kind: str
    lookup_only: bool = False


LITERAL = "literal"

# Visibility classes of a read query in the strict disclosure mode: facts are shown as in the standard mode,
# config through the allowlist grammar of the platform, log through the log grammar of the platform (record headers
# and the messages of listed events) and opaque not at all.
# A query without a class is hidden whole in strict.
VISIBILITY_CLASSES = ("facts", "config", "log", "opaque")


@dataclass(frozen=True, slots=True)
class Query:
    command: str
    slots: Mapping[str, Slot]
    description: str
    high_volume: bool = False
    pty: bool = False
    empty_allowed: bool = False
    # The engine compares requires_device_permission with the literal "wifi read-write"
    # to classify the refusal; a new requirement needs a matching engine rule.
    requires_device_permission: str | None = None
    read_only_account: str | None = None
    # Slots that may be left out; an omitted trailing command field is dropped with its space.
    optional_slots: frozenset[str] = frozenset()
    group: str | None = None
    # Filter parameters are applied by the Helper to the redacted output.
    filter_slots: frozenset[str] = field(default_factory=frozenset, kw_only=True)
    # One of VISIBILITY_CLASSES; every catalogue query names its class explicitly.
    visibility: str | None = field(default=None, kw_only=True)

    def __post_init__(self) -> None:
        object.__setattr__(self, "slots", MappingProxyType(dict(self.slots)))
        object.__setattr__(self, "optional_slots", frozenset(self.optional_slots))
        object.__setattr__(self, "filter_slots", frozenset(self.filter_slots))


def slot_contract(query: Query) -> dict[str, dict[str, object]]:
    """Inventory, kind and optional flag of each slot: what the proxy checks before the Helper renders a query."""
    return {name: {"inventory": slot.inventory, "kind": slot.kind,
                   **({"optional": True} if name in query.optional_slots else {})}
            for name, slot in query.slots.items()}


def handle_query(entry, resources, request):
    if request is None:
        return entry
    if isinstance(request, api.Slots):
        return slot_contract(entry)
    raise TypeError("invalid Helper query request")


@dataclass(frozen=True, slots=True)
class SequenceQuery(Query):
    """Fixed command sequence; `command` is only its display form."""

    commands: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        Query.__post_init__(self)
        object.__setattr__(self, "commands", tuple(self.commands))


NO_SLOTS: Mapping[str, Slot] = MappingProxyType({})
INTERFACE: Mapping[str, Slot] = MappingProxyType({
    "interface": Slot("interfaces", "interface"),
})
SERVICE: Mapping[str, Slot] = MappingProxyType({
    "service": Slot("services", "service"),
})
ADDRESS: Mapping[str, Slot] = MappingProxyType({
    "address": Slot("addresses", "address"),
})
IPV4_ADDRESS: Mapping[str, Slot] = MappingProxyType({
    "address": Slot("addresses", "ipv4_address"),
})
IPV6_ADDRESS: Mapping[str, Slot] = MappingProxyType({
    "address": Slot("addresses", "ipv6_address"),
})
IPV4_LOOKUP: Mapping[str, Slot] = MappingProxyType({
    "address": Slot("addresses", "ipv4_lookup"),
})
SWITCH: Mapping[str, Slot] = MappingProxyType({
    "switch": Slot("switches", "switch"),
})


type Catalog = Mapping[str, Mapping[str, Query]]


def is_private_table_query(platform: str, name: str, candidates: Catalog) -> bool:
    """Candidate membership alone does not qualify a parser or authorize a read."""
    return name in candidates.get(platform, {})


def proxy_read_tables(catalog: Catalog, excluded: frozenset[tuple[str, str]]):
    """Derive proxy names and contracts, excluding reads authorized separately."""
    names = {platform: frozenset(name for name in queries if (platform, name) not in excluded)
             for platform, queries in catalog.items()}
    slots = {platform: {name: slot_contract(query) for name, query in queries.items()
                        if query.slots and (platform, name) not in excluded}
             for platform, queries in catalog.items()}
    return names, slots


def compose(fragments: Catalog, *, catalog: Catalog, approved: Mapping[str, str],
            reserved: Mapping[str, frozenset[str]],
            wrappers: Mapping[str, Callable[[dict[str, Query]], Mapping[str, Query]]]) -> Catalog:
    """Merge approved fragments, preserving adapter-specific hidden lookup keys."""
    if unknown := fragments.keys() - approved.keys():
        raise ValueError(f"unapproved overview query platform: {sorted(unknown)}")
    result = dict(catalog)
    for platform, additions in fragments.items():
        base = result[platform]
        if overlap := (base.keys() | reserved.get(platform, frozenset())) & additions.keys():
            raise ValueError(f"duplicate {platform} queries: {sorted(overlap)}")
        if any(not isinstance(query, Query) for query in additions.values()):
            raise ValueError(f"invalid query declaration for {platform}")
        result[platform] = wrappers.get(platform, MappingProxyType)({**base, **additions})
    return MappingProxyType(result)
