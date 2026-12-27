"""Bind Helper's existing catalogue implementations once, before serving requests."""

from __future__ import annotations

from collections.abc import Callable, Mapping
from dataclasses import dataclass

from netops_core import api, legacy
from netops_core.api import PluginResources
from netops_core.domain import Operation, Role, Variant
from netops_core.platforms import MANIFEST
from netops_core.read.query import Slots as Slots
from netops_core.registry import Handler, Registry

from . import read_policy, read_visibility, tables
from .inventory import HelperSection
from .query_catalog import READ_QUERIES, slot_contract


@dataclass(frozen=True, slots=True, repr=False)
class Render:
    parameters: dict[str, str] | None
    inventory: Mapping[str, tuple[str, ...]]


@dataclass(frozen=True, slots=True, repr=False)
class OverviewCost:
    parameters: dict[str, str]
    inventory: Mapping[str, tuple[str, ...]]


@dataclass(frozen=True, slots=True, repr=False)
class RateCost:
    arguments: Mapping[str, object]
    rest_token: str | None
    section: HelperSection | None = None


@dataclass(frozen=True, slots=True, repr=False)
class ParseTable:
    table: str
    text: str
    rc: int | None = 0
    status: str | None = None
    filters: dict | None = None
    command: str | None = None
    refused: bool = False
    identity: dict | None = None


@dataclass(frozen=True, slots=True, repr=False)
class Disclosure(api.ReadDisclosure):
    """Strict projection of standard, already redacted query output."""


QUERY_SERVICES = (Render, OverviewCost, RateCost, ParseTable)


def _parser(profile: str, name: str) -> Callable | None:
    if callable(tables.PARSERS.get(profile)):
        return tables.parse
    return None


def _serve(profile, name, request, render, overview_cost, parse):
    match request:
        case Render():
            return render(profile, name, request.parameters, request.inventory)
        case OverviewCost():
            return overview_cost(profile, name, request.parameters, request.inventory)
        case RateCost():
            args = request.arguments
            if args.get("platform") != profile or args.get("query") != name:
                raise ValueError("rate cost arguments do not match the bound query")
            # The proxy itself obtains its family from this registry.
            from .proxy import Proxy
            return Proxy._rate_cost("ssh_read", request.rest_token, request.section, args)
        case ParseTable() if parse is not None:
            return parse(profile, request.table, name, request.text, rc=request.rc, status=request.status,
                         filters=request.filters, command=request.command, refused=request.refused,
                         identity=request.identity)
    raise TypeError("invalid Helper query request")


def serve_query(profile: str, name: str, definition: object, request: object) -> object:
    """Apply Helper policy to the exact catalogue entry selected by the native handler."""
    if definition is None or definition is not READ_QUERIES[profile].get(name):
        raise TypeError("invalid Helper query request")
    return _serve(profile, name, request, read_policy.render_read_query, read_policy.overview_read_cost, tables.parse)


def _query(profile: str, name: str) -> Handler:
    definition = READ_QUERIES[profile][name]
    parse = _parser(profile, name)
    table_parser = parse is tables.parse
    render = read_policy.render_read_query
    overview_cost = read_policy.overview_read_cost
    if not callable(parse) or not all(map(callable, (render, overview_cost, slot_contract))):
        raise ValueError(f"missing query implementation for {profile}/{name}")

    def invoke(resources: PluginResources[object, object, Callable], request: object) -> object:
        if request is None:
            return definition
        if isinstance(request, api.Slots):
            return slot_contract(definition)
        return _serve(profile, name, request, render, overview_cost, parse if table_parser else None)

    return invoke


def _disclosure(profile: str) -> Handler:
    project = read_visibility.project
    if not callable(project):
        raise ValueError(f"missing disclosure implementation for {profile}")

    def invoke(resources: PluginResources, request: object) -> object:
        if not isinstance(request, api.ReadDisclosure):
            raise TypeError("invalid Helper disclosure request")
        return project(profile, request.query, request.text)

    return invoke


def build_registry() -> Registry:
    """Construct the Helper process registry at startup, before accepting any calls."""
    # Core filters native keys from the current registration.
    catalogs = legacy.helper(READ_QUERIES)
    bindings = {}
    variant = Variant().name
    # Supply only the implementations we own. Core checks both directions
    # against its declarations, including the OS-specific disclosure bindings.
    for spec in MANIFEST.values():
        profile = spec.helper
        if profile is None or profile not in catalogs:
            continue
        bindings[Operation(Role.HELPER, spec.os, "disclosure"), variant] = _disclosure(profile)
        for name in READ_QUERIES[profile]:
            bindings[Operation(Role.HELPER, spec.os, name), variant] = _query(profile, name)
    return Registry(Role.HELPER, bindings, catalogs=catalogs)
