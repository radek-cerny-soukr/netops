"""Canonical platform map for phase-1 read-query catalogues."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from types import MappingProxyType

from netops_core.api import Family
from netops_core.registry import layer

from ..plugin_host import lx_layer, read_catalogue, ru_layer, xt_layer
from .cisco import IOS_QUERIES, IOS_XE_QUERIES, NXOS_QUERIES
from .model import Query, slot_contract


@dataclass(frozen=True, slots=True, eq=False)
class _FortinetQueries(Mapping[str, Query]):
    """Resolve the fixed catalogue only when this family's queries are inspected."""

    profile: str

    def __getitem__(self, name):
        return getattr(read_catalogue(), self.profile)[name]

    def __iter__(self):
        return iter(getattr(read_catalogue(), self.profile))

    def __len__(self):
        return len(getattr(read_catalogue(), self.profile))


FORTINET_QUERIES = _FortinetQueries("fortinet")
FORTIADC_QUERIES = _FortinetQueries("fortiadc")


@dataclass(frozen=True, slots=True, eq=False)
class _Catalogue(Mapping[str, Mapping[str, Query]]):
    """The platform map; the Extreme, Linux and Ruckus catalogues are the plugins' own QUERIES objects (through the registry),
    looked up when a caller reads that platform, so importing the catalogue activates no plugin."""

    platforms: Mapping[str, object]

    def __getitem__(self, platform):
        queries = self.platforms[platform]
        if isinstance(queries, Family):
            return layer(queries, "read.htab").READ_QUERIES[platform]
        if isinstance(queries, _LinuxCatalogue):
            return lx_layer(queries.layer).QUERIES
        if isinstance(queries, _RuckusCatalogue):
            return ru_layer(queries.layer).QUERIES
        return xt_layer(queries.layer).QUERIES if isinstance(queries, _ExtremeCatalogue) else queries

    def __contains__(self, platform):
        return platform in self.platforms

    def __iter__(self):
        return iter(self.platforms)

    def __len__(self):
        return len(self.platforms)


@dataclass(frozen=True, slots=True)
class _ExtremeCatalogue:
    layer: str


@dataclass(frozen=True, slots=True)
class _LinuxCatalogue:
    layer: str


@dataclass(frozen=True, slots=True)
class _RuckusCatalogue:
    layer: str


READ_QUERIES: Mapping[str, Mapping[str, Query]] = _Catalogue(MappingProxyType({
    "linux": _LinuxCatalogue("read.query_catalog.catalog_linux"),
    "fortinet": FORTINET_QUERIES,
    "exos": _ExtremeCatalogue("read.query_catalog.extreme"),
    "fabric_engine": _ExtremeCatalogue("read.query_catalog.catalog_fabric_engine"),
    "cisco_ios": IOS_QUERIES,
    "cisco_xe": IOS_XE_QUERIES,
    "cisco_nxos": NXOS_QUERIES,
    "arista_eos": Family.ARISTA,
    "juniper_junos": Family.JUNIPER,
    "juniper_junos_els": Family.JUNIPER,
    "ruckus_unleashed": _RuckusCatalogue("read.query_catalog.catalog_ruckus"),
    "ruckus_zoneflex": _RuckusCatalogue("read.query_catalog.catalog_ruckus_zoneflex"),
    "fortiadc": FORTIADC_QUERIES,
}))


def __getattr__(name):
    profiles = {
        "ARISTA_EOS_QUERIES": "arista_eos",
        "JUNIPER_JUNOS_QUERIES": "juniper_junos",
        "JUNIPER_JUNOS_ELS_QUERIES": "juniper_junos_els",
    }
    if name not in profiles:
        raise AttributeError(name)
    return READ_QUERIES[profiles[name]]


# Fixed reads that the proxy authorizes through enrollment and the read policy, not through the general query list.
PROXY_EXCLUDED = frozenset({("linux", "overview_link_statistics")})


def proxy_read_tables(
    catalog: Mapping[str, Mapping[str, Query]] = READ_QUERIES,
) -> tuple[dict[str, frozenset[str]], dict[str, dict[str, dict[str, dict[str, object]]]]]:
    """The query names and slot contracts of every platform for the proxy, derived from the Query declarations."""
    names = {platform: frozenset(name for name in queries if (platform, name) not in PROXY_EXCLUDED)
             for platform, queries in catalog.items()}
    slots = {platform: {name: slot_contract(query) for name, query in queries.items()
                        if query.slots and (platform, name) not in PROXY_EXCLUDED}
             for platform, queries in catalog.items()}
    return names, slots


# Declarations are independent of the overview adapters. The base catalogue stays
# public until the integration step explicitly activates reviewed fragments.
OVERVIEW_QUERY_MODULES = MappingProxyType({
    "cisco_ios": "overview_cisco", "cisco_xe": "overview_cisco", "cisco_nxos": "overview_cisco",
    "juniper_junos": "overview_junos", "juniper_junos_els": "overview_junos",
    "linux": "overview_linux",
})


def compose(fragments: Mapping[str, Mapping[str, Query]]) -> Mapping[str, Mapping[str, Query]]:
    """Compose already imported declarations with the base catalogue for verification."""
    _LinuxQueries = lx_layer("read.query_catalog.catalog_linux")._LinuxQueries

    if unknown := fragments.keys() - OVERVIEW_QUERY_MODULES.keys():
        raise ValueError(f"unapproved overview query platform: {sorted(unknown)}")
    catalog = dict(READ_QUERIES)
    for platform, additions in fragments.items():
        base = catalog[platform]
        if overlap := (base.keys() | ({"version"} if platform == "linux" else set())) & additions.keys():
            raise ValueError(f"duplicate {platform} queries: {sorted(overlap)}")
        if any(not isinstance(query, Query) for query in additions.values()):
            raise ValueError(f"invalid query declaration for {platform}")
        merged = {**base, **additions}
        catalog[platform] = _LinuxQueries(merged) if isinstance(base, _LinuxQueries) else MappingProxyType(merged)
    return MappingProxyType(catalog)
