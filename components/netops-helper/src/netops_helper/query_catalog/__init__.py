"""Canonical platform map for phase-1 read-query catalogues."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from types import MappingProxyType

from netops_core.api import Family
from netops_core.platforms import MANIFEST
from netops_core.read import query as core_query
from netops_core.registry import layer

from .. import deferred
from ..plugin_host import cs_page as _page, lx_layer, read_catalogue, ru_layer, xt_layer
from . import model
from .model import Query, slot_contract as slot_contract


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

    @property
    def platforms(self):
        return _platforms()

    def __getitem__(self, platform):
        queries = self.platforms[platform]
        if queries is Family.CISCO:
            return _page().query_catalog___Catalogue____getitem__(
                self, platform, IPV4_ADDRESS=model.IPV4_ADDRESS, IPV6_ADDRESS=model.IPV6_ADDRESS)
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


@deferred.once
def _platforms():
    return MappingProxyType({
        "linux": _LinuxCatalogue("read.query_catalog.catalog_linux"),
        "fortinet": FORTINET_QUERIES,
        "exos": _ExtremeCatalogue("read.query_catalog.extreme"),
        "fabric_engine": _ExtremeCatalogue("read.query_catalog.catalog_fabric_engine"),
        **{spec.helper: Family.CISCO for spec in MANIFEST.values() if spec.helper and spec.vendor == "cisco"},
        "arista_eos": Family.ARISTA,
        "juniper_junos": Family.JUNIPER,
        "juniper_junos_els": Family.JUNIPER,
        "ruckus_unleashed": _RuckusCatalogue("read.query_catalog.catalog_ruckus"),
        "ruckus_zoneflex": _RuckusCatalogue("read.query_catalog.catalog_ruckus_zoneflex"),
        "fortiadc": FORTIADC_QUERIES,
    })


READ_QUERIES: Mapping[str, Mapping[str, Query]] = _Catalogue()


def __getattr__(name):
    if name == "OVERVIEW_QUERY_MODULES":
        return _overview_query_modules()
    profiles = {
        "ARISTA_EOS_QUERIES": "arista_eos",
        "JUNIPER_JUNOS_QUERIES": "juniper_junos",
        "JUNIPER_JUNOS_ELS_QUERIES": "juniper_junos_els",
    }
    if name not in profiles:
        if name.endswith("_QUERIES") and (profile := _page().query_catalog____getattr__(name)) is not None:
            return READ_QUERIES[profile]
        raise AttributeError(name)
    return READ_QUERIES[profiles[name]]


def proxy_read_tables(
    catalog: Mapping[str, Mapping[str, Query]] = READ_QUERIES,
) -> tuple[dict[str, frozenset[str]], dict[str, dict[str, dict[str, dict[str, object]]]]]:
    """The query names and slot contracts of every platform for the proxy, derived from the Query declarations."""
    return core_query.proxy_read_tables(catalog, lx_layer("read.query_catalog.catalog_linux").PROXY_EXCLUDED)


# Declarations are independent of the overview adapters. The base catalogue stays
# public until the integration step explicitly activates reviewed fragments.
@deferred.once
def _overview_query_modules():
    return MappingProxyType({
        **_page().query_catalog__OVERVIEW_QUERY_MODULES,
        "juniper_junos": "overview_junos", "juniper_junos_els": "overview_junos",
        "linux": "overview_linux",
    })


def compose(fragments: Mapping[str, Mapping[str, Query]]) -> Mapping[str, Mapping[str, Query]]:
    """Compose already imported declarations with the base catalogue for verification."""
    rules = lx_layer("read.query_catalog.catalog_linux")
    return core_query.compose(fragments, catalog=READ_QUERIES, approved=_overview_query_modules(),
                              reserved=rules.RESERVED, wrappers=rules.WRAPPERS)
