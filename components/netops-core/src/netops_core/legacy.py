"""Declarations for role-owned catalogues. Only the active role supplies its operation names."""

from __future__ import annotations

from collections.abc import Collection, Iterable, Mapping
from types import MappingProxyType
from typing import Protocol

from . import __version__
from .api import Capability, CapabilityKind, Family, OperatingSystem, PluginV1
from .domain import Operation, Role, RoleKeys
from .formats import CommandGrammar, LineGrammar, TextGrammar
from .platforms import MANIFEST, Platform


type Catalogs = Mapping[str, tuple[Capability, ...]]

# The identity reader calls this query "version" internally. Never publish that alias.
LINUX_VERSION = Operation(Role.HELPER, "linux", "kernel")

# Admin binds the corresponding Helper grammar to secret_syntax at startup.
GRAMMARS = MappingProxyType({
    "cisco_nxos": CommandGrammar,
    "exos": LineGrammar,
    "fabric_engine": TextGrammar,
})


class _Query(Protocol):
    @property
    def slots(self) -> Mapping[str, object]: ...


class _Rule(Protocol):
    @property
    def id(self) -> str: ...


class _Profile(Protocol):
    @property
    def platform(self) -> str: ...
    @property
    def table(self) -> str: ...
    @property
    def ops(self) -> tuple[str, ...]: ...
    @property
    def undo_ops(self) -> tuple[str, ...]: ...


def _native_keys(role: Role) -> set[str]:
    return {key for spec in MANIFEST.values() if not Family[spec.vendor.upper()].adapted
            and (key := getattr(spec, role.value)) is not None}


def helper(queries: Mapping[str, Mapping[str, _Query]]) -> Catalogs:
    """Preserve catalogue and slot order, including internal-only reads."""
    native = _native_keys(Role.HELPER)
    return {
        key: tuple(Capability(Role.HELPER, CapabilityKind.QUERY, name, slots=tuple(query.slots))
                   for name, query in items.items())
        for key, items in queries.items() if key not in native
    }


def auditor(catalogs: Mapping[str, Iterable[_Rule]]) -> Catalogs:
    native = _native_keys(Role.AUDITOR)
    return {
        key: tuple(Capability(Role.AUDITOR, CapabilityKind.RULE, rule.id) for rule in rules)
        for key, rules in catalogs.items() if key not in native
    }


def admin(profiles: Iterable[_Profile], *, pair_tables: Collection[str], zoneflex_tables: Collection[str]) -> Catalogs:
    """Keep paired changes and undo-only verbs out of ordinary profile dispatch."""
    native = _native_keys(Role.ADMIN)
    catalogs: dict[str, list[Capability]] = {}
    zoneflex = set()
    paired = set()
    for profile in profiles:
        key, table = profile.platform, profile.table
        if key in native:
            continue
        pair = key == "fabric_engine" and table in pair_tables
        if pair:
            paired.add(table)
        if key == "ruckus_zoneflex":
            zoneflex.add(table)
        special = pair or key in ("ruckus_zoneflex", "linux")
        kind = CapabilityKind.STEP_ADAPTER if special else CapabilityKind.PROFILE
        caps = catalogs.setdefault(key, [])
        prefix = "pair:" if pair else ""
        for op in profile.ops:
            caps.append(Capability(Role.ADMIN, kind, f"{prefix}{table}:{op}"))
        for op in profile.undo_ops:
            caps.append(Capability(Role.ADMIN, kind, f"undo:{prefix}{table}:{op}"))
    if zoneflex != set(zoneflex_tables):
        raise ValueError("ZoneFlex families disagree with profiles")
    if paired != set(pair_tables):
        raise ValueError("missing Fabric Engine pair profile")
    return {key: tuple(caps) for key, caps in catalogs.items()}


def _system(spec: Platform, role: Role, catalogs: Catalogs) -> OperatingSystem:
    keys = RoleKeys(spec.helper, spec.auditor, spec.admin)
    caps = [Capability(r, CapabilityKind.DISCLOSURE, "disclosure")
            for r in Role if getattr(keys, r.value) is not None]
    if spec.os in GRAMMARS:
        caps.append(Capability(Role.ADMIN, CapabilityKind.DISCLOSURE, "secret_syntax"))
    key = getattr(keys, role.value)
    if key is not None:
        items = catalogs.get(key)
        if not items or any(cap.role is not role or cap.handler is not None for cap in items):
            raise ValueError(f"missing or invalid {role} catalogue for {spec.os}")
        caps.extend(items)
    return OperatingSystem(spec.os, keys, tuple(caps), spec.aliases)


def declarations(role: Role, catalogs: Catalogs) -> tuple[PluginV1, ...]:
    """Expand shared keys by canonical OS before binding. Never infer one role from another."""
    plugins = []
    for family in Family:
        if family.adapted:
            vendor = family.name.lower()
            systems = tuple(_system(spec, role, catalogs) for spec in MANIFEST.values() if spec.vendor == vendor)
            plugins.append(PluginV1(family, __version__, vendor, systems))
    required = {getattr(system.role_keys, role.value) for plugin in plugins for system in plugin.systems}
    if catalogs.keys() - required:
        raise ValueError(f"unexpected {role} catalogue")
    return tuple(plugins)
