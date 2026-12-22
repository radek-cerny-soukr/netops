"""Verified device and session identities and immutable views of the startup registry."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field
from enum import Enum
from types import MappingProxyType
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from .api import Family
    from .registry import Registry


class Build(Enum):
    NOT_APPLICABLE = "not_applicable"


NO_BUILD = Build.NOT_APPLICABLE


@dataclass(frozen=True)
class DeviceIdentity:
    """Verified fields for display. Only the key normalizes equivalent spellings."""

    vendor: str
    os: str
    version: str | None
    build: str | Build | None  # None is unknown, NO_BUILD means the release stands alone.
    model: str | None

    def __post_init__(self):
        if self.build is not None and self.build is not NO_BUILD and not isinstance(self.build, str):
            raise TypeError("a firmware build must be text")

    @property
    def key(self):
        model = self.model.strip().upper() if self.model else None
        return self.vendor, self.os, self.version, self.build, model or None


@dataclass(frozen=True, eq=False)
class SessionIdentity:
    """Bind one target to its own session. The comparison key identifies hardware and firmware only."""

    target: str
    session: object = field(repr=False)
    device: DeviceIdentity
    controller: DeviceIdentity | None = None

    @property
    def key(self):
        return (self.controller.key if self.controller else None, self.device.key)


@dataclass(frozen=True, kw_only=True)
class CatalogOrder:
    """Presentation details supplied by adapters, independent of plugin grouping."""

    inventory: int = 0
    admin: int = 0
    helper: int = 0
    helper_inventory: str | None = None
    helper_alias_first: bool = False
    auditor_aliases: tuple[str, ...] = ()


@dataclass(frozen=True)
class PlatformMaps:
    platforms: tuple[str, ...]
    auditor_platforms: tuple[str, ...]
    aliases: Mapping[str, str]
    helper_inventory: tuple[str, ...]
    helper_catalogs: Mapping[str, str]
    admin_profiles: Mapping[str, str]
    auditor_catalogs: Mapping[str, tuple[str, ...]]
    inventory_aliases: Mapping[str, str]

    @classmethod
    def from_registry(cls, registry: Registry, order: Mapping[str, CatalogOrder]) -> PlatformMaps:
        """Use declared keys only. Inventory aliases do not grant Auditor access."""
        details = {name: order.get(name, CatalogOrder()) for name in registry.systems}
        systems = sorted(registry.systems.values(), key=lambda os: details[os.name].inventory)
        helpers = [os for os in systems if os.role_keys.helper]
        aliases = {alias: os.name for os in systems for alias in os.aliases}
        catalogs = {}
        for os in sorted(helpers, key=lambda os: details[os.name].helper):
            names = (*os.aliases, os.name) if details[os.name].helper_alias_first else (os.name, *os.aliases)
            catalogs.update(dict.fromkeys(names, os.role_keys.helper))
        profiles = {}
        for os in sorted(systems, key=lambda os: details[os.name].admin):
            if key := os.role_keys.admin:
                if key in profiles:
                    raise ValueError(f"duplicate Admin profile: {key}")
                profiles[key] = os.name
        groups = {}
        for os in systems:
            if key := os.role_keys.auditor:
                names = groups.setdefault(key, [])
                names.extend(name for name in (os.name, *details[os.name].auditor_aliases) if name != key)
        auditor = {key: tuple(groups[key]) for key in sorted(groups)}
        inventory = {}
        for key, names in auditor.items():
            for name in (key, *names):
                if inventory.setdefault(name, key) != key:
                    raise ValueError(f"ambiguous Auditor alias: {name}")
        return cls(
            tuple(os.name for os in helpers),
            tuple(os.name for os in systems if os.role_keys.auditor and not os.role_keys.helper),
            MappingProxyType(aliases),
            tuple(details[os.name].helper_inventory or os.role_keys.helper for os in helpers),
            MappingProxyType(catalogs), MappingProxyType(profiles),
            MappingProxyType(auditor), MappingProxyType(inventory),
        )

    def catalog_platform(self, profile) -> str | None:
        """Resolve an exact Admin profile first, then a normalized inventory name."""
        if not isinstance(profile, str):
            return None
        name = self.admin_profiles.get(profile, profile).strip().lower()
        if name in self.platforms or name in self.auditor_platforms:
            return name
        return self.aliases.get(name)


def image_banners(family: Family, text: str) -> tuple:
    """The software image banners of a device's version output, parsed by the one banner parser of its family.

    The parser is the family plugin's identity layer "identity.banner", reached through the registry
    (`registry.layer`); KeyError for a family without one. Each item tells the release, its build and whether the
    banner is complete (see the layer for the fields); an empty tuple when the output has no banner.
    """
    from .registry import layer

    return layer(family, "identity.banner").image_banners(text)
