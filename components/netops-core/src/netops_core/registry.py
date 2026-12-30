"""Build one immutable registry per role at process startup."""

from __future__ import annotations

from collections.abc import Callable, Iterator, Mapping
from contextlib import AbstractContextManager, contextmanager
from dataclasses import InitVar, dataclass, field, replace
from functools import cache
from inspect import signature
from types import MappingProxyType, ModuleType
from typing import TYPE_CHECKING

from .api import (Capability, Family, MissingOperation, OperatingSystem, OperationContext, PluginResources,
                  PluginV1, TestedIdentity, require_one)
from .domain import Operation, Role, RoleKeys
from .platforms import MANIFEST
from .tools import PlanArgumentError as PlanArgumentError

if TYPE_CHECKING:
    # Handler input types for api without loading the audit or profile machinery at startup.
    from .profile_request import Request as Request
    from .rules import AuditContext as AuditContext

type Handler = Callable[[PluginResources, object], object]
type Bindings = Mapping[tuple[Operation, str], Handler]

# Only an explicit override binds this name here. The plugins package caches the union.
PLUGINS: tuple[PluginV1, ...]


def native_families() -> frozenset[Family]:
    """Read the fixed list without building role declarations."""
    from . import plugins

    return frozenset(package.FAMILY for package in plugins.PACKAGES)


def profile_systems() -> tuple[tuple[str, ...], tuple[str, ...]]:
    """Admin profile sources in release order, first native operations, then plan bindings."""
    from . import plugins

    native = tuple(os for package in plugins.PACKAGES for os in getattr(package, "NATIVE_PROFILE_SYSTEMS", ()))
    bound = tuple(os for package in plugins.PACKAGES for os in getattr(package, "BOUND_PROFILE_SYSTEMS", ()))
    return native, bound


def snapshot_parser(os: str, name: str) -> Callable:
    """Resolve a file parser before a role or device session exists."""
    from . import plugins

    for package in plugins.PACKAGES:
        parsers = package.snapshot_parsers()
        if (os, name) in parsers:
            return parsers[os, name]
    raise KeyError((os, name))


@cache
def tested_identities() -> tuple[TestedIdentity, ...]:
    """The tested identities that the plugin packages of the fixed list declare, in release order (podpora-api).

    Reads each package's identities field without building role declarations, as native_families does.
    """
    from . import plugins

    return tuple(row for package in plugins.PACKAGES for row in package.identities())


def strict_grammars():
    """Load shared grammars without building role declarations that need the default layer."""
    from . import plugins

    return tuple(grammar for package in plugins.PACKAGES for grammar in package.strict_grammars())


def _package(family: Family) -> ModuleType | None:
    """The plugin package of a native family, None for the others. Imports no other package, so an isolated import of
    one plugin stays isolated. Once plugins.PACKAGES is bound, it decides which packages exist."""
    from . import plugins

    if "PACKAGES" in vars(plugins):
        return next((package for package in plugins.PACKAGES if package.FAMILY is family), None)
    if not isinstance(family, Family) or family.value not in plugins.PACKAGE_NAMES:
        return None
    if family is Family.FORTINET:
        from .plugins import ft as found
    elif family is Family.EXTREME:
        from .plugins import xt as found
    elif family is Family.LINUX:
        from .plugins import lx as found
    elif family is Family.RUCKUS:
        from .plugins import ru as found
    elif family is Family.ARISTA:
        from .plugins import ar as found
    elif family is Family.JUNIPER:
        from .plugins import ju as found
    elif family is Family.CISCO:
        from .plugins import cs as found
    else:
        return None
    return found


def layer(family: Family, name: str, *, role: Role | None = None) -> ModuleType | None:
    """A layer module of a registered family package, imported on first use.

    `name` is relative to the package, "<layer>.<module>" with a layer of its LAYERS, e.g. "identity.fabric_engine".
    The package lists its modules itself (module(name), literal imports, so the Core import check sees every plugin
    module the registry loads) and imports only the named one. Loading a layer does not build declarations.
    """
    if role is not None:
        return role_layer(family, name, role)
    package = _package(family)
    if package is None or name.partition(".")[0] not in getattr(package, "LAYERS", ()):
        raise KeyError((family, name))
    return package.module(name)


def role_layer(family: Family, name: str, role: Role) -> ModuleType | None:
    """Resolve the package alias before the ordinary two-argument layer lookup."""
    package = _package(family)
    selected = getattr(package, "ROLE_LAYER_NAMES", {}).get(role, {}).get(name, name)
    return None if selected is None else layer(family, selected)


def role_family(platform: str, role: Role) -> Family | None:
    """The family whose plugin serves a platform of the role: its profile name, the OS name or an alias.

    None for a family without a plugin of the fixed list (the role holds its code), KeyError for an unknown platform.
    """
    for spec in MANIFEST.values():
        if platform in (getattr(spec, role.value), spec.os, spec.auditor_id, *spec.aliases, *spec.auditor_aliases):
            family = Family[spec.vendor.upper()]
            return family if _package(family) is not None else None
    raise KeyError(platform)


def _family_rows(os: str, hook: str) -> object | None:
    """The entry of an OS in a table that its plugin package offers; None without a native package or an entry."""
    spec = MANIFEST.get(os)
    package = _package(Family[spec.vendor.upper()]) if spec is not None else None
    offered = getattr(package, hook, None)
    return offered().get(os) if offered is not None else None


def login_patterns(os: str) -> object | None:
    """What the plugin of an OS (canonical name) declares about its login lines; None while it declares nothing."""
    return _family_rows(os, "login_patterns")


def firmware_records(os: str) -> object | None:
    """What the plugin of an OS (canonical name) declares about its version answers; None while it declares nothing."""
    return _family_rows(os, "firmware_records")


def lag_members(os: str) -> object | None:
    """What the plugin of an OS (canonical name) declares about its aggregate members; None while it declares nothing."""
    return _family_rows(os, "lag_members")


def _fixed_list(role: Role | None = None) -> tuple[PluginV1, ...]:
    """Load only the requested role's bindings unless a caller explicitly overrides PLUGINS."""
    if "PLUGINS" in globals():
        return PLUGINS
    from . import plugins

    return plugins.union() if role is None else plugins.declarations(role)


def __getattr__(name: str) -> object:
    if name == "PLUGINS":
        return _fixed_list()
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


def _validate_manifest(plugins: tuple[PluginV1, ...]) -> None:
    for plugin in plugins:
        for system in plugin.systems:
            spec = MANIFEST.get(system.name)
            if spec is None or system.role_keys != RoleKeys(spec.helper, spec.auditor, spec.admin):
                raise ValueError(f"OS or role keys disagree with the manifest: {system.name}")


def _validate_handler(handler: Handler, key: tuple[Operation, str]) -> None:
    """Check the call made by pin without invoking the handler."""
    try:
        signature(handler).bind(None, None)
    except (TypeError, ValueError) as error:
        raise ValueError(f"invalid handler signature for {key}") from error


def _validate_controllers(controllers: Mapping[str, str | None]) -> None:
    checked = set()
    for name in controllers:
        path = set()
        current = name
        while current is not None and current not in checked:
            if current not in controllers:
                raise ValueError(f"unknown controller OS: {current}")
            if current in path:
                raise ValueError(f"controller cycle at {current}")
            path.add(current)
            current = controllers[current]
        checked.update(path)


def _validate(plugins: tuple[PluginV1, ...]) -> None:
    families = set()
    names = set()
    controllers = {}
    variants = set()
    selectors = set()
    for plugin in plugins:
        if not isinstance(plugin, PluginV1) or type(plugin.api) is not int or plugin.api != 1:
            raise ValueError("unsupported plugin API")
        if plugin.id in families:
            raise ValueError(f"duplicate plugin: {plugin.id}")
        families.add(plugin.id)
        for system in plugin.systems:
            controllers[system.name] = system.controller_os
            for name in (system.name, *system.aliases):
                # Inventory normalizes OS names and aliases to lowercase.
                if name.lower() in names:
                    raise ValueError(f"duplicate OS name or alias: {name}")
                names.add(name.lower())
            roles = {role for role in Role if getattr(system.role_keys, role.value) is not None}
            if roles != {cap.role for cap in system.capabilities}:
                raise ValueError(f"incomplete role declarations for {system.name}")
            for cap in system.capabilities:
                operation = Operation(cap.role, system.name, cap.operation)
                variant = cap.variant
                key = (operation, variant.name)
                selector = (operation, variant.model, variant.version, variant.build)
                if key in variants or selector in selectors:
                    raise ValueError(f"duplicate variant: {key}")
                variants.add(key)
                selectors.add(selector)
                if len(set(cap.slots)) != len(cap.slots):
                    raise ValueError(f"duplicate slot for {key}")
                if cap.handler is not None:
                    _validate_handler(cap.handler, key)
    _validate_controllers(controllers)


@dataclass(frozen=True, slots=True)
class Registry:
    """Validate all declarations, binding only the current process's operations.

    A binding is keyed by canonical operation and variant name. The host supplies
    exactly the missing handlers for its role, never overrides of fixed handlers.
    """

    role: Role
    bindings: InitVar[Bindings | None] = None
    plugins: tuple[PluginV1, ...] = field(init=False)
    systems: Mapping[str, OperatingSystem] = field(init=False)
    aliases: Mapping[str, str] = field(init=False)
    operations: Mapping[Operation, tuple[Capability, ...]] = field(init=False)

    def __post_init__(self, bindings: Bindings | None) -> None:
        if not isinstance(self.role, Role):
            raise TypeError("role must be a Role")
        plugins = tuple(_fixed_list(self.role))
        _validate(plugins)
        # Explicit test models may use their own OS names and catalogue keys.
        if "PLUGINS" not in globals():
            _validate_manifest(plugins)
        pending = dict(bindings) if bindings is not None else {}
        systems = {}
        aliases = {}
        operations: dict[Operation, list[Capability]] = {}
        for plugin in plugins:
            for system in plugin.systems:
                systems[system.name] = system
                for alias in system.aliases:
                    aliases[alias] = system.name
                for cap in system.capabilities:
                    if cap.role is not self.role:
                        continue
                    op = Operation(self.role, system.name, cap.operation)
                    if cap.handler is None:
                        key = (op, cap.variant.name)
                        handler = pending.pop(key, None)
                        if not callable(handler):
                            raise ValueError(f"missing handler for {key}")
                        _validate_handler(handler, key)
                        cap = replace(cap, handler=handler)
                    operations.setdefault(op, []).append(cap)
        if pending:
            raise ValueError("unexpected role binding or handler override")

        object.__setattr__(self, "plugins", plugins)
        object.__setattr__(self, "systems", MappingProxyType(systems))
        object.__setattr__(self, "aliases", MappingProxyType(aliases))
        frozen = {op: tuple(caps) for op, caps in operations.items()}
        object.__setattr__(self, "operations", MappingProxyType(frozen))

    def select(
        self, operation: Operation, *, model: str | None = None,
        version: str | None = None, build: str | None = None,
    ) -> Capability:
        """Prefer matching exceptions. Never break ties by declaration order."""
        general = []
        exceptions = []
        for cap in self.operations.get(operation, ()):
            variant = cap.variant
            if variant.model is variant.version is variant.build is None:
                general.append(cap)
            elif (
                (variant.model is None or variant.model == model)
                and (variant.version is None or variant.version == version)
                and (variant.build is None or variant.build == build)
            ):
                exceptions.append(cap)
        return require_one(operation, tuple(exceptions or general))

    @contextmanager
    def pin(
        self, operation: Operation, resources: AbstractContextManager[PluginResources], *,
        model: str | None = None, version: str | None = None, build: str | None = None,
    ) -> Iterator[Callable[[object], object]]:
        """Keep one handler and one host-owned target/session for the entire scope."""
        with resources as bound:
            selected = self.select(operation, model=model, version=version, build=build)
            context = bound.services
            if isinstance(context, OperationContext):
                if context.operation != operation:
                    raise MissingOperation(operation)
            elif selected.requires_host:
                raise MissingOperation(operation)
            handler = selected.handler
            if not callable(handler):
                raise MissingOperation(operation)

            def invoke(request: object) -> object:
                if bound is None:
                    raise RuntimeError("operation scope has ended")
                return handler(bound, request)

            try:
                yield invoke
            finally:
                bound = None
