"""Build one immutable registry per role at process startup."""

from __future__ import annotations

from collections.abc import Callable, Iterator, Mapping
from contextlib import AbstractContextManager, contextmanager
from dataclasses import InitVar, dataclass, field, replace
from functools import cache
from types import MappingProxyType, ModuleType

from . import legacy
from .api import (Capability, Family, MissingOperation, OperatingSystem, PluginResources, PluginV1, TestedIdentity,
                  require_one)
from .domain import Operation, Role
from .platforms import MANIFEST
from .tools import PlanArgumentError as PlanArgumentError

type Handler = Callable[[PluginResources, object], object]
type Bindings = Mapping[tuple[Operation, str], Handler]

# The full fixed list of all roles, bound on first use by _fixed_list (plugins import Family.adapted, which reads
# this module). A registry builds only its own role's declarations unless a caller binds this name.
PLUGINS: tuple[PluginV1, ...]


def native_families() -> frozenset[Family]:
    """Families declared by the plugin packages of the fixed list. All others are adapted.

    Reads each package's FAMILY field, not the built declarations, so it also answers
    while the fixed list is being declared (PluginV1 validation asks Family.adapted).
    The plugin list is imported lazily for the same reason.
    """
    from . import plugins

    return frozenset(package.FAMILY for package in plugins.PACKAGES)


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
    if family is Family.FORTINET:
        from .plugins import ft as found
    elif family is Family.EXTREME:
        from .plugins import xt as found
    elif family is Family.LINUX:
        from .plugins import lx as found
    elif family is Family.RUCKUS:
        from .plugins import ru as found
    else:
        return None
    return found


def layer(family: Family, name: str) -> ModuleType:
    """A layer module of a registered family package, imported on first use.

    `name` is relative to the package, "<layer>.<module>" with a layer of its LAYERS, e.g. "identity.fabric_engine".
    The package lists its modules itself (module(name), literal imports, so the Core import check sees every plugin
    module the registry loads) and imports only the named one. Loading a layer does not build declarations.
    An empty module is the reserved target of a pending move.
    """
    package = _package(family)
    if package is None or name.partition(".")[0] not in getattr(package, "LAYERS", ()):
        raise KeyError((family, name))
    return package.module(name)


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


def _fixed_list(role: Role | None = None) -> tuple[PluginV1, ...]:
    """The fixed plugin list, imported on first use. Tests may replace PLUGINS for every role.

    With a role, only that role's declarations (other roles' bindings stay unimported).
    Without one, the explicit union of all roles, bound to PLUGINS.
    """
    global PLUGINS
    try:
        return PLUGINS
    except NameError:
        from . import plugins

        if role is not None:
            return plugins.declarations(role)
        PLUGINS = plugins.union()
        return PLUGINS


def __getattr__(name: str) -> object:
    if name == "PLUGINS":
        return _fixed_list()
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


def _validate(plugins: tuple[PluginV1, ...]) -> None:
    families = set()
    names = set()
    variants = set()
    selectors = set()
    for plugin in plugins:
        if not isinstance(plugin, PluginV1) or type(plugin.api) is not int or plugin.api != 1:
            raise ValueError("unsupported plugin API")
        if plugin.id in families:
            raise ValueError(f"duplicate plugin: {plugin.id}")
        families.add(plugin.id)
        for system in plugin.systems:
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


@dataclass(frozen=True, slots=True)
class Registry:
    """Validate all declarations, binding only the current process's operations.

    A binding is keyed by canonical operation and variant name. The host supplies
    exactly the missing handlers for its role, never overrides of fixed handlers.
    Supplying role catalogues adds the adapted families to the fixed list.
    """

    role: Role
    bindings: InitVar[Bindings | None] = None
    catalogs: InitVar[legacy.Catalogs | None] = field(default=None, kw_only=True)
    plugins: tuple[PluginV1, ...] = field(init=False)
    systems: Mapping[str, OperatingSystem] = field(init=False)
    aliases: Mapping[str, str] = field(init=False)
    operations: Mapping[Operation, tuple[Capability, ...]] = field(init=False)

    def __post_init__(self, bindings: Bindings | None, catalogs: legacy.Catalogs | None) -> None:
        if not isinstance(self.role, Role):
            raise TypeError("role must be a Role")
        plugins = tuple(_fixed_list(self.role))
        if catalogs is not None:
            plugins += legacy.declarations(self.role, catalogs)
        _validate(plugins)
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
            handler = self.select(operation, model=model, version=version, build=build).handler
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
