"""Build one immutable registry per role at process startup."""

from __future__ import annotations

from collections.abc import Callable, Iterator, Mapping
from contextlib import AbstractContextManager, contextmanager
from dataclasses import InitVar, dataclass, field, replace
from types import MappingProxyType

from . import legacy
from .api import Capability, MissingOperation, OperatingSystem, PluginResources, PluginV1, require_one
from .domain import Operation, Role
from .plugins import PLUGINS
from .tools import PlanArgumentError as PlanArgumentError

type Handler = Callable[[PluginResources, object], object]
type Bindings = Mapping[tuple[Operation, str], Handler]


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
    Supplying role catalogues adds all six adapted families to the fixed list.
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
        plugins = tuple(PLUGINS)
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
