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


def layer(family: Family, name: str) -> ModuleType:
    """A layer module of a registered family package, imported on first use.

    `name` is relative to the package, "<layer>.<module>" with a layer of its LAYERS, e.g. "identity.fabric_engine".
    Only the named module is imported (literal imports, so the Core import check sees every plugin module the
    registry loads). The registry serves the identity, disclosure, read, audit and plan layers.
    The disclosure, audit and plan modules are imported by their full name, so setting a module's entry
    in sys.modules to None raises ModuleNotFoundError for that name. Loading a layer does not build declarations.
    """
    from . import plugins

    # Every literal branch below is a module of P/xt. Until plugins.PACKAGES is bound, P/xt stands for its entry
    # there, so a direct Extreme layer lookup does not import the other packages; afterwards PACKAGES decides.
    if "PACKAGES" in vars(plugins):
        packages = plugins.PACKAGES
    else:
        from .plugins import xt

        packages = (xt,)
    if not any(package.FAMILY is family and name.partition(".")[0] in getattr(package, "LAYERS", ())
               for package in packages):
        raise KeyError((family, name))
    if name == "identity.banner":
        from .plugins.xt.identity import banner as found
    elif name == "identity.exos_config":
        from .plugins.xt.identity import exos_config as found
    elif name == "identity.fabric_engine":
        from .plugins.xt.identity import fabric_engine as found
    elif name == "identity.fabric_engine_config":
        from .plugins.xt.identity import fabric_engine_config as found
    elif name == "identity.fabric_engine_ssh":
        from .plugins.xt.identity import fabric_engine_ssh as found
    elif name == "disclosure.config_exos":
        import netops_core.plugins.xt.disclosure.config_exos as found
    elif name == "disclosure.config_exos_adapter":
        import netops_core.plugins.xt.disclosure.config_exos_adapter as found
    elif name == "disclosure.config_fabric_engine_adapter":
        import netops_core.plugins.xt.disclosure.config_fabric_engine_adapter as found
    elif name == "disclosure.grammar_exos":
        import netops_core.plugins.xt.disclosure.grammar_exos as found
    elif name == "disclosure.grammar_fabric_engine":
        import netops_core.plugins.xt.disclosure.grammar_fabric_engine as found
    elif name == "disclosure.grammar_log_exos":
        import netops_core.plugins.xt.disclosure.grammar_log_exos as found
    elif name == "disclosure.sanitize_exos":
        import netops_core.plugins.xt.disclosure.sanitize_exos as found
    elif name == "disclosure.secret_syntax_exos":
        import netops_core.plugins.xt.disclosure.secret_syntax_exos as found
    elif name == "disclosure.voss":
        import netops_core.plugins.xt.disclosure.voss as found
    elif name == "read.edp":
        from .plugins.xt.read import edp as found
    elif name == "read.exos_ports":
        from .plugins.xt.read import exos_ports as found
    elif name == "read.exos_routing_tables":
        from .plugins.xt.read import exos_routing_tables as found
    elif name == "read.exos_stack":
        from .plugins.xt.read import exos_stack as found
    elif name == "read.fabric_engine_reads":
        from .plugins.xt.read import fabric_engine_reads as found
    elif name == "read.fabric_engine_tables":
        from .plugins.xt.read import fabric_engine_tables as found
    elif name == "read.log_exos":
        from .plugins.xt.read import log_exos as found
    elif name == "read.overview.overview_exos":
        from .plugins.xt.read.overview import overview_exos as found
    elif name == "read.overview.overview_fabric_engine":
        from .plugins.xt.read.overview import overview_fabric_engine as found
    elif name == "read.query_catalog.catalog_fabric_engine":
        from .plugins.xt.read.query_catalog import catalog_fabric_engine as found
    elif name == "read.query_catalog.extreme":
        from .plugins.xt.read.query_catalog import extreme as found
    elif name == "read.read_exos_services":
        from .plugins.xt.read import read_exos_services as found
    elif name == "read.switch_mlag_exos":
        from .plugins.xt.read import switch_mlag_exos as found
    elif name == "adapter.backup_exos":
        import netops_core.plugins.xt.adapter.backup_exos as found
    elif name == "adapter.backup_fabric_engine":
        import netops_core.plugins.xt.adapter.backup_fabric_engine as found
    elif name == "adapter.exec_exos":
        import netops_core.plugins.xt.adapter.exec_exos as found
    elif name == "adapter.exec_exos_acl":
        import netops_core.plugins.xt.adapter.exec_exos_acl as found
    elif name == "adapter.exec_fabric_engine":
        import netops_core.plugins.xt.adapter.exec_fabric_engine as found
    elif name == "adapter.exos_maintenance":
        import netops_core.plugins.xt.adapter.exos_maintenance as found
    elif name == "adapter.exos_restore":
        import netops_core.plugins.xt.adapter.exos_restore as found
    elif name == "adapter.exos_save":
        import netops_core.plugins.xt.adapter.exos_save as found
    elif name == "adapter.fabric_engine_execution":
        import netops_core.plugins.xt.adapter.fabric_engine_execution as found
    elif name == "adapter.fabric_engine_restore":
        import netops_core.plugins.xt.adapter.fabric_engine_restore as found
    elif name == "adapter.fabric_engine_save":
        import netops_core.plugins.xt.adapter.fabric_engine_save as found
    elif name == "plan.exos":
        import netops_core.plugins.xt.plan.exos as found
    elif name == "plan.exos_aaa":
        import netops_core.plugins.xt.plan.exos_aaa as found
    elif name == "plan.exos_access_profiles":
        import netops_core.plugins.xt.plan.exos_access_profiles as found
    elif name == "plan.exos_acl":
        import netops_core.plugins.xt.plan.exos_acl as found
    elif name == "plan.exos_g44":
        import netops_core.plugins.xt.plan.exos_g44 as found
    elif name == "plan.exos_g46":
        import netops_core.plugins.xt.plan.exos_g46 as found
    elif name == "plan.exos_netlogin":
        import netops_core.plugins.xt.plan.exos_netlogin as found
    elif name == "plan.exos_poe":
        import netops_core.plugins.xt.plan.exos_poe as found
    elif name == "plan.exos_port_controls":
        import netops_core.plugins.xt.plan.exos_port_controls as found
    elif name == "plan.exos_secrets":
        import netops_core.plugins.xt.plan.exos_secrets as found
    elif name == "plan.exos_services":
        import netops_core.plugins.xt.plan.exos_services as found
    elif name == "plan.exos_vlan_vr":
        import netops_core.plugins.xt.plan.exos_vlan_vr as found
    elif name == "plan.membership":
        import netops_core.plugins.xt.plan.membership as found
    elif name == "audit.checks_exos":
        import netops_core.plugins.xt.audit.checks_exos as found
    elif name == "audit.checks_fabric_engine":
        import netops_core.plugins.xt.audit.checks_fabric_engine as found
    elif name == "audit.exos_collect":
        import netops_core.plugins.xt.audit.exos_collect as found
    elif name == "audit.exos_readback":
        import netops_core.plugins.xt.audit.exos_readback as found
    elif name == "audit.fabric_engine_collect":
        import netops_core.plugins.xt.audit.fabric_engine_collect as found
    elif name == "audit.l1_exos":
        import netops_core.plugins.xt.audit.l1_exos as found
    elif name == "audit.l1_fabric_engine":
        import netops_core.plugins.xt.audit.l1_fabric_engine as found
    elif name == "plan":
        import netops_core.plugins.xt.plan as found
    elif name == "plan.fabric_engine_accounts":
        import netops_core.plugins.xt.plan.fabric_engine_accounts as found
    elif name == "plan.fabric_engine_admin":
        import netops_core.plugins.xt.plan.fabric_engine_admin as found
    elif name == "plan.fabric_engine_enrollment":
        import netops_core.plugins.xt.plan.fabric_engine_enrollment as found
    elif name == "plan.fabric_engine_fabric":
        import netops_core.plugins.xt.plan.fabric_engine_fabric as found
    elif name == "plan.fabric_engine_pair":
        import netops_core.plugins.xt.plan.fabric_engine_pair as found
    elif name == "plan.fabric_engine_services":
        import netops_core.plugins.xt.plan.fabric_engine_services as found
    elif name == "plan.fabric_engine_l2":
        import netops_core.plugins.xt.plan.fabric_engine_l2 as found
    elif name == "plan.fabric_engine_l3":
        import netops_core.plugins.xt.plan.fabric_engine_l3 as found
    elif name == "audit.management_exos":
        import netops_core.plugins.xt.audit.management_exos as found
    else:
        raise KeyError((family, name))
    return found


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
