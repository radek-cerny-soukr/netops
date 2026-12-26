"""The Helper's host for native plugins, and the Helper's access to plugin capabilities through the Core registry.

A role never imports a plugin. The Helper reaches a plugin capability only through its process registry
(`legacy.build_registry`, the Core `Registry` with the adapted families): it selects the one variant of
(Role.HELPER, OS, operation), pins it with `PluginResources` whose services are the operation context of this host
(`operation_context`), and calls the handler once. The host is `HelperHost` of `netops_core.host`; each group is
bound directly to the Helper module behind it. Host and registry are assembled lazily, once per process; nothing
else is kept between calls.

Target and session of a call: a call that belongs to a device operation passes the operation's own target (the
inventory name), device and session identities, and they go unchanged into `PluginResources`. A call without a
device operation (catalogue entries, parsers, the table hooks behind `tables.request`/`tables.parse`, the sequence
rendering behind `read_policy.render_read_sequence`) gets the default context: target DEFAULT_TARGET, no device
and no session, so a plugin step that needs a session fails instead of reaching a device.

Errors: a failed variant selection is the Helper's refusal of the platform (`ValueError`, the text of
`read_policy.normalize_platform`). Plugin errors become Helper errors with the same text: `api.PolicyScopeError` is
`auth.PolicyScopeError`, `api.UnsupportedConfigurationFirmware` is `configuration.UnsupportedConfigurationFirmware`
with its records, the plugin's `ProductIdentityRefused` is `engine._ProductIdentityError` (by its reason, platform and rc); `api.Unparsed` and `api.UnsupportedPlatform` are already `ValueError` and pass unchanged. What `plugin_call` returns
is not wrapped, because K reads the Helper's capabilities (the table family, its services) by identity; a caller that
calls on a returned object runs those calls in `converting()`, which converts the same errors.
"""

from __future__ import annotations

from contextlib import nullcontext
from functools import cache, wraps
from inspect import isfunction
from types import ModuleType, SimpleNamespace
from typing import TYPE_CHECKING, get_type_hints

from netops_core import api
from netops_core.api import PluginResources
from netops_core.domain import Operation, Role
from netops_core.host import HelperHost, bind_group, converting_errors, operation_context

if TYPE_CHECKING:
    from netops_core.registry import Registry

DEFAULT_TARGET = "helper"
MAX_SHOWN_PLATFORM = 64
ENGINE_MEMBERS = ("read_from_device", "cli_refused", "transport_cause", "transport_failure")


@cache
def host() -> HelperHost:
    """The Helper host: every group of HelperHost bound to its Helper module."""
    from . import (configuration, engine, inventory, normalization, port_errors, port_vlan, read_policy,
                   read_visibility, sanitize, tables, triage_health, triage_routing, triage_wifi, wifi_common,
                   wifi_parse)
    from .overview import model as overview

    modules = dict(configuration=configuration, inventory=inventory, normalization=normalization, overview=overview,
                   port_errors=port_errors, port_vlan=port_vlan, read_policy=read_policy,
                   read_visibility=read_visibility, sanitize=sanitize, tables=tables, triage_health=triage_health,
                   triage_routing=triage_routing, triage_wifi=triage_wifi, wifi_common=wifi_common, wifi_parse=wifi_parse)
    sources = dict.fromkeys(ENGINE_MEMBERS, engine)
    return SimpleNamespace(**{
        name: bind_group(protocol, modules[name], sources=sources if name == "configuration" else None,
                         wrap=_api_errors if name == "triage_health" else None)
        for name, protocol in get_type_hints(HelperHost).items()})


def _api_errors(function):
    """A parser of the Helper triage as the plugin calls it: the plugin catches `api.Unparsed` and `api.UnsupportedPlatform`,
    so the refusals of the role's parsers (its own `ValueError` classes of the same text) become those."""
    @wraps(function)
    def call(*args, **keywords):
        from . import triage_health
        try:
            return function(*args, **keywords)
        except triage_health.UnsupportedPlatform as error:
            raise api.UnsupportedPlatform(str(error)) from error
        except triage_health.Unparsed as error:
            raise api.Unparsed(str(error)) from error
    return call


@cache
def registry() -> Registry:
    """The Helper process registry: the native plugins and the adapted families."""
    from .legacy import build_registry

    return build_registry()


def xt_layer(name: str) -> ModuleType:
    """A layer module of the Extreme plugin (P/xt) through the Core registry (`registry.layer`); the role never
    imports the plugin. `name` is relative to the plugin, e.g. "identity.fabric_engine"."""
    from netops_core.registry import layer

    return layer(api.Family.EXTREME, name)


def lx_layer(name: str) -> ModuleType:
    """A layer module of the Linux plugin (P/lx) through the Core registry, as xt_layer for the Extreme plugin."""
    from netops_core.registry import layer

    return layer(api.Family.LINUX, name)


def ru_layer(name: str) -> ModuleType:
    """A layer module of the Ruckus plugin (P/ru) through the Core registry, as xt_layer for the Extreme plugin."""
    from netops_core.registry import layer

    return layer(api.Family.RUCKUS, name)


def family_layer(platform: str, name: str) -> ModuleType | None:
    """A layer module of the plugin that serves a platform (a Helper profile such as "fortinet", or an OS), as xt_layer for the Extreme plugin.

    The family comes from the platform table, so the caller names no vendor. None for a family without a plugin: its
    code is in the role. An unknown platform is refused, an unknown layer is a KeyError of the registry."""
    from netops_core.registry import layer, role_family

    try:
        family = role_family(platform, Role.HELPER)
    except KeyError:
        raise _refused(platform) from None
    return None if family is None else layer(family, name)


def _refused(platform: object) -> ValueError:
    shown = str(platform)
    if len(shown) > MAX_SHOWN_PLATFORM:
        shown = shown[:MAX_SHOWN_PLATFORM] + "..."
    return ValueError(f"unsupported platform: {shown}")


def _role_error(error: api.PluginError) -> Exception | None:
    from .auth import PolicyScopeError
    from .configuration import UnsupportedConfigurationFirmware

    if isinstance(error, api.PolicyScopeError):
        return PolicyScopeError(str(error))
    if isinstance(error, api.UnsupportedConfigurationFirmware):
        return UnsupportedConfigurationFirmware(str(error), detected=error.detected, supported=error.supported)
    if type(error).__name__ == "ProductIdentityRefused":
        # The plugin's refusal of the live identity: rebuilt from its reason, platform and rc, never from its text.
        from .engine import _ProductIdentityError
        return _ProductIdentityError(error.platform, error.rc, error.reason)
    return None


def converting():
    """A block of calls in which plugin errors become Helper errors."""
    return converting_errors(_role_error)


def plugin_call(name: str, platform: str, request: object = None, *, target: str = DEFAULT_TARGET,
                device: object = None, session: object = None, model: str | None = None,
                version: str | None = None, build: str | None = None, services: object = None) -> object:
    """Select the variant of operation `name` for the platform (a Helper profile such as "fortinet", or an OS),
    and call it once with `request` in the context of this host.

    services replaces the context only for the operations that take the read-specific services of one call
    instead of the host (triage_flow, triage_vpn, triage_wifi, wifi_rest, history, diagnostics and planning
    reads of the proxy); the caller builds them for that call."""
    view = registry()
    os = view.aliases.get(platform, platform) if isinstance(platform, str) else None
    if os not in view.systems:
        raise _refused(platform)
    operation = Operation(Role.HELPER, os, name)
    try:
        view.select(operation, model=model, version=version, build=build)
    except api.OperationError:
        raise _refused(platform) from None
    context = operation_context(operation, host()) if services is None else services
    resources = PluginResources(target, device, session, context)
    with converting():
        with view.pin(operation, nullcontext(resources), model=model, version=version, build=build) as invoke:
            return invoke(request)


def capability(name: str, platform: str, **context) -> object:
    """A capability without a request: a catalogue entry, a constant or an object such as the table family."""
    return plugin_call(name, platform, None, **context)


def triage_call(name: str, request: object, *, platform: str = "fortios", **context) -> object:
    """A FortiOS triage of the plugin, called by the role that owns the reads (`plugin_call` for a triage).

    The plugin refuses with `api.UnsupportedPlatform` (the identity read failed, another product) and `api.Unparsed`;
    the role's triage runner (`engine._run_triage`) catches the refusals of `triage_health`, so they are rebuilt as
    those with the same text. `context` is that of `plugin_call`: `services` are the read-specific services of the triage
    (`triage_wifi.Services`, the `read` and `clock` of `triage_vpn`, `triage_flow.FlowServices`; routing takes the
    host) and `target` is the alias of the device."""
    from . import triage_health
    try:
        return plugin_call(name, platform, request, **context)
    except api.UnsupportedPlatform as error:
        raise triage_health.UnsupportedPlatform(str(error)) from error
    except api.Unparsed as error:
        raise triage_health.Unparsed(str(error)) from error


def table_services(platform: str = "fortinet") -> SimpleNamespace:
    """What the Fortinet family needs in `s` of `netops_core.read.tables`: `families` holds the plugin's family
    (first, before the role's adapter of the other families), the other attributes are the services of its hooks."""
    from .switch_dhcp import _lease

    services = plugin_call("tables.services", platform, {"decode_lease": _lease})
    return SimpleNamespace(family=capability("tables.family", platform), **vars(services))


_NO_SERVICES = SimpleNamespace(host=None)


def shim(namespace: dict, prefix: str, platform: str):
    """The `__getattr__` of a module of the role whose code is the plugin's.

    A module that moved to the plugin keeps its name in the role as a shim: `__getattr__ = shim(globals(), "<module>",
    "<platform>")` returns the capability `<module>.<name>` of the plugin for a name the module had, and keeps it in the
    namespace of the shim, so the plugin is asked once per name. A function runs in `converting()`, so an error of the
    plugin reaches the role as the error of the role; a class or a constant is returned as it is, which makes the
    exception classes of the plugin the ones the role catches. An unknown name is an `AttributeError`."""
    def __getattr__(name: str) -> object:
        if name.startswith("__"):
            raise AttributeError(name)
        try:
            # The value of a module attribute needs no host (no service of the role): nothing of the role is built.
            value = capability(f"{prefix}.{name}", platform, services=_NO_SERVICES)
        except ValueError:
            raise AttributeError(f"module {namespace.get('__name__')!r} has no attribute {name!r}") from None
        if isfunction(value):
            value = _converted(value)
        namespace[name] = value
        return value
    return __getattr__


def _converted(function):
    @wraps(function)
    def call(*args, **keywords):
        with converting():
            return function(*args, **keywords)
    return call


@cache
def read_catalogue():
    """Static declarations needed to validate and register the Helper catalogue at import time.

    The adapted families depend on the completed tables and policy. Resolve this one
    host-free capability with the fixed declarations before legacy.build_registry can
    run. Only the catalogue survives, never a second registry or operation context.
    """
    from netops_core.registry import Registry
    operation = Operation(Role.HELPER, "fortios", "read.catalogue")
    resources = PluginResources(DEFAULT_TARGET, services=_NO_SERVICES)
    with Registry(Role.HELPER).pin(operation, nullcontext(resources)) as invoke:
        return invoke(None)


def fortios_overview_services() -> SimpleNamespace:
    """Bind the role's model, limits and parsers for this assembly only."""
    from . import triage_health, wifi_parse
    from .overview import fortinet, model

    parsers = fortinet.Parsers(
        triage_health,
        lambda table, text: plugin_call("fortiswitch_ports.parse", "fortinet", dict(table=table, text=text)),
        capability("switch_mclag.summarize", "fortinet"), wifi_parse.parse_wtp_status)
    return SimpleNamespace(host=dict(overview_model=model, parsers=parsers))
