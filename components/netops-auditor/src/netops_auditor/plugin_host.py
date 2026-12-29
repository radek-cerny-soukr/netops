"""The Auditor's host for native plugins, and the Auditor's access to plugin capabilities through the Core registry.

A role never imports a plugin. The Auditor uses the Core registry to select one variant of
(Role.AUDITOR, OS, operation), pins it with `PluginResources` whose services are the operation context of this host
(`operation_context`), and calls the handler once. The host is `AuditorHost` of `netops_core.host`; each group is
bound by the collector when it loads. The read-only MCP process uses pure operations without collection services.
Static and runtime operations share one cached registry.

Target and session of a call: a collection passes its own target (the inventory name), device and session
identities, and they go unchanged into `PluginResources`. A call without a device operation (the rule engine and
its catalogue, snapshot metadata of a stored snapshot, SARIF properties) gets the default context: target
DEFAULT_TARGET, no device and no session.

Errors: a failed variant selection is the Auditor's `collect.CollectError` naming the platform. Plugin errors become
Auditor errors with the same text: `api.CollectError` is `collect.CollectError` with its event and events, and
`api.CheckError` is `engine.CheckError`. A bare plugin error defaults to a check error for rules and a collection error elsewhere.
The conversion holds for the calls that come after: an adapter or the rule
engine that `plugin_call` returns is wrapped (`ConvertingObject`), so a plugin error from `rule_engine.<method>(...)`
leaves as the Auditor error as well; `converting()` does the same for any other block of calls.
"""

from __future__ import annotations

from contextlib import nullcontext
from functools import cache, partial
import logging
from types import ModuleType, SimpleNamespace
from typing import get_type_hints

from netops_core import api
from netops_core.api import PluginResources
from netops_core.domain import Operation, Role
from netops_core.host import AuditorHost, ConvertingObject, bind_group, converting_errors, operation_context
from netops_core.platforms import AUDITOR_CATALOGS
from netops_core.registry import Registry
from netops_core.rules import CheckError

DEFAULT_TARGET = "auditor"
_host: AuditorHost | None = None


class CollectError(Exception):
    def __init__(self, message: str, event=None, events=None):
        super().__init__(message)
        self.event = event
        if events is None:
            events = () if event is None else (event,)
        self.events = tuple(events)


def bind_collection(collect: ModuleType) -> None:
    """Bind the services from the collection side, keeping the read-only server independent of it."""
    from . import disclosure, platforms

    global _host
    modules = dict(collect=collect, disclosure=disclosure, platforms=platforms)
    _host = SimpleNamespace(**{name: bind_group(protocol, modules[name])
                               for name, protocol in get_type_hints(AuditorHost).items()})


def host() -> AuditorHost:
    if _host is None:
        raise CollectError("collection services are unavailable")
    return _host


@cache
def native_registry() -> Registry:
    """Build all Auditor declarations once per process."""
    return Registry(Role.AUDITOR)


@cache
def registry() -> Registry:
    return native_registry()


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


def cisco_audit() -> ModuleType:
    """Resolve the Cisco audit layer through the fixed registry."""
    from netops_core import registry

    return registry.layer(api.Family.CISCO, "audit.uaudit")


def cisco_collection():
    from . import l1_cli

    audit = cisco_audit()
    try:
        return audit.FAMILY(RUNNING=l1_cli.RUNNING, SNMP_USERS=l1_cli.SNMP_USERS,
                            ios_full_privilege=l1_cli.ios_full_privilege)
    except ModuleNotFoundError as error:
        if error.name != audit.__package__ + ".family_cisco":
            raise
        logging.getLogger(__name__).warning("Cisco SSH collection is unavailable: module %s is missing", error.name)
        return None


def family_layer(platform: str, name: str) -> ModuleType | None:
    """A layer module of the plugin that serves a platform (an Auditor platform such as "cisco-ios", or an OS), as xt_layer for the Extreme plugin.

    The platform table determines the family. Return None if the fixed registry has no package for it
    or if the family uses the shared collector or CLI without a separate layer for the request.
    An unknown platform is refused. The registry raises KeyError for an unknown layer.
    The caller converts plugin errors with converting()."""
    from netops_core.registry import layer, role_family

    try:
        family = role_family(platform, Role.AUDITOR)
    except KeyError:
        raise _refused(platform) from None
    if family is None:
        return None
    if family in (api.Family.ARISTA, api.Family.JUNIPER, api.Family.CISCO):
        # These plugins share collect_exec and have no CLI extensions.
        if name in ("audit.collect_role", "audit.cli_role"):
            return None
        if name == "audit.disclosure_role":
            name = "audit.uaudit"
    return layer(family, name)


def _refused(platform: object) -> Exception:
    return CollectError("unsupported platform: %r" % (platform,))


def _operation_os(view: Registry, platform: str, device: object) -> str:
    """Keep the inventory OS. A catalog alone selects its first OS in manifest order."""
    if not isinstance(platform, str):
        raise _refused(platform)
    os = view.aliases.get(platform, platform)
    if os not in view.systems and (systems := AUDITOR_CATALOGS.get(platform)):
        os = getattr(device, "os", None) or systems[0]
        if os not in systems:
            raise _refused(platform)
    if os not in view.systems:
        raise _refused(platform)
    return os


def _role_error(error: api.PluginError, default=CollectError) -> Exception | None:
    if isinstance(error, api.CollectError):
        return CollectError(str(error), error.event, error.events)
    if isinstance(error, api.CheckError):
        return CheckError(*error.args)
    if type(error) is api.PluginError:
        return default(str(error))
    return None


def converting(*, default=CollectError):
    """A block of calls in which plugin errors become Auditor errors."""
    return converting_errors(partial(_role_error, default=default))


def plugin_call(name: str, platform: str, request: object = None, *, static: bool = False,
                target: str = DEFAULT_TARGET,
                device: object = None, session: object = None, model: str | None = None,
                version: str | None = None, build: str | None = None) -> object:
    """Select the variant of operation `name` for the platform (an Auditor platform such as "fortios"), and call it
    once with `request` in the context of this host. Static lookups use the same declarations.
    Generic plugin errors default to CheckError for calls made through `rule_engine`."""
    view = native_registry() if static else registry()
    operation = Operation(Role.AUDITOR, _operation_os(view, platform, device), name)
    try:
        selected = view.select(operation, model=model, version=version, build=build)
    except api.OperationError:
        raise _refused(platform) from None
    services = operation_context(operation, host()) if selected.requires_host else None
    resources = PluginResources(target, device, session, services)
    convert = partial(_role_error, default=CheckError) if name == "rule_engine" else _role_error
    with converting_errors(convert):
        with view.pin(operation, nullcontext(resources), model=model, version=version, build=build) as invoke:
            result = invoke(request)
    if name == "rule_engine" or isinstance(result, (ModuleType, SimpleNamespace)):
        return ConvertingObject(result, convert)
    return result


def capability(name: str, platform: str, **context) -> object:
    """A capability without a request: the rule engine, a rule or a fixed step list."""
    return plugin_call(name, platform, static=True, **context)
