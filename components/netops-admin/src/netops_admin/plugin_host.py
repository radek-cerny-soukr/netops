"""The Admin's host for the Fortinet plugin, and the Admin's access to plugin capabilities through the Core registry.

A role never imports a plugin. The Admin reaches a plugin capability only through its process registry
(`legacy.registry`, the Core `Registry` with the adapted families): it selects the one variant of
(Role.ADMIN, OS, operation), pins it with `PluginResources` whose services are the operation context of this host
(`operation_context`), and calls the handler once. The host is `AdminHost` of `netops_core.host`; each group is
bound to the Admin module behind it (the configuration group to the Helper's configuration redaction, as the
Admin uses it for its snapshots). Host and registry are assembled lazily, once per process; nothing else is kept
between calls.

Target and session of a call: a preview, an execution or an undo passes its own target (the inventory name),
device and session identities, and they go unchanged into `PluginResources`. A call without a device operation
(profiles, plan rendering, digests) gets the default context: target DEFAULT_TARGET, no device and no session.

Errors in both directions keep class, text, reason codes and details (AuditSessionLost before AccessError,
StateUnreadable and SnapshotRejected before Rejected; BudgetExhausted, DeviceBusy and other role errors pass
unchanged):
- a host service is the Admin function wrapped so that an Admin refusal raised or returned by it leaves as the
  api error (`to_api`), as the plugin raises and catches only api errors;
- a plugin error leaves `plugin_call` as the Admin error (`to_role`);
- a failed variant selection is the Admin refusal of `engine.adapter_for` ("unknown platform ...").

The conversion holds for the calls that come after: an adapter that `plugin_call` returns (`planning`, `execution`)
is wrapped (`ConvertingObject`), so a plugin error from `planning.render_create(...)` leaves as the Admin error as
well; `converting()` does the same for any other block of calls.
"""

from __future__ import annotations

import functools
from contextlib import contextmanager, nullcontext
from functools import cache
from types import ModuleType, SimpleNamespace
from typing import TYPE_CHECKING, get_type_hints

from netops_core import api, rules
from netops_core.api import PluginResources
from netops_core.domain import Operation, Role
from netops_core.host import AdminHost, ConvertingObject, bind_group, converting_errors, operation_context

if TYPE_CHECKING:
    from netops_core.registry import Registry

DEFAULT_TARGET = "admin"
HELPER_ENGINE_MEMBERS = ("read_from_device", "cli_refused", "transport_cause", "transport_failure")
# Members whose Admin name is not the member name with or without a leading underscore.
RENAMED = {"execute": {"preview_plan": "_preview", "device_lock": "_target_lock"}}


def _copy_codes(converted, error):
    converted.reason_codes, converted.reason_details = list(error.reason_codes), list(error.reason_details)
    return converted


def to_api(error: BaseException) -> BaseException:
    """An Admin error as the api error with the same fields; any other error unchanged."""
    from . import access, audit_gate, errors, gate, oneshot

    if isinstance(error, (errors.BudgetExhausted, errors.DeviceBusy)):
        return error
    if isinstance(error, errors.SnapshotRejected):
        return _copy_codes(api.SnapshotRejected(error.reasons, error.category), error)
    if isinstance(error, gate.Refused):
        return _copy_codes(api.Refused(error.reasons, plan=error.plan), error)
    if isinstance(error, audit_gate.Incomplete):
        converted = exports("schema_runtime").Incomplete(error.reasons, {})
        converted.summary = error.summary
        return _copy_codes(converted, error)
    if isinstance(error, errors.Rejected):
        kind = api.StateUnreadable if isinstance(error, errors.StateUnreadable) else api.Rejected
        return _copy_codes(kind(error.reasons), error)
    if isinstance(error, access.AuditSessionLost):
        return api.AuditSessionLost(error.failure)
    if isinstance(error, access.AccessError):
        return api.AccessError(str(error), error.accepted_lines)
    if isinstance(error, oneshot.NotSent):
        return api.NotSent(*error.args)
    return error


def to_role(error: BaseException) -> BaseException:
    """An api error as the Admin error with the same fields; any other error unchanged."""
    from . import access, audit_gate, errors, gate, oneshot

    if isinstance(error, api.SnapshotRejected):
        from . import fortios_redact
        redact = exports("fortios_redact")
        if isinstance(error, redact.UnknownTable):
            converted = fortios_redact.UnknownTable()
        elif isinstance(error, redact.SecretUnredacted):
            converted = fortios_redact.SecretUnredacted(error.category, reason=error.reasons[0])
        else:
            converted = errors.SnapshotRejected(error.reasons, error.category)
    elif isinstance(error, api.Refused):
        converted = gate.Refused.__new__(gate.Refused)
        errors.Rejected.__init__(converted, error.reasons)
        converted.plan = error.plan
    elif isinstance(error, api.CheckError):
        return rules.CheckError(*error.args)
    elif isinstance(error, api.StateUnreadable):
        converted = errors.StateUnreadable(error.reasons)
    elif isinstance(error, api.Rejected) and getattr(error, "audit_incomplete", False) is True:
        # Schema audit sends the public summary, never the rule inputs.
        converted = audit_gate.Incomplete(error.reasons, {})
        converted.summary = error.summary
    elif isinstance(error, api.Rejected):
        converted = errors.Rejected(error.reasons)
    elif isinstance(error, api.AuditSessionLost):
        return access.AuditSessionLost(error.failure)
    elif isinstance(error, api.AccessError):
        return access.AccessError(str(error), error.accepted_lines)
    elif isinstance(error, api.NotSent):
        return oneshot.NotSent(*error.args)
    else:
        return error
    return _copy_codes(converted, error)


def _role_argument(value):
    if isinstance(value, ModuleType) and value is native("admin.exec_fortios"):
        # The PoE reader passes the plugin module back to the role for account checks.
        from .fortinet_execution import exec_fortios
        return exec_fortios
    return value._access if isinstance(value, PluginAccess) else value


def _service(function):
    """A host member: the Admin function, with Admin refusals leaving as api errors (raised or returned)."""
    if function is None:
        return None

    @functools.wraps(function)
    def call(*args, **kwargs):
        try:
            # A reader passed back by the plugin must raise Admin errors inside the role.
            args = tuple(_role_argument(value) for value in args)
            kwargs = {name: _role_argument(value) for name, value in kwargs.items()}
            result = function(*args, **kwargs)
        except Exception as error:
            converted = to_api(error)
            if converted is error:
                raise
            raise converted from error
        return to_api(result) if isinstance(result, Exception) else result
    return call


@cache
def host() -> AdminHost:
    """The Admin host: every group of AdminHost bound to its Admin module, members converting Admin errors."""
    from netops_helper import configuration, engine as helper_engine

    from . import (access, admin_accounts, audit_gate, engine, enrollment, errors, execute, gate, port_guard,
                   profiles, request, state)

    modules = dict(access=access, admin_accounts=admin_accounts, audit_gate=audit_gate, configuration=configuration,
                   engine=engine, enrollment=enrollment, errors=errors, execute=execute, gate=gate,
                   port_guard=port_guard, profiles=profiles, request=request, state=state)
    sources = dict.fromkeys(HELPER_ENGINE_MEMBERS, helper_engine)
    bound = SimpleNamespace(**{
        name: bind_group(protocol, modules[name], renamed=RENAMED.get(name),
                         sources=sources if name == "configuration" else None, wrap=_service)
        for name, protocol in get_type_hints(AdminHost).items()})
    # The plugin catches this specific refusal before api.Rejected.
    bound.audit_gate.Incomplete = exports("schema_runtime").Incomplete
    return bound


@cache
def registry() -> Registry:
    """The Admin process registry: the Fortinet plugin and the adapted families."""
    from .legacy import registry as build

    return build()


def _refused(platform: object) -> Exception:
    from .errors import Rejected

    return Rejected(["unknown platform %r" % (platform,)])


def converting():
    """A block of calls in which plugin errors become Admin errors."""
    return converting_errors(to_role)


def plugin_call(name: str, platform: str, request: object = None, *, target: str = DEFAULT_TARGET,
                device: object = None, session: object = None, model: str | None = None,
                version: str | None = None, build: str | None = None, ssh_identity=None) -> object:
    """Select the variant of operation `name` for the platform (an Admin platform such as "fortios"), and call it
    once with `request` in the context of this host."""
    view = registry()
    os = view.aliases.get(platform, platform) if isinstance(platform, str) else None
    if os not in view.systems:
        raise _refused(platform)
    operation = Operation(Role.ADMIN, os, name)
    try:
        view.select(operation, model=model, version=version, build=build)
    except api.OperationError:
        raise _refused(platform) from None
    current = operation_host(name, platform)
    if name == "backup" and ssh_identity is not None:
        current.ssh_identity = _service(ssh_identity)
    resources = PluginResources(target, device, session, operation_context(operation, current))
    with converting():
        with view.pin(operation, nullcontext(resources), model=model, version=version, build=build) as invoke:
            result = invoke(request)
    return ConvertingObject(result, to_role) if isinstance(result, (ModuleType, SimpleNamespace)) else result


def capability(name: str, platform: str, **context) -> object:
    """A capability without a request: a profile document, the planning or execution adapter, a fixed value."""
    return plugin_call(name, platform, None, **context)


@cache
def native_registry():
    from netops_core.registry import Registry

    # The full registry itself depends on load_profiles(). During role import and
    # profile validation only the native declarations are available.
    return Registry(Role.ADMIN)


def native(name, platform="fortios", request=None):
    operation = Operation(Role.ADMIN, platform, name)
    resources = PluginResources(DEFAULT_TARGET, None, None, None)
    with converting(), native_registry().pin(operation, nullcontext(resources)) as invoke:
        return invoke(request)


@cache
def exports(name, platform="fortios"):
    """Host-independent declarations, with subsequent calls converting plugin errors."""
    return ConvertingObject(native("admin." + name, platform), to_role)


def profile_files():
    for platform in ("fortios", "fortiadc"):
        for filename, table, path in native("profile_files", platform):
            yield filename, platform, table, path


@contextmanager
def _operation(access):
    from .access import operation

    with operation(_role_argument(access)) as current:
        yield as_api(current)


def operation_host(name, platform):
    if name == "actions.read_fortios_poe":
        current = host()
        access = SimpleNamespace(**vars(current.access))
        access.operation = _operation
        return SimpleNamespace(**{**vars(current), "access": access})
    if platform == "fortiadc" and name in (
            "execution", "exec_fortiadc.plan_prechecks", "fortiadc_snmp.require_discovery",
            "fortiadc_snmp.prove_credentials", "compensation.adc_inverse_check",
            "compensation.adc_snmp_inverse_check", "compensation.adc_snmp_restored_check",
            "undo.compensating_snmp_delete_refusal", "undo.compensating_snmp_create_refusal"):
        from .fortinet_execution import snmp_library
        return SimpleNamespace(**vars(host()), snmp=snmp_library())
    if name == "certificate-import":
        from .fortinet_execution import crypto
        return SimpleNamespace(**vars(host()), crypto=crypto())
    if name in ("backup", "backup-unseal", "fortios-restore"):
        from cryptography.exceptions import InvalidTag
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
        return SimpleNamespace(**vars(host()), aesgcm=AESGCM, invalid_tag=InvalidTag, ssh_identity=None)
    return host()


class PluginAccess:
    """Expose the current access object to the plugin, translating its method errors."""

    def __init__(self, access):
        object.__setattr__(self, "_access", access)

    @property
    def __class__(self):
        # The adapter checks DeviceAccess before installing the per-line guard.
        return self._access.__class__

    def __getattr__(self, name):
        value = getattr(self._access, name)
        if name in ("line_guard", "line_sent", "line_answered"):
            return value
        return _service(value) if callable(value) else value

    def __setattr__(self, name, value):
        setattr(self._access, name, value)


def as_api(access):
    if access is None or isinstance(access, PluginAccess):
        return access
    return PluginAccess(access)


def resources(name, platform, target, **services):
    operation = Operation(Role.ADMIN, platform, name)
    current = SimpleNamespace(**vars(operation_host(name, platform)), **services)
    return PluginResources(target, None, None, operation_context(operation, current))


def shim(module, platform="fortios", *, services=None, readers=None):
    """Resolve legacy module attributes through the registered export.

    Only bind services at call time. Import-time constants must be available
    before the role's host (and its profile catalogue) can be assembled.
    """
    adapter = exports(module, platform)

    @cache
    def lookup(name):
        function = getattr(adapter, name)
        service = (services or {}).get(name)
        reader = (readers or {}).get(name)
        if not callable(function) or isinstance(function, type):
            return function

        @functools.wraps(function)
        def invoke(*args, **kwargs):
            if reader:
                index, parameter = reader
                if len(args) > index:
                    args = (*args[:index], as_api(args[index]), *args[index + 1:])
                elif parameter in kwargs:
                    kwargs[parameter] = as_api(kwargs[parameter])
            if service:
                group = "request" if service == "requests" else service
                kwargs[service] = host() if service == "host" else getattr(host(), group)
            result = function(*args, **kwargs)
            return to_role(result) if isinstance(result, api.PluginError) else result

        return invoke
    return lookup
