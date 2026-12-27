"""The Admin's host for native plugins, and the Admin's access to plugin capabilities through the Core registry.

A role never imports a plugin. The Admin reaches a plugin capability only through its process registry
(`legacy.registry`, the Core `Registry` with the adapted families): it selects the one variant of
(Role.ADMIN, OS, operation), pins it with `PluginResources` whose services are the operation context of this host
(`operation_context`), and calls the handler once. The host is `AdminHost` of `netops_core.host`; each group is
bound to the Admin module behind it (the configuration group, the Helper's configuration redaction as the Admin
uses it for its snapshots, is supplied by the application boundary through provide_configuration). Host and registry are assembled lazily, once per process; nothing else is kept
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

from collections.abc import MutableMapping
from contextlib import contextmanager, nullcontext
from dataclasses import replace
from functools import cache
from types import ModuleType, SimpleNamespace
from typing import TYPE_CHECKING, get_type_hints

from netops_core import api, rules
from netops_core.api import PluginResources
from netops_core.domain import Operation, Role
from netops_core.host import (
    AdminHost, ConvertingObject, CycleMargin, EosBackup, EosConfiguration, EosExecution, JunosExecution, SwitchAccess,
    bind_group, converting_errors, operation_context, role_service,
)

from . import errors
from .errors import SnapshotRejected
from .slots import ONESHOT_ACTIONS

if TYPE_CHECKING:
    from netops_core.registry import Registry

DEFAULT_TARGET = "admin"
# Members whose Admin name is not the member name with or without a leading underscore.
RENAMED = {
    "configuration": {"cisco_masker": "Masker"},
    "execute": {"preview_plan": "_preview", "device_lock": "_target_lock"},
}


ERROR_PAIRS = (("plan.exos", "NotInlinePower", errors.NotInlinePower),)


def _error_class(layer_name: str, member: str) -> type[BaseException]:
    """Resolve a plugin exception lazily when converting an ERROR_PAIRS entry."""
    from netops_core.registry import layer

    return getattr(layer(api.Family.EXTREME, layer_name), member)


def _copy_codes(converted, error):
    converted.reason_codes, converted.reason_details = list(error.reason_codes), list(error.reason_details)
    return converted


def to_api(error: BaseException) -> BaseException:
    """An Admin error as the api error with the same fields; any other error unchanged."""
    from . import access, audit_gate, gate, oneshot

    for name, member, kind in ERROR_PAIRS:
        if isinstance(error, kind):
            return _copy_codes(_error_class(name, member)(error.reasons), error)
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
    if isinstance(error, access.SSHConnectionRefused):
        return access.TransportSSHConnectionRefused()
    if isinstance(error, access.AccessError):
        return api.AccessError(str(error), error.accepted_lines)
    if isinstance(error, oneshot.NotSent):
        return api.NotSent(*error.args)
    return error


class UnknownTable(SnapshotRejected):
    """The snapshot contains a table without a redaction policy."""


class SecretUnredacted(SnapshotRejected):
    """The snapshot cannot be safely redacted."""


def to_role(error: BaseException) -> BaseException:
    """An api error as the Admin error with the same fields; any other error unchanged."""
    from . import access, audit_gate, gate, oneshot

    for name, member, kind in ERROR_PAIRS:
        if isinstance(error, api.Rejected) and isinstance(error, _error_class(name, member)):
            return _copy_codes(kind(error.reasons), error)
    if isinstance(error, api.SnapshotRejected):
        redact = exports("fortios_redact")
        kind = errors.SnapshotRejected
        if isinstance(error, redact.UnknownTable):
            kind = UnknownTable
        elif isinstance(error, redact.SecretUnredacted):
            kind = SecretUnredacted
        converted = kind(error.reasons, error.category)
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
        converted = errors.Rejected(error.reasons, reason_codes=error.reason_codes)
    elif isinstance(error, api.AuditSessionLost):
        return access.AuditSessionLost(error.failure)
    elif isinstance(error, access.TransportSSHConnectionRefused):
        return access.SSHConnectionRefused()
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

    return role_service(function, to_api, role_argument=_role_argument)


# The configuration group (Core HelperConfiguration) that the application boundary supplies (provide_configuration).
_CONFIGURATION: list = []


def provide_configuration(supplier) -> None:
    """Install the supplier (a callable without arguments) of the configuration group of the Admin host: the Core
    HelperConfiguration group (the Helper's configuration redaction, as the Admin uses it for its snapshots). The
    application boundary installs it when it starts the Admin role; host() calls it once, when it assembles the host.
    The Admin never imports the Helper or the application package itself."""
    _CONFIGURATION[:] = [supplier]
    host.cache_clear()


class ConfigurationNotProvided(RuntimeError):
    """The Admin host has no configuration group: the process did not start through the application boundary."""


def _load_bundle(*, access, refs):
    return plugin_call("secret_bundle.load", "fortios", dict(access=access, refs=refs))


@cache
def _bind_eos():
    """Install stateless callbacks before the first planner or execution call, never a session."""
    from . import access, cisco_snmp_profile, engine, fortinet_execution, ios

    secrets = exports("fortios_secrets")
    family_layer("eos", "adapter.bindings").bind_services(
        vlan=dict(numbers=ios.vlan_numbers, text=ios.vlan_text),
        route=dict(key=ios.route_key, name=ios.route_name),
        snmp=dict(placeholder=secrets.placeholder, reference=secrets.REFERENCE, unusable=secrets.SecretUnusable,
                  value_unsupported=secrets.VALUE_UNSUPPORTED, canonical=engine.canonical_changes,
                  load=_load_bundle, user_spec=cisco_snmp_profile.UserSpec),
        execution=dict(prompt_type=fortinet_execution.PromptSpec, fresh_readback=access.fresh_ssh_readback))


@cache
def host() -> AdminHost:
    """The Admin host: every group of AdminHost bound to its Admin module, members converting Admin errors.

    The configuration group is the one installed by provide_configuration; without it the group stays absent, so
    operation_context refuses a plugin call and reading host().configuration raises ConfigurationNotProvided."""
    from . import (access, admin_accounts, audit, audit_gate, backup, cli, config, endpoint_neighbors, engine, enrollment,
                   execute, gate, live_admin_builds, oneshot, port_guard, prediction, profiles, public_output, readiness,
                   request, state)

    modules = dict(access=access, admin_accounts=admin_accounts, audit=audit, audit_gate=audit_gate,
                   backup=backup, cli=cli, config=config, configuration=_CONFIGURATION[0]() if _CONFIGURATION else None,
                   endpoint_neighbors=endpoint_neighbors, engine=engine, enrollment=enrollment, errors=errors,
                   execute=execute, gate=gate, live_builds=live_admin_builds,
                   oneshot=oneshot, port_guard=port_guard, prediction=prediction, profiles=profiles,
                   public_output=public_output, readiness=readiness, request=request, state=state)
    protocols = get_type_hints(AdminHost)
    sources = {}
    eos = not api.Family.ARISTA.adapted
    if eos:
        from . import ios_cycle, ios_save

        protocols.update(access=SwitchAccess, backup=EosBackup, configuration=EosConfiguration, execute=EosExecution)
        sources["configuration"] = dict(cisco_masker=ios_save.cisco)
        services = SimpleNamespace(**access.backup_services())
        sources["backup"] = dict.fromkeys(vars(services), services)
    if not api.Family.JUNIPER.adapted:
        from . import fortinet_execution

        protocols.update(access=SwitchAccess, execute=JunosExecution)
        sources["execute"] = dict(PromptSpec=fortinet_execution, sleep=execute.time)
    bound = _Host(**{
        name: bind_group(protocol, modules[name], renamed=RENAMED.get(name),
                         sources=sources.get(name), wrap=_service)
        for name, protocol in protocols.items() if modules[name] is not None})
    if eos:
        bound.execute.cycle_margin = bind_group(CycleMargin, ios_cycle.exos_poe, wrap=_service)
        _bind_eos()
    # The plugin catches this specific refusal before api.Rejected.
    bound.audit_gate.Incomplete = exports("schema_runtime").Incomplete
    # The Admin derives this limit from its configuration bounds.
    bound.execute.EXPIRY_WAIT_LIMIT_SECONDS = execute._expiry_wait_limit_seconds()
    return bound


class _Host(SimpleNamespace):
    # JunosAccountHost is also needed by deferred preparation steps. Resolve its
    # constructors only on use and keep them out of unrelated operation copies.
    @property
    def aesgcm(self):
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM

        return AESGCM

    @property
    def invalid_tag(self):
        from cryptography.exceptions import InvalidTag

        return InvalidTag

    def __getattr__(self, name):
        # Only reached for an absent group (SimpleNamespace attributes are found first).
        if name == "configuration":
            raise ConfigurationNotProvided("the Admin host has no configuration group: start the Admin role through "
                                           "the application boundary, which provides it")
        raise AttributeError(name)


@cache
def registry() -> Registry:
    """The Admin process registry: the native plugins and the adapted families."""
    from . import legacy

    return legacy.registry()


# The Admin sees each Extreme write module and secret grammar as one ConvertingObject.
XT_WRITE_LAYERS = ("adapter", "plan")
XT_SECRET_SYNTAX = {"exos": "disclosure.secret_syntax_exos", "fabric_engine": "disclosure.voss"}
_XT_OBJECTS: dict[str, ConvertingObject] = {}
# The write modules of the other plugins, one ConvertingObject per family and module name.
_FAMILY_OBJECTS: dict[tuple[api.Family, str], ConvertingObject] = {}


def xt_layer(name: str) -> ModuleType | ConvertingObject:
    """A layer module of the Extreme plugin (P/xt) through the Core registry (`registry.layer`); the role never
    imports the plugin. `name` is relative to the plugin, e.g. "identity.fabric_engine".

    Adapter and plan modules and the secret grammars come as stable objects (`xt_write_object`): plugin errors
    of their functions leave as Admin errors. Other modules come unchanged."""
    from netops_core.registry import layer

    return _xt_object(name, layer(api.Family.EXTREME, name))


def _xt_object(name: str, module: ModuleType) -> ModuleType | ConvertingObject:
    if name.partition(".")[0] in XT_WRITE_LAYERS or name in XT_SECRET_SYNTAX.values():
        return xt_write_object(name, module)
    return module


def xt_write_object(name: str, module: ModuleType) -> ConvertingObject:
    """Keep one ConvertingObject per module name, shared by module-level bindings and later lookups."""
    found = _XT_OBJECTS.get(name)
    if found is None:
        view = ConvertingObject(module, to_role, to_api=to_api, host=host, role=Role.ADMIN)
        # Expose the same grammar through the save adapter and secret_syntax without changing the plugin module.
        if name == "adapter.exos_save":
            view.exos_syntax = xt_write_object(XT_SECRET_SYNTAX["exos"], module.exos_syntax)
        elif name == "adapter.fabric_engine_save":
            view.voss = xt_write_object(XT_SECRET_SYNTAX["fabric_engine"], module.voss)
        found = _XT_OBJECTS.setdefault(name, view)
    return found


def lx_layer(name: str) -> ModuleType | ConvertingObject:
    """A layer module of the Linux plugin (P/lx) through the Core registry; write layers as stable objects."""
    from netops_core.registry import layer

    return _family_object(api.Family.LINUX, name, layer(api.Family.LINUX, name))


def ru_layer(name: str) -> ModuleType | ConvertingObject:
    """A layer module of the Ruckus plugin (P/ru) through the Core registry; write layers as stable objects."""
    from netops_core.registry import layer

    return _family_object(api.Family.RUCKUS, name, layer(api.Family.RUCKUS, name))


def family_layer(platform: str, name: str) -> ModuleType | ConvertingObject | None:
    """A layer module of the plugin that serves a platform (an Admin platform such as "iosxe", or an OS), write layers as stable objects.

    The family comes from the platform table, so the caller names no vendor. None for a family without a plugin: its
    code is in the role. An unknown platform is refused, an unknown layer is a KeyError of the registry."""
    from netops_core.registry import layer, role_family

    try:
        family = role_family(platform, Role.ADMIN)
    except KeyError:
        raise _refused(platform) from None
    if family is None:
        return None
    module = layer(family, name)
    return _xt_object(name, module) if family is api.Family.EXTREME else _family_object(family, name, module)


def _eos_host():
    """Bind the current journal callbacks when entering the EOS adapter."""
    from . import execute

    current = host()
    group = bind_group(EosExecution, execute, renamed=RENAMED["execute"], wrap=_service,
                       sources={"cycle_margin": current.execute, "EXPIRY_WAIT_LIMIT_SECONDS": current.execute})
    return _Host(**{**vars(current), "execute": group})


def _family_object(family: api.Family, name: str, module: ModuleType) -> ModuleType | ConvertingObject:
    """Plugin errors of adapter and plan functions leave as Admin errors; the other layers come unchanged."""
    if name.partition(".")[0] not in XT_WRITE_LAYERS:
        return module
    found = _FAMILY_OBJECTS.get((family, name))
    if found is None:
        if family is api.Family.ARISTA and name in (
                "plan.eos", "plan.eos_l2", "plan.eos_l3", "plan.eos_snmp_user", "adapter.exec_eos"):
            _bind_eos()
        supplier = _eos_host if family is api.Family.ARISTA else host
        view = ConvertingObject(module, to_role, to_api=to_api, host=supplier, role=Role.ADMIN)
        found = _FAMILY_OBJECTS.setdefault((family, name), view)
    return found


class Adapters(MutableMapping):
    """Platform adapters with a factory for each runtime binding. Tests can replace a single entry."""

    def __init__(self, fixed, **factories):
        self._factories = {key: lambda value=value: value for key, value in fixed.items()}
        self._factories.update(factories)

    def __getitem__(self, key):
        return self._factories[key]()

    def __contains__(self, key):
        return key in self._factories

    def __iter__(self):
        return iter(self._factories)

    def __len__(self):
        return len(self._factories)

    def __setitem__(self, key, value):
        self._factories[key] = lambda: value

    def __delitem__(self, key):
        del self._factories[key]


def _refused(platform: object) -> Exception:
    from .errors import ACTION_UNSUPPORTED, Rejected

    return Rejected(["unknown platform %r" % (platform,)], reason_codes=[ACTION_UNSUPPORTED])


def converting(host_supplier=host):
    """A block of calls in which plugin errors become Admin errors."""
    return converting_errors(to_role, to_api=to_api, host=host_supplier, role=Role.ADMIN)


def plugin_call(name: str, platform: str, request: object = None, *, target: str = DEFAULT_TARGET,
                device: object = None, session: object = None, model: str | None = None,
                version: str | None = None, build: str | None = None, ssh_identity=None, runtime=None) -> object:
    """Select the variant of operation `name` for the platform (an Admin platform such as "fortios"), and call it
    once with `request` in the context of this host."""
    from .legacy import Pair

    view = registry()
    os = view.aliases.get(platform, platform) if isinstance(platform, str) else None
    if os not in view.systems:
        raise _refused(platform)
    operation = Operation(Role.ADMIN, os, name)
    try:
        view.select(operation, model=model, version=version, build=build)
    except api.OperationError:
        raise _refused(platform) from None
    # Bind an explicit runtime before opening the host. Ownership is checked once in pin.
    if (isinstance(request, (api.Preview, api.Apply, api.Undo, Pair))
            or os == "fortios" and name in ONESHOT_ACTIONS
            and isinstance(request, exports("exec_fortios").CycleCall)):
        if runtime is None and request.runtime is None:
            raise api.MissingOperation(operation)
        if runtime is not None:
            request = replace(request, runtime=runtime)
    current = operation_host(name, platform)
    if name == "backup" and ssh_identity is not None:
        current.ssh_identity = _service(ssh_identity)
    resources = PluginResources(target, device, session, operation_context(operation, current))
    with converting(host_supplier=lambda: current):
        with view.pin(operation, nullcontext(resources), model=model, version=version, build=build) as invoke:
            result = invoke(request)
    if name == "secret_syntax" and os in XT_SECRET_SYNTAX:
        return xt_write_object(XT_SECRET_SYNTAX[os], result)
    return ConvertingObject(result, to_role) if isinstance(result, (ModuleType, SimpleNamespace)) else result


def capability(name: str, platform: str, **context) -> object:
    """A capability without a request: a profile document, the planning or execution adapter, a fixed value."""
    return plugin_call(name, platform, None, **context)


@cache
def native_registry():
    from .legacy import AdminRegistry

    # The full registry itself depends on load_profiles(). During role import and
    # profile validation only the native declarations are available.
    return AdminRegistry(Role.ADMIN)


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
    for os in ("arista_eos", "juniper_junos"):
        bindings = family_layer(os, "plan.bindings")
        if bindings is not None:
            for filename, path in bindings.profile_files(os):
                yield filename, None, None, path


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
        current = host()
        return SimpleNamespace(**vars(current), aesgcm=current.aesgcm, invalid_tag=current.invalid_tag, ssh_identity=None)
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
        if not callable(value):
            return value
        member = role_service(value, to_api, role_argument=_role_argument, access_member=True)
        member._access_owner = self
        return member

    def __setattr__(self, name, value):
        # Restoring a saved callback must not install its plugin wrapper on the role.
        if callable(value) and getattr(value, "_access_owner", None) is self:
            value = value.__wrapped__
        setattr(self._access, name, value)

    def __delattr__(self, name):
        delattr(self._access, name)


def as_api(access):
    if access is None or isinstance(access, PluginAccess):
        return access
    return PluginAccess(access)


def resources(name, platform, target, **services):
    operation = Operation(Role.ADMIN, platform, name)
    current = SimpleNamespace(**vars(operation_host(name, platform)), **services)
    return PluginResources(target, None, None, operation_context(operation, current))
