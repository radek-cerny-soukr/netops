"""The Helper's host for native plugins, and the Helper's access to plugin capabilities through the Core registry.

A role never imports a plugin. The Helper reaches a plugin capability only through its process registry
(`registry`): it selects the one variant of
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

from collections.abc import Mapping
from contextlib import ExitStack, nullcontext
from dataclasses import dataclass
from functools import cache, partial, wraps
from inspect import isfunction
from types import ModuleType, SimpleNamespace
from typing import TYPE_CHECKING, get_type_hints

from netops_core import api
from netops_core.api import PluginResources
from netops_core.domain import Operation, Role
from netops_core.host import (
    DiagnosticReaders, HelperHost, LocateReaders, PageServices, RestServices, SessionServices, TableParsers,
    bind_group, converting_errors, operation_context,
)
from netops_core.read.query import Slots as Slots

from . import deferred

if TYPE_CHECKING:
    from netops_core.registry import Registry
    from .inventory import HelperSection

DEFAULT_TARGET = "helper"
MAX_SHOWN_PLATFORM = 64
ENGINE_MEMBERS = ("read_from_device", "cli_refused", "transport_cause", "transport_failure")


@cache
def host() -> HelperHost:
    """The Helper host: every group of HelperHost bound to its Helper module."""
    from . import (config_indented, config_visibility, configuration, engine, inventory, normalization,
                   port_errors, port_vlan, read_policy, read_visibility, sanitize, tables, triage_health,
                   triage_routing, triage_wifi, wifi_common, wifi_parse)
    from .overview import model as overview

    modules = dict(configuration=configuration, inventory=inventory, normalization=normalization, overview=overview,
                   port_errors=port_errors, port_vlan=port_vlan, read_policy=read_policy,
                   read_visibility=read_visibility, sanitize=sanitize, tables=tables, triage_health=triage_health,
                   triage_routing=triage_routing, triage_wifi=triage_wifi, wifi_common=wifi_common, wifi_parse=wifi_parse)
    sources = dict.fromkeys(ENGINE_MEMBERS, engine)
    # These static profile fields are also exported as FortiOS operations.
    # Binding them through configuration.__getattr__ would pin three unrelated
    # operations on the first read, even in a registry without FortiOS.
    profile = family_layer("fortios", "read.config_rules_fortinet").config_profile
    sources.update(dict.fromkeys(("HTTP_SCHEME_HEADERS", "PRIVATE_PEM", "SNMP_COMMUNITY_PATHS"), profile))
    bound = SimpleNamespace(**{
        name: bind_group(protocol, modules[name], sources=sources if name == "configuration" else None,
                         wrap=_api_errors if name == "triage_health" else None)
        for name, protocol in get_type_hints(HelperHost).items()})
    cs_layer("read.config_cisco_ios").bind(bound, _budget=configuration._budget)
    cs_layer("read.hwifi").bind_normalization(bound.normalization)
    # Direct family calls can precede the engine's first capture or log read.
    config_indented.bind_adapter()
    config_visibility.bind_visibility()
    sanitize._cisco()
    sanitize._cisco_mgmt()
    cs_diagnostics()
    engine._ROLE_TABLE_FAMILY.cs_steps()
    return bound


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
    """Validate shared services before serving native queries."""
    from netops_core.registry import Registry

    from .query_catalog import READ_QUERIES

    # Check every catalogue before caching declarations or loading read_policy,
    # which validates all profiles together on import.
    first_queries = {}
    for profile in cs_page().query_catalog__READ_QUERIES:
        queries = READ_QUERIES.get(profile)
        if not queries:
            raise ValueError(f"missing or invalid {Role.HELPER} catalogue for {profile}")
        first_queries[profile] = next(iter(queries))
    view = Registry(Role.HELPER)
    for profile, name in first_queries.items():
        _disclosure_implementation(profile)
        _query_implementation(profile, name)
    return view


def cs_layer(name: str) -> ModuleType:
    """Resolve Cisco services through the registry."""
    from netops_core.registry import layer

    return layer(api.Family.CISCO, name)


@deferred.once
def cs_proxy():
    return cs_layer("read.proxy")


@deferred.once
def cs_page():
    return cs_layer("read.hpage")


@deferred.once
def cs_config():
    return cs_layer("read.hcfg")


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
    if family is api.Family.ARISTA and name == "read.hdiag":
        return ar_diagnostics()
    if family is api.Family.JUNIPER:
        if name == "read.htab":
            return _ju_diagnostic_tables()
        if name == "read.hdiag":
            return ju_diagnostics()
        if name == "read.hpage":
            return ju_page()
    return None if family is None else layer(family, name)


def session_services(auth, platform: str) -> SessionServices:
    """Bind the existing reader factories without resolving the target or opening a session."""
    from . import engine, normalization

    def current():
        reader = engine._FORTINET_READER.get()
        return reader if reader is not None and reader.auth is auth else None

    return SessionServices(
        **engine._reader_services(auth), operation=partial(engine._fortinet_operation, auth), current=current,
        read=partial(engine.read_from_device, auth, platform),
        check_identity=partial(engine._check_identity, auth, platform, engine.read_from_device),
        scope_of=partial(engine._session_scope, auth), vdom_read=partial(engine._vdom_context_read, auth, platform),
        context_read=partial(engine._context_read, auth, platform),
        global_read=partial(engine._global_context_read, auth, platform), read_timeout=engine._read_timeout,
        timeout_seconds=engine._SSH_READ_TIMEOUT_SECONDS, charge_command=engine._charge_command,
        mark_attempt=engine._mark_read_attempt, cli_refused=engine._cli_refused,
        output_status=normalization.output_status, clock=engine.time.monotonic)


def rest_services(auth, before_read=None) -> RestServices:
    """Keep the per-GET budget, preflight, audit and refund together in the role."""
    from . import engine, proxy_sanitize, switch_pages

    return RestServices(
        rest_result=lambda reads: engine._wifi_rest_result(auth, reads, before_read),
        clients_result=lambda **filters: engine._wifi_clients_result(auth, before_read=before_read, **filters),
        sanitize_object=proxy_sanitize.sanitize_object, redact=lambda value: engine._overview_redact(value, auth),
        now=engine._triage_now, validate=switch_pages.validate, page=switch_pages.page)


def page_services(p) -> PageServices:
    """Pass the page state separately to the selected step."""
    from . import engine, normalization, sanitize

    def discard():
        with engine._SSH_CACHE_LOCK:
            engine._SSH_PAGE_CACHE.pop(p.cache_key, None)

    return PageServices(
        output_status=normalization.output_status, cli_refused=engine._cli_refused,
        strip_controls=sanitize.strip_terminal_controls, redact=partial(engine._redact_output, auth=p.auth),
        redact_log=lambda text: sanitize.redact_log_secrets(text, engine._redaction_secret_forms(p.auth)),
        discard=discard)


def table_parsers() -> TableParsers:
    from .tables import neighbor_line, normalize_mac

    tables = host().tables
    return TableParsers(tables.parse, tables.record, tables.lines, tables.scan, tables.port, normalize_mac, neighbor_line)


def locate_readers(auth, profile, holder, read) -> LocateReaders:
    from . import engine

    return LocateReaders(read, partial(engine._vdom_context_read, auth, profile),
                         partial(engine._membership_commands, auth, profile), holder)


def diagnostic_readers(p) -> DiagnosticReaders:
    from . import engine

    return DiagnosticReaders(
        global_read=lambda vdom: engine._global_context_read(p.auth, p.normalized, p.command, vdom),
        vdom_read=lambda vdom, parts, extra: engine._vdom_context_read(
            p.auth, p.normalized, vdom, parts, sequence=p.sequence, extra=extra),
        holder=p.holder)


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


@dataclass(frozen=True, slots=True, repr=False)
class Render:
    parameters: dict[str, str] | None
    inventory: Mapping[str, tuple[str, ...]]


@dataclass(frozen=True, slots=True, repr=False)
class OverviewCost:
    parameters: dict[str, str]
    inventory: Mapping[str, tuple[str, ...]]


@dataclass(frozen=True, slots=True, repr=False)
class RateCost:
    arguments: Mapping[str, object]
    rest_token: str | None
    section: HelperSection | None = None


@dataclass(frozen=True, slots=True, repr=False)
class ParseTable:
    table: str
    text: str
    rc: int | None = 0
    status: str | None = None
    filters: dict | None = None
    command: str | None = None
    refused: bool = False
    identity: dict | None = None


Disclosure = api.ReadDisclosure
QUERY_SERVICES = (Render, OverviewCost, RateCost, ParseTable)


def _disclosure_implementation(profile):
    from . import read_visibility

    if not callable(read_visibility.project):
        raise ValueError(f"missing disclosure implementation for {profile}")
    return read_visibility.project


def _query_implementation(profile, name):
    from . import read_policy, tables
    from .query_catalog import slot_contract

    render, cost = read_policy.render_read_query, read_policy.overview_read_cost
    if not all(map(callable, (tables.PARSERS.get(profile), tables.parse, render, cost, slot_contract))):
        raise ValueError(f"missing query implementation for {profile}/{name}")
    return render, cost, tables.parse


def _serve(profile, name, request, render, overview_cost, parse):
    match request:
        case Render():
            return render(profile, name, request.parameters, request.inventory)
        case OverviewCost():
            return overview_cost(profile, name, request.parameters, request.inventory)
        case RateCost():
            args = request.arguments
            if args.get("platform") != profile or args.get("query") != name:
                raise ValueError("rate cost arguments do not match the bound query")
            # The proxy itself obtains its family from this registry.
            from .proxy import Proxy
            return Proxy._rate_cost("ssh_read", request.rest_token, request.section, args)
        case ParseTable() if parse is not None:
            return parse(profile, request.table, name, request.text, rc=request.rc, status=request.status,
                         filters=request.filters, command=request.command, refused=request.refused,
                         identity=request.identity)
    raise TypeError("invalid Helper query request")


def serve_query(profile: str, name: str, definition: object, request: object) -> object:
    """Apply Helper policy to the exact catalogue entry selected by the native handler."""
    from . import read_policy, tables
    from .query_catalog import READ_QUERIES

    if definition is None or definition is not READ_QUERIES[profile].get(name):
        raise TypeError("invalid Helper query request")
    return _serve(profile, name, request, read_policy.render_read_query, read_policy.overview_read_cost, tables.parse)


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
    context = operation_context(operation, host()) if services is None else services
    scope = nullcontext(PluginResources(target, device, session, context))
    with converting(), ExitStack() as stack:
        try:
            invoke = stack.enter_context(view.pin(operation, scope, model=model, version=version, build=build))
        except api.OperationError:
            raise _refused(platform) from None
        # The plugin supplies the catalogue entry. Rendering, pricing and table
        # parsing remain Helper services and never trigger a second selection.
        if isinstance(request, QUERY_SERVICES):
            if not all(cap.kind is api.CapabilityKind.QUERY for cap in view.operations[operation]):
                raise TypeError("invalid Helper query request")
            profile = view.systems[os].role_keys.helper
            return serve_query(profile, name, invoke(None), request)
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

    Resolve this host-free capability before tables and policy are ready.
    Only the catalogue survives, never a second registry or operation context.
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


def _diagnostics(family):
    """Supply the stateless parsers before a page or a table can call a diagnostic."""
    from netops_core.registry import layer
    from . import triage_health, triage_port, triage_routing

    rules = layer(family, "read.hdiag")
    if family is api.Family.ARISTA:
        rules.bind_health(triage_health.EOS_SEVERITIES, triage_health._HELPER_NOTE)
        rules.bind_port(triage_port._raw_text, triage_port.normalize_port)
        rules.bind_routing(triage_routing._ar_tables)
    else:
        rules.bind_health(triage_health.parse_identity, triage_health.firmware_fields)
        rules.bind_port(triage_port._raw_text, triage_port._port_errors)
        rules.bind_routing(triage_routing._ju_tables)
    return rules


@deferred.once
def ar_diagnostics():
    return _diagnostics(api.Family.ARISTA)


@deferred.once
def _ju_diagnostic_tables():
    """Supply the Helper's capture clock without loading the table registry."""
    from netops_core.registry import layer
    from . import normalization

    rules = layer(api.Family.JUNIPER, "read.htab")
    rules.bind_envelope(normalization.response_envelope)
    return rules


@deferred.once
def ju_diagnostics():
    _ju_diagnostic_tables()
    return _diagnostics(api.Family.JUNIPER)


@deferred.once
def ar_page():
    from netops_core.registry import layer
    ar_diagnostics()
    return layer(api.Family.ARISTA, "read.hpage")


@deferred.once
def ju_page():
    from netops_core.registry import layer
    ju_diagnostics()
    return layer(api.Family.JUNIPER, "read.hpage")


@deferred.once
def capture_families():
    return {platform: family for family in (ar_page(), ju_page()) for platform in family.PLATFORMS}


def _junos_count_matches(auth, profile, query, expected, *, pattern="[[:graph:]]"):
    from . import engine

    return ju_page().family_junos_engine._junos_count_matches(
        auth, profile, query, expected, pattern=pattern,
        _engine=SimpleNamespace(READ_QUERIES=engine.READ_QUERIES, read_from_device=engine.read_from_device))


def _junos_platform_output(auth, profile, query, output, rc, parameters, clock_read):
    from . import engine

    return ju_page().family_junos_engine._junos_platform_output(
        auth, profile, query, output, rc, parameters, clock_read, _engine=SimpleNamespace(
            _SSH_CAPTURE_MAX_BYTES=engine._SSH_CAPTURE_MAX_BYTES, output_status=engine.normalization.output_status,
            permission_refused=engine.normalization.permission_refused, _cli_refused=engine._cli_refused,
            _redact_output=engine._redact_output, _triage_read=engine._triage_read,
            redact_device_log=engine.redact_device_log, _redaction_secret_forms=engine._redaction_secret_forms,
            pseudonymize=engine.login_pseudonyms.pseudonymize, READ_QUERIES=engine.READ_QUERIES,
            read_from_device=engine.read_from_device))


def _junos_triage(auth, tool, run, *, total):
    from . import engine

    return ju_page().family_junos_engine._junos_triage(auth, tool, run, total=total, _engine=SimpleNamespace(
        Steps=engine.progress.Steps, triage_health_read=engine.triage_health_read, PolicyScopeError=engine.PolicyScopeError,
        _run_triage=engine._run_triage))


def junos_table_services():
    from . import engine, tables
    from .read_policy import is_private_table_query
    return SimpleNamespace(is_private_table_query=is_private_table_query, PolicyScopeError=engine.PolicyScopeError,
                           tables=SimpleNamespace(PRIVATE_BINDINGS=tables.PRIVATE_BINDINGS, parse=tables.parse))


def junos_classified_services():
    return SimpleNamespace(_junos_platform_output=_junos_platform_output)


def junos_structured_services():
    from . import engine

    return SimpleNamespace(_firmware_fields=engine._firmware_fields, _junos_count_matches=_junos_count_matches)


def junos_diagnostic_services():
    return SimpleNamespace(_junos_triage=_junos_triage)


def _eos_relay_counters():
    from netops_core.registry import layer
    return layer(api.Family.ARISTA, "read.hport").eos_relay_counters


def _members(source, names):
    return {name: lambda key=name: getattr(source(), key) for name in names.split()}


class _CiscoEngine:
    """Resolve services on the current engine, including replacements made after binding."""

    def __getattr__(self, name):
        from . import configuration, engine

        if name in ("ar_page", "ju_page", "capture_families"):
            return globals()[name]
        if name == "bind_redactor":
            from .config_indented import bind_redactor
            return bind_redactor
        if name in ("INCOMPARABLE", "profile_redaction_version"):
            return getattr(configuration, name)
        return getattr(engine, name)

    def capture(self, platform):
        from . import config_indented, config_visibility

        cs_config().bind_capture(platform, bind_adapter=config_indented.bind_adapter,
                                 bind_visibility=config_visibility.bind_visibility)
        return self


cs_engine = _CiscoEngine()
_CS_SERVICES = """
    ConfigurationRefusal DeviceCredential PolicyScopeError _CONFIG_REDACTION_CHANGED _READ_SCOPE
    _SSH_CAPTURE_MAX_BYTES _SSH_LOGIN_TIMEOUT_SECONDS _SSH_READ_TIMEOUT_SECONDS _TRANSPORT_EXCEPTIONS
    _audit_device_call _charge_command _config_firmware_fields _filtered_view _firmware_fields
    _forget_host_key_line _identity_refused _optional_command _paced_connection _pagination_refused
    _raise_transport _resolve_target_ipv4 _ssh_read _transport_failure host_key_line triage_wifi_read
""".split()


def cs_services():
    from . import engine

    return {name: getattr(engine, name) for name in _CS_SERVICES}


def cs_bindings():
    return dict(cs_services(), _engine=cs_engine)


@deferred.once
def cs_diagnostics():
    from . import engine, triage_health

    rules = triage_health._hdiag()
    rules.bind_engine(engine)
    return rules


def cs_table_steps(**dispatchers):
    rules = cs_layer("read.hfam")
    rules.bind_engine(cs_layer("read.family_cisco_tables"), **dispatchers)
    return rules.engine_tables___role_steps()


# The engine must enumerate its public names even before the page layer is imported.
_CS_EXPORTS = """
    _NxosTraceTimeout _IOS_EXEC_PROMPT _IOS_LOGIN_PROMPT_QUIET_SECONDS _IOS_XE_INVALID_PROBE
    _ios_probe_prompt _ios_family_adapter _ios_family_redactor _adapter_platform _ios_capture_consumer
    _NXOS_PROBES _nxos_probe_complete _NXOS_LINK_READS _nxos_firmware _IOS_SECURITY_QUERIES
    _ios_security_firmware _ios_xe_port_firmware _nxos_ports_read _ios_ports_read _IOS_PROBES
    _IOS_XE_TRACE_HOP _IOS_XE_PING_SENT _IOS_XE_PING_TOTAL _ios_probe_result _ios_xe_ping _ios_xe_trace
    _ios_xe_probe_result _ios_routing_read _c9800_triage_read _cisco_runbook triage_nxos_path
    _ios_config_read _ios_identity _ios_capture _startup_live_diff vpc_compare IOS_SECURITY_QUERIES
    IOS_QOS_NAT_VPN_QUERIES IOS_MANAGEMENT_QUERIES XE_SECURITY_QUERIES IOS_XE_PORT_QUERIES
    IOS_XE_PROBE_QUERIES XE_LOG_HISTORY NXOS_OPERATIONAL_QUERIES NXOS_FORWARDING_QUERIES
    NXOS_MANAGEMENT_QUERIES NXOS_QOS_HARDWARE_QUERIES NXOS_OVERLAY_QUERIES NXOS_LOG_HISTORY _IOSV_SSH_LICENSE
    _CISCO_AUTOCOMMAND_REFUSAL redact_access_session_redirect vpc_summarize
""".split()


def _cs_export(name):
    if name == "_ios_family_redactor":
        # A caller can request a stream before the first capture builds the full host.
        from . import configuration

        configuration._bind_config_services()
    return cs_page().engine____getattr__(name, services=cs_bindings, host=host)


# The public engine hands out the original functions. Only the internal calls above bind services.
_ENGINE_EXPORTS = {
    **{name: deferred.once(lambda key=name: _cs_export(key)) for name in _CS_EXPORTS},
    "EOS_LOG_WINDOW_QUERIES": lambda: ar_page().LOG_WINDOW_QUERIES,
    "eos_management_status": lambda: ar_page().family_eos_page.eos_management_status,
    "eos_relay_counters": _eos_relay_counters,
    "mlag_eos_payload": lambda: ar_page().mlag_eos_payload,
    **_members(lambda: ar_page().family_eos_engine, """
        _eos_health_routing_payload _eos_management_payload _triage_port_eos
    """),
    "JUNOS_CONFIG_READS": lambda: ju_page().junos.CONFIG_READ_QUERIES,
    "JUNOS_CONFIG_COMMANDS": lambda: ju_page().junos.CONFIG_COMMANDS,
    "JUNOS_PROFILES": lambda: ju_page().junos.PROFILES,
    **_members(ju_page, "junos_poe junos_redundancy _JUNOS_REFUSAL"),
    **_members(lambda: ju_page().junos, """
        FILTER_BINDING_QUERY JUNOS_PLATFORM_QUERIES JUNOS_SECURITY_QUERIES
        LOG_HISTORY_COMMAND LOG_HISTORY_QUERY TESTED_JUNOS_PLATFORM TRACEROUTE_MAX_HOPS
    """),
    **_members(lambda: ju_page().family_junos_engine, """
        _JUNOS_TRACEROUTE_TIMEOUT_SECONDS _JUNOS_LAST_PAGER_MARK _is_junos_traceroute _JUNOS_TRACEROUTE_HOP
        _JUNOS_TRACE_ADDRESS _JUNOS_TRACE_RTT _JUNOS_TRACEROUTE_PROBE _JUNOS_TRACEROUTE_BANNER
        _JUNOS_TRACEROUTE_FULL_HOP _junos_traceroute_summary _junos_traceroute_rows_complete _junos_count_matches
        _junos_counter_count_matches _junos_platform_output _junos_triage _JUNOS_LOGIN_PROMPT _JUNOS_EDIT_FOOTER
        _junos_candidate_compare _junos_live_diff
    """),
}
resolve_engine_name = deferred.attributes("netops_helper.engine", **_ENGINE_EXPORTS)


def declare_engine(module):
    deferred.declare(module, (*_ENGINE_EXPORTS, "_SSH_TRANSPORTS", "_CLI_REFUSALS", "_OTHER_DIFF_PLATFORMS",
                              "_MARKER_DIFF_PLATFORMS", "_HOSTNAME_SUPPLEMENTS", "_TRIAGE_VANTAGE", "_LINE_END_PLATFORMS"))
