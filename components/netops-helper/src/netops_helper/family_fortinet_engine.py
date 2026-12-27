"""Fortinet parts of the Helper engine: FortiOS and FortiADC sessions, VDOM reads and Wi-Fi REST.

The names of the engine are read through `_engine` at each use. Only engine.py imports this module."""

from __future__ import annotations

from datetime import timezone
from contextlib import contextmanager
from contextvars import ContextVar
from functools import cache, partial
from types import SimpleNamespace
from typing import Any

from netops_core import api, firmware_warnings
from netops_core.transport_read import PlannedCostExceeded, pty_body as _pty_body
from netops_core import session as core_session

from . import engine as _engine
from . import plugin_host
from . import derived_visibility
from .auth import EgressScopeError, TargetAuth
from .inventory import unique_object
from . import normalization
from . import wifi_parse
from .switch_dhcp import (
    fortios_leases as fortios_leases_summarize,
    summarize as dhcp_bindings_summarize,
)
from .triage_routing import (
    bgp_neighbors as bgp_neighbors_summarize,
    route_database as route_database_summarize,
)
from . import triage_health as health_rules
from .triage_health import (
    crash_log as crash_log_summarize, hardware_sensors as hardware_sensors_summarize,
)

_audit_device_call = _engine._audit_device_call


_FORTINET_READER = ContextVar("helper_fortinet_reader", default=None)


def _ft_call(name, device, profile, **request):
    reader = _FORTINET_READER.get()
    session = reader.cli if reader is not None and reader.auth is device else None
    try:
        return plugin_host.plugin_call(name, profile, request, target=device.alias, device=device, session=session)
    except api.Unparsed as exc:
        raise ValueError(*exc.args) from exc
    except api.UnsupportedPlatform as exc:
        raise health_rules.UnsupportedPlatform(*exc.args) from exc


def _reader_services(auth):
    def resolve(platform):
        address = _engine._resolve_target_ipv4(auth)[0]
        return address, _engine.host_key_line(auth, address, platform)

    @contextmanager
    def open_session(address, platform, capture_max_bytes):
        device = SimpleNamespace(platform=platform, port=auth.port, address=address,
                                 legacy_ssh=auth.legacy_ssh, host_key=getattr(auth, "host_key", None),
                                 host_key_fingerprint=auth.host_key_fingerprint)
        with _engine._paced_connection(address, auth.port, platform):
            options = {}
            if (budget := _engine._OVERVIEW_BUDGET.get()) is not None:
                if getattr(budget, "cancel_io", False):
                    options["cancelled"] = budget.cancelled.is_set
            with core_session.fortinet_session(
                device, _engine.DeviceCredential(auth), connect_timeout_seconds=_engine._read_timeout(_engine._SSH_LOGIN_TIMEOUT_SECONDS),
                capture_max_bytes=_engine._SSH_CAPTURE_MAX_BYTES if capture_max_bytes is None else capture_max_bytes,
                **options,
            ) as cli:
                if budget is not None:
                    budget.sessions += 1
                yield cli

    return dict(resolve=resolve, open_session=open_session, shell=_engine._FortiosDiagnosticShell)


@contextmanager
def _fortinet_operation(auth, *, finish=False):
    """Bind the plugin reader for this caller, including its audited subcalls."""
    platform = getattr(auth, "ssh_platform", None)
    if platform not in _engine._IDENTITY_PLATFORMS and platform != "fortios":
        yield None
        return
    with _ft_call("exec.fortinet_operation", auth, platform, auth=auth, current=_FORTINET_READER.get(),
                  finish=finish, **_reader_services(auth)) as reader:
        token = _FORTINET_READER.set(reader)
        try:
            yield reader
        finally:
            _FORTINET_READER.reset(token)


def _fortinet_exec(auth, platform, command, stdout_consumer=None):
    with _engine._fortinet_operation(auth) as reader:
        return _ft_call("exec.fortinet_exec", auth, platform, reader=reader, platform=platform, command=command,
                        stdout_consumer=stdout_consumer, read_timeout=_engine._read_timeout,
                        timeout_seconds=_engine._SSH_READ_TIMEOUT_SECONDS, charge_command=_engine._charge_command,
                        cli_refused=_engine._cli_refused)


def _prompt_read(auth: TargetAuth, platform: str, command: str) -> tuple[int | None, str]:
    with _engine._fortinet_operation(auth) as reader:
        return _ft_call("exec.prompt_read", auth, platform, reader=reader, platform=platform, command=command,
                        read_timeout=_engine._read_timeout, timeout_seconds=_engine._SSH_READ_TIMEOUT_SECONDS)


def _fortiadc_diagnose_refused(command: str | None, output: str) -> bool:
    return command is not None and plugin_host.plugin_call(
        "adc.diagnose_refused", "fortiadc", dict(command=command, answer=output))


def _fortiadc_diagnose_advice() -> str:
    return plugin_host.capability("adc.DIAGNOSE_NOT_PERMITTED_ADVICE", "fortiadc")


def _session_scope(auth: TargetAuth, status: str, identity: bool) -> dict | None:
    return _ft_call("scope.session_scope", auth, "fortinet", holder=_engine._READ_SCOPE.get(),
                    inventory=auth.read_inventory, status=status, identity=identity)


def _context_read(auth: TargetAuth, platform: str, found: dict, commands: tuple[str, ...],
                  sequence: bool = False) -> tuple[int | None, str]:
    return _ft_call("scope.context_read", auth, platform, holder=_engine._READ_SCOPE.get(),
                    vdom_read=partial(_engine._vdom_context_read, auth, platform), found=found, commands=commands,
                    sequence=sequence)


# The catalogue commands a per-VDOM administrator is refused: their data
# is not limited to its VDOM. Decided by the command, because the context read runs catalogue commands.
@cache
def _vdom_admin_refused_commands():
    catalogue = _engine.READ_QUERIES["fortinet"]
    queries = plugin_host.capability("fortios_vdom.VDOM_ADMIN_REFUSED_QUERIES", "fortinet", services=())
    return frozenset(catalogue[query].command for query in queries if query in catalogue)


@cache
def _vdom_unverified_operational_commands():
    queries = plugin_host.capability("fortios_vdom.OWNER_UNVERIFIED_READS", "fortinet", services=())
    return frozenset(_engine.READ_QUERIES["fortinet"][query].command for query in queries)


@contextmanager
def _context_shell(auth, platform):
    with _engine._fortinet_operation(auth) as reader:
        yield _engine._FortiosDiagnosticShell(reader.session(platform), platform, answer_refusal_raises=False)


def _vdom_context_read(auth: TargetAuth, platform: str, vdom: str, commands: tuple[str, ...], *,
                       sequence: bool = False, extra: tuple[str, ...] = ()) -> tuple[int | None, str, int | None, tuple[str, ...]]:
    from .read_policy import require_fortinet_sequence

    return _ft_call(
        "scope.vdom_context_read", auth, "fortinet", platform=platform, vdom=vdom, commands=commands,
        shell_session=partial(_context_shell, auth, platform), refused=partial(_engine._cli_refused, "fortinet"),
        standard_verified=auth.fortios_output_standard_verified, require_sequence=require_fortinet_sequence,
        mark_attempt=_engine._mark_read_attempt, admin_refused=_vdom_admin_refused_commands(), sequence=sequence, extra=extra)


def _global_context_read(auth: TargetAuth, platform: str, command: str,
                         vdom: str | None = None) -> tuple[int | None, str]:
    return _ft_call(
        "scope.global_context_read", auth, "fortinet", platform=platform, command=command, vdom=vdom,
        shell_session=partial(_context_shell, auth, platform), refused=partial(_engine._cli_refused, "fortinet"),
        standard_verified=auth.fortios_output_standard_verified, mark_attempt=_engine._mark_read_attempt)


def _sequence_read(auth: TargetAuth, platform: str, commands: tuple[str, ...]) -> tuple[int | None, str]:
    from .read_policy import require_fortinet_sequence

    return _ft_call("scope.sequence_read", auth, "fortinet", platform=platform, commands=commands,
                    shell_session=partial(_context_shell, auth, platform), require_sequence=require_fortinet_sequence)


def _verified_sequence(auth: TargetAuth, platform: str, commands: tuple[str, ...]) -> tuple[int | None, str]:
    return _ft_call(
        "scope.verified_sequence", auth, platform if platform in _engine._IDENTITY_PLATFORMS else "fortinet",
        platform=platform, commands=commands, operation=partial(_engine._fortinet_operation, auth),
        check_identity=partial(_engine._check_identity, auth, platform, _engine.read_from_device), scope_of=partial(_engine._session_scope, auth),
        vdom_read=partial(_context_read, auth, platform, sequence=True), plain_read=partial(_engine._sequence_read, auth, platform))


def _verified_fortiadc_interface_summary(auth: TargetAuth, commands: tuple[str, str]):
    return _ft_call(
        "scope.verified_fortiadc_interface_summary", auth, "fortiadc", commands=commands,
        operation=partial(_engine._fortinet_operation, auth), check_identity=partial(_engine._check_identity, auth, "fortiadc", _engine.read_from_device),
        read=partial(_engine.read_from_device, auth, "fortiadc"),
        refused=lambda output, command: _engine._cli_refused("fortiadc", output, command=command),
        capture_max_bytes=_engine._SSH_CAPTURE_MAX_BYTES)


def _probe_recorded(ssh_platform, recipe):
    """The plugin decides which destinations of a FortiOS probe the audit records; no other family loads it."""
    if ssh_platform != "fortinet":
        return False
    return plugin_host.capability("proxy.family", "fortinet").slots.probe_recorded(ssh_platform, recipe)


@cache
def _fortios_probe_target():
    """The FortiOS probe parser of the plugin, resolved only when `_probe_recorded` admits a Fortinet probe."""
    return plugin_host.capability("proxy.family", "fortios").diagnostics(plugin_host.host()).probe_target


def _fortigate_interface_samples(auth):
    def closed():
        reader = _FORTINET_READER.get()
        return reader is not None and getattr(reader.cli, "_closed", False)

    return _ft_call("ssh_result.fortigate_interface_samples", auth, "fortinet",
                    read=partial(_engine._verified_read, auth, "fortinet"), clock=_engine.time.monotonic,
                    transport_cause=_engine._transport_cause, closed=closed, output_status=normalization.output_status)


@cache
def _ft_page_parsers():
    leases, routing, health = (plugin_host.family_layer("fortinet", "read." + name)
                               for name in ("dhcp_fortinet", "routing_parsers", "health_parsers"))
    return {
        leases.DHCP_BINDINGS_QUERY: dhcp_bindings_summarize,
        leases.FORTIOS_LEASES_QUERY: fortios_leases_summarize,
        health.SENSORS_QUERY: hardware_sensors_summarize,
        health_rules.CRASH_LOG_QUERY: crash_log_summarize,
        **dict.fromkeys(routing.ROUTE_DATABASE_QUERIES, route_database_summarize),
        **dict.fromkeys(routing.BGP_NEIGHBOR_QUERIES, bgp_neighbors_summarize),
    }


def _adc_certificate_inventory(auth, platform, query, parameters, offset, max_bytes, content_sha256):
    from netops_core import api
    from . import plugin_host
    from .proxy_sanitize import sanitize_object

    def verified_read(target, family, command):
        try:
            return _engine._verified_read(target, family, command)
        except _engine._ProductIdentityError as refused:
            raise api.Unparsed(str(refused)) from None

    services = plugin_host.capability("fortiadc_catalogue.CertificateServices", "fortiadc")(
        validate_pagination=_engine._validate_pagination, ssh_read_state=_engine._ssh_read_state,
        operation=lambda: _engine._fortinet_operation(auth), read_failure=_engine._read_failure, verified_read=verified_read,
        cli_refused=_engine._cli_refused, login=lambda client: client.login(auth.login, auth.secret),
        observe=firmware_warnings.observe, now=lambda: _engine.datetime.now(timezone.utc),
        sanitize_entries=lambda entries, session: sanitize_object(
            entries, (*auth.secrets, session.token, *session.cookies.values())),
        config_firmware_fields=_engine._config_firmware_fields)
    return plugin_host.plugin_call("fortiadc_catalogue.certificate_inventory", "fortiadc", dict(
        auth=auth, platform=platform, query=query, parameters=parameters, offset=offset, max_bytes=max_bytes,
        content_sha256=content_sha256), services=services)


def _shell_services():
    """The per-call bindings of the plugin's CLI shell: this role's read timeout, command cost and refusal rules."""
    from . import plugin_host
    return plugin_host.capability("diagnostic_reads.ShellServices", "fortinet")(
        _engine._overview_read_timeout, _engine._charge_command, PlannedCostExceeded, _pty_body, _engine._cli_refused)


def _FortiosDiagnosticShell(session, platform="fortinet", answer_refusal_raises=True):
    """The plugin's Fortinet CLI shell over `session`, bound to this role's services."""
    from . import plugin_host
    shell = plugin_host.capability("diagnostic_reads.shell", "fortinet")
    return shell(session, platform, answer_refusal_raises, services=_shell_services())


@_audit_device_call
def triage_vpn_read(auth: TargetAuth, platform: str, query: str,
                    parameters: dict[str, str] | None = None) -> dict[str, Any]:
    return _engine._triage_read(auth, platform, query, parameters)


def _triage_plan(name, **request):
    return plugin_host.plugin_call("triage_plan." + name, "fortinet", request)


def _flow_session_text(auth: TargetAuth, flow: dict[str, Any], interface: str) -> dict[str, Any]:
    """Read the sessions of one flow through the measured `sessions` recipe machinery of the plugin."""
    from netops_core.target_lock import target_lock
    from . import plugin_host
    from .tool_visibility import recipe_visibility
    family = plugin_host.capability("proxy.family", "fortinet")
    return plugin_host.plugin_call("triage_plan.flow_session_text", "fortinet", dict(
        flow=flow, interface=interface, auth=auth, diagnostics=family.diagnostics(plugin_host.host()),
        scope_error=_engine.PolicyScopeError, lock=target_lock, operation=lambda: _engine._fortinet_operation(auth),
        shell=_engine._FortiosDiagnosticShell, transport_cause=_engine._transport_cause,
        transport_failure=lambda code: _engine._transport_failure(code, auth),
        redact_output=lambda text: _engine._redact_output(text, auth), capture_max=_engine._SSH_CAPTURE_MAX_BYTES, digest=_engine.digest_text,
        record_visibility=lambda text: derived_visibility.record(
            "fortinet", None, text, kind=recipe_visibility("fortinet", "sessions"))))


@_audit_device_call
def triage_vpn(auth: TargetAuth, tunnel: str) -> dict[str, Any]:
    return _triage_plan("triage_vpn_plan", **_engine._triage_services(auth), platform=auth.ssh_platform,
                        tunnel=tunnel, enabled_queries=auth.enabled_queries, inventory=auth.read_inventory,
                        device_read=lambda q, p: _engine.triage_vpn_read(auth, "fortinet", q, p))


def _overview_rest_document(auth, monitor, budget):
    from . import inventory, wifi_common
    from .proxy_sanitize import sanitize_object

    services = plugin_host.capability("triage_plan.RestServices", "fortinet")(
        auth=auth, checked_rest_port=inventory.checked_rest_port, checked_tls_ca=inventory._checked_tls_ca,
        unique_object=unique_object, sanitize_object=sanitize_object,
        observe_fortios_api=plugin_host.family_layer("fortinet", "identity.firmware_fortinet").observe_fortios_api,
        phy_band=wifi_common.phy_band, policy_hits=_wifi_services(auth).policy_hits, event_record=wifi_parse.event_record,
        undated_event=wifi_parse.UndatedEvent)
    return plugin_host.plugin_call("triage_plan.overview_rest_document", "fortinet",
                                   dict(monitor=monitor, budget=budget,
                                        redact=lambda value: _engine._overview_redact(value, auth)),
                                   services=services, target=auth.alias)


def _wifi_services(auth):
    """The services of the plugin's REST transport for one target; the plugin parses, the role supplies its own limits."""
    from . import inventory, plugin_host, proxy_sanitize, wifi_common

    rest_error = plugin_host.capability("wifi_rest.RestError", "fortinet")
    policy_hits = plugin_host.capability("table.gate.policy_hits", "fortinet")

    def hits(rows):
        # The plugin's refusal carries the code that `wifi_reads.rest_result` reports, so it is the plugin's class.
        with plugin_host.converting():
            return policy_hits(rows, RestError=rest_error)

    return plugin_host.capability("wifi_rest.Services", "fortinet")(
        auth=auth, checked_rest_port=inventory.checked_rest_port, checked_tls_ca=inventory._checked_tls_ca,
        unique_object=inventory.unique_object, sanitize_object=proxy_sanitize.sanitize_object,
        observe_fortios_api=plugin_host.family_layer("fortinet", "identity.firmware_fortinet").observe_fortios_api,
        phy_band=wifi_common.phy_band, policy_hits=hits, event_record=wifi_parse.event_record,
        undated_event=wifi_parse.UndatedEvent)


@_audit_device_call
def fortios_wifi_get(auth: TargetAuth, endpoint: str, budget_seconds: float | None = None) -> dict[str, Any]:
    from . import plugin_host
    planned = _engine._PLANNED_SOURCES.get() is not None
    budget = _engine._active_read_budget() if planned else None
    counter = None if budget is None else _engine._PLANNED_COMMANDS.get()
    reached: list[str] = []
    try:
        return plugin_host.plugin_call("wifi_reads.wifi_get", "fortinet", dict(
            endpoint=endpoint, budget_seconds=budget_seconds, planned=planned,
            cancelled=None if budget is None else budget.cancelled, digest_text=_engine.digest_text,
            reached=None if counter is None else reached.append),
            services=_wifi_services(auth))
    except BaseException:
        # The planned step charged this GET and its connection before the call (`planned.rest_clients`).
        if counter is not None:
            if "sent" not in reached:
                counter.unsent()
            if "open" not in reached:
                budget.sessions -= 1
        raise


def _wifi_rest_result(auth, reads, before_read=None):
    """`before_read(auth, endpoint)` (optional) charges each GET actually sent to a caller's
    shared budget and returns the seconds left of its deadline; it may raise to stop."""
    from . import plugin_host
    from .proxy_sanitize import sanitize_object

    def read(endpoint, **options):
        try:
            return _engine.fortios_wifi_get(auth, endpoint, **options)
        except _engine.AuditPreflightError:
            # The GET was refused before its body, which would take the charge of the planned step back.
            if (_engine._PLANNED_SOURCES.get() is not None and (budget := _engine._active_read_budget()) is not None
                    and (counter := _engine._PLANNED_COMMANDS.get()) is not None):
                counter.unsent()
                budget.sessions -= 1
            raise

    return plugin_host.plugin_call("wifi_reads.rest_result", "fortinet", dict(
        auth=auth, reads=reads, before_read=before_read, read=read,
        now=lambda: _engine._triage_now(), sanitize_object=sanitize_object, egress_denied=EgressScopeError))


def _wifi_clients_result(auth, ssid=None, ap=None, mac=None, ip=None, name=None, before_read=None):
    from . import plugin_host
    from .proxy_sanitize import sanitize_object
    return plugin_host.plugin_call("wifi_reads.clients_result", "fortinet", dict(
        auth=auth, ssid=ssid, ap=ap, mac=mac, ip=ip, name=name, before_read=before_read,
        rest_result=lambda checked, reads, before=None: _wifi_rest_result(checked, reads, before),
        sanitize_object=sanitize_object))


def _wifi_station_sample(auth):
    return plugin_host.family_layer("fortinet", "read.wifi_live")._wifi_station_sample(_engine, auth)


@_audit_device_call
def wifi_clients(auth: TargetAuth, ssid: str | None = None, ap: str | None = None,
                 mac: str | None = None, limit: int = 100, offset: int = 0,
                 max_bytes: int = 16_000, name: str | None = None) -> dict[str, Any]:
    from . import switch_pages
    return plugin_host.family_layer("fortinet", "read.wifi_live").wifi_clients(
        _engine, switch_pages, auth, ssid, ap, mac, limit, offset, max_bytes, name)


@_audit_device_call
def wifi_aps_live(auth: TargetAuth, summary: bool = False, limit: int = 100,
                  offset: int = 0, max_bytes: int = 16_000) -> dict[str, Any]:
    from . import switch_pages
    return plugin_host.family_layer("fortinet", "read.wifi_live").wifi_aps_live(
        _engine, switch_pages, auth, summary, limit, offset, max_bytes)


@_audit_device_call
def firewall_policy_hits(auth: TargetAuth, unused_only: bool = False, limit: int = 100,
                         offset: int = 0, max_bytes: int = 16_000) -> dict[str, Any]:
    """RO policy counters in root VDOM; zero hits are candidates within the counter lifetime only."""
    from . import plugin_host, switch_pages
    return plugin_host.plugin_call("wifi_reads.firewall_policy_hits", "fortinet", dict(
        auth=auth, unused_only=unused_only, limit=limit, offset=offset, max_bytes=max_bytes,
        rest_result=lambda checked, reads: _wifi_rest_result(checked, reads), pages=switch_pages))


@_audit_device_call
def fortiswitch_overview(auth: TargetAuth) -> dict[str, Any]:
    """Every FortiLink-managed switch of the root VDOM from two RO REST reads; no serial is needed."""
    from . import plugin_host
    return plugin_host.plugin_call("wifi_reads.fortiswitch_overview", "fortinet", dict(
        auth=auth, rest_result=lambda checked, reads: _wifi_rest_result(checked, reads)))


@_audit_device_call
def wifi_rogue(auth: TargetAuth, limit: int = 100, min_signal: int | None = None,
               offset: int = 0, max_bytes: int = 16_000, mac: str | None = None, ap: str | None = None, full: bool = False) -> dict[str, Any]:
    from . import plugin_host, switch_pages, wifi_relevance
    return plugin_host.plugin_call("wifi_reads.wifi_rogue", "fortinet", dict(
        auth=auth, limit=limit, min_signal=min_signal, offset=offset, max_bytes=max_bytes, mac=mac, ap=ap, full=full,
        rest_result=lambda checked, reads: _wifi_rest_result(checked, reads), pages=switch_pages,
        relevance=wifi_relevance))


def _fortinet_configuration(name, **request):
    """A rule of the plugin's configuration read (`P/read/config_read`), called with its keyword arguments."""
    from . import plugin_host
    return plugin_host.plugin_call("config_read." + name, "fortinet", request)


def _adc_step_permitted(auth: TargetAuth, arguments: dict[str, Any]) -> bool:
    from . import plugin_host
    return plugin_host.plugin_call("triage_slb.adc_step_permitted", "fortiadc", dict(
        inventory=auth.read_inventory, allow_icmp=auth.egress.allow_icmp, arguments=arguments))


@_audit_device_call
def triage_slb(auth: TargetAuth, virtual_server: str, vdom: str = "root") -> dict[str, Any]:
    from . import configuration
    return plugin_host.family_layer("fortiadc", "read.triage_slb_run").triage_slb(
        _engine, configuration, auth, virtual_server, vdom)


def _vdom_tables(name, **request):
    """A function of the plugin's VDOM table rules; the role supplies its classification, redaction and parsers."""
    from . import plugin_host
    return plugin_host.plugin_call("vdom_tables." + name, "fortinet", request)


def _fortiswitch_configuration_output(profile, query, parameters, text, scoped=None, *, table=None):
    return _vdom_tables("fortiswitch_configuration_output", profile=profile, query=query, parameters=parameters,
                        text=text, scoped=scoped, table=table, cli_refused=_engine._cli_refused,
                        output_status=normalization.output_status)


def _membership_commands(auth: TargetAuth, profile: str, query: str, table: str | None) -> tuple[str, ...]:
    return _vdom_tables("membership_commands", profile=profile, query=query, table=table,
                        enabled_queries=auth.enabled_queries)


def _vdom_refused_table(profile: str, table: str, query: str, refused: Any) -> dict[str, Any]:
    from . import tables
    return _vdom_tables("vdom_refused_table", profile=profile, table=table, query=query, refused=refused,
                        parse=tables.parse)


def _vdom_scoped_table(auth: TargetAuth, result: dict[str, Any], holder: dict[str, Any], profile: str, table: str,
                       query: str, command: str, cleaned: str) -> dict[str, Any]:
    from . import tables
    return _vdom_tables(
        "vdom_scoped_table", enabled_queries=auth.enabled_queries, result=result, holder=holder, profile=profile,
        table=table, query=query, command=command, cleaned=cleaned, parse=tables.parse, cli_refused=_engine._cli_refused,
        redact=lambda text: _engine._redact_output(text, auth), check_planned_source=_engine._check_planned_source,
        record_planned_scope=_engine._record_planned_scope, source_record=normalization.source_record)


def _planned_ft(name, **request):
    return plugin_host.plugin_call("planned." + name, "fortinet", request)
