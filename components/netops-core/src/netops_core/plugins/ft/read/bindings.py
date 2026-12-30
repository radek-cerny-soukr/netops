"""Helper catalogue entries and parsers. Bind role services only during a call."""

from functools import partial
from types import FunctionType, ModuleType, SimpleNamespace

from netops_core import api, domain_schema, inputs, platforms, schema, tested
from netops_core.domain import Role
from netops_core.read.overview import MAX_DETAILS

from .. import Kind, _call, _configuration, _operation_name, _value
from ..disclosure import config_fortiadc, config_fortios, sanitize_forti
from ..identity import fortios, scope
from . import (
    adc_monitoring, clients, commands, config_compare, config_history, config_read, costs, diagnostic_reads,
    exec as reads, fortiadc_catalogue, fortiadc_diagnostics as adc, fortiextender as fex, fortigate_tables,
    fortilink_tables, fortios_bgp_paths, fortios_diagnostics as diagnostics, fortios_ipv6, fortios_monitoring,
    fortios_routes, fortios_vdom, fortiswitch_ports, history, locate, planned, policy, proxy_plan, proxy_tools, schema_operation,
    schema_read, slots, ssh_page, ssh_result, switch_managed, switch_mclag, tool_options, triage_flow,
    triage_health, triage_plan, triage_routing, triage_slb, triage_slb_chain, triage_vpn, triage_wifi,
    vdom_tables, wifi, wifi_reads, wifi_rest,
)
from .connection_spacing import CONNECTION_SPACING_SECONDS
from .overview import fortiadc as adc_overview, fortinet as os_overview
from .query_catalog import fortiadc, fortinet


def _extender(query, resources, request):
    output = request["output"]
    refused = request.get("refused", False)
    if query == fex.EXTENDER_LIST_QUERY:
        if refused:
            return {"serials": [], "status": "incomplete", "complete": False}
        return fex.fortiextender_list(output)
    serial = request.get("serial")
    if not isinstance(serial, str) or not fex.FORTIOS_EXTENDER_SERIAL.fullmatch(serial):
        raise ValueError("invalid FortiExtender serial")
    if refused:
        return {"status": "incomplete", "complete": False, "refusal_hint": fex.refusal_hint(output)}
    mask = partial(sanitize_forti.redact_operational_credentials, sanitize=resources.services.host.sanitize)
    if query == fex.EXTENDER_MODEM_QUERY:
        return fex.fortiextender_modem_status(output, request.get("requested"), redact_operational_credentials=mask)
    return fex.fortiextender_firmware(output, serial, redact_operational_credentials=mask)


def _mclag(query, resources, request):
    if request.get("refused") or switch_mclag.not_supported(query, request["text"]):
        return {"state": "not_supported"}
    return switch_mclag.summarize(query, request["text"], request.get("parameters"))


def _local_call(function, parameter, resources, request):
    return function(**request, **{parameter: resources.services})


def _local(name, function, parameter="services"):
    """Read-specific services (like FlowServices) are supplied by the calling role."""
    return api.Capability(Role.HELPER, Kind.QUERY, name, handler=partial(_local_call, function, parameter))


def _queries(catalogue):
    for name, query in catalogue.items():
        # A lookup without a reply returns the catalogue entry, including slot metadata.
        parser = None
        if name in ssh_page.EXTENDERS:
            parser = partial(_extender, name)
        elif name in switch_mclag.MCLAG_QUERIES:
            parser = partial(_mclag, name)
        yield api.Capability(Role.HELPER, Kind.QUERY, name, slots=tuple(query.slots),
                             handler=partial(_query, query, parser))


def _query(query, parser, resources, request):
    if request is None or parser is None:
        return query
    return parser(resources, request)


def _diagnostics(host):
    policy = host.read_policy
    return diagnostics.Diagnostics(
        context_index=fortios_vdom.context_index, VdomRefused=fortios_vdom.VdomRefused,
        sessions_in_vdom=fortios_vdom.sessions_in_vdom, version_record=platforms.version_record,
        VersionRecordError=platforms.VersionRecordError, fortios_products=platforms.PRODUCT_HARDWARE["fortios"],
        CURRENT_VDOM=schema_read.CURRENT_VDOM, tested_support=tested.support, parse_interfaces=fortios.parse,
        canonical_interface=slots.canonical_fortios_interface, canonical_prefix=policy.canonical_prefix,
        validate_inventory_item=policy.validate_inventory_item, validate_slot=policy.validate_slot,
        enrolled_lookup=policy.enrolled_lookup, route_lookup=host.triage_routing.route_lookup, Unparsed=api.Unparsed,
        verify_identity=config_fortiadc.verify_identity, CLI_REFUSAL=adc.CLI_REFUSAL,
        interface_ipv4_addresses=adc.interface_ipv4_addresses, diagnose_refused=adc.diagnose_refused,
    )


def _recipe(method, resources, request):
    return method(_diagnostics(resources.services.host), **request)


def _schema(host):
    policy = SimpleNamespace(policy_for=partial(config_fortios.policy_for, configuration=host.configuration),
                             default_policy=partial(config_fortios.default_policy, configuration=host.configuration))
    return dict(fortios=fortios, config_instances=schema.config_instances, config_fortios=policy,
                community_paths=host.configuration.SNMP_COMMUNITY_PATHS, redact=host.sanitize.redact)


def _schema_reader(host):
    return dict(reader=SimpleNamespace(
        binding=partial(schema_read.binding, inputs=inputs, load=schema.load),
        selectors=schema_read.selectors, verify_status=partial(schema_read.verify_status, platforms=platforms),
        snapshot=partial(schema_read.snapshot, **_schema(host)), MAX_SNAPSHOT=schema_read.MAX_SNAPSHOT))


def _ports(host):
    return dict(tables=host.tables, port_vlan=host.port_vlan)


def _overview(host):
    # The Helper can bind the complete set of local overview services per read.
    if isinstance(host, dict):
        return host
    parsers = os_overview.Parsers(host.triage_health, partial(fortiswitch_ports.parse, **_ports(host)),
                                  switch_mclag.summarize, host.wifi_parse.parse_wtp_status)
    return dict(overview_model=domain_schema, parsers=parsers)


def _routing(host):
    routing, health = host.triage_routing, host.triage_health
    return dict(services=triage_routing.RoutingServices(
        routing.route_lookup, routing.policy_routes, routing.arp_table, health.sdwan_health,
        routing.vdom_mode, health.firmware_support))


def _monitoring(host):
    sanitize = host.sanitize
    mask = partial(sanitize_forti.redact_operational_credentials, sanitize=sanitize)
    safe_text = adc_monitoring.build_safe_text(sanitize.LOG_CLI_VALUE, sanitize.mask_log_values, mask)
    return dict(safe_text=safe_text, verify_identity=config_fortiadc.verify_identity,
                diagnose_refused=adc.diagnose_refused)


def _project(resources, request):
    # The role first masks session-specific values. Only project a redacted reply.
    output = resources.services.host.sanitize.redact(request["output"], request.get("secrets", ()))
    options = {k: v for k, v in request.items() if k not in ("output", "secrets")}
    return fortios_monitoring.project(output=output, station_signal=wifi.fortios_station_signal,
                                      lldp_details=fortigate_tables.lldp_details, assign=fortios_vdom.assign, **options)


def _tables(host):
    return {"tables": host.tables}


def _table_services(resources, request):
    """The services that the Fortinet hooks of `netops_core.read.tables` read from its `s`, bound to the operation's
    host. The role passes its lease row decoder (decode_lease) as for clients.parse_leases."""
    validate_slot = resources.services.host.read_policy.validate_slot
    links = fortilink_tables
    return SimpleNamespace(
        fortigate_tables=SimpleNamespace(
            QUERIES=fortigate_tables.QUERIES, bridge_fdb_unavailable=fortigate_tables.bridge_fdb_unavailable,
            request=partial(fortigate_tables.request, validate_slot=validate_slot)),
        fortilink_tables=SimpleNamespace(
            CONFIG=links.CONFIG, TRUNK_STATUS=links.TRUNK_STATUS, STP=links.STP, MODULES=links.MODULES,
            LLDP_DETAIL=links.LLDP_DETAIL, MAX_TRUNKS=links.MAX_TRUNKS, enrollments=links.enrollments,
            lldp_serial=links.lldp_serial, finalized=partial(links.finalized, fortios_vdom=fortios_vdom),
            lag_rows=partial(links.lag_rows, switch_mclag=switch_mclag)),
        fortiswitch_ports=SimpleNamespace(
            STATS=fortiswitch_ports.STATS, request=partial(fortiswitch_ports.request, validate_slot=validate_slot)),
        switch_managed=SimpleNamespace(parameters=partial(switch_managed.parameters, validate_slot=validate_slot)),
        parse_leases=partial(clients.parse_leases, decode_lease=request["decode_lease"]),
    )


def _slots(host):
    return {"validate_slot": host.read_policy.validate_slot}


def _public(prefix, module, **calls):
    """Expose module attributes as values for shims, except for explicit (kind, services)
    entries that the role invokes with a request through plugin_call.
    """
    for name, value in vars(module).items():
        # A function or a class belongs to the module that defines it; any other value (a pattern, a set, a table)
        # is the module's own data, an imported one is not a module attribute that the role has ever read.
        defined_here = (not isinstance(value, (FunctionType, type))) or value.__module__ == module.__name__
        if name.startswith("_") or isinstance(value, ModuleType) or not defined_here or name == "annotations":
            continue
        operation = f"{prefix}.{name}"
        if name in calls:
            kind, services = calls.pop(name)
            yield _call(Role.HELPER, kind, operation, value, services)
        else:
            yield _value(Role.HELPER, Kind.QUERY, operation, value)
    if calls:
        raise ValueError(f"Unknown services for {prefix}: {', '.join(sorted(calls))}")


def _os():
    yield from wifi_rest.CAPABILITIES
    for prefix, module in (("fortios_vdom", fortios_vdom), ("switch_mclag", switch_mclag),
                           ("fortios_bgp_paths", fortios_bgp_paths)):
        yield from _public(prefix, module)
    yield triage_flow.CAPABILITY
    yield from _public("triage_flow", triage_flow)
    yield triage_vpn.CAPABILITY
    parse = partial(_call, Role.HELPER, Kind.PARSER)
    query = partial(_call, Role.HELPER, Kind.QUERY)
    from . import transport_probe
    yield parse("transport_probe.pin_match", transport_probe._pin_match)
    yield query("transport_probe.sftp_entry", transport_probe._sftp_entry)
    yield parse("transport_probe.snapshot_incomparable", transport_probe.SnapshotIncomparable)

    for name in ("scope_found", "global_context_read", "vdom_admin_refusal", "admin_refused",
                 "context_read", "refused_result", "redact_ipsec", "diagnose_refusal", "vdom_owners",
                 "vdom_result_fields", "record_planned_scope", "triage_health", "triage_routing",
                 "triage_flow", "triage_vpn_plan", "overview_transport", "overview_ssh"):
        yield parse("triage_plan." + name, getattr(triage_plan, name))
    yield _local("triage_plan.overview_rest_document", triage_plan.overview_rest_document)
    yield _value(Role.HELPER, Kind.QUERY, "triage_plan.RestError", wifi_rest.RestError)
    yield _value(Role.HELPER, Kind.QUERY, "triage_plan.RestServices", wifi_rest.Services)

    for fn in (planned.check_intent, planned.planned_scope, planned.disabled_vdom_result,
               planned.membership_record, planned.managed_identity, planned.local_stp_state,
               planned.local_switch_text, planned.locate_scope, planned.strip_redrawn_echo):
        yield parse(_operation_name(fn), fn)
    yield query("planned.rest_clients", planned.rest_clients)
    yield _value(Role.HELPER, Kind.QUERY, "planned.tables", SimpleNamespace(
        table_counters=planned.table_counters, table_claim=planned.table_claim,
        unsupported_exempt=planned.unsupported_exempt, unsupported_detail=planned.unsupported_detail,
        table_claim_late=planned.table_claim_late))

    yield parse("tables.register", fortigate_tables.register,
                lambda host: dict(**_ports(host), port_errors=host.port_errors, fortios_ipv6=fortios_ipv6))
    yield parse("switch_managed.parameters", switch_managed.parameters, _slots)
    yield parse("switch_managed.parse", switch_managed.parse, _ports)
    yield parse("switch_managed.routes", switch_managed.routes, lambda host: dict(
        tables=host.tables, route_lookup=host.triage_routing.route_lookup, Unparsed=api.Unparsed))
    yield parse("fortiswitch_ports.request", fortiswitch_ports.request, _slots)
    yield parse("fortiswitch_ports.parse", fortiswitch_ports.parse, _ports)
    yield parse("fortiswitch_ports.vlan_ids", fortiswitch_ports.vlan_ids, _tables)
    yield query("fortiswitch_ports.read_vlan", fortiswitch_ports.read_vlan, lambda host: dict(
        **_ports(host), **_slots(host), PolicyScopeError=api.PolicyScopeError))
    for fn in (fortios_routes.fortinet, fortios_routes.routes, fortios_routes.fortios_table, fortios_ipv6.addresses):
        yield parse(_operation_name(fn), fn, _tables)
    yield parse("fortios_routes.blank", fortios_routes.blank)
    # Endpoint location. Only the trunk walk calls back into the role for additional reads.
    yield _value(Role.HELPER, Kind.QUERY, "locate.TABLES", switch_managed.TABLES)
    yield parse("locate.peer_kind", locate.peer_kind, _tables)
    yield query("locate.follow_managed_trunks", locate.follow_managed_trunks)
    for fn in (locate.name_reads, locate.parse_name_read,
               locate.resolve_name, locate.verify_lease, locate.managed_scopes, locate.managed_matches,
               locate.managed_detail, locate.station_records, locate.association, locate.backhaul):
        yield parse(_operation_name(fn), fn)
    yield query("overview.plan", os_overview.plan, lambda _: dict(overview_model=domain_schema))
    yield parse("overview.assemble", os_overview.assemble, _overview)
    yield parse("bgp_paths", fortios_bgp_paths.summarize)
    yield parse("vdom.scope", fortios_vdom.scope)
    yield parse("vdom.require", fortios_vdom.require)
    yield api.Capability(Role.HELPER, Kind.PARSER, "monitoring.project", handler=_project)
    yield query("schema.binding", schema_read.binding, lambda _: dict(inputs=inputs, load=schema.load))
    yield parse("schema.verify_status", schema_read.verify_status, lambda _: dict(platforms=platforms))
    yield parse("schema.snapshot", schema_read.snapshot, _schema)
    yield query("triage_health", triage_health.run, lambda host: dict(host=host.triage_health))
    # Pure health rules and data. Private helpers have public capability names.
    for name in ("STEPS", "PLANNED_READS", "REQUIRED", "REASONS", "VERDICTS", "IDENTITIES", "SDWAN_NOT_RUNNING",
                 "CRASH_LOG_QUERY", "_NEXT", "_CRASH_ENTRY", "_CRASH_INTERVAL", "_CRASH_MAX", "_CRASH_KILLED",
                 "missing_read", "multi_vdom", "ports_of_vdom", "in_vdom", "vdom_fields", "firmware_fields",
                 "ha_checksum", "ntp_status", "sdwan_health", "crash_log", "_lines", "_expiry", "_metric", "_utc", "_key"):
        yield _value(Role.HELPER, Kind.QUERY, "triage_health." + name.lstrip("_"), getattr(triage_health, name))
    yield query("triage_routing", triage_routing.run, _routing)
    yield from _public("triage_routing", triage_routing)
    yield _local("triage_wifi", partial(triage_wifi.run, ap_stats=fortiswitch_ports._ap_stats,
                                         ap_neighbor=fortiswitch_ports._ap_neighbor))
    yield from _public("triage_wifi", triage_wifi)
    # The Wi-Fi REST reads and the schema read: the role passes what it owns (budget, cache, audit, session) per call.
    yield _value(Role.HELPER, Kind.QUERY, "wifi_rest.Services", wifi_rest.Services)
    yield _value(Role.HELPER, Kind.QUERY, "wifi_rest.RestError", wifi_rest.RestError)
    yield _local("wifi_reads.wifi_get", wifi_reads.wifi_get)
    for fn in (wifi_reads.rest_result, wifi_reads.firewall_policy_hits, wifi_reads.fortiswitch_overview,
               wifi_reads.wifi_rogue, wifi_reads.triage_wifi_fortios, schema_operation.schema_cache_key,
               schema_operation.schema_capture_text):
        yield parse(_operation_name(fn), fn)
    for fn in (schema_operation.schema_read, schema_operation.schema_continuation_key):
        yield parse(_operation_name(fn), fn, _schema_reader)
    yield _value(Role.HELPER, Kind.QUERY, "schema_operation.SchemaOps", schema_operation.SchemaOps)
    for fn in (clients.parse_leases, fortigate_tables.user_devices, locate.profile_of, planned.locate_firmware,
               ssh_result.fortigate_interface_samples, triage_plan.scoped_triage,
               triage_plan.needs_fortios_scope, triage_plan.flow_session_text,
               vdom_tables.membership_commands, vdom_tables.fortiswitch_configuration_output,
               vdom_tables.vdom_refused_table, vdom_tables.vdom_scoped_table, wifi.parse_events,
               wifi_reads.clients_result):
        yield parse(_operation_name(fn), fn)
    # The role composes WTP records and supplies event_record to wifi.parse_events.
    for name in ("_WTP_HEADER", "_WTP_WITHOUT_ENDPOINT", "_AP_KEYS", "_LLDP_KEYS", "_RADIO_INTS", "_RADIO_KEYS",
                 "_RADIO_UNAVAILABLE_WITHOUT_ENDPOINT", "_VAP_KEYS", "_SCAN_ROW", "_PEAK", "_STATISTICS_KEYS",
                 "_RF_ROW", "_RF_CONTROLLER", "_RF_CONTROLLER_ROW", "_KV", "_EVENT_LINE", "_NA",
                 "_new_radio", "_radio_value", "_peaks", "_event_time", "_field_int", "_event_fields", "_mac",
                 "fortios_wtp_count", "fortios_station_signal", "parse_vap_status", "parse_scan", "parse_rf_analysis",
                 "parse_controller_status", "parse_controller_statistics", "filter_events_by_mac"):
        yield _value(Role.HELPER, Kind.QUERY, "wifi." + name.lstrip("_"), getattr(wifi, name))
    for fn in (history.availability, history.plan, history.units):
        yield query("history." + fn.__name__, fn, lambda host: dict(request=host.tables.request))
    # The rest of the history and topology rules that the role asks for by the profile of the target.
    for fn in (clients.fortios_leases, clients.cli_rows, clients.scope_gap):
        yield parse("clients." + fn.__name__, fn)
    yield _value(Role.HELPER, Kind.QUERY, "clients.LEASE_SCOPE", clients.LEASE_SCOPE)
    for fn in (history.step, history.topology_plan, history.unavailable, history.expected_disk_scope,
               history.output_scope, history.result_reason, history.data_scope, history.comparable,
               history.window_units, history.check_sources, history.check_rest_source,
               history.check_output_scope):
        yield parse("history." + fn.__name__, fn)
    for name in ("SOURCE_UNMEASURED", "LINK_KINDS", "REDUNDANCY_READ", "FORTI_REASONS"):
        yield _value(Role.HELPER, Kind.QUERY, "history." + name, getattr(history, name))


def _adc():
    query = partial(_call, Role.HELPER, Kind.QUERY)
    yield query("overview.plan", adc_overview.plan, lambda _: dict(overview_model=domain_schema))
    yield _call(Role.HELPER, Kind.PARSER, "overview.assemble", adc_overview.assemble, lambda _: dict(
        overview_model=domain_schema, platforms=platforms, tested=tested, triage_slb=triage_slb))
    yield query("triage_slb", triage_slb.evaluate)
    yield from _public("triage_slb", triage_slb)
    yield query("triage_slb.read_chain", triage_slb_chain.read_chain)
    yield query("triage_slb.adc_step_permitted", triage_slb_chain.adc_step_permitted)
    yield query("adc_monitoring.run", adc_monitoring.run, _monitoring)
    yield _local("fortiadc_catalogue.certificate_inventory", fortiadc_catalogue.certificate_inventory)
    yield _value(Role.HELPER, Kind.QUERY, "fortiadc_catalogue.CertificateServices",
                 fortiadc_catalogue.CertificateServices)
    yield _call(Role.HELPER, Kind.QUERY, "fortiadc_catalogue.ssh_statistics", fortiadc_catalogue.ssh_statistics)
    yield query("adc_authorize", diagnostics.adc_authorize)
    yield _call(Role.HELPER, Kind.PARSER, "adc.diagnose_refused", adc.diagnose_refused)
    yield _value(Role.HELPER, Kind.PARSER, "adc.DIAGNOSE_NOT_PERMITTED_ADVICE", adc.DIAGNOSE_NOT_PERMITTED_ADVICE)
    for fn in (adc.validate, adc.log_window):
        yield query("adc." + fn.__name__, fn, lambda _: dict(valid_log_stamp=diagnostics.valid_log_stamp))
    for fn in (adc.authorize, adc.authorize_capture):
        yield query("adc." + fn.__name__, fn, lambda host: dict(enrolled_lookup=host.read_policy.enrolled_lookup))
    yield query("adc.validate_capture", adc.validate_capture,
                lambda host: dict(validate_inventory_item=host.read_policy.validate_inventory_item))
    for fn in (adc.run, adc.run_state_list, adc.run_capture):
        yield query("adc." + fn.__name__, fn, lambda _: dict(verify_identity=config_fortiadc.verify_identity))


def helper(os):
    is_adc = os == "fortiadc"
    yield from _queries(fortiadc.QUERIES if is_adc else fortinet.QUERIES)
    yield from (_adc() if is_adc else _os())
    recipes = diagnostics.Diagnostics
    methods = (recipes.adc_validate, recipes.adc_run) if is_adc else (recipes.validate, recipes.authorize, recipes.run)
    for method in methods:
        yield api.Capability(Role.HELPER, Kind.QUERY, "diagnostics." + method.__name__,
                             handler=partial(_recipe, method))
    # The adapter exports its data and parser type. Keep plan and assemble as operations.
    overview = adc_overview if is_adc else os_overview
    for entry in _public("overview", overview):
        if entry.operation not in ("overview.plan", "overview.assemble"):
            yield entry
    yield _value(Role.HELPER, Kind.QUERY, "overview.max_details", MAX_DETAILS)
    # The Fortinet family of `netops_core.read.tables` (its hooks answer for both Fortinet profiles), the services
    # its hooks read, and the sequence rendering of `netops_core.read.policy` with the reviewed Fortinet shapes.
    yield _value(Role.HELPER, Kind.PARSER, "tables.family", fortigate_tables)
    yield api.Capability(Role.HELPER, Kind.PARSER, "tables.services", handler=_table_services)
    yield _call(Role.HELPER, Kind.PARSER, "policy.render_read_sequence", policy.render_read_sequence, lambda _: dict(
        fortiadc_summary=commands.FORTIADC_INTERFACE_SUMMARY, require_sequence=commands.require_fortinet_sequence))
    yield _value(Role.HELPER, Kind.QUERY, "connection_spacing", CONNECTION_SPACING_SECONDS[platforms.MANIFEST[os].helper])
    # The configuration history: every function takes the role's `Services` (config_history.Services).
    yield _value(Role.HELPER, Kind.QUERY, "config_history.Services", config_history.Services)
    for fn in (config_history.approve_baseline, config_history.read_saved_bytes, config_history.load_baseline,
               config_history.history_directory, config_history.history_shape, config_history.retain_history,
               config_history.publish_history, config_history.verify_history_file,
               config_history.read_history_snapshot, config_history.saved_snapshot_names,
               config_history.saved_snapshot_text, config_history.recent_backups,
               config_history.comparison_snapshot, config_history.decrypt_archive, config_history.check_policy,
               config_history.read_projection, config_history.seal_archive):
        yield _local("config_history." + fn.__name__, fn, "svc")
    for name in ("ADC_ARCHIVE_MAGIC", "ADC_ARCHIVE_OVERHEAD", "ADC_KEY_FILE"):
        yield _value(Role.HELPER, Kind.QUERY, "config_history." + name, getattr(config_history, name))
    for fn in (config_history.fortiadc_history_enabled, config_history.fortiadc_archive_key):
        yield _call(Role.HELPER, Kind.QUERY, "config_history." + fn.__name__, fn)
    yield _local("diagnostic_reads.fortios_diagnostics", diagnostic_reads.fortios_diagnostics)
    # The shell and the per-call bindings that the role builds for it (the role never imports the plugin).
    yield _value(Role.HELPER, Kind.QUERY, "diagnostic_reads.shell", diagnostic_reads._FortiosDiagnosticShell)
    yield _value(Role.HELPER, Kind.QUERY, "diagnostic_reads.ShellServices", diagnostic_reads.ShellServices)
    yield _value(Role.HELPER, Kind.QUERY, "diagnostic_reads.DiagnosticServices", diagnostic_reads.DiagnosticServices)
    yield _value(Role.HELPER, Kind.PARSER, "proxy.family", SimpleNamespace(
        proxy_tools=proxy_tools, slots=slots, costs=costs, tool_options=tool_options, proxy_plan=proxy_plan,
        diagnostics=_diagnostics, checked_token=wifi_rest.checked_token, checked_pin=wifi_rest.checked_pin,
        vpn_detail_steps=triage_vpn.DETAIL_STEPS,
        os_read_command=config_fortios.read_command, adc_read_command=config_fortiadc.read_command))
    yield _local("proxy_plan.planned_target", proxy_plan.planned_target)
    yield _call(Role.HELPER, Kind.QUERY, "config_read", config_read.config_read, _configuration)
    yield _value(Role.HELPER, Kind.PARSER, "ssh_page.queries", SimpleNamespace(
        extenders=ssh_page.EXTENDERS, monitor=fortios_monitoring.QUERIES,
        interfaces=adc.INTERFACE_EXEC_QUERIES, interface_list=fortigate_tables.INTERFACE_LIST_QUERY))
    # The rules of the Fortinet configuration read that the role calls itself (profile check, baseline and comparison platforms).
    for fn in (config_read.check_profile, config_read.baseline_platform, config_read.visibility_mismatch):
        yield _call(Role.HELPER, Kind.PARSER, "config_read." + fn.__name__, fn)
    yield _value(Role.HELPER, Kind.QUERY, "config_read.DIFF_PLATFORMS", config_read.DIFF_PLATFORMS)
    yield _call(Role.HELPER, Kind.PARSER, "ssh_page.page", ssh_page.page, lambda host: dict(sanitize=host.sanitize))
    yield _value(Role.HELPER, Kind.QUERY, _operation_name(reads.FortinetReader), reads.FortinetReader)
    yield _value(Role.HELPER, Kind.QUERY, "exec.PlannedCommands", reads.PlannedCommands)
    yield _value(Role.HELPER, Kind.PARSER, "scope.observations", SimpleNamespace(
        key=scope.observed_key, ids=scope.observed_ids, remember=scope.remember_ids, pattern=scope.OBSERVED_ID))
    for fn in (scope.confirm_identity, scope.require_output_standard, scope.uses_prompt_read,
               scope.session_scope, scope.context_read, scope.vdom_context_read, scope.global_context_read,
               scope.sequence_read, scope.verified_read, scope.verified_sequence,
               scope.verified_fortiadc_interface_summary, fortios.transport_failure,
               config_compare.line_diff, costs.rate_cost,
               reads.fortinet_operation, reads.fortinet_exec, reads.exec_read, reads.prompt_read,
               policy.validate_command, slots.canonical_fortios_interface,
               ssh_page.capture_flags, ssh_page.labels, ssh_page.payload, ssh_page.refusal, tool_options.validate):
        yield _call(Role.HELPER, Kind.PARSER, _operation_name(fn), fn)
    if not is_adc:
        # Pure declarations used while the role builds its catalogue and table registries.
        yield _value(Role.HELPER, Kind.QUERY, "read.catalogue", SimpleNamespace(
            fortinet=fortinet.QUERIES, fortiadc=fortiadc.QUERIES,
            adc_log_recipes=adc.RECIPES, adc_state_recipes=adc.STATE_RECIPES, packet_capture=adc.PACKET_CAPTURE,
            # FortiADC rules the role calls itself; internal to the role, never operations of the registry.
            adc_interface_exec_refusal=adc.interface_exec_refusal, adc_firmware_support=config_fortiadc.firmware_support,
            adc_full_capture_complete=config_fortiadc.full_capture_complete,
            well_formed=diagnostics.well_formed, monitor=wifi_rest.MONITOR, ap_overview=wifi_rest.ap_overview,
            real_radio=wifi_rest.real_radio, radio_band=wifi_rest.radio_band, width_mhz=wifi_rest.width_mhz,
            wireless_paths=wifi_rest.PATHS, wireless_log=wifi_rest.WIRELESS_LOG, log_mac=wifi_rest._log_mac,
            validate_command=partial(policy.validate_command, fortinet_commands=commands.FORTINET_COMMANDS,
                                     fortiadc_commands=commands.FORTIADC_COMMANDS, top_prefix=commands.FORTINET_TOP_PREFIX,
                                     top_snapshot=commands.FORTINET_TOP_SNAPSHOT),
            validate_query_sequence=partial(policy.validate_query_sequence,
                                            fortiadc_summary=commands.FORTIADC_INTERFACE_SUMMARY,
                                            fortinet_sequences=commands.FORTINET_SEQUENCES),
            validate_slot=policy.validate_slot, validate_recipes=policy.validate_recipes,
            validate_fortiadc_only=policy.validate_fortiadc_only, render_bgp_prefix=policy.render_bgp_prefix,
            platforms=policy.FORTINET_PLATFORMS,
            interfaces=slots.INTERFACE_CANONICALIZERS, extender_serial=slots.SLOT_KIND_PATTERNS["fortios_extender_serial"],
            safe_adc_object=policy.SAFE_FORTIADC_OBJECT, family=fortigate_tables,
            register=partial(fortigate_tables.register, fortios_ipv6=fortios_ipv6),
            managed_tables=switch_managed.TABLES, link=fortilink_tables,
        ))
        yield from _public("table.gate", fortigate_tables,
                           request=(Kind.PARSER, _slots),
                           vdom_configuration_view=(Kind.PARSER, lambda _: dict(fortios_vdom=fortios_vdom)),
                           read_mac=(Kind.QUERY, _ports))
        yield from _public("table.link", fortilink_tables,
                           spanning_tree=(Kind.PARSER, _tables), transceivers=(Kind.PARSER, _tables),
                           finalized=(Kind.PARSER, lambda _: dict(fortios_vdom=fortios_vdom)),
                           lag_rows=(Kind.PARSER, lambda _: dict(switch_mclag=switch_mclag)),
                           read_lag=(Kind.QUERY, None), unavailable_vlan=(Kind.PARSER, _tables))
        yield from _public("read.commands", commands, require_fortinet_sequence=(Kind.PARSER, None))
        yield from _public("table.ports", fortiswitch_ports)
        yield from _public("table.managed", switch_managed)
        yield _value(Role.HELPER, Kind.PARSER, "table.ports._entries", fortiswitch_ports._entries)
        yield _call(Role.HELPER, Kind.PARSER, "table.port_config", fortiswitch_ports.port_config,
                    lambda host: dict(port_vlan=host.port_vlan))
        yield _call(Role.HELPER, Kind.PARSER, "table.supported", switch_managed.supported_tables, _tables)
