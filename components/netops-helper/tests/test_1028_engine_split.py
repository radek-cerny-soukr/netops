"""The Helper engine is split by family and by purpose; engine.py stays the one entry with every name it had."""

import ast
import dis
import importlib
from pathlib import Path
import types

import pytest

from netops_helper import engine

SOURCE = Path(engine.__file__).parent
PARTS = ("engine_config", "engine_locate", "engine_overview", "engine_page", "engine_probes", "engine_tables",
         "engine_triage", "family_cisco_engine", "family_eos_engine", "family_junos_engine")

# The names of the engine: those from before the split without the ones that only tests took (they are in the plugins).
NAMES = frozenset("""
    _adc _cached_capture _certificate_services _exec _ft_transport _live _operation
    _reads _require_sequence _rest_budget _rest_get _rest_reservation _slb _snapshot_services _steps _table_parser
    _transport_fields _vdom _wifi _xt_services _xt_steps _xt_transport configuration import_module inventory
    target_lock tool_visibility wifi_common wifi_relevance
    Any AuditPostOperationError AuditPreflightError AuthenticationContextError BGP_NEIGHBOR_QUERIES
    CONFIG_PLATFORM_NOT_SUPPORTED ConfigurationRefusal ConfigurationTransportFailed ContextVar DHCP_BINDINGS_QUERY
    DeviceCredential EOS_LOG_WINDOW_QUERIES EgressScopeError ExitStack FILTER_BINDING_QUERY FORTIOS_LEASES_QUERY
    FtpsPinError IDENTITY_UNVERIFIABLE INVALID_AUDIT_VALUE IOS_MANAGEMENT_QUERIES IOS_QOS_NAT_VPN_QUERIES
    IOS_SECURITY_QUERIES IOS_XE_PORT_QUERIES IOS_XE_PROBE_QUERIES Iterable JUNOS_CONFIG_COMMANDS JUNOS_CONFIG_READS
    JUNOS_PLATFORM_QUERIES JUNOS_PROFILES JUNOS_SECURITY_QUERIES LEGACY_SSH_PROFILES LOG_HISTORY_COMMAND
    LOG_HISTORY_QUERY LegacySshProfileRequired NXOS_FORWARDING_QUERIES NXOS_LOG_HISTORY NXOS_MANAGEMENT_QUERIES
    NXOS_OPERATIONAL_QUERIES NXOS_OVERLAY_QUERIES NXOS_QOS_HARDWARE_QUERIES PLAIN_FTP_WARNING PaginationRefused Path
    PlannedCostExceeded PolicyScopeError PurePosixPath READ_QUERIES ROUTE_DATABASE_QUERIES RedactionChanged
    RedactionUnverified RedactionVersionChanged SCHEMA_PAGE_CUT_TRIES SENSORS_QUERY SimpleNamespace
    SnapshotIncomparable TESTED_JUNOS_PLATFORM TLS_CERT_DIR TLS_PINS_PATH TRACEROUTE_MAX_HOPS TargetAuth
    XE_LOG_HISTORY XE_SECURITY_QUERIES _CISCO_AUTOCOMMAND_REFUSAL _CLI_REFUSALS _CONFIG_REDACTION_CHANGED
    _CONFIG_SCOPE_MISMATCH _CONNECTION_LANES _CONNECTION_LANES_LOCK _CONNECTION_SPACING_SECONDS _CONTINUATIONS
    _ConfigurationBindings _ConnectionLane _EMPTY_READ_STDERR_ERROR _EXOS_BLANK_STATUS_250_QUERIES _EXOS_LOG_QUERIES
    _EXOS_TRACEROUTE_QUERIES _FORTINET_READER _FORTINET_VALUES _FTPBudget _FTP_CONTROL_MAX_BYTES
    _FTP_LIST_MAX_BYTES _FTP_LIST_MAX_NAMES _FortiosDiagnosticShell _HOSTNAME_SUPPLEMENTS _HOST_KEY_CACHE_LOCK
    _HOST_KEY_CACHE_MAX_ENTRIES _HOST_KEY_CACHE_TTL_SECONDS _HOST_KEY_LINE_CACHE _HOST_KEY_PROBE_TIMEOUT_SECONDS
    _HOST_KEY_SCAN_TIMEOUT_SECONDS _IDENTITY_COMMAND _IDENTITY_PLATFORMS _IDENTITY_PROBE _IOSV_SSH_LICENSE
    _IOS_EXEC_PROMPT _IOS_LOGIN_PROMPT_QUIET_SECONDS _IOS_PROBES _IOS_SECURITY_QUERIES _IOS_XE_INVALID_PROBE
    _IOS_XE_PING_SENT _IOS_XE_PING_TOTAL _IOS_XE_TRACE_HOP _JUNOS_EDIT_FOOTER _JUNOS_LAST_PAGER_MARK
    _JUNOS_LOGIN_PROMPT _JUNOS_REFUSAL _JUNOS_TRACEROUTE_BANNER _JUNOS_TRACEROUTE_FULL_HOP _JUNOS_TRACEROUTE_HOP
    _JUNOS_TRACEROUTE_PROBE _JUNOS_TRACEROUTE_TIMEOUT_SECONDS _JUNOS_TRACE_ADDRESS _JUNOS_TRACE_RTT _LANE_WAIT_SECONDS
    _LINE_END_PLATFORMS _LOCATE_BUDGET _MARKER_DIFF_PLATFORMS _NXOS_LINK_READS _NXOS_PROBES _NxosTraceTimeout
    _OPENSSH_KNOWN_HOST_ADDED _OPENSSH_STDERR_NOTICES _OTHER_DIFF_PLATFORMS _OVERVIEW_BUDGET _OVERVIEW_ENDPOINT
    _PAGINATION_CODES _PLANNED_COMMANDS _PLANNED_EXOS_EXEC _PLANNED_SOURCES _PLATFORM_PREAMBLE _ProductIdentityError
    _READ_SCOPE _ROLE_TABLE_FAMILY _RUCKUS _ReadRefusal _RuckusServices _SCHEMA_REDACTION_UNVERIFIED
    _SCHEMA_SNAPSHOT_EXPIRED _SCHEMA_SNAPSHOT_UNNAMED _SSH_CACHE_LOCK _SSH_CACHE_MAX_ENTRIES _SSH_CACHE_SECRET_KEY
    _SSH_CACHE_TTL_SECONDS _SSH_CAPTURE_MAX_BYTES _SSH_LOGIN_TIMEOUT_SECONDS _SSH_PAGE_CACHE _SSH_READ_CALL_SECONDS
    _SSH_READ_DEADLINE _SSH_READ_TIMEOUT_SECONDS _SSH_SNAPSHOT_EXPIRED _SSH_SNAPSHOT_UNNAMED _SSH_TRANSPORTS
    _TRANSPORT_ADVICE _TRANSPORT_ERROR_CODES _TRANSPORT_EXCEPTIONS _TRANSPORT_EXEC _TRANSPORT_PTY _TRIAGE_READ_ATTEMPT
    _TRIAGE_SCOPE _TRIAGE_VANTAGE _UNANSWERED_CAUSES _WTP_SEEN _WTP_SEEN_LOCK __getattr__ _active_read_budget
    _adapter_platform _adc_certificate_inventory _adc_step_permitted _audit_after _audit_device_call _audit_fields
    _audit_rules _bind_read_context _bounded_ftp_names _bounded_int _bounded_timeout _c9800_triage_read
    _cache_host_key_line _cached_host_key_line _certificate_details _charge_command _chassis_page _check_identity
    _check_planned_source _cisco_runbook _classified _cli_refused _client_verdict _config_firmware_fields _config_read
    _connection_lock _context_read _context_shell _continuation_rules _control_refused _diagnostic_reason
    _diagnostic_services _diagnostic_transport_failure _diff_platform _diff_platforms _drop_cached_ssh_output
    _eos_health_routing_payload _eos_management_payload _erase_backspaces _exec_command _exec_failure _exec_read
    _execute_planned_read _exos_capture _exos_config_read _exos_dirty _exos_identity _exos_live_diff
    _exos_log_evidence _exos_warning_model _fabric_engine_capture _fabric_engine_ssh_read _fabric_engine_table
    _filtered_view _firmware_fields _flow_session_text _forget_host_key_line _fortiadc_diagnose_advice
    _fortiadc_diagnose_refused _fortigate_interface_samples _fortinet_configuration _fortinet_exec _fortinet_operation
    _fortios_probe_target _fortiswitch_configuration_output _ft_call _ft_page_parsers _ftps_context
    _global_context_read _identity_refused _install_ftp_control_budget _install_ftp_passive_guard
    _install_ftps_data_pin _ios_capture _ios_capture_consumer _ios_config_read _ios_family_adapter
    _ios_family_redactor _ios_identity _ios_ports_read _ios_probe_prompt _ios_probe_result _ios_routing_read
    _ios_security_firmware _ios_xe_ping _ios_xe_port_firmware _ios_xe_probe_result _ios_xe_trace _is_junos_traceroute
    _junos_candidate_compare _junos_count_matches _junos_counter_count_matches _junos_live_diff _junos_platform_output
    _junos_traceroute_rows_complete _junos_traceroute_summary _junos_triage _label_preserving_ssh_read _lane_directory
    _lane_for _lane_wait _legacy_ssh_required _load_cached_ssh_output _load_cached_ssh_record _load_continuation
    _locate_endpoint_correlate _locate_endpoint_run _locate_firmware _lookup_host _mark_read_attempt _marked_cause
    _membership_commands _missing_continuation _name_tuple _named_snapshot _normalized_identity _now _nxos_firmware
    _nxos_ports_read _nxos_probe_complete _observed_wtp_ids _optics_payload _optional_command _overview_audit_skipped
    _overview_getaddrinfo _overview_identity _overview_read_timeout _overview_redact _overview_rest_document
    _overview_ssh _overview_transport _paced_connection _page_text _pagination_refused _pin_match _planned_ft
    _probe_recorded _process_connection_lane _prompt_read _pty_body _pty_read _raise_transport _read_endpoint
    _read_failure _read_inventory _read_planned_ssh _read_timeout _reader_services _record_planned_scope
    _redact_output _redact_ruckus_read _redact_schema_report _redaction_secret_forms _refused_host_key_algorithms
    _remember_wtp_ids _require_pinned_peer _resolve_target_ipv4 _ruckus_parse _ruckus_ssh _run_triage _safe_error
    _safe_remote_path _schema_cache_key _schema_capture_text _schema_continuation_key _schema_page _scope_capture
    _scoped_triage _sequence_read _session_scope _sftp_entry _shell_services _sleep _ssh_cache_key
    _ssh_cache_secret_fingerprint _ssh_read _ssh_read_page _ssh_read_state _startup_live_diff _store_cached_ssh_output
    _switch_table _switch_table_data _table_claim _table_join_early _table_join_late _table_narrow _table_preflight
    _transport_cause _transport_error_code _transport_failure _transport_result _transport_status _triage_failure
    _triage_now _triage_plan _triage_port_eos _triage_read _triage_services _triage_vantage _validate_pagination
    _vdom_admin_refused_commands _vdom_context_read _vdom_refused_table _vdom_scoped_table _vdom_tables
    _vdom_unverified_operational_commands _verified_fortiadc_interface_summary _verified_read _verified_sequence
    _wifi_clients_result _wifi_payload _wifi_rest_result _wifi_services _wifi_station_sample admit_snapshot
    annotations api asyncio audit_fields_core bgp_neighbors_summarize cache check_intent config_backup config_diff
    config_read contextmanager core_hostkey core_legacy_ssh core_platforms core_prompt core_session core_sftp
    core_sources core_ssh core_tested core_transport crash_log_summarize datetime derived_visibility
    dhcp_bindings_summarize diff_profile digest_text dns_probe eos_management_status eos_relay_counters fcntl
    firewall_policy_hits firmware_warnings fortios_diagnostics fortios_leases_summarize fortios_wifi_get
    fortiswitch_overview ftp_list ftplib hardware_sensors_summarize hashlib health_rules hmac host_key_line icmp_probe
    ipaddress is_log_query json junos_poe junos_redundancy locate_endpoint login_pseudonyms mlag_eos_payload
    network_overview normalization normalize_platform normalized_query nxos_management_output optics_payload os pages
    partial ping planned_reads plugin_host progress raise_transport re read_configuration read_filtered_view
    read_from_device read_planned_step record redact redact_access_session_redirect redact_cisco_sa_keys
    redact_device_log redact_ios_management redact_log_secrets redact_nxos_snmp_communities replace
    route_database_summarize schema_read schema_report secret_forms secrets sftp_stat snmp_get
    snmp_walk socket ssh_read ssh_read_capture ssl stat strip_terminal_controls subprocess switch_read sys tcp_probe
    tempfile threading time timedelta timezone tls_probe transport_lanes transport_probe transport_read triage_flow
    triage_flow_read triage_health triage_health_read triage_nxos_path triage_port triage_routing triage_slb
    triage_vpn triage_vpn_read triage_wifi triage_wifi_read unique_object uses_scoped_ssh_redaction vpc_compare
    vpc_summarize wifi_aps_live wifi_clients wifi_parse wifi_rogue wraps
""".split())

# Names that tests replace in the engine and that a part defines or could import itself. A part has to read them
# through the engine at each use; its own copy would ignore the replacement.
REPLACED = frozenset("""
    PolicyScopeError READ_QUERIES TLS_CERT_DIR TLS_PINS_PATH _FortiosDiagnosticShell _MARKER_DIFF_PLATFORMS
    _active_read_budget _certificate_details _check_planned_source _flow_session_text _fortinet_configuration
    _fortinet_operation _ftps_context _global_context_read _ios_probe_prompt _locate_endpoint_run _overview_redact
    _overview_ssh _prompt_read _record_planned_scope _run_triage _sequence_read _session_scope _ssh_read
    _switch_table_data _triage_now _validate_pagination _vdom_context_read _vdom_refused_table _vdom_scoped_table
    _verified_fortiadc_interface_summary _wifi_clients_result _wifi_station_sample config_backup config_read datetime
    digest_text fortios_wifi_get normalize_platform normalized_query ping read_planned_step record ssh_read time
    triage_flow_read triage_health_read triage_port triage_vpn triage_vpn_read triage_wifi_read
""".split())


def _part(part):
    packages = {"family_cisco_engine": "netops_core.plugins.cs.read",
                "family_eos_engine": "netops_core.plugins.ar.read",
                "family_junos_engine": "netops_core.plugins.ju.read"}
    return importlib.import_module(packages.get(part, "netops_helper") + "." + part)


def _tree(part):
    return ast.parse(Path(_part(part).__file__).read_text(encoding="utf-8"))


def _code(code):
    yield code
    for constant in code.co_consts:
        if isinstance(constant, types.CodeType):
            yield from _code(constant)


# Values of the plugins that the engine reads at each use: importing the engine loads no plugin.
LAZY = frozenset("""
    BGP_NEIGHBOR_QUERIES DHCP_BINDINGS_QUERY FORTIOS_LEASES_QUERY ROUTE_DATABASE_QUERIES SENSORS_QUERY
    _EXOS_BLANK_STATUS_250_QUERIES _EXOS_LOG_QUERIES _EXOS_TRACEROUTE_QUERIES
""".split())


def test_the_engine_keeps_exactly_its_names():
    present = {name for name in vars(engine) if not name.startswith("__") or name == "__getattr__"}
    assert LAZY <= NAMES and present - LAZY == NAMES - LAZY
    assert [name for name in sorted(LAZY) if not hasattr(engine, name)] == []


@pytest.mark.parametrize("part", PARTS)
def test_a_part_owns_its_functions_and_the_engine_only_hands_them_out(part):
    module = _part(part)
    own = {node.name for node in _tree(part).body
           if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef))}
    if part == "engine_page":  # its steps are no names of the engine: engine_page.py calls them itself
        own = {name for name in own
               if name in NAMES or not (name.startswith("_page_") or name == "_family_step")}
    if part == "engine_tables":
        # The private step dispatcher was a lambda before it needed to bind services.
        own.remove("_table_step")
        assert not hasattr(engine, "_table_step")
    if part == "family_cisco_engine":
        # The plugin resolves its own lazy constants. The engine has a separate resolver.
        own.remove("__getattr__")
        assert engine.__getattr__ is not module.__getattr__
    assert own and own <= NAMES
    for name in sorted(own):
        exported = getattr(engine, name)
        if part == "family_cisco_engine":
            # The host binds services with functools.wraps at the engine boundary.
            exported = getattr(exported, "__wrapped__", exported)
        assert exported is getattr(module, name), name
    kept = {node.name for node in _tree("engine").body
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef))}
    assert own & kept == set()


@pytest.mark.parametrize("part", PARTS)
def test_a_part_reads_replaceable_names_through_the_engine(part):
    path = Path(_part(part).__file__)
    direct = {instruction.argval for code in _code(compile(path.read_text(encoding="utf-8"), str(path), "exec"))
              for instruction in dis.get_instructions(code) if instruction.opname == "LOAD_GLOBAL"}
    assert direct & REPLACED == set()


def _users(root, *, loaded=False):
    """The files under `root` that import a part. `loaded` also counts a part named for the layer loader."""
    users = set()
    for path in root.rglob("*.py"):
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            named = set()
            if isinstance(node, (ast.Import, ast.ImportFrom)):
                named = {alias.name.rpartition(".")[2] for alias in node.names}
                if isinstance(node, ast.ImportFrom):
                    named.add((node.module or "").rpartition(".")[2])
            elif loaded and isinstance(node, ast.Constant) and isinstance(node.value, str):
                named = {node.value.removeprefix("read.")}
            if named & set(PARTS):
                users.add(path.relative_to(root).as_posix())
    return users


def test_only_the_engine_imports_the_parts():
    assert _users(SOURCE) == {"engine.py"}
    # In the Cisco layer the part is shared by its configuration and page steps and by the names of the engine.
    layer = Path(_part("family_cisco_engine").__file__).parent
    assert _users(layer, loaded=True) == {"family_cisco_config.py", "family_cisco_page.py", "hcfg.py", "hpage.py"}


def test_a_replaced_engine_name_reaches_the_parts(monkeypatch):
    replacement = object()
    monkeypatch.setattr(engine, "_read_timeout", replacement)
    monkeypatch.setattr(engine, "triage_wifi_read", replacement)
    assert engine._RUCKUS.read_timeout is replacement
    assert engine._RUCKUS.triage_wifi_read is replacement
