"""The Fortinet moves into the plugin P/ft that the Core import gate (check_gates.py) checks and reports.

SYMBOLS: (original, target, plan point, parts, symbols) of the moves of single definitions out of a shared module. The
original may first be divided into parts of the same role; a symbol then waits in one of them. A row without symbols
names a target that receives only branches of functions. A row is pending while a symbol is not in the target yet
(without symbols: while the target is empty).
"""

CORE = "components/netops-core/src/netops_core/"
HELPER = "components/netops-helper/src/netops_helper/"
AUDITOR = "components/netops-auditor/src/netops_auditor/"
ADMIN = "components/netops-admin/src/netops_admin/"

# Shared engine steps that can supply a moved definition.
ENGINE_PARTS = (
    CORE + "plugins/ft/read/session_steps.py",
    CORE + "plugins/ft/read/engine_steps.py",
)

MOVES = ()
SPLITS = ()
SYMBOLS = (
    (ADMIN + "execute.py", CORE + "plugins/ft/adapter/apply_fortinet.py", "1-a-apply",
     (), ()),
    (ADMIN + "execute.py", CORE + "plugins/ft/adapter/change_fortinet.py", "1-a-execute",
     (), ()),
    (ADMIN + "execute.py", CORE + "plugins/ft/adapter/clear_fortinet.py", "1-a-clear",
     (), ()),
    (ADMIN + "cli.py", CORE + "plugins/ft/adapter/cli_fortinet.py", "1-a-cli-mcp",
     (), ()),
    (ADMIN + "access.py", CORE + "plugins/ft/adapter/device_access_fortinet.py", "1-a-pristup-1",
     (), (
         "FORTIADC_AUDIT_UNREADABLE", "FORTIADC_AUDIT_BYTES", "fortiadc_audit_rejected", "fortios_version_record",
         "DeviceAccess._public_fortios", "DeviceAccess._is_fortinet", "DeviceAccess._fortinet",
         "DeviceAccess.fortios_login_times", "DeviceAccess.fortios_rescue", "DeviceAccess.fortios_managed_path",
         "DeviceAccess._fortios_path", "DeviceAccess.space_fortios_login", "DeviceAccess.fresh_fortios_query",
         "DeviceAccess.renew_lost_session", "DeviceAccess.write_session_lost", "DeviceAccess.fortiadc_session_logins",
         "DeviceAccess.fortiadc_audit_read", "DeviceAccess.snapshot_for_audit", "DeviceAccess._fortios_snapshot",
         "DeviceAccess._fortios_context", "DeviceAccess._scoped_show", "DeviceAccess._require_vdom",
         "DeviceAccess._vdom_snapshot", "DeviceAccess._profile_read", "DeviceAccess._fortinet_read",
         "DeviceAccess._verify_fortinet_hostname", "DeviceAccess._writer", "DeviceAccess.fortios_maintenance_command",
         "DeviceAccess._fortinet_apply", "DeviceAccess.fortiadc_confirm_action",
         "DeviceAccess.fortiadc_ha_query", "DeviceAccess.fortiadc_reboot_return", "DeviceAccess._abort_block",
         "DeviceAccess.generate_api_key", "SchemaAccess",
     )),
    (ADMIN + "execute.py", CORE + "plugins/ft/adapter/dispatch_fortinet.py", "1-a-adaptery",
     (
         ADMIN + "execute_values.py", ADMIN + "execute_journal.py",
     ), (
         "FORTIOS_SYSLOG", "_token_revocation", "AUDIT_CLEAR",
     )),
    (ADMIN + "execute.py", CORE + "plugins/ft/adapter/prepare_fortinet.py", "1-a-prepared-1",
     (), ()),
    (ADMIN + "enrollment.py", CORE + "plugins/ft/adapter/readiness_fortinet.py", "1-a-pripravenost",
     (), (
         "verify_oneshot", "fortiadc_probe",
     )),
    (ADMIN + "readiness.py", CORE + "plugins/ft/adapter/readiness_fortinet.py", "1-a-pripravenost",
     (), (
         "_fortiadc_baseline",
     )),
    (ADMIN + "execute.py", CORE + "plugins/ft/adapter/recover_fortinet.py", "1-a-recover",
     (
         ADMIN + "execute_recover.py",
     ), (
         "_recover_adc_compensation",
     )),
    (ADMIN + "execute.py", CORE + "plugins/ft/adapter/return_fortinet.py", "1-a-navrat",
     (), ()),
    (ADMIN + "execute.py", CORE + "plugins/ft/adapter/undo_fortinet.py", "1-a-undo",
     (), ()),
    (AUDITOR + "cli.py", CORE + "plugins/ft/audit/cli_role.py", "1-u-cli",
     (), (
         "_fortiswitch_offline",
     )),
    (AUDITOR + "collect.py", CORE + "plugins/ft/audit/collect_role.py", "1-u-sber",
     (), (
         "fortiadc_failure",
     )),
    (AUDITOR + "disclosure.py", CORE + "plugins/ft/audit/disclosure_role.py", "1-u-zverejneni",
     (), (
         "SCHEMA_REFERENCE", "DANGLING_REFERENCE", "RULE_CLASSES", "FORTI_FIELDS", "_FORTIOS_MODEL", "FORTI_TABLES",
         "FORTI_FIRMWARE", "_forti_field", "_forti_line", "_forti_value", "_key_parts", "_reference_key",
     )),
    (AUDITOR + "inventory.py", CORE + "plugins/ft/audit/inventory_role.py", "1-u-zverejneni",
     (), (
         "FORTILINK_FIELDS", "FORTISWITCH", "FORTISWITCH_SERIAL", "INHERITED_FIELDS", "FortiLink", "_shape",
         "_checked_fortilink", "_controller", "_switches",
     )),
    (CORE + "failed_login.py", CORE + "plugins/ft/disclosure/failed_login_fortios.py", "1-k-prihlaseni",
     (), (
         "_fortios_failed", "_FORTIOS", "_FORTIOS_EDIT", "_fortios_accounts",
     )),
    (HELPER + "configuration.py", CORE + "plugins/ft/disclosure/stream_redactor.py", "1-h-redaktor",
     (), (
         "_FORTIADC_REFUSAL", "_HEADER", "FullConfigPolicy", "_snmp_credential", "_HTTP_TOKEN", "_HTTP_HEADER",
         "_HTTP_AUTH_SCHEME", "_HTTP_CREDENTIAL_HEADERS", "_HEADER_NAME_FIELDS", "_HEADER_VALUE_FIELDS",
         "_credential_header", "_quote_open", "_closing_quote", "credential_headers", "header_value_continues",
         "mask_credential_headers", "_VALUE_RULES", "_PEM_BLOCK", "_HASH_TOKEN", "_HEADER_LINE", "_URL_QUERY",
         "_CLI_LINE_END", "_CLI_WORD", "_cli_secret_positions", "_ENC_VALUE", "_PUBLISHED_MARKER",
         "_published_userinfo", "_SHELL_ARGUMENT", "_public_value", "_masked_value", "_mask_json_secrets",
         "_quoted_value", "StreamRedactor",
     )),
    (CORE + "session.py", CORE + "plugins/ft/identity/dialog.py", "1-k-dialog",
     (), (
         "FORTINET_LOGIN_SECONDS", "FORTINET_IDLE_SECONDS", "FORTINET_MAX_PAGES", "FORTINET_QUIET_SECONDS",
         "FORTINET_COMMAND_MAX_BYTES", "_PROMPT_WINDOW", "_LINE_OVERLAP", "_FORTINET_HOST", "_FORTINET_CONTEXT",
         "_FORTINET_NAVIGATION", "_FORTINET_LOGIN_CODES", "_PAGER_TAIL", "_PAGER_ERASE", "_PAGER_ERASE_PREFIX",
         "_FORTINET_REFUSAL", "FortinetResult", "_fortinet_prompt", "_FortinetOutput", "_fortinet_limits",
         "_FortinetSession", "fortinet_session",
     )),
    (CORE + "firmware_warnings.py", CORE + "plugins/ft/identity/firmware_fortinet.py", "1-k-firmware",
     (), (
         "observe_fortios_config", "observe_fortios_api",
     )),
    (ADMIN + "engine.py", CORE + "plugins/ft/plan/build_commands_fortinet.py", "1-a-stavba-3",
     (), ()),
    (ADMIN + "engine.py", CORE + "plugins/ft/plan/build_document_fortinet.py", "1-a-stavba-4",
     (), ()),
    (ADMIN + "engine.py", CORE + "plugins/ft/plan/build_input_fortinet.py", "1-a-stavba-1",
     (
         ADMIN + "engine_build.py",
     ), (
         "_fortios_plan_input", "_validate_fortios_undo",
     )),
    (ADMIN + "engine.py", CORE + "plugins/ft/plan/build_state_fortinet.py", "1-a-stavba-2",
     (), ()),
    (ADMIN + "engine.py", CORE + "plugins/ft/plan/operations_fortinet.py", "1-a-plan-operace",
     (
         ADMIN + "engine_operations.py",
     ), (
         "build_fortios_runtime_plan",
     )),
    (ADMIN + "config.py", CORE + "plugins/ft/plan/profile_rules_fortinet.py", "1-a-profily",
     (), (
         "_trusthost_fields", "_fortios_maintenance",
     )),
    (ADMIN + "request.py", CORE + "plugins/ft/plan/profile_rules_fortinet.py", "1-a-profily",
     (), (
         "group_members_text",
     )),
    (ADMIN + "engine.py", CORE + "plugins/ft/plan/state_fortinet.py", "1-a-plan-stav",
     (
         ADMIN + "engine_state.py", ADMIN + "engine_values.py",
     ), (
         "tracks_registered_fortios_uuid", "REST_SCOPE", "_fortios_change_secrets", "_fortios_target_secrets",
         "_fortios_rule_7",
     )),
    (ADMIN + "engine.py", CORE + "plugins/ft/plan/stored_fortinet.py", "1-a-plan-cteni",
     (
         ADMIN + "engine_read.py",
     ), (
         "_reject_foreign_fortinet_fields",
     )),
    (ADMIN + "engine.py", CORE + "plugins/ft/plan/verify_fortinet.py", "1-a-plan-overeni",
     (
         ADMIN + "engine_verify.py",
     ), (
         "_fortios_rest_scope",
     )),
    (HELPER + "configuration.py", CORE + "plugins/ft/read/config_rules_fortinet.py", "1-h-konfigurace",
     (), ()),
    (HELPER + "switch_dhcp.py", CORE + "plugins/ft/read/dhcp_fortinet.py", "1-h-tabulky-dalsi",
     (), (
         "DHCP_BINDINGS_QUERY", "_SECTION", "_HEADER", "_LEGEND", "_TIME", "_ROW", "summarize", "_binding",
         "FORTIOS_LEASES_QUERY", "_LEASE_COLUMNS", "_LEASE_WIDTH", "_LEASE_EXPIRY", "fortios_leases", "_lease",
     )),
    (HELPER + "inventory.py", CORE + "plugins/ft/read/enrolment_fortinet.py", "1-h-evidence",
     (), (
         "_checked_rest", "_REST_ALTERNATIVE", "section_warnings",
     )),
    (HELPER + "triage_flow.py", CORE + "plugins/ft/read/flow_parsers.py", "1-h-smerovani-wifi",
     (), (
         "STEPS", "PLANNED_READS", "VERDICTS", "SESSION_REPORTED", "NOT_SIMULATED", "INGRESS_ASSUMPTION",
         "SESSION_NOTE", "policy_lookup", "_ADDRESS", "_ORG_HOOK", "_SESSION_TOTAL", "_PROMPT_LINE", "HEAD_LINES",
         "HEAD_WIDTH", "_empty_list", "head", "sessions", "run",
     )),
    (HELPER + "route_ipv6.py", CORE + "plugins/ft/read/fortios_ipv6.py", "1-h-tabulky-dalsi",
     (), (
         "fortios_table",
     )),
    (HELPER + "triage_health.py", CORE + "plugins/ft/read/health_parsers.py", "1-h-zdravi",
     (), (
         "vdom_scope", "in_vdom", "vdom_fields", "multi_vdom", "ports_of_vdom", "identity", "firmware_support",
         "_CONSERVE", "_CONSERVE_OTHER", "conserve", "performance", "session_stats", "ha_status", "ha_checksum",
         "ntp_status", "_expiry", "autoupdate_versions", "physical_interfaces", "_metric", "sdwan_health", "PARSERS",
         "findings_for", "run", "SENSORS_QUERY", "_SENSOR_HEAD", "_SENSOR_LINE", "_SENSOR_READING", "_SENSOR_DETAIL",
         "hardware_sensors", "crash_log",
     )),
    (HELPER + "ip_interfaces.py", CORE + "plugins/ft/read/ip_interfaces_fortinet.py", "1-h-tabulky-dalsi",
     (), (
         "fortinet",
     )),
    (HELPER + "locate.py", CORE + "plugins/ft/read/locate.py", "1-h-locate",
     (), (
         "_enrollment", "_LEASE_HEADER", "_LEASE_EXPIRY", "_lease_rows",
     )),
    (HELPER + "overview/runner.py", CORE + "plugins/ft/read/overview_run_fortinet.py", "1-h-prehled",
     (), ()),
    (HELPER + "engine.py", CORE + "plugins/ft/read/page_fortinet.py", "1-h-ssh-ft-ru",
     (), ()),
    (HELPER + "query_catalog/model.py", CORE + "plugins/ft/read/query_catalog/fortinet.py", "1-h-policy",
     (), (
         "FORTIADC_INTERFACE",
     )),
    (HELPER + "triage_routing.py", CORE + "plugins/ft/read/routing_parsers.py", "1-h-smerovani-wifi",
     (), (
         "STEPS", "PLANNED_READS", "NOT_SIMULATED", "_INTERFACE_NAME", "_IPV4", "vdom_mode", "identity", "_VRF",
         "_route_entry", "route_lookup", "_covers", "_policy_route_tuple_criterion", "policy_routes", "_MAC",
         "arp_table", "run", "ROUTE_DATABASE_QUERIES", "BGP_NEIGHBOR_QUERIES", "_RIB_CODES", "_RIB_LEGEND_ITEM",
         "_RIB_HEAD", "_RIB_NEXT", "_RIB_REST", "_RIB_INACTIVE", "_rib_entry", "route_database", "_BGP_HEAD",
         "_BGP_FIELDS", "_BGP_KNOWN", "_BGP_CAPABILITY", "_BGP_FAMILY", "_BGP_ACCEPTED", "_BGP_ANNOUNCED",
         "_BGP_DETAIL_FIELDS", "_bgp_detail_complete", "bgp_neighbors",
     )),
    (HELPER + "sources.py", CORE + "plugins/ft/read/sources_fortinet.py", "1-h-prehled",
     (), (
         "needs_fortios_scope",
     )),
    (HELPER + "tables.py", CORE + "plugins/ft/read/tables_fortinet.py", "1-h-tabulky",
     (), (
         "fortinet", "_fortiadc_ipv6_neighbors",
     )),
    (HELPER + "clients/report.py", CORE + "plugins/ft/read/topology_fortinet.py", "1-h-prehled",
     (), ()),
    (HELPER + "engine.py", CORE + "plugins/ft/read/triage_slb_run.py", "1-h-ssh-ft-ru",
     ENGINE_PARTS, (
         "triage_slb",
     )),
    (HELPER + "triage_wifi.py", CORE + "plugins/ft/read/wifi_events.py", "1-h-smerovani-wifi",
     (), (
         "EVENT_LINES", "HISTORY_LIMIT", "MAX_RESULT_BYTES", "PLANNED_READS", "RSSI_UNAVAILABLE", "RSSI_DETAIL",
         "LOCATE_NOT_CORRELATED", "LOCATE_DETAIL", "WIFI_REASONS", "BUSY_PERCENT", "RETRY_PERCENT", "INTERFERING_APS",
         "STRONG_NEIGHBOR_DBM", "_ARP_ROW", "valid_ip", "identity", "arp_rows", "_source", "_event_order",
         "significant_history", "compact_event", "_REST_SUBCODES", "_REST_CODES", "_rest_failure_fields",
         "_rest_failure_detail", "run", "overview", "full_page",
     )),
    (HELPER + "engine.py", CORE + "plugins/ft/read/wifi_live.py", "1-h-ssh-ft-ru",
     ENGINE_PARTS, (
         "_wifi_station_sample", "wifi_clients", "wifi_aps_live",
     )),
    (HELPER + "wifi_parse.py", CORE + "plugins/ft/read/wifi_parsers.py", "1-h-smerovani-wifi",
     (), (
         "fortios_wtp_count", "fortios_station_signal", "_new_radio", "_radio_value", "parse_wtp_status",
         "parse_vap_status", "parse_scan", "_peaks", "parse_controller_status", "parse_controller_statistics",
         "parse_rf_analysis", "_event_time", "_field_int", "_event_fields", "_mac", "event_record", "parse_events",
         "filter_events_by_mac", "PARSERS", "summarize",
     )),
)
