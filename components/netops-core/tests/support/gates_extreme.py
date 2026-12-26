"""The Extreme moves into the plugin P/xt that the Core import gate (check_gates.py) checks and reports.

SYMBOLS: (original, target, plan point, parts, symbols) of the moves of single definitions out of a shared module. The
original may first be divided into parts of the same role; a symbol then waits in one of them. A row without symbols
names a target that receives only branches of functions. A row is pending while a symbol is not in the target yet
(without symbols: while the target is empty).
The finished moves of whole Extreme modules are XT_READ and XT_WRITE of check_gates.py.
"""

CORE = "components/netops-core/src/netops_core/"
HELPER = "components/netops-helper/src/netops_helper/"
AUDITOR = "components/netops-auditor/src/netops_auditor/"
ADMIN = "components/netops-admin/src/netops_admin/"

MOVES = ()
SPLITS = ()
SYMBOLS = (
    (ADMIN + "execute.py", CORE + "plugins/xt/adapter/apply_extreme.py", "1-a-apply",
     (), ()),
    (ADMIN + "execute.py", CORE + "plugins/xt/adapter/change_extreme.py", "1-a-execute",
     (), ()),
    (ADMIN + "execute.py", CORE + "plugins/xt/adapter/clear_extreme.py", "1-a-clear",
     (
         ADMIN + "execute_clear.py",
     ), (
         "_execute_exos_save",
     )),
    (ADMIN + "cli.py", CORE + "plugins/xt/adapter/cli_extreme.py", "1-a-cli-mcp",
     (), (
         "_management_exos", "_fabric_engine_files",
     )),
    (ADMIN + "access.py", CORE + "plugins/xt/adapter/device_access_extreme.py", "1-a-pristup-2",
     (), (
         "DeviceAccess.fabric_engine_shell", "DeviceAccess.fabric_engine_account_login",
         "DeviceAccess.fabric_engine_account_login_refused",
     )),
    (ADMIN + "execute.py", CORE + "plugins/xt/adapter/dispatch_extreme.py", "1-a-adaptery",
     (
         ADMIN + "execute_adapters.py",
     ), (
         "_exos_prompt_spec", "_exos_save_mode",
     )),
    (ADMIN + "execute.py", CORE + "plugins/xt/adapter/prepare_extreme.py", "1-a-prepared-1",
     (), ()),
    (ADMIN + "audit_gate.py", CORE + "plugins/xt/adapter/readiness_extreme.py", "1-a-pripravenost",
     (), (
         "fabric_engine_snapshot", "_fabric_engine_tree",
     )),
    (ADMIN + "enrollment.py", CORE + "plugins/xt/adapter/readiness_extreme.py", "1-a-pripravenost",
     (), (
         "fabric_engine_evidence", "_fabric_engine",
     )),
    (ADMIN + "readiness.py", CORE + "plugins/xt/adapter/readiness_extreme.py", "1-a-pripravenost",
     (), (
         "_fabric_engine_doctor",
     )),
    (ADMIN + "execute.py", CORE + "plugins/xt/adapter/recover_extreme.py", "1-a-recover",
     (), ()),
    (ADMIN + "execute.py", CORE + "plugins/xt/adapter/return_extreme.py", "1-a-navrat",
     (), ()),
    (CORE + "sftp.py", CORE + "plugins/xt/adapter/sftp_exos.py", "1-k-sftp",
     (), (
         "EXOS_CONFIG_FILE", "EXOS_CONFIG_MAX_BYTES", "EXOS_POLICY_NAME", "EXOS_POLICY_MAX_BYTES", "_exos_batch",
         "read_exos_configuration", "_exos_policy_file", "read_exos_policy", "_policy_buffer", "put_exos_policy",
         "rename_exos_policy", "remove_exos_policy",
     )),
    (CORE + "sftp.py", CORE + "plugins/xt/adapter/sftp_fabric_engine.py", "1-k-sftp",
     (), (
         "FABRIC_ENGINE_CONFIG_PATH", "read_fabric_engine_configuration",
     )),
    (ADMIN + "access.py", CORE + "plugins/xt/adapter/shell_fabric_engine.py", "1-a-pristup-2",
     (), (
         "_FABRIC_STARTUP", "_FABRIC_MODE_PROMPT", "_FABRIC_RESET_QUESTION",
     )),
    (ADMIN + "execute.py", CORE + "plugins/xt/adapter/transaction_fabric_engine.py", "1-a-fe-transakce",
     (
         ADMIN + "execute_fabric_engine.py",
     ), (
         "_fabric_engine_session", "_fabric_engine_status", "_fabric_engine_audit_after", "_fabric_engine_audit",
         "_fabric_engine_prepared", "_fabric_engine_start", "_fabric_engine_pair_start", "_fabric_engine_executor",
         "_fabric_engine_outcome", "_fabric_engine_run", "_require_fabric_engine_approval", "_fabric_engine_apply",
         "_fabric_engine_write_preflight", "_fabric_engine_undo_request", "_fabric_engine_undo_attempt",
         "_fabric_engine_recovery_pending", "_recover_fabric_engine",
     )),
    (ADMIN + "execute.py", CORE + "plugins/xt/adapter/transaction_ops_fabric_engine.py", "1-a-fe-transakce",
     (
         ADMIN + "execute_fabric_engine_ops.py",
     ), (
         "_fabric_engine_account_baseline", "_fabric_engine_account_absent", "_recover_fabric_engine_account",
         "_fabric_engine_account_run", "_fabric_engine_check", "_fabric_engine_console", "_fabric_engine_restart",
         "_recover_fabric_engine_restart", "fabric_engine_restore", "require_empty_fabric_engine_vlan",
     )),
    (ADMIN + "execute.py", CORE + "plugins/xt/adapter/undo_extreme.py", "1-a-undo",
     (), ()),
    (AUDITOR + "cli.py", CORE + "plugins/xt/audit/cli_role.py", "1-u-cli",
     (), ()),
    (AUDITOR + "collect.py", CORE + "plugins/xt/audit/collect_role.py", "1-u-sber",
     (), ()),
    (AUDITOR + "disclosure.py", CORE + "plugins/xt/audit/disclosure_role.py", "1-u-zverejneni",
     (), ()),
    (CORE + "failed_login.py", CORE + "plugins/xt/disclosure/failed_login_exos.py", "1-k-prihlaseni",
     (), (
         "_EXOS", "_EXOS_ACCOUNT",
     )),
    (CORE + "firmware_warnings.py", CORE + "plugins/xt/identity/firmware_extreme.py", "1-k-firmware",
     (), (
         "_fabric_engine", "_MODEL_COMMANDS", "exos_version", "observe_fabric_engine",
     )),
    (ADMIN + "engine.py", CORE + "plugins/xt/plan/build_commands_extreme.py", "1-a-stavba-3",
     (), ()),
    (ADMIN + "engine.py", CORE + "plugins/xt/plan/build_document_extreme.py", "1-a-stavba-4",
     (), ()),
    (ADMIN + "engine.py", CORE + "plugins/xt/plan/build_input_extreme.py", "1-a-stavba-1",
     (), ()),
    (ADMIN + "engine.py", CORE + "plugins/xt/plan/build_state_extreme.py", "1-a-stavba-2",
     (), ()),
    (ADMIN + "engine.py", CORE + "plugins/xt/plan/operations_extreme.py", "1-a-plan-operace",
     (
         ADMIN + "engine_operations.py",
     ), (
         "fabric_engine_plan", "_exos_clear_prediction",
     )),
    (ADMIN + "profiles.py", CORE + "plugins/xt/plan/profile_rules_extreme.py", "1-a-profily",
     (), (
         "EXOS_EVIDENCE_BUILD", "fabric_engine_domains", "fabric_engine_domain",
     )),
    (ADMIN + "request.py", CORE + "plugins/xt/plan/profile_rules_extreme.py", "1-a-profily",
     (), (
         "fabric_engine_restore_request",
     )),
    (ADMIN + "engine.py", CORE + "plugins/xt/plan/state_extreme.py", "1-a-plan-stav",
     (), ()),
    (ADMIN + "engine.py", CORE + "plugins/xt/plan/stored_extreme.py", "1-a-plan-cteni",
     (), ()),
    (ADMIN + "engine.py", CORE + "plugins/xt/plan/verify_extreme.py", "1-a-plan-overeni",
     (
         ADMIN + "engine_verify.py",
     ), (
         "_lag_scope", "_exos_exact_undo", "_exos_edge", "_exos_edge_markers", "_matching_digest", "_g43_rest",
         "_preserves_exos_vlan_l3", "_g43_verify",
     )),
    (HELPER + "engine.py", CORE + "plugins/xt/read/config_read_exos.py", "1-h-ssh-xt",
     (
         HELPER + "family_extreme_engine.py",
     ), (
         "_exos_config_read", "_exos_identity", "_exos_dirty", "_exos_live_diff", "_exos_capture",
     )),
    (HELPER + "configuration.py", CORE + "plugins/xt/read/config_rules_exos.py", "1-h-konfigurace",
     (), (
         "_XT_VERSION_LAYERS",
     )),
    (HELPER + "switch_dhcp.py", CORE + "plugins/xt/read/dhcp_exos.py", "1-h-tabulky-dalsi",
     (), (
         "_EXOS_LEASE_HEADER", "_EXOS_POOL", "_EXOS_PORTS", "_EXOS_LEASE", "exos_leases",
     )),
    (HELPER + "inventory.py", CORE + "plugins/xt/read/enrolment_fabric_engine.py", "1-h-evidence",
     (), (
         "fabric_engine_privileged_access",
     )),
    (HELPER + "normalization.py", CORE + "plugins/xt/read/identity_exos.py", "1-h-tabulky-dalsi",
     (), (
         "_EXOS_ERROR_MARKS", "exos_exit_250",
     )),
    (HELPER + "ip_interfaces.py", CORE + "plugins/xt/read/ip_interfaces_exos.py", "1-h-tabulky-dalsi",
     (), (
         "exos",
     )),
    (HELPER + "engine.py", CORE + "plugins/xt/read/locate_exos.py", "1-h-locate",
     (), ()),
    (HELPER + "optics.py", CORE + "plugins/xt/read/optics_exos.py", "1-h-tabulky-dalsi",
     (), (
         "_METRICS", "_BY_LABEL", "_PORT", "_VALUE", "_HEAD", "_STATUS", "_UNASSIGNED", "_THRESHOLD", "_TEMP_HEAD",
         "_RANGE", "transceiver", "environment",
     )),
    (HELPER + "overview/runner.py", CORE + "plugins/xt/read/overview_run_extreme.py", "1-h-prehled",
     (), ()),
    (HELPER + "engine.py", CORE + "plugins/xt/read/page_exos.py", "1-h-ssh-xt",
     (
         HELPER + "family_extreme_engine.py",
     ), (
         "_EXOS_BLANK_STATUS_250_QUERIES", "_EXOS_LOG_QUERIES", "_exos_warning_model", "_exos_log_evidence",
         "_EXOS_TRACEROUTE_QUERIES", "_EXOS_TRACEROUTE_TIMEOUT",
     )),
    (HELPER + "engine.py", CORE + "plugins/xt/read/page_fabric_engine.py", "1-h-ssh-xt",
     (
         HELPER + "family_extreme_engine.py",
     ), (
         "_fabric_engine_capture", "_fabric_engine_ssh_read", "_fabric_engine_table",
     )),
    (HELPER + "port_errors.py", CORE + "plugins/xt/read/port_errors_exos.py", "1-h-zdravi",
     (), (
         "exos",
     )),
    (HELPER + "port_vlan.py", CORE + "plugins/xt/read/port_vlan_exos.py", "1-h-tabulky-dalsi",
     (), (
         "exos",
     )),
    (HELPER + "proxy.py", CORE + "plugins/xt/read/proxy_extreme.py", "1-h-proxy",
     (), ()),
    (HELPER + "read_policy.py", CORE + "plugins/xt/read/read_policy_extreme.py", "1-h-policy",
     (), (
         "_EXOS_LOG_COMMANDS", "_FABRIC_ENGINE_COMMANDS",
     )),
    (HELPER + "route_ipv6.py", CORE + "plugins/xt/read/routes_ipv6_exos.py", "1-h-tabulky-dalsi",
     (), (
         "exos_routes",
     )),
    (HELPER + "sources.py", CORE + "plugins/xt/read/sources_extreme.py", "1-h-prehled",
     (), ()),
    (HELPER + "engine.py", CORE + "plugins/xt/read/table_read_extreme.py", "1-h-cteni-tabulek",
     (), ()),
    (HELPER + "tables.py", CORE + "plugins/xt/read/tables_exos.py", "1-h-tabulky",
     (), (
         "EXOS_ROUTING_QUERIES", "exos_routing_query", "EXOS_PORT_STATE", "EXOS_ORIGIN", "exos_lldp", "exos_lacp",
         "exos_sharing", "exos", "exos_routes", "_EXOS_LEGEND", "EXOS_HEADINGS",
     )),
    (HELPER + "tables_families.py", CORE + "plugins/xt/read/tables_hooks_extreme.py", "1-h-tabulky",
     (), ()),
    (HELPER + "backup/ledger.py", CORE + "plugins/xt/read/topology_exos.py", "1-h-prehled",
     (), (
         "_EXOS_OPERATIONS",
     )),
    (HELPER + "clients/capture.py", CORE + "plugins/xt/read/topology_exos.py", "1-h-prehled",
     (), (
         "_EXOS_SCOPE",
     )),
    (HELPER + "topology/graph.py", CORE + "plugins/xt/read/topology_exos.py", "1-h-prehled",
     (), (
         "_EXOS_PORT",
     )),
    (HELPER + "engine.py", CORE + "plugins/xt/read/transport_exos.py", "1-h-transport",
     (), ()),
    (HELPER + "triage_health.py", CORE + "plugins/xt/read/triage_health_exos.py", "1-h-zdravi",
     (), (
         "EXOS_HEALTH_QUERIES", "_EXOS_TEMPERATURE", "_EXOS_STACK_ROW", "_exos_match", "_exos_memory", "_exos_cpu",
         "_exos_temperatures", "_exos_hardware", "_exos_stacking", "EXOS_HEALTH_TESTED", "EXOS_LOG_TESTED",
         "exos_firmware", "run_exos",
     )),
    (HELPER + "triage_port.py", CORE + "plugins/xt/read/triage_port_exos.py", "1-h-zdravi",
     (), (
         "run",
     )),
    (HELPER + "engine.py", CORE + "plugins/xt/read/triage_run_exos.py", "1-h-diagnostika",
     (), ()),
)
