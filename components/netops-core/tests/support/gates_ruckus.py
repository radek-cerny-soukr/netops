"""The Ruckus moves into the plugin P/ru that the Core import gate (check_gates.py) checks and reports.

MOVES: (original, target, plan point) of each whole module or rule catalogue; an original listed with more targets is
divided among them. SPLITS: (original, target, plan point, symbols) of a shared module that stays in its place; a
symbol "Class.method" leaves that class. An entry is pending while its target is missing or holds no statement.
SYMBOLS: (original, target, plan point, parts, symbols) of the moves of single definitions out of a shared module. The
original may first be divided into parts of the same role; a symbol then waits in one of them. A row without symbols
names a target that receives only branches of functions. A row is pending while a symbol is not in the target yet
(without symbols: while the target is empty).
"""

CORE = "components/netops-core/src/netops_core/"
HELPER = "components/netops-helper/src/netops_helper/"
AUDITOR = "components/netops-auditor/src/netops_auditor/"
ADMIN = "components/netops-admin/src/netops_admin/"

MOVES = (
    (CORE + "ruckus_zoneflex.py", CORE + "plugins/ru/identity/ruckus_zoneflex.py", "0-kostra"),
    (CORE + "ruckus_zoneflex_ssh.py", CORE + "plugins/ru/identity/ruckus_zoneflex_ssh.py", "0-kostra"),
    (CORE + "ruckus_redaction.py", CORE + "plugins/ru/disclosure/ruckus_redaction.py", "0-kostra"),
    (CORE + "disclosure_strict/grammars/ruckus.py", CORE + "plugins/ru/disclosure/grammar_ruckus.py", "1-ru-identita"),
    (CORE + "disclosure_strict/tables/ruckus.py",
     CORE + "plugins/ru/disclosure/tables/table_ruckus.py", "1-ru-identita"),
    (HELPER + "sanitize_ruckus.py", CORE + "plugins/ru/disclosure/sanitize_ruckus.py", "1-ru-cteni"),
    (HELPER + "zoneflex_reads.py", CORE + "plugins/ru/read/zoneflex_reads.py", "1-ru-cteni"),
    (HELPER + "ruckus_profile.py", CORE + "plugins/ru/read/ruckus_profile.py", "1-ru-cteni"),
    (HELPER + "overview/ruckus.py", CORE + "plugins/ru/read/overview/overview_ruckus.py", "1-ru-cteni"),
    (HELPER + "query_catalog/ruckus.py", CORE + "plugins/ru/read/query_catalog/catalog_ruckus.py", "1-ru-cteni"),
    (HELPER + "query_catalog/ruckus_zoneflex.py",
     CORE + "plugins/ru/read/query_catalog/catalog_ruckus_zoneflex.py", "1-ru-cteni"),
    (AUDITOR + "checks_ruckus.py", CORE + "plugins/ru/audit/checks_ruckus.py", "1-ru-audit"),
    (AUDITOR + "l1_ruckus.py", CORE + "plugins/ru/audit/l1_ruckus.py", "1-ru-audit"),
    (AUDITOR + "l1_ruckus_zoneflex.py", CORE + "plugins/ru/audit/l1_ruckus_zoneflex.py", "1-ru-audit"),
    (AUDITOR + "ruckus_collect.py", CORE + "plugins/ru/audit/ruckus_collect.py", "1-ru-audit"),
    (AUDITOR + "ruckus_zoneflex_collect.py", CORE + "plugins/ru/audit/ruckus_zoneflex_collect.py", "1-ru-audit"),
    (AUDITOR + "catalog/ruckus.json", CORE + "plugins/ru/audit/catalog/ruckus.json", "1-ru-audit"),
    (ADMIN + "ruckus.py", CORE + "plugins/ru/plan/ruckus.py", "1-ru-unleashed"),
    (ADMIN + "ruckus_management_profiles.py", CORE + "plugins/ru/plan/ruckus_management_profiles.py", "1-ru-unleashed"),
    (ADMIN + "ruckus_radio_profiles.py", CORE + "plugins/ru/plan/ruckus_radio_profiles.py", "1-ru-unleashed"),
    (ADMIN + "ruckus_users.py", CORE + "plugins/ru/plan/ruckus_users.py", "1-ru-unleashed"),
    (ADMIN + "exec_ruckus.py", CORE + "plugins/ru/adapter/exec_ruckus.py", "1-ru-unleashed"),
    (ADMIN + "ruckus_maintenance.py", CORE + "plugins/ru/adapter/ruckus_maintenance.py", "1-ru-unleashed"),
    (ADMIN + "zoneflex_admin.py", CORE + "plugins/ru/plan/zoneflex_admin.py", "1-ru-zoneflex"),
    (ADMIN + "zoneflex_execution.py", CORE + "plugins/ru/adapter/zoneflex_execution.py", "1-ru-zoneflex"),
    (ADMIN + "zoneflex_compensation.py", CORE + "plugins/ru/adapter/zoneflex_compensation.py", "1-ru-zoneflex"),
)
SPLITS = (
    (ADMIN + "access.py", CORE + "plugins/ru/adapter/access.py", "1-ru-prepojeni", (
        "ZoneFlexAdminShell", "DeviceAccess.check_ruckus_user_password", "DeviceAccess._ruckus_query",
    )),
    (ADMIN + "engine.py", ADMIN + "family_ruckus.py", "1-ru-prepojeni", (
        "_ruckus_wlan_without_security", "matches_legacy_ruckus_approval",
    )),
    (ADMIN + "execute.py", ADMIN + "family_ruckus.py", "1-ru-prepojeni", (
        "_ruckus_relay_update", "_ruckus_relay_missing", "_defer_ruckus_relay_compensation", "ZONEFLEX",
        "ZONEFLEX_KIND", "_recover_ruckus_relay_compensation",
    )),
    (ADMIN + "profiles.py", ADMIN + "family_ruckus.py", "1-ru-prepojeni", (
        "E23_ATTRIBUTES", "RUCKUS_PROFILE_CONTRACTS",
    )),
    (ADMIN + "readiness.py", ADMIN + "family_ruckus.py", "1-ru-prepojeni", (
        "_zoneflex_doctor",
    )),
    (AUDITOR + "disclosure.py", CORE + "plugins/ru/audit/disclosure_ruckus.py", "1-ru-audit", (
        "_ruckus_value",
    )),
    (CORE + "tested.py", CORE + "plugins/ru/identity/tested_builds.py", "1-ru-zapojeni", (
        "RUCKUS_ZONEFLEX_CORE_BUILDS",
    )),
    (HELPER + "engine.py", CORE + "plugins/ru/read/ssh_ruckus.py", "1-ru-cteni", (
        "_RUCKUS_LOGIN_PROMPT", "_RUCKUS_PASSWORD_PROMPT", "_RUCKUS_USER_PROMPT", "_RUCKUS_ENABLE_PROMPT",
        "_RUCKUS_ENABLE_COMMAND", "_RUCKUS_CLI_UNRECOGNIZED", "_RUCKUS_WLAN_NAME", "_ruckus_wifi_payload",
        "_zoneflex_capture", "_zoneflex_ssh_read", "TESTED_RUCKUS", "_read_ruckus_identity",
        "_ruckus_firmware_fields", "_triage_wifi_ruckus", "_ruckus_config_read",
    )),
    (HELPER + "legacy.py", CORE + "plugins/ru/read/bindings.py", "1-ru-zapojeni", (
        "ParseUnleashed", "ParseZoneFlex",
    )),
    (HELPER + "read_policy.py", CORE + "plugins/ru/read/read_policy_ruckus.py", "1-ru-cteni", (
        "_ZONEFLEX_COMMANDS",
    )),
    (HELPER + "triage_health.py", CORE + "plugins/ru/read/triage_health_ruckus.py", "1-ru-cteni", (
        "_RUCKUS_HEALTH_FIELDS", "_RUCKUS_HEALTH_NUMBERS", "_RUCKUS_REBOOT", "_RUCKUS_REJOIN", "_RUCKUS_AP_REFERENCE",
        "_RUCKUS_MESH_DISCONNECT", "_ruckus_system_health", "_ruckus_ap_history", "_ruckus_mesh_disconnects",
        "run_ruckus",
    )),
    (HELPER + "triage_wifi.py", CORE + "plugins/ru/read/triage_wifi_ruckus.py", "1-ru-cteni", (
        "RUCKUS_IDENTITIES", "RUCKUS_NOT_REPORTED", "ruckus_identity", "ruckus_support", "_band", "_link_speed",
        "ruckus_relations", "_ruckus_uplink_ethinfo", "ruckus_client_query", "run_ruckus", "ruckus_overview",
    )),
    (HELPER + "wifi_parse.py", CORE + "plugins/ru/read/wifi_parse_ruckus.py", "1-ru-cteni", (
        "RUCKUS_R610_RELEASE", "RUCKUS_R610_BUILD", "RUCKUS_NOT_FOUND", "_RUCKUS_EVENTS", "_RUCKUS_REDACTED",
        "_RUCKUS_COUNT", "_ruckus_items", "_ruckus_walk", "_r_int", "_r_text", "_r_mac", "_r_bool", "_r_time",
        "_r_band", "_RUCKUS_EVENT_FIELDS", "_RUCKUS_EVENT_LABEL", "_ruckus_events", "_CLIENT_FIELDS",
        "_CLIENT_COUNTERS", "_new_client", "parse_ruckus_clients", "parse_ruckus_access_points",
        "_ruckus_ap_inventory", "parse_ruckus_ethinfo", "_WLAN_FIELDS", "parse_ruckus_wlans", "_PERFORMANCE_FIELDS",
        "_STATION_FIELDS", "parse_ruckus_performance", "_ROGUE_FIELDS", "_ROGUE_LISTS", "parse_ruckus_rogues",
        "parse_ruckus_events", "_MESH_HEADER", "_MESH_MEMBER", "_MESH_SIGNAL", "parse_ruckus_mesh", "_PING_IPV4",
        "_PING_HEADER", "_PING_REPLY", "_PING_ERROR", "_PING_TOTALS", "_PING_RTT", "parse_ruckus_ping",
        "_ping_warning", "_ping_warnings", "_RADIUS_BRANCHES", "_L3_RULE_FIELDS", "_ruckus_record",
        "_ruckus_object_list", "_ruckus_flat_list", "parse_ruckus_l2acls", "parse_ruckus_mgmt_acls",
        "parse_ruckus_l3acls", "parse_ruckus_aaa", "parse_ruckus_dhcp_relays", "parse_ruckus_static_routes",
        "parse_ruckus_config", "ruckus_identity", "RUCKUS_PARSERS", "summarize_ruckus",
    )),
)
SYMBOLS = (
    (ADMIN + "execute.py", CORE + "plugins/ru/adapter/apply_ruckus.py", "1-a-apply",
     (), ()),
    (ADMIN + "cli.py", CORE + "plugins/ru/adapter/cli_ruckus.py", "1-a-cli-mcp",
     (), ()),
    (ADMIN + "access.py", CORE + "plugins/ru/adapter/device_access_ruckus.py", "1-a-pristup-2",
     (), (
         "DeviceAccess.zoneflex_shell",
     )),
    (ADMIN + "execute.py", CORE + "plugins/ru/adapter/dispatch_ruckus.py", "1-a-adaptery",
     (), ()),
    (ADMIN + "execute.py", CORE + "plugins/ru/adapter/prepare_ruckus.py", "1-a-prepared-1",
     (), ()),
    (ADMIN + "enrollment.py", CORE + "plugins/ru/adapter/readiness_ruckus.py", "1-a-pripravenost",
     (), ()),
    (ADMIN + "execute.py", CORE + "plugins/ru/adapter/recover_ruckus.py", "1-a-recover",
     (), ()),
    (ADMIN + "execute.py", CORE + "plugins/ru/adapter/return_ruckus.py", "1-a-navrat",
     (), ()),
    (ADMIN + "execute.py", CORE + "plugins/ru/adapter/undo_ruckus.py", "1-a-undo",
     (), ()),
    (AUDITOR + "cli.py", CORE + "plugins/ru/audit/cli_role.py", "1-u-cli",
     (), ()),
    (AUDITOR + "collect.py", CORE + "plugins/ru/audit/collect_role.py", "1-u-sber",
     (), ()),
    (AUDITOR + "disclosure.py", CORE + "plugins/ru/audit/disclosure_role.py", "1-u-zverejneni",
     (), ()),
    (CORE + "firmware_warnings.py", CORE + "plugins/ru/identity/firmware_ruckus.py", "1-k-firmware",
     (), ()),
    (ADMIN + "engine.py", CORE + "plugins/ru/plan/build_commands_ruckus.py", "1-a-stavba-3",
     (), ()),
    (ADMIN + "engine.py", CORE + "plugins/ru/plan/build_document_ruckus.py", "1-a-stavba-4",
     (), ()),
    (ADMIN + "engine.py", CORE + "plugins/ru/plan/build_input_ruckus.py", "1-a-stavba-1",
     (), ()),
    (ADMIN + "engine.py", CORE + "plugins/ru/plan/build_state_ruckus.py", "1-a-stavba-2",
     (), ()),
    (ADMIN + "profiles.py", CORE + "plugins/ru/plan/profile_rules_ruckus.py", "1-a-profily",
     (), ()),
    (ADMIN + "engine.py", CORE + "plugins/ru/plan/state_ruckus.py", "1-a-plan-stav",
     (), ()),
    (ADMIN + "engine.py", CORE + "plugins/ru/plan/stored_ruckus.py", "1-a-plan-cteni",
     (), ()),
    (ADMIN + "engine.py", CORE + "plugins/ru/plan/verify_ruckus.py", "1-a-plan-overeni",
     (), ()),
    (HELPER + "configuration.py", CORE + "plugins/ru/read/config_rules_ruckus.py", "1-h-konfigurace",
     (), ()),
    (HELPER + "inventory.py", CORE + "plugins/ru/read/enrolment_zoneflex.py", "1-h-evidence",
     (), (
         "zoneflex_catalogue_only",
     )),
    (HELPER + "history/kinds.py", CORE + "plugins/ru/read/history_ruckus.py", "1-h-prehled",
     (), ()),
    (HELPER + "locate.py", CORE + "plugins/ru/read/locate_ruckus.py", "1-h-locate",
     (), (
         "ruckus_reader",
     )),
    (HELPER + "locate_wifi.py", CORE + "plugins/ru/read/locate_ruckus.py", "1-h-locate",
     (), (
         "_ruckus_candidate",
     )),
    (HELPER + "device_logs.py", CORE + "plugins/ru/read/logs_ruckus.py", "1-h-evidence",
     (), (
         "ruckus_profile",
     )),
    (HELPER + "engine.py", CORE + "plugins/ru/read/page_ruckus.py", "1-h-ssh-ft-ru",
     (), ()),
    (HELPER + "proxy.py", CORE + "plugins/ru/read/proxy_ruckus.py", "1-h-proxy",
     (), ()),
    (HELPER + "engine.py", CORE + "plugins/ru/read/table_read_ruckus.py", "1-h-cteni-tabulek",
     (), ()),
    (HELPER + "engine.py", CORE + "plugins/ru/read/transport_ruckus.py", "1-h-transport",
     (), ()),
    (HELPER + "engine.py", CORE + "plugins/ru/read/triage_run_ruckus.py", "1-h-diagnostika",
     (), ()),
)
