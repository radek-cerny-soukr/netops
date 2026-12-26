"""The Linux moves into the plugin P/lx that the Core import gate (check_gates.py) checks and reports.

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
    (HELPER + "linux_tables.py", CORE + "plugins/lx/read/linux_tables.py", "1-lx-cteni"),
    (HELPER + "overview/linux.py", CORE + "plugins/lx/read/overview/overview_linux.py", "1-lx-cteni"),
    (HELPER + "query_catalog/linux.py", CORE + "plugins/lx/read/query_catalog/catalog_linux.py", "1-lx-cteni"),
    (HELPER + "query_catalog/overview_linux.py",
     CORE + "plugins/lx/read/query_catalog/catalog_overview_linux.py", "1-lx-cteni"),
    (AUDITOR + "checks_linux.py", CORE + "plugins/lx/audit/checks_linux.py", "1-lx-audit"),
    (AUDITOR + "l1_linux.py", CORE + "plugins/lx/audit/l1_linux.py", "1-lx-audit"),
    (AUDITOR + "catalog/linux.json", CORE + "plugins/lx/audit/catalog/linux.json", "1-lx-audit"),
    (ADMIN + "linux_network.py", CORE + "plugins/lx/plan/linux_network.py", "1-lx-plan"),
    (ADMIN + "linux_network_files.py", CORE + "plugins/lx/plan/linux_network_files.py", "1-lx-plan"),
    (ADMIN + "linux_networkmanager.py", CORE + "plugins/lx/plan/linux_networkmanager.py", "1-lx-adapter"),
    (ADMIN + "linux_accounts.py", CORE + "plugins/lx/plan/linux_accounts.py", "1-lx-adapter"),
    (ADMIN + "linux_firewall.py", CORE + "plugins/lx/plan/linux_firewall.py", "1-lx-adapter"),
    (ADMIN + "linux_admin.py", CORE + "plugins/lx/adapter/linux_admin.py", "1-lx-adapter"),
    (ADMIN + "linux_network_io.py", CORE + "plugins/lx/adapter/linux_network_io.py", "1-lx-adapter"),
    (ADMIN + "linux_account_host.py", CORE + "plugins/lx/adapter/linux_account_host.py", "1-lx-adapter"),
    (ADMIN + "linux_netplan.py", CORE + "plugins/lx/plan/common.py", "1-lx-plan"),
    (ADMIN + "linux_netplan.py", CORE + "plugins/lx/plan/netplan.py", "1-lx-plan"),
    (ADMIN + "linux_netplan.py", CORE + "plugins/lx/plan/ntp.py", "1-lx-plan"),
    (ADMIN + "linux_netplan.py", CORE + "plugins/lx/plan/syslog.py", "1-lx-plan"),
    (ADMIN + "exec_linux.py", CORE + "plugins/lx/adapter/transaction.py", "1-lx-adapter"),
    (ADMIN + "exec_linux.py", CORE + "plugins/lx/adapter/reads.py", "1-lx-adapter"),
    (ADMIN + "exec_linux.py", CORE + "plugins/lx/adapter/ntp_io.py", "1-lx-adapter"),
    (ADMIN + "exec_linux.py", CORE + "plugins/lx/adapter/syslog_io.py", "1-lx-adapter"),
)
SPLITS = (
    (AUDITOR + "collect.py", CORE + "plugins/lx/audit/linux_collect.py", "1-lx-audit", (
        "_collect_linux",
    )),
    (CORE + "config/audit_policy.py", CORE + "plugins/lx/audit/audit_policy_linux.py", "1-lx-audit", (
        "LINUX_FLAGS", "LINUX_INTENT", "LINUX_HOST_ROLES", "LINUX_ACCOUNT", "LINUX_LISTENER", "_linux_server",
        "_validate_linux",
    )),
    (HELPER + "read_policy.py", CORE + "plugins/lx/read/read_policy_linux.py", "1-lx-cteni", (
        "_LINUX_COMMANDS",
    )),
    (HELPER + "sanitize.py", CORE + "plugins/lx/disclosure/sanitize_linux.py", "1-lx-cteni", (
        "_LOG_ARGV_VALUE", "_LOG_ARGV_TOKEN", "_LOG_LINUX_OPTIONS", "_LOG_MYSQL_CLIENTS", "_LOG_ARGV_SEPARATORS",
        "_LOG_ARGV_ASSIGNMENT", "_LOG_PROCESS_TREE", "_LOG_CURL_USER_OPTIONS", "_LOG_SSHPASS_ARGUMENT_OPTIONS",
        "_LOG_ENV_ARGUMENT_OPTIONS", "_argv_edit", "_ArgvSegment", "_linux_argv_edits", "_sshpass_option",
        "_argv_command_prefix", "_argv_option", "NET_SNMP_COM2SEC", "NET_SNMP_CREATE_USER", "WIREGUARD_KEY",
        "XFRM_KEY", "NTP_KEY_FILE", "_RADIUS_CLIENT_FACT", "_RADIUS_CLIENT_ADDRESS", "RADIUS_CLIENT_SECRET",
        "redact_linux_radius_clients", "_linux_credentials",
    )),
)
SYMBOLS = (
    (ADMIN + "execute.py", CORE + "plugins/lx/adapter/apply_linux.py", "1-a-apply",
     (), ()),
    (ADMIN + "cli.py", CORE + "plugins/lx/adapter/cli_linux.py", "1-a-cli-mcp",
     (), ()),
    (ADMIN + "access.py", CORE + "plugins/lx/adapter/device_access_linux.py", "1-a-pristup-2",
     (), (
         "DeviceAccess.linux_command",
     )),
    (ADMIN + "execute.py", CORE + "plugins/lx/adapter/dispatch_linux.py", "1-a-adaptery",
     (ADMIN + "execute_adapters.py",), ()),
    (ADMIN + "enrollment.py", CORE + "plugins/lx/adapter/readiness_linux.py", "1-a-pripravenost",
     (), ()),
    (ADMIN + "execute.py", CORE + "plugins/lx/adapter/recover_linux.py", "1-a-recover",
     (), ()),
    (ADMIN + "execute.py", CORE + "plugins/lx/adapter/undo_linux.py", "1-a-undo",
     (), ()),
    (AUDITOR + "cli.py", CORE + "plugins/lx/audit/cli_role.py", "1-u-cli",
     (), ()),
    (AUDITOR + "collect.py", CORE + "plugins/lx/audit/collect_role.py", "1-u-sber",
     (), ()),
    (AUDITOR + "disclosure.py", CORE + "plugins/lx/audit/disclosure_role.py", "1-u-zverejneni",
     (), ()),
    (HELPER + "normalization.py", CORE + "plugins/lx/read/identity_linux.py", "1-h-tabulky-dalsi",
     (), ()),
    (HELPER + "ip_interfaces.py", CORE + "plugins/lx/read/ip_interfaces_linux.py", "1-h-tabulky-dalsi",
     (), ()),
    (HELPER + "locate.py", CORE + "plugins/lx/read/locate_linux.py", "1-h-locate",
     (), ()),
    (HELPER + "engine.py", CORE + "plugins/lx/read/page_linux.py", "1-h-ssh-ft-ru",
     (), ()),
    (HELPER + "tables_families.py", CORE + "plugins/lx/read/tables_hooks_linux.py", "1-h-tabulky",
     (), ()),
    (HELPER + "engine.py", CORE + "plugins/lx/read/transport_linux.py", "1-h-transport",
     (), ()),
)
