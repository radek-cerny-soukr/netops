"""Imports of the Admin modules moved to the Arista and Juniper plugins.

Keep a fixed inventory. Discovering files by glob would silently lose checks on a rename or deletion.
Only the exact plugin paths receive these permissions, never a basename in the role or another plugin.
"""

# Only the Admin plugin host binds these services. The EOS cycle gets the Extreme margin
# through CycleMargin, so neither the cycle nor the host needs an xt_layer allowance for it.
HOST_SERVICES = ("CycleMargin", "EosBackup", "EosConfiguration", "EosExecution", "JunosExecution", "SwitchAccess")

FAMILY_PARTS = (
    "apply", "build_commands", "build_document", "build_input", "build_state", "change", "clear", "cli",
    "device_access", "dispatch", "operations", "prepare", "profile_rules", "recover", "state", "stored",
    "undo", "verify",
)
LAYERS = {
    "ar/adapter": (
        "backup_eos", "eos_clear", "eos_cycle", "eos_maintenance", "eos_save", "exec_eos",
        *("family_eos_" + part for part in FAMILY_PARTS),
    ),
    "ar/plan": (
        "eos", "eos_access_profiles", "eos_acl", "eos_bgp", "eos_dhcp", "eos_forwarding_profiles", "eos_identity",
        "eos_l2", "eos_l3", "eos_management_profiles", "eos_routing", "eos_services", "eos_snmp_user",
    ),
    "ju/adapter": (
        "backup_junos", "exec_junos", "exec_junos_dhcp", "exec_junos_filter", "exec_junos_g140",
        "exec_junos_routing", "exec_junos_srx", "junos_clear", "junos_cycle", "junos_maintenance",
        *("family_junos_" + part for part in (*FAMILY_PARTS, "readiness", "return")),
    ),
    "ju/plan": (
        "junos", "junos_aaa", "junos_access_profiles", "junos_dhcp", "junos_filter", "junos_g140",
        "junos_management_profiles", "junos_platform_profiles", "junos_profile_leaves", "junos_routing", "junos_srx",
    ),
}
PATHS = {name + ".py": f"netops_core/plugins/{layer}/{name}.py" for layer, names in LAYERS.items() for name in names}

# The connectors share basenames across both plugins and layers.
CONNECTORS = {
    "ar/adapter": ("aacct", "aapply", "aback", "acli", "acs", "aprep", "bindings"),
    "ju/adapter": ("aacct", "aapply", "aback", "acli", "aprep", "bindings"),
    "ar/plan": ("aplan", "aread", "areq", "bindings"),
    "ju/plan": ("aplan", "aread", "areq", "bindings"),
}
PATHS.update({f"{layer}/{name}.py": f"netops_core/plugins/{layer}/{name}.py"
              for layer, names in CONNECTORS.items() for name in names})


def path_rules(planning):
    """The planners and adapters use Core errors and host callbacks. Transport stays with reviewed callers."""
    rules = {path: (planning, {}) for path in PATHS.values()}

    def allow(files, module, *names):
        for file in files.split():
            rules[PATHS[file + ".py"]][1][module] = frozenset(names)

    adapters = "ar/adapter/bindings ju/adapter/bindings"
    allow(adapters + " ar/plan/bindings ju/plan/bindings", "collections.abc", "Iterable")
    allow(adapters, "netops_core", "api")
    allow(adapters, "netops_core.domain", "Operation", "Role")
    allow(adapters, "netops_core.platforms", "MANIFEST")
    allow(adapters, "netops_core.profile_request", "BATCH", "ProfileBatch", "Request")
    allow("ar/adapter/aback", "netops_core.api", "Rejected")
    allow("ar/adapter/acli", "netops_core.changeset", "check_trunk_addition")
    allow("ar/plan/aread", "netops_core.api", "Rejected", "STATE_UNREADABLE")
    allow("ju/adapter/acli", "netops_core.changeset", "refuse")
    allow("ju/plan/areq", "netops_core.api", "Rejected", "VALUE_INVALID")

    for name, modules in (
        ("backup_junos", {"os", "secrets"}), ("exec_eos", {"datetime"}), ("exec_junos", {"datetime"}),
        ("junos_management_profiles", {"base64", "binascii"}), ("junos_aaa", {"hmac"}),
    ):
        rules[PATHS[name + ".py"]] = planning | modules, {}

    allow("backup_eos", "netops_core", "hostkey", "ssh")
    allow("backup_eos", "netops_core.vault", "VaultError")
    allow("backup_eos", "uuid", "uuid4")
    allow("backup_junos", "netops_core", "hostkey", "session", "ssh", "vault")
    allow("backup_junos", "netops_core.files", "write_private")
    allow("backup_eos backup_junos eos_identity eos_snmp_user", "hmac", "compare_digest")
    allow("family_eos_device_access", "netops_core", "session")
    allow("family_eos_device_access", "netops_core.session_steps", "LINE_TIMEOUT_SECONDS")
    allow("exec_junos", "netops_core.transport_access", "SSHConnectionRefused")
    allow("eos_save", "netops_core.secret_classes", "ADMIN_SNAPSHOT_INPUTS", "SECRET_CLASS_REDACTION_VERSION")
    allow("eos_identity", "base64", "b64decode")
    allow("eos_maintenance", "math", "isfinite")
    allow("eos_maintenance", "netops_core", "__version__")
    allow("eos_maintenance", "netops_core.plan_state", "PLAN_FORMAT")
    allow("exec_eos", "netops_core.plan_state", "_refuse_clear")
    allow("eos", "netops_core.plan_state", "CONTROL", "checked_text", "port_usage_unreadable")
    allow("eos_cycle junos_cycle", "netops_core", "plan_state")
    allow("junos_aaa", "os", "urandom")
    allow("eos_snmp_user junos_aaa", "types", "SimpleNamespace")
    allow("exec_eos eos eos_identity eos_l3 eos_snmp_user", "collections.abc", "Callable")
    allow("exec_eos family_eos_dispatch eos junos_srx", "functools", "cache")
    allow("exec_eos", "netops_core.port_protection", "port_name", "port_protected")
    allow("exec_junos", "netops_core.port_protection", "port_name", "port_protected", "vlan_identifier")
    allow("junos_platform_profiles", "netops_core.port_protection", "port_protected", "vlan_identifier")
    allow("exec_junos_srx junos_access_profiles junos_srx", "netops_core.port_protection", "port_protected")
    bound = ("backup_eos eos_maintenance eos_save family_eos_change family_eos_prepare backup_junos exec_junos "
             "family_junos_change family_junos_prepare family_junos_undo family_junos_verify junos_aaa")
    callbacks = "eos_cycle exec_eos family_eos_recover eos_snmp_user family_junos_clear junos_cycle"
    allow(bound + " " + callbacks, "netops_core.domain", "Role")
    allow(bound, "netops_core.host", "current_host")
    allow(callbacks, "netops_core.host", "current_host", "role_callback")
    allow("eos eos_identity eos_l3", "netops_core.host", "role_callback")

    api = "netops_core.api"
    snapshot = ("ACTION_UNSUPPORTED", "ANSWER_UNREADABLE", "ATTRIBUTE_UNSUPPORTED", "OUTSIDE_PROFILE", "Rejected",
                "SNAPSHOT_FIRMWARE_MISMATCH", "SNAPSHOT_INCOMPLETE", "SNAPSHOT_UNREADABLE", "SnapshotRejected",
                "VALUE_INVALID")
    allow("eos", api, *snapshot, "OBJECT_IN_USE")
    allow("junos", api, *snapshot, "OPERATION_UNFINISHED", "PRECONDITION_FAILED")
    allow("eos_l3", api, "ACTION_UNSUPPORTED", "ATTRIBUTE_UNSUPPORTED", "OBJECT_EXISTS", "OBJECT_IN_USE",
          "OBJECT_MISSING", "OUTSIDE_PROFILE", "PRECONDITION_FAILED", "Rejected", "VALUE_INVALID")
    execution = ("ANSWER_UNREADABLE", "AccessError", "DEVICE_STATE_CHANGED", "PRECONDITION_FAILED", "Rejected")
    allow("exec_eos", api, *execution, "is_shared_code")
    allow("exec_junos", api, *execution, "OBJECT_EXISTS", "OBJECT_IN_USE", "OUTSIDE_PROFILE", "without_own_code")
    allow("eos_cycle junos_cycle", api, "ANSWER_UNREADABLE", "DEVICE_STATE_CHANGED", "OPERATION_UNFINISHED", "Rejected")
    allow("family_eos_recover", api, "AccessError")
    allow("exec_junos_dhcp exec_junos_filter exec_junos_routing exec_junos_srx family_junos_clear family_junos_prepare "
          "eos_maintenance eos_save eos_services junos_maintenance junos_aaa", api, "AccessError", "Rejected")
    allow("family_junos_undo", api, "OUTSIDE_PROFILE", "Rejected")
    allow("backup_junos", api, "Refused", "Rejected")
    allow("backup_eos eos_clear family_eos_apply family_eos_build_input family_eos_clear family_eos_prepare "
          "family_eos_undo family_eos_verify eos_access_profiles eos_acl eos_dhcp eos_forwarding_profiles "
          "eos_identity eos_l2 eos_management_profiles eos_routing eos_snmp_user exec_junos_g140 family_junos_apply "
          "family_junos_build_input family_junos_change family_junos_operations junos_clear junos_dhcp junos_g140 "
          "junos_profile_leaves", api, "Rejected")
    allow("family_junos_stored", api, "Rejected", "STATE_UNREADABLE")
    allow("junos_filter junos_routing junos_srx", api, "Rejected", "VALUE_INVALID")
    return rules
