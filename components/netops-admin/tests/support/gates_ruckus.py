"""The import rules for the Admin's use of the Ruckus (Unleashed and ZoneFlex) plugin P/ru, read by check_gates.py.

LAYERS lists what each Admin module takes from the plugin through plugin_host.ru_layer;
file_rules and path_rules add rules by file name and by path.
"""

# (Admin module, layer package or module below P/ru, admitted names) of each plugin_host.ru_layer call.
LAYERS = (
    # the ZoneFlex SSH session
    ("access.py", "identity", ("ruckus_zoneflex_ssh",)),
    # the ZoneFlex shell and the Unleashed reads of the device access
    ("family_ruckus.py", "adapter.access", ("ZoneFlexAdminShell", "_ruckus_query", "check_ruckus_user_password")),
    # the Unleashed planning, its profile tables, the execution and the operator's restore and upgrade; the ZoneFlex
    # plan and execution
    ("family_ruckus.py", "plan", ("ruckus", "ruckus_management_profiles", "ruckus_radio_profiles", "ruckus_users",
                                  "zoneflex_admin")),
    ("family_ruckus.py", "adapter", ("exec_ruckus", "ruckus_maintenance", "zoneflex_execution")),
)


def file_rules(planning, execution, acli_error):
    """Rules by file name: (modules, names admitted from other modules)."""
    return {
        # the one link of the shared Admin modules to the family; the relay return runs on the held access of execute
        "family_ruckus.py": (planning, {"contextlib": frozenset(("ExitStack",))}),
    }


def path_rules(planning, execution):
    """Rules by path below the component."""
    return {}
