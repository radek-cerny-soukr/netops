"""The import rules for the Admin's use of the Linux plugin P/lx, read by check_gates.py.

LAYERS lists what each Admin module takes from the plugin through plugin_host.lx_layer;
file_rules and path_rules add no further rules.
"""

# (Admin module, layer package or module below P/lx, admitted names) of each plugin_host.lx_layer call.
LAYERS = (
    ("family_linux.py", "adapter", ("linux_admin",)),
    ("family_linux.py", "plan", ("linux_network",)),
)


def file_rules(planning, execution, acli_error):
    """Rules by file name: (modules, names admitted from other modules)."""
    return {}


def path_rules(planning, execution):
    """Rules by path below the component."""
    return {}
