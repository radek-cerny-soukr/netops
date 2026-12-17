"""Compatibility exports for Admin callers of the registered Fortinet adapter."""
from netops_admin import plugin_host

__getattr__ = plugin_host.shim("fortios_tab_services", "fortios",
    services={
        "range_prechecks": 'profiles',
    })
