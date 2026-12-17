"""Compatibility exports for Admin callers of the registered Fortinet adapter."""
from netops_admin import plugin_host

__getattr__ = plugin_host.shim("fortios_tab_admin", "fortios",
    readers={
        "_observe_independent": (0, 'access'),
        "_observe_sessions": (0, 'access'),
        "api_checksum": (0, 'access'),
        "api_events": (0, 'access'),
        "path_prechecks": (0, 'access'),
        "verify_api_change": (0, 'access'),
        "verify_management_inventory": (0, 'access'),
    })
