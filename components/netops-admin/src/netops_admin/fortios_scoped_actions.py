"""Compatibility exports for Admin callers of the registered Fortinet adapter."""
from netops_admin import plugin_host

__getattr__ = plugin_host.shim("fortios_scoped_actions", "fortios",
    services={
        "undo_request": 'request',
    })
