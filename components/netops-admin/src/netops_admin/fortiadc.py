"""Compatibility exports for Admin callers of the registered Fortinet adapter."""
from netops_admin import plugin_host

__getattr__ = plugin_host.shim("fortiadc", "fortiadc",
    readers={
        "_hostname": (0, 'access'),
        "read_ha": (0, 'access'),
        "read_health": (0, 'access'),
        "require_ha_write": (0, 'access'),
        "verify_ha_sync": (0, 'access'),
    })
