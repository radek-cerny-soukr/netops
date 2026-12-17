"""Compatibility exports for Admin callers of the registered Fortinet adapter."""
from netops_admin import plugin_host

__getattr__ = plugin_host.shim("schema_plan", "fortios",
    services={
        "_secret_refusal": 'host',
        "build": 'host',
        "verify": 'host',
    })
