"""Compatibility exports for Admin callers of the registered Fortinet adapter."""
from netops_admin import plugin_host

__getattr__ = plugin_host.shim("fortios", "fortios",
    services={
        "_address_fields": 'requests',
        "_shown_attributes": 'requests',
        "_value": 'requests',
        "address_support": 'profiles',
        "canonical_value": 'requests',
        "phase2_update_lines": 'requests',
        "policy_support": 'profiles',
        "rename_support": 'profiles',
        "render_create": 'requests',
        "render_policy_create": 'requests',
        "render_update": 'requests',
        "safeguard_log_exposure_text": 'requests',
        "service_support": 'profiles',
        "shown_object": 'requests',
        "shown_registered": 'requests',
        "shown_switch_port": 'requests',
        "switch_port_state": 'requests',
    })


_Snapshot = plugin_host.exports("fortios").Snapshot


class Snapshot(_Snapshot):
    def __init__(self, text, firmware=None, *, vdom=None):
        with plugin_host.converting():
            super().__init__(text, firmware, requests=plugin_host.host().request, vdom=vdom)

    entries = plugin_host.converting()(_Snapshot.entries)
    policy_order = plugin_host.converting()(_Snapshot.policy_order)
    entry_state = plugin_host.converting()(_Snapshot.entry_state)
    references = plugin_host.converting()(_Snapshot.references)
    in_use = plugin_host.converting()(_Snapshot.in_use)
    rest_digest = plugin_host.converting()(_Snapshot.rest_digest)


def load(text, firmware, *, vdom=None):
    return Snapshot(text, firmware, vdom=vdom)
