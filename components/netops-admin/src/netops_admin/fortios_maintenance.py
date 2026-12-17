"""Compatibility exports for Admin callers of the registered Fortinet adapter."""
from copy import copy

from netops_admin import plugin_host

__getattr__ = plugin_host.shim("fortios_maintenance", "fortios",
    readers={
        "_aps": (0, 'access'),
        "_configuration_checksum": (0, 'access'),
        "_election_read": (0, 'access'),
        "_federated": (0, 'access'),
        "_federated_config_idle": (0, 'access'),
        "_flash": (0, 'access'),
        "_guard_gate": (0, 'access'),
        "_ha": (0, 'access'),
        "_ha_ages": (0, 'access'),
        "_identity": (0, 'access'),
        "_managed": (0, 'access'),
        "_management_path": (0, 'access'),
        "_member_management": (0, 'access'),
        "_own_session": (0, 'access'),
        "_read": (0, 'access'),
        "_require_own_session_only": (0, 'access'),
        "_sessions": (0, 'access'),
        "_set_ap_download": (0, 'access'),
        "_setting": (0, 'access'),
        "_staged": (0, 'access'),
        "_switch": (0, 'access'),
        "_topology": (0, 'access'),
        "_uptime": (0, 'access'),
    })


def recover(runtime, record):
    current = plugin_host.resources("fortios-maintenance", "fortios", record["device"])
    return __getattr__("recover")(current, runtime, record)


def run(runtime, device_name, action, request=None, *, expected_plan_sha256=None, change_id=None):
    # The plugin also opens the peer through the runtime during verification.
    current = copy(runtime)
    current.access_factory = plugin_host._service(runtime.access_factory)
    call = __getattr__("MaintenanceRequest")(current, action, request, expected_plan_sha256, change_id)
    return plugin_host.plugin_call("fortios-maintenance", "fortios", call, target=device_name)
