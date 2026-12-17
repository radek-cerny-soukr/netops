"""Compatibility exports for Admin callers of the registered Fortinet adapter."""
from netops_admin import plugin_host

__getattr__ = plugin_host.shim("fortios_restore", "fortios",
    readers={
        "_build": (3, 'access'),
        "_check_reader": (0, 'access'),
        "_device_state": (0, 'access'),
        "_execute": (3, 'access'),
        "_serial_number": (0, 'access'),
        "_uptime": (0, 'access'),
        "_uptime_reading": (1, 'access'),
    })


def recover(runtime, record):
    current = plugin_host.resources("fortios-restore", "fortios", record["device"])
    return __getattr__("recover")(current, runtime, record)


def source_identity(runtime, device_name):
    current = plugin_host.resources("fortios-restore", "fortios", device_name)
    return __getattr__("source_identity")(current, runtime)


def run(runtime, device_name, request=None, *, expected_plan_sha256=None, verify=None):
    call = __getattr__("RestoreRequest")(runtime, request, expected_plan_sha256, verify)
    return plugin_host.plugin_call("fortios-restore", "fortios", call, target=device_name)


def _archive(path, key, identity, expected_serial):
    admin = plugin_host.operation_host("fortios-restore", "fortios")
    return __getattr__("_archive")(admin, path, key, identity, expected_serial)
