"""Compatibility exports for Admin callers of the registered Fortinet adapter."""
from netops_admin import plugin_host

__getattr__ = plugin_host.shim("fortios_ntp", "fortios",
    services={
        "clock_checkpoint": 'host',
        "settle": 'host',
    },
    readers={
        "_cancel_before_write": (1, 'access'),
        "_pending_checkpoint": (1, 'access'),
        "_verified_side": (0, 'access'),
        "clock_checkpoint": (1, 'access'),
        "safeguard": (1, 'access'),
        "settle": (1, 'access'),
    })


def clock_checkpoint(runtime, access, record, plan, device, baseline, *, phase=None):
    return __getattr__("clock_checkpoint")(runtime, access, record, plan, device, baseline, phase=phase,
                                          exec_fortios=plugin_host.capability("execution", "fortios"))


def settle(runtime, access, record, plan, device, *, reason=None):
    return __getattr__("settle")(runtime, access, record, plan, device, reason=reason,
                                 exec_fortios=plugin_host.capability("execution", "fortios"))


class Clock(__getattr__("Clock")):
    def schedule(self, delay):
        with plugin_host.converting():
            return super().schedule(delay)
