"""Compatibility exports for Admin callers of the registered Fortinet adapter."""
from netops_admin import plugin_host

__getattr__ = plugin_host.shim("schema_runtime", "fortios",
    services={
        "Access": 'host',
        "_doctor": 'host',
        "_text": 'host',
        "build": 'host',
        "doctor": 'host',
        "read_plan": 'host',
        "snapshot_after": 'host',
        "undo_request": 'host',
        "verify": 'host',
    },
    readers={
        "_no_guards": (0, 'access'),
    })


def audit_snapshot(plan, text, policy, required_table=None, prior=None):
    return __getattr__("audit_snapshot")(plan, text, policy, required_table, prior,
                                         engine=plugin_host.native("schema.engine"))


def after_audit(plan, before, text, policy):
    return __getattr__("after_audit")(plan, before, text, policy, engine=plugin_host.native("schema.engine"))


def doctor(runtime, device, report):
    return __getattr__("doctor")(runtime, device, report, engine=plugin_host.native("schema.engine"))
