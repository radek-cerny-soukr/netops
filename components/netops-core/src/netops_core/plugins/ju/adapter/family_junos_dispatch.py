"""Junos part of the Admin dispatch: the adapter, the kinds and the running reboot.

The shared parts call these functions at the place of each condition. The operation modules are imported on use."""

from __future__ import annotations


def adapters():
    from . import exec_junos

    return {"junos": exec_junos}


def clear_kinds():
    from . import junos_clear

    return {"junos": junos_clear.KIND}


def irreversible_kinds():
    from . import junos_maintenance

    return (junos_maintenance.KIND,)


def verify_reboot(runtime, device, record, *, now):
    from . import family_junos_clear

    return family_junos_clear._verify_junos_reboot(runtime, device, record, now=now)


def running_check(record, *, verify_reboot):
    """The function that ends a running reboot, None for every other record. The role holds both locks for it."""
    from . import junos_maintenance

    if record.get("kind") == junos_maintenance.KIND and record.get("status") == "running":
        return verify_reboot
    return None
