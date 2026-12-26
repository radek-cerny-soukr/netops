"""Junos part of the Admin dispatch: the adapter, the kinds and the running reboot.

The shared parts call these functions at the place of each condition. The operation modules are imported on use."""

from __future__ import annotations

from netops_admin import family_junos_clear


def adapters():
    from netops_admin import exec_junos

    return {"junos": exec_junos}


def clear_kinds():
    from netops_admin import junos_clear

    return {"junos": junos_clear.KIND}


def irreversible_kinds():
    from netops_admin import junos_maintenance

    return (junos_maintenance.KIND,)


def verify_reboot(runtime, device, record):
    return family_junos_clear._verify_junos_reboot(runtime, device, record)


def running_check(record):
    """The function that ends a running reboot, None for every other record. The role holds both locks for it."""
    from netops_admin import junos_maintenance

    if record.get("kind") == junos_maintenance.KIND and record.get("status") == "running":
        return verify_reboot
    return None
