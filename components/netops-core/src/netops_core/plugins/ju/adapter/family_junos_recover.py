"""The Junos step of the Admin recover."""

from __future__ import annotations


def reboot(record):
    from . import junos_maintenance

    return record.get("kind") == junos_maintenance.KIND


def recover_reboot(runtime, device, record, *, now):
    from . import family_junos_clear

    return family_junos_clear._verify_junos_reboot(runtime, device, record, now=now)
