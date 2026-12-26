"""The Junos step of the Admin recover."""

from __future__ import annotations

from netops_admin import family_junos_clear, junos_maintenance


def reboot(record):
    return record.get("kind") == junos_maintenance.KIND


def recover_reboot(runtime, device, record):
    return family_junos_clear._verify_junos_reboot(runtime, device, record)
