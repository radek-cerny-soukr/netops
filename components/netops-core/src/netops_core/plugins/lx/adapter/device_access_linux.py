"""Linux in the device access of the Admin (netops_admin.access.DeviceAccess calls this function with itself)."""

from __future__ import annotations

from netops_core.api import AccessError


def linux_command(access, command: str, *, check: bool = False) -> tuple:
    """Exit status, stdout and stderr of one exec request of the Linux write or check account (family_linux);
    the caller judges the status."""
    if access.device.platform != "linux":
        raise AccessError("a Linux command exists only on a Linux device")
    if check:
        rc, text = access._query(access.check_credential, command, any_status=True, with_status=True,
                               address=access.device.check_address or access.device.address)
    else:
        rc, text = access._query(access.credential, command, any_status=True, with_status=True)
    return rc, text, access.last_stderr
