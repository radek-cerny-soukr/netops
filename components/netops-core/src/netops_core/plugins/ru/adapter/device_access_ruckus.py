"""Ruckus (Unleashed and ZoneFlex) in the device access of the Admin.

The methods of the Admin's access (netops_admin.access.DeviceAccess) call these functions with itself as `access`;
the time limits come from the role. A refusal is an error of netops_core.api (the Admin converts it); an error of the
access itself passes unchanged. The modules of the plans and of the execution are imported on first use.
"""

from __future__ import annotations

from contextlib import contextmanager

from netops_core import hostkey, session, ssh
from netops_core.api import AccessError, Rejected
from netops_core.domain import Role
from netops_core.host import current_host

from ..identity import ruckus_zoneflex_ssh
from .dispatch_ruckus import PLATFORM

SNAPSHOT_PLATFORMS = ("ruckus",)
# The reads run in an interactive session, which an operation keeps for its next command (operation, _ruckus_query).
INTERACTIVE_READ_PLATFORMS = ("ruckus",)
# Unleashed has one administrator account in the lab: its check reads run in an independent session
SHARED_ACCOUNT_PLATFORMS = ("ruckus", "ruckus_zoneflex")


def secret_tag_key_applies(access, device) -> bool:
    """Only Unleashed access types with a key slot receive the secret tag key."""
    return getattr(device, "platform", None) == PLATFORM and hasattr(type(access), "secret_tag_key")


def snapshot(access) -> str:
    # the pty CLI has no exec channel and no configuration export: Admin composes the snapshot from the
    # identity and the WLAN listing (snapshot of the family's execution adapter)
    from . import exec_ruckus

    try:
        return exec_ruckus.snapshot(current_host(Role.ADMIN).execute.as_api(access))
    except Rejected:
        raise
    except Exception as exc:
        raise AccessError("snapshot collection failed: %s" % exc) from None


@contextmanager
def zoneflex_shell(access, *, check=False, query_seconds):
    """A pinned ZoneFlex session of the write account, or (check) a new independent session for readback."""
    from .access import ZoneFlexAdminShell

    credential = access.check_credential if check else access.credential
    address = (access.device.check_address or access.device.address) if check else access.device.address
    try:
        shell = ruckus_zoneflex_ssh.open_session(access.device, credential, address=address,
                                                 timeout_seconds=query_seconds)
    except (hostkey.HostKeyError, session.SessionError, ssh.SshError, OSError) as exc:
        raise AccessError("ZoneFlex pinned CLI session failed (%s)" % getattr(exc, "code", "unavailable")) from None
    admin_shell = ZoneFlexAdminShell(shell, access.device.host_key_fingerprint)
    try:
        yield admin_shell
    except BaseException:
        shell.close()
        raise
    else:
        try:
            shell.logout()
        except session.SessionError:
            pass


def check_ruckus_user_password(access, name, password):
    """DeviceAccess.check_ruckus_user_password: verify the new account in a separate pinned session."""
    from . import access as sessions

    return sessions.check_ruckus_user_password(
        access, name, password, login_seconds=current_host(Role.ADMIN).access.LOGIN_TIMEOUT_SECONDS)


@contextmanager
def operation(access):
    """An Unleashed operation: its commands share one privileged session, closed at the end."""
    from . import access as sessions

    access._ruckus_idle = sessions.Operation()
    try:
        yield access
    finally:
        close_session(access)
        access._ruckus_idle = None


def close_session(access):
    from . import access as sessions

    sessions.close_ruckus_session(access)


@contextmanager
def write_session(access):
    """The session of the write lines. It ends with them, so every later read (the readback of a change and of its
    return) logs in again and a configuration context left open by a refused line is never saved."""
    from . import access as sessions

    held = access._ruckus_idle
    held.configuration, held.check_reads = None, not held.written
    try:
        with sessions.ruckus_session(
                access, access.credential, access.device.address,
                login_seconds=current_host(Role.ADMIN).access.LOGIN_TIMEOUT_SECONDS) as (shell, _used, _keep):
            yield shell
    finally:
        # not earlier: the login of the first write is still refused at once
        held.written = True


def _ruckus_query(access, credential, address, command, with_status=False):
    """DeviceAccess._ruckus_query: one read in the privileged session of the account."""
    from . import access as sessions

    limits = current_host(Role.ADMIN).access
    return sessions._ruckus_query(
        access, credential, address, command, with_status,
        login_seconds=limits.LOGIN_TIMEOUT_SECONDS, query_seconds=limits.QUERY_TIMEOUT_SECONDS)


def strip_terminal_controls(text: str) -> str:
    from ..plan import ruckus

    return ruckus.strip_terminal_controls(text)
