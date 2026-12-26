"""Ruckus sessions of the Admin device access: the ZoneFlex CLI shell, the Unleashed session of an operation and its reads,
the login of a new user.

The role passes its time limits.
"""

from __future__ import annotations

from contextlib import ExitStack, contextmanager
from dataclasses import replace
import re
import time

from netops_core import firmware_warnings, session
from netops_core.api import AccessError, Rejected

from . import exec_ruckus
from ..plan import zoneflex_admin

BUSY_RETRY_SECONDS = 1.0


class ZoneFlexAdminShell:
    """One pinned ZoneFlex CLI session: the Core read commands and the registered family writes.

    A write is one set command of a registered Admin family (zoneflex_admin.writable)
    framed exactly like a Core read: the echo, an empty answer, OK and the prompt. Anything else is not a written
    change: an explicit CLI error is a refusal (rc 1), an answer without OK or with other text is unconfirmed (rc 2),
    and a lost answer raises SessionError; the compensation reads the actual state in each case."""

    def __init__(self, shell, host_key_fingerprint):
        self.shell = shell
        self.login = shell.login
        # the session reached the AP only through this pinned host key (Core refuses another key)
        self.host_key_fingerprint = host_key_fingerprint

    def run(self, command):
        is_snmp = isinstance(command, str) and " ".join(command.split()) == zoneflex_admin.SNMP_READ
        try:
            result = self.shell.run(command, additional_read=lambda query: re.fullmatch(
                rf"get interface {zoneflex_admin.CLIENT_WLAN}|get telnet|get http", query) is not None)
        except session.SessionError as exc:
            if is_snmp:
                raise session.SessionError("ZoneFlex SSH did not return SNMP contact and location", code=exc.code) from None
            raise
        if is_snmp:
            result = replace(result, stdout=zoneflex_admin.snmp_output(result.stdout))
        return result

    def inspect_identity(self):
        return self.shell.inspect_identity()

    def session_identity(self):
        """The model and serial number the AP of this session announced in its login banner (parsed by Core at
        login; no command is sent), or None when the banner named none."""
        banner = self.shell._banner
        return None if banner is None else (banner[0], banner[1])

    def write(self, command):
        return self.shell.write(command, zoneflex_admin.writable)

    def close(self):
        self.shell.close()


def check_ruckus_user_password(access, name, password, *, login_seconds):
    """Verify the new account in a separate pinned session without entering privileged mode."""
    from netops_core.vault import Credential

    address = access.device.address
    credential = Credential("ruckus-local-check", "password", password, login=name)
    try:
        with session.Session(address, access.device.port, None, credential, access._host_key(address),
                             legacy_ssh=access.device.legacy_ssh, timeout_seconds=login_seconds) as shell:
            return exec_ruckus.authenticate_local_user(shell, credential, login_seconds)
    except session.SessionError:
        return False


class Operation(dict):
    """An Unleashed operation: its open session by address and login, and what its commands need from the slow reads.

    firmware (show sysinfo) is read once, before the first write, and holds for the whole operation: every later login
    reaches the same pinned host key. configuration (show config) holds until the next write. written: the first write
    has ended, so a login waits for a busy privileged mode. check_reads: the check account reads the configuration that
    verifies that write."""

    firmware = None
    configuration = None
    written = False
    check_reads = False


@contextmanager
def ruckus_session(access, credential, address, *, login_seconds):
    """The privileged session of an account; yields its shell, whether an earlier command used it, and keep().

    Outside an operation it ends with the block. Within an operation keep() leaves it open for the next command of the
    same account and address. The AP admits one privileged user at a time (measured on an R610 with 200.15.6.212
    build 27: "A privileged user is already logged in."), so another account waits until the kept session is closed.
    A block that fails, or does not call keep(), closes the session: the next command logs in again.

    Before the first write a busy privileged mode is refused at once. After it the change is on the AP, so the login
    alone is repeated for login_seconds: a short session of another user must not stop the readback or the return."""
    idle, key = access._ruckus_idle, (address, credential.login)
    kept, shell = (idle or {}).pop(key, (None, None))
    if kept is None:
        close_ruckus_session(access)
    with kept or ExitStack() as stack:
        if kept is None:
            shell = _log_in(access, credential, address, stack, login_seconds, wait=idle is not None and idle.written)
        wanted = []
        yield shell, kept is not None, lambda: wanted.append(True)
        if wanted and idle is not None:
            idle[key] = (stack.pop_all(), shell)


def _log_in(access, credential, address, stack, login_seconds, *, wait):
    """A new privileged session on the stack. wait: a login that finds the privileged mode busy is closed and repeated."""
    deadline = time.monotonic() + login_seconds
    while True:
        with ExitStack() as attempt:
            shell = attempt.enter_context(session.Session(
                address, access.device.port, None, credential, access._host_key(address),
                legacy_ssh=access.device.legacy_ssh, timeout_seconds=login_seconds))
            try:
                exec_ruckus.login(shell, credential, login_seconds)
            except Rejected as exc:
                if not wait or exc.reason_codes != ["ruckus_privileged_session_busy"]:
                    raise
            else:
                stack.push(attempt.pop_all())
                return shell
        if time.monotonic() + BUSY_RETRY_SECONDS >= deadline:
            raise AccessError("another user stayed in the privileged mode (enable) of the access point")
        time.sleep(BUSY_RETRY_SECONDS)


def close_ruckus_session(access):
    """Close the session that the operation keeps, if any: the next command logs in again."""
    while access._ruckus_idle:
        _key, (stack, _shell) = access._ruckus_idle.popitem()
        stack.close()


def _ruckus_query(access, credential, address, command, with_status=False, *, login_seconds, query_seconds):
    """One read in the privileged session of the account (Unleashed has no exec channel).

    The session is kept only after an answer that starts with the echo of the command and ends with the prompt line, so
    no part of it can be left for the next command. A kept session whose answer lacks the echo is out of step."""
    user_listing = command.casefold().split()[:2] == ["show", "user"]
    seconds = query_seconds if access.read_seconds is None else min(query_seconds, access.read_seconds)
    try:
        with ruckus_session(access, credential, address, login_seconds=login_seconds) as (shell, used, keep):
            shell.send(command)
            _index, data = shell.expect([exec_ruckus.ENABLE_PROMPT], seconds)
            rows = data.replace(b"\r", b"").split(b"\n")
            echoed = rows[0].strip() == command.encode("utf-8")
            if used and not echoed:
                raise session.SessionError("the answer does not belong to the command")
            if echoed and rows[-1] == exec_ruckus.ENABLE_PROMPT:
                keep()
    except session.SessionError as exc:
        if user_listing:
            raise AccessError("Ruckus user listing did not return a complete answer") from None
        raise AccessError("query failed: %s" % exc) from None
    text = data.decode("utf-8", "replace")
    firmware_warnings.observe_cli(access.device.name, access.device.platform, command, 0, text)
    if user_listing:
        text = exec_ruckus.ruckus_users.redact_passwords(text)
    return (0, text) if with_status else text
