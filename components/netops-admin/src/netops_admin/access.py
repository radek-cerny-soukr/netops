from __future__ import annotations

from contextlib import ExitStack, contextmanager, nullcontext
import errno
from logging import getLogger
import re
import time
from secrets import token_hex
from socket import SOCK_STREAM, getaddrinfo

from netops_core import firmware_warnings, session_steps, ssh_collection, transport_access
from netops_core.api import CollectError
from netops_core.host import role_callback
from netops_core.session_steps import (
    LINGER_MAX_SECONDS, PASSWORD_FRAGMENT_BYTES, _answer, _line_seconds,
    _linger_disconnect, _login_anchor, _where,
)
from netops_admin import plugin_host
from netops_core import hostkey, prompt, session, ssh, vault
from netops_admin.errors import ADMIN_CONFIGURATION_INVALID, Rejected
from netops_core.validation import unprintable_character

_fortinet_access = plugin_host.family_layer("fortios", "adapter.device_access_fortinet")
_extreme_access = plugin_host.family_layer("exos", "adapter.device_access_extreme")
_fabric_engine_shell = plugin_host.xt_layer("adapter.shell_fabric_engine")
_linux_access = plugin_host.family_layer("linux", "adapter.device_access_linux")
_ruckus_access = plugin_host.family_layer("ruckus", "adapter.device_access_ruckus")
family_eos_device_access = plugin_host.family_layer("eos", "adapter.family_eos_device_access")
family_junos_device_access = plugin_host.family_layer("junos", "adapter.family_junos_device_access")
_eos_accounts = plugin_host.family_layer("eos", "adapter.aacct")
_junos_accounts = plugin_host.family_layer("junos", "adapter.aacct")
COLLECT_LAYERS = _extreme_access.COLLECT_LAYERS
QUERY_TIMEOUT_SECONDS = 60.0
SHARED_SSH_IDLE_SECONDS = 20
SSH_REFUSAL_PROBE_SECONDS = 4.0
SNAPSHOT_TIMEOUT_SECONDS = 180.0
LOGIN_TIMEOUT_SECONDS = 30.0
PASSWORD_PROMPT = b"password:"
# a "linger" step waits for a pattern that never matches: only the end of the session or the time ends it
LINGER_NEVER = re.compile(rb"(?!)")
JUNOS_ENCRYPTED_VALUE = family_junos_device_access.JUNOS_ENCRYPTED_VALUE
_fortios_missing = _fortinet_access._fortios_missing
_enter, _leave = _fortinet_access._enter, _fortinet_access._leave
HOSTNAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
CLI_PROMPT = rb"[^\r\n]{1,127}[#>] ?"
HELD_LOGIN_QUIET_SECONDS = 0.05
LOGOUT_SECONDS = 2.0
PAGER = re.compile(rb"--[ \t]*More[ \t]*--[ \t\x08]*\Z", re.I)
# What the SSH client prints into its terminal when the device refuses the connection.
CLIENT_REFUSED = re.compile(
    rb"(?m)^(?:ssh: connect to host [^\r\n]*: Connection refused"
    rb"|(?:kex|ssh)_exchange_identification: (?:Connection closed by remote host|read: Connection reset by peer))\r?$")
_LOGGER = getLogger(__name__)


def _cs():
    return plugin_host.cisco_layer("adapter.aacct")


def _shared(platforms):
    return (*family_junos_device_access.SHARED_SSH_PLATFORMS,
            *family_eos_device_access.SHARED_SSH_PLATFORMS,
            *platforms, *_extreme_access.SHARED_SSH_PLATFORMS)


# IOS and IOS XE close the SSH transport after the first exec channel.
def _multiplexed(platforms):
    return (*family_junos_device_access.MULTIPLEXED_SSH_PLATFORMS,
            *family_eos_device_access.MULTIPLEXED_SSH_PLATFORMS,
            *platforms, *_extreme_access.MULTIPLEXED_SSH_PLATFORMS)


@plugin_host.dispatch_table
def _held_families():
    return {platform: family for family in (family_eos_device_access, _cs().access___HELD_FAMILIES)
            for platform in family.HELD_READ_PLATFORMS}


@plugin_host.dispatch_table
def _session_listings():
    return (*family_eos_device_access.SESSION_LISTINGS, *_cs().access__SESSION_LISTINGS,
            *_extreme_access.SESSION_LISTINGS)


@plugin_host.dispatch_table
def _snapshot_families():
    return (family_eos_device_access, _cs().access___SNAPSHOT_FAMILIES, family_junos_device_access, _ruckus_access)


def __getattr__(name):
    """Keep the original table exports without importing the device adapter at startup."""
    if name == "SHARED_SSH_PLATFORMS":
        return _shared(_cs().access__SHARED_SSH_PLATFORMS)
    if name == "MULTIPLEXED_SSH_PLATFORMS":
        return _multiplexed(_cs().access__MULTIPLEXED_SSH_PLATFORMS)
    if name == "SESSION_LISTINGS":
        return _session_listings()
    if name == "_SNAPSHOT_FAMILIES":
        return _snapshot_families()
    if name == "_HELD_FAMILIES":
        return _held_families()
    raise AttributeError(name)


def _password_credential(name, *, login):
    import os

    return vault.Credential(name, "password", os.environ.get("NETOPS_BACKUP_PASSWORD", ""), login=login)


@contextmanager
def _locked_directory(directory):
    import fcntl
    import os

    fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        yield
    finally:
        os.close(fd)


def backup_services():
    """Host callbacks for local backup storage and the pinned SSH session."""
    import datetime
    import os
    from . import backup

    return dict(
        checked_pin=hostkey.checked_pin, scan=hostkey.scan, run_command=ssh.run_command,
        password_credential=_password_credential, locked_directory=_locked_directory,
        candidates=lambda directory: directory.iterdir(), modified_ns=lambda candidate: candidate.lstat().st_mtime_ns,
        remove=lambda candidate: candidate.unlink(), now_utc=lambda: datetime.datetime.now(datetime.timezone.utc),
        read_private=lambda path, maximum: backup.read_private(path, maximum, owner=os.getuid()))


class AccessError(Exception):
    def __init__(self, message, accepted_lines=0):
        super().__init__(message)
        self.accepted_lines = accepted_lines


TransportSSHConnectionRefused = transport_access.SSHConnectionRefused


class SSHConnectionRefused(TransportSSHConnectionRefused, AccessError):
    def rejection(self):
        return plugin_host.to_role(super().rejection())


fortiadc_audit_rejected = _fortinet_access.fortiadc_audit_rejected
fortios_version_record = _fortinet_access.fortios_version_record


class AuditSessionLost(AccessError):
    """The write session of the operation is closed or its login failed earlier: no audit read and no new login.

    ``failure`` names the fixed class of the read that closed it (Core closes the shell when run() fails), or
    "session-lost" when the session was already gone."""

    def __init__(self, failure="session-lost"):
        super().__init__(_fortinet_access.AUDIT_SESSION_LOST)
        self.failure = failure


@contextmanager
def _entered(context):
    """A context of a plugin: a refusal to open it leaves as the Admin error. The block runs outside the plugin call."""
    with plugin_host.converting():
        value = context.__enter__()
    with ExitStack() as stack:
        stack.push(context)
        yield value


def _converted(function):
    """A function that a plugin returned or a method of its class: its refusal leaves as the Admin error."""
    def call(*args, **kwargs):
        with plugin_host.converting():
            return function(*args, **kwargs)
    return call


def _refusing(function):
    """A method of a plugin class that a plugin calls too: there its refusal stays the error of netops_core.api."""
    return role_callback(_converted(function))


def operation(access):
    return access.operation() if isinstance(access, DeviceAccess) else nullcontext(access)


def fresh_ssh_readback(access):
    """Also through an access that wraps the DeviceAccess (an RF channel of IOS XE, a policy file of EXOS)."""
    reset = getattr(access, "fresh_ssh_readback", None)
    if reset is not None:
        try:
            reset()
        except Exception as exc:
            _LOGGER.warning("SSH readback reset failed (%s)", type(exc).__name__)


def observed_model(device_name):
    """The model that the identity reads of the current result observed for the device (Core firmware warnings)."""
    return firmware_warnings.observed_model(device_name)


class FabricEngineAdminShell(_fabric_engine_shell.FabricEngineAdminShell):
    """The ACLI channel of the plugin. A refusal of these methods is the Admin error in the role and the error of
    netops_core.api inside a plugin call."""

    read_startup = _refusing(_fabric_engine_shell.FabricEngineAdminShell.read_startup)
    run_config = _refusing(_fabric_engine_shell.FabricEngineAdminShell.run_config)
    run_interactive_config = _refusing(_fabric_engine_shell.FabricEngineAdminShell.run_interactive_config)
    recover_config = _refusing(_fabric_engine_shell.FabricEngineAdminShell.recover_config)
    configure = _refusing(_fabric_engine_shell.FabricEngineAdminShell.configure)


class _HeldSession:
    """An interactive CLI session that an operation keeps for the reads of one account.

    The page length and width set here hold for this session only. After every answer a comment line with a random
    mark is sent: the device echoes it right behind its prompt, so an answer that only looked finished (a line of it
    equals the prompt) is an error and never a shorter answer."""

    def __init__(self, shell, setup, seconds):
        self.shell, self.in_step = shell, True
        index, _data = shell.expect([re.compile(rb"(?:\A|[\r\n])" + CLI_PROMPT + rb"\Z"), CLIENT_REFUSED], seconds,
                                    quiet_seconds=HELD_LOGIN_QUIET_SECONDS)
        if index == 1:
            raise SSHConnectionRefused()
        self.prompt = self._marked(seconds)
        for command in setup:
            if re.search(rb"(?m)^[ \t]*%", self.read(command, seconds)):
                raise session.SessionError("the device refused %s" % command)

    def _marked(self, seconds) -> bytes:
        """The prompt behind the echo of a new mark; anything else in front of the echo is an error."""
        mark = "!netops-" + token_hex(6)
        self.shell.send(mark)
        _index, data = self.shell.expect(
            [re.compile(mark.encode("ascii") + rb"\r*\n\r?" + CLI_PROMPT + rb"\Z")], seconds)
        echo, _newline, prompt = data.partition(b"\n")
        if echo.rstrip(b"\r") != mark.encode("ascii"):
            raise session.SessionError("the session is out of step")
        return prompt.removeprefix(b"\r")

    def step(self, seconds) -> None:
        """Prove the prompt again after someone else used the session (a write, a group of reads)."""
        if not self.in_step:
            if self._marked(seconds) != self.prompt:
                raise session.SessionError("the session did not return to its prompt")
            self.in_step = True

    def read(self, command, seconds) -> bytes:
        """The answer between the echoed command and the prompt, with the line ends of the terminal."""
        self.step(seconds)
        self.shell.send(command)
        index, data = self.shell.expect([re.compile(rb"\n\r?" + re.escape(self.prompt) + rb"\Z"), PAGER], seconds)
        if index == 1:
            raise session.SessionError("the answer is paged", code="page_limit")
        if self._marked(seconds) != self.prompt:
            raise session.SessionError("the session did not return to its prompt")
        echo, _newline, body = data.partition(b"\n")
        if echo.rstrip(b"\r") != command.encode("utf-8"):
            raise session.SessionError("the device did not echo the command")
        return body.removesuffix(self.prompt).removesuffix(b"\r")


class DeviceAccess(_fortinet_access.SessionState):
    _ssh_connections = None
    # The kept interactive sessions of the operation by (address, login); None marks an account whose session failed.
    _held = None
    # Ruckus Unleashed: the open session that the operation keeps for its next command; None outside an operation
    _ruckus_idle = None
    read_seconds = None
    # An absolute budget shared by the individual SSH queries in a bounded readback.
    read_time_left = None
    last_stderr = ""
    # set only for an adapter that watches its on-device timer (TIMER_WATCH: IOS, IOS XE, NX-OS and Junos; Junos
    # through its line_guard_for, see execute.py): a callable that answers whether the next configuration line may
    # still be sent; None (every other platform) sends every line as before
    line_guard = None
    # the answers of the lines of the last apply (decoded, in order); an adapter that needs the output of its own
    # session as evidence (IOS: the archive named by "configure terminal revert timer") reads them
    last_answers = ()
    # set only by an adapter that notes what its own session created (NX-OS safeguard installation): called with the
    # number and the decoded answer of every line the device accepted, right after it; None (every other platform
    # and every other session) calls nothing
    line_answered = None
    # For interactive SSH batches, called with the line number after send and before waiting for its answer.
    # FortiOS calls it without an argument after sending the first line of an apply.
    line_sent = None
    # The HMAC key of the FortiOS secret tags (execute.Runtime sets it from the state directory); without
    # it a FortiOS read is still redacted, but its secret_digest is None
    secret_tag_key = None

    def __init__(self, device):
        self.device = device
        try:
            store = vault.load(device.vault, names=[device.credential, device.check_credential])
            self.credential = store.credential(device.credential)
            self.check_credential = store.credential(device.check_credential)
            _fortinet_access.keep_redaction_values(self)
        except Exception as exc:
            raise AccessError("the credentials cannot be loaded (%s)" % type(exc).__name__) from None
        if self.check_credential.login == self.credential.login and device.platform not in _ruckus_access.SHARED_ACCOUNT_PLATFORMS:
            raise AccessError("the check credential logs in with the write account")
        self._host_key_lines = {}
        self.last_stderr = ""

    def fabric_engine_shell(self, *, check=False):
        return _entered(_extreme_access.fabric_engine_shell(self, check=check, shell_class=FabricEngineAdminShell,
                                                            query_seconds=QUERY_TIMEOUT_SECONDS))

    def zoneflex_shell(self, *, check=False):
        return _entered(_ruckus_access.zoneflex_shell(self, check=check, query_seconds=QUERY_TIMEOUT_SECONDS))

    def fabric_engine_account_login(self, login, password):
        return _extreme_access.fabric_engine_account_login(self, login, password)

    def fabric_engine_account_login_refused(self, login, password):
        return _extreme_access.fabric_engine_account_login_refused(self, login, password)

    @property
    def _session_family(self):
        """The module of the family whose operation holds one interactive session per account, None for exec reads."""
        return _fortinet_access if _fortinet_access._is_fortinet(self) else None

    @contextmanager
    def operation(self):
        if ((self.device.platform in _multiplexed(_cs().access__DeviceAccess_operation(self))
             or self.device.platform in _held_families())
                and self._ssh_connections is None):
            ssh._abandoned_removed()
            self._ssh_stack = ExitStack()
            self._ssh_connections, self._held = {}, {}
            self._ssh_reopen, self._check_read = set(), set()
            self._ssh_replacements_left = _junos_accounts.access__DeviceAccess_operation()
            try:
                yield self
            finally:
                self._close_ssh_connections()
                self._ssh_connections = self._held = None
            return
        if self.device.platform in _ruckus_access.INTERACTIVE_READ_PLATFORMS and self._ruckus_idle is None:
            with _ruckus_access.operation(self):
                yield self
            return
        if self._session_family is None or self._fortinet_shells is not None:
            yield self
            return
        with self._session_family.operation(self):
            yield self

    def _ssh_connection(self, credential, address):
        if (self._ssh_connections is None or self.device.platform not in _multiplexed(
                _cs().access__DeviceAccess__ssh_connection(self, credential, address))):
            return None
        if not self._enrolled(credential):
            # The proof of a changed or managed account needs a login of its own.
            return None
        key = (address, credential.login)
        connection = self._ssh_connections.get(key)
        if key in self._ssh_connections and connection is None:
            return None
        if connection is not None:
            if connection.target is None or connection.connected:
                return connection
            replacement = _junos_accounts.access__DeviceAccess_ssh_connection(plugin_host.as_api(self))
            if replacement is False:
                return connection
            if replacement is None:
                if key in self._ssh_reopen:
                    # Some servers close a working transport after its last channel.
                    self._ssh_connections[key] = None
                    return None
                self._ssh_reopen.add(key)
        connection = self._ssh_stack.enter_context(ssh.command_session(persist_seconds=SHARED_SSH_IDLE_SECONDS))
        self._ssh_connections[key] = connection
        return connection

    def fresh_ssh_readback(self):
        # Verify that both accounts can still log in after the change, then reuse their new connections.
        if self._ssh_connections is not None:
            self._close_ssh_connections()
        if self._ruckus_idle:
            _ruckus_access.close_session(self)

    def _enrolled(self, credential) -> bool:
        return credential is self.credential or credential is self.check_credential

    def _close_ssh_connections(self):
        for key in list(self._held):
            self._drop_held(key)
        self._held.clear()
        try:
            self._ssh_stack.close()
        except Exception as exc:
            _LOGGER.warning("SSH connection cleanup failed (%s)", type(exc).__name__)
        finally:
            self._ssh_connections.clear()
            self._ssh_reopen.clear()
            self._check_read.clear()

    def _drop_held(self, key, failed=False):
        held = self._held.pop(key, None)
        if failed:
            self._held[key] = None
        if held is not None:
            try:
                held.shell.close()
            except Exception as exc:
                _LOGGER.warning("SSH session cleanup failed (%s)", type(exc).__name__)

    def _open_held(self, credential, address):
        family = _held_families()[self.device.platform]
        # Only a further channel of a connection that already answered; the connection itself starts with an exec read.
        control = self._ssh_connections.get((address, credential.login))
        shell = session.Session(
            address, self.device.port, None, credential, self._host_key(address), legacy_ssh=self.device.legacy_ssh,
            timeout_seconds=LOGIN_TIMEOUT_SECONDS, **({"session": control} if control is not None else {"keepalive": True}),
        )
        try:
            return _HeldSession(shell, family.HELD_SETUP[self.device.platform], self._read_limit(LOGIN_TIMEOUT_SECONDS))
        except BaseException:
            shell.close()
            raise

    def _held_session(self, credential, address):
        """The kept session of the account at its prompt; a lost one is opened again before anything is sent."""
        key = (address, credential.login)
        held = self._held.get(key)
        if held is not None:
            try:
                held.step(self._read_limit(LOGIN_TIMEOUT_SECONDS))
                return held
            except session.SessionError:
                self._drop_held(key)
        held = self._held[key] = self._open_held(credential, address)
        return held

    @contextmanager
    def _held_shell(self, credential, address):
        """Lend the terminal of the kept session; the next use proves its prompt again."""
        try:
            held = self._held_session(credential, address)
            held.in_step = False
            yield held.shell
        except session.SessionError:
            self._drop_held((address, credential.login))
            raise

    def _leave_other_sessions(self, key):
        """Log out the other sessions of the operation before the device lists its sessions: they are not sessions of
        someone else. Every login ends before its connection closes, so the device no longer counts it."""
        shared = self.device.platform in _multiplexed(_cs().access__MULTIPLEXED_SSH_PLATFORMS)
        for other, held in list(self._held.items()):
            if held is not None and (shared or other != key):
                try:
                    held.shell.send("exit")
                    held.shell.expect([LINGER_NEVER], LOGOUT_SECONDS)
                except session.SessionError:
                    pass  # the end of the session is the answer
                self._drop_held(other)
        for other, connection in list(self._ssh_connections.items()):
            if other != key and connection is not None:
                try:
                    connection.close()
                except Exception as exc:
                    _LOGGER.warning("SSH connection cleanup failed (%s)", type(exc).__name__)
                del self._ssh_connections[other]
                self._ssh_reopen.discard(other)

    def _listing_without_own(self, credential, address, command, limit):
        """The session list read in the kept session of the account, without the other kept sessions of the operation.

        Each kept session reads the list itself and is known by the row the device marks as its own (account, line and
        process), so a session of someone else stays in the list even under the same account. None when a session does
        not name itself: then the caller logs the sessions out."""
        family, key = _held_families().get(self.device.platform), (address, credential.login)
        if (self.device.platform not in getattr(family, "SELF_NAMING_PLATFORMS", ())
                or self._held.get(key) is None):
            return None
        own = set()
        for other in [*(other for other, held in self._held.items() if held is not None and other != key), key]:
            try:
                body = self._held[other].read(command, self._read_limit(limit))
            except session.SessionError:
                self._drop_held(other)
                return None
            answer = family.exec_answer(self.device.platform, command, body)
            text = "" if answer is None else answer[1].decode("utf-8", "replace")
            named = family.own_session(text)
            if named is None:
                return None
            if other != key:
                own.add(named)
        text = family.without_sessions(text, own)
        return ssh.Result(rc=0, stdout=text.encode("utf-8"), said="", started_at="", finished_at="", stderr=b"")

    def _held_read(self, credential, address, command, limit):
        """The result of a show or dir command read in the kept session of the account.

        None leaves the command to an exec channel: outside an operation, for the first read of a shared connection,
        for an answer that the exec channel words differently and after a failure of the kept session. A lost session
        is replaced once; the command is a read, a write never comes here."""
        platform = self.device.platform
        family = _held_families().get(platform)
        if family is None or self._held is None or not self._enrolled(credential) or not command.startswith(
                ("show ", "dir ")):
            return None
        key = (address, credential.login)
        shared = platform in _multiplexed(_cs().access__MULTIPLEXED_SSH_PLATFORMS)
        if command in _session_listings() and shared:
            return None
        if shared and (family.exec_only(command) or key not in self._ssh_reopen or self._ssh_connections.get(key) is None
                       or key in self._held and self._held[key] is None):
            return None
        if (credential is self.check_credential and platform in getattr(family, "SELF_NAMING_PLATFORMS", ())
                and key not in self._held and key not in self._check_read):
            # The check account mostly reads once more: an exec channel is shorter than the login of a kept session.
            self._check_read.add(key)
            return None
        kept = self._held.get(key) is not None
        while True:
            try:
                body = self._held_session(credential, address).read(command, self._read_limit(limit))
                break
            except session.SessionError as exc:
                self._drop_held(key, failed=shared)
                if exc.code == "timeout":
                    raise AccessError("query failed: %s" % exc) from None
                if shared:
                    return None
                if not kept:
                    raise AccessError("query failed: %s" % _session_failure(address, exc)) from None
                kept = False
            except ssh.SshError:
                return None
        answer = family.exec_answer(platform, command, body)
        if answer is None:
            return None
        rc, stdout = answer
        return ssh.Result(rc=rc, stdout=stdout, said="", started_at="", finished_at="", stderr=b"")

    def _fortinet(self, credential, address=None):
        return _entered(_fortinet_access._fortinet(self, credential, address, login_seconds=LOGIN_TIMEOUT_SECONDS))

    def fortios_login_times(self):
        return _fortinet_access.fortios_login_times(self)

    def fortios_rescue(self, rescue):
        return _entered(_fortinet_access.fortios_rescue(self, rescue, login_seconds=LOGIN_TIMEOUT_SECONDS))

    def fortios_managed_path(self, address, *, check=False):
        return _entered(_fortinet_access.fortios_managed_path(self, address, check=check,
                                                              login_seconds=LOGIN_TIMEOUT_SECONDS))

    def space_fortios_login(self, *, check=False, fresh=False, deadline=None):
        return _fortinet_access.space_fortios_login(self, check=check, fresh=fresh, deadline=deadline)

    def fresh_fortios_query(self, command, *, check=False, allow_missing=False):
        return _fortinet_access.fresh_fortios_query(self, command, check=check, allow_missing=allow_missing,
                                                    login_seconds=LOGIN_TIMEOUT_SECONDS)

    def renew_lost_session(self) -> bool:
        return _fortinet_access.renew_lost_session(self)

    def write_session_lost(self) -> bool:
        return _fortinet_access.write_session_lost(self)

    def fortiadc_session_logins(self):
        return _fortinet_access.fortiadc_session_logins(self)

    def fortiadc_audit_read(self):
        return _fortinet_access.fortiadc_audit_read(self, login_seconds=LOGIN_TIMEOUT_SECONDS,
                                                    plugin_call=plugin_host.plugin_call)

    def _host_key(self, address=None) -> str:
        address = address or self.device.address
        # A configured host_key (an OpenSSH public key whose SHA-256 is the pin, checked by the configuration) builds
        # the known-hosts line without contacting the device. ExtremeXOS uses it too since 1.0.18: the scan asks one key
        # type per ssh-keyscan connection, and a switch with only an RSA host key logs every other type as a failed
        # key exchange (exsshd.RejctConnKeyExchgFail, measured on X435-8P-4S); without host_key the scan stays.
        if self._session_family is not None or (
                self.device.platform in (*_shared(_cs().access__DeviceAccess__host_key(self, address)),
                                         *_extreme_access.PINNED_KEY_PLATFORMS)
                and getattr(self.device, "host_key", None)):
            try:
                return hostkey.pinned_line(address, self.device.port, self.device.host_key_fingerprint,
                                           getattr(self.device, "host_key", None))
            except hostkey.HostKeyError as exc:
                raise AccessError("host key check failed: %s" % exc) from None
        if address not in self._host_key_lines:
            try:
                self._host_key_lines[address] = hostkey.scan(
                    address, self.device.port, self.device.host_key_fingerprint, self._read_limit(QUERY_TIMEOUT_SECONDS),
                    legacy=self.device.legacy_ssh,
                )
            except hostkey.HostKeyError as exc:
                if (isinstance(exc, hostkey.HostKeyUnavailable)
                        and self.device.platform in _shared(_cs().access__DeviceAccess__host_key(self, address))):
                    diagnostic = exc.diagnostic
                    if not diagnostic:
                        seconds = SSH_REFUSAL_PROBE_SECONDS
                        if self.read_time_left is not None:
                            seconds = min(seconds, self.read_time_left() - 2)
                        if seconds >= 1:
                            diagnostic = hostkey.unavailable_said(address, self.device.port, seconds,
                                                                  legacy=self.device.legacy_ssh)
                    if diagnostic and ssh.reason(diagnostic) in ("the device refused the connection",
                                                                 "the device closed the connection"):
                        raise SSHConnectionRefused() from None
                raise AccessError("host key check failed: %s" % exc) from None
        return self._host_key_lines[address]

    def snapshot(self) -> str:
        for family in _snapshot_families():
            if self.device.platform in family.SNAPSHOT_PLATFORMS:
                with plugin_host.converting():
                    return family.snapshot(self)
        if self._session_family is not None:
            return self._session_family.snapshot(self)
        connection = self._ssh_connection(self.credential, self.device.address)
        try:
            taken, _events = ssh_collection.collect_ssh(
                _extreme_access.snapshot_layers(self, COLLECT_LAYERS), self.device.name, self.device.platform,
                self.device.address, self.device.port,
                self.credential, self.device.host_key_fingerprint, legacy_ssh=self.device.legacy_ssh,
                timeout=SNAPSHOT_TIMEOUT_SECONDS, host_key=getattr(self.device, "host_key", None),
                **({} if connection is None else {"session": connection}),
            )
        except CollectError as exc:
            raise AccessError("snapshot collection failed: %s" % exc) from None
        if connection is not None:
            self._ssh_reopen.add((self.device.address, self.credential.login))
        with plugin_host.converting():
            _extreme_access.require_complete(self, taken)
        return taken.text

    def snapshot_for_audit(self):
        return _fortinet_access.snapshot_for_audit(self)

    def _require_vdom(self, shell, domain):
        return _fortinet_access._require_vdom(self, shell, domain)

    def _profile_read(self, shell, command, limit, keep_refusal):
        return _fortinet_access._profile_read(self, shell, command, limit, keep_refusal)

    def query(self, command: str) -> str:
        return self._query(self.credential, command)

    def raw_query(self, command: str) -> str:
        """The unredacted answer of a FortiOS show of the write account, only for the internal checks of exec_fortios
        whose result is a verdict (the own safeguard objects netops-sg-*, the audit gate); never shown or kept."""
        return self._query(self.credential, command, raw=True)

    def diagnose_query(self, command: str) -> str:
        return self._query(self.credential, command, with_stderr=True)

    def query_status(self, command: str) -> tuple:
        """Exit status and stdout answer of a write-account query; the caller judges the status.

        The stderr of the exec call is not part of the answer: the SSH client of the runtime image writes its own
        warnings there (for example that the key exchange is not post-quantum, ref admin-exos-184 N01), and EXOS
        answers on stdout. The cleaned stderr is kept in ``last_stderr`` for diagnostics and for callers that
        require an empty stderr, such as the Junos check of an empty BGP group.
        """
        return self._query(self.credential, command, any_status=True, with_status=True)

    def resolve_addresses(self, address: str) -> set[str]:
        # The resolver would cut a name off at a NUL (CVE-2026-116566); the configuration refuses one already.
        if not isinstance(address, str) or unprintable_character(address) is not None:
            raise OSError(errno.EINVAL, "the address holds a control character")
        return {entry[4][0] for entry in getaddrinfo(address, None, type=SOCK_STREAM)}

    def login_query_status(self, login: str, password: str, command: str) -> tuple:
        """Exit status and answer of one command in a new SSH session of another account of the switch (the fresh
        login of an ExtremeXOS account Admin manages, exos_aaa); the password comes from the vault entry of the plan
        and exists only in this credential object, never in an answer or an error."""
        if self.device.platform not in _extreme_access.MANAGED_LOGIN_PLATFORMS:
            raise AccessError(_extreme_access.MANAGED_LOGIN_REFUSED)
        credential = vault.Credential(name="managed-account", kind="password", value=password, login=login)
        return self._query(credential, command, any_status=True, with_status=True)

    def linux_command(self, command: str, *, check: bool = False) -> tuple:
        return _linux_access.linux_command(self, command, check=check)

    def check_query(self, command: str) -> str:
        return self._query(self.check_credential, command, any_status=True,
                           address=self.device.check_address or self.device.address)

    def check_query_status(self, command: str, *, suppress_login_banner: bool = False) -> tuple:
        options = {"suppress_login_banner": True} if suppress_login_banner else {}
        return self._query(self.check_credential, command, any_status=True, with_status=True,
                           address=self.device.check_address or self.device.address, **options)

    def cisco_password_query(self, login, password, command):
        return _cs().access__DeviceAccess_cisco_password_query(self, login, password, command)

    def own_query(self, command: str, check: bool = False) -> str:
        if check:
            return self._query(self.check_credential, command, any_status=True, with_stderr=True,
                               address=self.device.check_address or self.device.address)
        return self._query(self.credential, command, any_status=True, with_stderr=True)

    def _fortinet_read(self, shell, command, seconds, *, keep_refusal=False, capture_max_bytes=None):
        return _fortinet_access._fortinet_read(self, shell, command, seconds, keep_refusal=keep_refusal,
                                               capture_max_bytes=capture_max_bytes)

    def _query(self, credential, command: str, any_status: bool = False, address=None,
               with_stderr: bool = False, with_status: bool = False, raw: bool = False, *,
               suppress_login_banner: bool = False):
        address = address or self.device.address
        if self.device.platform in _ruckus_access.INTERACTIVE_READ_PLATFORMS:
            return self._ruckus_query(credential, address, command, with_status)
        limit = _junos_accounts.access__DeviceAccess_query("limit", self.device.platform, command, QUERY_TIMEOUT_SECONDS)
        limit = _cs().access__DeviceAccess__query(
            self, credential, command, any_status, address, with_stderr, with_status, raw,
            suppress_login_banner=suppress_login_banner)(limit)
        limit = limit if self.read_seconds is None else min(limit, self.read_seconds)
        limit = self._read_limit(limit)
        connection = listing = None
        if command in _session_listings() and self._held is not None:
            listing = self._listing_without_own(credential, address, command, limit)
            if listing is None:
                self._leave_other_sessions((address, credential.login))
        banner_options = {"suppress_login_banner": True} if suppress_login_banner else {}
        try:
            if self._session_family is not None:
                result = self._session_family.query_read(self, credential, address, command, limit, any_status)
            elif listing is not None:
                result = listing
            elif (held := self._held_read(credential, address, command, limit)) is not None:
                result = held
            else:
                options = {}
                connection = self._ssh_connection(credential, address)
                if self.device.platform in _shared(_cs().access__SHARED_SSH_PLATFORMS):
                    options = {"session": connection, "separate_client_log": True}
                key = self._host_key(address)
                result = ssh.run_command(
                    address, self.device.port, None, credential, key, command,
                    legacy_ssh=self.device.legacy_ssh, timeout_seconds=self._read_limit(limit),
                    **options, **banner_options,
                )
                if (connection is not None
                        and _junos_accounts.access__DeviceAccess_query("reopen", self.device.platform)):
                    self._ssh_reopen.add((address, credential.login))
        except (ssh.SshError, session.SessionError) as exc:
            if isinstance(exc, ssh.SshError) and self.device.platform in _shared(_cs().access__SHARED_SSH_PLATFORMS):
                if exc.connection_refused:
                    raise SSHConnectionRefused() from None
                if (exc.channel_refused and connection is not None
                        and _junos_accounts.access__DeviceAccess_query("reopen", self.device.platform)
                        and (address, credential.login) in self._ssh_reopen):
                    # The SSH server rejected opening the channel, before it could receive the command.
                    connection.close()
                    self._ssh_connections[address, credential.login] = None
                    return self._query(credential, command, any_status, address=address, with_stderr=with_stderr,
                                       with_status=with_status, raw=raw, **banner_options)
            detail = str(exc)
            detail = _junos_accounts.access__DeviceAccess_query("error", self.device.platform, detail)
            raise AccessError("query failed: %s" % detail) from None
        raw_stderr = getattr(result, "stderr", b"") or b""
        if self._session_family is not None:
            text, error_text = self._session_family.query_answer(self, command, result, any_status, raw)
        else:
            if result.rc != 0 and not any_status:
                raise AccessError("query ended with exit status %s" % result.rc)
            text = prompt.cleaned(result.stdout.decode("utf-8", "replace"), self.device.platform)
            error_text = prompt.cleaned(raw_stderr.decode("utf-8", "replace"), self.device.platform)
            if result.rc != 255:
                firmware_warnings.observe_cli(self.device.name, self.device.platform, command, result.rc, text)
        text, error_text = _junos_accounts.access__DeviceAccess_query(
            "answer", self.device.platform, command, text, error_text)
        self.last_stderr = error_text
        if not with_stderr:
            return (result.rc, text) if with_status else text
        # FortiADC (measured 7.6.7 build0676) writes the whole exec answer to stderr, so the readers that ask
        # for it (diagnose_query, own_query) keep the joined answer
        if len(raw_stderr) >= ssh.STDERR_MAX_BYTES:
            raise AccessError("query answer on stderr reached the capture limit")
        joined = "\n".join(part for part in (text, error_text) if part.strip())
        return (result.rc, joined) if with_status else joined

    def _read_limit(self, limit):
        if self.read_time_left is not None:
            limit = min(limit, self.read_time_left())
            if limit <= 0:
                raise AccessError("no time left for the device read")
        return limit

    check_ruckus_user_password = _ruckus_access.check_ruckus_user_password
    _ruckus_query = _ruckus_access._ruckus_query

    def _session(self, *, check=False, keepalive=False):
        if self._session_family is not None:
            raise AccessError(self._session_family.OWN_SESSION_REFUSED)
        address = (self.device.check_address or self.device.address) if check else self.device.address
        credential = self.check_credential if check else self.credential
        control = ((self._ssh_connections or {}).get((address, credential.login))
                   if self.device.platform in _multiplexed(
                       _cs().access__DeviceAccess__session(self, check=check, keepalive=keepalive)) else None)
        if control is not None:
            control = self._ssh_connection(credential, address)
        options = {"session": control} if control is not None else {}
        if keepalive:
            options["keepalive"] = True
        return session.Session(
            address, self.device.port, None, credential, self._host_key(address) if check else self._host_key(),
            legacy_ssh=self.device.legacy_ssh, timeout_seconds=LOGIN_TIMEOUT_SECONDS, **options,
        )

    def _login(self, shell, spec, *, check=False) -> bytes:
        if getattr(spec, "login", None) is not None:
            credential = self.check_credential if check else self.credential
            return spec.login(shell, credential, LOGIN_TIMEOUT_SECONDS)
        _index, data = shell.expect([_login_anchor(spec)] + [anchor.lstrip(b"\n") for anchor in _alternatives(spec)],
                                    LOGIN_TIMEOUT_SECONDS)
        shell.discard(data)
        _index, prompt = shell.expect(list(spec.ends), LOGIN_TIMEOUT_SECONDS)
        return data + prompt

    @contextmanager
    def _write_session(self, spec, options):
        """The logged-in session of the lines of apply()."""
        if self._ruckus_idle is not None:
            with _entered(_ruckus_access.write_session(self)) as shell:
                yield shell
            return
        if self._lends_held(spec) and not options:
            try:
                with self._held_shell(self.credential, self.device.address) as shell:
                    yield shell
            except BaseException:
                # A refused line can leave the session in a configuration mode: closing it ends that mode.
                self._drop_held((self.device.address, self.credential.login))
                raise
            return
        with self._session(**options) as shell:
            self._login(shell, spec)
            yield shell

    def _lends_held(self, spec, check=False) -> bool:
        """Writes and grouped reads use the kept session of the account. IOS and IOS XE have no shared connection and
        open it for them; the others have a further channel when none is open."""
        if self._held is None or self.device.platform not in _held_families() or getattr(spec, "login", None) is not None:
            return False
        if self.device.platform not in _multiplexed(_cs().access__DeviceAccess__lends_held(self, spec, check)):
            return True
        credential, address = self._account(check)
        return self._held.get((address, credential.login)) is not None

    def _account(self, check) -> tuple:
        if check:
            return self.check_credential, self.device.check_address or self.device.address
        return self.credential, self.device.address

    @contextmanager
    def _reading_session(self, spec, check):
        """The logged-in session of with_interactive_reader()."""
        if _eos_accounts.access__DeviceAccess_reading_session(self.device.platform) and self._lends_held(spec, check):
            with self._held_shell(*self._account(check)) as shell:
                yield shell
            return
        with self._session(check=True) if check else self._session() as shell:
            if check:
                self._login(shell, spec, check=True)
            else:
                self._login(shell, spec)
            yield shell

    def login_prefix(self, spec) -> bytes:
        try:
            with self._session() as shell:
                data = self._login(shell, spec)
        except session.SessionError as exc:
            raise AccessError("interactive login failed: %s" % exc) from None
        before, anchor, _after = re.split(rb"[\r\n]", data)[-1].partition(_login_anchor(spec))
        if not anchor:
            raise AccessError("the login prompt does not carry the device name")
        return before.strip()

    def query_interactive(self, command, spec) -> str:
        """Read session-local CLI data that SSH exec does not expose."""
        return self.with_interactive_reader(spec, lambda read: read(command))

    def with_interactive_reader(self, spec, inspect, *, check=False):
        """Keep related read commands in the same interactive SSH session."""
        if self._session_family is not None:
            try:
                with _entered(self._session_family.interactive_reader(self, spec, check)) as read:
                    return inspect(_converted(read))
            except session.SessionError as exc:
                raise AccessError("interactive query failed: %s" % exc) from None
        try:
            with self._reading_session(spec, check) as shell:
                def read(command):
                    seconds = _line_seconds(spec, command)
                    if self.read_seconds is not None:
                        seconds = min(seconds, self.read_seconds)
                    shell.send(command)
                    _index, data = shell.expect([spec.anchor], seconds)
                    shell.expect(list(spec.ends), seconds)
                    text = data.decode("utf-8", "replace")
                    if spec.error(text) is not None:
                        raise AccessError("interactive query was refused")
                    text = _cs().access__DeviceAccess_with_interactive_reader(
                        self, spec, inspect, check=check)(text, command)
                    firmware_warnings.observe_cli(self.device.name, self.device.platform, command, 0, text)
                    return text

                return inspect(read)
        except session.SessionError as exc:
            raise AccessError("interactive query failed: %s" % exc) from None

    def eos_stage_restore(self, label, configuration, spec):
        return family_eos_device_access.eos_stage_restore(
            self, label, configuration, spec, error=AccessError, transfer_seconds=SNAPSHOT_TIMEOUT_SECONDS,
            monotonic=time.monotonic)

    def secret_value(self, name: str) -> str:
        """The value of one vault entry that is not a login credential (a Ruckus WLAN passphrase reference). Only
        an api-token entry qualifies, so a reference cannot name the password or key of a device account."""
        try:
            entry = vault.load(self.device.vault, names=[name]).credential(name, where="the passphrase reference")
        except Exception as exc:
            raise Rejected(["the vault entry %s cannot be loaded (%s)" % (name, type(exc).__name__)],
                           reason_codes=[ADMIN_CONFIGURATION_INVALID]) from None
        if entry.kind != "api-token":
            raise Rejected(["the vault entry %s is not a secret entry (kind api-token)" % name],
                           reason_codes=[ADMIN_CONFIGURATION_INVALID])
        return entry.use()

    def apply(self, steps: list, spec, *, linger_progress=None) -> int:
        if not all(_usable_anchor(anchor) for anchor in [spec.anchor] + _alternatives(spec)):
            raise AccessError("the device hostname is not usable as a prompt anchor")
        if self._session_family is not None:
            return self._session_family._fortinet_apply(self, steps, spec)
        anchors = [spec.anchor] + _alternatives(spec)
        prompts = anchors + ([spec.continuation] if spec.continuation else [])
        prepared = [_step(step) for step in steps]
        if any(kind == "password" for kind, _, _ in prepared) and getattr(self.credential, "kind", None) != "password":
            raise AccessError("the administrator password prompt needs a password write credential")
        # A reboot may leave an idle TCP connection open past the boot. Probe only sessions that wait for disconnect.
        session_options = {"keepalive": True} if any(kind == "linger" for kind, _, _ in prepared) else {}
        accepted, frames, answers = 0, [], []
        self.last_answers = answers
        guard, sent, answered = self.line_guard, self.line_sent, self.line_answered
        secret_values = set()
        answer_secrets = getattr(spec, "answer_secrets", None)
        answer_filter = getattr(spec, "answer_filter", None)

        def redact(text):
            text = _hide_values(text, secret_values)
            return answer_filter(text) if answer_filter is not None else text

        sensitive_answers = getattr(spec, "sensitive_answers", False)
        sensitive_errors = sensitive_answers or getattr(spec, "sensitive_errors", False)
        try:
            with self._write_session(spec, session_options) as shell:
                for number, (kind, text, pattern) in enumerate(prepared, 1):
                    if kind == "linger":
                        # Send nothing. Only a disconnect completes the step. The SSH client can also
                        # close its terminal after a transport failure, leaving its diagnosis at EOF.
                        try:
                            if linger_progress is None:
                                shell.expect([LINGER_NEVER], pattern)
                            else:
                                shell.expect([LINGER_NEVER], pattern,
                                             on_wait=lambda elapsed: linger_progress(elapsed, pattern))
                        except session.SessionError as exc:
                            if exc.code != "disconnected" or not _linger_disconnect(exc.final):
                                raise
                        accepted += 1
                        continue
                    if guard is not None and not guard():
                        raise AccessError("line %d was not sent: the safeguard of the device has too little time left"
                                          % number, accepted)
                    _enter(frames, text)
                    typed = spec.typed(text) if spec.typed else text
                    resolve = getattr(spec, "resolve", None)
                    if resolve is not None:
                        # wireless dhcp: a vault reference in the line becomes its secret only here, in the transport
                        try:
                            with plugin_host.converting():
                                typed = resolve(typed, self)
                        except AccessError as exc:
                            # the line was not sent; the lines before it were (their count, not 0)
                            raise AccessError(str(exc), accepted) from None
                    if answer_secrets is not None:
                        with plugin_host.converting():
                            secret_values.update(answer_secrets(typed))
                    shell.send(typed)
                    if sent is not None:
                        sent(number)
                    if kind == "raw":
                        accepted += 1
                        continue
                    seconds = _line_seconds(spec, text)
                    if kind == "ask":
                        _index, data = shell.expect([pattern], seconds)
                    else:
                        confirmation = getattr(spec, "command_confirmation", None)
                        confirm = confirmation is not None and confirmation[0] == text
                        prefix = [PASSWORD_PROMPT] if kind == "password" else [confirmation[1]] if confirm else []
                        index, data = shell.expect(prefix + prompts, seconds)
                        if kind == "password" and index == 0:
                            shell.send(self.credential.use())
                            index, answer = shell.expect(prompts, seconds)
                            data += answer
                        elif confirm and index == 0:
                            if spec.error(data.decode("utf-8", "replace")) is not None:
                                raise AccessError("the device refused the command before confirmation", accepted)
                            if guard is not None and not guard():
                                raise AccessError("the safeguard has too little time left to confirm the command", accepted)
                            shell.send("")
                            index, answer = shell.expect(prompts, seconds)
                            data += answer
                        elif prefix:
                            index -= 1
                        if index < len(anchors):
                            _tail_index, tail = shell.expect(list(spec.ends), seconds)
                            data += tail
                    answer = data.decode("utf-8", "replace")
                    answers.append("<redacted>" if sensitive_answers else redact(answer))
                    # A Ruckus passphrase can contain the same word as a CLI acceptance marker.
                    marker = spec.error(answer)
                    if marker is not None:
                        detail = "sensitive command refused" if sensitive_errors else redact(_answer(spec, answer, marker))
                        raise AccessError("line %d%s was refused by the device: %s"
                                          % (number, _where(frames), detail), accepted)
                    _leave(frames, text)
                    accepted += 1
                    if answered is not None:
                        answered(number, answers[-1])
        except session.SessionError as exc:
            reason = "sensitive session interrupted" if sensitive_errors else redact(str(exc))
            raise AccessError("interactive session failed after %d lines: %s" % (accepted, reason), accepted) from None
        return accepted

    def _verify_fortinet_hostname(self, shell, spec):
        return _fortinet_access._verify_fortinet_hostname(self, shell, spec)

    def fortios_maintenance_command(self, command, *, question=None, required=False, sent=None, seconds=30):
        return _fortinet_access.fortios_maintenance_command(self, command, question=question, required=required,
                                                            sent=sent, seconds=seconds)

    def _fortinet_password(self, shell, command, seconds, *, typed=None, required=False):
        return _fortinet_access._fortinet_password(self, shell, command, seconds, typed=typed, required=required)

    def fortiadc_confirm_action(self, command, spec):
        return _fortinet_access.fortiadc_confirm_action(self, command, spec)

    def fortiadc_ha_query(self, command):
        return _fortinet_access.fortiadc_ha_query(self, command)

    def fortiadc_reboot_return(self, sleep):
        return _fortinet_access.fortiadc_reboot_return(self, sleep)

    def generate_api_key(self, command: str, spec) -> str:
        return _fortinet_access.generate_api_key(self, command, spec)


def _session_failure(address, exc) -> str:
    """The class of a failed interactive login, worded like the failure of an exec read."""
    if exc.code != "disconnected":
        return str(exc)
    return "ssh to %s failed; %s" % (address, ssh.reason(exc.final) or ssh.UNKNOWN_REASON)


def _hide_values(text: str, values: set[str]) -> str:
    if not values:
        return text
    text = _ruckus_access.strip_terminal_controls(text)
    pattern = "|".join(re.escape(value) for value in sorted(values, key=len, reverse=True))
    return re.sub(pattern, "<redacted>", text)


def _alternatives(spec) -> list:
    """The alternative prompt anchors of the spec (junos port ownership: the old and the new Junos host name)."""
    return list(getattr(spec, "anchors", ()) or ())


def _usable_anchor(anchor: bytes) -> bool:
    """A prompt anchor is a host name, optionally after the "@" of a Junos prompt."""
    text = anchor.decode("ascii", "replace").strip().rstrip(".")
    return bool(HOSTNAME.fullmatch(text[1:] if text.startswith("@") else text))


def _step(step):
    with plugin_host.converting():
        return session_steps._step(step)


# The schema access of the plugin; each of its methods refuses with the Admin errors.
SchemaAccess = type("SchemaAccess", (_fortinet_access.SchemaAccess,), {
    "__module__": __name__,
    **{name: _converted(value) for name, value in vars(_fortinet_access.SchemaAccess).items() if callable(value)},
})
