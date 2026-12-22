from __future__ import annotations

from contextlib import ExitStack, contextmanager, nullcontext
import errno
from logging import getLogger
import re
from dataclasses import replace
import time
from socket import SOCK_STREAM, getaddrinfo

from netops_auditor import collect
from netops_core import firmware_warnings, session_steps, transport_access
from netops_core.host import role_callback
from netops_core.session_steps import (
    LINE_TIMEOUT_SECONDS, LINGER_MAX_SECONDS, PASSWORD_FRAGMENT_BYTES, _answer, _line_seconds,
    _linger_disconnect, _login_anchor, _where, _without_secret,
)
from netops_admin import plugin_host
from netops_core import hostkey, platforms, prompt, ruckus_zoneflex_ssh, session, ssh, vault, schema
from netops_admin.errors import Rejected
from netops_core.validation import unprintable_character

fortios = plugin_host.exports("fortios")
fortios_redact = plugin_host.exports("fortios_redact")
fortios_write_scope = plugin_host.exports("fortios_write_scope")
schema_runtime = plugin_host.exports("schema_runtime")
fabric_engine_ssh = plugin_host.xt_layer("identity.fabric_engine_ssh")

QUERY_TIMEOUT_SECONDS = 60.0
NXOS_IMPACT_TIMEOUT_SECONDS = 300.0
# vJunos under load answered ssh exec reads in more than 60 s (verification; the measurement of verification saw 121 s until
# the SSH banner), the same limit as a collected snapshot
JUNOS_QUERY_TIMEOUT_SECONDS = 180.0
SHARED_SSH_IDLE_SECONDS = 20
SHARED_SSH_PLATFORMS = ("junos", "eos", "ios", "iosxe")
# The platforms whose exec reads share one OpenSSH connection (ControlMaster) within an operation. IOS and IOS XE
# close the SSH transport after the end of the first exec channel (measured on IOSv 15.9(3)M12, IOSvL2
# 15.2(20200924:215240), IOL XE and IOL-L2 XE 17.18.2): a further channel raced the closing transport (IOSvL2 closes
# it up to a second later, "the device closed the connection" or "SSH command session closed"), so every IOS and
# IOS XE exec read opens its own connection, as Helper and Auditor read the same images.
MULTIPLEXED_SSH_PLATFORMS = ("junos", "eos")
JUNOS_SSH_REPLACEMENTS = 3
SSH_REFUSAL_PROBE_SECONDS = 4.0
SNAPSHOT_TIMEOUT_SECONDS = 180.0
LOGIN_TIMEOUT_SECONDS = 30.0
PASSWORD_PROMPT = b"password:"
# a "linger" step waits for a pattern that never matches: only the end of the session or the time ends it
LINGER_NEVER = re.compile(rb"(?!)")
EOS_SNAPSHOT = "show running-config"
NXOS_SNAPSHOT = "show running-config"
IOS_SNAPSHOT = "show running-config"
JUNOS_SNAPSHOT = "show configuration | display set"
JUNOS_AAA_QUERY = re.compile(r"show configuration system (?:radius|tacplus)-server(?: |$)")
JUNOS_ENCRYPTED_VALUE = re.compile(r"""\$[0-9][A-Za-z0-9]*\$[^\s"'<>]+""")
JUNOS_AAA_SECRET = re.compile(r"(?m)^([ \t]*set system (?:radius|tacplus)-server \S+ secret[ \t]+)[^\r\n]*")
FORTINET = ("fortios", "fortiadc")
_read = plugin_host.exports("access")
_apply = plugin_host.exports("apply")
_schema = plugin_host.exports("schema_access")
_adc = plugin_host.exports("collect_adc", "fortiadc")
fortinet_cli = plugin_host.native("admin.fortinet_cli")
_fortios_show = _schema._fortios_show
_fortios_missing = _schema._fortios_missing
_scope_transition = _schema._scope_transition
_enter, _leave = _schema._enter, _schema._leave
HOSTNAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
_LOGGER = getLogger(__name__)


class AccessError(Exception):
    def __init__(self, message, accepted_lines=0):
        super().__init__(message)
        self.accepted_lines = accepted_lines


class SSHConnectionRefused(transport_access.SSHConnectionRefused, AccessError):
    def rejection(self):
        return plugin_host.to_role(super().rejection())


# The full FortiADC configuration export for the auditor rules, read with the write account in
# the session of the operation. A login runs only when the operation has none yet (preview, doctor), within
# LOGIN_TIMEOUT_SECONDS; the identity and the export then share SNAPSHOT_TIMEOUT_SECONDS and FORTIADC_AUDIT_BYTES
# (counted from the bytes the transport received) with the pager and idle limits of fortiadc_audit.
FORTIADC_AUDIT_UNREADABLE = "fortiadc_audit_unreadable"
FORTIADC_AUDIT_BYTES = plugin_host.exports("fortiadc_audit", "fortiadc").MAX_BYTES


class AuditSessionLost(AccessError):
    """The write session of the operation is closed or its login failed earlier: no audit read and no new login.

    ``failure`` names the fixed class of the read that closed it (Core closes the shell when run() fails), or
    "session-lost" when the session was already gone."""

    def __init__(self, failure="session-lost"):
        super().__init__("the write session of the operation is lost; the FortiADC audit export was not read")
        self.failure = failure


def fortiadc_audit_rejected(failure: str) -> Rejected:
    """The refusal of an unreadable FortiADC audit export; ``failure`` is a fixed class or integrity reason."""
    return Rejected(["the FortiADC configuration export for the auditor rules could not be read completely (%s)"
                     % failure], reason_codes=[FORTIADC_AUDIT_UNREADABLE],
                    reason_details=[{"code": FORTIADC_AUDIT_UNREADABLE, "class": failure}])


def operation(access):
    return access.operation() if isinstance(access, DeviceAccess) else nullcontext(access)


def fresh_ssh_readback(access):
    if isinstance(access, DeviceAccess):
        try:
            access.fresh_ssh_readback()
        except Exception as exc:
            _LOGGER.warning("SSH readback reset failed (%s)", type(exc).__name__)


def observed_model(device_name):
    """The model that the identity reads of the current result observed for the device (Core firmware warnings)."""
    return firmware_warnings.observed_model(device_name)


def fortios_version_record(status):
    try:
        model, version, build = platforms.version_record(status)
    except platforms.VersionRecordError:
        return None
    if not model.startswith(platforms.PRODUCT_HARDWARE["fortios"]):
        return None
    return model, version, build


_FABRIC_STARTUP = re.compile(r"more /intflash/(?:shared/)?[A-Za-z0-9][A-Za-z0-9_.-]{0,80}\.cfg")
_FABRIC_MODE_PROMPT = re.compile(rb"(?m)^" + fabric_engine_ssh._PROMPT.pattern + rb"\Z")
_FABRIC_RESET_QUESTION = re.compile(
    rb"(?m)^[\x07 \t]*Are you sure you want to perform a scheduled reset\? \(y/n\) \?[ \t]{0,8}\Z"
)


class FabricEngineAdminShell:
    """Keep the original pinned ACLI channel across mode changes and timing-sensitive writes."""

    def __init__(self, shell, *, startup_reader=None):
        self.shell = shell
        self.login = shell.login
        self._startup_reader = startup_reader

    def enable(self):
        return self.shell.enable()

    def run(self, command):
        if _FABRIC_STARTUP.fullmatch(command):
            return self.shell._run(command)
        return self.shell.run(command)

    @role_callback
    def read_startup(self, path):
        read = plugin_host.xt_layer("adapter.fabric_engine_save").read

        if self._startup_reader is not None:
            try:
                return self._startup_reader(path)
            except (Rejected, AccessError, OSError, UnicodeDecodeError):
                # The ACLI channel is still usable if SFTP is disabled on this target.
                pass
        return read(self, "more " + path)

    def _send(self, command, mode, *, question=None, response="y", preamble=b"", host=None, hidden=()):
        shell, transport = self.shell, fabric_engine_ssh
        terminal = shell._terminal
        prior = shell._prompt_raw
        marker = _FABRIC_MODE_PROMPT
        deadline = time.monotonic() + terminal.timeout_seconds
        budget = terminal.max_transcript_bytes
        if not shell._operation.acquire(blocking=False):
            raise session.SessionError("Fabric Engine ACLI already has a command in progress", code="busy")
        try:
            started = ssh._moment(shell._clock)
            echoed = command.encode("ascii")
            terminal.send(command)
            responses = ((question, response),) if question is not None else hidden
            answered = 0
            masked_echo = b""
            for expected, reply in responses:
                kind, data = shell._expect_step((marker, expected), deadline, budget)
                budget -= len(data)
                if kind == 0:
                    break
                before = data[:expected.search(data).start()]
                if hidden and answered:
                    unexpected = before.strip() not in (b"", masked_echo)
                else:
                    unexpected = transport._body([before], echoed, prior).strip() not in (b"", preamble)
                if unexpected:
                    raise session.SessionError("Unexpected output before a Fabric Engine response",
                                               code="unexpected_prompt")
                terminal.send(reply)
                echoed = b"" if hidden else reply.encode("ascii")
                if hidden:
                    masked_echo = b"*" * len(reply)
                answered += 1
            else:
                _, data = shell._expect_step((marker,), deadline, budget)
            found = marker.search(data)
            observed = transport.parse_prompt(found[0])
            body = transport._body([data[:found.start()]], echoed, prior)
            refusal = "device_cli_error" if transport._REFUSAL.search(body) else None
            if observed.slot != shell.prompt.slot or observed.host != (shell.prompt.host if refusal else host or shell.prompt.host):
                raise session.SessionError("Fabric Engine ACLI prompt identity changed", code="unexpected_prompt")
            if hidden and answered:
                if any(reply.encode("ascii") in body for _, reply in hidden):
                    refusal = "device_cli_error"
                # The final frame can include an ACLI execution banner and masked echo.
                # The profile verifies the operational effect from a separate session.
                body = b""
            if refusal is None and (observed.mode != mode or answered != len(responses)):
                raise session.SessionError("Fabric Engine ACLI mode or confirmation did not verify", code="unexpected_prompt")
            shell._accept(found[0])
            finished = max(started, ssh._moment(shell._clock))
            return transport.Result(int(refusal is not None), body, "", started, finished,
                                    prompt=observed, refusal=refusal, complete=refusal is None)
        except session.SessionError:
            terminal.close()
            if hidden:
                raise session.SessionError("Fabric Engine credential exchange did not complete", code="unexpected_prompt") from None
            raise
        except BaseException:
            terminal.close()
            raise
        finally:
            shell._operation.release()

    def _enter_config(self):
        if self.shell.prompt.mode == "privileged_exec":
            result = self._send("configure terminal", "config")
            if result.rc or self.shell.prompt.context != "config":
                raise session.SessionError("Fabric Engine could not enter global configuration", code="unexpected_prompt")

    @role_callback
    def run_config(self, command, *, confirmation):
        return self._run_profile_command(command, confirmation=confirmation)

    def _run_profile_command(self, command, *, confirmation=None, host=None, hidden=()):
        _require_config_commands = plugin_host.xt_layer("adapter.exec_fabric_engine")._require_config_commands
        ISIS_CONFIRMATION = plugin_host.xt_layer("plan.fabric_engine_fabric").ISIS_CONFIRMATION
        ISIS_DISABLE_WARNING = plugin_host.xt_layer("plan.fabric_engine_fabric").ISIS_DISABLE_WARNING

        _require_config_commands((command,), domain=True)
        self._enter_config()
        if command == "exit" and self.shell.prompt.context == "config":
            raise session.SessionError("Fabric Engine profile tried to leave global configuration", code="unexpected_prompt")
        question = (self._question(confirmation.question) if confirmation else None)
        preamble = ISIS_DISABLE_WARNING if confirmation == ISIS_CONFIRMATION and command == confirmation.command else b""
        result = self._send(command, "config", question=question,
                            response=confirmation.response if confirmation else "y", preamble=preamble,
                            host=host, hidden=hidden)
        if command == "exit" and not result.rc and self.shell.prompt.context != "config":
            raise session.SessionError("Fabric Engine profile did not return to global configuration", code="unexpected_prompt")
        return result

    @staticmethod
    def _question(text):
        return re.compile(rb"(?m)^[\x07 \t]*" + re.escape(text.encode("ascii")) + rb"[ \t]{0,8}\Z")

    @role_callback
    def run_interactive_config(self, command, plan, *, undo, credentials, confirmation):
        Plan = plugin_host.xt_layer("plan.fabric_engine_l2").Plan

        if isinstance(plan, Plan):
            previous, following = plan.prompt_transition[::(-1 if undo else 1)]
            if self.shell.prompt.host != previous:
                raise session.SessionError("Fabric Engine original prompt does not match the plan", code="unexpected_prompt")
            return self._run_profile_command(command, host=following, confirmation=confirmation)
        hidden = ()
        if not undo:
            prompts = (tuple((plan.credential_slot, text) for text in plan.credential_prompts)
                       if hasattr(plan, "credential_slot") else plan.credential_prompts)
            hidden = tuple((self._question(text), credentials[slot]) for slot, text in prompts)
        return self._run_profile_command(command, confirmation=confirmation, hidden=hidden)

    @role_callback
    def recover_config(self, command):
        ISIS_ENABLE = plugin_host.xt_layer("plan.fabric_engine_fabric").ISIS_ENABLE

        if command != ISIS_ENABLE:
            raise session.SessionError("Unsupported Fabric Engine recovery command", code="invalid_command")
        if self.shell.prompt.mode == "config":
            self.finish_config()
        return self.run_config(command, confirmation=None)

    def finish_config(self):
        if self.shell.prompt.mode == "config" and not self.shell._terminal._closed:
            if self._send("end", "privileged_exec").rc:
                raise session.SessionError("Fabric Engine did not leave configuration mode", code="unexpected_prompt")

    def arm_reset(self, minutes):
        if type(minutes) is not int or not 1 <= minutes <= 59:
            raise session.SessionError("Invalid Fabric Engine reset interval", code="invalid_command")
        return self._send(f"reset -in {minutes}", "privileged_exec", question=_FABRIC_RESET_QUESTION)

    @role_callback
    def configure(self, commands):
        _require_config_commands = plugin_host.xt_layer("adapter.exec_fabric_engine")._require_config_commands

        _require_config_commands(commands)
        result = self._send("configure terminal", "config")
        if result.rc:
            return result
        for command in commands:
            result = self._send(command, "config")
            if result.rc:
                self._send("end", "privileged_exec")
                return result
        return self._send("end", "privileged_exec")

    def execute(self, command):
        exec_fabric_engine = plugin_host.xt_layer("adapter.exec_fabric_engine")
        fabric_engine_save = plugin_host.xt_layer("adapter.fabric_engine_save")

        if command not in (exec_fabric_engine.CANCEL, fabric_engine_save.COMMAND):
            raise session.SessionError("Invalid Fabric Engine EXEC write", code="invalid_command")
        return self._send(command, "privileged_exec")

    def select_primary_startup(self, path):
        from netops_core.sftp import FABRIC_ENGINE_CONFIG_PATH

        if not FABRIC_ENGINE_CONFIG_PATH.fullmatch(path):
            raise session.SessionError("Invalid Fabric Engine startup path", code="invalid_command")
        result = self._send("configure terminal", "config")
        if result.rc:
            return result
        selected = self._send("boot config choice primary config-file " + path, "config")
        finished = self._send("end", "privileged_exec")
        return selected if selected.rc else finished

    def boot_selected_startup(self):
        return self._send("boot -y", "privileged_exec")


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
        from .zoneflex_admin import CLIENT_WLAN, SNMP_READ, snmp_output

        is_snmp = isinstance(command, str) and " ".join(command.split()) == SNMP_READ
        try:
            result = self.shell.run(command, additional_read=lambda query: re.fullmatch(
                rf"get interface {CLIENT_WLAN}", query) is not None)
        except session.SessionError as exc:
            if is_snmp:
                raise session.SessionError("ZoneFlex SSH did not return SNMP contact and location", code=exc.code) from None
            raise
        if is_snmp:
            result = replace(result, stdout=snmp_output(result.stdout))
        return result

    def inspect_identity(self):
        return self.shell.inspect_identity()

    def session_identity(self):
        """The model and serial number the AP of this session announced in its login banner (parsed by Core at
        login; no command is sent), or None when the banner named none."""
        banner = self.shell._banner
        return None if banner is None else (banner[0], banner[1])

    def write(self, command):
        from .zoneflex_admin import writable

        return self.shell.write(command, writable)

    def close(self):
        self.shell.close()


class DeviceAccess:
    _fortinet_shells = None
    _ssh_connections = None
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
    fortios_redaction_values = ()

    def __init__(self, device):
        self.device = device
        try:
            store = vault.load(device.vault, names=[device.credential, device.check_credential])
            self.credential = store.credential(device.credential)
            self.check_credential = store.credential(device.check_credential)
            if device.platform == "fortios":
                self.fortios_redaction_values = fortios_redact.known_values(
                    (self.credential.use(), self.check_credential.use()))
        except Exception as exc:
            raise AccessError("the credentials cannot be loaded (%s)" % type(exc).__name__) from None
        if self.check_credential.login == self.credential.login and device.platform not in ("ruckus", "ruckus_zoneflex"):
            # Unleashed has one administrator account in the lab: its check reads run in an independent session
            raise AccessError("the check credential logs in with the write account")
        self._host_key_lines = {}
        self.last_stderr = ""

    def _public_fortios(self, answer):
        return _read.public_fortios(plugin_host.host(), self, answer)

    @contextmanager
    def fabric_engine_shell(self, *, check=False):
        read_startup = plugin_host.xt_layer("adapter.backup_fabric_engine").read_startup

        credential = self.check_credential if check else self.credential
        address = (self.device.check_address or self.device.address) if check else self.device.address
        try:
            # Fabric Engine can pause while re-enabling IS-IS after vIST configuration.
            shell = fabric_engine_ssh.open_session(self.device, credential, address=address,
                                                   timeout_seconds=QUERY_TIMEOUT_SECONDS,
                                                   idle_timeout_seconds=15.0 if check else 45.0)
        except (hostkey.HostKeyError, session.SessionError, ssh.SshError, OSError) as exc:
            raise AccessError("Fabric Engine pinned ACLI session failed (%s)" % getattr(exc, "code", "unavailable")) from None
        try:
            startup_reader = None if check else lambda path: read_startup(self.device, credential, path).data.decode("utf-8")
            yield FabricEngineAdminShell(shell, startup_reader=startup_reader)
        finally:
            shell.close()

    @contextmanager
    def zoneflex_shell(self, *, check=False):
        """A pinned ZoneFlex session of the write account, or (check) a new independent session for readback."""
        credential = self.check_credential if check else self.credential
        address = (self.device.check_address or self.device.address) if check else self.device.address
        try:
            shell = ruckus_zoneflex_ssh.open_session(self.device, credential, address=address,
                                                     timeout_seconds=QUERY_TIMEOUT_SECONDS)
        except (hostkey.HostKeyError, session.SessionError, ssh.SshError, OSError) as exc:
            raise AccessError("ZoneFlex pinned CLI session failed (%s)" % getattr(exc, "code", "unavailable")) from None
        admin_shell = ZoneFlexAdminShell(shell, self.device.host_key_fingerprint)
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

    def fabric_engine_account_login(self, login, password):
        from netops_core.vault import Credential

        credential = Credential("Fabric Engine verification", "password", password, login)
        try:
            with fabric_engine_ssh.open_session(self.device, credential) as shell:
                return shell.enable().mode == "privileged_exec" and shell.inspect_capabilities().role == "ro"
        except (hostkey.HostKeyError, session.SessionError, ssh.SshError, OSError):
            return False

    def fabric_engine_account_login_refused(self, login, password):
        from netops_core.vault import Credential

        credential = Credential("Fabric Engine removal verification", "password", password, login)
        try:
            with fabric_engine_ssh.open_session(self.device, credential, connect_timeout_seconds=8):
                return False
        except session.SessionError as exc:
            return exc.code == "credential_refused"
        except (hostkey.HostKeyError, ssh.SshError, OSError):
            return False

    @property
    def _is_fortinet(self):
        device = getattr(self, "device", None)
        return getattr(device, "platform", None) in FORTINET

    @contextmanager
    def operation(self):
        if self.device.platform in MULTIPLEXED_SSH_PLATFORMS and self._ssh_connections is None:
            ssh._abandoned_removed()
            self._ssh_stack = ExitStack()
            self._ssh_connections = {}
            self._ssh_reopen = set()
            self._ssh_replacements_left = JUNOS_SSH_REPLACEMENTS
            try:
                yield self
            finally:
                self._close_ssh_connections()
                self._ssh_connections = None
            return
        if not self._is_fortinet or self._fortinet_shells is not None:
            yield self
            return
        with ExitStack() as stack:
            self._fortinet_stack = stack
            self._fortinet_shells = {}
            self._fortinet_login_times = {}
            try:
                yield self
            finally:
                self._fortinet_shells = None

    def _ssh_connection(self, credential, address):
        if self._ssh_connections is None:
            return None
        key = (address, credential.login)
        connection = self._ssh_connections.get(key)
        if key in self._ssh_connections and connection is None:
            return None
        if connection is not None:
            if connection.target is None or connection.connected:
                return connection
            if self.device.platform == "junos":
                if self._ssh_replacements_left == 0:
                    return connection
                self._ssh_replacements_left -= 1
            elif key in self._ssh_reopen:
                # Some servers close a working transport after its last channel.
                self._ssh_connections[key] = None
                return None
            else:
                self._ssh_reopen.add(key)
        connection = self._ssh_stack.enter_context(ssh.command_session(persist_seconds=SHARED_SSH_IDLE_SECONDS))
        self._ssh_connections[key] = connection
        return connection

    def fresh_ssh_readback(self):
        # Verify that both accounts can still log in after the change, then reuse their new connections.
        if self._ssh_connections is not None:
            self._close_ssh_connections()

    def _close_ssh_connections(self):
        try:
            self._ssh_stack.close()
        except Exception as exc:
            _LOGGER.warning("SSH connection cleanup failed (%s)", type(exc).__name__)
        finally:
            self._ssh_connections.clear()
            self._ssh_reopen.clear()

    @contextmanager
    def _fortinet(self, credential, address=None):
        with self.operation():
            audited_writer = self.device.platform == "fortiadc" and credential is self.credential
            # Keep failed attempts and closed sessions in the map until operation exit.
            if credential.login not in self._fortinet_shells:
                self._fortinet_shells[credential.login] = None
                began = time.monotonic()
                try:
                    shell = self._fortinet_stack.enter_context(session.fortinet_session(
                        self.device, credential, address=address, connect_timeout_seconds=LOGIN_TIMEOUT_SECONDS,
                    ))
                except hostkey.HostKeyError as exc:
                    raise AccessError("host key check failed: %s" % exc) from None
                except (session.SessionError, ssh.SshError, OSError) as exc:
                    if audited_writer:
                        raise AuditSessionLost(_adc.fortiadc_failure(exc, True)) from None
                    raise
                self._fortinet_shells[credential.login] = shell
                self._fortinet_login_times[credential.login] = (began, time.monotonic())
            shell = self._fortinet_shells[credential.login]
            yield _read.require_shell(shell, audited_writer=audited_writer)

    def fortios_login_times(self):
        return dict(self._fortinet_login_times)

    def fortios_rescue(self, rescue):
        credential = vault.load(self.device.vault, names=[rescue["credential"]]).credential(rescue["credential"])
        return self._fortios_path(credential, _read.require_rescue(credential.login, rescue))

    def fortios_managed_path(self, address, *, check=False):
        credential = self.check_credential if check else self.credential
        return self._fortios_path(credential, address)

    @contextmanager
    def _fortios_path(self, credential, address):
        began = time.monotonic()
        with session.fortinet_session(self.device, credential, address=address,
                                      connect_timeout_seconds=LOGIN_TIMEOUT_SECONDS) as shell:
            opened = (began, time.monotonic())
            _read.verify_fortios_path(plugin_host.host(), plugin_host.as_api(self), shell)
            yield opened

    def space_fortios_login(self, *, check=False, fresh=False, deadline=None):
        credential = self.check_credential if check else self.credential
        if not fresh and credential.login in (self._fortinet_shells or {}):
            return
        now = time.monotonic()
        wait = _read.fortios_login_wait(now, getattr(self, "_fortinet_login_times", {}), deadline)
        if wait:
            time.sleep(wait)

    def fresh_fortios_query(self, command, *, check=False, allow_missing=False):
        credential, address = (self.check_credential, self.device.check_address or self.device.address) if check else (
            self.credential, self.device.address)
        with session.fortinet_session(self.device, credential, address=address,
                                      connect_timeout_seconds=LOGIN_TIMEOUT_SECONDS) as shell:
            return _read.fresh_fortios_query(plugin_host.host(), plugin_host.as_api(self), shell, command,
                                              allow_missing=allow_missing)

    def renew_lost_session(self) -> bool:
        """Forget the held write session of this operation when it was lost (closed), so the next command of the
        operation logs in again. Only the removal of the own safeguard objects after an interrupted installation
        calls it (the API user, its access profile and key of the webhook safeguard): that removal names its objects
        and reads them back, so it may run on a new session; a lost write itself is never continued."""
        if not self.write_session_lost():
            return False
        del self._fortinet_shells[self.credential.login]
        return True

    def write_session_lost(self) -> bool:
        if self._fortinet_shells is None:
            return False
        shell = self._fortinet_shells.get(self.credential.login)
        return shell is not None and shell._closed

    def fortiadc_session_logins(self):
        return tuple(login for login, shell in (self._fortinet_shells or {}).items()
                     if shell is not None and not shell._closed)

    def fortiadc_audit_read(self):
        """One validated read of the FortiADC configuration export with the write account.

        Returns ``fortiadc_audit.Audited`` with its live context. The read uses the write session of the operation;
        it logs in only when the operation has not tried to yet (preview, doctor). A lost write session (closed, or
        its login failed earlier in the operation) raises AuditSessionLost without a new login. A failed first
        login, a refused, limited or malformed read with the session still open raise Rejected with
        fortiadc_audit_unreadable and a fixed class, never device text."""
        if self.device.platform != "fortiadc":
            raise AccessError("the FortiADC audit export is read only from a FortiADC")
        with self.operation():
            login = self.credential.login
            if login not in self._fortinet_shells:
                # Keep the failed attempt in the map, as _fortinet does: the operation never logs in twice.
                self._fortinet_shells[login] = None
                try:
                    shell = self._fortinet_stack.enter_context(session.fortinet_session(
                        self.device, self.credential, connect_timeout_seconds=LOGIN_TIMEOUT_SECONDS,
                    ))
                except (hostkey.HostKeyError, session.SessionError, ssh.SshError, OSError) as exc:
                    raise fortiadc_audit_rejected(_adc.fortiadc_failure(exc, True)) from None
                self._fortinet_shells[login] = shell
            shell = self._fortinet_shells[login]
            return plugin_host.plugin_call("access.fortiadc_audit_read", "fortiadc",
                                           dict(access=plugin_host.as_api(self), shell=shell, login=login),
                                           target=self.device.name, device=self.device, session=shell)

    def _host_key(self, address=None) -> str:
        address = address or self.device.address
        # A configured host_key (an OpenSSH public key whose SHA-256 is the pin, checked by the configuration) builds
        # the known-hosts line without contacting the device. ExtremeXOS uses it too since 1.0.18: the scan asks one key
        # type per ssh-keyscan connection, and a switch with only an RSA host key logs every other type as a failed
        # key exchange (exsshd.RejctConnKeyExchgFail, measured on X435-8P-4S); without host_key the scan stays.
        if self._is_fortinet or (self.device.platform in (*SHARED_SSH_PLATFORMS, "exos")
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
                if isinstance(exc, hostkey.HostKeyUnavailable) and self.device.platform in SHARED_SSH_PLATFORMS:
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
        if self.device.platform == "eos":
            # one ssh exec command with privilege 15 at login (measured on cEOSLab 4.36.1F); the plan adapter
            # refuses an answer without its first line "! Command: show running-config" or its last line "end"
            return self._query(self.credential, EOS_SNAPSHOT)
        if self.device.platform == "nxos":
            # one ssh exec command of the write account (network-admin); NX-OS prints no "end", so the plan
            # adapter refuses an answer without its header or without interface mgmt0, line vty and boot nxos
            return self._query(self.credential, NXOS_SNAPSHOT)
        if self.device.platform in ("ios", "iosxe"):
            # one ssh exec command of the write account (privilege 15 at login, measured on IOSv, IOSvL2, IOL XE and
            # IOL-L2 XE); the plan adapter refuses an answer without "Building configuration..." and the configuration
            # size or without its last line "end", and an exec answer "Line has invalid autocommand" (exit status 0)
            text = self._query(self.credential, IOS_SNAPSHOT)
            if self.device.platform in ("ios", "iosxe") and (" switchport" in text or "vlan internal allocation" in text):
                from netops_admin import ios
                text = ios.with_vlan_database(text, self._query(self.credential, "show vlan brief"))
            if re.search(r"^(?:ip|ipv6) access-list ", text, re.MULTILINE):
                # ios access control: the running configuration of IOS 15.9 omits the sequence numbers of ACL rules, so the
                # ACL listings (the answers of the check account too) are part of the snapshot
                from netops_admin import ios_acl
                text = ios_acl.with_listing(text, self._query(self.credential, ios_acl.LISTING_COMMANDS["ipv4"]),
                                            self._query(self.credential, ios_acl.LISTING_COMMANDS["ipv6"]))
            return text
        if self.device.platform == "junos":
            # one ssh exec command of the write account (measured on vJunos-switch 26.2R1.7: the answer has no pager,
            # starts with "set version" and its status is 0 even for an error); the plan adapter refuses anything else
            return self._query(self.credential, JUNOS_SNAPSHOT)
        if self.device.platform == "ruckus":
            # the pty CLI has no exec channel and no configuration export: Admin composes the snapshot from the
            # identity and the WLAN listing (exec_ruckus.snapshot)
            from netops_admin import exec_ruckus
            try:
                return exec_ruckus.snapshot(self)
            except Rejected:
                raise
            except Exception as exc:
                raise AccessError("snapshot collection failed: %s" % exc) from None
        if self.device.platform == "fortios":
            return self._fortios_snapshot()
        if self.device.platform == "fortiadc":
            # the Auditor collector has no FortiADC steps: Admin composes the four sections it plans against
            from netops_admin.fortinet_execution import exec_fortiadc
            try:
                with self.operation():
                    return exec_fortiadc.snapshot(self)
            except (Rejected, AuditSessionLost):
                raise
            except Exception as exc:
                raise AccessError("snapshot collection failed: %s" % exc) from None
        try:
            taken, _events = collect.collect_ssh(
                self.device.name, self.device.platform, self.device.address, self.device.port,
                self.credential, self.device.host_key_fingerprint, legacy_ssh=self.device.legacy_ssh,
                timeout=SNAPSHOT_TIMEOUT_SECONDS, host_key=getattr(self.device, "host_key", None),
            )
        except collect.CollectError as exc:
            raise AccessError("snapshot collection failed: %s" % exc) from None
        return taken.text

    def snapshot_for_audit(self):
        """Return the public snapshot and its audit input from one FortiOS show."""
        return self._fortios_snapshot(for_audit=True)

    def _fortios_snapshot(self, for_audit=False):
        return _read.fortios_snapshot(plugin_host.host(), plugin_host.as_api(self), for_audit)

    @contextmanager
    def _fortios_context(self, shell, domain):
        with plugin_host.converting(), _read.fortios_context(shell, domain):
            yield

    def _scoped_show(self, shell, command):
        return _read.scoped_show(plugin_host.as_api(self), shell, command)

    def _require_vdom(self, shell, domain):
        return _read.require_vdom(plugin_host.as_api(self), shell, domain)

    def _vdom_snapshot(self, shell):
        return _read.vdom_snapshot(plugin_host.host(), plugin_host.as_api(self), shell)

    def _profile_read(self, shell, command, limit, keep_refusal):
        return _read.profile_read(plugin_host.as_api(self), shell, command, limit, keep_refusal)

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
        answers on stdout. The cleaned stderr is kept in ``last_stderr`` for diagnosis only.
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
        if self.device.platform != "exos":
            raise AccessError("a login of a managed account exists only on Extreme Switch Engine (EXOS)")
        credential = vault.Credential(name="managed-account", kind="password", value=password, login=login)
        return self._query(credential, command, any_status=True, with_status=True)

    def linux_command(self, command: str, *, check: bool = False) -> tuple:
        """Exit status, stdout and stderr of one exec request of the Linux write or check account (linux_admin);
        the caller judges the status."""
        if self.device.platform != "linux":
            raise AccessError("a Linux command exists only on a Linux device")
        if check:
            rc, text = self._query(self.check_credential, command, any_status=True, with_status=True,
                                   address=self.device.check_address or self.device.address)
        else:
            rc, text = self._query(self.credential, command, any_status=True, with_status=True)
        return rc, text, self.last_stderr

    def check_query(self, command: str) -> str:
        return self._query(self.check_credential, command, any_status=True,
                           address=self.device.check_address or self.device.address)

    def check_query_status(self, command: str) -> tuple:
        return self._query(self.check_credential, command, any_status=True, with_status=True,
                           address=self.device.check_address or self.device.address)

    def cisco_password_query(self, login, password, command):
        """Verify a newly written local account using a fresh, pinned SSH connection."""
        credential = vault.Credential("cisco-local-readback", "password", password, login=login)
        return self._query(credential, command, any_status=True, with_status=True)

    def own_query(self, command: str, check: bool = False) -> str:
        if check:
            return self._query(self.check_credential, command, any_status=True, with_stderr=True,
                               address=self.device.check_address or self.device.address)
        return self._query(self.credential, command, any_status=True, with_stderr=True)

    def _fortinet_read(self, shell, command, seconds, *, keep_refusal=False, capture_max_bytes=None):
        return _read.fortinet_read(self.device.platform, shell, command, seconds, keep_refusal=keep_refusal,
                                   capture_max_bytes=capture_max_bytes)

    def _query(self, credential, command: str, any_status: bool = False, address=None,
               with_stderr: bool = False, with_status: bool = False, raw: bool = False):
        address = address or self.device.address
        if self.device.platform == "ruckus":
            return self._ruckus_query(credential, address, command, with_status)
        limit = JUNOS_QUERY_TIMEOUT_SECONDS if self.device.platform == "junos" else QUERY_TIMEOUT_SECONDS
        if self.device.platform == "nxos" and command.startswith("show install all impact nxos "):
            limit = NXOS_IMPACT_TIMEOUT_SECONDS
        limit = limit if self.read_seconds is None else min(limit, self.read_seconds)
        limit = self._read_limit(limit)
        connection = None
        try:
            if self._is_fortinet:
                with self._fortinet(credential, address) as shell:
                    result = _read.query_read(self.device.platform, shell, command, limit,
                                              profile_read=plugin_host.as_api(self)._profile_read,
                                              writer=credential is self.credential, any_status=any_status)
            else:
                options = {}
                connection = self._ssh_connection(credential, address)
                if self.device.platform in SHARED_SSH_PLATFORMS:
                    options = {"session": connection, "separate_client_log": True}
                key = self._host_key(address)
                result = ssh.run_command(
                    address, self.device.port, None, credential, key, command,
                    legacy_ssh=self.device.legacy_ssh, timeout_seconds=self._read_limit(limit), **options,
                )
                if connection is not None and self.device.platform != "junos":
                    self._ssh_reopen.add((address, credential.login))
        except (ssh.SshError, session.SessionError) as exc:
            if isinstance(exc, ssh.SshError) and self.device.platform in SHARED_SSH_PLATFORMS:
                if exc.connection_refused:
                    raise SSHConnectionRefused() from None
                if (exc.channel_refused and connection is not None and self.device.platform != "junos"
                        and (address, credential.login) in self._ssh_reopen):
                    # The SSH server rejected opening the channel, before it could receive the command.
                    connection.close()
                    self._ssh_connections[address, credential.login] = None
                    return self._query(credential, command, any_status, address=address, with_stderr=with_stderr,
                                       with_status=with_status, raw=raw)
            detail = str(exc)
            if self.device.platform == "junos":
                detail = JUNOS_ENCRYPTED_VALUE.sub("<redacted>", detail)
            raise AccessError("query failed: %s" % detail) from None
        raw_stderr = getattr(result, "stderr", b"") or b""
        if self._is_fortinet:
            text, error_text = _read.query_answer(
                self.device.platform, self.device.name, command, result, is_show=_fortios_show,
                configuration=plugin_host.host().configuration, key=self.secret_tag_key,
                forbidden=self.fortios_redaction_values, any_status=any_status, raw=raw)
        else:
            if result.rc != 0 and not any_status:
                raise AccessError("query ended with exit status %s" % result.rc)
            text = prompt.cleaned(result.stdout.decode("utf-8", "replace"), self.device.platform)
            error_text = prompt.cleaned(raw_stderr.decode("utf-8", "replace"), self.device.platform)
            if result.rc != 255:
                firmware_warnings.observe_cli(self.device.name, self.device.platform, command, result.rc, text)
        if self.device.platform == "junos":
            # Scoped AAA reads use only server settings. The full snapshot stays in memory for configuration hashes.
            if JUNOS_AAA_QUERY.match(command):
                text = JUNOS_ENCRYPTED_VALUE.sub("<redacted>", text)
                text = JUNOS_AAA_SECRET.sub(r"\1<redacted>", text)
                error_text = JUNOS_AAA_SECRET.sub(r"\1<redacted>", error_text)
            error_text = JUNOS_ENCRYPTED_VALUE.sub("<redacted>", error_text)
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

    def check_ruckus_user_password(self, name, password):
        """Verify the new account in a separate pinned session without entering privileged mode."""
        from netops_admin import exec_ruckus

        address = self.device.address
        credential = vault.Credential("ruckus-local-check", "password", password, login=name)
        try:
            with session.Session(address, self.device.port, None, credential, self._host_key(address),
                                 legacy_ssh=self.device.legacy_ssh, timeout_seconds=LOGIN_TIMEOUT_SECONDS) as shell:
                return exec_ruckus.authenticate_local_user(shell, credential, LOGIN_TIMEOUT_SECONDS)
        except session.SessionError:
            return False

    def _ruckus_query(self, credential, address, command, with_status=False):
        """One read in a fresh interactive session (Unleashed has no exec channel): login, enable, the command."""
        from netops_admin import exec_ruckus
        user_listing = command.casefold().split()[:2] == ["show", "user"]
        seconds = QUERY_TIMEOUT_SECONDS if self.read_seconds is None else min(QUERY_TIMEOUT_SECONDS, self.read_seconds)
        try:
            with session.Session(address, self.device.port, None, credential, self._host_key(address),
                                 legacy_ssh=self.device.legacy_ssh, timeout_seconds=LOGIN_TIMEOUT_SECONDS) as shell:
                exec_ruckus.login(shell, credential, LOGIN_TIMEOUT_SECONDS)
                shell.send(command)
                _index, data = shell.expect([exec_ruckus.ENABLE_PROMPT], seconds)
        except session.SessionError as exc:
            if user_listing:
                raise AccessError("Ruckus user listing did not return a complete answer") from None
            raise AccessError("query failed: %s" % exc) from None
        text = data.decode("utf-8", "replace")
        firmware_warnings.observe_cli(self.device.name, self.device.platform, command, 0, text)
        if user_listing:
            text = exec_ruckus.ruckus_users.redact_passwords(text)
        return (0, text) if with_status else text

    def _session(self, *, check=False, keepalive=False):
        if self._is_fortinet:
            raise AccessError("Fortinet interactive SSH needs the operation session")
        address = (self.device.check_address or self.device.address) if check else self.device.address
        credential = self.check_credential if check else self.credential
        # Keep Cisco IOS configuration and timer checks in their existing interactive sessions.
        control = ((self._ssh_connections or {}).get((address, credential.login))
                   if self.device.platform in MULTIPLEXED_SSH_PLATFORMS else None)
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
        if self._is_fortinet:
            try:
                if check:
                    reader = self._fortinet(self.check_credential, self.device.check_address or self.device.address)
                else:
                    reader = self._fortinet(self.credential)
                with reader as shell:
                    self._verify_fortinet_hostname(shell, spec)

                    def read(command):
                        return _read.interactive_read(
                            self.device.platform, self.device.name, shell, command, spec,
                            line_seconds=_line_seconds, read_seconds=self.read_seconds, is_show=_fortios_show,
                            configuration=plugin_host.host().configuration, key=self.secret_tag_key,
                            forbidden=self.fortios_redaction_values)

                    return inspect(read)
            except session.SessionError as exc:
                raise AccessError("interactive query failed: %s" % exc) from None
        try:
            with self._session(check=True) if check else self._session() as shell:
                if check:
                    self._login(shell, spec, check=True)
                else:
                    self._login(shell, spec)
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
                    if self.device.platform == "nxos":
                        # The terminal read includes both the echoed command and the matched prompt anchor.
                        text = text.removesuffix(spec.anchor.decode("ascii"))
                        echo, separator, body = text.lstrip("\r\n").partition("\n")
                        if separator and echo.strip() == command:
                            text = body
                    firmware_warnings.observe_cli(self.device.name, self.device.platform, command, 0, text)
                    return text

                return inspect(read)
        except session.SessionError as exc:
            raise AccessError("interactive query failed: %s" % exc) from None

    def eos_stage_restore(self, label, configuration, spec):
        """Load a private EOS configuration into a pending session and read it back in memory."""
        if self.device.platform != "eos" or not re.fullmatch(r"netops-restore-[0-9a-f]{12}", label):
            raise AccessError("invalid EOS restore session")
        phase = "login"
        try:
            with self._session() as shell:
                self._login(shell, spec)

                def send_command(command, *, configuration_output=False, end_session=False):
                    shell.send(command)
                    _, data = shell.expect([spec.anchor], LINE_TIMEOUT_SECONDS)
                    _, prompt_tail = shell.expect(list(spec.ends), LINE_TIMEOUT_SECONDS)
                    if end_session and prompt_tail not in spec.ends:
                        raise AccessError("EOS did not leave the restore candidate")
                    text = data.decode("utf-8", "replace")
                    # A candidate read and leaving the pending session can both print informational ! lines.
                    refused = (re.search(r"(?m)^[ \t]*% ", text)
                               if configuration_output or end_session else spec.error(text))
                    if refused is not None:
                        raise AccessError("EOS refused the restore session step " + phase)
                    return data.removesuffix(spec.anchor)

                phase = "terminal length"
                send_command("terminal length 0")
                phase = "open candidate"
                send_command("configure session " + label)
                phase = "clean candidate"
                send_command("rollback clean-config")
                phase = "copy terminal"
                shell.send("copy terminal: session-config")
                shell.expect([re.compile(rb"when done enter one or more control-d[^\n]*\n")], LINE_TIMEOUT_SECONDS)
                due = time.monotonic() + SNAPSHOT_TIMEOUT_SECONDS
                for line in configuration.split("\n"):
                    remaining = due - time.monotonic()
                    if remaining <= 0:
                        raise AccessError("EOS restore transfer timed out")
                    shell.send(line)
                    shell.expect([b"\n"], min(remaining, LINE_TIMEOUT_SECONDS))
                shell.end_input()
                _, answer = shell.expect([spec.anchor], LINE_TIMEOUT_SECONDS)
                shell.expect(list(spec.ends), LINE_TIMEOUT_SECONDS)
                if (b"Copy completed successfully." not in answer
                        or spec.error(answer.decode("utf-8", "replace")) is not None):
                    raise AccessError("EOS did not acknowledge the restore transfer")
                phase = "read candidate"
                candidate = send_command("show session-config", configuration_output=True).decode("utf-8", "strict")
                phase = "leave candidate"
                send_command("exit", end_session=True)
                return candidate
        except (session.SessionError, UnicodeError):
            raise AccessError("the EOS restore transfer did not complete during " + phase) from None

    def secret_value(self, name: str) -> str:
        """The value of one vault entry that is not a login credential (a Ruckus WLAN passphrase reference). Only
        an api-token entry qualifies, so a reference cannot name the password or key of a device account."""
        try:
            entry = vault.load(self.device.vault, names=[name]).credential(name, where="the passphrase reference")
        except Exception as exc:
            raise Rejected(["the vault entry %s cannot be loaded (%s)" % (name, type(exc).__name__)]) from None
        if entry.kind != "api-token":
            raise Rejected(["the vault entry %s is not a secret entry (kind api-token)" % name])
        return entry.use()

    def apply(self, steps: list, spec, *, linger_progress=None) -> int:
        if not all(_usable_anchor(anchor) for anchor in [spec.anchor] + _alternatives(spec)):
            raise AccessError("the device hostname is not usable as a prompt anchor")
        if self._is_fortinet:
            return self._fortinet_apply(steps, spec)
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
            with self._session(**session_options) as shell:
                self._login(shell, spec)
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
        return _apply.verify_fortinet_hostname(shell, spec)

    def _writer(self):
        return self._fortinet(self.credential)

    def fortios_maintenance_command(self, command, *, question=None, required=False, sent=None, seconds=30):
        return _apply.fortios_maintenance_command(self._writer, command, question=question, required=required,
                                                  sent=sent, seconds=seconds)

    def _fortinet_password(self, shell, command, seconds, *, typed=None, required=False):
        return _apply.fortinet_password(shell, self.credential.use, command, seconds, typed=typed, required=required)

    def _fortinet_apply(self, steps, spec):
        def begin_answers(answers):
            self.last_answers = answers

        tools = _apply.LineTools(session_steps._step, _enter, _leave, _where, _without_secret, _answer,
                                 _line_seconds, _scope_transition)
        reader = plugin_host.as_api(self)
        return _apply.fortinet_apply(self._writer, reader, steps, spec, tools=tools, begin_answers=begin_answers,
                                     require_vdom=reader._require_vdom)

    def fortiadc_confirm_action(self, command, spec):
        return _apply.fortiadc_confirm_action(self._writer, plugin_host.as_api(self), command, spec)

    def fortiadc_ha_query(self, command):
        return _apply.fortiadc_ha_query(self._writer, self.device.platform, command)

    def fortiadc_reboot_return(self, sleep):
        from socket import create_connection

        def release():
            shell = self._fortinet_shells.pop(self.credential.login, None)
            if shell is not None:
                shell.close()

        return _apply.fortiadc_reboot_return(self.device, release if self._fortinet_shells is not None else None,
                                            sleep, create_connection)

    def _abort_block(self, shell, original, spec):
        return _apply.abort_block(shell, original, spec, _line_seconds)

    def generate_api_key(self, command: str, spec) -> str:
        """Return only the validated key line expected by the webhook installer."""
        if getattr(self.credential, "kind", None) != "password":
            raise AccessError("the API key needs a password write credential")
        if not HOSTNAME.fullmatch(spec.anchor.decode("ascii", "replace").strip().rstrip(".")):
            raise AccessError("the device hostname is not usable as a prompt anchor")
        if self._is_fortinet:
            return _apply.generate_api_key(self._writer, self.credential.use, command, spec)
        try:
            with self._session() as shell:
                self._login(shell, spec)
                shell.send(command)
                index, asked = shell.expect([PASSWORD_PROMPT, spec.anchor], LINE_TIMEOUT_SECONDS)
                if index != 0:
                    raise AccessError("the device did not ask for the administrator password")
                shell.send(self.credential.use())
                _index, answer = shell.expect([spec.anchor], LINE_TIMEOUT_SECONDS)
                shell.expect(list(spec.ends), LINE_TIMEOUT_SECONDS)
        except session.SessionError as exc:
            raise AccessError("interactive session failed while generating the API key: %s" % exc) from None
        return fortios.api_key((asked + answer).decode("utf-8", "replace"), response=True)


def _hide_values(text: str, values: set[str]) -> str:
    if not values:
        return text
    from netops_admin.ruckus import strip_terminal_controls

    text = strip_terminal_controls(text)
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


class SchemaAccess:
    def __init__(self,base,device):
        self.base=base;self.device=device;self.credential=base.credential;self.check_credential=base.check_credential
        self.lib,_=schema_runtime.policy(device)
        status=base.query("get system status")
        try:identity=platforms.version_record(status)
        except platforms.VersionRecordError:identity=None
        names=re.findall(r"(?m)^Hostname:\s+([A-Za-z0-9][A-Za-z0-9_.-]{0,63})\s*$",status)
        if identity is None or len(names)!=1:raise Rejected(["schema live identity cannot be established"])
        try:self.lib.require_identity(*identity)
        except ValueError:raise Rejected(["schema live identity differs from the measured library"]) from None
        self.hostname=names[0]
        # A composed schema read has no #config-version header; the verified identity names its model
        # and firmware (the measured volatile values of fortios_redact.VOLATILE are left out of secret_digest only for
        # that model and firmware)
        self.firmware=fortios_redact.firmware_identity(identity[0],identity[1],identity[2])
        self.spec=schema_runtime.exec_fortios.prompt_spec(self.hostname)

    @property
    def fortios_redaction_values(self):
        # the known values of the DeviceAccess this schema session reads through: every schema read and readback
        # (schema_runtime, exec_fortios) masks and digests with the same values as the base read
        return self.base.fortios_redaction_values

    def _public_fortios(self, answer, *, prompt_hostname=None):
        return fortios_redact.public_text(answer, self.base.secret_tag_key, getattr(self, "firmware", None),
                                          prompt_hostname=prompt_hostname, forbidden=self.fortios_redaction_values,
                                          configuration=plugin_host.host().configuration)

    def _require_vdom(self,domain):
        if domain not in self.device.schema["vdoms"]:
            raise Rejected(["schema live VDOM is outside the declared binding"])
        try:
            # the VDOM inventory is parsed from the public answer only
            answer=self._context(None,fortios_write_scope.INVENTORY)
            table=fortios_write_scope.inventory(self._body(answer))
        except Exception:
            raise Rejected(["schema live VDOM inventory cannot be established"]) from None
        if table is None or domain not in table.entries:
            raise Rejected(["schema live VDOM does not exist"])

    def _context(self, domain, command, check=False, allow_not_found=False, raw=False):
        """The answer of one command in the global or VDOM context. A show answer passes the input boundary
        unless ``raw`` - only the composition of a whole snapshot (redacted once as a
        whole, so the tags carry the full paths) and the own safeguard check read it raw."""
        answer=self._context_raw(domain, command, check, allow_not_found)
        if raw or not _fortios_show(command):
            return answer
        return self._public_fortios(answer, prompt_hostname=getattr(self, "hostname", None))

    def _context_raw(self, domain, command, check=False, allow_not_found=False):
        if domain is not None:
            self._require_vdom(domain)
        credential = self.check_credential if check else self.credential
        address = self.device.check_address or self.device.address if check else self.device.address
        try:
            with self.base._fortinet(credential, address) as shell:
                self.base._verify_fortinet_hostname(shell, self.spec)
                home = shell.context
                current = []
                if check and domain is not None:
                    status = self.base.check_query("get system status")
                    current = re.findall(r"(?m)^Current virtual domain:[ \t]+(\S+)[ \t]*$", status)
                direct = domain is not None and current == [domain] and home in (None, domain)
                if direct:
                    return self._read_scope(shell, command, allow_not_found)
                context = "global" if domain is None else "vdom"
                if home == context:
                    shell.close()
                    raise Rejected(["schema live session is already in the requested CLI context"])
                self._navigate(shell, "config " + context, context)
                try:
                    if domain is not None:
                        self._navigate(shell, "edit " + schema.quoted(domain), domain)
                    return self._read_scope(shell, command, allow_not_found)
                finally:
                    if not shell._closed:
                        self._navigate(shell, "end", home)
        except session.SessionError as exc:
            raise Rejected(["schema live read failed: %s" % exc]) from None

    def _navigate(self, shell, command, expected):
        result = shell.run(command, timeout_seconds=60, idle_timeout_seconds=60)
        if (result.rc or result.continuation or result.context != expected
                or fortios.cli_error("\n" + result.stdout.decode("utf-8", "replace")) is not None):
            shell.close()
            raise Rejected(["schema live CLI context could not be verified"])

    def _read_scope(self, shell, command, allow_not_found):
        result = self.base._fortinet_read(shell, command, 180 if command == "show" else 60,
                                         keep_refusal=allow_not_found, capture_max_bytes=schema_runtime.MAX_BYTES)
        text = fortios_redact.decode_config(result.stdout)
        if (result.rc or fortios.cli_error("\n" + text)) and not (allow_not_found and _fortios_missing(text)):
            raise Rejected(["schema live read context was refused"])
        return text

    def snapshot(self, check=False):
        with self.base.operation():
            return self._snapshot(check)

    @property
    def secret_tag_key(self):
        return self.base.secret_tag_key

    def raw_snapshot(self):
        """The unredacted composed snapshot of the write account, only for the audit gate of exec_fortios.audit_source.
        It stays in memory and is excluded from plan hashes."""
        with self.base.operation():
            return self._snapshot(False, raw=True)

    def snapshot_for_audit(self):
        with self.base.operation():
            return self._snapshot(False, for_audit=True)

    def _snapshot(self, check, raw=False, for_audit=False):
        outputs={}
        for domain in [None]+self.device.schema["vdoms"]:
            outputs[domain]=self._body(self._context(domain,"show",check,raw=True))
        text="config global\n"+outputs[None]+"end\nconfig vdom\n"
        for domain in self.device.schema["vdoms"]:
            text+="edit "+schema.quoted(domain)+"\n"+outputs[domain]+"next\n"
        text+="end\n"
        # the live schema snapshot composed of the global and VDOM show passes the boundary too
        composed=text
        text=self._public_fortios(text)
        tree=schema_runtime._parse(text)
        schema_runtime.scoped_fortios.views(self.lib,tree)
        if for_audit:
            return text, composed
        return composed if raw else text

    def observe(self, plan):
        with self.base.operation():
            return self._observe(plan)

    def _observe(self, plan):
        domains=list(dict.fromkeys(step["operation"]["scope"] for step in plan["schema_plan"]["operations"]))
        text="config global\n"
        if None in domains:
            text+=self._body(self._context(None,"show",True,raw=True))
        text+="end\nconfig vdom\n"
        for domain in domains:
            if domain is not None:
                text+="edit "+schema.quoted(domain)+"\n"+self._body(self._context(domain,"show",True,raw=True))+"next\n"
        text+="end\n"
        text=self._public_fortios(text)
        tree=schema_runtime._parse(text)
        schema_runtime._generated(tree,plan,"after")
        objects=[]
        for step in schema_runtime.targets(plan["schema_plan"]):
            _,_,node=schema_runtime.schema_plan._locate(tree,self.lib,step["operation"])
            objects.append(schema_runtime.schema_plan._digest(schema_runtime.schema_plan._state(node) if node is not None else None))
        return {"objects":objects}

    def _body(self, answer, required=True):
        # Check the whole reply before cutting out its blocks. Keep the original values internally so the composed
        # snapshot can bind them to their global or VDOM paths.
        lines=[]
        fortios_redact.redact(answer, normalized_lines=lines, prompt_hostname=getattr(self,"hostname",None),
                              forbidden=self.fortios_redaction_values,
                              configuration=plugin_host.host().configuration)
        start=next((i for i,x in enumerate(lines) if re.match(r"[ \t]*config[ \t]+",x)),None)
        end=max((i for i,x in enumerate(lines) if x.strip()=="end"),default=-1)
        if start is not None and end>=start:
            return "\n".join(lines[start:end+1])+"\n"
        if required:
            raise Rejected(["schema live snapshot boundaries are missing"])
        return answer

    def query(self,command,raw=False):
        allow_missing=re.fullmatch(r"show system automation-(?:action|trigger|stitch) "+re.escape(schema_runtime.fortios.SAFEGUARD_PREFIX)+r"[0-9a-f]{12}-[ats]",command) is not None
        answer=self._context(None,command,allow_not_found=allow_missing,raw=True)
        if not _fortios_show(command):
            return answer
        body=self._body(answer, required=False)
        if raw:
            return body
        return self._public_fortios(body)

    def raw_query(self,command):
        """The unredacted answer for the own safeguard check of exec_fortios (DeviceAccess.raw_query)."""
        return self.query(command,raw=True)

    def apply(self,lines,spec):
        return self.base.apply(lines,spec)
