from __future__ import annotations

from contextlib import ExitStack, contextmanager, nullcontext
import errno
import re
import time
from socket import SOCK_STREAM, getaddrinfo

from netops_auditor import collect, fortiadc_audit
from netops_core import hostkey, platforms, prompt, session, ssh, vault, schema
from netops_core import fortios as core_fortios
from netops_admin import fortinet_cli, fortios, fortios_redact, schema_runtime
from netops_admin.errors import Rejected
from netops_core.validation import unprintable_character

QUERY_TIMEOUT_SECONDS = 60.0
# vJunos under load answered ssh exec reads in more than 60 s (verification; the measurement of verification saw 121 s until
# the SSH banner), the same limit as a collected snapshot
JUNOS_QUERY_TIMEOUT_SECONDS = 180.0
SNAPSHOT_TIMEOUT_SECONDS = 180.0
LINE_TIMEOUT_SECONDS = 30.0
LOGIN_TIMEOUT_SECONDS = 30.0
PASSWORD_PROMPT = b"password:"
# the shortest part of the administrator password removed from the device answer to it (a shorter password: whole)
PASSWORD_FRAGMENT_BYTES = 4
EOS_SNAPSHOT = "show running-config"
NXOS_SNAPSHOT = "show running-config"
IOS_SNAPSHOT = "show running-config"
JUNOS_SNAPSHOT = "show configuration | display set"
FORTINET = ("fortios", "fortiadc")
FORTIOS_GUARD_ENTRY = re.compile(
    r'show (?:full-configuration )?system (?:automation-(?:action|trigger|stitch)|api-user|accprofile) "?'
    + re.escape(fortios.SAFEGUARD_PREFIX) + r'[0-9a-f]{12}-[a-z]+"?'
)
HOSTNAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")


class AccessError(Exception):
    def __init__(self, message, accepted_lines=0):
        super().__init__(message)
        self.accepted_lines = accepted_lines


# The full FortiADC configuration export for the auditor rules, read with the write account in
# the session of the operation. A login runs only when the operation has none yet (preview, doctor), within
# LOGIN_TIMEOUT_SECONDS; the identity and the export then share SNAPSHOT_TIMEOUT_SECONDS and FORTIADC_AUDIT_BYTES
# (counted from the bytes the transport received) with the pager and idle limits of fortiadc_audit.
FORTIADC_AUDIT_UNREADABLE = "fortiadc_audit_unreadable"
FORTIADC_AUDIT_BYTES = fortiadc_audit.MAX_BYTES
# the class of a budget the read spent before a command (fortiadc_audit.run_step), as the collector names it
_BUDGET_CLASSES = {"timeout": "timeout", "output_limit": "output-limit"}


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


def fortios_version_record(status):
    try:
        model, version, build = platforms.version_record(status)
    except platforms.VersionRecordError:
        return None
    if not model.startswith(platforms.PRODUCT_HARDWARE["fortios"]):
        return None
    return model, version, build


class DeviceAccess:
    _fortinet_shells = None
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
        except Exception as exc:
            raise AccessError("the credentials cannot be loaded (%s)" % type(exc).__name__) from None
        if self.check_credential.login == self.credential.login and device.platform != "ruckus":
            # Unleashed has one administrator account in the lab: its check reads run in an independent session
            raise AccessError("the check credential logs in with the write account")
        self._host_key_lines = {}
        self.last_stderr = ""

    @property
    def _is_fortinet(self):
        device = getattr(self, "device", None)
        return getattr(device, "platform", None) in FORTINET

    @contextmanager
    def operation(self):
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
                        raise AuditSessionLost(collect.fortiadc_failure(exc, True)) from None
                    raise
                self._fortinet_shells[credential.login] = shell
                self._fortinet_login_times[credential.login] = (began, time.monotonic())
            shell = self._fortinet_shells[credential.login]
            if audited_writer and (shell is None or shell._closed):
                raise AuditSessionLost()
            if shell is None:
                raise AccessError("Fortinet SSH login already failed in this operation")
            yield shell

    def fortios_login_times(self):
        return dict(self._fortinet_login_times)

    def fortios_rescue(self, rescue):
        credential = vault.load(self.device.vault, names=[rescue["credential"]]).credential(rescue["credential"])
        if credential.login != rescue["name"]:
            raise AccessError("the rescue credential does not match the rescue administrator")
        return self._fortios_path(credential, rescue["address"])

    def fortios_managed_path(self, address, *, check=False):
        credential = self.check_credential if check else self.credential
        return self._fortios_path(credential, address)

    @contextmanager
    def _fortios_path(self, credential, address):
        began = time.monotonic()
        with session.fortinet_session(self.device, credential, address=address,
                                      connect_timeout_seconds=LOGIN_TIMEOUT_SECONDS) as shell:
            opened = (began, time.monotonic())
            result = self._fortinet_read(shell, "get system status", QUERY_TIMEOUT_SECONDS)
            if result.rc or fortios_version_record(result.stdout.decode("utf-8")) is None:
                raise AccessError("the independent FortiOS session could not be verified")
            yield opened

    def fresh_fortios_query(self, command, *, check=False):
        credential, address = (self.check_credential, self.device.check_address or self.device.address) if check else (
            self.credential, self.device.address)
        with session.fortinet_session(self.device, credential, address=address,
                                      connect_timeout_seconds=LOGIN_TIMEOUT_SECONDS) as shell:
            result = self._fortinet_read(shell, command, QUERY_TIMEOUT_SECONDS)
            if result.rc:
                raise AccessError("the new FortiOS session could not read the administrator slots")
            return prompt.cleaned(result.stdout.decode("utf-8"), "fortios")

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
                    raise fortiadc_audit_rejected(collect.fortiadc_failure(exc, True)) from None
                self._fortinet_shells[login] = shell
            shell = self._fortinet_shells[login]
            if shell is None or shell._closed:
                raise AuditSessionLost()
            budget = fortiadc_audit.Budget(SNAPSHOT_TIMEOUT_SECONDS, FORTIADC_AUDIT_BYTES)
            budget.base = shell.seen_bytes

            def run(command):
                original = shell.context
                try:
                    result = fortiadc_audit.run_step(shell, budget, command)
                except fortiadc_audit.BudgetSpent as exc:
                    raise fortiadc_audit_rejected(_BUDGET_CLASSES.get(exc.code, "transport-error")) from None
                except (session.SessionError, ssh.SshError, OSError) as exc:
                    if shell._closed:
                        # Core closes the shell when run() fails: the write session of the operation is lost
                        raise AuditSessionLost(collect.fortiadc_failure(exc, False)) from None
                    raise fortiadc_audit_rejected(collect.fortiadc_failure(exc, False)) from None
                if result.continuation or result.context != original:
                    shell.close()
                    raise AuditSessionLost("transport-error")
                if result.rc == 1:
                    raise fortiadc_audit_rejected("command-refused")
                if result.rc != 0:
                    raise fortiadc_audit_rejected("transport-error")
                if budget.remaining_bytes(shell) < 0:
                    raise fortiadc_audit_rejected("output-limit")
                return bytes(result.stdout)

            try:
                audited = fortiadc_audit.read(run, login)
            except fortiadc_audit.IdentityError as exc:
                raise fortiadc_audit_rejected("identity-" + exc.code) from None
            if audited.integrity_reason or audited.context is None:
                raise fortiadc_audit_rejected(audited.integrity_reason or "context-missing")
            return audited

    def _host_key(self, address=None) -> str:
        address = address or self.device.address
        if self._is_fortinet:
            try:
                return hostkey.pinned_line(address, self.device.port, self.device.host_key_fingerprint,
                                           getattr(self.device, "host_key", None))
            except hostkey.HostKeyError as exc:
                raise AccessError("host key check failed: %s" % exc) from None
        if address not in self._host_key_lines:
            try:
                self._host_key_lines[address] = hostkey.scan(
                    address, self.device.port, self.device.host_key_fingerprint, QUERY_TIMEOUT_SECONDS,
                    legacy=self.device.legacy_ssh,
                )
            except hostkey.HostKeyError as exc:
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
            from netops_admin import exec_fortiadc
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
                timeout=SNAPSHOT_TIMEOUT_SECONDS,
            )
        except collect.CollectError as exc:
            raise AccessError("snapshot collection failed: %s" % exc) from None
        return taken.text

    def raw_snapshot(self) -> str:
        """A fresh unredacted FortiOS show for legacy_match of a 1.0.13 record."""
        return self._fortios_snapshot(raw=True)

    def snapshot_for_audit(self):
        """Return the public snapshot and its audit input from one FortiOS show."""
        return self._fortios_snapshot(for_audit=True)

    def _fortios_snapshot(self, raw=False, for_audit=False):
        # The Auditor integration runs separately. Preserve its console check
        # and decoding here, using the write-account PTY for both commands.
        try:
            with self._fortinet(self.credential) as shell:
                console = self._fortinet_read(shell, "get system console", SNAPSHOT_TIMEOUT_SECONDS)
                answer = prompt.cleaned(console.stdout.decode("utf-8", "replace"), "fortios")
                field = collect._field(answer, "output")
                if console.rc or field is None:
                    raise AccessError("cannot read output from 'get system console'")
                if field != "standard":
                    raise AccessError("set console output to standard first")
                result = self._fortinet_read(shell, "show", SNAPSHOT_TIMEOUT_SECONDS)
                if result.rc or not result.stdout.strip():
                    raise AccessError("show did not return a complete snapshot")
                text = prompt.cleaned(fortios_redact.decode_config(result.stdout), "fortios")
                # the single input boundary; only the public text leaves for every other reader
                if raw:
                    return text
                public = fortios_redact.public_text(text, self.secret_tag_key)
                # a record of 1.0.13 is compared over a new raw read of this held session
                public.legacy_match = lambda plan, expect, **options: _legacy_match(self, plan, expect, **options)
                return (public, text) if for_audit else public
        except AccessError as exc:
            raise AccessError("snapshot collection failed: %s" % exc) from None
        except session.SessionError as exc:
            raise AccessError("snapshot collection failed: %s" % exc) from None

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

    def check_query(self, command: str) -> str:
        return self._query(self.check_credential, command, any_status=True,
                           address=self.device.check_address or self.device.address)

    def check_query_status(self, command: str) -> tuple:
        return self._query(self.check_credential, command, any_status=True, with_status=True,
                           address=self.device.check_address or self.device.address)

    def own_query(self, command: str, check: bool = False) -> str:
        if check:
            return self._query(self.check_credential, command, any_status=True, with_stderr=True,
                               address=self.device.check_address or self.device.address)
        return self._query(self.credential, command, any_status=True, with_stderr=True)

    def _fortinet_read(self, shell, command, seconds, *, keep_refusal=False, capture_max_bytes=None):
        original = shell.context
        typed = fortios.typed if self.device.platform == "fortios" and "?" in command else None
        if keep_refusal or typed:
            result = fortinet_cli.dialog(shell, command, seconds, typed=typed, capture_max_bytes=capture_max_bytes)
        else:
            result = shell.run(command, timeout_seconds=seconds, idle_timeout_seconds=seconds,
                               capture_max_bytes=capture_max_bytes)
        if result.continuation or result.context != original:
            shell.close()
            raise AccessError("Fortinet query did not return to its original CLI context")
        return result

    def _query(self, credential, command: str, any_status: bool = False, address=None,
               with_stderr: bool = False, with_status: bool = False, raw: bool = False):
        address = address or self.device.address
        if self.device.platform == "ruckus":
            return self._ruckus_query(credential, address, command, with_status)
        limit = JUNOS_QUERY_TIMEOUT_SECONDS if self.device.platform == "junos" else QUERY_TIMEOUT_SECONDS
        limit = limit if self.read_seconds is None else min(limit, self.read_seconds)
        if self.read_time_left is not None:
            limit = min(limit, self.read_time_left())
            if limit <= 0:
                raise AccessError("no time left for the device read")
        guarded = self._is_fortinet and self.device.platform == "fortios" and FORTIOS_GUARD_ENTRY.fullmatch(command)
        try:
            if self._is_fortinet:
                with self._fortinet(credential, address) as shell:
                    try:
                        result = self._fortinet_read(shell, command, limit, keep_refusal=any_status or guarded)
                    except (session.SessionError, ssh.SshError, OSError, AccessError) as exc:
                        if self.device.platform == "fortiadc" and credential is self.credential and shell._closed:
                            raise AuditSessionLost(collect.fortiadc_failure(exc, False)) from None
                        raise
            else:
                result = ssh.run_command(
                    address, self.device.port, None, credential, self._host_key(address), command,
                    legacy_ssh=self.device.legacy_ssh, timeout_seconds=limit,
                )
        except (ssh.SshError, session.SessionError) as exc:
            raise AccessError("query failed: %s" % exc) from None
        config = self.device.platform == "fortios" and _fortios_show(command)
        decode = fortios_redact.decode_config if config else lambda data: data.decode("utf-8", "replace")
        stdout = decode(result.stdout)
        absent_guard = guarded and _fortios_missing(stdout)
        if result.rc != 0 and not (any_status or absent_guard):
            raise AccessError("query ended with exit status %s" % result.rc)
        text = prompt.cleaned(stdout, self.device.platform)
        raw_stderr = getattr(result, "stderr", b"") or b""
        error_text = prompt.cleaned(decode(raw_stderr), self.device.platform)
        if config and not raw:
            # Every FortiOS show passes the input boundary, including the error channel.
            text = fortios_redact.public_text(text, self.secret_tag_key)
            error_text = fortios_redact.public_text(error_text)
        self.last_stderr = error_text
        if not with_stderr:
            return (result.rc, text) if with_status else text
        # FortiADC (measured 7.6.7 build0676) writes the whole exec answer to stderr, so the readers that ask
        # for it (diagnose_query, own_query) keep the joined answer
        if len(raw_stderr) >= ssh.STDERR_MAX_BYTES:
            raise AccessError("query answer on stderr reached the capture limit")
        joined = "\n".join(part for part in (text, error_text) if part.strip())
        return (result.rc, joined) if with_status else joined

    def _ruckus_query(self, credential, address, command, with_status=False):
        """One read in a fresh interactive session (Unleashed has no exec channel): login, enable, the command."""
        from netops_admin import exec_ruckus
        seconds = QUERY_TIMEOUT_SECONDS if self.read_seconds is None else min(QUERY_TIMEOUT_SECONDS, self.read_seconds)
        try:
            with session.Session(address, self.device.port, None, credential, self._host_key(address),
                                 legacy_ssh=self.device.legacy_ssh, timeout_seconds=LOGIN_TIMEOUT_SECONDS) as shell:
                exec_ruckus.login(shell, credential, LOGIN_TIMEOUT_SECONDS)
                shell.send(command)
                _index, data = shell.expect([exec_ruckus.ENABLE_PROMPT], seconds)
        except session.SessionError as exc:
            raise AccessError("query failed: %s" % exc) from None
        text = data.decode("utf-8", "replace")
        return (0, text) if with_status else text

    def _session(self, *, check=False):
        if self._is_fortinet:
            raise AccessError("Fortinet interactive SSH needs the operation session")
        address = (self.device.check_address or self.device.address) if check else self.device.address
        credential = self.check_credential if check else self.credential
        return session.Session(
            address, self.device.port, None, credential, self._host_key(address) if check else self._host_key(),
            legacy_ssh=self.device.legacy_ssh, timeout_seconds=LOGIN_TIMEOUT_SECONDS,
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
                        seconds = _line_seconds(spec, command)
                        if self.read_seconds is not None:
                            seconds = min(seconds, self.read_seconds)
                        result = self._fortinet_read(shell, command, seconds)
                        config = self.device.platform == "fortios" and _fortios_show(command)
                        text = (fortios_redact.decode_config(result.stdout) if config
                                else result.stdout.decode("utf-8", "replace"))
                        if result.rc or spec.error("\n" + text) is not None:
                            raise AccessError("interactive query was refused")
                        if config:
                            # a show of an interactive reader is public too
                            return fortios_redact.public_text(text, self.secret_tag_key)
                        return text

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
                    return text

                return inspect(read)
        except session.SessionError as exc:
            raise AccessError("interactive query failed: %s" % exc) from None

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

    def apply(self, steps: list, spec) -> int:
        if not all(_usable_anchor(anchor) for anchor in [spec.anchor] + _alternatives(spec)):
            raise AccessError("the device hostname is not usable as a prompt anchor")
        if self._is_fortinet:
            return self._fortinet_apply(steps, spec)
        anchors = [spec.anchor] + _alternatives(spec)
        prompts = anchors + ([spec.continuation] if spec.continuation else [])
        if any(_step(step)[0] == "password" for step in steps) and getattr(self.credential, "kind", None) != "password":
            raise AccessError("the administrator password prompt needs a password write credential")
        accepted, frames, answers = 0, [], []
        self.last_answers = answers
        guard, sent, answered = self.line_guard, self.line_sent, self.line_answered
        secret_values = set()
        answer_secrets = getattr(spec, "answer_secrets", None)
        try:
            with self._session() as shell:
                self._login(shell, spec)
                for number, step in enumerate(steps, 1):
                    kind, text, pattern = _step(step)
                    if guard is not None and not guard():
                        raise AccessError("line %d was not sent: the safeguard of the device has too little time left"
                                          % number, accepted)
                    _enter(frames, text)
                    typed = spec.typed(text) if spec.typed else text
                    resolve = getattr(spec, "resolve", None)
                    if resolve is not None:
                        # wireless dhcp: a vault reference in the line becomes its secret only here, in the transport
                        typed = resolve(typed, self)
                    if answer_secrets is not None:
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
                        index, data = shell.expect(([PASSWORD_PROMPT] if kind == "password" else []) + prompts,
                                                   seconds)
                        if kind == "password" and index == 0:
                            shell.send(self.credential.use())
                            index, answer = shell.expect(prompts, seconds)
                            data += answer
                        elif kind == "password":
                            index -= 1
                        if index < len(anchors):
                            _tail_index, tail = shell.expect(list(spec.ends), seconds)
                            data += tail
                    answer = data.decode("utf-8", "replace")
                    answers.append(_hide_values(answer, secret_values))
                    # A Ruckus passphrase can contain the same word as a CLI acceptance marker.
                    marker = spec.error(answer)
                    if marker is not None:
                        detail = _hide_values(_answer(spec, answer, marker), secret_values)
                        raise AccessError("line %d%s was refused by the device: %s"
                                          % (number, _where(frames), detail), accepted)
                    _leave(frames, text)
                    accepted += 1
                    if answered is not None:
                        answered(number, answers[-1])
        except session.SessionError as exc:
            reason = _hide_values(str(exc), secret_values)
            raise AccessError("interactive session failed after %d lines: %s" % (accepted, reason), accepted) from None
        return accepted

    def _verify_fortinet_hostname(self, shell, spec):
        if not fortinet_cli.has_hostname(shell, _login_anchor(spec)):
            shell.close()
            raise AccessError("the Fortinet prompt does not match the device hostname")

    def _fortinet_password(self, shell, command, seconds, *, typed=None, required=False):
        # both dialogs await the prompt of the command (a `next` returns to the table), never the one of the password
        reply = fortinet_cli.dialog(shell, command, seconds, typed=typed, password=True, prompt_for=command)
        if reply.password and not reply.rc:
            try:
                answer = fortinet_cli.dialog(shell, self.credential.use(), seconds, password=True, prompt_for=command)
                if answer.password:
                    raise AccessError("the device did not accept the administrator password")
                return answer
            except BaseException:
                shell.close()
                raise
        if reply.password:
            shell.close()
        if required:
            raise AccessError("the device did not ask for the administrator password")
        return reply

    def _fortinet_apply(self, steps, spec):
        prepared = [_step(step) for step in steps]
        if any(kind not in ("line", "password") for kind, _, _ in prepared):
            raise AccessError("unsupported Fortinet session step")
        if any(kind == "password" for kind, _, _ in prepared) and self.credential.kind != "password":
            raise AccessError("the administrator password prompt needs a password write credential")
        accepted, frames, answers = 0, [], []
        self.last_answers = answers
        continuing, quotes = False, (False, False)
        password = self.credential.use() if any(kind == "password" for kind, _, _ in prepared) else ""
        tokens = {match[1].encode("ascii") for _, text, _ in prepared
                  if (match := re.fullmatch(r'set value "Bearer ([0-9A-Za-z]+)"', text))}
        # A write with vault secrets resolves every line before the first one is
        # sent (nothing is sent when one cannot be resolved) and hides the values in every answer right after it is
        # decoded, before it is kept, passed to line_answered or named by an error
        bundle = getattr(spec, "secret_bundle", None)
        wire = [text for _, text, _ in prepared]
        if bundle is not None:
            from netops_admin import fortios_secrets
            try:
                wire = bundle.resolve_all(wire)
            except fortios_secrets.SecretUnusable as exc:
                raise AccessError("no line was sent: %s (%s)" % (exc, fortios_secrets.REF_UNUSABLE), 0) from None

        def redacted(data, secret):
            for token in tokens:
                data = data.replace(token, b"<token>")
            text = _without_secret(data, secret).decode("utf-8", "replace")
            return bundle.hide(text) if bundle is not None else text

        try:
            with self._fortinet(self.credential) as shell:
                self._verify_fortinet_hostname(shell, spec)
                original = shell.context
                try:
                    for number, (kind, text, _) in enumerate(prepared, 1):
                        if self.line_guard is not None and not self.line_guard():
                            raise AccessError("line %d was not sent: the safeguard of the device has too little time left"
                                              % number, accepted)
                        if not continuing:
                            _enter(frames, text)
                        seconds = _line_seconds(spec, text)
                        if kind == "password":
                            try:
                                reply = self._fortinet_password(shell, text, seconds, typed=spec.typed)
                            except AccessError as exc:
                                raise AccessError(str(exc), accepted) from None
                        elif (self.device.platform == "fortios" and re.fullmatch(
                                re.escape(fortios.SWITCH_POE_RESET) + r"S[A-Z0-9]{11,15} port[1-9][0-9]{0,2}", text)):
                            command = wire[number - 1]
                            reply = fortinet_cli.dialog(shell, command, seconds, typed=spec.typed, confirmation=True,
                                                        sent=self.line_sent if number == 1 else None)
                            if reply.confirmation and reply.rc == 0:
                                reply = fortinet_cli.dialog(shell, "y", seconds, confirmation=True, prompt_for=command)
                        else:
                            reply = fortinet_cli.dialog(shell, wire[number - 1], seconds, typed=spec.typed,
                                                        sent=self.line_sent if number == 1 else None)
                        data = b"\n" + reply.stdout
                        answer = data.decode("utf-8", "replace")
                        secret = password if kind == "password" else ""
                        answers.append(redacted(data, secret))
                        marker = spec.error(answer)
                        if marker is not None or reply.rc == 1 or reply.password or reply.confirmation:
                            if reply.continuation or reply.password or reply.confirmation:
                                shell.close()
                            detail = _answer(spec, answer if bundle is None else answers[-1], marker or "CLI error")
                            raise AccessError("line %d%s was refused by the device: %s"
                                              % (number, _where(frames), redacted(detail.encode("utf-8"), secret)),
                                              accepted)
                        if self.device.platform == "fortios":
                            if continuing or text.startswith('set script "'):
                                quotes = core_fortios._quote_state(("\n" if continuing else "") + text, *quotes)
                            if reply.continuation != quotes[0] or not _scope_transition(
                                    frames, text, original, reply.context, continuing):
                                shell.close()
                                raise AccessError("line %d did not return the expected FortiOS CLI context" % number,
                                                  accepted)
                        if not continuing:
                            _leave(frames, text)
                        continuing = reply.continuation
                        accepted += 1
                        if self.line_answered is not None:
                            self.line_answered(number, answers[-1])
                    if continuing or frames or shell.context != original:
                        raise AccessError("Fortinet write did not return to its original CLI context", accepted)
                except BaseException as exc:
                    if (not continuing and shell.context != original and self.device.platform == "fortios"
                            and isinstance(exc, AccessError) and "was refused by the device" in str(exc)
                            and self._abort_block(shell, original, spec)):
                        frames.clear()
                    if continuing or shell.context != original or (original is not None and frames):
                        shell.close()
                    raise
        except session.SessionError as exc:
            reason = redacted(str(exc).encode("utf-8"), password)
            raise AccessError("interactive session failed after %d lines: %s" % (accepted, reason), accepted) from None
        return accepted

    def _abort_block(self, shell, original, spec) -> bool:
        """firewall commit: a line the device refused inside a config or edit block leaves FortiOS in that block. `abort`
        discards the unfinished edit and returns the held session to its context, so the return of a profile batch
        runs on the same session (one held session per operation and account)."""
        try:
            reply = fortinet_cli.dialog(shell, "abort", _line_seconds(spec, "abort"))
        except Exception:
            return False
        return reply.rc == 0 and not reply.continuation and not reply.password and shell.context == original

    def generate_api_key(self, command: str, spec) -> str:
        """Return only the validated key line expected by the webhook installer."""
        if getattr(self.credential, "kind", None) != "password":
            raise AccessError("the API key needs a password write credential")
        if not HOSTNAME.fullmatch(spec.anchor.decode("ascii", "replace").strip().rstrip(".")):
            raise AccessError("the device hostname is not usable as a prompt anchor")
        if self._is_fortinet:
            try:
                with self._fortinet(self.credential) as shell:
                    self._verify_fortinet_hostname(shell, spec)
                    original = shell.context
                    reply = self._fortinet_password(shell, command, LINE_TIMEOUT_SECONDS, required=True)
                    if reply.continuation or reply.context != original:
                        shell.close()
                        raise AccessError("API key generation did not return to its original CLI context")
                    answer = reply.stdout.decode("utf-8", "replace")
                    if reply.rc or spec.error("\n" + answer) is not None:
                        raise AccessError("the device refused API key generation")
                    # Parse before redaction: a password fragment can occur in the fixed header or the key.
                    return fortios.api_key(answer, response=True)
            except session.SessionError as exc:
                raise AccessError("interactive session failed while generating the API key: %s" % exc) from None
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


def _scope_transition(frames, command, home, context, continuing):
    if continuing or len(frames) != 1:
        return True
    scope, _ = frames[0]
    if scope not in ("config global", "config vdom"):
        return True
    if command == scope:
        return context == scope.split()[1]
    if command == "end":
        return context == home
    if scope == "config vdom" and command.startswith("edit "):
        tokens = core_fortios.tokenize(command)
        return len(tokens) == 2 and context == tokens[1]
    return True


def _legacy_match(access, plan, expect, **options):
    from netops_admin import exec_fortios

    return exec_fortios.legacy_match(access, plan, expect, **options)


def _fortios_show(command) -> bool:
    """Whether a FortiOS command is a show (its answer is configuration): the first word separated by any whitespace
    (a tab, several spaces), in any case and also abbreviated as the CLI accepts it (sh, sho). Fail-closed: a command
    that is no text is treated as a show."""
    if not isinstance(command, str):
        return True
    words = command.split()
    return bool(words) and len(words[0]) >= 2 and "show".startswith(words[0].casefold())


def _fortios_missing(text):
    lines = [line.strip() for line in text.splitlines() if line.strip()]
    return lines in ([fortios.NOT_FOUND], [fortios.NOT_FOUND, "Command fail. Return code -3"])


def _line_seconds(spec, text) -> float:
    limit = getattr(spec, "seconds", None)
    return LINE_TIMEOUT_SECONDS if limit is None else float(limit(text))


def _enter(frames, text):
    words = text.strip().split(None, 1)
    if words[:1] == ["config"]:
        frames.append([text.strip(), None])
    elif words[:1] == ["edit"] and frames:
        frames[-1][1] = text.strip()


def _leave(frames, text):
    word = text.strip()
    if word == "next" and frames:
        frames[-1][1] = None
    elif word == "end" and frames:
        frames.pop()


def _where(frames) -> str:
    parts = [part for frame in frames for part in frame if part]
    return " (%s)" % ", ".join(parts) if parts else ""


def _without_secret(data: bytes, secret: str) -> bytes:
    """The device answer without the secret and without any part of it of PASSWORD_FRAGMENT_BYTES or more (a device
    that repeats, cuts or wraps the typed password in an error line); each covered run becomes <redacted>."""
    value = secret.encode("utf-8")
    if not value or not data:
        return data
    size = min(len(value), PASSWORD_FRAGMENT_BYTES)
    covered = bytearray(len(data))
    for fragment in {value[index:index + size] for index in range(len(value) - size + 1)}:
        start = data.find(fragment)
        while start >= 0:
            covered[start:start + size] = b"\1" * size
            start = data.find(fragment, start + 1)
    if not any(covered):
        return data
    kept, index = bytearray(), 0
    while index < len(data):
        if covered[index]:
            while index < len(data) and covered[index]:
                index += 1
            kept += b"<redacted>"
        else:
            kept.append(data[index])
            index += 1
    return bytes(kept)


def _hide_values(text: str, values: set[str]) -> str:
    if not values:
        return text
    from netops_admin.ruckus import strip_terminal_controls

    text = strip_terminal_controls(text)
    pattern = "|".join(re.escape(value) for value in sorted(values, key=len, reverse=True))
    return re.sub(pattern, "<redacted>", text)


def _answer(spec, data: str, marker: str) -> str:
    rows = data.replace("\r", "").split("\n")[1:]
    found = [row.strip() for row in rows if row.strip() and spec.error("\n" + row) is not None]
    return " | ".join(found) or marker


def _login_anchor(spec) -> bytes:
    return spec.anchor.lstrip(b"\n")


def _alternatives(spec) -> list:
    """The alternative prompt anchors of the spec (junos port ownership: the old and the new Junos host name)."""
    return list(getattr(spec, "anchors", ()) or ())


def _usable_anchor(anchor: bytes) -> bool:
    """A prompt anchor is a host name, optionally after the "@" of a Junos prompt."""
    text = anchor.decode("ascii", "replace").strip().rstrip(".")
    return bool(HOSTNAME.fullmatch(text[1:] if text.startswith("@") else text))


def _step(step):
    if isinstance(step, str):
        return "line", step, None
    if step[0] == "raw" and len(step) == 2:
        return "raw", step[1], None
    if step[0] == "password" and len(step) == 2:
        return "password", step[1], None
    if step[0] == "ask" and len(step) == 3:
        return "ask", step[1], step[2]
    raise AccessError("unknown session step")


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

    def _require_vdom(self,domain):
        if domain not in self.device.schema["vdoms"]:
            raise Rejected(["schema live VDOM is outside the declared binding"])
        try:
            # the VDOM inventory is parsed from the public answer only
            answer=self._context(None,"show full-configuration system vdom-property")
            table=core_fortios.parse(self._body(answer)).section("system vdom-property")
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
        return fortios_redact.public_text(answer,self.base.secret_tag_key,getattr(self,"firmware",None),
                                          prompt_hostname=getattr(self,"hostname",None))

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
        text=fortios_redact.public_text(text,self.base.secret_tag_key,getattr(self,"firmware",None))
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
        text=fortios_redact.public_text(text,self.base.secret_tag_key,getattr(self,"firmware",None))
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
        fortios_redact.redact(answer, normalized_lines=lines, prompt_hostname=getattr(self,"hostname",None))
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
        return fortios_redact.public_text(body,self.base.secret_tag_key,getattr(self,"firmware",None))

    def raw_query(self,command):
        """The unredacted answer for the own safeguard check of exec_fortios (DeviceAccess.raw_query)."""
        return self.query(command,raw=True)

    def apply(self,lines,spec):
        return self.base.apply(lines,spec)
