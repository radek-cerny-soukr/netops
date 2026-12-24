"""Pinned SSH PTY for Ruckus ZoneFlex standalone."""

from __future__ import annotations

import re
import threading
import time
from dataclasses import dataclass, field, replace

from netops_core import hostkey, platforms, prompt, session, ssh, tested

from . import ruckus_zoneflex as zoneflex
from .tested_builds import RUCKUS_ZONEFLEX_CORE_BUILDS

_LOGIN = re.compile(rb"(?m)^Please login:[ \t]*\Z")
_PASSWORD = re.compile(rb"(?im)^password[ \t]*:[ \t]*\Z")
_PROMPT = re.compile(rb"(?:\A|(?<=[\r\n]))" + prompt.RUCKUS_ZONEFLEX_PROMPT.encode("ascii") + rb"\Z")
_AUTH_REFUSAL = re.compile(rb"(?im)^(?:login incorrect|invalid password|authentication failed)[.! \t]*(?:\r?\n|\Z)")
_QUIT = re.compile(rb"(?m)^Quit:[ \t]*\r*\nOK[ \t]*(?:\r*\n|\Z)")
# Limit the operands as well as the command names. Some CLI getters return
# credentials, and some (such as capture) can perform actions.
_READ_COMMAND = re.compile(
    r"get (?:version|wlanlist|device-name|uptime|remote-mgmt|ssh|https|snmp|dhcpc|dns|ntp|countrycode"
    r"|syslog info|ipaddr (?:wan|mgmt)|eth(?: (?:eth)?[0-9]+)?|interface(?: eth[0-9]+)?"
    r"|(?:ssid|state) wlan[0-9]+|(?:channel|txpower|channelavailability) wifi[0-9]+"
    r"|station wlan[0-9]+ (?:list|info|stats) (?:all|(?:[0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2})"
    r"|\?|help|sysinfo|ethinfo|vlan|mgmt|station all)"
)
# Opt-in for the Auditor, which projects secret-bearing getters in memory.
_AUDIT_READ_COMMAND = re.compile(
    r"get (?:ap-mode|http|telnet|snmpv3|snmp-acl|login|(?:encryption|ci|pmf|interface) wlan[0-9]{1,3})"
)
_QUIET = 0.12
_MAX_COMMAND = 1024
_EOF = re.compile(rb"(?!)")
_CLI_REFUSAL = re.compile(
    rb"(?im)^[ \t]*(?:Command is not recognized:|(?:[^:\n]+:[ \t]*)?Invalid\b"
    rb"|Usage:|(?:Error|Failed):|(?:Access|Permission) denied\b|Not supported\b)"
)
_SET_PARAMETER_ERROR = re.compile(rb"(?im)^[ \t]*parameter error[ \t]*$")
_MGMT_UNAVAILABLE = re.compile(rb"Network mgmt:[ \t]*n/a[ \t\n]*\Z")
_SNMP_COMMUNITY = re.compile(rb"(?im)^([ \t]*SNMPv2[ \t]+(?:ro|rw)[ \t]+community[ \t]*:[ \t]*)\S[^\n]*")


@dataclass(frozen=True)
class Result(ssh.Result):
    stdout: bytes = field(repr=False)
    refusal: str | None = None
    complete: bool = True


@dataclass(frozen=True)
class Doctor:
    reachable: bool | None
    authenticated: bool
    identity: zoneflex.Identity | None = None
    read_capable: bool = False
    write_capable: bool | None = None
    firmware_support: dict | None = None
    failure: str | None = None


class _LoginFailure(session.SessionError):
    def __init__(self, message, *, code, reachable):
        super().__init__(message, code=code)
        self.reachable = reachable


class _Terminal(session.Session):
    _shell_login = True

    def _terminal_options(self, workspace):
        self._client_log = workspace + "/client.log"
        return ("-e", "none", "-o", "HostKeyAlgorithms=+ssh-rsa", "-o", "UpdateHostKeys=no",
                "-o", "LogLevel=ERROR", "-E", self._client_log)

    def diagnostic(self):
        try:
            return ssh.reason(ssh.final_said(ssh._client_log_tail(self._client_log)))
        except FileNotFoundError:
            return ""


def _output(data, command):
    body = data[:_PROMPT.search(data).start()]
    lines = re.sub(rb"\r+\n|\r", b"\n", body).strip(b"\n").split(b"\n")
    if lines[0].strip() == command.encode("ascii"):
        lines.pop(0)
    while lines and not lines[-1].strip():
        lines.pop()
    sealed = bool(lines and lines[-1].strip() == b"OK")
    if sealed:
        lines.pop()
    return b"\n".join(lines) + (b"\n" if lines else b""), sealed


class ZoneFlexSession:
    def __init__(self, address, port, login, credential, key_line, *, connect_timeout_seconds,
                 timeout_seconds, idle_timeout_seconds, capture_max_bytes, spawn, audit_reads=False):
        connect = ssh._checked_timeout(connect_timeout_seconds)
        self._idle = ssh._checked_timeout(idle_timeout_seconds)
        self._operation = threading.Lock()
        self._clock = ssh._clock(None)
        self._audit_reads = audit_reads
        if ssh._checked_credential(credential) != ssh.KIND_PASSWORD:
            raise session.SessionError("ZoneFlex requires a vault password record", code="invalid_credential")
        password = credential.use()
        if not isinstance(password, str) or not password or any(not character.isprintable() for character in password):
            raise session.SessionError("ZoneFlex requires a printable CLI password", code="invalid_credential")

        terminal = _Terminal(address, port, login, credential, key_line, timeout_seconds=timeout_seconds,
                             capture_max_bytes=capture_max_bytes, spawn=spawn)
        self._terminal = terminal
        self.login = terminal.login
        deadline = time.monotonic() + connect
        reachable = None
        try:
            self._expect((_LOGIN,), deadline)
            reachable = True
            terminal.send(self.login)
            self._expect((_PASSWORD,), deadline)
            terminal.send(password)
            kind, banner = self._expect((_PROMPT, _LOGIN, _PASSWORD, _AUTH_REFUSAL), deadline)
            if kind:
                raise _LoginFailure("ZoneFlex refused the CLI credential", code="credential_refused", reachable=True)
            self._banner = zoneflex.banner_identity(banner)
        except _LoginFailure:
            terminal.close()
            raise
        except session.SessionError as exc:
            diagnosis = terminal.diagnostic()
            terminal.close()
            if "pinned one" in diagnosis:
                reachable = True
                code = "host_key_mismatch"
            elif "share no algorithm" in diagnosis:
                reachable = True
                code = "ssh_negotiation"
            elif diagnosis == ssh.AUTH_REFUSED:
                reachable = True
                code = "credential_refused"
            else:
                code = exc.code or "connection_failed"
                if reachable is None:
                    if diagnosis in {"the device refused the connection", "the device closed the connection"}:
                        reachable = True
                    elif diagnosis in {"the device was not reachable", "the name did not resolve"}:
                        reachable = False
            raise _LoginFailure("ZoneFlex did not complete CLI login", code=code, reachable=reachable) from None
        except BaseException:
            terminal.close()
            raise

    def _expect(self, patterns, deadline, *, capture_max_bytes=None):
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise session.SessionError("ZoneFlex SSH reached its timeout", code="timeout")
        return self._terminal.expect(patterns, remaining, quiet_seconds=_QUIET,
                                     idle_timeout_seconds=self._idle, capture_max_bytes=capture_max_bytes)

    def run(self, command: str, *, additional_read=None, timeout_seconds=None, capture_max_bytes=None) -> Result:
        """Run one read-only get command. stdout omits the echo, OK and prompt."""
        if (not isinstance(command, str) or len(command) > _MAX_COMMAND
                or not re.fullmatch(r"get [ -~]+", command)):
            raise session.SessionError("ZoneFlex SSH requires a supported read command", code="invalid_command")
        query = " ".join(part for part in command.split(" ") if part)
        allowed = (_READ_COMMAND.fullmatch(query) or (self._audit_reads and _AUDIT_READ_COMMAND.fullmatch(query))
                   or (additional_read is not None and additional_read(query)))
        if not allowed:
            raise session.SessionError("ZoneFlex SSH requires a supported read command", code="invalid_command")
        if not self._operation.acquire(blocking=False):
            raise session.SessionError("ZoneFlex SSH already has a command in progress", code="busy")
        try:
            if self._terminal._closed:
                raise session.SessionError("ZoneFlex SSH session is already closed", code="disconnected")
            started = ssh._moment(self._clock)
            timeout = self._terminal.timeout_seconds if timeout_seconds is None else ssh._checked_timeout(timeout_seconds)
            deadline = time.monotonic() + timeout
            self._terminal.send(query)
            _, data = self._expect((_PROMPT,), deadline, capture_max_bytes=capture_max_bytes)
            output, sealed = _output(data, query)
            if self._audit_reads:
                echo = re.split(rb"[\r\n]+", data.lstrip(b"\r\n"), maxsplit=1)[0].strip()
                if echo != query.encode("ascii"):
                    return Result(2, b"", "", started, max(started, ssh._moment(self._clock)),
                                  refusal="unexpected_echo", complete=False)
            refusal = None
            if not sealed and _CLI_REFUSAL.match(output):
                refusal = "device_cli_error"
            elif query == "get ipaddr mgmt" and _MGMT_UNAVAILABLE.fullmatch(output):
                refusal = "not_applicable"
            if query == "get snmp":
                output = _SNMP_COMMUNITY.sub(rb"\1[REDACTED]", output)
            finished = max(started, ssh._moment(self._clock))
            if not sealed and not refusal:
                self._terminal.close()
                return Result(2, output, "", started, finished, complete=False)
            return Result(int(refusal is not None), output, "", started, finished,
                          refusal=refusal, complete=refusal is None)
        except session.SessionError as exc:
            self._terminal.close()
            raise session.SessionError("ZoneFlex SSH did not return a command response",
                                       exc.transcript_bytes, code=exc.code) from None
        except BaseException:
            self._terminal.close()
            raise
        finally:
            self._operation.release()

    def write(self, command: str, allowed) -> Result:
        """Run one printable set command explicitly allowed by the caller."""
        if (not isinstance(command, str) or not re.fullmatch(r"set [ -~]+", command)
                or len(command) > _MAX_COMMAND or not allowed(command)):
            raise session.SessionError("ZoneFlex SSH requires an allowed set command", code="invalid_command")
        if not self._operation.acquire(blocking=False):
            raise session.SessionError("ZoneFlex SSH already has a command in progress", code="busy")
        terminal = self._terminal
        try:
            if terminal._closed:
                raise session.SessionError("ZoneFlex SSH session is already closed", code="disconnected")
            started = ssh._moment(self._clock)
            deadline = time.monotonic() + terminal.timeout_seconds
            terminal.send(command)
            _, data = self._expect((_PROMPT,), deadline)
            output, sealed = _output(data, command)
            finished = max(started, ssh._moment(self._clock))
            if _CLI_REFUSAL.search(output) or _SET_PARAMETER_ERROR.search(output):
                return Result(1, output, "", started, finished, refusal="device_cli_error", complete=False)
            if not sealed or output.strip():
                terminal.close()
                return Result(2, output, "", started, finished, complete=False)
            return Result(0, output, "", started, finished)
        except session.SessionError as exc:
            terminal.close()
            raise session.SessionError("ZoneFlex SSH did not return a write response",
                                       exc.transcript_bytes, code=exc.code) from None
        except BaseException:
            terminal.close()
            raise
        finally:
            self._operation.release()

    def inspect_identity(self) -> zoneflex.Identity | None:
        result = self.run(zoneflex.VERSION)
        found = zoneflex.identity(result.stdout) if result.rc == 0 else None
        if found is None or self._banner is None:
            return found
        return replace(found, serial=self._banner[1]) if self._banner[0] == found.model else None

    def doctor(self) -> Doctor:
        """Check identity and operational reads. Infer the built-in super role."""
        identity = None
        support = None
        writable = True if self.login == "super" else None
        try:
            identity = self.inspect_identity()
            if identity is None:
                return Doctor(True, True, write_capable=writable, failure="identity_unverified")
            support = tested.support(zoneflex.PLATFORM, identity.version, RUCKUS_ZONEFLEX_CORE_BUILDS,
                                     model=identity.model)
            result = self.run(zoneflex.READ_PROBE)
        except session.SessionError as exc:
            return Doctor(True, True, identity, write_capable=writable, firmware_support=support,
                          failure=exc.code or "diagnostic_failed")
        if result.rc:
            return Doctor(True, True, identity, write_capable=writable, firmware_support=support,
                          failure=result.refusal or "incomplete_output")
        if not result.stdout.strip():
            return Doctor(True, True, identity, write_capable=writable, firmware_support=support,
                          failure="read_unverified")
        return Doctor(True, True, identity, True, writable, support)

    def logout(self) -> None:
        with self._operation:
            if self._terminal._closed:
                return
            deadline = time.monotonic() + min(self._idle, self._terminal.timeout_seconds)
            try:
                self._terminal.send("exit")
                self._terminal.expect((_QUIT,), deadline - time.monotonic())
                try:
                    self._expect((_EOF,), deadline)
                except session.SessionError as exc:
                    if exc.code != "disconnected":
                        raise
            except session.SessionError:
                raise session.SessionError("ZoneFlex SSH could not confirm logout", code="logout_failed") from None
            finally:
                self._terminal.close()

    def close(self) -> None:
        try:
            self.logout()
        except session.SessionError:
            pass

    def __enter__(self) -> ZoneFlexSession:
        return self

    def __exit__(self, kind, value, trace) -> bool:
        if kind is None:
            self.logout()
        else:
            self.close()
        return False


def open_session(device, credential, *, address=None, port=None, login=None,
                 connect_timeout_seconds=20.0, timeout_seconds=ssh.DEFAULT_TIMEOUT_SECONDS,
                 idle_timeout_seconds=15.0, capture_max_bytes=ssh.CAPTURE_MAX_BYTES, spawn=None,
                 audit_reads=False) -> ZoneFlexSession:
    """Open one SSH PTY using the inventory pin and a product vault credential."""
    try:
        selected = platforms.normalize(getattr(device, "platform", None))
    except platforms.PlatformError:
        selected = None
    if selected != zoneflex.PLATFORM:
        raise session.SessionError("ZoneFlex SSH requires a ZoneFlex target", code="invalid_platform")
    address = getattr(device, "address", None) if address is None else address
    port = getattr(device, "port", None) if port is None else port
    key_line = hostkey.pinned_line(address, port, getattr(device, "host_key_fingerprint", None),
                                  getattr(device, "host_key", None))
    return ZoneFlexSession(address, port, login, credential, key_line, connect_timeout_seconds=connect_timeout_seconds,
                           timeout_seconds=timeout_seconds, idle_timeout_seconds=idle_timeout_seconds,
                           capture_max_bytes=capture_max_bytes, spawn=spawn, audit_reads=audit_reads)


def doctor(device, credential, **options) -> Doctor:
    """Open a pinned connection and run the read-only ZoneFlex readiness checks."""
    try:
        connection = open_session(device, credential, **options)
    except _LoginFailure as exc:
        return Doctor(exc.reachable, False, failure=exc.code)
    except hostkey.HostKeyError:
        return Doctor(None, False, failure="host_key_invalid")
    except session.SessionError as exc:
        return Doctor(None, False, failure=exc.code or "terminal_start_failed")
    except Exception:
        return Doctor(None, False, failure="terminal_start_failed")

    report = None
    try:
        with connection:
            report = connection.doctor()
    except Exception:
        if report is None:
            return Doctor(True, True, failure="diagnostic_failed")
        return replace(report, failure=report.failure or "logout_failed")
    return report
