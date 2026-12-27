"""Pinned, read-only SSH PTY for Fabric Engine ACLI."""

from __future__ import annotations

import re
import threading
import time
from dataclasses import dataclass, field

from netops_core import hostkey, platforms, prompt, session, ssh
from netops_core.transport_read import sending

from . import fabric_engine, firmware_extreme

_PROMPT = re.compile(prompt.FABRIC_ENGINE_PROMPT.encode("ascii"))
_LOGIN = re.compile(rb"(?m)^" + _PROMPT.pattern + rb"\Z")
_PAGER = re.compile(rb"(?m)^--More-- \(q = quit\)[ \t]{0,8}\Z")
_ENABLE_AUTH = re.compile(rb"(?im)^(?:user(?:name| name)|password):[ \t]{0,8}\Z")
_ERASE = re.compile(rb"^(?:\x08 \x08){1,64}")
# The virtual image closes with reason 7; a physical 5320 on 9.3.3.0 also closed with reason 11.
_LOGGED_OUT = re.compile(rb"(?m)^Received disconnect from [^\r\n]+:(?:7|11): Logged out\.\r?$")
_SHOW = re.compile(r"show +[A-Za-z0-9][A-Za-z0-9 /:._=+^$\[\]()*|,\"'-]*", re.I | re.ASCII)
_FILTER = re.compile(r"(?:no-more|count) *|(?:begin|exclude|head|include|tail) +[^| ]+[^|]*", re.I)
_REFUSAL = re.compile(
    rb"(?m)^[\x07 \t\r]*(?:\^[ \t]*\r?\n[ \t]*)?"
    rb"(?:%[ \t]*(?:invalid|incomplete|ambiguous|unrecognized|unknown|permission|access|authorization|error)\b"
    rb"|(?:access denied|permission denied|not authorized)\b|error[ \t]*(?=[:.\r\n]|\Z))", re.I
)
_RESIDUAL_PAGER = re.compile(rb"(?m)^[ \t]*--More--")
_QUIET = 0.12
_MAX_COMMAND = 1024


@dataclass(frozen=True)
class Prompt:
    host: str
    slot: int
    mode: str
    context: str | None


@dataclass(frozen=True)
class Result(ssh.Result):
    stdout: bytes = field(repr=False)
    prompt: Prompt | None = None
    refusal: str | None = None
    pages: int = 0
    complete: bool = True


def parse_prompt(text) -> Prompt | None:
    if isinstance(text, str):
        text = text.encode("utf-8")
    if not isinstance(text, bytes) or (match := _PROMPT.fullmatch(text)) is None:
        return None
    host, slot, context, marker = match.groups()
    if context is not None:
        return Prompt(host.decode(), int(slot), "config", context.decode())
    return Prompt(host.decode(), int(slot), "privileged_exec" if marker == b"#" else "user_exec", None)


def _body(chunks, command, prior):
    data = b"".join(chunks).replace(b"\r\r\n", b"\n").replace(b"\r\n", b"\n").replace(b"\r", b"\n")
    lines = data.split(b"\n")
    for index, line in enumerate(lines):
        if line.strip():
            if line.replace(b" \x08", b"").strip() in (command, prior + command, prior + b" " + command):
                del lines[:index + 1]
            break
    return b"\n".join(lines).strip(b"\n") + b"\n" if any(lines) else b""


class _Terminal(session.Session):
    def _terminal_options(self, workspace):
        self._client_log = workspace + "/client.log"
        return ("-e", "none", "-o", "UpdateHostKeys=no", "-o", "LogLevel=ERROR", "-E", self._client_log)


class FabricEngineSession:
    def __init__(self, address, port, login, credential, key_line, legacy, *,
                 connect_timeout_seconds, timeout_seconds, idle_timeout_seconds,
                 capture_max_bytes, max_pages, spawn, charge_command=None):
        connect = ssh._checked_timeout(connect_timeout_seconds)
        self._idle = ssh._checked_timeout(idle_timeout_seconds)
        if type(max_pages) is not int or max_pages < 0:
            raise session.SessionError("max_pages must be a non-negative integer", code="invalid_limits")
        self._max_pages = max_pages
        self._operation = threading.Lock()
        self._charge_command = charge_command
        self._firmware_target = None
        self._firmware_answers = {}
        self._clock = ssh._clock(None)
        terminal = _Terminal(address, port, login, credential, key_line, legacy_ssh=legacy,
                             timeout_seconds=timeout_seconds, capture_max_bytes=capture_max_bytes, spawn=spawn)
        self._terminal = terminal
        self.login = terminal.login
        try:
            _, banner = self._terminal.expect((_LOGIN,), connect, quiet_seconds=_QUIET)
            self._terminal.discard(banner)
            self._accept(_LOGIN.search(banner)[0])
        except session.SessionError as exc:
            try:
                diagnostic = ssh.final_said(ssh._client_log_tail(self._terminal._client_log))
            except OSError:
                diagnostic = ""
            self._terminal.close()
            if exc.code == "disconnected" and ssh.reason(diagnostic) == ssh.AUTH_REFUSED:
                raise session.SessionError("Fabric Engine refused the SSH credential", code="credential_refused") from None
            raise
        except BaseException:
            self._terminal.close()
            raise

    def _accept(self, raw):
        self._prompt_raw = raw.rstrip(b" \t")
        self.prompt = parse_prompt(raw)

    def _expect_step(self, patterns, deadline, budget, settled=(0,)):
        """Wait for one of the patterns. Those whose index is in settled must also be followed by a quiet terminal."""
        quiet = None
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise session.SessionError("Fabric Engine SSH reached its command timeout", code="timeout")
            if budget <= 0:
                raise session.SessionError("Fabric Engine SSH exceeded its capture limit", code="output_limit")
            kind, data = self._terminal.expect(patterns, remaining, quiet_seconds=quiet,
                                               capture_max_bytes=budget, idle_timeout_seconds=self._idle)
            if quiet is not None or kind not in settled:
                return kind, data
            # Offer the same bytes again and require the quiet period after them.
            self._terminal._pending = data + self._terminal._pending
            quiet = _QUIET

    def _read_command(self, command, *, enabling):
        prior = self._prompt_raw
        valid = [prior]
        if enabling:
            valid.append(prior[:-1] + b"#")
        # After a final page the switch erases the pager marker and prints the prompt on that line.
        pattern = re.compile(rb"(?m)(?:^|(?<=\x08 \x08))(?:" + rb"|".join(map(re.escape, valid)) + rb")[ \t]{0,8}\Z")
        patterns = (pattern, _PAGER, _ENABLE_AUTH) if enabling else (pattern, _PAGER)
        deadline = time.monotonic() + self._terminal.timeout_seconds
        budget = self._terminal.max_transcript_bytes
        chunks = []
        pages = 0
        proposed = None
        after_page = False
        with sending(self._charge_command):
            self._terminal.send(command.decode("ascii"))
        while True:
            # The second prompt proves the end of the reply, so a prompt needs no quiet period. The pager has no such proof.
            kind, data = self._expect_step(patterns, deadline, budget, settled=(1, 2))
            budget -= len(data)
            if after_page:
                data = _ERASE.sub(b"", data, count=1)
            if kind == 2:
                raise session.SessionError("Fabric Engine enable requested additional authentication",
                                           code="enable_auth_required")
            match = patterns[kind].search(data)
            before = data[:match.start()]
            # A trailing space of the prompt can arrive after the prompt itself.
            found = match[0].rstrip(b" \t")
            if kind == 0 and proposed is not None and not before.strip() and found == proposed.rstrip(b" \t"):
                self._accept(match[0])
                return _body(chunks, command, prior), pages
            if proposed is not None:
                chunks.append(proposed)
                if kind == 0:
                    prior_body, newline, line = before.rstrip(b"\r\n").rpartition(b"\n")
                    if line.rstrip(b" \t") == found:
                        chunks.append(prior_body + newline)
                        self._accept(match[0])
                        return _body(chunks, command, prior), pages
            chunks.append(before)
            if kind == 1:
                if proposed is not None:
                    raise session.SessionError("Fabric Engine paging resumed after a prompt candidate",
                                               code="incomplete_output")
                if pages >= self._max_pages:
                    raise session.SessionError("Fabric Engine SSH exceeded its pager limit", code="page_limit")
                self._terminal._send_raw(b" ")
                pages += 1
            else:
                # A configuration or log line can look like the prompt. Confirm it
                # at once by a second, identical prompt after empty input.
                if proposed is None:
                    self._terminal.send("")
                proposed = match[0]
            after_page = kind == 1

    def _run(self, command, *, enabling=False):
        if not self._operation.acquire(blocking=False):
            raise session.SessionError("Fabric Engine SSH already has a command in progress", code="busy")
        try:
            self._terminal._alive()
            started = ssh._moment(self._clock)
            output, pages = self._read_command(command.encode("ascii"), enabling=enabling)
            finished = max(started, ssh._moment(self._clock))
            refusal = "device_cli_error" if _REFUSAL.search(output) else None
            # ACLI counts can describe a selection. _read_command confirms the
            # transport boundary, leaving table contents for the consumer.
            complete = refusal is None and _RESIDUAL_PAGER.search(output) is None
            return Result(1 if refusal else 0 if complete else 2, output, "", started, finished,
                          prompt=self.prompt, refusal=refusal, pages=pages, complete=complete)
        except BaseException:
            self._terminal.close()
            raise
        finally:
            self._operation.release()

    def run(self, command: str) -> Result:
        """Run one read-only show command. ACLI mode changes are handled by enable()."""
        if not isinstance(command, str) or len(command) > _MAX_COMMAND or _SHOW.fullmatch(command) is None:
            raise session.SessionError("Fabric Engine SSH requires a single show command", code="invalid_command")
        if any(_FILTER.fullmatch(part.strip()) is None for part in command.split("|")[1:]):
            raise session.SessionError("Fabric Engine SSH requires a supported show filter", code="invalid_command")
        result = self._run(command)
        if self._firmware_target and command in (fabric_engine.SYS_INFO, fabric_engine.SOFTWARE):
            self._firmware_answers[command] = result.stdout if result.rc == 0 else None
            if self._firmware_answers.keys() >= {fabric_engine.SYS_INFO, fabric_engine.SOFTWARE}:
                firmware_extreme.observe_fabric_engine(self._firmware_target, fabric_engine.identity(
                    self._firmware_answers[fabric_engine.SYS_INFO],
                    self._firmware_answers[fabric_engine.SOFTWARE],
                ))
        return result

    def enable(self) -> Prompt:
        self._terminal._alive()
        if self.prompt.mode == "user_exec":
            result = self._run("enable", enabling=True)
            if result.rc or self.prompt.mode != "privileged_exec":
                raise session.SessionError("Fabric Engine refused Privileged EXEC", code="enable_refused")
        return self.prompt

    def inspect_identity(self) -> fabric_engine.Identity | None:
        description = self.run(fabric_engine.SYS_INFO)
        if description.rc:
            return None
        software = self.run(fabric_engine.SOFTWARE)
        return fabric_engine.identity(description.stdout, software.stdout if software.rc == 0 else None)

    def inspect_capabilities(self) -> fabric_engine.Capabilities:
        info = self.run(fabric_engine.CLI_INFO)
        flags = self.run(fabric_engine.BOOT_FLAGS)
        try:
            query = fabric_engine.account_query(self.login)
        except ValueError:
            accounts = None
        else:
            result = self.run(query)
            accounts = result.stdout if result.rc == 0 else None
        return fabric_engine.capabilities(info.stdout if info.rc == 0 else None,
                                          flags.stdout if flags.rc == 0 else None,
                                          login=self.login, accounts=accounts)

    def logout(self) -> None:
        """Close the ACLI session, accepting the device's disconnect-7 or disconnect-11 logout."""
        with self._operation:
            if self._terminal._closed:
                return
            try:
                with sending(self._charge_command):
                    self._terminal.send("logout")
                try:
                    self._expect_step((re.compile(rb"(?!)"),), time.monotonic() + self._idle,
                                      self._terminal.max_transcript_bytes)
                except session.SessionError as error:
                    if error.code != "disconnected":
                        raise
                    try:
                        diagnostic = ssh._client_log_tail(self._terminal._client_log)
                    except FileNotFoundError:
                        diagnostic = b""
                    if diagnostic.strip() and _LOGGED_OUT.search(diagnostic) is None:
                        raise session.SessionError("Fabric Engine SSH disconnected during logout",
                                                   code="logout_failed") from None
            finally:
                self._terminal.close()

    def close(self) -> None:
        """Release the session even when graceful logout fails."""
        try:
            self.logout()
        except session.SessionError:
            pass

    def __enter__(self) -> FabricEngineSession:
        return self

    def __exit__(self, kind, value, trace) -> bool:
        if kind is None:
            self.logout()
        else:
            self._terminal.close()
        return False


def open_session(device, credential, *, address=None, port=None, login=None,
                 connect_timeout_seconds=20.0, timeout_seconds=ssh.DEFAULT_TIMEOUT_SECONDS,
                 idle_timeout_seconds=15.0, capture_max_bytes=ssh.CAPTURE_MAX_BYTES,
                 max_pages=128, spawn=None, charge_command=None) -> FabricEngineSession:
    """Open one pinned interactive PTY. The spawn hook uses the Core Session contract.

    `charge_command` is called before each command line that the session sends, `enable` and `logout` included
    (see `transport_read.sending`); it may raise to stop the command."""
    try:
        selected = platforms.normalize(getattr(device, "platform", None))
    except platforms.PlatformError:
        selected = None
    if selected != fabric_engine.PLATFORM:
        raise session.SessionError("Fabric Engine SSH requires a Fabric Engine target", code="invalid_platform")
    address = getattr(device, "address", None) if address is None else address
    port = getattr(device, "port", None) if port is None else port
    key_line = hostkey.pinned_line(address, port, getattr(device, "host_key_fingerprint", None),
                                  getattr(device, "host_key", None))
    opened = FabricEngineSession(address, port, login, credential, key_line, getattr(device, "legacy_ssh", None),
                                 connect_timeout_seconds=connect_timeout_seconds, timeout_seconds=timeout_seconds,
                                 idle_timeout_seconds=idle_timeout_seconds, capture_max_bytes=capture_max_bytes,
                                 max_pages=max_pages, spawn=spawn, charge_command=charge_command)
    opened._firmware_target = getattr(device, "name", None)
    return opened
