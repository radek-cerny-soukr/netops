"""The Fortinet dialog: one pinned interactive SSH session for sequential commands (FortiOS and FortiADC)."""

from __future__ import annotations

import os
import re
import select
import threading
import time
from dataclasses import dataclass

from netops_core import hostkey, legacy_ssh as legacy_module, platforms, ssh as ssh_module
from netops_core.transport_session import READ_BYTES, Session, SessionError

FORTINET_LOGIN_SECONDS = 20.0
FORTINET_IDLE_SECONDS = 15.0
FORTINET_MAX_PAGES = 128
FORTINET_QUIET_SECONDS = 0.12
FORTINET_COMMAND_MAX_BYTES = 16384
# The rows and columns of the client terminal: the device pages its output by the reported rows.
FORTINET_WINDOW = (1000, 200)
_PROMPT_WINDOW = 512
_LINE_OVERLAP = 64
_FORTINET_HOST = rb"[A-Za-z0-9_.+-]{1,128}"
_FORTINET_CONTEXT = rb"(?: \((?P<context>[ -'*-~]{1,128})\))?"
_FORTINET_NAVIGATION = frozenset(("config", "edit", "next", "end", "abort"))
_FORTINET_LOGIN_CODES = {
    "the device refused the credential": "auth",
    "the device requested an unsupported non-password authentication prompt": "auth",
    "the host key is not the pinned one": "host_key",
    "the client and the device share no algorithm the client accepts": "negotiation",
}
_PAGER_TAIL = re.compile(rb"(?:\x1b\[[0-9;]{1,8}m)?--More--(?:\x1b\[[0-9;]{1,8}m)?[ \t]{0,8}\Z")
_PAGER_ERASE = re.compile(rb"(?:\r {1,256}\r|\r?\x1b\[[012]?K|(?P<back>\x08{1,32}) {1,32}(?P=back))")
_PAGER_ERASE_PREFIX = re.compile(rb"(?:\r {0,256}|\r?\x1b(?:\[[012]?)?|\x08{1,32}(?: {1,32}\x08{0,32})?)\Z")
_FORTINET_REFUSAL = re.compile(
    rb"(?i)[ \t]*(?:[0-9]{1,8}:[ \t]+)?(?:Unknown action(?:[ \t]+[0-9]+)?(?:[ \t]*\Z)"
    rb"|Command fail(?:\.|[ \t]*\Z)|command parse error\b|Parsing error\b|value parse error\b"
    rb"|permission denied\b|no permission\b|invalid (?:or incomplete )?command\b|incomplete command\b"
    rb"|entry is not found[ \t]*\Z|(?:%[ \t]+)?Inbound soft reconfiguration not enabled[ \t]*\Z)"
)

# The whole answer of FortiOS to a command that the access profile of the account denies (cli-get, cli-show,
# cli-diagnose or cli-exec). `Return code -61` proves no missing right: a command that the model or the build does
# not have gets the same answer. With a number before it or `Return code -1` after it, the VDOM context is wrong.
DENIED_ACTION = "Unknown action 0"


@dataclass(frozen=True)
class FortinetResult(ssh_module.Result):
    context: str | None = None
    continuation: bool = False
    refusal: str | None = None
    transcript_bytes: int | None = None
    # The closing prompt line (identity, context and ending) of a command that reached one.
    prompt: bytes | None = None
    # The device answered only DENIED_ACTION: the account may not run this command.
    action_denied: bool = False


def _fortinet_prompt(platform, hostname=None):
    if platform == "fortiadc":
        role, suffix = rb"(?:\([PSMI]\) )?", b""
    else:
        role, suffix = b"", rb"(?:\((?:Primary|Secondary)\))?"
    name = _FORTINET_HOST if hostname is None else re.escape(hostname)
    return re.compile(rb"(?P<identity>" + role + rb"(?P<host>" + name + rb")" + suffix + rb")"
                      + _FORTINET_CONTEXT + rb"(?P<ending> [#$][ \t]{0,8})")


class _FortinetOutput:
    """Keep the unfinished line's framing and stream completed body bytes."""

    # The empty line that checks a prompt is sent at once. A command that may ask a question keeps the
    # quiet interval: the empty line could answer it.
    probe_at_once = True

    def __init__(self, pattern, *, command=None, previous=None, consumer=None, allow_continuation=False,
                 exact_prompt=None, keep_refusal=False, relayed_pager=False):
        self.pattern = pattern
        # A `--More--` at the end of the bytes read so far is undecided: FortiOS relays the pager
        # of a managed FortiSwitch inside `diagnose` answers and erases it (`\r   \r`) in a
        # later chunk. Such a read never answers the marker and ends at the prompt; only the
        # idle limit with the marker still last proves a pager waiting for a key.
        self.relayed_pager = relayed_pager
        self.command = command
        self.previous = previous
        self.consumer = consumer
        self.allow_continuation = allow_continuation
        self.exact_prompt = exact_prompt
        self.keep_refusal = keep_refusal
        self.pending = b""
        self.erase = None
        self.line_head = True
        self.refused = False
        self.action_denied = False
        self.answered = False
        self.output = bytearray()
        self.probing = False
        self.probe_line = None

    def _body(self, data, complete):
        if self.previous is None:
            return
        if self.refused:
            self.action_denied = self.action_denied and not data.strip()
            if not self.keep_refusal:
                return
        if self.line_head:
            if self.command is not None:
                # FortiOS can insert a space and backspace when the echoed command wraps.
                if complete and data.replace(b" \x08", b"") in (self.command, self.previous + self.command):
                    self.command = None
                    return
                if data:
                    self.command = None
            if _FORTINET_REFUSAL.match(data):
                if not self.refused:
                    self.action_denied = not self.answered and data.strip() == DENIED_ACTION.encode()
                self.refused = True
                if not self.keep_refusal:
                    self.output.clear()
                    return
        self.answered = self.answered or bool(data.strip())
        delivered = data + b"\n" if complete else data
        if self.consumer is None:
            self.output.extend(delivered)
        else:
            try:
                self.consumer(delivered)
            except ssh_module.OutputLimitError:
                raise ssh_module.OutputLimitError() from None
            except Exception:
                raise ssh_module.OutputConsumerError() from None

    def feed(self, chunk):
        if self.erase is not None:
            chunk = self.erase + chunk
            erased = _PAGER_ERASE.match(chunk)
            if erased is not None:
                chunk = chunk[erased.end():]
            elif _PAGER_ERASE_PREFIX.fullmatch(chunk):
                self.erase = chunk
                return
            self.erase = None
        *lines, self.pending = (self.pending + chunk).split(b"\n")
        for line in lines:
            line = line.rstrip(b"\r")
            self._flush_probe_line()
            if self.probing and self.line_head and self._match_prompt(line) is not None:
                self.probe_line = line
            else:
                self._body(line, complete=True)
            self.line_head = True
        window = _PROMPT_WINDOW + (len(self.command) if self.command is not None else 0)
        if len(self.pending) > window:
            self._flush_probe_line()
            self._body(self.pending[:-_LINE_OVERLAP], complete=False)
            self.pending = self.pending[-_LINE_OVERLAP:]
            self.line_head = False

    def _flush_probe_line(self):
        if self.probe_line is not None:
            self._body(self.probe_line, complete=True)
            self.probe_line = None

    def _match_prompt(self, data):
        if self.exact_prompt is None or data == self.exact_prompt:
            return self.pattern.fullmatch(data)
        return None

    def prompt(self):
        if self.line_head and self.erase is None:
            return self._match_prompt(self.pending)
        return None

    def continuation(self):
        return self.allow_continuation and self.line_head and self.pending == b"> " and self.erase is None

    def pager(self):
        if self.erase is not None or self.relayed_pager:
            return None
        pending = self.pending.removesuffix(b"\r")
        if self.line_head and self.command is not None and pending in (self.command, self.previous + self.command):
            return None
        return _PAGER_TAIL.search(pending)

    def waits_at_pager(self):
        """The marker is still the last output: at the idle limit this proves a pager prompt."""
        return _PAGER_TAIL.search(self.pending.removesuffix(b"\r")) is not None

    def advance_page(self, marker):
        self._flush_probe_line()
        # A pager reached after an apparent prompt can consume its queued newline.
        self.probing = False
        self.erase = self.pending[marker.end():]
        self.pending = self.pending[:marker.start()]


def _fortinet_limits(timeout, idle, capture, pages):
    try:
        seconds = ssh_module._checked_timeout(timeout)
        idle_seconds = ssh_module._checked_timeout(idle)
        budget = ssh_module._checked_capture(capture)
    except ssh_module.SshError:
        raise SessionError("Fortinet timeouts and capture_max_bytes must be positive",
                           code="invalid_limits") from None
    if type(pages) is not int or pages < 0:
        raise SessionError("max_pages must be a non-negative integer", code="invalid_limits")
    return seconds, idle_seconds, budget, pages


class _FortinetSession(Session):
    _window = FORTINET_WINDOW

    def _terminal_options(self, workspace):
        self._client_log = os.path.join(workspace, "client.log")
        # Separate OpenSSH diagnostics from the remote terminal and its banner.
        return ("-e", "none", "-o", "UpdateHostKeys=no", "-o", "LogLevel=ERROR", "-E", self._client_log)

    def __init__(self, platform, address, port, login, credential, key_line, legacy, limits, login_seconds, cancelled=None):
        self._platform = platform
        self._limits = limits
        self._command_lock = threading.Lock()
        self._cancelled = cancelled
        self._timestamp = ssh_module._clock(None)
        try:
            connect = ssh_module._checked_timeout(login_seconds)
            super().__init__(address, port, login, credential, key_line, legacy_ssh=legacy,
                             timeout_seconds=limits[0], capture_max_bytes=limits[2])
        except (ssh_module.SshError, legacy_module.LegacySshError):
            raise SessionError("invalid Fortinet SSH login, credential, profile or login timeout",
                               code="invalid_session") from None
        try:
            os.set_blocking(self._fd, False)
            initial = _FortinetOutput(_fortinet_prompt(platform))
            try:
                match = self._read_output(initial, time.monotonic() + connect, connect, limits[2], None)
            except SessionError as error:
                if error.code not in ("timeout", "disconnected"):
                    raise
                detail, diagnosis = self._login_diagnostic()
                raise SessionError("%s; %s" % (error, detail), error.transcript_bytes,
                                   final=diagnosis, code=_FORTINET_LOGIN_CODES.get(diagnosis, error.code)) from None
            self.discarded_login_bytes = self.seen_bytes
            self._prompt_pattern = re.compile(re.escape(match["identity"]) + _FORTINET_CONTEXT
                                              + re.escape(match["ending"]))
            self._accept_prompt(match)
        except OSError:
            self.close()
            raise SessionError("cannot configure the Fortinet SSH terminal", code="terminal") from None
        except BaseException:
            self.close()
            raise

    def _login_diagnostic(self):
        try:
            closing = ssh_module.final_said(ssh_module._client_log_tail(self._client_log))
        except OSError:
            closing = ""
        diagnosis = ssh_module.reason(closing)
        reachability = "check reachability and the SSH port"
        if diagnosis in ("", ssh_module.UNKNOWN_REASON):
            return reachability, ""
        if diagnosis in ("the device refused the connection", "the connection timed out"):
            return "%s; %s" % (diagnosis, reachability), diagnosis
        return diagnosis, diagnosis

    def _accept_prompt(self, match):
        self._context_prompt = self._last_prompt = match[0]
        self.context = match["context"].decode("ascii") if match["context"] is not None else None

    def _expected_prompt(self, command, navigate=None):
        if navigate is None:
            verb = command.lstrip().partition(" ")[0]
            navigate = verb in _FORTINET_NAVIGATION
        return None if navigate else self._context_prompt

    def _terminal_ready(self, *, read, timeout):
        deadline = time.monotonic() + timeout
        while True:
            if self._cancelled is not None and self._cancelled():
                raise SessionError("Fortinet SSH read cancelled", code="timeout")
            remaining = max(0, deadline - time.monotonic())
            wait = remaining if self._cancelled is None else min(0.1, remaining)
            try:
                readers, writers, _ = select.select([self._fd] if read else [], [] if read else [self._fd],
                                                    [], wait)
            except (OSError, ValueError):
                raise SessionError("Fortinet SSH terminal is unavailable", code="terminal") from None
            if readers or writers:
                return True
            if time.monotonic() >= deadline:
                return False

    def _write_input(self, data, deadline):
        while data:
            remaining = deadline - time.monotonic()
            if remaining <= 0 or not self._terminal_ready(read=False, timeout=remaining):
                raise SessionError("Fortinet SSH timed out sending terminal input", code="timeout")
            try:
                sent = os.write(self._fd, data)
            except BlockingIOError:
                continue
            except OSError:
                sent = 0
            if not sent:
                raise SessionError("Fortinet SSH could not send terminal input", code="disconnected")
            data = data[sent:]

    def _read_output(self, output, deadline, idle, budget, max_pages):
        received = pages = 0
        last_read = time.monotonic()
        while True:
            now = time.monotonic()
            if now >= deadline:
                raise SessionError("Fortinet SSH timed out waiting for a prompt", received, code="timeout")
            if now >= last_read + idle:
                if output.relayed_pager and output.waits_at_pager():
                    raise SessionError("Fortinet SSH stopped at a pager prompt", received, code="page_limit")
                raise SessionError("Fortinet SSH reached its idle timeout", received, code="idle_timeout")
            match = output.prompt()
            continuation = output.continuation()
            pager = output.pager() if max_pages is not None else None
            if match is not None and output.probe_line == match[0]:
                return match
            waiting_for_prompt = match is not None and not output.probing
            waiting_for_quiet = waiting_for_prompt or continuation or pager is not None
            # The answer to the empty line proves a prompt, so its check needs no quiet interval. The login
            # prompt, the pager and a continuation have no such proof.
            at_once = waiting_for_prompt and output.previous is not None and output.probe_at_once
            quiet = 0.0 if at_once else FORTINET_QUIET_SECONDS
            until = min(deadline, last_read + idle)
            if waiting_for_quiet:
                until = min(until, last_read + quiet)
            if not self._terminal_ready(read=True, timeout=max(0, until - now)):
                now = time.monotonic()
                if (not waiting_for_quiet or now < last_read + quiet
                        or now >= min(deadline, last_read + idle)):
                    continue
                if continuation:
                    output._flush_probe_line()
                    return None
                if waiting_for_prompt:
                    if output.previous is None:
                        return match
                    # A prompt-shaped output line can only start the check.
                    # The empty input is queued behind the command and must
                    # produce the same prompt with no output between them.
                    self._write_input(b"\n", min(deadline, last_read + idle))
                    output.probing = True
                    continue
                if pages >= max_pages:
                    raise SessionError("Fortinet SSH exceeded its pager limit", received, code="page_limit")
                pages += 1
                output.advance_page(pager)
                self._write_input(b" ", min(deadline, last_read + idle))
                continue
            if received == budget:
                raise SessionError("Fortinet SSH exceeded its capture limit", received, code="output_limit")
            try:
                chunk = os.read(self._fd, min(READ_BYTES, budget - received))
            except BlockingIOError:
                continue
            except OSError:
                chunk = b""
            if not chunk:
                raise SessionError("Fortinet SSH disconnected before a prompt", received, code="disconnected")
            last_read = time.monotonic()
            received += len(chunk)
            self.seen_bytes += len(chunk)
            output.feed(chunk)

    def run(self, command, *, stdout_consumer=None, timeout_seconds=None, idle_timeout_seconds=None,
            capture_max_bytes=None, max_pages=None, respect_session_limits=False, keep_refusal=False,
            relayed_pager=False) -> FortinetResult:
        """Run one command line. ``keep_refusal`` keeps the device's refusal text in ``stdout``;
        ``relayed_pager`` never answers a ``--More--`` marker (see :class:`_FortinetOutput`)."""
        self._alive()
        if not isinstance(command, str) or any(not char.isprintable() for char in command):
            raise SessionError("Fortinet SSH input must be a single line of printable text", code="invalid_command")
        data = command.encode("utf-8")
        if len(data) > FORTINET_COMMAND_MAX_BYTES:
            raise SessionError("Fortinet SSH input exceeds the command byte limit", code="invalid_command")
        if stdout_consumer is not None and not callable(stdout_consumer):
            raise SessionError("stdout_consumer must be callable", code="invalid_consumer")
        seconds, idle, budget, pages = _fortinet_limits(
            *(default if override is None else override for default, override in zip(
                self._limits, (timeout_seconds, idle_timeout_seconds, capture_max_bytes, max_pages)
            ))
        )
        if respect_session_limits:
            seconds, idle, budget, pages = (
                min(default, requested) for default, requested in zip(self._limits, (seconds, idle, budget, pages))
            )
        if not self._command_lock.acquire(blocking=False):
            raise SessionError("Fortinet SSH already has a command in progress", code="busy")
        written = False
        try:
            started = ssh_module._moment(self._timestamp)
            deadline = time.monotonic() + seconds
            before = self.seen_bytes
            output = _FortinetOutput(self._prompt_pattern, command=data, previous=self._last_prompt,
                                     consumer=stdout_consumer, allow_continuation=self._platform == "fortios",
                                     exact_prompt=self._expected_prompt(command), keep_refusal=keep_refusal,
                                     relayed_pager=relayed_pager)
            self._write_input(data + b"\n", deadline)
            written = True
            match = self._read_output(output, deadline, idle, budget, pages)
            if match is not None:
                self._accept_prompt(match)
            else:
                self._last_prompt = b"> "
            finished = max(started, ssh_module._moment(self._timestamp))
            refusal = "device_cli_error" if output.refused else None
            status = 1 if refusal else 2 if match is None else 0
            return FortinetResult(status, bytes(output.output), "", started, finished,
                                  context=self.context, continuation=match is None, refusal=refusal,
                                  transcript_bytes=self.seen_bytes - before,
                                  prompt=None if match is None else match[0], action_denied=output.action_denied)
        except BaseException as error:
            error.unsent = not written
            self.close()
            raise
        finally:
            self._command_lock.release()


def fortinet_session(device, credential, *, address=None, port=None, login=None,
                     connect_timeout_seconds=FORTINET_LOGIN_SECONDS,
                     timeout_seconds=ssh_module.DEFAULT_TIMEOUT_SECONDS,
                     idle_timeout_seconds=FORTINET_IDLE_SECONDS,
                     capture_max_bytes=ssh_module.CAPTURE_MAX_BYTES,
                     max_pages=FORTINET_MAX_PAGES, cancelled=None) -> _FortinetSession:
    """Open one pinned, interactive Fortinet SSH connection for sequential commands."""
    try:
        platform = platforms.normalize(getattr(device, "platform", None))
    except platforms.PlatformError:
        platform = None
    if platform not in ("fortios", "fortiadc"):
        raise SessionError("fortinet_session requires a FortiOS or FortiADC target", code="invalid_platform")
    target_address = getattr(device, "address", None) if address is None else address
    target_port = getattr(device, "port", None) if port is None else port
    key_line = hostkey.pinned_line(target_address, target_port, getattr(device, "host_key_fingerprint", None),
                                  getattr(device, "host_key", None))
    limits = _fortinet_limits(timeout_seconds, idle_timeout_seconds, capture_max_bytes, max_pages)
    return _FortinetSession(platform, target_address, target_port, login, credential, key_line,
                            getattr(device, "legacy_ssh", None), limits, connect_timeout_seconds, cancelled)
