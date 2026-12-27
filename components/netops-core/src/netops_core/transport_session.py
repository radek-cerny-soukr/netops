"""Interactive SSH transport shared by device adapters."""

from __future__ import annotations

import errno
import os
import re
import select
import signal
import subprocess
import sys
import tempfile
import termios
import time
from functools import partial

from . import hostkey, legacy_ssh as legacy_module, ssh as ssh_module

TTY_OPTION = "-tt"
POLL_SECONDS = 0.2
KILL_AFTER_SECONDS = 2.0
REAP_STEP_SECONDS = 0.05
READ_BYTES = 4096


class SessionError(Exception):
    # True when the command of the failed call certainly did not reach the device.
    unsent = False

    def __init__(self, message, transcript_bytes=0, final="", *, code=None):
        super().__init__(message)
        self.transcript_bytes = transcript_bytes
        # The ended client's closing message or fixed diagnosis, kept local for classification.
        self.final = final
        self.code = code


def argv(host, port, login, known_hosts, *, identity=None, legacy=None, keepalive=False, shell_login=False) -> list:
    name = ssh_module._checked_host(host)
    number = ssh_module._checked_port(port)
    user = ssh_module._checked_login(login)
    ssh_module._checked_client_path("known_hosts", known_hosts)
    if shell_login:
        options = (
            "PreferredAuthentications=none", "PasswordAuthentication=no",
            "KbdInteractiveAuthentication=no", "PubkeyAuthentication=no",
        ) + ssh_module.OPTIONS
    else:
        options = ssh_module.OPTIONS if identity is not None else ssh_module.PASSWORD_OPTIONS
    line = [ssh_module.SSH_BINARY, "-F", ssh_module.CONFIG_FILE, TTY_OPTION]
    if keepalive:
        line.extend(("-o", "ServerAliveInterval=15", "-o", "ServerAliveCountMax=3"))
    for option in options + legacy_module.openssh_options(legacy):
        line.extend(["-o", option])
    for option in ssh_module.known_hosts_options(known_hosts):
        line.extend(["-o", option])
    if identity is not None:
        line.extend(["-i", ssh_module._checked_client_path("identity", identity)])
    line.extend(["-p", str(number), "%s@%s" % (user, name)])
    return line


LAUNCHER_VARIABLE = b"NETOPS_SPAWN_LAUNCHER"
LAUNCHER = "\n".join((
    "import fcntl, os, sys, termios",
    "env = dict(os.environb)",
    "report, kept, ctype = env.pop(%r).partition(b'=')" % LAUNCHER_VARIABLE,
    "if kept:",
    "    env[b'LC_CTYPE'] = ctype",
    "else:",
    "    env.pop(b'LC_CTYPE', None)",
    "report = int(report)",
    "os.set_inheritable(report, False)",
    "try:",
    "    fcntl.ioctl(0, termios.TIOCSCTTY, 0)",
    "    os.execvpe(sys.argv[1], sys.argv[1:], env)",
    "except OSError as error:",
    "    os.write(report, b'%d=%s' % (error.errno, os.fsencode(error.filename or '')))",
    "os._exit(127)",
))


class _Client(subprocess.Popen):
    """The started client. The session waits for it by its process id, so it is not reaped here."""

    def __del__(self):
        pass


def _launch_error(report) -> OSError:
    number, _, name = report.partition(b"=")
    number = int(number)
    if name:
        return OSError(number, os.strerror(number), os.fsdecode(name))
    return OSError(number, os.strerror(number))


def _spawn(call, env, window=None) -> tuple:
    """Start call on a new pty as the leader of a new session, without forking in Python.

    subprocess starts a fixed launcher with setsid() and the pty terminal as stdin, stdout and
    stderr, and closes every other descriptor in the child (close_fds=True), so nothing this
    process opens meanwhile reaches the client. The launcher makes the terminal its controlling
    terminal and executes call with exactly env; the program is searched only on the PATH of env.
    LAUNCHER_VARIABLE carries the descriptor on which the launcher reports a failed exec, raised
    here as the same OSError, and the LC_CTYPE of env, which the launcher's interpreter may
    coerce. Both pty ends are close-on-exec in this process. window is the (rows, columns) of the
    terminal, which the SSH client reports to the device; without it the terminal has no size.
    """
    if not call:
        raise ValueError("the client needs a program to start")
    encoded = {os.fsencode(name): os.fsencode(value) for name, value in env.items()}
    ctype = encoded.get(b"LC_CTYPE")
    fd, terminal = os.openpty()
    pid = None
    client = None
    try:
        if window is not None:
            termios.tcsetwinsize(terminal, window)
        report, written = os.pipe()
        try:
            try:
                client = _Client(
                    [sys.executable, "-I", "-S", "-B", "-c", LAUNCHER, *call],
                    stdin=terminal,
                    stdout=terminal,
                    stderr=terminal,
                    env={
                        **encoded,
                        LAUNCHER_VARIABLE: b"%d" % written + (b"" if ctype is None else b"=" + ctype),
                    },
                    close_fds=True,
                    pass_fds=(written,),
                    start_new_session=True,
                )
            finally:
                os.close(written)
            failure = b""
            while True:
                chunk = os.read(report, READ_BYTES)
                if not chunk:
                    break
                failure += chunk
        finally:
            os.close(report)
        if failure:
            client.wait()
            raise _launch_error(failure)
        pid = client.pid
    finally:
        os.close(terminal)
        if pid is None:
            os.close(fd)
            if client is not None and client.returncode is None:
                ssh_module._stopped(client, ssh_module._own_group(client.pid))
    return pid, fd


def _waited(pid, seconds) -> bool:
    deadline = time.monotonic() + seconds
    while True:
        try:
            done, _ = os.waitpid(pid, os.WNOHANG)
        except OSError:
            return True
        if done == pid:
            return True
        if time.monotonic() >= deadline:
            return False
        time.sleep(REAP_STEP_SECONDS)


def _signalled(pid, number) -> None:
    try:
        os.kill(pid, number)
    except OSError:
        pass


def _checked_patterns(patterns) -> tuple:
    if isinstance(patterns, (str, bytes, bytearray, re.Pattern)):
        patterns = (patterns,)
    try:
        offered = list(patterns)
    except TypeError:
        raise SessionError(
            "expect waits for text patterns, got %s" % type(patterns).__name__
        ) from None
    prepared = []
    for pattern in offered:
        if isinstance(pattern, str):
            try:
                data = pattern.encode("utf-8")
            except UnicodeEncodeError:
                raise SessionError("a text pattern must be valid Unicode") from None
        elif isinstance(pattern, (bytes, bytearray)):
            data = bytes(pattern)
        elif isinstance(pattern, re.Pattern) and isinstance(pattern.pattern, bytes):
            data = pattern
        else:
            raise SessionError(
                "a pattern must be text or bytes, got %s" % type(pattern).__name__
            )
        if not data:
            raise SessionError("a pattern must not be empty")
        prepared.append(data)
    if not prepared:
        raise SessionError("expect needs at least one pattern to wait for")
    return tuple(prepared)


class Session:
    _shell_login = False
    _window = None

    def _terminal_options(self, workspace):
        return ()

    def __init__(
        self,
        host,
        port,
        login,
        credential,
        host_key_line,
        *,
        legacy_ssh=None,
        keepalive=False,
        timeout_seconds=ssh_module.DEFAULT_TIMEOUT_SECONDS,
        capture_max_bytes=ssh_module.CAPTURE_MAX_BYTES,
        spawn=None,
        now=None,
        session=None,
    ) -> None:
        name = ssh_module._checked_host(host)
        number = ssh_module._checked_port(port)
        kind = ssh_module._checked_credential(credential)
        user = ssh_module._checked_login(
            login if login is not None else getattr(credential, "login", None)
        )
        profile = legacy_module.checked(legacy_ssh)
        seconds = ssh_module._checked_timeout(timeout_seconds)
        budget = ssh_module._checked_capture(capture_max_bytes)
        clock = ssh_module._clock(now)
        if spawn is not None:
            start = spawn
        elif self._window is None:
            start = _spawn
        else:
            start = partial(_spawn, window=self._window)
        if not callable(start):
            raise SessionError("spawn must be callable, got %s" % type(start).__name__)
        ssh_module._abandoned_removed()
        workspace = tempfile.mkdtemp(prefix=ssh_module.WORKSPACE_PREFIX)
        owner = None
        try:
            os.chmod(workspace, 0o700)
            owner = ssh_module._claimed(workspace)
            known_hosts = hostkey.known_hosts_file(workspace, host_key_line)
            if self._shell_login:
                identity, environment = None, ssh_module._env(workspace)
            else:
                identity, environment = ssh_module._prepared(workspace, kind, credential)
            call = argv(name, number, user, known_hosts, identity=identity, legacy=profile, keepalive=keepalive,
                        shell_login=self._shell_login)
            call[1:1] = self._terminal_options(workspace)
            if session is not None:
                try:
                    call[1:1] = session.options(name, number, user, host_key_line, profile, credential)
                except ssh_module.SshError as error:
                    raise SessionError(str(error)) from None
            started_at = ssh_module._moment(clock)
            answer = start(call, environment)
            pid, fd = answer
            if not isinstance(pid, int) or not isinstance(fd, int):
                raise SessionError(
                    "spawn must answer with a process id and a file descriptor, got %r"
                    % (answer,)
                )
        except SessionError:
            ssh_module._released(workspace, owner)
            raise
        except Exception as error:
            ssh_module._released(workspace, owner)
            raise SessionError(
                "cannot open the session to %s (%s)" % (name, type(error).__name__)
            ) from None
        except BaseException:
            ssh_module._released(workspace, owner)
            raise
        self.host = name
        self.port = number
        self.login = user
        self.argv = list(call)
        self.started_at = started_at
        self.timeout_seconds = seconds
        self.max_transcript_bytes = budget
        self.discarded_login_bytes = 0
        self.seen_bytes = 0
        self._workspace = workspace
        self._owner = owner
        self._pid = pid
        self._fd = fd
        self._pending = b""
        self._closed = False

    def __enter__(self):
        return self

    def __exit__(self, kind, value, trace) -> bool:
        self.close()
        return False

    def _alive(self, *, reading=False) -> None:
        if self._closed or self._fd is None:
            error = SessionError("the session to %s is already closed" % self.host)
            error.unsent = not reading  # A read says nothing about the line sent before it.
            raise error

    def discard(self, data) -> int:
        if isinstance(data, str):
            size = len(data.encode("utf-8"))
        elif isinstance(data, (bytes, bytearray)):
            size = len(data)
        else:
            raise SessionError("discard takes the bytes expect returned, got %s" % type(data).__name__)
        self.discarded_login_bytes += size
        return size

    def _match(self, buffer, patterns):
        best, cut, index = None, None, -1
        for position, pattern in enumerate(patterns):
            if isinstance(pattern, re.Pattern):
                match = pattern.search(buffer)
                if match is None:
                    continue
                found, end = match.span()
            else:
                found = buffer.find(pattern)
                if found < 0:
                    continue
                end = found + len(pattern)
            if best is None or found < best or (found == best and position < index):
                best, cut, index = found, end, position
        if best is None:
            return None
        return index, cut

    def expect(self, patterns, timeout_seconds, *, quiet_seconds=None, on_wait=None,
               capture_max_bytes=None, idle_timeout_seconds=None) -> tuple:
        """Consume through a match. If supplied, call on_wait with elapsed seconds before each terminal poll."""
        self._alive(reading=True)
        awaited = _checked_patterns(patterns)
        seconds = ssh_module._checked_timeout(timeout_seconds)
        quiet = 0.0 if quiet_seconds is None else ssh_module._checked_timeout(quiet_seconds)
        budget = None if capture_max_bytes is None else min(
            self.max_transcript_bytes, ssh_module._checked_capture(capture_max_bytes))
        idle = None if idle_timeout_seconds is None else ssh_module._checked_timeout(idle_timeout_seconds)
        buffer = self._pending
        self._pending = b""
        deadline = time.monotonic() + seconds
        last_read = time.monotonic()

        def check_budget(limit):
            if len(buffer) <= limit:
                return
            size = len(buffer)
            self.seen_bytes += size
            raise SessionError(
                "the session to %s produced more than %d bytes without matching any of the"
                " %d awaited pattern(s) and was stopped"
                % (self.host, limit, len(awaited)),
                size,
                code="output_limit",
            )

        if budget is not None:
            check_budget(budget)
        while True:
            found = self._match(buffer, awaited)
            if found is not None and not quiet:
                break
            now = time.monotonic()
            remaining = deadline - now
            if remaining <= 0:
                size = len(buffer)
                self.seen_bytes += size
                raise SessionError(
                    "%s did not answer any of the %d awaited pattern(s) within %.1f seconds,"
                    " %d byte(s) seen" % (self.host, len(awaited), seconds, size),
                    size,
                    code="timeout",
                )
            if idle is not None:
                idle_remaining = last_read + idle - now
                if idle_remaining <= 0:
                    self.seen_bytes += len(buffer)
                    raise SessionError("the session reached its idle timeout", len(buffer), code="idle_timeout")
                remaining = min(remaining, idle_remaining)
            if on_wait is not None:
                on_wait(seconds - remaining)
            step = min(quiet if found is not None else POLL_SECONDS, remaining)
            try:
                ready, _, _ = select.select([self._fd], [], [], step)
            except OSError:
                continue
            if not ready:
                if found is not None and step == quiet:
                    break
                continue
            try:
                read_bytes = READ_BYTES if budget is None else min(READ_BYTES, budget - len(buffer) + 1)
                chunk = os.read(self._fd, read_bytes)
            except OSError as exc:
                # On Linux the master PTY returns EIO when its last slave closes.
                if exc.errno != errno.EIO:
                    raise SessionError("cannot read the session terminal", code="terminal") from None
                chunk = b""
            if not chunk:
                size = len(buffer)
                self.seen_bytes += size
                raise SessionError(
                    "the session to %s ended before any of the %d awaited pattern(s) matched,"
                    " %d byte(s) seen" % (self.host, len(awaited), size),
                    size,
                    ssh_module.final_said(buffer),
                    code="disconnected",
                )
            buffer += chunk
            check_budget(self.max_transcript_bytes if budget is None else budget)
            last_read = time.monotonic()
        index, cut = found
        self._pending = buffer[cut:]
        return index, buffer[:cut]

    def send(self, line) -> None:
        self._alive()
        if not isinstance(line, str):
            raise SessionError("a session line must be text, got %s" % type(line).__name__)
        if any(mark in line for mark in ("\n", "\r", "\x00")):
            raise SessionError(
                "a session line must be a single line, the session adds the newline itself"
            )
        self._send_raw(("%s\n" % line).encode("utf-8"))

    def _send_raw(self, data: bytes) -> None:
        try:
            while data:
                written = os.write(self._fd, data)
                if written <= 0:
                    raise OSError("short write to the session")
                data = data[written:]
        except OSError as error:
            raise SessionError(
                "cannot write to the session to %s (%s)" % (self.host, type(error).__name__)
            ) from None

    def end_input(self) -> None:
        """Send the terminal's EOF character to the program reading its input."""
        self._alive()
        try:
            if os.write(self._fd, b"\x04") != 1:
                raise OSError("short terminal write")
        except OSError:
            raise SessionError("the terminal EOF could not be sent") from None

    def interrupt(self) -> None:
        self._alive()
        try:
            if os.write(self._fd, b"\x03") != 1:
                raise SessionError("the terminal interrupt was not sent")
        except OSError:
            raise SessionError("the terminal interrupt could not be sent") from None

    def _reaped(self, pid) -> None:
        group = ssh_module._own_group(pid)
        gone = _waited(pid, KILL_AFTER_SECONDS)
        if not gone:
            ssh_module._signalled_group(group, signal.SIGTERM)
            _signalled(pid, signal.SIGTERM)
            gone = _waited(pid, ssh_module.TERMINATE_GRACE_SECONDS)
        if not gone:
            ssh_module._signalled_group(group, signal.SIGKILL)
            _signalled(pid, signal.SIGKILL)
            _waited(pid, KILL_AFTER_SECONDS)
        ssh_module._swept(group)

    def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        self._pending = b""
        fd, self._fd = self._fd, None
        if fd is not None:
            try:
                os.close(fd)
            except OSError:
                pass
        pid, self._pid = self._pid, None
        try:
            if pid:
                self._reaped(pid)
        finally:
            owner, self._owner = self._owner, None
            ssh_module._released(self._workspace, owner)

    def workspace(self) -> str:
        return self._workspace


def terminal_ready(fd, *, read, timeout, cancelled=None, label="SSH"):
    deadline = time.monotonic() + timeout
    while True:
        if cancelled is not None and cancelled():
            raise SessionError(f"{label} read cancelled", code="timeout")
        remaining = max(0, deadline - time.monotonic())
        wait = remaining if cancelled is None else min(0.1, remaining)
        try:
            readers, writers, _ = select.select([fd] if read else [], [] if read else [fd],
                                                [], wait)
        except (OSError, ValueError):
            raise SessionError(f"{label} terminal is unavailable", code="terminal") from None
        if readers or writers:
            return True
        if time.monotonic() >= deadline:
            return False


def cleaned(text, pattern, *, match_trailing_prompt=False) -> str:
    """Strip the prompt selected by the adapter, preserving the final newline."""
    if pattern is None or not text:
        return text
    found = pattern.match(text.split("\n", 1)[0])
    if found is None:
        return text
    marker = found.group(1)
    lines = text.split("\n")
    ending = ""
    if lines[-1] == "":
        lines.pop()
        ending = "\n"
    lines[0] = lines[0][len(marker):]
    bare = marker.rstrip()
    while lines and (lines[-1].rstrip() == bare or (
        match_trailing_prompt and pattern.fullmatch(lines[-1].rstrip())
    )):
        lines.pop()
        ending = "\n"
    return "\n".join(lines) + (ending if lines else "")
