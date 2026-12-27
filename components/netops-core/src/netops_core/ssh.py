from __future__ import annotations

import fcntl
import os
import re
import selectors
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import time
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

from . import askpass as askpass_module, hostkey, legacy_ssh as legacy_module

# The product wheel binds the image's OpenSSH client at build time. Source
# installs keep using the OpenSSH client configured on the operator's PATH.
try:
    from ._image import SSH_BINARY
except ModuleNotFoundError as error:
    if error.name != f"{__package__}._image":
        raise
    SSH_BINARY = "ssh"
CONFIG_FILE = "/dev/null"
DEFAULT_TIMEOUT_SECONDS = 120.0
CAPTURE_MAX_BYTES = 16 * 1024 * 1024
STDERR_MAX_BYTES = 64 * 1024
READ_CHUNK = 65536
KILL_GRACE_SECONDS = 2.0
TERMINATE_GRACE_SECONDS = 0.5
SWEEP_STEP_SECONDS = 0.05
MOMENT_FORMAT = "%Y-%m-%dT%H:%M:%SZ"
WORKSPACE_PREFIX = "netops-core-"
CONTROL_SOCKET_NAME = "ctl"
OWNER_NAME = ".owner"
OWNER_PENDING_NAME = ".owner-pending"
IDENTITY_NAME = "identity"
SECRET_NAME = "secret"
ASKPASS_NAME = "askpass"
# The fallback and the installed noexec-compatible program enforce the same
# prompt and one-attempt policy; the copy has no package-import dependency.
ASKPASS_SCRIPT = Path(askpass_module.__file__).read_text(encoding="utf-8")
ASKPASS_PROGRAM_ENV = "NETOPS_ASKPASS_PROGRAM"
ASKPASS_REMEDY = (
    "; a deployment whose temporary directory is mounted noexec must ship an askpass program on an"
    " executable path and name it in %s" % ASKPASS_PROGRAM_ENV
)
KIND_PASSWORD = "password"
KIND_KEY = "ssh-key"
AUTH_KINDS = (KIND_PASSWORD, KIND_KEY)
SAID_CHARS = 200
NEGOTIATION_MARKER = "no matching"
CLIENT_FAILURE_CODE = 255
AUTH_REFUSED = "the device refused the credential"
AUTH_UNSUPPORTED = "the device requested an unsupported non-password authentication prompt"
AUTH_VERDICT = r"(?:[^\s@]+@(?:[A-Za-z0-9_.:%-]+|\[[^\s\]]+\]): )?Permission denied \([a-z0-9-]+(?:,[a-z0-9-]+)*\)\."
ASKPASS_UNSUPPORTED = "netops-askpass: ssh_auth_method_unsupported: expected a password prompt"
ASKPASS_REPEATED = "netops-askpass: the password was already requested for this connection"
REASONS = (
    (NEGOTIATION_MARKER, "the client and the device share no algorithm the client accepts"),
    ("REMOTE HOST IDENTIFICATION HAS CHANGED", "the host key is not the pinned one"),
    ("Host key verification failed", "the host key is not the pinned one"),
    ("Connection refused", "the device refused the connection"),
    ("Connection reset", "the device closed the connection"),
    ("Connection closed", "the device closed the connection"),
    ("closed by remote host", "the device closed the connection"),
    ("Connection timed out", "the connection timed out"),
    ("Operation timed out", "the connection timed out"),
    ("No route to host", "the device was not reachable"),
    ("Network is unreachable", "the device was not reachable"),
    ("Network unreachable", "the device was not reachable"),
    ("Could not resolve hostname", "the name did not resolve"),
    ("not found", "the remote path is not there"),
)
# What the client writes to its own log only before the login is complete: a failure to connect or to resolve the name
# and a refused credential as its closing line, and a lost version exchange, which another line can follow.
# `Connection closed by <host> port <n>`, a host key or an algorithm mismatch can also end an open session (a new key
# exchange), so they prove nothing.
_BEFORE_LOGIN = re.compile("ssh: (?:connect to host|Could not resolve hostname) .+|" + AUTH_VERDICT)
_LOST_EXCHANGE = re.compile(rb"(?m)^(?:kex|ssh)_exchange_identification: ")
UNKNOWN_REASON = "the client reported a failure this transport does not recognize"
ASKPASS_REFUSAL = b"netops-askpass: "
CLIENT_PATH_MARKS = ("%", "$", '"', "'", "\\")
OPTIONS = (
    "BatchMode=yes",
    "StrictHostKeyChecking=yes",
    "IdentitiesOnly=yes",
    "ClearAllForwardings=yes",
    "ProxyCommand=none",
    "PermitLocalCommand=no",
    "ControlMaster=no",
    "ControlPath=none",
)
GLOBAL_KNOWN_HOSTS_OPTION = "GlobalKnownHostsFile=/dev/null"
PASSWORD_OPTIONS = ("BatchMode=no",) + OPTIONS[1:] + (
    "PreferredAuthentications=password,keyboard-interactive",
    "KbdInteractiveAuthentication=yes",
    "PasswordAuthentication=yes",
    "NumberOfPasswordPrompts=1",
    "PubkeyAuthentication=no",
)
LEGACY_REMEDY = (
    "; %s offers only algorithms this client refuses - if that is intended for this one device,"
    " name the exception in its inventory entry as legacy_ssh, one of the profiles %s;"
    " there is no global switch and no other entry is weakened by it"
)


class SshError(Exception):
    # True only with a proof that the command did not reach the device: the client did not start, or its own log
    # names a failure before the login was complete.
    unsent = False

    def __init__(self, message, rc=None, said="", final="", *, response_bytes=0, connection_refused=False,
                 channel_refused=False):
        super().__init__(message)
        self.rc = rc
        self.said = said
        # The client's own closing message (see final_said); a device banner printed before it cannot replace it.
        self.final = final
        self.response_bytes = response_bytes
        self.connection_refused = connection_refused
        self.channel_refused = channel_refused


class OutputConsumerError(SshError):
    def __init__(self):
        super().__init__("SSH output consumer failed; output withheld")


class OutputLimitError(SshError):
    def __init__(self, max_bytes=None):
        message = ("SSH output limit exceeded; output withheld" if max_bytes is None else
                   "the client produced more than %d bytes on stdout and was stopped" % max_bytes)
        super().__init__(message, response_bytes=max_bytes or 0)


@dataclass(frozen=True)
class Result:
    rc: int
    stdout: bytes
    said: str
    started_at: str
    finished_at: str
    stderr: bytes = b""


def _checked_text(name, value, error=SshError) -> str:
    if not isinstance(value, str) or not value.strip():
        raise error("%s must be a non-empty string, got %s" % (name, type(value).__name__))
    return value


def _checked_host(value) -> str:
    host = _checked_text("host", value).strip()
    if (
        "@" in host
        or "://" in host
        or host.startswith("-")
        or any(mark in host for mark in ("/", "?", "#", " ", "\t"))
    ):
        raise SshError(
            "host must be a bare host name or address, the login is a separate argument, got %s"
            % type(value).__name__
        )
    return host


def _checked_client_path(name, value) -> str:
    path = _checked_text(name, value)
    if any(mark in path for mark in CLIENT_PATH_MARKS) or any(
        character.isspace() or not character.isprintable() for character in path
    ):
        raise SshError(
            "%s cannot be handed to the OpenSSH client, which expands %% and ${...} in the"
            " paths of its file options, splits UserKnownHostsFile on whitespace and reads quotes"
            " and backslashes there; the path lies in the temporary directory, so set TMPDIR to a"
            " directory whose path holds none of %s, no whitespace and no control character"
            % (name, " ".join(CLIENT_PATH_MARKS))
        )
    return path


def _checked_port(value) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or not 0 < value < 65536:
        raise SshError("port must be a whole number between 1 and 65535, got %s" % type(value).__name__)
    return value


def _checked_login(value) -> str:
    login = _checked_text("login", value).strip()
    if (
        login.startswith("-")
        or any(mark in login for mark in ("@", ":", "/"))
        or any(character.isspace() for character in login)
    ):
        raise SshError(
            "login must be a plain user name without @, : or whitespace, got %s" % type(value).__name__
        )
    return login


def _checked_command(value, error=SshError) -> str:
    command = _checked_text("command", value, error)
    if any(mark in command for mark in ("\n", "\r", "\x00")):
        raise error("command must be a single line, got %s" % type(value).__name__)
    return command


def _checked_timeout(value, error=SshError) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise error("timeout must be a positive number of seconds, got %s" % type(value).__name__)
    seconds = float(value)
    if not 0 < seconds < float("inf"):
        raise error("timeout must be a positive number of seconds, got %s" % type(value).__name__)
    return seconds


def _checked_credential(value):
    kind = getattr(value, "kind", None)
    if isinstance(value, (str, bytes, bytearray)) or not callable(getattr(value, "use", None)):
        raise SshError(
            "credential must be a credential store record with use(), got %s"
            % type(value).__name__
        )
    if kind not in AUTH_KINDS:
        raise SshError(
            "ssh authenticates with a credential of kind %s, got %s"
            % (" or ".join(AUTH_KINDS), type(kind).__name__)
        )
    return kind


def _clock(now, error=SshError):
    if now is None:
        return lambda: datetime.now(timezone.utc)
    if callable(now):
        return now
    raise error("now must be a callable returning an aware datetime, got %r" % (now,))


def _moment(clock, error=SshError) -> str:
    value = clock()
    if not isinstance(value, datetime):
        raise error("clock must return a datetime, got %r" % (value,))
    if value.tzinfo is None or value.utcoffset() is None:
        raise error("clock must return a timezone aware datetime, got %r" % (value,))
    return value.astimezone(timezone.utc).strftime(MOMENT_FORMAT)


def _said(result) -> str:
    data = getattr(result, "stderr", None)
    if not isinstance(data, (bytes, bytearray)):
        return ""
    readable = "".join(
        character if character.isprintable() else " "
        for character in bytes(data).decode("utf-8", "replace")
    )
    text = " ".join(readable.split())
    if not text:
        return ""
    if len(text) > SAID_CHARS:
        markers = (ASKPASS_UNSUPPORTED, NEGOTIATION_MARKER, "Permission denied",
                   *(marker for marker, _ in REASONS if marker != NEGOTIATION_MARKER))
        for marker in markers:
            index = text.find(marker)
            if index < 0:
                continue
            if index + len(marker) > SAID_CHARS:
                prefix = NEGOTIATION_MARKER + " " if NEGOTIATION_MARKER in text and not marker.startswith(NEGOTIATION_MARKER) else ""
                text = prefix + text[index:]
            break
    if len(text) > SAID_CHARS:
        text = text[:SAID_CHARS] + "..."
    return text


def final_said(data) -> str:
    """The last line an ended client printed, behind the last refusal of the askpass program if there was one.

    The client prints a device's pre-login banner before its own failure message, so the closing line is the
    client's verdict. It stays local, for classification only.
    """
    if not isinstance(data, (bytes, bytearray)):
        return ""
    lines = [line.strip() for line in bytes(data).splitlines() if line.strip()]
    if not lines:
        return ""
    kept = [line for line in lines[:-1] if line.startswith(ASKPASS_REFUSAL)][-1:] + lines[-1:]
    return b" ".join(kept).decode("utf-8", "replace")


def reason(said) -> str:
    if not isinstance(said, str) or not said:
        return ""
    if re.fullmatch(re.escape(ASKPASS_UNSUPPORTED) + "(?: " + AUTH_VERDICT + ")?", said):
        return AUTH_UNSUPPORTED
    if re.fullmatch("(?:" + re.escape(ASKPASS_REPEATED) + " )?" + AUTH_VERDICT, said):
        return AUTH_REFUSED
    for marker, meaning in REASONS:
        if marker in said:
            return meaning
    return UNKNOWN_REASON


def _client_log_tail(path) -> bytes:
    with open(path, "rb") as log:
        log.seek(max(0, os.fstat(log.fileno()).st_size - STDERR_MAX_BYTES))
        return log.read(STDERR_MAX_BYTES)


def _secret_bytes(name, secret) -> bytes:
    if isinstance(secret, str):
        data = secret.encode("utf-8")
    elif isinstance(secret, (bytes, bytearray)):
        data = bytes(secret)
    else:
        raise SshError(
            "credential must hand over the %s as text, got %s" % (name, type(secret).__name__)
        )
    if not data:
        raise SshError("credential handed over an empty %s" % name)
    return data if data.endswith(b"\n") else data + b"\n"


def _written(path, data, mode) -> str:
    handle = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode)
    with os.fdopen(handle, "wb") as target:
        target.write(data)
    os.chmod(path, mode)
    return path


def _env(workspace) -> dict:
    return {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "HOME": workspace,
        "LC_ALL": "C",
    }


def _checked_capture(value) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 1:
        raise SshError("capture_max_bytes must be a whole number of at least 1, got %s" % type(value).__name__)
    return value


def _own_group(pid):
    try:
        return pid if os.getpgid(pid) == pid else None
    except OSError:
        return None


def _signalled_group(group, number) -> None:
    if group is None:
        return
    try:
        os.killpg(group, number)
    except OSError:
        pass


def _group_alive(group) -> bool:
    try:
        os.killpg(group, 0)
    except OSError:
        return False
    return True


def _swept(group) -> None:
    if group is None or not _group_alive(group):
        return
    _signalled_group(group, signal.SIGTERM)
    deadline = time.monotonic() + TERMINATE_GRACE_SECONDS
    while _group_alive(group) and time.monotonic() < deadline:
        time.sleep(SWEEP_STEP_SECONDS)
    _signalled_group(group, signal.SIGKILL)


def _stopped(proc, group) -> None:
    for number, grace in (
        (signal.SIGTERM, TERMINATE_GRACE_SECONDS),
        (signal.SIGKILL, KILL_GRACE_SECONDS),
    ):
        _signalled_group(group, number)
        try:
            proc.send_signal(number)
        except (OSError, ValueError):
            pass
        try:
            proc.wait(timeout=grace)
        except subprocess.TimeoutExpired:
            pass


def _remaining(deadline):
    if deadline is None:
        return None
    return max(0.0, deadline - time.monotonic())


def _exit_watch(proc):
    try:
        return os.pidfd_open(proc.pid)
    except (AttributeError, OSError):
        return None


def _run_capped(call, max_bytes, *, timeout, env, stdin_bytes, stdout_consumer=None,
                idle_timeout=None, cancelled=None):
    deadline = None if timeout is None else time.monotonic() + timeout
    try:
        proc = subprocess.Popen(
            call,
            stdin=subprocess.PIPE if stdin_bytes is not None else subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=env,
            start_new_session=True,
        )
    except OSError as error:
        error.unsent = True  # Only here the client did not start; a later OSError loses the answer of a running one.
        raise
    group = _own_group(proc.pid)
    finished = False
    out_size = 0
    try:
        if stdin_bytes is not None:
            try:
                proc.stdin.write(stdin_bytes)
            except OSError:
                pass
            finally:
                try:
                    proc.stdin.close()
                except OSError:
                    pass
        out = bytearray()
        last_data = time.monotonic()
        err = bytearray()
        open_streams = 2
        overrun = False
        ended = False
        exited = None
        selector = selectors.DefaultSelector()
        try:
            selector.register(proc.stdout.fileno(), selectors.EVENT_READ, "out")
            selector.register(proc.stderr.fileno(), selectors.EVENT_READ, "err")
            exited = _exit_watch(proc)
            if exited is not None:
                selector.register(exited, selectors.EVENT_READ, "exit")
            while open_streams and not overrun:
                remaining = _remaining(deadline)
                if remaining is not None and remaining <= 0:
                    raise subprocess.TimeoutExpired(call, timeout)
                wait = remaining
                if cancelled is not None:
                    if cancelled():
                        raise subprocess.TimeoutExpired(call, timeout)
                    wait = 0.1 if wait is None else min(wait, 0.1)
                if idle_timeout is not None and not ended:
                    idle_remaining = idle_timeout - (time.monotonic() - last_data)
                    if idle_remaining <= 0:
                        raise SshError("ssh produced no bytes within its idle timeout")
                    wait = idle_remaining if wait is None else min(wait, idle_remaining)
                ready = selector.select(0 if ended else wait)
                if ended and not ready:
                    break
                for key, _ in ready:
                    if key.data == "exit":
                        selector.unregister(key.fileobj)
                        ended = True
                        continue
                    size = min(READ_CHUNK, max_bytes - out_size + 1) if key.data == "out" else READ_CHUNK
                    chunk = os.read(key.fileobj, size)
                    if not chunk:
                        selector.unregister(key.fileobj)
                        open_streams -= 1
                        continue
                    last_data = time.monotonic()
                    if key.data == "out":
                        out_size += len(chunk)
                        if out_size > max_bytes:
                            overrun = True
                            break
                        if stdout_consumer is None:
                            out += chunk
                        else:
                            try:
                                stdout_consumer(chunk)
                            except OutputLimitError:
                                raise
                            except Exception:
                                raise OutputConsumerError() from None
                    elif len(err) < STDERR_MAX_BYTES:
                        err += chunk[: STDERR_MAX_BYTES - len(err)]
        finally:
            selector.close()
            if exited is not None:
                os.close(exited)
            proc.stdout.close()
            proc.stderr.close()
        if overrun:
            if stdout_consumer is not None:
                raise OutputLimitError()
            raise OutputLimitError(max_bytes)
        while cancelled is not None and proc.poll() is None:
            remaining = _remaining(deadline)
            if cancelled() or remaining == 0:
                raise subprocess.TimeoutExpired(call, timeout)
            try:
                proc.wait(timeout=0.1 if remaining is None else min(0.1, remaining))
            except subprocess.TimeoutExpired:
                continue
        code = proc.wait(timeout=_remaining(deadline))
        finished = True
        _swept(group)
        result = subprocess.CompletedProcess(call, code, bytes(out), bytes(err))
        result.response_bytes = out_size  # A consumer took the output, so stdout alone does not show it.
        return result
    except (SshError, subprocess.TimeoutExpired) as error:
        error.response_bytes = min(out_size, max_bytes)
        raise
    finally:
        if not finished:
            _stopped(proc, group)


def _capped_runner(max_bytes, stdout_consumer=None, idle_timeout=None, cancelled=None):
    def runner(call, *, capture_output=True, timeout=None, env=None, check=False, input=None):
        return _run_capped(call, max_bytes, timeout=timeout, env=env, stdin_bytes=input,
                           stdout_consumer=stdout_consumer, idle_timeout=idle_timeout, cancelled=cancelled)

    return runner


def known_hosts_options(known_hosts) -> tuple:
    path = _checked_client_path("known_hosts", known_hosts)
    return ("UserKnownHostsFile=%s" % path, GLOBAL_KNOWN_HOSTS_OPTION)


def argv(host, port, login, known_hosts, command, *, identity=None, legacy=None) -> list:
    name = _checked_host(host)
    number = _checked_port(port)
    user = _checked_login(login)
    line = _checked_command(command)
    _checked_client_path("known_hosts", known_hosts)
    options = OPTIONS if identity is not None else PASSWORD_OPTIONS
    result = [SSH_BINARY, "-F", CONFIG_FILE]
    for option in options + legacy_module.openssh_options(legacy):
        result.extend(["-o", option])
    for option in known_hosts_options(known_hosts):
        result.extend(["-o", option])
    if identity is not None:
        result.extend(["-i", _checked_client_path("identity", identity)])
    result.extend(["-p", str(number), "%s@%s" % (user, name), line])
    return result


def _named_askpass(named) -> str:
    try:
        information = os.stat(named)
    except OSError:
        raise SshError(
            "%s names a path which is not a file this process can read"
            % ASKPASS_PROGRAM_ENV
        ) from None
    if not stat.S_ISREG(information.st_mode):
        raise SshError(
            "%s names a path which is not a regular file" % ASKPASS_PROGRAM_ENV
        )
    if information.st_mode & (stat.S_IWGRP | stat.S_IWOTH):
        raise SshError(
            "%s names a path which is writable by group or other; the program that is handed the"
            " password must not be" % ASKPASS_PROGRAM_ENV
        )
    if not os.access(named, os.X_OK):
        raise SshError(
            "%s names a path which this process cannot execute" % ASKPASS_PROGRAM_ENV
        )
    return named


def _askpass_source() -> str:
    # Pin the interpreter and run it isolated: no PATH lookup, no PYTHON* variables, no cwd imports.
    if not sys.executable or any(mark in sys.executable for mark in " \t\n"):
        return ASKPASS_SCRIPT
    _, _, body = ASKPASS_SCRIPT.partition("\n")
    return "#!%s -I\n%s" % (sys.executable, body)


def _askpass(workspace) -> str:
    named = os.environ.get(ASKPASS_PROGRAM_ENV)
    if named is not None:
        return _named_askpass(named)
    written = _written(
        os.path.join(workspace, ASKPASS_NAME), _askpass_source().encode("utf-8"), 0o700
    )
    if not os.access(written, os.X_OK):
        raise SshError(
            "the askpass program written into %s cannot be executed, so a password cannot be"
            " handed to the client%s" % (workspace, ASKPASS_REMEDY)
        )
    return written


def _prepared(workspace, kind, credential) -> tuple:
    environment = _env(workspace)
    if kind == KIND_KEY:
        identity = _written(
            os.path.join(workspace, IDENTITY_NAME),
            _secret_bytes("private key", credential.use()),
            0o600,
        )
        return identity, environment
    secret = _written(
        os.path.join(workspace, SECRET_NAME),
        _secret_bytes("password", credential.use()),
        0o600,
    )
    environment["SSH_ASKPASS"] = _askpass(workspace)
    environment["SSH_ASKPASS_REQUIRE"] = "force"
    environment["DISPLAY"] = "none"
    environment["NETOPS_ASKPASS_FILE"] = secret
    return None, environment


def _claimed(workspace) -> int:
    pending = os.path.join(workspace, OWNER_PENDING_NAME)
    descriptor = os.open(pending, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC, 0o600)
    try:
        fcntl.flock(descriptor, fcntl.LOCK_EX)
        os.rename(pending, os.path.join(workspace, OWNER_NAME))
    except BaseException:
        os.close(descriptor)
        raise
    return descriptor


def _released(workspace, owner) -> None:
    shutil.rmtree(workspace, ignore_errors=True)
    if owner is not None:
        os.close(owner)


def _removed_if_abandoned(path) -> None:
    information = os.lstat(path)
    if (
        not stat.S_ISDIR(information.st_mode)
        or information.st_uid != os.geteuid()
        or stat.S_IMODE(information.st_mode) != 0o700
    ):
        return
    descriptor = os.open(
        os.path.join(path, OWNER_NAME),
        os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC,
    )
    try:
        owner = os.fstat(descriptor)
        if not stat.S_ISREG(owner.st_mode) or owner.st_uid != os.geteuid():
            return
        try:
            fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            return
        _control(Path(path) / CONTROL_SOCKET_NAME, "exit")
        shutil.rmtree(path, ignore_errors=True)
    finally:
        os.close(descriptor)


def _abandoned_removed() -> None:
    try:
        root = tempfile.gettempdir()
        names = os.listdir(root)
    except OSError:
        return
    for name in names:
        if not name.startswith(WORKSPACE_PREFIX):
            continue
        try:
            _removed_if_abandoned(os.path.join(root, name))
        except OSError:
            pass


def _control(socket, command, *, remaining=None, cancelled=None):
    try:
        if not stat.S_ISSOCK(socket.lstat().st_mode):
            return False
        timeout = 5 if command == "check" else 1
        if remaining is not None:
            timeout = min(timeout, remaining())
        if timeout <= 0:
            return False
        # A mux control command uses only the explicit local socket.
        call = [SSH_BINARY, "-F", CONFIG_FILE, "-S", str(socket), "-O", command, "localhost"]
        result = _run_capped(call, 1024, timeout=timeout, env=_env(str(socket.parent)), stdin_bytes=None,
                             cancelled=cancelled)
        return result.returncode == 0
    except (OSError, SshError, subprocess.TimeoutExpired):
        return False


class _CommandSession:
    def __init__(self, workspace, persist_seconds):
        self.workspace = workspace
        self.socket = Path(workspace) / CONTROL_SOCKET_NAME
        _checked_client_path("control socket", str(self.socket))
        self.target = None
        self.credential = None
        self.persist_seconds = persist_seconds

    @property
    def connected(self):
        return _control(self.socket, "check")

    def options(self, host, port, login, host_key_line, profile, credential):
        target = (host, port, login, host_key_line, profile)
        socket_option = ["-S", str(self.socket)]
        if self.target is None:
            self.target = target
            self.credential = credential
            # Allow time to open the next channel, with bounded idle cleanup if the caller exits abruptly.
            # Keep the transport alive through Admin's 180-second Junos reads.
            return socket_option + ["-o", "ControlMaster=yes", "-o", f"ControlPersist={self.persist_seconds}",
                                    "-o", "ServerAliveInterval=15", "-o", "ServerAliveCountMax=13"]
        if target != self.target or credential is not self.credential:
            raise SshError("SSH command session target changed")
        if not self.socket.is_socket():
            raise SshError("SSH command session closed", CLIENT_FAILURE_CODE, final="Connection closed")
        # OpenSSH can fall back to a fresh connection when the master disappears between this check and use.
        return socket_option + ["-o", "ProxyCommand=/bin/false"]

    def close(self, *, remaining=None, cancelled=None):
        _control(self.socket, "exit", remaining=remaining, cancelled=cancelled)


@contextmanager
def command_session(*, remaining=None, cancelled=None, persist_seconds=10):
    """Scope one pinned OpenSSH connection to sequential exec and optional shell channels."""
    if type(persist_seconds) is not int or persist_seconds <= 0:
        raise SshError("SSH command session idle time must be a positive number of whole seconds")
    workspace = tempfile.mkdtemp(prefix=WORKSPACE_PREFIX)
    owner = None
    try:
        owner = _claimed(workspace)
        session = _CommandSession(workspace, persist_seconds)
        try:
            yield session
        finally:
            session.close(remaining=remaining, cancelled=cancelled)
    finally:
        _released(workspace, owner)


def run_command(
    host,
    port,
    login,
    credential,
    host_key_line,
    command,
    *,
    legacy_ssh=None,
    timeout_seconds=DEFAULT_TIMEOUT_SECONDS,
    capture_max_bytes=CAPTURE_MAX_BYTES,
    stdout_consumer=None,
    idle_timeout_seconds=None,
    separate_client_log=False,
    suppress_login_banner=False,
    session=None,
    run=None,
    cancelled=None,
    now=None,
) -> Result:
    name = _checked_host(host)
    number = _checked_port(port)
    line = _checked_command(command)
    kind = _checked_credential(credential)
    user = _checked_login(login if login is not None else getattr(credential, "login", None))
    profile = legacy_module.checked(legacy_ssh)
    seconds = _checked_timeout(timeout_seconds)
    budget = _checked_capture(capture_max_bytes)
    clock = _clock(now)
    if stdout_consumer is not None and (not callable(stdout_consumer) or run is not None):
        raise SshError("stdout_consumer requires the built-in SSH runner and a callable consumer")
    idle = None if idle_timeout_seconds is None else _checked_timeout(idle_timeout_seconds)
    runner = run if run is not None else _capped_runner(budget, stdout_consumer, idle, cancelled)
    if not callable(runner):
        raise SshError("run must be callable, got %s" % type(run).__name__)
    _abandoned_removed()
    workspace = tempfile.mkdtemp(prefix=WORKSPACE_PREFIX)
    owner = None
    started = False
    try:
        os.chmod(workspace, 0o700)
        owner = _claimed(workspace)
        known_hosts = hostkey.known_hosts_file(workspace, host_key_line)
        identity, environment = _prepared(workspace, kind, credential)
        call = argv(
            name, number, user, known_hosts, line, identity=identity, legacy=profile
        )
        if session is not None:
            call[1:1] = session.options(name, number, user, host_key_line, profile, credential)
        if suppress_login_banner:
            # OpenSSH renders SSH user-authentication banners at INFO or above.
            # Lowering this leaves channel stderr and client errors available.
            call[1:1] = ["-o", "LogLevel=ERROR"]
        client_log = Path(workspace) / "client.log" if separate_client_log else None
        if client_log is not None:
            # Keep the remote command's stderr separate from OpenSSH's own diagnostics.
            call[1:1] = ["-E", str(client_log)]
        started_at = _moment(clock)
        started = True
        try:
            result = runner(
                call, capture_output=True, timeout=seconds, env=environment, check=False
            )
        except subprocess.TimeoutExpired as error:
            raise SshError(
                "ssh to %s did not finish within %.1f seconds" % (name, seconds),
                response_bytes=getattr(error, "response_bytes", 0),
            ) from None
        except SshError:
            raise
        except Exception as error:
            started = not getattr(error, "unsent", False)
            raise SshError(
                "cannot run ssh to %s (%s)" % (name, type(error).__name__)
            ) from None
        finished_at = _moment(clock)
        if finished_at < started_at:
            finished_at = started_at
        data = getattr(result, "stdout", None)
        if not isinstance(data, (bytes, bytearray)):
            raise SshError(
                "the ssh runner must answer with bytes on stdout, got %s" % type(data).__name__
            )
        said = _said(result)
        err = getattr(result, "stderr", None)
        code = getattr(result, "returncode", None)
        failure_stderr = err
        refused = False
        channel_refused = False
        before_login = False
        if client_log is not None and isinstance(code, int) and (code < 0 or code == CLIENT_FAILURE_CODE):
            try:
                diagnostics = _client_log_tail(client_log)
                if diagnostics:
                    askpass = [line for line in (err or b"").splitlines() if line.startswith(ASKPASS_REFUSAL)]
                    failure_stderr = b"\n".join(askpass[-1:] + [diagnostics])
                    # The SSH client writes these to its own log during connection setup.
                    # The closing line alone omits the exchange stage on a pre-authentication disconnect.
                    verdict = final_said(diagnostics)
                    # A later command of a shared connection can lose it after the command left and then fail to connect.
                    own_connection = "ProxyCommand=/bin/false" not in call
                    before_login = own_connection and (
                        _BEFORE_LOGIN.fullmatch(verdict) is not None or _LOST_EXCHANGE.search(diagnostics) is not None)
                    refused = own_connection and (
                        reason(verdict) == "the device refused the connection"
                        or re.search(rb"(?m)^(?:kex_exchange_identification|ssh_exchange_identification): "
                                     rb"(?:Connection closed by remote host|read: Connection reset by peer)\s*$",
                                     diagnostics) is not None
                    )
                    channel_refused = verdict == (
                        "mux_client_request_session: session request failed: Session open refused by peer"
                    )
                else:
                    failure_stderr = b""
            except FileNotFoundError:
                pass
        if isinstance(code, int) and not isinstance(code, bool) and code < 0:
            raise SshError(
                "ssh to %s was ended by signal %d before it finished; what it wrote is not an"
                " answer" % (name, -code),
                code,
                said,
                final_said(failure_stderr),
                response_bytes=len(data),
            )
        if (
            isinstance(code, bool)
            or not isinstance(code, int)
            or code == CLIENT_FAILURE_CODE
        ):
            # The client's closing message names the reason; a device banner printed before it never does.
            final = final_said(failure_stderr)
            verdict = final
            detail = "; %s" % reason(verdict) if verdict else ""
            remedy = ""
            if profile is None and NEGOTIATION_MARKER in verdict:
                remedy = LEGACY_REMEDY % (name, ", ".join(legacy_module.PROFILES))
            started = bool(getattr(result, "response_bytes", len(data))) or not (channel_refused or before_login)
            raise SshError(
                "ssh to %s failed with exit code %s%s%s" % (name, code, detail, remedy),
                code if isinstance(code, int) and not isinstance(code, bool) else None,
                said,
                final,
                response_bytes=len(data),
                connection_refused=refused,
                channel_refused=channel_refused,
            )
        return Result(
            rc=code,
            stdout=bytes(data),
            said=said,
            started_at=started_at,
            finished_at=finished_at,
            stderr=bytes(err) if isinstance(err, (bytes, bytearray)) else b"",
        )
    except Exception as error:
        if not started:
            error.unsent = True
        raise
    finally:
        _released(workspace, owner)
