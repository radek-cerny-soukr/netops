from __future__ import annotations

import os
import re
import subprocess
import tempfile
from dataclasses import dataclass

from . import hostkey, legacy_ssh as legacy_module, ssh as ssh_module

SFTP_BINARY = "sftp"
CONFIG_FILE = ssh_module.CONFIG_FILE
DEFAULT_TIMEOUT_SECONDS = 60.0
WORKSPACE_PREFIX = ssh_module.WORKSPACE_PREFIX
LIST_COMMAND = 'ls -ln "%s"\n'
CD_COMMAND = 'cd "%s"\n'
PWD_COMMAND = "pwd\n"
PWD_PREFIX = "Remote working directory: "
NOT_DIRECTORY_HEAD = 'Can\'t change directory: "'
NOT_DIRECTORY_TAIL = '" is not a directory'
ECHO_PREFIX = "sftp> "
PROGRESS_LINE = "Connected to %s."
# What sftp prints itself once the ssh client under it has ended.
CLOSED_LINE = b"Connection closed"
LISTING_MAX_BYTES = 256 * 1024
PATH_MAX_CHARS = 2_000
FORBIDDEN_PATH_MARKS = ('"', "\\", "\n", "\r", "\x00")
KIND_FILE = "file"
KIND_DIRECTORY = "directory"
KIND_SYMLINK = "symlink"
KIND_OTHER = "other"
TYPE_CHARACTERS = {"-": KIND_FILE, "d": KIND_DIRECTORY, "l": KIND_SYMLINK}
MODE_LETTERS = (
    ("r", 0o400), ("w", 0o200), ("x", 0o100),
    ("r", 0o040), ("w", 0o020), ("x", 0o010),
    ("r", 0o004), ("w", 0o002), ("x", 0o001),
)
MODE_SPECIAL = {
    2: {"s": 0o4100, "S": 0o4000},
    5: {"s": 0o2010, "S": 0o2000},
    8: {"t": 0o1001, "T": 0o1000},
}
MODE_LENGTH = 10
LISTING_FIELDS = 6
TIME_FIELDS = 3


SftpError = ssh_module.SshError
SIZE_MAX_DIGITS = 20
EXOS_CONFIG_FILE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{0,31}\.cfg")
EXOS_CONFIG_MAX_BYTES = 16 * 1024 * 1024
EXOS_POLICY_NAME = re.compile(r"[A-Za-z][A-Za-z0-9_-]{0,31}")
EXOS_POLICY_MAX_BYTES = 8192


@dataclass(frozen=True)
class Entry:
    kind: str
    mode: int | None
    size: int | None
    modified_ls: str | None
    name: str | None
    entry_count: int | None
    said: str
    started_at: str
    finished_at: str


def _checked_remote_path(value) -> str:
    path = ssh_module._checked_text("remote_path", value)
    if not path.startswith("/"):
        raise SftpError("remote_path must be an absolute POSIX path, got %r" % (value,))
    if len(path) > PATH_MAX_CHARS:
        raise SftpError(
            "remote_path must be at most %d characters, got %d"
            % (PATH_MAX_CHARS, len(path))
        )
    if any(mark in path for mark in FORBIDDEN_PATH_MARKS):
        raise SftpError(
            "remote_path must not carry a quote, a backslash or a line break: the sftp batch is"
            " one line and the client reads a backslash inside the quotes as an escape"
        )
    if path != path.strip():
        raise SftpError("remote_path must not begin or end with whitespace, got %r" % (value,))
    if any(part == ".." for part in path.split("/")):
        raise SftpError("remote_path must not walk upwards, got %r" % (value,))
    return path


def _under(path, root) -> bool:
    return path == root or path.startswith(root.rstrip("/") + "/")


def _checked_roots(roots, path):
    if isinstance(roots, (str, bytes)) or not isinstance(roots, (list, tuple)):
        raise SftpError("roots must be a list of absolute paths, got %s" % type(roots).__name__)
    checked = tuple(_checked_remote_path(root) for root in roots)
    matching = tuple(root for root in checked if _under(path, root))
    if not matching:
        raise SftpError("remote_path is outside the given roots")
    if path in matching:
        return ()
    return matching


def _resolution_batch(roots, path) -> str:
    batch = ""
    for root in roots:
        batch += CD_COMMAND % root + PWD_COMMAND
    return batch + CD_COMMAND % path + PWD_COMMAND


def _segments(data) -> list:
    segments = []
    for line in data.decode("utf-8", "replace").splitlines():
        if line.startswith(ECHO_PREFIX):
            segments.append([])
        elif line.strip() and segments:
            segments[-1].append(line)
    return segments


def _not_directory(line):
    if line.startswith(NOT_DIRECTORY_HEAD) and line.endswith(NOT_DIRECTORY_TAIL):
        return line[len(NOT_DIRECTORY_HEAD):-len(NOT_DIRECTORY_TAIL)] or None
    return None


def _resolved_inside(name, roots, data, reported) -> list:
    segments = _segments(data)
    if len(segments) != 2 * (len(roots) + 1) + 1:
        raise SftpError("sftp on %s answered a batch this parser does not know" % name)
    places = []
    for index in range(len(roots) + 1):
        if segments[2 * index]:
            raise SftpError("sftp on %s answered a batch this parser does not know" % name)
        answer = segments[2 * index + 1]
        if len(answer) != 1 or not answer[0].startswith(PWD_PREFIX):
            raise SftpError("sftp on %s answered a batch this parser does not know" % name)
        places.append(answer[0][len(PWD_PREFIX):])
    files = [_not_directory(line) for line in reported]
    if None in files or len(files) > 1:
        raise SftpError(
            "sftp on %s could not resolve the path; %s"
            % (name, ssh_module.reason("\n".join(reported)))
        )
    target = files[0] if files else places[-1]
    if not any(_under(target, root) for root in places[:-1]):
        raise SftpError(
            "sftp on %s resolved the path outside the given roots and its metadata was not read"
            % name
        )
    return segments[-1]


def argv(host, port, login, known_hosts, *, identity=None, legacy=None) -> list:
    name = ssh_module._checked_host(host)
    number = ssh_module._checked_port(port)
    user = ssh_module._checked_login(login)
    ssh_module._checked_client_path("known_hosts", known_hosts)
    options = ssh_module.OPTIONS if identity is not None else ssh_module.PASSWORD_OPTIONS
    result = [SFTP_BINARY, "-F", CONFIG_FILE]
    for option in options + legacy_module.openssh_options(legacy):
        result.extend(["-o", option])
    for option in ssh_module.known_hosts_options(known_hosts):
        result.extend(["-o", option])
    if identity is not None:
        result.extend(["-i", ssh_module._checked_client_path("identity", identity)])
    result.extend(["-P", str(number), "%s@%s" % (user, name)])
    return result


def _mode_bits(text):
    if len(text) != MODE_LENGTH:
        return None
    value = 0
    for index, (letter, bit) in enumerate(MODE_LETTERS):
        character = text[index + 1]
        if character == letter:
            value |= bit
        elif character == "-":
            continue
        else:
            special = MODE_SPECIAL.get(index, {})
            if character not in special:
                return None
            value |= special[character]
    return value


def _listed(line):
    fields = line.split(None, LISTING_FIELDS - 1)
    if len(fields) != LISTING_FIELDS:
        return None
    permissions, _links, _owner, _group, size, tail = fields
    mode = _mode_bits(permissions)
    if mode is None:
        return None
    rest = tail.split(None, TIME_FIELDS)
    if len(rest) != TIME_FIELDS + 1:
        return None
    if not (size.isascii() and size.isdigit()) or len(size) > SIZE_MAX_DIGITS:
        return None
    length = int(size)
    return (
        TYPE_CHARACTERS.get(permissions[0], KIND_OTHER),
        mode,
        length,
        " ".join(rest[:TIME_FIELDS]),
        rest[TIME_FIELDS],
    )


def _listing(data) -> list:
    if len(data) > LISTING_MAX_BYTES:
        raise SftpError(
            "the sftp listing is larger than %d bytes and was not read" % LISTING_MAX_BYTES
        )
    lines = []
    for line in data.decode("utf-8", "replace").splitlines():
        if line.startswith(ECHO_PREFIX) or not line.strip():
            continue
        lines.append(line)
    return lines


def _reported(result, name) -> list:
    data = getattr(result, "stderr", None)
    if not isinstance(data, (bytes, bytearray)):
        return []
    lines = [
        line.strip()
        for line in bytes(data).decode("utf-8", "replace").splitlines()
        if line.strip()
    ]
    shown = name[1:-1] if name.startswith("[") and name.endswith("]") else name
    for index in range(len(lines) - 1, -1, -1):
        if lines[index] == PROGRESS_LINE % shown:
            return lines[index + 1:]
    return lines


def _final(result) -> str:
    """The ssh client's closing message: the line sftp itself adds when its transport ends is not the verdict."""
    data = getattr(result, "stderr", None)
    if not isinstance(data, (bytes, bytearray)):
        return ""
    lines = [line.strip() for line in bytes(data).splitlines() if line.strip()]
    if len(lines) > 1 and lines[-1].rstrip(b".") == CLOSED_LINE:
        lines.pop()
    return ssh_module.final_said(b"\n".join(lines))


def _exos_batch(host, port, credential, host_key_line, legacy_ssh, command, *, descriptor=None):
    kind = ssh_module._checked_credential(credential)
    ssh_module._abandoned_removed()
    workspace = tempfile.mkdtemp(prefix=WORKSPACE_PREFIX)
    owner = None
    try:
        owner = ssh_module._claimed(workspace)
        known_hosts = hostkey.known_hosts_file(workspace, host_key_line)
        identity, environment = ssh_module._prepared(workspace, kind, credential)
        call = argv(host, port, credential.login, known_hosts, identity=identity, legacy=legacy_ssh)
        # Explicit BatchMode from argv must precede -b so that the pinned password transport also works.
        call[-1:-1] = ["-q", "-b", "-"]
        return subprocess.run(call, input=command.encode("ascii"), capture_output=True,
                              timeout=DEFAULT_TIMEOUT_SECONDS, env=environment,
                              pass_fds=() if descriptor is None else (descriptor,))
    except (OSError, subprocess.TimeoutExpired):
        raise SftpError("Switch Engine configuration transfer is unavailable") from None
    finally:
        ssh_module._released(workspace, owner)


def read_exos_configuration(host, port, credential, host_key_line, filename, *, legacy_ssh=None):
    """Download one named EXOS XML configuration into an anonymous file."""
    if not isinstance(filename, str) or not EXOS_CONFIG_FILE.fullmatch(filename):
        raise SftpError("invalid Switch Engine backup filename")
    target = (host, port, credential, host_key_line, legacy_ssh)
    listing = _exos_batch(*target, f"ls -ln {filename}\n")
    if listing.returncode:
        raise SftpError("Switch Engine did not list the requested configuration")
    rows = _listing(listing.stdout)
    entry = _listed(rows[0]) if len(rows) == 1 else None
    if entry is None or entry[0] != KIND_FILE or entry[4] != filename:
        raise SftpError("Switch Engine configuration listing is unverified")
    expected = entry[2]
    if not 0 < expected <= EXOS_CONFIG_MAX_BYTES:
        raise SftpError("Switch Engine configuration size is out of bounds")
    fd = os.memfd_create("netops-exos-backup", os.MFD_CLOEXEC)
    try:
        os.fchmod(fd, 0o600)
        # The second connection needs its own one-attempt askpass workspace.
        result = _exos_batch(*target, f"get {filename} /proc/self/fd/{fd}\n", descriptor=fd)
        if result.returncode or os.fstat(fd).st_size != expected:
            raise SftpError("Switch Engine configuration transfer failed or was incomplete")
        with os.fdopen(os.dup(fd), "rb") as source:
            data = source.read(expected + 1)
        if len(data) != expected:
            raise SftpError("Switch Engine configuration transfer size changed")
        return data
    finally:
        os.close(fd)


def _exos_policy_file(name):
    if not isinstance(name, str) or not EXOS_POLICY_NAME.fullmatch(name):
        raise SftpError("invalid Switch Engine policy name")
    return name + ".pol"


def read_exos_policy(host, port, credential, host_key_line, legacy_ssh, name):
    filename = _exos_policy_file(name)
    target = (host, port, credential, host_key_line, legacy_ssh)
    listing = _exos_batch(*target, f"ls -ln {filename}\n")
    rows = _listing(listing.stdout)
    if listing.returncode:
        if not rows and _reported(listing, host) == [f'Can\'t ls: "/config/{filename}" not found']:
            return None
        raise SftpError("Switch Engine policy listing failed")
    entry = _listed(rows[0]) if len(rows) == 1 else None
    if entry is None or entry[0] != KIND_FILE or entry[4] != filename or entry[2] > EXOS_POLICY_MAX_BYTES:
        raise SftpError("Switch Engine policy listing is unverified")
    with _policy_buffer() as buffer:
        fd = buffer.fileno()
        os.fchmod(fd, 0o600)
        result = _exos_batch(*target, f"get {filename} /proc/self/fd/{fd}\n", descriptor=fd)
        if result.returncode or os.fstat(fd).st_size != entry[2]:
            raise SftpError("Switch Engine policy transfer failed or was incomplete")
        buffer.seek(0)
        return buffer.read(EXOS_POLICY_MAX_BYTES + 1)


def _policy_buffer():
    return os.fdopen(os.memfd_create("netops-exos-policy", os.MFD_CLOEXEC), "w+b")


def put_exos_policy(host, port, credential, host_key_line, legacy_ssh, name, data):
    filename = _exos_policy_file(name)
    if not isinstance(data, bytes) or not 0 < len(data) <= EXOS_POLICY_MAX_BYTES:
        raise SftpError("invalid Switch Engine policy size")
    with _policy_buffer() as buffer:
        fd = buffer.fileno()
        os.fchmod(fd, 0o600)
        buffer.write(data)
        buffer.flush()
        result = _exos_batch(host, port, credential, host_key_line, legacy_ssh,
                             f"put /proc/self/fd/{fd} {filename}\n", descriptor=fd)
    if result.returncode:
        raise SftpError("Switch Engine policy upload failed")


def rename_exos_policy(host, port, credential, host_key_line, legacy_ssh, source, destination):
    src, dst = _exos_policy_file(source), _exos_policy_file(destination)
    result = _exos_batch(host, port, credential, host_key_line, legacy_ssh, f"rename {src} {dst}\n")
    if result.returncode:
        raise SftpError("Switch Engine policy replacement failed")


def remove_exos_policy(host, port, credential, host_key_line, legacy_ssh, name):
    filename = _exos_policy_file(name)
    result = _exos_batch(host, port, credential, host_key_line, legacy_ssh, f"rm {filename}\n")
    if result.returncode:
        raise SftpError("Switch Engine policy removal failed")


def stat(
    host,
    port,
    login,
    credential,
    host_key_line,
    remote_path,
    *,
    legacy_ssh=None,
    timeout_seconds=DEFAULT_TIMEOUT_SECONDS,
    capture_max_bytes=ssh_module.CAPTURE_MAX_BYTES,
    run=None,
    now=None,
    roots=None,
) -> Entry:
    name = ssh_module._checked_host(host)
    number = ssh_module._checked_port(port)
    path = _checked_remote_path(remote_path)
    confined = None if roots is None else _checked_roots(roots, path)
    kind = ssh_module._checked_credential(credential)
    user = ssh_module._checked_login(
        login if login is not None else getattr(credential, "login", None)
    )
    profile = legacy_module.checked(legacy_ssh)
    seconds = ssh_module._checked_timeout(timeout_seconds)
    budget = ssh_module._checked_capture(capture_max_bytes)
    clock = ssh_module._clock(now)
    runner = run if run is not None else ssh_module._capped_runner(budget)
    if not callable(runner):
        raise SftpError("run must be callable, got %s" % type(run).__name__)
    ssh_module._abandoned_removed()
    workspace = tempfile.mkdtemp(prefix=WORKSPACE_PREFIX)
    owner = None
    try:
        os.chmod(workspace, 0o700)
        owner = ssh_module._claimed(workspace)
        known_hosts = hostkey.known_hosts_file(workspace, host_key_line)
        identity, environment = ssh_module._prepared(workspace, kind, credential)
        call = argv(name, number, user, known_hosts, identity=identity, legacy=profile)
        batch = (
            (_resolution_batch(confined, path) if confined else "") + LIST_COMMAND % path
        ).encode("utf-8")
        started_at = ssh_module._moment(clock)
        try:
            result = runner(
                call,
                input=batch,
                capture_output=True,
                timeout=seconds,
                env=environment,
                check=False,
            )
        except subprocess.TimeoutExpired:
            raise SftpError(
                "sftp to %s did not finish within %.1f seconds" % (name, seconds)
            ) from None
        except ssh_module.SshError:
            raise
        except Exception as error:
            raise SftpError(
                "cannot run sftp to %s (%s)" % (name, type(error).__name__)
            ) from None
        finished_at = ssh_module._moment(clock)
        if finished_at < started_at:
            finished_at = started_at
        data = getattr(result, "stdout", None)
        if not isinstance(data, (bytes, bytearray)):
            raise SftpError(
                "the sftp runner must answer with bytes on stdout, got %s" % type(data).__name__
            )
        said = ssh_module._said(result)
        code = getattr(result, "returncode", None)
        if isinstance(code, bool) or not isinstance(code, int) or code != 0:
            # The ssh client's closing message names the reason; a device banner printed before it never does.
            final = _final(result)
            verdict = final or said
            detail = "; %s" % ssh_module.reason(verdict) if verdict else ""
            remedy = ""
            if profile is None and ssh_module.NEGOTIATION_MARKER in verdict:
                remedy = ssh_module.LEGACY_REMEDY % (
                    name, ", ".join(legacy_module.PROFILES),
                )
            raise SftpError(
                "sftp to %s failed with exit code %s%s%s" % (name, code, detail, remedy),
                code if isinstance(code, int) and not isinstance(code, bool) else None,
                said,
                final,
            )
        lines = _listing(bytes(data))
        reported = _reported(result, name)
        if confined:
            lines = _resolved_inside(name, confined, bytes(data), reported)
            reported = [line for line in reported if _not_directory(line) is None]
        if not lines:
            if reported:
                raise SftpError(
                    "sftp on %s could not list the path; %s" % (name, ssh_module.reason("\n".join(reported))),
                    code,
                    said,
                )
            return Entry(
                kind=KIND_DIRECTORY,
                mode=None,
                size=None,
                modified_ls=None,
                name=None,
                entry_count=0,
                said=said,
                started_at=started_at,
                finished_at=finished_at,
            )
        if len(lines) == 1:
            listed = _listed(lines[0])
            if listed is None:
                raise SftpError(
                    "sftp on %s answered a listing line this parser does not know" % name,
                    code,
                    said,
                )
            if listed[4] == path:
                return Entry(
                    kind=listed[0],
                    mode=listed[1],
                    size=listed[2],
                    modified_ls=listed[3],
                    name=listed[4],
                    entry_count=None,
                    said=said,
                    started_at=started_at,
                    finished_at=finished_at,
                )
        return Entry(
            kind=KIND_DIRECTORY,
            mode=None,
            size=None,
            modified_ls=None,
            name=None,
            entry_count=len(lines),
            said=said,
            started_at=started_at,
            finished_at=finished_at,
        )
    finally:
        ssh_module._released(workspace, owner)


FABRIC_ENGINE_CONFIG_PATH = re.compile(r"/intflash/[A-Za-z0-9][A-Za-z0-9_.-]{0,80}\.cfg")


def read_fabric_engine_configuration(host, port, credential, host_key_line, path, *, legacy_ssh=None):
    """Read one regular Fabric Engine configuration from intflash over pinned SFTP.

    OpenSSH writes the native bytes to an anonymous file. Verify the advertised
    size and compare the listing again on the same connection as the transfer.
    OpenSSH does not expose an atomic no-follow open, so the operator must
    exclude concurrent writers when this is used for a restore.
    """
    if not isinstance(path, str) or not FABRIC_ENGINE_CONFIG_PATH.fullmatch(path):
        raise SftpError("invalid Fabric Engine configuration path")
    target = (host, port, credential, host_key_line, legacy_ssh)
    try:
        list_command = f"ls -ln {path}\n"
        listing = _exos_batch(*target, list_command)
        rows = _listing(listing.stdout)
        entry = _listed(rows[0]) if not listing.returncode and len(rows) == 1 else None
        if entry is None or entry[0] != KIND_FILE or entry[4] != path:
            raise SftpError("Fabric Engine did not list the requested regular configuration file")
        size = entry[2]
        if not 0 < size <= ssh_module.CAPTURE_MAX_BYTES:
            raise SftpError("Fabric Engine configuration size is out of bounds")
        with os.fdopen(os.memfd_create("netops-fabric-engine-backup", os.MFD_CLOEXEC), "w+b") as output:
            fd = output.fileno()
            os.fchmod(fd, 0o600)
            result = _exos_batch(*target, f"get {path} /proc/self/fd/{fd}\n" + list_command, descriptor=fd)
            if result.returncode or os.fstat(fd).st_size != size:
                raise SftpError("Fabric Engine configuration transfer was incomplete")
            if _listing(result.stdout) != rows:
                raise SftpError("Fabric Engine configuration listing changed during transfer")
            data = output.read(size + 1)
            if len(data) != size:
                raise SftpError("Fabric Engine configuration size changed during transfer")
            return data
    except OSError:
        raise SftpError("Fabric Engine configuration transfer is unavailable") from None
