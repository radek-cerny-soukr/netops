import os
from pathlib import Path
import stat
import secrets
import tempfile
from .diagnostics import operation_error

STATE = Path(os.environ.get("NETOPS_STATE_DIR", "/var/lib/netops"))
RUNTIME = Path(os.environ.get("NETOPS_RUNTIME_DIR", "/run/netops"))
UIDS = {"gateway": 51000, "helper": 51001, "auditor": 51002, "admin": 51003}
TARGET_LOCK_GID = 51004
TARGET_LOCK_ROLES = frozenset({"helper", "admin"})
TARGET_LOCK_DIR = RUNTIME / "target-locks"
MAX_MESSAGE = 4 * 1024 * 1024
PENDING_UPGRADE = "upgrade-pending.json"

def _at(dir_fd, *names):
    """Keyword arguments of a descriptor-relative call; none for plain paths,
    so the path-based calls stay exactly as before the descriptor variant."""
    if dir_fd is None:
        return {}
    return {name: dir_fd for name in names or ("dir_fd",)}

def check_regular(fd, owner=None, *, reader_group=None):
    info = os.fstat(fd)
    if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
        raise operation_error("file-regular")
    if owner is not None and info.st_uid != owner:
        raise operation_error("file-owner")
    if reader_group is None and info.st_mode & 0o077:
        raise operation_error("file-mode")
    if reader_group is not None and (info.st_gid != reader_group or stat.S_IMODE(info.st_mode) != 0o440):
        raise operation_error("file-mode")
    return info

def read_private(path, maximum=MAX_MESSAGE, owner=None, *, dir_fd=None, reader_group=None):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK, **_at(dir_fd))
    try:
        before = check_regular(fd, owner, reader_group=reader_group)
        if not before.st_mode & stat.S_IRUSR:
            raise operation_error("file-mode")
        if before.st_size > maximum:
            raise operation_error("file-size")
        chunks = []
        remaining = maximum + 1
        while remaining:
            part = os.read(fd, min(remaining, 65536))
            if not part:
                break
            chunks.append(part)
            remaining -= len(part)
        after = check_regular(fd, owner, reader_group=reader_group)
        if (before.st_size, before.st_mtime_ns, before.st_ctime_ns) != (after.st_size, after.st_mtime_ns, after.st_ctime_ns):
            raise operation_error("file-changed")
        data = b"".join(chunks)
        if len(data) > maximum or len(data) != after.st_size:
            raise operation_error("file-length")
        return data
    finally:
        os.close(fd)

def sync_directory(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)

def write_private(path, data, owner=None, replace=False, *, dir_fd=None, reader_group=None,
                  staging_directory=None):
    path = Path(path)
    if dir_fd is None:
        descriptor, temporary = tempfile.mkstemp(prefix=".netops-", dir=staging_directory or path.parent)
    else:
        if staging_directory is not None or path.name != str(path):
            raise ValueError("expected a file name in the open directory")
        temporary = ".netops-" + secrets.token_hex(16)
        descriptor = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC,
                             0o600, dir_fd=dir_fd)
    try:
        os.fchmod(descriptor, 0o600)
        if reader_group is not None:
            os.fchown(descriptor, owner, reader_group)
            os.fchmod(descriptor, 0o440)
        elif owner is not None:
            os.fchown(descriptor, owner, owner)
        view = memoryview(data)
        while view:
            written = os.write(descriptor, view)
            if written <= 0:
                raise OSError("No progress writing private file")
            view = view[written:]
        os.fsync(descriptor)
        if replace:
            try:
                old = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, **_at(dir_fd))
            except FileNotFoundError:
                pass
            else:
                try:
                    check_regular(old, owner, reader_group=reader_group)
                finally:
                    os.close(old)
            os.replace(temporary, path, **_at(dir_fd, "src_dir_fd", "dst_dir_fd"))
        else:
            os.link(temporary, path, follow_symlinks=False, **_at(dir_fd, "src_dir_fd", "dst_dir_fd"))
        if dir_fd is None:
            sync_directory(path.parent)
        else:
            os.fsync(dir_fd)
    finally:
        os.close(descriptor)
        try:
            os.unlink(temporary, **_at(dir_fd))
        except FileNotFoundError:
            pass
        if dir_fd is None:
            sync_directory(path.parent)
            if staging_directory is not None:
                sync_directory(staging_directory)
        else:
            os.fsync(dir_fd)
