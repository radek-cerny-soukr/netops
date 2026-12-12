import ctypes
import os
from pathlib import Path
import secrets
import signal
import stat
import subprocess
import sys
from .files import PENDING_UPGRADE, RUNTIME, STATE, TARGET_LOCK_GID, TARGET_LOCK_ROLES, UIDS
from netops_core.pseudonym import ROOT_BYTES as PSEUDONYM_ROOT_BYTES, ROOT_FILE as PSEUDONYM_ROOT_FILE
from .auditor_delegation import CONFIG_NAME as AUDITOR_GRANTS, migrate as migrate_auditor_grants
from .launcher import stop_requested

LIBC = ctypes.CDLL(None, use_errno=True)

def demote(uid, target_lock=False):
    for capability in range(41):
        if LIBC.prctl(24, capability, 0, 0, 0) != 0:
            error = ctypes.get_errno()
            if error != 22:
                raise OSError(error, "Cannot discard bounding capabilities")
    os.setgroups([TARGET_LOCK_GID] if target_lock else [])
    os.setgid(uid)
    os.setuid(uid)
    if LIBC.prctl(38, 1, 0, 0, 0) != 0:
        raise OSError("Cannot set no-new-privileges")
    if LIBC.prctl(4, 0, 0, 0, 0) != 0:
        raise OSError("Cannot disable process dumps")

def role_environment(role):
    directory = STATE / role
    os.environ["HOME"] = str(directory)
    if role == "auditor" and not os.environ.get("NETOPS_AUDITOR_SUPPRESSIONS", "").strip():
        from netops_auditor.suppressions import imported_path
        path = imported_path(directory)
        if path:
            os.environ["NETOPS_AUDITOR_SUPPRESSIONS"] = str(path)
    if role == "helper":
        os.environ["NETOPS_HELPER_AUDIT_PATH"] = str(directory / "operations.jsonl")
    return directory

def demote_gateway():
    if os.geteuid() == 0:
        demote(UIDS["gateway"])
        role_environment("gateway")

def adopt_capture_lock(path):
    """Keep the inode of a root-created lock from an earlier container release."""
    directory = STATE / "gateway"
    if path is None or os.geteuid() != 0 or Path(path).parent != directory:
        return
    gateway = UIDS["gateway"]
    try:
        parent = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            owner = os.fstat(parent)
            if owner.st_uid != gateway or stat.S_IMODE(owner.st_mode) != 0o700:
                return
            descriptor = os.open(Path(path).name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=parent)
            try:
                info = os.fstat(descriptor)
                if (stat.S_ISREG(info.st_mode) and stat.S_IMODE(info.st_mode) == 0o600
                        and info.st_uid == info.st_gid == 0 and info.st_nlink == 1 and info.st_size == 0):
                    os.fchown(descriptor, gateway, gateway)
            finally:
                os.close(descriptor)
        finally:
            os.close(parent)
    except (OSError, ValueError):
        # The demoted capture command reports an unavailable lock as usual.
        return

def python_command():
    # Keep source-tree entry points usable. The image's launcher is isolated.
    return [sys.executable, "-IBu"] if sys.flags.isolated else [sys.executable]

def directory(path, uid, mode):
    try:
        path.mkdir(mode=mode)
        os.chown(path, uid, uid)
        os.chmod(path, mode)
    except FileExistsError:
        info = path.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != uid or stat.S_IMODE(info.st_mode) != mode:
            raise ValueError("Unsafe state directory ownership or permissions")

def target_lock_directory(path):
    mode = 0o3770
    try:
        path.mkdir(mode=mode)
        os.chown(path, 0, TARGET_LOCK_GID)
        groups = os.getgroups()
        try:
            # Preserve setgid without granting the bootstrap CAP_FSETID.
            os.setgroups([*groups, TARGET_LOCK_GID])
            os.chmod(path, mode)
        finally:
            os.setgroups(groups)
    except FileExistsError:
        info = path.lstat()
        if (
            not stat.S_ISDIR(info.st_mode)
            or info.st_uid != 0
            or info.st_gid != TARGET_LOCK_GID
            or stat.S_IMODE(info.st_mode) != mode
        ):
            raise ValueError("Unsafe shared target lock directory")

def prepare():
    if os.geteuid() != 0:
        raise ValueError("Initialization and the short start bootstrap require the declared container user and capabilities")
    state_info = STATE.lstat()
    if not stat.S_ISDIR(state_info.st_mode):
        raise ValueError("State must be a real directory")
    if any(item.name not in UIDS and item.name != AUDITOR_GRANTS for item in STATE.iterdir()):
        raise ValueError("State contains data outside the NetOps 1.x layout; 0.x volumes are not migrated or modified")
    for top in (STATE, RUNTIME):
        info = top.lstat()
        if not stat.S_ISDIR(info.st_mode):
            raise ValueError("State and runtime must be real directories")
        os.chown(top, 0, 0)
        os.chmod(top, 0o711)
    for role, uid in UIDS.items():
        directory(STATE / role, uid, 0o700)
        directory(RUNTIME / role, uid, 0o755)
    target_lock_directory(RUNTIME / "target-locks")

def pseudonym_root():
    """Give a state of a release without it the Helper pseudonym root before any role starts.

    The bootstrap writes it as the private file of the Helper (0600, owner helper), as ``init`` does. An
    existing root is kept; when the write fails, the Helper creates the root on first use or uses a key
    of its process (it reports that).
    """
    from .files import write_private
    path = STATE / "helper" / PSEUDONYM_ROOT_FILE
    if os.path.lexists(path):
        return
    try:
        write_private(path, secrets.token_bytes(PSEUDONYM_ROOT_BYTES), UIDS["helper"])
    except OSError:
        pass

def serve():
    from .files import read_private, write_private
    import json
    from .state import __version__, admin_devices, auditor_settings, read_state_settings
    if stop_requested():
        return
    read_state_settings(STATE, allow_previous=True)
    prepare()
    import fcntl
    from .files import check_regular
    descriptor = os.open(STATE / "gateway" / "instance.lock", os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
    check_regular(descriptor)
    if os.fstat(descriptor).st_uid == 0:
        os.fchown(descriptor, UIDS["gateway"], UIDS["gateway"])
    check_regular(descriptor, UIDS["gateway"])
    try:
        fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        raise ValueError("An existing instance is using this state; stop it before starting or upgrading") from None
    settings = read_state_settings(STATE, allow_previous=True)
    upgraded_from = None
    upgrade_resumed = False
    pending_path = STATE / "gateway" / PENDING_UPGRADE
    if settings["product_version"] != __version__:
        from .init import check_start
        from .certificates import renewal_inputs
        check_start(settings, STATE)
        renewal_inputs(settings["server_name"])
        auditor_settings(STATE / "auditor", read_private)
        if settings["admin_enabled"]:
            admin_devices(STATE / "admin", read_private)
        upgraded_from = settings["product_version"]
        write_private(pending_path, json.dumps({"from": upgraded_from, "to": __version__}).encode(), UIDS["gateway"], replace=True)
        settings = dict(settings, product_version=__version__)
        write_private(STATE / "gateway" / "config.json", json.dumps(settings).encode(), UIDS["gateway"], replace=True)
    else:
        try:
            pending = json.loads(read_private(pending_path, 4096, UIDS["gateway"]))
        except FileNotFoundError:
            pending = None
        if pending is not None:
            if not isinstance(pending, dict) or pending.get("to") != __version__ or not isinstance(pending.get("from"), str):
                raise ValueError("Pending upgrade record does not match the state; inspect private state and audit before retrying")
            upgraded_from = pending["from"]
            upgrade_resumed = True
            sys.stderr.write("netops: the converting first start from " + upgraded_from + " stopped before its audit record; this start records the upgrade\n")
    from .state_key import migrate
    converted = migrate(STATE)
    if converted:
        sys.stderr.write("netops: encrypted the private state files of the previous release with the state key: " + ", ".join(converted) + "\n")
    migrate_auditor_grants(STATE)
    pseudonym_root()
    roles = ["helper", "auditor"] + (["admin"] if settings["admin_enabled"] else [])
    from .state_key import provide
    for role in [*roles, "gateway"]:
        provide(UIDS[role])
    children = []
    try:
        for role in roles:
            if stop_requested():
                return
            socket_path = RUNTIME / role / "worker.sock"
            if socket_path.exists():
                info = socket_path.lstat()
                if not stat.S_ISSOCK(info.st_mode) or info.st_uid != UIDS[role]:
                    raise ValueError("Unsafe stale worker socket")
                socket_path.unlink()
            child = subprocess.Popen([*python_command(), "-m", "netops", "worker", role], preexec_fn=lambda uid=UIDS[role], shared_lock=role in TARGET_LOCK_ROLES: demote(uid, shared_lock), stdin=subprocess.DEVNULL)
            children.append(child)
        if stop_requested():
            return
        demote(UIDS["gateway"])
        role_environment("gateway")
        from .gateway import serve as gateway_serve
        if not stop_requested():
            if upgraded_from is None:
                gateway_serve(settings, roles, children)
            elif upgrade_resumed:
                gateway_serve(settings, roles, children, upgraded_from=upgraded_from, upgrade_resumed=True)
            else:
                gateway_serve(settings, roles, children, upgraded_from=upgraded_from)
    finally:
        for child in children:
            try:
                os.kill(child.pid, signal.SIGTERM)
            except (PermissionError, ProcessLookupError):
                pass
