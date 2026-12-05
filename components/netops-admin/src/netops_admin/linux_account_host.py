#!/usr/bin/python3 -I
"""Root-owned host helper for Linux Admin account changes (Ubuntu, standard library only).

Only `verify` belongs in the check account's sudo rule: it answers whether the account (and key block) state has a
given digest, nothing else (no home contents, password field or digest of other authorized_keys lines). Public key
bytes and shadow entries stay on the host.
"""

import base64
import contextlib
import hashlib
import json
import os
import re
import stat
import subprocess
import sys
import uuid
from pathlib import Path

NAME = re.compile(r"[a-z_][a-z0-9_-]{0,31}")
KEY_ID = re.compile(r"[a-z][a-z0-9_-]{0,31}")
SHELL = re.compile(r"/(?:usr/)?(?:s?bin)/[a-zA-Z0-9_-]+")
PROTECTED = ("root", "netops-admin", "netops-check", "netops-auditor", "netops-audit", "auditor")
STATE = Path("/var/lib/netops-admin")
HOME = Path("/home")
KEYS = Path("/etc/netops-admin/keys")
ETC = Path("/etc")
MAX_FILE = 1024 * 1024


def require(condition):
    if not condition:
        raise ValueError("unsafe or unexpected account state")


def encoded(data):
    return json.dumps(data, sort_keys=True, separators=(",", ":")).encode("ascii")


def digest(data):
    return hashlib.sha256(data).hexdigest()


def run(*args, allow=(0,)):
    result = subprocess.run(args, text=True, capture_output=True, check=False)
    require(result.returncode in allow)
    return result.stdout.strip()


def row(text, name, size):
    rows = [line.split(":") for line in text.splitlines() if line.split(":", 1)[0] == name]
    require(len(rows) == 1 and len(rows[0]) == size)
    return rows[0]


def account(name):
    passwd = run("/usr/bin/getent", "passwd", name, allow=(0, 2))
    if not passwd:
        return None
    login, _, uid, gid, gecos, home, shell = row(passwd, name, 7)
    require(login == name and uid.isdecimal() and gid.isdecimal())
    local = row((ETC / "passwd").read_text(), name, 7)
    require(1000 <= int(uid) < 65534 and ":".join(local) == passwd and name not in PROTECTED)
    shadow = row((ETC / "shadow").read_text(), name, 9)
    expires = shadow[7]
    require(expires == "" or expires.isdecimal())
    return {"uid": int(uid), "gid": int(gid), "shell": shell, "home": home, "gecos": gecos,
            "expiry": int(expires) if expires else -1, "passwordless": shadow[1] == "!",
            "groups": sorted(int(group) for group in run("/usr/bin/id", "-G", name).split())}


def options(name):
    group = row(run("/usr/bin/getent", "group", "users"), "users", 4)
    used = {int(line.split(":")[2]) for line in run("/usr/bin/getent", "passwd").splitlines()}
    uid = next((value for value in range(1000, 60000) if value not in used), None)
    require(uid is not None and group[2].isdecimal())
    return {"uid": uid, "gid": int(group[2]), "home_exists": os.path.lexists(HOME / name)}


@contextlib.contextmanager
def directory(path, uid, *, parent=None, missing=False):
    try:
        fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=parent)
    except FileNotFoundError:
        if not missing:
            raise
        yield None
        return
    try:
        info = os.fstat(fd)
        require(info.st_uid == uid and not info.st_mode & 0o022)
        yield fd
    finally:
        os.close(fd)


def read_file(name, parent, uid):
    try:
        fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=parent)
    except FileNotFoundError:
        return b"", None
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(stream.fileno())
        require(stat.S_ISREG(info.st_mode) and info.st_uid == uid and info.st_nlink == 1 and not info.st_mode & 0o022)
        data = stream.read(MAX_FILE + 1)
    require(len(data) <= MAX_FILE)
    return data, info


def fingerprint(line):
    parts = line.split()
    require(len(parts) == 2 and parts[0] == b"ssh-ed25519")
    blob = base64.b64decode(parts[1], validate=True)
    require(len(blob) == 51 and blob[:19] == b"\x00\x00\x00\x0bssh-ed25519\x00\x00\x00\x20")
    return "SHA256:" + base64.b64encode(hashlib.sha256(blob).digest()).decode("ascii").rstrip("=")


def source(key):
    with directory(KEYS.parent, 0, missing=True) as config:
        if config is None:
            return b""
        with directory(KEYS.name, 0, parent=config, missing=True) as keys:
            if keys is None:
                return b""
            data, _ = read_file(key + ".pub", keys, 0)
    if not data:
        return b""
    lines = data.splitlines()
    require(len(lines) == 1 and len(lines[0].split()) >= 2)
    line = b" ".join(lines[0].split()[:2])
    fingerprint(line)
    return line


def split_block(data, key):
    tag = ("# netops-" + key).encode("ascii")
    begin, end = tag + b" begin\n", tag + b" end\n"
    lines = data.splitlines(keepends=True)
    marked = [i for i, line in enumerate(lines) if line.rstrip(b"\r\n") in (begin[:-1], end[:-1])]
    if not marked:
        return data, b"", b""
    require(len(marked) == 2)
    first, last = marked
    require(last == first + 2 and lines[first] == begin and lines[last] == end and lines[first + 1].endswith(b"\n"))
    fingerprint(lines[first + 1])
    return b"".join(lines[:first]), lines[first + 1][:-1], b"".join(lines[last + 1:])


def assemble(head, line, tail, key):
    if not line:
        return head + tail
    require(not head or head.endswith(b"\n"))
    tag = ("# netops-" + key).encode("ascii")
    return head + tag + b" begin\n" + line + b"\n" + tag + b" end\n" + tail


def read_keys(name, key, found, *, files=False):
    """The block of the key in authorized_keys; with files also which of .ssh and authorized_keys exist ("none",
    "dir" or "file"), so the undo of a key creation removes what the creation made."""
    require(found["home"] == str(HOME / name))
    present = "none"
    with directory(HOME, 0) as homes, directory(name, found["uid"], parent=homes) as home:
        with directory(".ssh", found["uid"], parent=home, missing=True) as ssh:
            data, info = (b"", None) if ssh is None else read_file("authorized_keys", ssh, found["uid"])
            if ssh is not None:
                present = "dir" if info is None else "file"
    block = split_block(data, key)
    return (*block, present) if files else block


def inspect(name, key, *, candidate=True):
    found = account(name)
    if key != "-":
        require(found is not None)
        head, line, tail, present = read_keys(name, key, found, files=True)
        return {"state": {"account": found, "key": fingerprint(line) if line else None,
                          "other": digest(head + tail), "files": present}, "candidate": fingerprint(value) if candidate and (value := source(key)) else None,
                "appendable": bool(line or not head or head.endswith(b"\n"))}
    if found is None:
        return {"state": {"account": None}, "create": options(name)}
    has_data = True
    if found["home"] == str(HOME / name):
        with directory(HOME, 0) as homes, directory(name, found["uid"], parent=homes, missing=True) as home:
            has_data = home is not None and bool(os.listdir(home))
    return {"state": {"account": found}, "has_data": has_data}


def write_keys(name, key, found, expected, line, files="file"):
    """Write or remove the block; without the block, files "dir" or "none" also removes the then empty
    authorized_keys (and .ssh for "none") that the creation of the key made."""
    uid, gid = found["uid"], found["gid"]
    require(found["home"] == str(HOME / name))
    with directory(HOME, 0) as homes, directory(name, uid, parent=homes) as home:
        if line:
            try:
                os.mkdir(".ssh", 0o700, dir_fd=home)
            except FileExistsError:
                pass
            else:
                os.chown(".ssh", uid, gid, dir_fd=home, follow_symlinks=False)
        with directory(".ssh", uid, parent=home, missing=True) as ssh:
            if ssh is None:
                require(not line and expected is None)
                return
            data, info = read_file("authorized_keys", ssh, uid)
            head, prior, tail = split_block(data, key)
            require((fingerprint(prior) if prior else None) == expected)
            updated = assemble(head, line, tail, key)
            if not line and files in ("none", "dir"):
                # only what the creation made: an authorized_keys that holds nothing else, and an empty .ssh
                require(not updated)
                with contextlib.suppress(FileNotFoundError):
                    os.unlink("authorized_keys", dir_fd=ssh)
                if files == "none":
                    os.rmdir(".ssh", dir_fd=home)
                return
            if updated == data:
                return
            temp = ".netops-" + uuid.uuid4().hex
            fd = os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=ssh)
            try:
                with os.fdopen(fd, "wb") as stream:
                    os.fchown(stream.fileno(), uid, gid if info is None else info.st_gid)
                    if info is not None:
                        os.fchmod(stream.fileno(), stat.S_IMODE(info.st_mode) & 0o777)
                    stream.write(updated)
                    stream.flush()
                    os.fsync(stream.fileno())
                require(read_file("authorized_keys", ssh, uid)[0] == data)
                os.replace(temp, "authorized_keys", src_dir_fd=ssh, dst_dir_fd=ssh)
            finally:
                with contextlib.suppress(FileNotFoundError):
                    os.unlink(temp, dir_fd=ssh)


def create(name, desired, guard):
    require(1000 <= desired["uid"] < 60000 and desired["home"] == str(HOME / name)
            and desired["gecos"] == "NetOps Admin" and SHELL.fullmatch(desired["shell"]) and desired["passwordless"]
            and desired["groups"] == [desired["gid"]] and not os.path.lexists(HOME / name))
    require("CREATE_MAIL_SPOOL=no" in run("/usr/sbin/useradd", "-D").splitlines())
    skeleton = guard / "empty"
    skeleton.mkdir(mode=0o700, exist_ok=True)
    run("/usr/sbin/useradd", "-m", "-k", str(skeleton), "-N", "-g", str(desired["gid"]),
        "-u", str(desired["uid"]), "-d", desired["home"], "-c", desired["gecos"], "-s", desired["shell"],
        "-e", expiry(desired["expiry"]), "-K", "HOME_MODE=0700", "--", name)


def expiry(days):
    return "" if days == -1 else str(days)


def update(name, current, desired):
    args = []
    if current["shell"] != desired["shell"]:
        require(SHELL.fullmatch(desired["shell"]))
        args.extend(("-s", desired["shell"]))
    if current["expiry"] != desired["expiry"]:
        args.extend(("-e", expiry(desired["expiry"])))
    if args:
        run("/usr/sbin/usermod", *args, "--", name)


def delete(name, current):
    require(current["gecos"] == "NetOps Admin" and current["passwordless"] and current["groups"] == [current["gid"]]
            and current["home"] == str(HOME / name))
    # The kernel refuses removal if any data appeared. userdel never receives -r.
    with directory(HOME, 0) as homes, directory(name, current["uid"], parent=homes, missing=True) as home:
        if home is not None:
            os.rmdir(name, dir_fd=homes)
    run("/usr/sbin/userdel", "--", name)


def transition(name, state, desired, guard):
    before, after = state["account"], desired["account"]
    if before is None:
        require(after is not None)
        create(name, after, guard)
    elif after is None:
        delete(name, before)
    else:
        require(all(before[field] == after[field] for field in before if field not in ("shell", "expiry")))
        update(name, before, after)


def snapshot(guard, spec):
    name, key = spec["name"], spec["key"]
    current = inspect(name, key, candidate=False)["state"]
    require(digest(encoded(current)) == spec["before"])
    (guard / "backup").write_bytes(encoded(current))
    (guard / "account").write_bytes(encoded(spec))
    if key != "-":
        _, line, _ = read_keys(name, key, current["account"])
        require((fingerprint(line) if line else None) == current["key"])
        (guard / "key").write_bytes(line)


def change(guard, revert):
    spec = json.loads((guard / "account").read_bytes())
    before = json.loads((guard / "backup").read_bytes())
    require(digest(encoded(before)) == spec["before"])
    after, name, key = spec["after"], spec["name"], spec["key"]
    started = guard / "mutation-started"
    if revert and not started.exists():
        return
    value = inspect(name, key, candidate=False)
    now = value["state"]
    expected, desired = (after, before) if revert else (before, after)
    if revert and now == desired:
        # userdel may have failed after rmdir (for example a logged-in user). Recreate the empty home.
        if revert and key == "-" and after["account"] is None and before["account"] is not None:
            found = before["account"]
            with directory(HOME, 0) as homes:
                try:
                    os.mkdir(name, 0o700, dir_fd=homes)
                except FileExistsError:
                    pass
                else:
                    os.chown(name, found["uid"], found["gid"], dir_fd=homes, follow_symlinks=False)
        return
    if key != "-":
        require(now["account"] == expected["account"] and now["key"] == expected["key"]
                and (revert or now["other"] == expected["other"]))
        line = ((guard / "key").read_bytes() if revert else source(key)) if desired["key"] else b""
        require((fingerprint(line) if line else None) == desired["key"])
        if not revert:
            started.touch()
        write_keys(name, key, now["account"], expected["key"], line, desired.get("files", "file"))
    else:
        require(now == expected)
        if not revert:
            started.touch()
        if revert and after["account"] is not None and before["account"] is None and value["has_data"]:
            current = now["account"]
            update(name, current, dict(current, expiry=1))
        else:
            transition(name, now, desired, guard)


def main(args):
    action = args[0]
    if action == "inspect":
        name, key = args[1:]
        require(NAME.fullmatch(name) and name not in PROTECTED and (key == "-" or KEY_ID.fullmatch(key)))
        print(encoded(inspect(name, key)).decode("ascii"))
    elif action == "verify":
        # the check account's read: one answer for the state digest the caller expects
        name, key, expected = args[1:]
        require(NAME.fullmatch(name) and name not in PROTECTED and (key == "-" or KEY_ID.fullmatch(key))
                and re.fullmatch(r"[0-9a-f]{64}", expected))
        state = inspect(name, key, candidate=False)["state"]
        print("match" if digest(encoded(state)) == expected else "differs")
    elif action == "shell":
        shell, = args[1:]
        require(SHELL.fullmatch(shell) and os.access(shell, os.X_OK) and (
            shell in ("/usr/sbin/nologin", "/sbin/nologin") or shell in (ETC / "shells").read_text().splitlines()))
    else:
        require(action in ("snapshot", "apply", "restore") and re.fullmatch(r"[0-9a-f]{32}", args[1]))
        guard = STATE / args[1]
        if action == "snapshot":
            snapshot(guard, json.loads(args[2]))
        else:
            change(guard, action == "restore")


if __name__ == "__main__":
    try:
        main(sys.argv[1:])
    except (OSError, ValueError, KeyError, TypeError, IndexError):
        # In particular, never attach file contents or child stderr to a remote error.
        sys.exit(1)
