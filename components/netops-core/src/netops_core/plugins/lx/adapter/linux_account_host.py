#!/usr/bin/python3 -I
"""Root-owned host helper for Linux Admin account changes (standard library only).

One program installed as two separate files. Only VERIFY_PROGRAM belongs in the check account's sudo rule: sudo passes
the path of its rule to the program, and under that path the program knows only `verify`, which answers whether the
account (and key block) state has a given digest, nothing else (no home contents, password field or digest of other
authorized_keys lines). No argument or environment variable changes that. Public key bytes and shadow entries stay on
the host.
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
WRITE_PROGRAM = "/usr/local/libexec/netops-linux-account"
VERIFY_PROGRAM = "/usr/local/libexec/netops-linux-verify"
STATE = Path("/var/lib/netops-admin")
HOME = Path("/home")
KEYS = Path("/etc/netops-admin/keys")
ETC = Path("/etc")
MAIL = Path("/var/spool/mail")
SELINUX = Path("/sys/fs/selinux/enforce")
MAX_FILE = 1024 * 1024


def require(condition):
    if not condition:
        raise ValueError("unsafe or unexpected account state")


def encoded(data):
    return json.dumps(data, sort_keys=True, separators=(",", ":")).encode("ascii")


def digest(data):
    return hashlib.sha256(data).hexdigest()


def run(*args, allow=(0,), silent=False):
    result = subprocess.run(args, text=True, capture_output=True, check=False)
    require(result.returncode in allow and not (silent and (result.stdout or result.stderr)))
    return result.stdout.strip()


def identity(info):
    return info.st_dev, info.st_ino


def relabel(made):
    """The SELinux labels of what this program has just made or replaced ({path: identity}): a home made by a systemd
    service gets a label that sshd does not read. restorecon takes paths, and the user may rename things in the home:
    each path must still lead to the same object."""
    if made and SELINUX.exists():
        for path, made_identity in made.items():
            require(identity(os.lstat(path)) == made_identity)
        run("/usr/sbin/restorecon", *map(str, made))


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
            "expiry": int(expires) if expires else -1, "passwordless": shadow[1] in ("!", "!!"),
            "groups": sorted(int(group) for group in run("/usr/bin/id", "-G", name).split())}


def spool_owners():
    """The UIDs that own something in the mail directory: userdel leaves the spool of its account behind."""
    owners = set()
    with contextlib.suppress(FileNotFoundError), os.scandir(MAIL) as entries:
        for entry in entries:
            with contextlib.suppress(FileNotFoundError):  # removed since the listing, as a mail program does
                owners.add(entry.stat(follow_symlinks=False).st_uid)
    return owners


def options(name):
    group = row(run("/usr/bin/getent", "group", "users"), "users", 4)
    used = {int(line.split(":")[2]) for line in run("/usr/bin/getent", "passwd").splitlines()}
    used |= spool_owners()  # a new account must not get the mail of a removed one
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


def make_directory(name, parent, uid, gid):
    """Make a directory of the user; the answer: its identity. Only the open new directory gets the owner, never what
    the name leads to: the user may exchange the entries of the home at any moment."""
    os.mkdir(name, 0o700, dir_fd=parent)
    with directory(name, 0, parent=parent) as made:
        require(not os.listdir(made))
        os.fchown(made, uid, gid)
        return identity(os.fstat(made))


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


def appendable(rest):
    """Whether a block can follow the other lines. A return puts the removed block there too, so a removal needs it."""
    return not rest or rest.endswith(b"\n")


def fits(rest, line, key):
    return len(rest) + len(assemble(b"", line, b"", key)) <= MAX_FILE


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
        staged = source(key) if candidate else b""
        return {"state": {"account": found, "key": fingerprint(line) if line else None,
                          "other": digest(head + tail), "files": present},
                "candidate": fingerprint(staged) if staged else None,
                "appendable": appendable(head + tail), "fits": fits(head + tail, staged, key)}
    if found is None:
        return {"state": {"account": None}, "create": options(name)}
    has_data = True
    if found["home"] == str(HOME / name):
        with directory(HOME, 0) as homes, directory(name, found["uid"], parent=homes, missing=True) as home:
            has_data = home is not None and bool(os.listdir(home))
    return {"state": {"account": found}, "has_data": has_data}


def write_keys(name, key, found, expected, line, files="file"):
    """Write or remove the block; without the block, files "dir" or "none" also removes the then empty
    authorized_keys (and .ssh for "none") that the creation of the key made. A file that has other lines by then stays
    with them. The answer: what was made or replaced, {path: identity}."""
    uid, gid = found["uid"], found["gid"]
    written = {}
    require(found["home"] == str(HOME / name))
    with directory(HOME, 0) as homes, directory(name, uid, parent=homes) as home:
        if line:
            with contextlib.suppress(FileExistsError):
                written[HOME / name / ".ssh"] = make_directory(".ssh", home, uid, gid)
        with directory(".ssh", uid, parent=home, missing=True) as ssh:
            if ssh is None:
                require(not line and expected is None)
                return written
            data, info = read_file("authorized_keys", ssh, uid)
            head, prior, tail = split_block(data, key)
            require((fingerprint(prior) if prior else None) == expected)
            updated = assemble(head, line, tail, key)
            if not updated and files in ("none", "dir"):
                # only what the creation made: an authorized_keys that holds nothing else, and an empty .ssh
                with contextlib.suppress(FileNotFoundError):
                    os.unlink("authorized_keys", dir_fd=ssh)
                if files == "none":
                    os.rmdir(".ssh", dir_fd=home)
                return written
            if updated == data:
                return written
            # a larger file could not be read again, neither by the verification nor by the return
            require(len(updated) <= MAX_FILE)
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
                    written[HOME / name / ".ssh/authorized_keys"] = identity(os.fstat(stream.fileno()))
                require(read_file("authorized_keys", ssh, uid)[0] == data)
                os.replace(temp, "authorized_keys", src_dir_fd=ssh, dst_dir_fd=ssh)
            finally:
                with contextlib.suppress(FileNotFoundError):
                    os.unlink(temp, dir_fd=ssh)
            return written


def makes_spool():
    values = [line.partition("=")[2] for line in run("/usr/sbin/useradd", "-D").splitlines()
              if line.startswith("CREATE_MAIL_SPOOL=")]
    require(values in (["yes"], ["no"]))
    return values == ["yes"]


def spool(name):
    try:
        return os.lstat(MAIL / name)
    except FileNotFoundError:
        return None


def remove_spool(name, uid):
    """Remove the empty mail spool that useradd has just made for the account, never anything else."""
    info = spool(name)
    if info is None:
        return
    group = row(run("/usr/bin/getent", "group", "mail"), "mail", 4)
    require(stat.S_ISREG(info.st_mode) and info.st_uid == uid and str(info.st_gid) == group[2]
            and info.st_nlink == 1 and info.st_size == 0)
    os.unlink(MAIL / name)


def create(name, desired, guard):
    require(1000 <= desired["uid"] < 60000 and desired["home"] == str(HOME / name)
            and desired["gecos"] == "NetOps Admin" and SHELL.fullmatch(desired["shell"]) and desired["passwordless"]
            and desired["groups"] == [desired["gid"]] and not os.path.lexists(HOME / name))
    # -K CREATE_MAIL_SPOOL=no is refused on Fedora, so a spool that was not there before is removed afterwards
    new_spool = makes_spool() and spool(name) is None
    if new_spool:
        # for the return after an interruption between useradd and the removal below
        (guard / "new-spool").touch()
    skeleton = guard / "empty"
    skeleton.mkdir(mode=0o700, exist_ok=True)
    run("/usr/sbin/useradd", "-m", "-k", str(skeleton), "-N", "-g", str(desired["gid"]),
        "-u", str(desired["uid"]), "-d", desired["home"], "-c", desired["gecos"], "-s", desired["shell"],
        "-e", expiry(desired["expiry"]), "-K", "HOME_MODE=0700", "--", name)
    if new_spool:
        remove_spool(name, desired["uid"])
    with directory(HOME, 0) as homes, directory(name, desired["uid"], parent=homes) as home:
        return {HOME / name: identity(os.fstat(home))}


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
    """Change the account; the answer: what was made, {path: identity}."""
    before, after = state["account"], desired["account"]
    if before is None:
        require(after is not None)
        return create(name, after, guard)
    if after is None:
        delete(name, before)
    else:
        require(all(before[field] == after[field] for field in before if field not in ("shell", "expiry")))
        update(name, before, after)
    return {}


def clean_spool(name, guard, state):
    """The return of a creation: the account of the state is gone, and so is the empty spool its useradd made. A spool
    with mail stays and is an error, so the return is not reported as complete."""
    if state["account"] is not None and (guard / "new-spool").exists():
        remove_spool(name, state["account"]["uid"])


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
            with directory(HOME, 0) as homes, contextlib.suppress(FileExistsError):
                relabel({HOME / name: make_directory(name, homes, found["uid"], found["gid"])})
        if key == "-" and before["account"] is None:
            clean_spool(name, guard, after)
        return
    # An earlier return can have finished without saving its status (a full disk). Its result is accepted without a
    # write also where it is not exactly the state before: lines that somebody else added stay in authorized_keys, and
    # a new account whose home holds data stays locked.
    if revert and key != "-" and all(now[field] == desired[field] for field in ("account", "key", "files")):
        return
    if (revert and key == "-" and before["account"] is None and value.get("has_data")
            and now == {"account": dict(after["account"], expiry=1)}):
        return
    if key != "-":
        require(now["account"] == expected["account"] and now["key"] == expected["key"]
                and (revert or now["other"] == expected["other"]))
        line = ((guard / "key").read_bytes() if revert else source(key)) if desired["key"] else b""
        require((fingerprint(line) if line else None) == desired["key"])
        if not revert:
            started.touch()
        files = desired.get("files", "file")
        relabel(write_keys(name, key, now["account"], expected["key"], line, files))
        # lines added since the creation of the file keep it: the block is gone, but this is not the state before
        require(line or read_keys(name, key, now["account"], files=True)[3] == files)
    else:
        require(now == expected)
        # a UID chosen for a new account; the UID of an account that existed before is never replaced
        require(revert or not spec.get("new_uid") or after["account"]["uid"] not in spool_owners())
        if not revert:
            started.touch()
        if revert and after["account"] is not None and before["account"] is None and value["has_data"]:
            current = now["account"]
            update(name, current, dict(current, expiry=1))
        else:
            relabel(transition(name, now, desired, guard))
            if revert and before["account"] is None:
                clean_spool(name, guard, after)


def usable(name, found, *, key):
    """sshd accepts the home (and with key its authorized_keys): owners, modes and SELinux labels."""
    uid = found["uid"]
    require(found["home"] == str(HOME / name))
    paths = [HOME / name]
    with directory(HOME.parent, 0), directory(HOME, 0) as homes, directory(name, uid, parent=homes) as home:
        require(os.fstat(home).st_mode & 0o100)
        if key:
            with directory(".ssh", uid, parent=home) as ssh:
                _, info = read_file("authorized_keys", ssh, uid)
                require(os.fstat(ssh).st_mode & 0o500 == 0o500 and info is not None and info.st_mode & 0o400)
            paths += [HOME / name / ".ssh", HOME / name / ".ssh/authorized_keys"]
    if SELINUX.exists():
        # restorecon -n exits 0 also for a wrong label: only its silence proves the labels
        run("/usr/sbin/restorecon", "-n", "-v", *map(str, paths), silent=True)


def ready(guard):
    """Before the confirmation: the account has the planned state, and a new key or account can be used."""
    spec = json.loads((guard / "account").read_bytes())
    before = json.loads((guard / "backup").read_bytes())
    name, after = spec["name"], spec["after"]
    require(inspect(name, spec["key"], candidate=False)["state"] == after)
    if after.get("key"):
        usable(name, after["account"], key=True)
    elif before["account"] is None and after["account"] is not None:
        usable(name, after["account"], key=False)
    print("ready")


def known(name, key):
    require(NAME.fullmatch(name) and name not in PROTECTED and (key == "-" or KEY_ID.fullmatch(key)))


def verify(name, key, expected):
    """The check account's read: one answer for the state digest the caller expects."""
    known(name, key)
    require(re.fullmatch(r"[0-9a-f]{64}", expected))
    state = inspect(name, key, candidate=False)["state"]
    print("match" if digest(encoded(state)) == expected else "differs")


def main(program, args):
    if program == VERIFY_PROGRAM:
        require(len(args) == 4 and args[0] == "verify")
        return verify(*args[1:])
    require(program == WRITE_PROGRAM)
    action, *rest = args
    if action == "inspect":
        name, key = rest
        known(name, key)
        print(encoded(inspect(name, key)).decode("ascii"))
    elif action == "verify":
        verify(*rest)
    elif action == "shell":
        shell, = rest
        require(SHELL.fullmatch(shell) and os.access(shell, os.X_OK) and (
            shell in ("/usr/sbin/nologin", "/sbin/nologin") or shell in (ETC / "shells").read_text().splitlines()))
    else:
        require(len(rest) == {"snapshot": 2, "apply": 1, "restore": 1, "ready": 1}.get(action)
                and re.fullmatch(r"[0-9a-f]{32}", rest[0]))
        guard = STATE / rest[0]
        if action == "snapshot":
            snapshot(guard, json.loads(rest[1]))
        elif action == "ready":
            ready(guard)
        else:
            change(guard, action == "restore")


if __name__ == "__main__":
    try:
        main(sys.argv[0], sys.argv[1:])
    except Exception:
        # In particular, never attach file contents or child stderr to a remote error.
        sys.exit(1)
