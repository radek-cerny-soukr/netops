"""Plans and guards for local Linux accounts and individual authorized_keys blocks."""

from __future__ import annotations

import json
import shlex
import stat
from pathlib import Path

from ..adapter import linux_account_host as host, transaction
from .common import Change, refuse, sha256

USER = "local-user"
KEY = "ssh-key"
FAMILY = "account"
OPERATIONS = {USER: ("create", "update"), KEY: ("create", "delete")}
SUPPORTED = {system: OPERATIONS for system in (
    ("ubuntu", "26.04", "netplan"), ("ubuntu", "24.04", "netplan"), ("ubuntu", "22.04", "netplan"),
    ("debian", "13", "netplan"), ("debian", "13", "networkd"), ("debian", "13", "ifupdown"),
    ("debian", "12", "networkd"),
    ("fedora", "45", "networkmanager"), ("fedora", "44", "networkmanager"),
    ("raspberry-pi-os", "13", "networkmanager"),
    ("proxmox-ve", "9", "ifupdown2"))}
HELPER = host.WRITE_PROGRAM
VERIFIER = host.VERIFY_PROGRAM
# the entries of the check account as sudo -l lists them: the verifier, and the older rule for the helper itself
CHECK_ENTRY = "(root) NOPASSWD: " + VERIFIER
OLD_CHECK_ENTRY = ("(root) NOPASSWD: " + HELPER
                   + " ^verify [a-z_][a-z0-9_-]* (-|[a-z][a-z0-9_-]*) [0-9a-f]{64}$")


DIRECTORY = HELPER.rsplit("/", 1)[0]
# Every directory from / down to the program and the program itself, as far as they exist, without following a link.
INSTALLED = """import hashlib, json, os, stat, sys
found = {}
for program in sys.argv[2:]:
    parts, rows = (sys.argv[1] + "/" + program).split("/"), []
    for depth in range(1, len(parts) + 1):
        path = "/".join(parts[:depth]) or "/"
        try:
            info = os.lstat(path)
        except (FileNotFoundError, NotADirectoryError):
            break
        rows.append([info.st_mode, info.st_uid, info.st_gid, info.st_nlink])
    digest = None
    if len(rows) == len(parts) and stat.S_ISREG(info.st_mode):
        with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as stream:
            digest = hashlib.sha256(stream.read()).hexdigest()
    found[program] = {"rows": rows, "sha256": digest}
print(json.dumps(found))
"""


def _installed(writer, paths):
    """What is installed under the paths, read by the write account: {path: {"rows", "sha256"}}."""
    names = [path.rsplit("/", 1)[1] for path in paths]
    # an SSH command is one line
    rc, out, _ = writer.run(shlex.join(("sudo", "-n", "/usr/bin/python3", "-I", "-c", "exec(%r)" % INSTALLED,
                                        DIRECTORY, *names)))
    try:
        if rc != 0:
            raise ValueError
        found = json.loads(out)
        return {path: {"rows": [tuple(map(int, row)) for row in found[name]["rows"]], "sha256": found[name]["sha256"]}
                for path, name in zip(paths, names)}
    except (ValueError, KeyError, TypeError):
        raise refuse("linux_account_read_failed", "the installed account helper cannot be read") from None


def _helper_problem(path, problem):
    return ("{p} {problem}; install linux_account_host.py of the running NetOps release: install -o root -g root "
            "-m 0755 NEW_FILE {p}.new && mv -T {p}.new {p}; after that repeat admin recover for an open change").format(
                p=path, problem=problem)


def _check_program(path, rows, sha256_found):
    *parents, program = rows if len(rows) == path.count("/") + 1 else (*rows, None)
    if not parents or any(not stat.S_ISDIR(mode) or uid != 0 or mode & 0o022 for mode, uid, _gid, _links in parents):
        raise refuse("linux_account_helper_unsafe", _helper_problem(
            path, "is below a directory that is a link or that others than root may change"))
    if program is None:
        raise refuse("linux_account_helper_outdated", _helper_problem(path, "is not installed"))
    mode, uid, gid, links = program
    if not stat.S_ISREG(mode) or uid != 0 or gid != 0 or mode & 0o022 or links != 1 or not mode & 0o100:
        raise refuse("linux_account_helper_unsafe", _helper_problem(
            path, "is not one executable regular file that only root may change"))
    if sha256_found != sha256(Path(host.__file__).read_bytes()):
        raise refuse("linux_account_helper_outdated", _helper_problem(
            path, "is not the account helper of this release"))


def _require_helper(writer, paths):
    """Refuse an account helper that is missing, another version or changeable by others than root; the program
    itself is not started for that."""
    for path, found in _installed(writer, paths).items():
        _check_program(path, found["rows"], found["sha256"])


def _verifier(checker):
    """The program of the check account, by the sudo entries of this session; None: it has no entry."""
    rc, out, _ = checker.run("LC_ALL=C sudo -n -l")
    entries = {line.strip() for line in out.splitlines()} if rc == 0 else set()
    return VERIFIER if CHECK_ENTRY in entries else HELPER if OLD_CHECK_ENTRY in entries else None


def _unavailable():
    return refuse("linux_account_verify_unavailable",
                  "the check account cannot run the account verification; give it the sudo rule "
                  "CHECK_ACCOUNT ALL=(root) NOPASSWD: " + VERIFIER)


def _require_programs(writer, checker):
    program = _verifier(checker)
    _require_helper(writer, (HELPER, VERIFIER) if program == VERIFIER else (HELPER,))
    if program is None:
        raise _unavailable()


def ready_command(guard_id):
    """The command that proves before the confirmation that the change is ready."""
    return shlex.join((HELPER, "ready", guard_id))


def helper_report(writer, checker):
    """The state of the installed account helper for the doctor; None: it is not installed. A fault is refused."""
    if all(len(found["rows"]) <= path.count("/") for path, found in _installed(writer, (HELPER, VERIFIER)).items()):
        return None
    _require_programs(writer, checker)
    # an older sudo lists the older rule and refuses the call: only an answer proves the rule
    _ask(checker, "netops-probe", "-", "0" * 64)
    return "installed; the check account can verify accounts"


def recover_check(writer, checker):
    """Refuse a recovery through an account helper that is not verified; None: the recovery goes on. The write account
    was read just before, so a lost login here is the one of the check account."""
    try:
        _verifier(checker)
    except transaction.SessionLost:
        raise refuse("linux_login_failed", "the check account cannot log in, so the account helper cannot be verified; "
                     "restore the access of the check account to the host, then run admin recover again") from None
    _require_programs(writer, checker)


def command(action, *args):
    return shlex.join(("sudo", "-n", HELPER, action, *args))


def _ask(checker, name, key, digest):
    """Whether the state on the host has the digest, through the one program the check account has a rule for."""
    program = _verifier(checker)
    if program is None:
        raise _unavailable()
    rc, out, _ = checker.run(shlex.join(("sudo", "-n", program, "verify", name, key, digest)))
    if rc != 0 or out.strip() not in ("match", "differs"):
        if program == HELPER:
            raise _unavailable()
        raise refuse("linux_account_read_failed", "the read-only account helper could not verify the local account")
    return out.strip() == "match"


def _getent(shell, name):
    rc, out, _ = shell.run("getent passwd " + shlex.quote(name))
    if rc == 2 and not out.strip():
        return None
    fields = out.rstrip("\n").split(":")
    if (rc != 0 or len(fields) != 7 or "\n" in out.rstrip("\n") or fields[0] != name
            or not fields[2].isdecimal() or not fields[3].isdecimal()):
        raise refuse("linux_account_read_failed", "getent did not prove the local account state")
    return {"uid": int(fields[2]), "gid": int(fields[3]), "gecos": fields[4], "home": fields[5], "shell": fields[6]}


def read(shell, name, key):
    visible = _getent(shell, name)
    if visible is not None and not 1000 <= visible["uid"] < 65534:
        raise refuse("linux_protected", "the account UID is reserved")
    rc, out, _ = shell.run(command("inspect", name, key))
    try:
        if rc != 0:
            raise ValueError
        data = json.loads(out)
        account = data["state"]["account"]
        if visible is None:
            if account is not None or key != "-":
                raise ValueError
        elif {field: account[field] for field in visible} != visible:
            raise ValueError
        return data
    except (ValueError, KeyError, TypeError):
        raise refuse("linux_account_read_failed", "the read-only account helper could not verify the local account") from None


def verify(shell, name, key, state):
    """The check account's read: the helper answers only whether the account (and key block) state has the digest of
    state, and getent (no privilege) shows the same identity; it never sees the home contents, the password field or
    the other authorized_keys lines of an account."""
    visible = _getent(shell, name)
    account = state["account"]
    if (visible is None) != (account is None) or (
            visible is not None and {field: account[field] for field in visible} != visible):
        return False
    return _ask(shell, name, key, sha256(host.encoded(state)))


def check(checker, expected, digest):
    """Whether the account has the expected state; a state that cannot be read is refused."""
    if expected.get("preserve_data") and verify(checker, expected["name"], expected["key"],
                                                expected["preserve_data"]):
        return True
    return sha256(host.encoded(expected["state"])) == digest and verify(
        checker, expected["name"], expected["key"], expected["state"])


def _protect(device, name, logins):
    protected = set(host.PROTECTED) | set(logins) | set(device.accounts) | set(device.protected.get(USER, ()))
    if name in protected:
        raise refuse("linux_protected", "the account is protected by Admin or the inventory")


def _shell(writer, value):
    if not isinstance(value, str) or not host.SHELL.fullmatch(value) or writer.run(command("shell", value))[0] != 0:
        raise refuse("linux_request_invalid", "the shell must be an installed login shell or nologin")
    return value


def _lock(changes, default):
    locked = changes.get("locked")
    if "locked" not in changes:
        return default
    if locked == "locked":
        return 1
    if locked == "unlocked":
        return -1
    raise refuse("linux_request_invalid", "locked must be locked or unlocked")


def _user(writer, request, before, state, original):
    current = before["account"]
    changes = request.changes
    if request.op == "create":
        if current is not None:
            raise refuse("linux_object_exists", "the local account already exists")
        creation = state["create"]
        if creation["home_exists"]:
            raise refuse("linux_account_home_exists", "the account home already exists")
        if original:
            account = original["linux_change"]["restore"]["state"]["account"]
            return {"account": account}, {"op": "delete", "changes": {}}
        account = {"uid": creation["uid"], "gid": creation["gid"], "groups": [creation["gid"]],
                   "gecos": "NetOps Admin", "home": str(host.HOME / request.key), "passwordless": True,
                   "shell": _shell(writer, changes.get("shell", "/bin/bash")), "expiry": _lock(changes, -1)}
        return {"account": account}, {"op": "delete", "changes": {}}
    if current is None:
        raise refuse("linux_not_owned", "the local account does not exist")
    if request.op == "delete":
        if changes:
            raise refuse("linux_request_invalid", "undoing the account creation takes no changes")
        if request.endpoint_impact != request.key:
            raise refuse("endpoint_impact_required", "undoing the account creation needs endpoint_impact naming the account")
        if state["has_data"]:
            if current["expiry"] == 1:
                # the home holds data, so the account stays; it is already locked, as the undo would leave it
                raise refuse("linux_no_change", "the account home holds data and the account is already locked; "
                                                "the undo keeps the account and leaves it unchanged")
            return {"account": dict(current, expiry=1)}, {"op": "update", "changes": {"locked": "unlocked"}}
        return {"account": None}, {"op": "create", "changes": {"shell": current["shell"],
                                                                  "locked": "locked" if current["expiry"] == 1 else "unlocked"}}
    if original:
        if request.endpoint_impact != request.key:
            raise refuse("endpoint_impact_required", "undoing the account update needs endpoint_impact naming the account")
        return original["linux_change"]["restore"]["state"], {"op": "update", "changes": {}}
    account = dict(current, expiry=_lock(changes, current["expiry"]))
    if "shell" in changes:
        if not host.SHELL.fullmatch(current["shell"]):
            raise refuse("linux_account_read_failed", "the current shell cannot be restored safely")
        account["shell"] = _shell(writer, changes["shell"])
    if request.endpoint_impact != request.key:
        raise refuse("endpoint_impact_required", "updating the active account needs endpoint_impact naming it")
    return {"account": account}, {"op": "update", "changes": {}}


def _key(request, before, state, original):
    if request.endpoint_impact != request.key and request.op == "delete":
        raise refuse("endpoint_impact_required", "removing the SSH key needs endpoint_impact naming it")
    if request.op == "create":
        if before["key"] is not None:
            raise refuse("linux_object_exists", "the NetOps SSH key block already exists")
        fingerprint = state["candidate"]
        if fingerprint is None or not state["appendable"]:
            raise refuse("linux_account_key_unavailable", "the public key is unavailable or authorized_keys needs a final newline")
        if not state["fits"]:
            raise refuse("linux_account_key_unavailable", "authorized_keys with the new key would be larger than 1 MiB")
        if original and original["linux_change"]["restore"]["state"]["key"] != fingerprint:
            raise refuse("linux_object_changed", "the staged public key fingerprint differs from the original key")
        # the helper creates .ssh and authorized_keys when they are missing
        return dict(before, key=fingerprint, files="file"), {"op": "delete", "changes": {}}
    if before["key"] is None:
        raise refuse("linux_not_owned", "the NetOps SSH key block does not exist")
    if not state["appendable"]:
        raise refuse("linux_account_key_unavailable", "authorized_keys does not end with a newline, so the removal of "
                     "the key could not be returned; add the final newline to authorized_keys first")
    # a removal needs no staged public key: the safeguard keeps the line of the block for its return, and the undo of
    # the removal (a creation) requires the staged key with the removed fingerprint (a rotated or removed file makes
    # that undo stale, never the revocation)
    after = dict(before, key=None)
    if original:
        # the undo of a creation also removes the .ssh and authorized_keys the creation made (the approved state
        # of the original shows that nothing else was added since)
        after["files"] = original["linux_change"]["restore"]["state"]["files"]
    return after, {"op": "create", "changes": {}}


def plan(device, request, writer, checker, logins, original):
    name, _, key = request.key.partition(":")
    key = key or "-"
    _protect(device, name, logins)
    _require_programs(writer, checker)
    state = read(writer, name, key)
    before = state["state"]
    if not verify(checker, name, key, before):
        raise refuse("linux_account_read_failed", "writer and check account disagree on the account state")
    if original and original["linux_change"]["expect"]["state"] != before:
        raise refuse("linux_object_changed", "the local account or authorized_keys changed since the approved operation")
    if request.table == USER:
        after, inverse = _user(writer, request, before, state, original)
    else:
        after, inverse = _key(request, before, state, original)
    if before == after:
        raise refuse("linux_no_change", "the request leaves the account unchanged")
    scope = {"kind": FAMILY, "name": name, "key": key}
    expect = {**scope, "state": after}
    if before["account"] is None and not original:
        expect["new_uid"] = True
    restore = {**scope, "state": before}
    if before["account"] is None:
        restore["preserve_data"] = {"account": dict(after["account"], expiry=1)}
    return Change(FAMILY, str(host.ETC / "passwd") if key == "-" else str(host.HOME / name / ".ssh/authorized_keys"),
                  host.encoded(before), host.encoded(after), expect, restore,
                  {**inverse, "table": request.table, "key": request.key},
                  ["protected login and UID", "writer and check account independently read the account"], ())


def snapshot_command(tx, change):
    spec = {"name": change.expect["name"], "key": change.expect["key"],
            "before": tx.before_sha256, "after": change.expect["state"]}
    if change.expect.get("new_uid"):
        spec["new_uid"] = True  # the helper checks again that the UID owns no older mail spool
    return shlex.join((HELPER, "snapshot", tx.guard_id, host.encoded(spec).decode("ascii")))


def apply_command(guard_id):
    return shlex.join((HELPER, "apply", guard_id))


def restore_command(guard_id):
    return shlex.join((HELPER, "restore", guard_id))
