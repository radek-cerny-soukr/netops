"""Plans and guards for local Linux accounts and individual authorized_keys blocks."""

from __future__ import annotations

import json
import shlex

from netops_admin import linux_account_host as host
from netops_admin.errors import Rejected
from netops_admin.linux_netplan import Change, refuse, sha256

USER = "local-user"
KEY = "ssh-key"
FAMILY = "account"
HELPER = "/usr/local/libexec/netops-linux-account"


def command(action, *args):
    return shlex.join(("sudo", "-n", HELPER, action, *args))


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
    rc, out, _ = shell.run(command("verify", name, key, sha256(host.encoded(state))))
    if rc != 0 or out.strip() not in ("match", "differs"):
        raise refuse("linux_account_read_failed", "the read-only account helper could not verify the local account")
    return out.strip() == "match"


def check(checker, expected, digest):
    try:
        if expected.get("preserve_data") and verify(checker, expected["name"], expected["key"],
                                                    expected["preserve_data"]):
            return True
        return sha256(host.encoded(expected["state"])) == digest and verify(
            checker, expected["name"], expected["key"], expected["state"])
    except Rejected:
        return False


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
        if original and original["linux_change"]["restore"]["state"]["key"] != fingerprint:
            raise refuse("linux_object_changed", "the staged public key fingerprint differs from the original key")
        # the helper creates .ssh and authorized_keys when they are missing
        return dict(before, key=fingerprint, files="file"), {"op": "delete", "changes": {}}
    if before["key"] is None:
        raise refuse("linux_not_owned", "the NetOps SSH key block does not exist")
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
    restore = {**scope, "state": before}
    if before["account"] is None:
        restore["preserve_data"] = {"account": dict(after["account"], expiry=1)}
    return Change(FAMILY, str(host.ETC / "passwd") if key == "-" else str(host.HOME / name / ".ssh/authorized_keys"),
                  host.encoded(before), host.encoded(after), {**scope, "state": after}, restore,
                  {**inverse, "table": request.table, "key": request.key},
                  ["protected login and UID", "writer and check account independently read the account"], ())


def snapshot_command(tx, change):
    spec = {"name": change.expect["name"], "key": change.expect["key"],
            "before": tx.before_sha256, "after": change.expect["state"]}
    return shlex.join((HELPER, "snapshot", tx.guard_id, host.encoded(spec).decode("ascii")))


def apply_command(guard_id):
    return shlex.join((HELPER, "apply", guard_id))


def restore_command(guard_id):
    return shlex.join((HELPER, "restore", guard_id))
