"""Preview, apply, undo and recovery of Linux local accounts and key blocks."""

import base64
import contextlib
import hashlib
import io
import json
import os
import re
import shlex
import uuid
from pathlib import Path
from types import SimpleNamespace

import pytest

import fake_linux_accounts
from fake_linux import Killed
from netops_admin import access, execute, plugin_host, readiness
from netops_admin.errors import Rejected
from netops_core import api
from netops_core.plugins.lx.adapter import linux_account_host, reads
from netops_core.plugins.lx.plan import linux_accounts as accounts_module
from test_linux_admin import (DEVICE, approved, clean, device_writes, enrolled, fake,
                              late_undo_does_not_use_the_next_preview, request, runtime, undo_change as undo)

linux_accounts = plugin_host.lx_layer("plan.linux_accounts")
linux_admin = plugin_host.lx_layer("adapter.linux_admin")
NETPLAN_ENTRY = linux_admin.CHECK_SUDO_ENTRY
NEW, OLD = linux_accounts.CHECK_ENTRY, linux_accounts.OLD_CHECK_ENTRY
USER, KEY = linux_accounts.USER, linux_accounts.KEY
LOGIN = "testuser"
JOURNAL_1_0_26 = Path(__file__).parent / "fixtures/linux_admin/journal-1.0.26-account-update.json"


@pytest.fixture(autouse=True)
def account_entry(request):
    """The check account has the required network entry and, for the helper, only the rule of the verifier."""
    if "fake" in request.fixturenames:
        request.getfixturevalue("fake").update(check_sudo=[NETPLAN_ENTRY, NEW])


def staged_key(fake, ident="work", fill=b"k"):
    blob = b"\x00\x00\x00\x0bssh-ed25519\x00\x00\x00\x20" + fill * 32
    line = b"ssh-ed25519 " + base64.b64encode(blob)
    path = fake.path("/etc/netops-admin/keys")
    path.mkdir(parents=True, exist_ok=True)
    (path / (ident + ".pub")).write_bytes(line + b"\n")
    return line


@pytest.mark.parametrize("item", [request(USER, "create", LOGIN), request(KEY, "create", LOGIN + ":work")])
def test_apply_requires_approved_hash(runtime, item):
    with pytest.raises(Rejected) as exc:
        execute.apply(runtime, DEVICE, item)
    assert exc.value.reason_codes == ["linux_preview_required"]


def test_create_update_and_undo_preserve_account(runtime, fake):
    created = approved(runtime, request(USER, "create", LOGIN))
    assert created["result"] == "confirmed"
    assert (fake.path("/home") / LOGIN).is_dir()
    updated = approved(runtime, request(USER, "update", LOGIN, {"shell": "/usr/sbin/nologin", "locked": "locked"},
                                        endpoint_impact=LOGIN))
    assert updated["result"] == "confirmed"
    assert fake.state["accounts"][LOGIN]["expiry"] == 1
    assert undo(runtime, updated, LOGIN)["result"] == "confirmed"
    assert fake.state["accounts"][LOGIN]["shell"] == "/bin/bash"
    assert undo(runtime, created, LOGIN)["result"] == "confirmed"
    assert LOGIN not in fake.state["accounts"]
    assert any(command == "getent passwd " + LOGIN for command in fake.check_log)
    clean(fake)


@pytest.mark.parametrize("mcp", [False, True], ids=["cli", "mcp"])
def test_a_late_undo_of_an_account_does_not_use_the_next_preview(tmp_path, runtime, fake, monkeypatch, mcp):
    late_undo_does_not_use_the_next_preview(tmp_path, fake, runtime, monkeypatch, USER, LOGIN, mcp)


def test_only_a_new_account_has_its_uid_checked_against_older_mail(runtime, fake):
    created = approved(runtime, request(USER, "create", LOGIN))
    removed = undo(runtime, created, LOGIN)
    returned = undo(runtime, removed, LOGIN)
    assert returned["result"] == "confirmed" and LOGIN in fake.state["accounts"]
    specs = [json.loads(shlex.split(found)[0]) for command in fake.log if "netops-stage" in command
             for found in re.findall(r"snapshot [0-9a-f]{32} ('\{.*?\}')", command.replace("'\"'\"'", "'"))]
    assert [spec.get("new_uid") for spec in specs] == [True, None, None], fake.log


def test_undo_created_account_with_data_locks_it(runtime, fake):
    created = approved(runtime, request(USER, "create", LOGIN))
    file = fake.path("/home/%s/document" % LOGIN)
    file.write_text("user data")
    assert undo(runtime, created, LOGIN)["result"] == "confirmed"
    assert fake.state["accounts"][LOGIN]["expiry"] == 1
    assert file.read_text() == "user data"
    clean(fake)


def test_undo_of_a_key_and_its_account_returns_the_host_without_them(runtime, fake):
    # measured live (Ubuntu 26.04.1): the undo of the key creation left the empty .ssh/authorized_keys that the creation
    # made, so the undo of the account creation found data in the home and only expired the account
    created = approved(runtime, request(USER, "create", LOGIN))
    staged_key(fake)
    key = LOGIN + ":work"
    added = approved(runtime, request(KEY, "create", key))
    assert added["result"] == "confirmed" and fake.path("/home/%s/.ssh/authorized_keys" % LOGIN).exists()
    assert undo(runtime, added, key)["result"] == "confirmed"
    assert not fake.path("/home/%s/.ssh" % LOGIN).exists(), "the undo removes what the key creation made"
    assert undo(runtime, created, LOGIN)["result"] == "confirmed"
    assert LOGIN not in fake.state["accounts"] and not fake.path("/home/%s" % LOGIN).exists()
    clean(fake)


def test_undo_of_a_key_keeps_an_authorized_keys_that_existed_before(runtime, fake):
    approved(runtime, request(USER, "create", LOGIN))
    staged_key(fake)
    path = fake.path("/home/%s/.ssh/authorized_keys" % LOGIN)
    path.parent.mkdir()
    path.write_bytes(b"")
    key = LOGIN + ":work"
    added = approved(runtime, request(KEY, "create", key))
    assert undo(runtime, added, key)["result"] == "confirmed"
    assert path.exists() and path.read_bytes() == b""
    clean(fake)


def test_helper_removes_only_what_the_key_creation_made(tmp_path, monkeypatch):
    # the real helper functions on a private home (the account checks use the test's own UID)
    monkeypatch.setattr(linux_account_host, "HOME", tmp_path)
    # the homes directory belongs to root on a host; here it belongs to the test's own UID
    owned = linux_account_host.directory
    monkeypatch.setattr(linux_account_host, "directory",
                        lambda path, uid, **options: owned(path, os.getuid() if uid == 0 else uid, **options))
    found = {"uid": os.getuid(), "gid": os.getgid(), "home": str(tmp_path / "someone")}
    (tmp_path / "someone").mkdir(mode=0o700)
    tmp_path.chmod(0o755)
    line = b"ssh-ed25519 " + base64.b64encode(b"\x00\x00\x00\x0bssh-ed25519\x00\x00\x00\x20" + b"k" * 32)
    assert linux_account_host.read_keys("someone", "work", found, files=True)[3] == "none"
    linux_account_host.write_keys("someone", "work", found, None, line)
    assert linux_account_host.read_keys("someone", "work", found, files=True)[3] == "file"
    linux_account_host.write_keys("someone", "work", found, linux_account_host.fingerprint(line), b"", "none")
    assert not (tmp_path / "someone/.ssh").exists()
    # another line in authorized_keys is never removed with the file
    (tmp_path / "someone/.ssh").mkdir(mode=0o700)
    (tmp_path / "someone/.ssh/authorized_keys").write_bytes(b"# kept\n")
    (tmp_path / "someone/.ssh/authorized_keys").chmod(0o600)
    assert linux_account_host.write_keys("someone", "work", found, None, b"", "none") == {}
    assert (tmp_path / "someone/.ssh/authorized_keys").read_bytes() == b"# kept\n"


@pytest.mark.parametrize("login", ("root", "netops-admin", "netops-check", "netops-auditor", "daemon"))
@pytest.mark.parametrize("table", (USER, KEY))
def test_protected_account_never_stages_guard(runtime, fake, login, table):
    key = login if table == USER else login + ":work"
    with pytest.raises(Rejected) as exc:
        execute.preview(runtime, DEVICE, request(table, "create", key))
    assert exc.value.reason_codes == ["linux_protected"]
    assert not any("netops-stage" in command for command in fake.log)


def test_key_lifecycle_preserves_foreign_lines_and_journals_fingerprint(runtime, fake):
    approved(runtime, request(USER, "create", LOGIN))
    line = staged_key(fake)
    outside = staged_key(fake, "personal", b"p") + b" existing-comment\n# an unrelated comment\n"
    path = fake.path("/home/%s/.ssh/authorized_keys" % LOGIN)
    path.parent.mkdir()
    path.write_bytes(outside)
    key = LOGIN + ":work"
    created = approved(runtime, request(KEY, "create", key))
    assert created["result"] == "confirmed"
    assert linux_account_host.fingerprint(line) in json.dumps(created)
    assert line.decode() not in json.dumps(created) and line.decode() not in "\n".join(fake.log)
    assert path.read_bytes() == outside + b"# netops-work begin\n" + line + b"\n# netops-work end\n"
    removed = approved(runtime, request(KEY, "delete", key, endpoint_impact=key))
    assert removed["result"] == "confirmed" and path.read_bytes() == outside
    assert undo(runtime, removed, key)["result"] == "confirmed"
    assert path.read_bytes().startswith(outside)
    path.write_bytes(path.read_bytes() + b"# added outside Admin\n")
    with pytest.raises(Rejected) as exc:
        execute.preview_undo(runtime, created["change_id"], "return", endpoint_impact=key)
    assert exc.value.reason_codes == ["linux_object_changed"]
    clean(fake)


def test_verification_failure_uses_safeguard(runtime, fake):
    fake.update(account_check_failed=[LOGIN])
    result = approved(runtime, request(USER, "create", LOGIN))
    assert result["result"] == "reverted" and result["reason_codes"] == ["linux_verification_failed"]
    assert LOGIN not in fake.state.get("accounts", {}) and not fake.state.get("nft")
    clean(fake)


def test_the_check_account_verifies_an_account_only_through_its_entry(runtime, fake):
    created = approved(runtime, request(USER, "create", LOGIN))
    assert created["result"] == "confirmed" and undo(runtime, created, LOGIN)["result"] == "confirmed"
    fake.update(check_sudo=[linux_admin.CHECK_SUDO_ENTRY])
    fake.log.clear()
    with pytest.raises(Rejected) as exc:
        execute.preview(runtime, DEVICE, request(USER, "create", LOGIN, request_id="without-the-entry"))
    assert exc.value.reason_codes == ["linux_account_verify_unavailable"]
    assert device_writes(fake) == [] and LOGIN not in fake.state["accounts"]


def test_sigkill_leaves_safeguard_to_restore_before_recover(runtime, fake):
    fake.kill_after = r"netops-write [0-9a-f]+ /etc/passwd"
    with pytest.raises(Killed):
        approved(runtime, request(USER, "create", LOGIN))
    fake.advance(200)
    recovered = execute.recover(runtime, DEVICE)
    assert len(recovered) == 1 and recovered[0]["result"] == "reverted"
    assert LOGIN not in fake.state.get("accounts", {}) and not fake.state.get("nft")
    clean(fake)


def test_corrupt_account_inspection_refuses_before_writing(runtime, fake, monkeypatch):
    inspect = linux_accounts.command("inspect", LOGIN, "-")

    def truncated_reply(address, port, login, credential, host_key_line, query, **options):
        result = fake.run_command(address, port, login, credential, host_key_line, query, **options)
        if query == inspect:
            result.stdout = result.stdout[:1]
        return result

    monkeypatch.setattr(access.ssh, "run_command", truncated_reply)
    with pytest.raises(Rejected) as refused:
        execute.preview(runtime, DEVICE, request(USER, "create", LOGIN))
    assert refused.value.reason_codes == ["linux_account_read_failed"]
    assert LOGIN not in fake.state.get("accounts", {}) and device_writes(fake) == []


def test_the_write_step_never_writes_the_json_state_into_passwd_or_authorized_keys(runtime, fake):
    # the account family returns a Change whose path is /etc/passwd or .ssh/authorized_keys and whose after is the
    # JSON state; the real write script runs on the simulated host (device paths under its root) and must write
    # neither, only the helper changes the account
    created = approved(runtime, request(USER, "create", LOGIN))
    line = staged_key(fake)
    key = LOGIN + ":work"
    added = approved(runtime, request(KEY, "create", key))
    assert created["result"] == added["result"] == "confirmed"
    assert fake.read("/etc/passwd") is None, "the write step created /etc/passwd from the JSON state"
    authorized = fake.read("/home/%s/.ssh/authorized_keys" % LOGIN)
    assert authorized == b"# netops-work begin\n" + line + b"\n# netops-work end\n"
    for record in (created, added):
        after = base64.b64decode(record["linux_change"]["after"])
        assert after.startswith(b"{") and record["linux_change"]["after"] not in "\n".join(fake.log)
        write = next(command for command in fake.log if "netops-write " + record["change_id"] in command)
        # no file action follows the eight arguments of the write step (an action would carry base64 data)
        assert write.rstrip().endswith(" " + record["linux_change"]["path"])
    assert undo(runtime, added, key)["result"] == "confirmed"
    assert undo(runtime, created, LOGIN)["result"] == "confirmed"
    assert fake.read("/etc/passwd") is None
    clean(fake)


def test_the_check_account_reads_only_a_match_of_the_expected_state(runtime, fake):
    # family finding 7: the check account's helper rule answers only whether the state has the expected digest; it
    # never reads the home contents, the password field or the digest of other authorized_keys lines
    approved(runtime, request(USER, "create", LOGIN))
    staged_key(fake)
    approved(runtime, request(KEY, "create", LOGIN + ":work"))
    helper = [command for command in fake.check_log if command.startswith("sudo -n /usr/local/libexec/")]
    assert helper and all(re.fullmatch(r"sudo -n %s verify %s (-|work) [0-9a-f]{64}" % (
        re.escape(linux_accounts.VERIFIER), LOGIN), command) for command in helper), helper
    for program in (linux_accounts.HELPER, linux_accounts.VERIFIER):
        rc, out, _err = fake.linux_command("sudo -n %s inspect %s -" % (program, LOGIN), check=True)
        assert rc != 0 and out == ""
    assert linux_accounts.OLD_CHECK_ENTRY.endswith(" ^verify [a-z_][a-z0-9_-]* (-|[a-z][a-z0-9_-]*) [0-9a-f]{64}$")
    clean(fake)


def test_a_key_is_revoked_after_its_staged_file_was_removed(runtime, fake):
    # family finding 3: the removal needs no staged public key (the safeguard keeps the line); the undo of the
    # removal needs the staged key with the same fingerprint again
    approved(runtime, request(USER, "create", LOGIN))
    line = staged_key(fake)
    key = LOGIN + ":work"
    approved(runtime, request(KEY, "create", key))
    fake.path("/etc/netops-admin/keys/work.pub").unlink()
    removed = approved(runtime, request(KEY, "delete", key, endpoint_impact=key))
    assert removed["result"] == "confirmed", removed
    path = fake.path("/home/%s/.ssh/authorized_keys" % LOGIN)
    assert line not in path.read_bytes()
    with pytest.raises(Rejected) as exc:
        execute.preview_undo(runtime, removed["change_id"], "return", endpoint_impact=key)
    assert exc.value.reason_codes == ["linux_account_key_unavailable"]
    staged_key(fake, fill=b"r")
    with pytest.raises(Rejected) as rotated:
        execute.preview_undo(runtime, removed["change_id"], "return", endpoint_impact=key)
    assert rotated.value.reason_codes == ["linux_object_changed"]
    staged_key(fake)
    assert undo(runtime, removed, key)["result"] == "confirmed"
    assert line in path.read_bytes()
    clean(fake)


def test_a_line_added_before_the_confirmation_does_not_keep_the_new_key(runtime, fake):
    approved(runtime, request(USER, "create", LOGIN))
    line = staged_key(fake)
    path = fake.path("/home/%s/.ssh/authorized_keys" % LOGIN)
    # the first read of the check account after the write finds a line of the user in the new file
    fake.hooks.append(("netops-write", lambda: fake.hooks.append(("netops-linux-verify verify", lambda: path.write_bytes(
        path.read_bytes() + b"# added by the user\n")))))
    result = approved(runtime, request(KEY, "create", LOGIN + ":work"))
    # the state before had no file, so the return is not reported as complete
    assert result["result"] == "revert-failed", result
    assert path.read_bytes() == b"# added by the user\n" and line not in path.read_bytes()


def test_a_key_that_would_exceed_the_size_limit_is_refused_by_the_plan(runtime, fake):
    approved(runtime, request(USER, "create", LOGIN))
    line = staged_key(fake)
    path = fake.path("/home/%s/.ssh/authorized_keys" % LOGIN)
    path.parent.mkdir()
    room = 1024 * 1024 - len(b"# netops-work begin\n" + line + b"\n# netops-work end\n")
    path.write_bytes(b"#" * room + b"\n")
    item = request(KEY, "create", LOGIN + ":work")
    found = refused(execute.preview, runtime, DEVICE, item)
    assert found.reason_codes == ["linux_account_key_unavailable"] and "larger than 1 MiB" in found.reasons[0]
    path.write_bytes(b"#" * (room - 1) + b"\n")
    assert approved(runtime, item)["result"] == "confirmed" and path.stat().st_size == 1024 * 1024
    clean(fake)


@pytest.mark.parametrize("before", [b"", b"# before\n"])
def test_a_key_removal_that_could_not_be_returned_is_refused_by_the_plan(runtime, fake, before):
    approved(runtime, request(USER, "create", LOGIN))
    line = staged_key(fake)
    key = LOGIN + ":work"
    approved(runtime, request(KEY, "create", key))
    path = fake.path("/home/%s/.ssh/authorized_keys" % LOGIN)
    block = path.read_bytes()
    path.write_bytes(before + block + b"# without a final newline")
    fake.log.clear()
    item = request(KEY, "delete", key, endpoint_impact=key)
    found = refused(execute.preview, runtime, DEVICE, item)
    assert found.reason_codes == ["linux_account_key_unavailable"]
    assert "add the final newline to authorized_keys" in found.reasons[0]
    assert device_writes(fake) == [] and line in path.read_bytes()
    # with the newline the removal and its return keep every other line
    path.write_bytes(before + block + b"# without a final newline\n")
    removed = approved(runtime, item)
    assert removed["result"] == "confirmed" and path.read_bytes() == before + b"# without a final newline\n"
    assert undo(runtime, removed, key)["result"] == "confirmed"
    assert path.read_bytes() == before + b"# without a final newline\n" + block
    clean(fake)


def test_a_key_removal_whose_safeguard_returns_restores_the_line_without_a_staged_file(runtime, fake):
    approved(runtime, request(USER, "create", LOGIN))
    line = staged_key(fake)
    key = LOGIN + ":work"
    approved(runtime, request(KEY, "create", key))
    fake.path("/etc/netops-admin/keys/work.pub").unlink()
    item = request(KEY, "delete", key, endpoint_impact=key)
    preview = execute.preview(runtime, DEVICE, item)
    # the check account's read fails only for the verification after the write, not for the return
    fake.hooks.append(("netops-write", lambda: fake.update(account_check_failed=[LOGIN])))
    fake.hooks.append(("netops-fire", lambda: fake.update(account_check_failed=[])))
    result = execute.apply(runtime, DEVICE, item, expected_plan_sha256=preview["plan_sha256"])
    assert result["result"] == "reverted" and result["reason_codes"] == ["linux_verification_failed"], result
    assert line in fake.path("/home/%s/.ssh/authorized_keys" % LOGIN).read_bytes()
    clean(fake)


def test_undo_of_a_locked_creation_whose_home_holds_data_names_its_reason(runtime, fake):
    # family finding 4: the account was created locked and its home holds data: the undo keeps it, and it is already
    # locked; the refusal says so instead of only "unchanged"
    created = approved(runtime, request(USER, "create", LOGIN, {"locked": "locked"}))
    assert created["result"] == "confirmed" and fake.state["accounts"][LOGIN]["expiry"] == 1
    fake.path("/home/%s/document" % LOGIN).write_text("user data")
    with pytest.raises(Rejected) as exc:
        execute.preview_undo(runtime, created["change_id"], "return", endpoint_impact=LOGIN)
    assert exc.value.reason_codes == ["linux_no_change"]
    assert exc.value.reasons == ["the account home holds data and the account is already locked; the undo keeps the "
                                 "account and leaves it unchanged"]
    assert fake.state["accounts"][LOGIN]["expiry"] == 1
    clean(fake)


class HostAccounts:
    """The system commands of the real helper on a private root: passwd and shadow files, useradd, usermod, userdel,
    getent and id (the helper runs them as root on a host)."""

    def __init__(self, etc, home):
        self.etc, self.home = etc, home
        (etc / "passwd").write_text("root:x:0:0:root:/root:/bin/bash\n")
        (etc / "shadow").write_text("root:*:20000:0:99999:7:::\n")
        (etc / "shells").write_text("/bin/sh\n")

    def rows(self, name):
        return [line.split(":") for line in (self.etc / name).read_text().splitlines()]

    def write(self, name, rows):
        (self.etc / name).write_text("".join(":".join(row) + "\n" for row in rows))

    def run(self, *args, allow=(0,), silent=False):
        args = list(args)
        passwd = self.rows("passwd")
        if args[:2] == ["/usr/bin/getent", "passwd"]:
            found = [row for row in passwd if len(args) == 2 or row[0] == args[2]]
            if not found:
                assert 2 in allow
                return ""
            return "\n".join(":".join(row) for row in found)
        if args == ["/usr/bin/getent", "group", "users"]:
            return "users:x:100:"
        if args[:2] == ["/usr/bin/id", "-G"]:
            return next(row[3] for row in passwd if row[0] == args[2])
        if args == ["/usr/sbin/useradd", "-D"]:
            return "GROUP=100\nHOME=/home\nCREATE_MAIL_SPOOL=no"
        name, options, tokens = args[-1], {}, args[1:-1]
        while tokens:
            if tokens[0] in ("-m", "-N", "--"):
                tokens = tokens[1:]
                continue
            options[tokens[0]], tokens = tokens[1], tokens[2:]
        if args[0] == "/usr/sbin/useradd":
            assert args[1] == "-m" and args[-2] == "--"
            self.write("passwd", passwd + [[name, "x", options["-u"], options["-g"], options["-c"], options["-d"],
                                            options["-s"]]])
            self.write("shadow", self.rows("shadow") + [[name, "!", "20000", "0", "99999", "7", "", options["-e"], ""]])
            Path(options["-d"]).mkdir(mode=0o700)
        elif args[0] == "/usr/sbin/usermod":
            self.write("passwd", [row[:6] + [options.get("-s", row[6])] if row[0] == name else row for row in passwd])
            self.write("shadow", [row[:7] + [options.get("-e", row[7]), row[8]] if row[0] == name else row
                                  for row in self.rows("shadow")])
        else:
            assert args[0] == "/usr/sbin/userdel" and args[1] == "--"
            self.write("passwd", [row for row in passwd if row[0] != name])
            self.write("shadow", [row for row in self.rows("shadow") if row[0] != name])
        return ""


class HelperShell:
    """The write and check account of Admin with the real helper: getent passwd and sudo HELPER ACTION ARGS."""

    def __init__(self, accounts, root):
        self.accounts, self.root, self.commands = accounts, root, []
        fake_linux_accounts.install(root)

    def run(self, command):
        self.commands.append(command)
        args = shlex.split(command)
        if command == "LC_ALL=C sudo -n -l":
            return 0, "    %s\n" % NEW, ""
        if args[:3] == ["sudo", "-n", "/usr/bin/python3"]:
            return fake_linux_accounts.run_python(self.root, args[3:], {})
        if args[:2] == ["getent", "passwd"]:
            row = self.accounts.run("/usr/bin/getent", "passwd", args[2], allow=(0, 2))
            return (0, row + "\n", "") if row else (2, "", "")
        assert args[:2] == ["sudo", "-n"], command
        out = io.StringIO()
        try:
            with contextlib.redirect_stdout(out):
                linux_account_host.main(args[2], args[3:])
        except (OSError, ValueError, KeyError, TypeError, IndexError):
            return 1, "", ""
        return 0, out.getvalue(), ""


def test_the_real_helper_returns_the_host_after_user_key_and_both_undos(tmp_path, monkeypatch):
    # family finding 1 through the real helper (not the simulated one): user create -> key create -> undo key ->
    # undo user leaves neither the account nor its home, and the .ssh and authorized_keys the key creation made are
    # gone; the plans come from the real planner and the helper runs its snapshot and apply steps
    uid = os.getuid()
    if not 0 < uid:
        pytest.skip("the helper refuses root-owned homes for an account")
    etc, home, state, keys = tmp_path / "etc", tmp_path / "home", tmp_path / "state", tmp_path / "etc/netops-admin/keys"
    for directory in (etc, home, state, keys, keys.parent):
        directory.mkdir(parents=True, exist_ok=True)
        directory.chmod(0o755)
    accounts = HostAccounts(etc, home)
    for name, value in (("HOME", home), ("ETC", etc), ("STATE", state), ("KEYS", keys),
                        ("MAIL", tmp_path / "mail"), ("run", accounts.run)):
        monkeypatch.setattr(linux_account_host, name, value)
    # every file of the private root belongs to the test's own UID (root and the account's UID on a host)
    owned_directory, owned_file = linux_account_host.directory, linux_account_host.read_file
    monkeypatch.setattr(linux_account_host, "directory",
                        lambda path, _uid, **options: owned_directory(path, uid, **options))
    monkeypatch.setattr(linux_account_host, "read_file", lambda name, parent, _uid: owned_file(name, parent, uid))
    monkeypatch.setattr(linux_account_host.os, "fchown", lambda *args, **options: None)
    line = b"ssh-ed25519 " + base64.b64encode(b"\x00\x00\x00\x0bssh-ed25519\x00\x00\x00\x20" + b"k" * 32)
    (keys / "work.pub").write_bytes(line + b"\n")
    (keys / "work.pub").chmod(0o644)
    shell = HelperShell(accounts, tmp_path)
    device = SimpleNamespace(accounts=(), protected={})

    def change(table, op, key, changes=None, original=None):
        item = SimpleNamespace(table=table, op=op, key=key, changes=changes or {},
                               endpoint_impact=None if op == "create" and original is None else key)
        planned = linux_accounts.plan(device, item, shell, shell, ("netops-admin", "netops-check"), original)
        guard = uuid.uuid4().hex
        (state / guard).mkdir()
        tx = SimpleNamespace(guard_id=guard, before_sha256=hashlib.sha256(planned.before).hexdigest())
        assert shell.run(shlex.join(["sudo", "-n", *shlex.split(linux_accounts.snapshot_command(tx, planned))]))[0] == 0
        assert shell.run(shlex.join(["sudo", "-n", *shlex.split(linux_accounts.apply_command(guard))]))[0] == 0
        assert linux_accounts.check(shell, planned.expect, hashlib.sha256(planned.after).hexdigest())
        return {"linux_change": {"restore": planned.restore, "expect": planned.expect}, "inverse": planned.inverse}

    user = change(USER, "create", LOGIN, {"shell": "/bin/sh"})
    assert (home / LOGIN).is_dir() and any(row[0] == LOGIN for row in accounts.rows("passwd"))
    key = change(KEY, "create", LOGIN + ":work")
    assert (home / LOGIN / ".ssh/authorized_keys").read_bytes() == (
        b"# netops-work begin\n" + line + b"\n# netops-work end\n")
    inverse = key["inverse"]
    change(KEY, inverse["op"], inverse["key"], inverse["changes"], original=key)
    assert not (home / LOGIN / ".ssh").exists(), "the undo removes the .ssh the key creation made"
    inverse = user["inverse"]
    change(USER, inverse["op"], inverse["key"], inverse["changes"], original=user)
    assert not (home / LOGIN).exists(), "the undo of the account deletes its empty home"
    assert not any(row[0] == LOGIN for row in accounts.rows("passwd") + accounts.rows("shadow"))
    assert any(" verify %s work " % LOGIN in command for command in shell.commands)


def test_a_spool_removed_during_the_listing_hides_no_other_owner(tmp_path, monkeypatch):
    mail, scandir = tmp_path / "mail", os.scandir
    monkeypatch.setattr(linux_account_host, "MAIL", mail)
    assert linux_account_host.spool_owners() == set(), "a host without the directory"
    mail.mkdir()
    for name in ("first", "second", "third"):
        (mail / name).write_bytes(b"")

    @contextlib.contextmanager
    def listed(path):
        with scandir(path) as entries:
            found = sorted(entries, key=lambda entry: entry.name)
        (mail / "first").unlink()
        yield iter(found)
    monkeypatch.setattr(linux_account_host.os, "scandir", listed)
    assert linux_account_host.spool_owners() == {os.getuid()}


# --- recovery through the helper ------------------------------------------------------------------------------------

def interrupted(runtime, fake, item, path):
    fake.kill_after = r"netops-write [0-9a-f]+ " + re.escape(path)
    with pytest.raises(Killed):
        approved(runtime, item)
    fake.log.clear()
    fake.check_log.clear()


def test_the_helper_is_checked_before_a_recovery_starts_it(runtime, fake, monkeypatch):
    interrupted(runtime, fake, request(USER, "create", LOGIN), "/etc/passwd")
    seen = []
    monkeypatch.setattr(accounts_module, "recover_check",
                        lambda writer, checker: seen.append((writer.check, checker.check, list(fake.log))))
    settled, = execute.recover(runtime, DEVICE)
    (writer, checker, before), = seen
    assert settled["result"] == "reverted" and (writer, checker) == (False, True)
    # before the check only the status of the guard is read
    assert len(before) == 1 and " netops-guard " in before[0] and len(fake.log) > 1
    clean(fake)


def test_a_helper_that_is_not_verified_is_not_started_by_a_recovery(runtime, fake, monkeypatch):
    interrupted(runtime, fake, request(USER, "create", LOGIN), "/etc/passwd")

    def refuse(writer, checker):
        raise api.Rejected(["the account helper is not verified"], reason_codes=["linux_account_helper"])
    monkeypatch.setattr(accounts_module, "recover_check", refuse)
    pending, = execute.recover(runtime, DEVICE)
    assert pending["result"] == "unknown" and pending["reason_codes"] == ["linux_account_helper"]
    assert len(fake.log) == 1 and " netops-guard " in fake.log[0] and fake.check_log == []
    record, = runtime.store.running(DEVICE)
    assert record["change_id"] == pending["change_id"] and fake.guard_units()


def test_a_recovery_of_another_family_does_not_ask_for_the_helper(runtime, fake, monkeypatch):
    interrupted(runtime, fake, request("ip-address", "create", "eth1:192.0.2.20/24"), "/etc/netplan/90-netops.yaml")
    monkeypatch.setattr(accounts_module, "recover_check", lambda writer, checker: pytest.fail("asked for the helper"))
    settled, = execute.recover(runtime, DEVICE)
    assert settled["result"] == "reverted"
    clean(fake)


# --- the installed helper --------------------------------------------------------------------------------------------

HELPER_PATH, VERIFIER_PATH = linux_accounts.HELPER, linux_accounts.VERIFIER
PROGRAMS = (HELPER_PATH, VERIFIER_PATH)


def program_starts(fake):
    """The commands of both accounts that start a helper program or the safeguard."""
    return [command for command in (*fake.log, *fake.check_log)
            if re.search(r"sudo -n /usr/local/libexec/|netops-fire|systemctl start", command)]


def refused(call, *args):
    with pytest.raises(Rejected) as caught:
        call(*args)
    return caught.value


def missing(fake, path):
    fake.path(path).unlink()


def symbolic_link(fake, path):
    target = fake.path(path)
    target.rename(target.with_name("moved"))
    target.symlink_to("moved")


def hard_link(fake, path):
    os.link(fake.path(path), fake.path(path + "-second"))


def directory_instead(fake, path):
    fake.path(path).unlink()
    fake.path(path).mkdir()


def file_mode(value):
    return lambda fake, path: fake.path(path).chmod(value)


def owned_by(uid, gid):
    return lambda fake, path: fake.update(owners={path: [uid, gid]})


def other_content(data):
    return lambda fake, path: fake_linux_accounts.install(fake.root, [path.rsplit("/", 1)[1]], data)


OUTDATED, UNSAFE = "linux_account_helper_outdated", "linux_account_helper_unsafe"
FAULTS = {
    "missing": (missing, OUTDATED), "older": (other_content(fake_linux_accounts.OLD_HELPER), OUTDATED),
    "replaced": (other_content(b"#!/bin/sh\nid\n"), OUTDATED), "symbolic link": (symbolic_link, UNSAFE),
    "hard link": (hard_link, UNSAFE), "directory": (directory_instead, UNSAFE), "owner": (owned_by(1001, 0), UNSAFE),
    "group": (owned_by(0, 100), UNSAFE), "group may write": (file_mode(0o775), UNSAFE),
    "others may write": (file_mode(0o757), UNSAFE), "not executable": (file_mode(0o644), UNSAFE),
}


@pytest.mark.parametrize("path", PROGRAMS)
@pytest.mark.parametrize("fault", FAULTS)
def test_a_helper_that_is_not_the_installed_product_is_never_started(runtime, fake, fault, path):
    change, code = FAULTS[fault]
    change(fake, path)
    for item in (request(USER, "create", LOGIN), request(KEY, "create", LOGIN + ":work")):
        found = refused(execute.preview, runtime, DEVICE, item)
        assert found.reason_codes == [code]
        # the text names the file and the command that updates it
        assert path + " is " in found.reasons[0] and "mv -T %s.new %s" % (path, path) in found.reasons[0]
    assert program_starts(fake) == [] and device_writes(fake) == [] and fake_linux_accounts.started(fake.root) == []
    row, = [row for row in readiness.doctor(runtime, DEVICE)["checks"] if row["check"] == "account helper"]
    assert row["status"] != "ok" and program_starts(fake) == []
    # the other tables go on
    assert approved(runtime, request("ip-address", "create", "eth1:192.0.2.20/24"))["result"] == "confirmed"


def no_parent(fake):
    for name in ("netops-linux-account", "netops-linux-verify"):
        fake.path(linux_accounts.DIRECTORY + "/" + name).unlink()
    fake.path(linux_accounts.DIRECTORY).rmdir()


def linked_parent(fake):
    directory = fake.path("/usr/local/libexec")
    directory.rename(fake.path("/usr/local/other"))
    directory.symlink_to("other")


def file_as_parent(fake):
    no_parent(fake)
    fake.path("/usr/local/libexec").write_text("")


@pytest.mark.parametrize(("change", "code"), [
    (no_parent, OUTDATED), (linked_parent, UNSAFE), (file_as_parent, UNSAFE),
    (lambda fake: fake.path("/usr/local/libexec").chmod(0o775), UNSAFE),
    (lambda fake: fake.path("/usr/local").chmod(0o757), UNSAFE),
    (lambda fake: fake.update(owners={"/usr": [1001, 0]}), UNSAFE),
    (lambda fake: fake.update(owners={"/": [1001, 0]}), UNSAFE),
    # an unsafe directory goes before the missing file
    (lambda fake: (no_parent(fake), fake.path("/usr/local").chmod(0o775)), UNSAFE)])
def test_the_directories_of_the_helper_belong_to_root(runtime, fake, change, code):
    change(fake)
    assert refused(execute.preview, runtime, DEVICE, request(USER, "create", LOGIN)).reason_codes == [code]
    assert program_starts(fake) == []


def test_a_directory_with_more_links_is_accepted(runtime, fake):
    fake.path("/usr/local/libexec/other").mkdir()
    assert fake.path("/usr/local/libexec").stat().st_nlink != 1
    assert execute.preview(runtime, DEVICE, request(USER, "create", LOGIN))["result"] == "ready"


def test_a_failed_read_of_the_installation_is_no_plan():
    for answer in ("", "[]", "{}", '{"netops-linux-account": {"rows": 1}}'):
        shell = SimpleNamespace(run=lambda command, answer=answer: (0, answer, ""))
        assert refused(linux_accounts._require_helper, shell, PROGRAMS).reason_codes == ["linux_account_read_failed"]


# --- the rule of the check account -----------------------------------------------------------------------------------

@pytest.mark.parametrize(("entries", "program"), [
    ([NEW], VERIFIER_PATH), ([OLD], HELPER_PATH), ([OLD, NEW], VERIFIER_PATH)])
def test_change_undo_and_recovery_use_the_one_allowed_program(runtime, fake, entries, program):
    fake.update(check_sudo=[NETPLAN_ENTRY, *entries])
    if program == HELPER_PATH:
        missing(fake, VERIFIER_PATH)  # the older rule needs only the first file
    created = approved(runtime, request(USER, "create", LOGIN))
    assert created["result"] == "confirmed"
    staged_key(fake)
    key = LOGIN + ":work"
    added = approved(runtime, request(KEY, "create", key))
    assert undo(runtime, added, key)["result"] == undo(runtime, created, LOGIN)["result"] == "confirmed"
    fake.kill_after = r"netops-write [0-9a-f]+ /etc/passwd"
    with pytest.raises(Killed):
        approved(runtime, request(USER, "create", LOGIN, request_id="req-interrupted"))
    settled, = execute.recover(runtime, DEVICE)
    assert settled["result"] == "reverted" and LOGIN not in fake.state["accounts"]
    asked = {command.split()[2] for command in fake.check_log
             if command.startswith("sudo -n /usr/local/libexec/")}
    assert asked == {program}
    row, = [row for row in readiness.doctor(runtime, DEVICE)["checks"] if row["check"] == "account helper"]
    assert row["status"] == "ok"
    clean(fake)


@pytest.mark.parametrize(("state", "code"), [
    ({"check_sudo": [NETPLAN_ENTRY]}, "linux_account_verify_unavailable"),
    # sudo 1.9.9 lists the rule and refuses the call
    ({"check_sudo": [NETPLAN_ENTRY, OLD], "sudo_without_regex": True}, "linux_account_verify_unavailable"),
    # a failure of the new rule never falls back to the older one
    ({"check_sudo": [NETPLAN_ENTRY, OLD, NEW], "fail": True}, "linux_account_read_failed")])
def test_a_check_account_without_a_working_rule_is_refused(runtime, fake, monkeypatch, state, code):
    fail = state.get("fail")
    fake.update(**{name: value for name, value in state.items() if name != "fail"})
    if fail:
        original = fake.run_command

        def denied(*args, **options):
            result = original(*args, **options)
            if VERIFIER_PATH + " verify" in args[5]:
                result.rc, result.stdout = 1, b""
            return result
        monkeypatch.setattr(access.ssh, "run_command", denied)
    found = refused(execute.preview, runtime, DEVICE, request(USER, "create", LOGIN))
    assert found.reason_codes == [code] and device_writes(fake) == []
    if code == "linux_account_verify_unavailable":
        assert found.reasons[0].endswith("ALL=(root) NOPASSWD: " + VERIFIER_PATH)
    else:
        assert not [command for command in fake.check_log if HELPER_PATH + " " in command and "sudo -n" in command]
    row, = [row for row in readiness.doctor(runtime, DEVICE)["checks"] if row["check"] == "account helper"]
    assert row["status"] != "ok"


def test_the_doctor_of_a_host_without_the_helper_has_no_row(runtime, fake):
    no_parent(fake)
    assert not [row for row in readiness.doctor(runtime, DEVICE)["checks"] if row["check"] == "account helper"]


# --- a helper replaced between the change and the recovery -----------------------------------------------------------

REPLACED = {"content": FAULTS["replaced"], "owner": FAULTS["owner"], "missing": FAULTS["missing"]}


def helper_restored(fake):
    fake.update(owners={})
    fake_linux_accounts.install(fake.root)


@pytest.mark.parametrize("fault", REPLACED)
@pytest.mark.parametrize("fired", [False, True])
def test_a_replaced_helper_leaves_the_recovery_open(runtime, fake, fault, fired):
    change, code = REPLACED[fault]
    interrupted(runtime, fake, request(USER, "create", LOGIN), "/etc/passwd")
    change(fake, HELPER_PATH)
    if fired:
        fake.advance(200)  # the safeguard runs by itself
        assert fake.guard_units() == []
    if fired and fault != "owner":
        # the safeguard could not start the helper: its failed return is only reported, at once and without the helper
        settled, = execute.recover(runtime, DEVICE)
        assert settled["result"] == "revert-failed" and "reasons" not in settled
        assert LOGIN in fake.state["accounts"] and program_starts(fake) == []
        return
    for _attempt in range(2):
        pending, = execute.recover(runtime, DEVICE)
        assert pending["result"] == "unknown" and pending["reason_codes"] == [code]
        # the text names the command that updates the file; the journal keeps it
        assert "mv -T %s.new %s" % (HELPER_PATH, HELPER_PATH) in pending["reasons"][0]
        assert runtime.store.running(DEVICE)[0]["reasons"] == pending["reasons"]
        # and beside it the command that decides the open change
        assert pending["reason"] == linux_admin.UNDECIDED and "admin recover" in pending["reason"]
        assert [record["change_id"] for record in runtime.store.running(DEVICE)] == [pending["change_id"]]
    assert program_starts(fake) == [] and bool(fake.guard_units()) is not fired
    fake.update(cut=True)
    pending, = execute.recover(runtime, DEVICE)
    assert pending["result"] == "unknown" and pending["reason_codes"] != [code]
    assert HELPER_PATH not in json.dumps(pending.get("reasons", [])), "the text of the refusal before is gone"
    fake.update(cut=False)
    helper_restored(fake)
    settled, = execute.recover(runtime, DEVICE)
    # the owner alone does not stop the safeguard, which has then returned the account
    assert settled["result"] == "reverted" and "reasons" not in settled
    assert LOGIN not in fake.state["accounts"]


def test_each_recovery_says_only_what_stops_it_now(runtime, fake):
    # the refusal of the helper and the script that cannot run have texts of their own; neither outlives its recovery
    interrupted(runtime, fake, request(USER, "create", LOGIN), "/etc/passwd")
    name, = fake.staged()
    script = fake.path("/var/lib/netops-admin/%s/restore" % name)
    original = script.read_text()

    def recovered():
        pending, = execute.recover(runtime, DEVICE)
        assert pending["result"] == "unknown" and runtime.store.running(DEVICE) == [pending]
        return pending
    for _round in range(2):
        missing(fake, HELPER_PATH)
        pending = recovered()
        assert pending["reason"] == linux_admin.UNDECIDED and pending["reason_codes"] == [OUTDATED]
        assert HELPER_PATH in pending["reasons"][0]
        helper_restored(fake)
        fake.update(masked=True)
        script.write_text("exit 7\n")
        pending = recovered()
        assert pending["reason"] == linux_admin.STUCK % (7, "/var/lib/netops-admin/" + name)
        assert pending["reason_codes"] == ["linux_recovery_required"] and "reasons" not in pending
    script.write_text(original)
    settled, = execute.recover(runtime, DEVICE)
    assert settled["result"] == "reverted" and "reasons" not in settled and LOGIN not in fake.state["accounts"]
    clean(fake)


@pytest.mark.parametrize("fault", ["missing", "replaced"])
@pytest.mark.parametrize(("table", "op"), [(USER, "create"), (USER, "update"), (KEY, "create"), (KEY, "delete")])
def test_a_return_that_failed_without_the_helper_is_closed_without_it(runtime, fake, table, op, fault):
    # only the removed line of a key is nowhere but in the saved state of the safeguard, so only that state stays
    key = LOGIN if table == USER else LOGIN + ":work"
    if (table, op) != (USER, "create"):
        approved(runtime, request(USER, "create", LOGIN))
        line = staged_key(fake)
    if op == "delete":
        approved(runtime, request(KEY, "create", key))
        missing(fake, "/etc/netops-admin/keys/work.pub")
    impact = {"endpoint_impact": key} if op != "create" else {}
    interrupted(runtime, fake, request(table, op, key, {"locked": "locked"} if op == "update" else {}, **impact), "/")
    FAULTS[fault][0](fake, HELPER_PATH)
    pending, = execute.recover(runtime, DEVICE)
    assert pending["reason_codes"] == [OUTDATED] and pending["reasons"] and fake.guard_units()
    fake.advance(200)  # the safeguard runs by itself, without a helper that returns the account
    # the failure is journaled, then the session is lost during the cleanup
    fake.hooks.append((re.escape(reads.STAGED), lambda: fake.hooks.append((
        "netops-guard", lambda: fake.update(cut=True)))))
    pending, = execute.recover(runtime, DEVICE)
    assert pending["result"] == "unknown" and pending["reason"] == linux_admin.UNCLEANED, pending
    assert "reasons" not in pending and pending["linux_transaction"]["phase"] == "revert-failed"
    fake.update(cut=False)
    settled, = execute.recover(runtime, DEVICE)
    assert settled["result"] == "revert-failed" and settled["reason_codes"] == ["linux_revert_failed"], settled
    assert "reasons" not in settled and program_starts(fake) == [] and fake.guard_units() == []
    directory = "/var/lib/netops-admin/" + settled["change_id"]
    assert (settled["reason"] == linux_admin.KEPT % directory) is (op == "delete")
    assert fake.staged() == ([settled["change_id"]] if op == "delete" else [])
    if op == "delete":
        assert fake.path(directory + "/key").read_bytes() == line
        assert fake.linux_command("sudo -n /bin/sh -c " + shlex.quote(settled["reason"].split("as root: ")[1]))[0] == 0
    assert execute.recover(runtime, DEVICE) == [] and runtime.store.blocked(DEVICE) is not None
    helper_restored(fake)
    assert execute.unblock(runtime, DEVICE, "repaired by hand") is True
    assert execute.preview(runtime, DEVICE, request(USER, "create", "another"))["result"] == "ready"
    clean(fake)


def test_a_journal_of_the_previous_release_settles_after_the_update(runtime, fake):
    # the journal and the files of the safeguard are those that 1.0.26 wrote; its safeguard returned the account
    journal = json.loads(JOURNAL_1_0_26.read_text())
    record = journal["record"]
    account = record["linux_change"]["restore"]["state"]["account"]
    fake.update(check_sudo=[NETPLAN_ENTRY, OLD], accounts={LOGIN: account})
    fake.path("/home/" + LOGIN).mkdir(parents=True)
    guard = fake.path("/var/lib/netops-admin/" + record["change_id"])
    guard.mkdir(parents=True)
    for name, text in journal["guard"].items():
        (guard / name).write_text(text)
    missing(fake, VERIFIER_PATH)
    fake_linux_accounts.install(fake.root, ["netops-linux-account"], fake_linux_accounts.OLD_HELPER)
    runtime.store.save(record)
    pending, = execute.recover(runtime, DEVICE)
    assert pending["result"] == "unknown" and pending["reason_codes"] == [OUTDATED]
    fake_linux_accounts.install(fake.root)
    fake.update(check_sudo=[NETPLAN_ENTRY, NEW])
    settled, = execute.recover(runtime, DEVICE)
    assert settled["result"] == "reverted" and program_starts(fake)
    assert settled["change_id"] == record["change_id"] and fake.state["accounts"] == {LOGIN: account}
    clean(fake)


# --- the helper's own check before the confirmation -------------------------------------------------------------------

def ready_calls(fake):
    return [command for command in fake.log if re.fullmatch(r"sudo -n %s ready [0-9a-f]{32}" % HELPER_PATH, command)]


def with_labels(fake, answer=(0, "", "")):
    """A host with SELinux whose restorecon -n -v gives this answer."""
    fake.path("/enforce").write_text("1")
    fake.update(restorecon=answer)


def account_with_staged_key(runtime, fake):
    assert approved(runtime, request(USER, "create", LOGIN))["result"] == "confirmed"
    staged_key(fake)
    fake.log.clear()


@pytest.mark.parametrize("labels", [False, True])
def test_a_new_account_and_its_key_are_confirmed_after_the_real_helper_is_ready(runtime, fake, labels):
    if labels:
        with_labels(fake)
    for table, key in ((USER, LOGIN), (KEY, LOGIN + ":work")):
        if table == KEY:
            staged_key(fake)
        fake.log.clear()
        record = approved(runtime, request(table, "create", key))
        assert record["result"] == "confirmed", record
        assert ready_calls(fake) == ["sudo -n " + linux_accounts.ready_command(record["change_id"])]
        # the question goes before the new logins and the confirmation
        order = [next(i for i, command in enumerate(fake.log) if re.search(pattern, command)) for pattern in (
            " ready [0-9a-f]{32}$", "^id -un && ", "^sudo -n /bin/sh .*netops-confirm")]
        assert order == sorted(order)
    clean(fake)


NOT_READY = {
    "home of another owner": lambda fake: fake.update(owners={"/home/" + LOGIN: [0, 0]}),
    "home the group may write": lambda fake: fake.path("/home/" + LOGIN).chmod(0o770),
    "wrong label": lambda fake: with_labels(fake, (0, "Would relabel /home/%s\n" % LOGIN, "")),
}
KEY_NOT_READY = {
    "file of another owner": lambda fake: fake.update(owners={"/home/%s/.ssh/authorized_keys" % LOGIN: [0, 0]}),
    ".ssh the group may write": lambda fake: fake.path("/home/%s/.ssh" % LOGIN).chmod(0o770),
}


@pytest.mark.parametrize(("table", "fault"), [*((USER, name) for name in NOT_READY), *(
    (KEY, name) for name in (*NOT_READY, *KEY_NOT_READY))])
def test_a_change_the_real_helper_does_not_call_ready_is_returned_at_once(runtime, fake, table, fault):
    if table == KEY:
        account_with_staged_key(runtime, fake)
    spoil = {**NOT_READY, **KEY_NOT_READY}[fault]
    fake.hooks.append((" ready [0-9a-f]{32}$", lambda: spoil(fake)))
    # only the last check fails: the state of the account is the planned one, so the verification before it passes
    fake.hooks.append(("netops-fire", lambda: (fake.update(owners={}), [
        path.chmod(0o700) for path in fake.path("/home/" + LOGIN).rglob("*")])))
    before = fake.clock
    record = approved(runtime, request(table, "create", LOGIN if table == USER else LOGIN + ":work"))
    assert record["result"] == "reverted" and record["reason_codes"] == ["linux_account_not_ready"], record
    assert len(ready_calls(fake)) == 1 and any("netops-fire" in command for command in fake.log)
    assert fake.clock - before < 180, "the return does not wait for the timer"
    assert not any(re.search("^sudo -n /bin/sh .*netops-confirm", command) for command in fake.log)
    assert (LOGIN in fake.state["accounts"]) is (table == KEY) and not fake.path("/home/%s/.ssh" % LOGIN).exists()
    clean(fake)


# --- readiness, secrets and systems ----------------------------------------------------------------------------------

def test_the_ready_command_names_the_full_path_and_answers_on_the_host(runtime, fake):
    guard = "a" * 32
    assert linux_accounts.ready_command(guard) == "%s ready %s" % (HELPER_PATH, guard)
    seen = []
    fake.hooks.append(("netops-confirm", lambda: seen.append(fake.linux_command(
        "sudo -n " + linux_accounts.ready_command(fake.staged()[0])))))
    assert approved(runtime, request(USER, "create", LOGIN))["result"] == "confirmed"
    assert seen == [(0, "ready\n", "")]


def test_no_secret_of_the_host_reaches_the_admin(runtime, fake, tmp_path):
    canary = "CANARY-SECRET-1027"
    approved(runtime, request(USER, "create", LOGIN))
    staged_key(fake)
    path = fake.path("/home/%s/.ssh/authorized_keys" % LOGIN)
    path.parent.mkdir()
    path.write_text("# %s\n" % canary)
    key = LOGIN + ":work"
    added = approved(runtime, request(KEY, "create", key))
    assert added["result"] == "confirmed" and canary in path.read_text()
    missing(fake, HELPER_PATH)
    found = refused(execute.preview_undo, runtime, added["change_id"], "return")
    stored = [item.read_text() for item in tmp_path.rglob("*") if item.is_file() and item.suffix in (".json", ".jsonl")
              and "device" not in item.parts]
    assert stored and canary not in "".join((*stored, json.dumps(added), *found.reasons))


ROWS = {("ubuntu", "26.04", "netplan"), ("ubuntu", "24.04", "netplan"), ("ubuntu", "22.04", "netplan"),
        ("debian", "13", "netplan"), ("debian", "13", "networkd"),
        ("debian", "13", "ifupdown"), ("debian", "12", "networkd"), ("fedora", "45", "networkmanager"),
        ("fedora", "44", "networkmanager"), ("raspberry-pi-os", "13", "networkmanager"),
        ("proxmox-ve", "9", "ifupdown2")}


def test_the_supported_systems_are_exactly_the_measured_ones():
    assert set(linux_accounts.SUPPORTED) == ROWS


@pytest.mark.parametrize("row", sorted(ROWS))
def test_every_supported_system_allows_both_tables_and_the_rule(row):
    support, system = plugin_host.lx_layer("plan.support"), plugin_host.lx_layer("identity.system")
    name, major, manager = row
    found = system.System(name, major + ".1", major)
    assert support.supported(found, manager, USER) == {"create", "update"}
    assert support.supported(found, manager, KEY) == {"create", "delete"}
    assert NEW in linux_admin.allowed_entries(system.Host({}, found, manager))
    other = system.System(name, "99.1", "99")
    assert not support.supported(other, manager, USER)
