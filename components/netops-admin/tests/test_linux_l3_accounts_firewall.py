"""Preview, apply, undo and recovery of Linux local accounts, key blocks and inet netops."""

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

from fake_linux import FIXTURES, Killed
from netops_admin import access, exec_linux, execute, linux_account_host, linux_accounts, linux_admin, linux_firewall
from netops_admin.errors import Rejected
from test_linux_admin import DEVICE, NETPLAN, approved, clean, device_writes, enrolled, fake, request, runtime

USER, KEY, FIREWALL = linux_accounts.USER, linux_accounts.KEY, linux_firewall.TABLE
LOGIN = "testuser"
RULE = {"source": "192.0.2.0/24", "destination": "203.0.113.9", "protocol": "tcp", "port": 443, "verdict": "accept"}


def undo(runtime, record, key):
    preview = execute.preview_undo(runtime, record["change_id"], "return", issue=True, endpoint_impact=key)
    return execute.undo(runtime, record["change_id"], "return", preview["plan_sha256"], endpoint_impact=key)


def staged_key(fake, ident="work", fill=b"k"):
    blob = b"\x00\x00\x00\x0bssh-ed25519\x00\x00\x00\x20" + fill * 32
    line = b"ssh-ed25519 " + base64.b64encode(blob)
    path = fake.path("/etc/netops-admin/keys")
    path.mkdir(parents=True, exist_ok=True)
    (path / (ident + ".pub")).write_bytes(line + b"\n")
    return line


@pytest.mark.parametrize("item", [request(USER, "create", LOGIN), request(KEY, "create", LOGIN + ":work"),
                                  request(FIREWALL, "create", "web", RULE)])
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
    with pytest.raises(ValueError):
        linux_account_host.write_keys("someone", "work", found, None, b"", "none")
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


def test_nft_json_from_ubuntu():
    captured = linux_firewall.parse_table((FIXTURES / "nft-list-netops.json").read_text())
    assert captured == {"web": linux_firewall.rule(RULE), "z-dns": {
        "source": "2001:db8:1::/64", "destination": "2001:db8:2::1/128", "protocol": "udp", "port": 53,
        "verdict": "drop"}}
    assert linux_firewall.parse_file(linux_firewall.render(captured)) == captured


def test_firewall_only_changes_own_table_and_undo(runtime, fake):
    fake.update(other_table={"foreign": "preserve"})
    created = approved(runtime, request(FIREWALL, "create", "web", RULE))
    assert created["result"] == "confirmed"
    assert linux_firewall.parse_file(fake.read(linux_firewall.FILE)) == fake.state["nft"]
    assert linux_firewall.LIST in fake.check_log
    assert any("netops-nft-check" in cmd for cmd in fake.log)
    assert not any("flush" in cmd for cmd in fake.log)
    assert undo(runtime, created, "web")["result"] == "confirmed"
    assert fake.state["nft"] == {} and fake.read(linux_firewall.FILE) is None
    assert fake.state["other_table"] == {"foreign": "preserve"}
    clean(fake)


@pytest.mark.parametrize("source", ("203.0.113.50", "203.0.113.51", "203.0.113.0/24"))
def test_firewall_refuses_drop_covering_either_management_peer(runtime, fake, source):
    with pytest.raises(Rejected) as exc:
        execute.preview(runtime, DEVICE, request(FIREWALL, "create", "block", dict(RULE, source=source, port=22,
                                                                                 verdict="drop"), endpoint_impact="block"))
    assert exc.value.reason_codes == ["linux_nft_management"]
    clean(fake)


def test_firewall_rejects_foreign_live_change_before_undo(runtime, fake):
    record = approved(runtime, request(FIREWALL, "create", "web", RULE))
    fake.update(nft={"web": linux_firewall.rule(dict(RULE, port=8443))})
    with pytest.raises(Rejected) as exc:
        execute.preview_undo(runtime, record["change_id"], "return", endpoint_impact="web")
    assert exc.value.reason_codes == ["linux_nft_foreign"]


@pytest.mark.parametrize("table", (USER, FIREWALL))
def test_verification_failure_uses_safeguard(runtime, fake, table):
    if table == USER:
        fake.update(account_check_failed=[LOGIN])
        change = request(USER, "create", LOGIN)
    else:
        fake.update(nft_check_failed=True)
        change = request(FIREWALL, "create", "web", RULE)
    result = approved(runtime, change)
    assert result["result"] == "reverted" and result["reason_codes"] == ["linux_verification_failed"]
    assert LOGIN not in fake.state.get("accounts", {}) and not fake.state.get("nft")
    clean(fake)


@pytest.mark.parametrize("table", (USER, FIREWALL))
def test_sigkill_leaves_safeguard_to_restore_before_recover(runtime, fake, table):
    if table == USER:
        item = request(USER, "create", LOGIN)
        fake.kill_after = r"netops-write [0-9a-f]+ /etc/passwd"
    else:
        item = request(FIREWALL, "create", "web", RULE)
        fake.kill_after = r"netops-write [0-9a-f]+ /etc/nftables.d/netops.nft"
    with pytest.raises(Killed):
        approved(runtime, item)
    fake.advance(200)
    recovered = execute.recover(runtime, DEVICE)
    assert len(recovered) == 1 and recovered[0]["result"] == "reverted"
    assert LOGIN not in fake.state.get("accounts", {}) and not fake.state.get("nft")
    clean(fake)


@pytest.mark.parametrize("setting,code", [("nft_invalid", "linux_nft_invalid"), ("nft_boot_unverified", "linux_nft_boot_unverified")])
def test_firewall_preflight_failure_refuses_without_write(runtime, fake, setting, code):
    fake.update(**{setting: True})
    with pytest.raises(Rejected) as exc:
        execute.preview(runtime, DEVICE, request(FIREWALL, "create", "web", RULE))
    assert exc.value.reason_codes == [code]
    clean(fake)


@pytest.mark.parametrize(("fault", "code"), [
    ("file", "linux_dropin_foreign"), ("live", "linux_nft_foreign"), ("session", "linux_management_unknown"),
])
def test_firewall_refuses_unreadable_file_table_or_session(runtime, fake, monkeypatch, fault, code):
    if fault == "file":
        path = fake.path(linux_firewall.FILE)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(b"\xff")

    def corrupted_reply(address, port, login, credential, host_key_line, query, **options):
        result = fake.run_command(address, port, login, credential, host_key_line, query, **options)
        if fault == "live" and query == linux_firewall.LIST:
            fixture = json.loads((FIXTURES / "nft-list-netops.json").read_text())
            fixture["nftables"][0]["metainfo"]["json_schema_version"] = 0
            result.rc = 0
            result.stdout = json.dumps(fixture).encode()
        if fault == "session" and query == exec_linux.SESSION:
            result.stdout = result.stdout.rsplit(b" ", 1)[0] + b" 65536\n"
        return result

    monkeypatch.setattr(access.ssh, "run_command", corrupted_reply)
    with pytest.raises(Rejected) as refused:
        execute.preview(runtime, DEVICE, request(FIREWALL, "create", "web", RULE))
    assert refused.value.reason_codes == [code]
    assert device_writes(fake) == []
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


@pytest.mark.parametrize(("path", "item"), [
    (NETPLAN, request("ip-address", "create", "eth1:192.0.2.20/24")),
    (linux_firewall.FILE, request(FIREWALL, "create", "web", RULE)),
])
def test_unreadable_drop_in_digest_cannot_confirm_a_write(runtime, fake, monkeypatch, path, item):
    check_file = linux_admin.check_file_command(path)

    def truncated_digest(address, port, login, credential, host_key_line, query, **options):
        result = fake.run_command(address, port, login, credential, host_key_line, query, **options)
        if query == check_file and fake.read(path) is not None:
            result.stdout = result.stdout[:10]
        return result

    monkeypatch.setattr(access.ssh, "run_command", truncated_digest)
    result = approved(runtime, item)

    assert result["result"] == "reverted" and result["reason_codes"] == ["linux_verification_failed"]
    assert fake.read(path) is None
    clean(fake)


def test_failed_firewall_verify_restores_previous_nonempty_table(runtime, fake):
    assert approved(runtime, request(FIREWALL, "create", "web", RULE))["result"] == "confirmed"
    previous_file = fake.read(linux_firewall.FILE)
    previous_table = fake.state["nft"]
    fake.update(nft_check_missing_rule="new")
    result = approved(runtime, request(FIREWALL, "create", "new", dict(RULE, port=444)))
    assert result["result"] == "reverted"
    assert fake.state["nft"] == previous_table and fake.read(linux_firewall.FILE) == previous_file
    clean(fake)


@pytest.mark.parametrize("source", (17, "fe80::1%scope", "0.0.0.0/0"))
def test_firewall_rejects_noncanonical_selectors(runtime, source):
    with pytest.raises(Rejected) as exc:
        execute.preview(runtime, DEVICE, request(FIREWALL, "create", "web", dict(RULE, source=source)))
    assert exc.value.reason_codes == ["linux_request_invalid"]


# --- the last review round of Admin Linux (family findings 1, 3, 4, 7 and the unverified write of Change) ---------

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


def test_the_nftables_write_is_the_rendered_ruleset_not_json(runtime, fake):
    record = approved(runtime, request(FIREWALL, "create", "web", RULE))
    assert record["result"] == "confirmed"
    data = fake.read(linux_firewall.FILE)
    assert data == base64.b64decode(record["linux_change"]["after"]) == linux_firewall.render(fake.state["nft"])
    assert not data.lstrip().startswith(b"{")
    undo(runtime, record, "web")
    clean(fake)


def test_the_check_account_reads_only_a_match_of_the_expected_state(runtime, fake):
    # family finding 7: the check account's helper rule answers only whether the state has the expected digest; it
    # never reads the home contents, the password field or the digest of other authorized_keys lines
    approved(runtime, request(USER, "create", LOGIN))
    staged_key(fake)
    approved(runtime, request(KEY, "create", LOGIN + ":work"))
    helper = [command for command in fake.check_log if command.startswith("sudo -n " + linux_accounts.HELPER)]
    assert helper and all(re.fullmatch(r"sudo -n %s verify %s (-|work) [0-9a-f]{64}" % (
        re.escape(linux_accounts.HELPER), LOGIN), command) for command in helper), helper
    rc, out, _err = fake.linux_command("sudo -n %s inspect %s -" % (linux_accounts.HELPER, LOGIN), check=True)
    assert rc != 0 and "has_data" not in out
    assert linux_admin.CHECK_ACCOUNT_VERIFY.endswith(" ^verify [a-z_][a-z0-9_-]* (-|[a-z][a-z0-9_-]*) [0-9a-f]{64}$")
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

    def run(self, *args, allow=(0,)):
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

    def __init__(self, accounts):
        self.accounts, self.commands = accounts, []

    def run(self, command):
        self.commands.append(command)
        args = shlex.split(command)
        if args[:2] == ["getent", "passwd"]:
            row = self.accounts.run("/usr/bin/getent", "passwd", args[2], allow=(0, 2))
            return (0, row + "\n", "") if row else (2, "", "")
        assert args[:3] == ["sudo", "-n", linux_accounts.HELPER], command
        out = io.StringIO()
        try:
            with contextlib.redirect_stdout(out):
                linux_account_host.main(args[3:])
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
    for name, value in (("HOME", home), ("ETC", etc), ("STATE", state), ("KEYS", keys), ("run", accounts.run)):
        monkeypatch.setattr(linux_account_host, name, value)
    # every file of the private root belongs to the test's own UID (root and the account's UID on a host)
    owned_directory, owned_file = linux_account_host.directory, linux_account_host.read_file
    monkeypatch.setattr(linux_account_host, "directory",
                        lambda path, _uid, **options: owned_directory(path, uid, **options))
    monkeypatch.setattr(linux_account_host, "read_file", lambda name, parent, _uid: owned_file(name, parent, uid))
    monkeypatch.setattr(linux_account_host.os, "chown", lambda *args, **options: None)
    monkeypatch.setattr(linux_account_host.os, "fchown", lambda *args, **options: None)
    line = b"ssh-ed25519 " + base64.b64encode(b"\x00\x00\x00\x0bssh-ed25519\x00\x00\x00\x20" + b"k" * 32)
    (keys / "work.pub").write_bytes(line + b"\n")
    (keys / "work.pub").chmod(0o644)
    shell = HelperShell(accounts)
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
