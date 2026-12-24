"""The account helper of the host itself (linux_account_host): its two entries, the state it accepts before a
confirmation, the mail spool of a new account and the SELinux labels. The real program runs on a private root; only
the commands of the system (useradd, getent, restorecon) are simulated."""

from __future__ import annotations

import base64
import json
import os
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

from netops_core.plugins.lx.adapter import linux_account_host as helper
from test_linux_accounts import JOURNAL_1_0_26, LOGIN, HostAccounts

WRITE, VERIFY = "/usr/local/libexec/netops-linux-account", "/usr/local/libexec/netops-linux-verify"
GUARD = "a" * 32
BLOB = b"\x00\x00\x00\x0bssh-ed25519\x00\x00\x00\x20" + b"k" * 32
LINE = b"ssh-ed25519 " + base64.b64encode(BLOB)
CANARY = "CANARY-SECRET-1027"
OPTIONS = helper.options


class Host(HostAccounts):
    """HostAccounts with a mail spool directory and restorecon; labels are wrong until restorecon sets them."""

    def __init__(self, root):
        self.root = root
        etc, home = root / "etc", root / "home"
        for directory in (etc / "netops-admin/keys", home, root / "mail", root / "state" / GUARD):
            directory.mkdir(parents=True)
        for directory in (root, etc, etc / "netops-admin", etc / "netops-admin/keys", home, root / "mail"):
            directory.chmod(0o755)
        super().__init__(etc, home)
        (etc / "netops-admin/keys/work.pub").write_bytes(LINE + b"\n")
        (etc / "netops-admin/keys/work.pub").chmod(0o644)
        self.defaults = "GROUP=100\nHOME=/home\nCREATE_MAIL_SPOOL=no"
        self.spool = lambda path: path.write_bytes(b"")
        self.mail_gid = os.getgid()
        self.relabelled, self.checked = [], []
        self.restorecon = (0, "", "")
        self.calls = []

    def process(self, args, **options):
        """subprocess.run of the helper: what its own run() accepts is part of the tests."""
        assert options == {"text": True, "capture_output": True, "check": False}
        if args[0] == "/usr/sbin/restorecon":
            check = args[1:3] == ("-n", "-v")
            (self.checked if check else self.relabelled).append(
                [str(Path(path).relative_to(self.root)) for path in args[3 if check else 1:]])
            if self.restorecon is None:
                raise FileNotFoundError(args[0])
            return subprocess.CompletedProcess(args, *self.restorecon)
        out = self.run(*args, allow=(0, 2))
        missing = args[:2] == ("/usr/bin/getent", "passwd") and not out
        return subprocess.CompletedProcess(args, 2 if missing else 0, out, "")

    def run(self, *args, allow=(0,)):
        self.calls.append(args)
        if args == ("/usr/sbin/useradd", "-D"):
            return self.defaults
        if args == ("/usr/bin/getent", "group", "mail"):
            return "mail:x:%d:" % self.mail_gid
        answer = super().run(*args, allow=allow)
        if args[0] == "/usr/sbin/useradd" and "CREATE_MAIL_SPOOL=yes" in self.defaults:
            path = self.root / "mail" / args[-1]
            if not path.exists():
                self.spool(path)
        return answer

    @property
    def user(self):
        return self.root / "home" / LOGIN

    @property
    def keys(self):
        return self.user / ".ssh/authorized_keys"

    def selinux(self):
        (self.root / "enforce").write_text("1")

    def files(self):
        """Every file of the root with its content and mode."""
        return {str(path): (path.lstat().st_mode, path.read_bytes() if path.is_file() else None)
                for path in self.root.rglob("*")}


@pytest.fixture
def host(tmp_path, monkeypatch):
    uid = os.getuid()
    if not uid:
        pytest.skip("the helper refuses root-owned homes for an account")
    host = Host(tmp_path / "root")
    for name, value in (("HOME", host.root / "home"), ("ETC", host.root / "etc"), ("STATE", host.root / "state"),
                        ("KEYS", host.root / "etc/netops-admin/keys"), ("MAIL", host.root / "mail"),
                        ("SELINUX", host.root / "enforce"), ("subprocess", SimpleNamespace(run=host.process))):
        # raising=False: the constants that the helper before 1.0.27 does not have
        monkeypatch.setattr(helper, name, value, raising=False)
    # every file of the private root belongs to the UID of the test; the account gets that UID and its group
    host.foreign = set()
    directory, read_file = helper.directory, helper.read_file

    def owned(path, _uid, **options):
        return directory(path, -1 if str(path) in host.foreign else uid, **options)
    monkeypatch.setattr(helper, "directory", owned)
    monkeypatch.setattr(helper, "read_file", lambda name, parent, _uid: read_file(
        name, parent, -1 if str(name) in host.foreign else uid))
    monkeypatch.setattr(helper, "options", lambda name: {
        "uid": uid, "gid": os.getgid(), "home_exists": os.path.lexists(helper.HOME / name)})
    return host


def call(*args, program=WRITE):
    """The exit status of the program for main(), as its last lines decide it."""
    try:
        helper.main(program, list(args))
    except Exception:
        return 1
    return 0


def state(key="-"):
    return helper.inspect(LOGIN, key, candidate=False)["state"]


def stage(after, key="-", **fields):
    before = state(key)
    spec = {"name": LOGIN, "key": key, "before": helper.digest(helper.encoded(before)), "after": after, **fields}
    (helper.STATE / GUARD / "mutation-started").unlink(missing_ok=True)
    assert call("snapshot", GUARD, json.dumps(spec)) == 0


def new_account():
    made = helper.inspect(LOGIN, "-")["create"]
    return {"account": {"uid": made["uid"], "gid": made["gid"], "groups": [made["gid"]], "gecos": "NetOps Admin",
                        "home": str(helper.HOME / LOGIN), "passwordless": True, "shell": "/bin/sh", "expiry": -1}}


def create_account():
    stage(new_account())
    return call("apply", GUARD)


def add_key():
    stage(dict(state("work"), key=helper.fingerprint(LINE), files="file"), "work")
    return call("apply", GUARD)


# --- the two entries -------------------------------------------------------------------------------------------------

def test_the_verifier_answers_only_whether_the_state_matches(host, capsys):
    digest = helper.digest(helper.encoded(state()))
    assert call("verify", LOGIN, "-", digest, program=VERIFY) == 0 and capsys.readouterr().out == "match\n"
    assert call("verify", LOGIN, "-", "0" * 64, program=VERIFY) == 0 and capsys.readouterr().out == "differs\n"
    # the older rule of the check account starts the first program
    assert call("verify", LOGIN, "-", digest) == 0 and capsys.readouterr().out == "match\n"


@pytest.mark.parametrize("args", [
    (), ("inspect", LOGIN, "-"), ("shell", "/bin/sh"), ("snapshot", GUARD, "{}"), ("apply", GUARD), ("restore", GUARD),
    ("ready", GUARD), ("verify",), ("verify", LOGIN, "-"), ("verify", LOGIN, "-", "0" * 64, "apply"),
    ("verify", "Root", "-", "0" * 64), ("verify", "root", "-", "0" * 64), ("verify", LOGIN, "../x", "0" * 64),
    ("verify", LOGIN, "-", "0" * 63), ("verify", LOGIN, "-", "0" * 64 + "\n"), ("--write", "apply", GUARD)])
def test_the_verifier_refuses_everything_else_without_a_change(host, capsys, monkeypatch, args):
    stage(new_account())
    before = host.files()
    monkeypatch.setenv("NETOPS_MODE", "write")
    assert call(*args, program=VERIFY) == 1
    assert capsys.readouterr() == ("", "") and host.files() == before


@pytest.mark.parametrize("program", [
    "netops-linux-account", "./netops-linux-account", "/usr/local/libexec/../libexec/netops-linux-account",
    "/usr/local/libexec/netops-linux-copy", "/tmp/netops-linux-verify", ""])
@pytest.mark.parametrize("action", ["apply", "verify"])
def test_a_program_under_another_path_does_nothing(host, capsys, program, action):
    stage(new_account())
    before = host.files()
    args = (action, GUARD) if action == "apply" else (action, LOGIN, "-", "0" * 64)
    assert call(*args, program=program) == 1
    assert capsys.readouterr() == ("", "") and host.files() == before


@pytest.mark.parametrize("args", [
    (), ("write",), ("inspect", LOGIN), ("inspect", LOGIN, "-", "x"), ("shell",), ("apply", GUARD, "x"),
    ("restore", GUARD, "x"), ("snapshot", GUARD), ("ready",), ("ready", GUARD, "x"), ("ready", "../" + GUARD)])
def test_the_write_program_refuses_wrong_arguments(host, capsys, args):
    before = host.files()
    assert call(*args) == 1 and capsys.readouterr() == ("", "") and host.files() == before


@pytest.mark.parametrize("name", ["netops-linux-verify", "netops-linux-account", "copy"])
def test_a_started_copy_is_silent(tmp_path, name):
    program = tmp_path / name
    program.write_bytes(Path(helper.__file__).read_bytes())
    for args in (("verify", LOGIN, "-", "0" * 64), ("inspect", LOGIN, "-"), (), ("\udcff",)):
        done = subprocess.run([sys.executable, "-I", str(program), *args], capture_output=True, check=False)
        assert (done.returncode, done.stdout, done.stderr) == (1, b"", b"")


# --- ready -----------------------------------------------------------------------------------------------------------

def test_ready_accepts_a_new_account_and_a_new_key(host, capsys):
    assert create_account() == 0
    assert call("ready", GUARD) == 0 and capsys.readouterr().out == "ready\n"
    assert add_key() == 0
    assert call("ready", GUARD) == 0 and capsys.readouterr().out == "ready\n"


def owner(name):
    return lambda host: host.foreign.add(name if name == "authorized_keys" or name in (LOGIN, ".ssh")
                                         else str(host.root / name))


def mode(path, value):
    return lambda host: (host.user / path).chmod(value)


@pytest.mark.parametrize("damage", [
    owner(LOGIN), owner(".ssh"), owner("authorized_keys"), owner("home"), owner("."),
    mode(".", 0o770), mode(".", 0o702), mode(".ssh", 0o720), mode(".ssh/authorized_keys", 0o620),
    mode(".ssh/authorized_keys", 0o602), mode(".ssh/authorized_keys", 0o200),
    lambda host: (host.root / "home").chmod(0o777), lambda host: host.root.chmod(0o775),
    lambda host: host.keys.write_bytes(host.keys.read_bytes() + b"# added\n")])
def test_ready_refuses_a_key_that_cannot_be_used(host, capsys, damage):
    assert create_account() == 0 and add_key() == 0
    damage(host)
    assert call("ready", GUARD) == 1 and capsys.readouterr() == ("", "")


@pytest.mark.parametrize("damage", [mode(".", 0o770), mode(".", 0o600), owner(LOGIN)])
def test_ready_checks_the_home_of_a_new_account(host, capsys, damage):
    assert create_account() == 0
    damage(host)
    assert call("ready", GUARD) == 1 and capsys.readouterr() == ("", "")


@pytest.mark.parametrize("answer", [
    (0, "Would relabel x from home_root_t to user_home_dir_t\n", ""), (1, "", ""), (255, "", "error\n"),
    (0, "", "warning\n"), None])
def test_ready_needs_a_silent_successful_label_check(host, capsys, answer):
    host.selinux()
    assert create_account() == 0 and add_key() == 0
    assert call("ready", GUARD) == 0
    assert host.checked == [["home/" + LOGIN, "home/%s/.ssh" % LOGIN, "home/%s/.ssh/authorized_keys" % LOGIN]]
    capsys.readouterr()
    host.restorecon = answer
    assert call("ready", GUARD) == 1 and capsys.readouterr() == ("", "")


def test_ready_of_a_removal_does_not_need_a_usable_key(host, capsys):
    host.selinux()
    assert create_account() == 0
    added = state()
    assert add_key() == 0
    stage(dict(state("work"), key=None), "work")
    assert call("apply", GUARD) == 0
    host.restorecon = (0, "Would relabel\n", "")
    assert call("ready", GUARD) == 0 and host.checked == []
    # the return of the account creation
    host.keys.unlink()
    (host.user / ".ssh").rmdir()
    assert state() == added
    stage({"account": None})
    assert call("apply", GUARD) == 0 and not host.user.exists()
    capsys.readouterr()
    assert call("ready", GUARD) == 0 and capsys.readouterr().out == "ready\n" and host.checked == []


# --- labels ----------------------------------------------------------------------------------------------------------

def test_only_the_written_paths_are_relabelled(host):
    host.selinux()
    home, ssh, keys = "home/" + LOGIN, "home/%s/.ssh" % LOGIN, "home/%s/.ssh/authorized_keys" % LOGIN
    assert create_account() == 0 and host.relabelled == [[home]]
    host.relabelled.clear()
    assert add_key() == 0 and host.relabelled == [[ssh, keys]]
    host.relabelled.clear()
    stage(dict(state("work"), key=None), "work")
    assert call("apply", GUARD) == 0 and host.relabelled == [[keys]]
    host.relabelled.clear()
    assert call("restore", GUARD) == 0 and host.relabelled == [[keys]]
    assert LINE in host.keys.read_bytes()


def test_a_home_made_again_by_the_return_is_relabelled(host):
    host.selinux()
    assert create_account() == 0
    stage({"account": None})
    assert call("apply", GUARD) == 0 and not host.user.exists()
    host.relabelled.clear()
    assert call("restore", GUARD) == 0 and host.user.is_dir() and host.relabelled == [["home/" + LOGIN]]
    # userdel failed after the removal of the home: only the home is made again
    stage({"account": None})
    (helper.STATE / GUARD / "mutation-started").touch()
    host.user.rmdir()
    host.relabelled.clear()
    assert call("restore", GUARD) == 0 and host.user.is_dir() and host.relabelled == [["home/" + LOGIN]]


def test_a_failed_relabel_fails_after_the_data_is_written(host):
    assert create_account() == 0
    host.selinux()
    host.restorecon = (1, "", "")
    assert add_key() == 1 and LINE in host.keys.read_bytes()


def exchanged(host, monkeypatch, call_name, path, replacement):
    """The user exchanges the path right after the helper called os.CALL_NAME for it."""
    original = getattr(os, call_name)

    def exchange(*args, **options):
        answer = original(*args, **options)
        if path.name in args and path.exists():
            path.rename(path.with_name("moved"))
            replacement(path)
        return answer
    monkeypatch.setattr(helper.os, call_name, exchange)


@pytest.mark.parametrize("replacement", [
    lambda path: path.symlink_to(path.parent.parent.parent / "etc"),
    lambda path: (path.mkdir(mode=0o700), (path / "file").write_text("")), lambda path: path.write_text("")])
def test_an_exchanged_ssh_directory_gets_no_owner(host, monkeypatch, replacement):
    assert create_account() == 0
    given = []
    for name in ("chown", "fchown"):
        monkeypatch.setattr(helper.os, name, lambda *args, **options: given.append(args))
    exchanged(host, monkeypatch, "mkdir", host.user / ".ssh", replacement)
    assert add_key() == 1 and given == []
    assert not any(LINE in path.read_bytes() for path in host.user.rglob("*") if path.is_file())


def test_a_directory_of_another_owner_in_the_place_of_ssh_gets_no_owner(host, monkeypatch):
    assert create_account() == 0
    given = []
    for name in ("chown", "fchown"):
        monkeypatch.setattr(helper.os, name, lambda *args, **options: given.append(args))
    exchanged(host, monkeypatch, "mkdir", host.user / ".ssh",
              lambda path: (path.mkdir(mode=0o700), host.foreign.add(".ssh")))
    assert add_key() == 1 and given == []


def test_a_directory_gets_its_owner_through_its_descriptor(host, monkeypatch):
    given = []

    def fchown(descriptor, uid, gid):
        given.append((os.readlink("/proc/self/fd/%d" % descriptor), uid, gid))
    monkeypatch.setattr(helper.os, "fchown", fchown)
    monkeypatch.setattr(helper.os, "chown", lambda *args, **options: pytest.fail("an owner given by a path"))
    assert create_account() == 0 and add_key() == 0
    ids = os.getuid(), os.getgid()
    assert given[0] == (str(host.user / ".ssh"), *ids) and len(given) == 2
    # userdel failed after the removal of the home: the return makes the home again
    host.keys.unlink()
    (host.user / ".ssh").rmdir()
    stage({"account": None})
    (helper.STATE / GUARD / "mutation-started").touch()
    host.user.rmdir()
    given.clear()
    assert call("restore", GUARD) == 0 and given == [(str(host.user), *ids)]


@pytest.mark.parametrize("name", [".ssh", ".ssh/authorized_keys"])
def test_an_exchanged_path_is_not_relabelled(host, monkeypatch, name):
    host.selinux()
    assert create_account() == 0
    host.relabelled.clear()
    path = host.user / name
    exchanged(host, monkeypatch, "replace", path if path.name == "authorized_keys" else host.keys,
              (lambda keys: keys.write_text("")) if path.name == "authorized_keys" else
              (lambda keys: (keys.parent.rename(host.user / "moved-ssh"), keys.parent.mkdir())))
    assert add_key() == 1 and host.relabelled == []


def test_a_host_without_selinux_starts_no_restorecon(host):
    assert create_account() == 0 and add_key() == 0 and call("ready", GUARD) == 0
    assert host.relabelled == host.checked == []


# --- the mail spool --------------------------------------------------------------------------------------------------

def test_the_new_empty_spool_is_removed(host):
    host.defaults = "GROUP=100\nCREATE_MAIL_SPOOL=yes"
    assert create_account() == 0 and any(row[0] == LOGIN for row in host.rows("passwd"))
    assert list((host.root / "mail").iterdir()) == []
    assert not any("MAIL" in word for args in host.calls for word in args)


@pytest.mark.parametrize("content", [b"", b"From someone\n"])
def test_an_older_spool_is_never_changed(host, content):
    host.defaults = "CREATE_MAIL_SPOOL=yes"
    spool = host.root / "mail" / LOGIN
    spool.write_bytes(content)
    before = spool.lstat()
    assert create_account() == 0
    assert spool.read_bytes() == content and spool.lstat() == before


@pytest.mark.parametrize("linked", [False, True])
def test_the_owner_of_an_older_spool_is_not_a_free_uid(host, linked):
    uid = os.getuid()
    host.write("passwd", [["u%d" % value, "x", str(value), "100", "", "/", "/bin/sh"] for value in range(1000, uid)])
    assert OPTIONS(LOGIN)["uid"] == uid
    if linked:
        # Debian: /var/spool/mail is a symbolic link to /var/mail
        (host.root / "mail").rename(host.root / "var-mail")
        (host.root / "mail").symlink_to("var-mail")
    (host.root / "mail" / "removed").write_bytes(b"From someone\n")
    assert OPTIONS(LOGIN)["uid"] == uid + 1
    (host.root / "mail" / "removed").unlink()
    (host.root / "mail" / "link").symlink_to("/nonexistent")
    assert OPTIONS(LOGIN)["uid"] == uid + 1


def test_a_host_without_a_mail_directory_has_free_uids(host):
    (host.root / "mail").rmdir()
    assert OPTIONS(LOGIN)["uid"] == 1000


def test_the_new_uid_is_checked_again_before_useradd(host):
    stage(new_account(), new_uid=True)
    spool = host.root / "mail" / "removed"
    spool.write_bytes(b"From someone\n")  # the spool appeared after the plan
    assert call("apply", GUARD) == 1 and state() == {"account": None}
    assert not any(args[0] == "/usr/sbin/useradd" and "-m" in args for args in host.calls)
    assert call("restore", GUARD) == 0 and state() == {"account": None}
    spool.unlink()
    stage(new_account(), new_uid=True)
    assert call("apply", GUARD) == 0


def test_the_uid_of_an_earlier_account_is_kept(host):
    # the undo of a removal and the return of a removal give the account its own UID, also when it owns old mail
    (host.root / "mail" / LOGIN).write_bytes(b"From someone\n")
    assert create_account() == 0
    stage({"account": None})
    assert call("apply", GUARD) == 0 and call("restore", GUARD) == 0
    assert state()["account"]["uid"] == os.getuid()


def interrupted_creation(host, content=b""):
    """useradd made the account and its spool, and the helper was killed before the next step."""
    host.defaults = "CREATE_MAIL_SPOOL=yes"

    def killed(path):
        path.write_bytes(content)
        raise SystemExit
    host.spool = killed
    stage(new_account())
    with pytest.raises(SystemExit):
        call("apply", GUARD)
    assert host.user.is_dir() and (host.root / "mail" / LOGIN).exists()


def test_the_return_of_an_interrupted_creation_removes_the_empty_spool(host):
    interrupted_creation(host)
    assert call("restore", GUARD) == 0
    assert not os.path.lexists(host.root / "mail" / LOGIN) and state() == {"account": None}


def test_the_return_of_an_interrupted_creation_keeps_mail_and_reports_it(host):
    interrupted_creation(host, b"From someone\n")
    for _attempt in range(2):
        assert call("restore", GUARD) == 1 and state() == {"account": None}
        assert (host.root / "mail" / LOGIN).read_bytes() == b"From someone\n"


def test_a_repeated_return_finishes_the_removal_of_the_spool(host, monkeypatch):
    interrupted_creation(host)
    with monkeypatch.context() as patch:
        # the first return is stopped after userdel
        patch.setattr(helper, "remove_spool", lambda name, uid: helper.require(False))
        assert call("restore", GUARD) == 1 and state() == {"account": None}
    assert call("restore", GUARD) == 0 and list((host.root / "mail").iterdir()) == []


def test_the_return_never_removes_an_older_spool(host):
    (host.root / "mail" / LOGIN).write_bytes(b"")
    host.defaults = "CREATE_MAIL_SPOOL=yes"
    assert create_account() == 0 and call("restore", GUARD) == 0
    assert state() == {"account": None} and (host.root / "mail" / LOGIN).exists()


def foreign_group(host):
    host.mail_gid += 1


def link(host):
    host.spool = lambda path: path.symlink_to("/dev/null")


def content(host):
    host.spool = lambda path: path.write_bytes(b"From someone\n")


def second_link(host):
    def make(path):
        path.write_bytes(b"")
        os.link(path, host.root / "second")
    host.spool = make


@pytest.mark.parametrize("damage", [foreign_group, link, content, second_link])
def test_an_unexpected_new_spool_is_kept_and_refused(host, damage):
    host.defaults = "CREATE_MAIL_SPOOL=yes"
    damage(host)
    assert create_account() == 1 and os.path.lexists(host.root / "mail" / LOGIN)


def test_a_new_spool_of_another_owner_is_kept_and_refused(host):
    (host.root / "mail" / LOGIN).write_bytes(b"")
    with pytest.raises(ValueError):
        helper.remove_spool(LOGIN, os.getuid() + 1)
    assert (host.root / "mail" / LOGIN).exists()


@pytest.mark.parametrize("defaults", ["GROUP=100", "CREATE_MAIL_SPOOL=maybe", "CREATE_MAIL_SPOOL=",
                                      "CREATE_MAIL_SPOOL=no\nCREATE_MAIL_SPOOL=yes"])
def test_an_unknown_spool_setting_is_refused_before_the_account(host, defaults):
    host.defaults = defaults
    assert create_account() == 1 and not any(row[0] == LOGIN for row in host.rows("passwd"))


# --- a return that runs again ------------------------------------------------------------------------------------------

def account_with_data(host):
    assert create_account() == 0
    (host.user / "data").write_bytes(b"data")


def locked_account_with_data(host):
    stage(dict(account=dict(new_account()["account"], expiry=1)))
    assert call("apply", GUARD) == 0
    (host.user / "data").write_bytes(b"data")


def account_deleted(host):
    assert create_account() == 0
    stage({"account": None})
    assert call("apply", GUARD) == 0


def account_updated(host):
    assert create_account() == 0
    stage({"account": dict(state()["account"], shell="/usr/sbin/nologin", expiry=1)})
    assert call("apply", GUARD) == 0


def key_created(host):
    assert create_account() == 0 and add_key() == 0


def key_created_beside_others(host, added=b""):
    assert create_account() == 0
    (host.user / ".ssh").mkdir(mode=0o700)
    host.keys.write_bytes(b"# first\n")
    host.keys.chmod(0o600)
    assert add_key() == 0
    host.keys.write_bytes(host.keys.read_bytes() + added)


def key_deleted(host, added=b"", files="file"):
    key_created(host)
    stage(dict(state("work"), key=None, files=files), "work")
    assert call("apply", GUARD) == 0
    if added:
        host.keys.write_bytes(host.keys.read_bytes() + added)


CHANGES = {
    "account created": lambda host: create_account(), "account created, data": account_with_data,
    "locked account created, data": locked_account_with_data, "account deleted": account_deleted,
    "account updated": account_updated, "key created": key_created, "key created beside": key_created_beside_others,
    "key created beside, line added": lambda host: key_created_beside_others(host, b"# added\n"),
    "key deleted": key_deleted, "key deleted, line added": lambda host: key_deleted(host, b"# added\n"),
    "key deleted with its files": lambda host: key_deleted(host, files="none")}


@pytest.mark.parametrize("change", CHANGES)
def test_a_repeated_return_succeeds_without_a_write(host, change):
    # a full disk: the first return finished, but the safeguard could not save its status and runs it again
    CHANGES[change](host)
    assert call("restore", GUARD) == 0
    returned, inode = host.files(), host.keys.stat().st_ino if host.keys.exists() else None
    host.calls.clear()
    for _attempt in range(2):
        assert call("restore", GUARD) == 0
    assert host.files() == returned and (host.keys.stat().st_ino if host.keys.exists() else None) == inode
    assert not [args for args in host.calls if args[0].startswith("/usr/sbin/user") and args[1] != "-D"]


@pytest.mark.parametrize("field", ["shell", "gecos"])
def test_a_locked_account_that_somebody_changed_is_no_finished_return(host, field):
    account_with_data(host)
    assert call("restore", GUARD) == 0
    column = {"gecos": 4, "shell": 6}[field]
    host.write("passwd", [row[:column] + ["changed"] + row[column + 1:] if row[0] == LOGIN else row
                          for row in host.rows("passwd")])
    assert call("restore", GUARD) == 1 and (host.user / "data").read_bytes() == b"data"


# --- authorized_keys -------------------------------------------------------------------------------------------------

def test_a_block_before_a_line_without_a_newline_is_not_removable(host):
    assert create_account() == 0 and add_key() == 0
    assert helper.inspect(LOGIN, "work")["appendable"] is True
    host.keys.write_bytes(host.keys.read_bytes() + b"# without a final newline")
    assert helper.inspect(LOGIN, "work")["appendable"] is False


def test_a_file_over_the_size_limit_is_never_written(host):
    assert create_account() == 0
    (host.user / ".ssh").mkdir(mode=0o700)
    host.keys.touch(mode=0o600)
    block = len(helper.assemble(b"", LINE, b"", "work"))
    for size, written in ((helper.MAX_FILE - block + 1, False), (helper.MAX_FILE - block, True)):
        host.keys.write_bytes(b"#" * (size - 1) + b"\n")
        assert helper.inspect(LOGIN, "work")["fits"] is written
        assert add_key() == (0 if written else 1) and (LINE in host.keys.read_bytes()) is written
    assert host.keys.stat().st_size == helper.MAX_FILE and call("ready", GUARD) == call("restore", GUARD) == 0


@pytest.mark.parametrize("files", ["none", "dir"])
@pytest.mark.parametrize("added", [b"# added\n", b"# added without a newline"])
def test_the_return_of_a_new_key_keeps_only_the_lines_of_others(host, files, added):
    assert create_account() == 0
    if files == "dir":
        (host.user / ".ssh").mkdir(mode=0o700)
    assert add_key() == 0 and LINE in host.keys.read_bytes()
    host.keys.write_bytes(host.keys.read_bytes() + added)
    before = host.keys.stat().st_ino
    # the key is gone; the exit status tells that this is not the state before the change
    assert call("restore", GUARD) == 1
    assert host.keys.read_bytes() == added and host.keys.stat().st_ino != before
    assert [path.name for path in (host.user / ".ssh").iterdir()] == ["authorized_keys"]


@pytest.mark.parametrize("files", ["none", "dir"])
def test_the_return_of_a_new_key_removes_the_files_it_made(host, files):
    assert create_account() == 0
    if files == "dir":
        (host.user / ".ssh").mkdir(mode=0o700)
    assert add_key() == 0 and call("restore", GUARD) == 0
    assert not host.keys.exists() and (host.user / ".ssh").exists() is (files == "dir")


# --- secrets ---------------------------------------------------------------------------------------------------------

@pytest.mark.parametrize(("field", "passwordless"), [("!", True), ("!!", True), ("*", False), ("", False),
                                                     (CANARY, False), ("!" + CANARY, False)])
def test_the_locked_password_has_two_forms(host, capsys, field, passwordless):
    assert create_account() == 0
    host.write("shadow", [[row[0], field, *row[2:]] if row[0] == LOGIN else row for row in host.rows("shadow")])
    assert state()["account"]["passwordless"] is passwordless
    assert call("inspect", LOGIN, "-") == 0 and CANARY not in "".join(capsys.readouterr())


def test_the_state_has_the_digest_that_the_previous_release_stored(host):
    # the older helper read "!" as a locked password; the digest in its journal must stay valid
    record = json.loads(JOURNAL_1_0_26.read_text())["record"]
    before = record["linux_change"]["restore"]["state"]["account"]
    host.write("passwd", [[LOGIN, "x", str(before["uid"]), str(before["gid"]), before["gecos"], before["home"],
                           before["shell"]]])
    host.write("shadow", [[LOGIN, "!", "20000", "0", "99999", "7", "", "", ""]])
    now = {"account": helper.account(LOGIN)}
    assert helper.digest(helper.encoded(now)) == record["linux_transaction"]["before_sha256"]


def test_no_answer_contains_a_line_of_authorized_keys(host, capsys):
    assert create_account() == 0
    (host.user / ".ssh").mkdir(mode=0o700)
    host.keys.write_text("# %s\n" % CANARY)
    host.keys.chmod(0o600)
    assert add_key() == 0
    assert call("inspect", LOGIN, "work") == call("ready", GUARD) == 0
    assert call("verify", LOGIN, "work", "0" * 64, program=VERIFY) == 0
    host.keys.write_text("# netops-work begin\n%s\n" % CANARY)
    assert call("inspect", LOGIN, "work") == call("restore", GUARD) == 1
    assert CANARY not in "".join(capsys.readouterr())
