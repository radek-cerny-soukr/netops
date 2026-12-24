"""Account commands of the simulated host (fake_linux): getent and the account helper.

The helper is installed as two files under the root of the host (usr/local/libexec). What runs depends on the file:
the file of the product, OLD_HELPER (the helper before 1.0.27) or anything else, which fails. started() lists the
helper commands that ran, by the account that asked (the guard runs as admin). The state has "owners" ({path: [uid,
gid]} of files that do not belong to root) and "sudo_without_regex" (sudo before 1.9.10 lists a rule with a regular
expression and refuses the call). "ready", the last word before a confirmation, is the answer of the real program;
with "real_helper" every command is, also those that write (a change of authorized_keys whose .ssh exists).
"""

from __future__ import annotations

import builtins
import contextlib
import io
import json
import os
import re
from pathlib import Path
from types import SimpleNamespace

from fake_linux import FIXTURES, find, load_state, save_state

LIBEXEC = "/usr/local/libexec/"
HELPER, VERIFIER = "netops-linux-account", "netops-linux-verify"
OLD_HELPER = b"# the helper before 1.0.27\n"


def product():
    from netops_core.plugins.lx.adapter import linux_account_host as host

    return Path(host.__file__).read_bytes()


def install(root, names=(HELPER, VERIFIER), data=None):
    """Install the helper as the administrator does: separate files that belong to root."""
    directory = Path(root, LIBEXEC.strip("/"))
    directory.mkdir(parents=True, exist_ok=True)
    for path in (directory, *directory.parents[:2]):
        path.chmod(0o755)
    for name in names:
        path = directory / name
        path.unlink(missing_ok=True)
        path.write_bytes(product() if data is None else data)
        path.chmod(0o755)


def started(root):
    path = Path(root, "helper-started")
    return path.read_text().splitlines() if path.exists() else []


def run_python(root, args, owners):
    """A Python program of root (-I -c CODE ARGS): the real code with the files of the simulated host, which belong
    to root unless owners names them."""
    isolated, option, code, *argv = args
    assert (isolated, option) == ("-I", "-c")

    def lstat(path):
        info = os.lstat(str(root) + path)
        uid, gid = owners.get(path, (0, 0))
        return SimpleNamespace(st_mode=info.st_mode, st_uid=uid, st_gid=gid, st_nlink=info.st_nlink)

    replaced = {"os": SimpleNamespace(**{**vars(os), "lstat": lstat, "open": lambda path, flags: os.open(
        str(root) + path, flags)}), "sys": SimpleNamespace(argv=["-c", *argv])}

    def load(name, *rest):
        return replaced.get(name) or builtins.__import__(name, *rest)

    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        exec(code, {"__builtins__": {**vars(builtins), "__import__": load}})  # the code of the product
    return 0, out.getvalue(), ""


def python3(root, account, args):
    return run_python(root, args, load_state(root).get("owners", {})) if account == "admin" else None


def getent(root, account, argv):
    if argv == ["passwd"]:
        return 0, ("root:x:0:0:root:/root:/bin/bash\nnobody:x:65534:65534:nobody:/nonexistent:/usr/sbin/nologin\n"
                   "operator:x:1000:1000::/home/operator:/bin/bash\nnetops-admin:x:1001:1001::/home/netops-admin:"
                   "/bin/bash\nnetops-check:x:1002:1002::/home/netops-check:/bin/bash\n"), ""
    if argv == ["group", "sudo"]:
        return 0, "sudo:x:27:operator\n", ""
    if argv == ["group", "wheel"] and load_state(root).get("nm"):
        return 0, "wheel:x:10:operator\n", ""
    if argv == ["group", "admin"]:
        return 2, "", ""
    if argv[:1] == ["passwd"] and len(argv) == 2:
        return _user(load_state(root), argv[1])
    return None


def _user(state, name):
    actual = state.get("accounts", {}).get(name)
    if name == "daemon":
        return 0, (FIXTURES / "getent-passwd-daemon.txt").read_text(), ""
    if actual is None:
        return 2, "", ""
    return 0, ("%s:x:%(uid)d:%(gid)d:%(gecos)s:%(home)s:%(shell)s\n".replace("%s", name) % actual), ""


def user_state(root, state, name, key):
    from netops_core.plugins.lx.adapter import linux_account_host as host

    account = state.get("accounts", {}).get(name)
    observed = {"account": account}
    if key == "-":
        if account is None:
            used = {value["uid"] for value in state.get("accounts", {}).values()}
            uid = next(uid for uid in range(1100, 1200) if uid not in used)
            return {"state": observed, "create": {"uid": uid, "gid": 100,
                                                    "home_exists": (root / "home" / name).exists()}}
        return {"state": observed, "has_data": bool(list((root / "home" / name).iterdir()))}
    path = root / "home" / name / ".ssh/authorized_keys"
    head, line, tail = host.split_block(path.read_bytes() if path.exists() else b"", key)
    staged = root / "etc/netops-admin/keys" / (key + ".pub")
    files = "file" if path.exists() else "dir" if path.parent.exists() else "none"
    candidate = staged.read_bytes().strip() if staged.exists() else b""
    return {"state": dict(observed, key=host.fingerprint(line) if line else None, other=host.digest(head + tail),
                          files=files),
            "candidate": host.fingerprint(candidate) if candidate else None,
            "appendable": host.appendable(head + tail), "fits": host.fits(head + tail, candidate, key)}


def _allowed(state, program, args):
    """Whether a sudo entry of the check account allows the call; an entry without arguments allows any."""
    from netops_core.plugins.lx.plan import linux_accounts

    entries = state["check_sudo"] if isinstance(state["check_sudo"], list) else ()
    if program == VERIFIER:
        return linux_accounts.CHECK_ENTRY in entries
    pattern = linux_accounts.OLD_CHECK_ENTRY.split(" ^", 1)[1].removesuffix("$")
    return (linux_accounts.OLD_CHECK_ENTRY in entries and not state.get("sudo_without_regex")
            and re.fullmatch(pattern, " ".join(args)) is not None)


def _helper(program):
    def run(root, account, args):
        state = load_state(root)
        if account == "check" and not _allowed(state, program, args):
            return 1, "", "sudo: a password is required\n"
        path = Path(root, LIBEXEC.strip("/"), program)
        if not path.exists():
            return 127, "", "sh: 1: %s: not found\n" % program
        with Path(root, "helper-started").open("a") as log:
            log.write(" ".join((account, program, *args[:1])) + "\n")
        data = path.read_bytes()
        if data == OLD_HELPER:
            refused = program != HELPER or args[:1] == ["ready"]
        else:
            # the program knows only verify under the path of the check account's rule
            refused = data != product() or program == VERIFIER and (len(args) != 4 or args[0] != "verify")
        if account == "check" and args[1] in state.get("account_check_failed", ()):
            refused = refused or args[1] in state.get("accounts", {})
        return (1, "", "") if refused else _run_helper(root, args)
    return run


def _real_helper(root, state, args):
    """The program of the product: its files are those of the simulated host, and the commands of the system (getent,
    id, restorecon) are simulated; useradd, usermod and userdel are not, so it changes keys only. A file belongs to
    root, in a home to its account, unless "owners" names it (a change of the owner does nothing); "restorecon" is
    the answer of restorecon, asked for when the host has the SELinux file."""
    import tempfile

    from netops_core.plugins.lx.adapter import linux_account_host as host

    accounts = state.get("accounts", {})
    passwd = "".join(_user(state, name)[1] for name in accounts)

    def opened(path, flags, *mode, dir_fd=None):
        return os.open(path if dir_fd is not None else str(root) + str(path), flags, *mode, dir_fd=dir_fd)

    def fstat(descriptor):
        info = os.fstat(descriptor)
        path = os.readlink("/proc/self/fd/%d" % descriptor).removeprefix(os.path.realpath(root)) or "/"
        home = re.match("/home/([^/]+)", path)
        owner = accounts[home[1]] if home and home[1] in accounts else {"uid": 0, "gid": 0}
        uid, gid = state.get("owners", {}).get(path, (owner["uid"], owner["gid"]))
        return SimpleNamespace(st_mode=info.st_mode, st_uid=uid, st_gid=gid, st_nlink=info.st_nlink,
                               st_dev=info.st_dev, st_ino=info.st_ino)

    def process(command, **_options):
        if command == ("/usr/bin/getent", "group", "users"):
            rc, out, err = 0, "users:x:100:\n", ""
        elif command == ("/usr/bin/getent", "passwd"):
            rc, out, err = 0, passwd, ""
        elif command[:2] == ("/usr/bin/getent", "passwd"):
            rc, out, err = _user(state, command[2])
        elif command[:2] == ("/usr/bin/id", "-G"):
            rc, out, err = 0, " ".join(map(str, accounts[command[2]]["groups"])) + "\n", ""
        else:
            assert command[:3] == ("/usr/sbin/restorecon", "-n", "-v"), command
            rc, out, err = state.get("restorecon", (0, "", ""))
        return SimpleNamespace(returncode=rc, stdout=out, stderr=err)

    out = io.StringIO()
    with tempfile.TemporaryDirectory() as etc:
        Path(etc, "passwd").write_text(passwd)
        Path(etc, "shadow").write_text("".join("%s:%s:20000:0:99999:7::%s:\n" % (
            name, "!" if found["passwordless"] else "x", "" if found["expiry"] == -1 else found["expiry"])
            for name, found in accounts.items()))
        replaced = {"ETC": Path(etc), "STATE": root / "var/lib/netops-admin", "SELINUX": root / "enforce",
                    "MAIL": root / "var/spool/mail",
                    "os": SimpleNamespace(**{**vars(os), "open": opened, "fstat": fstat,
                                             "fchown": lambda descriptor, uid, gid: None}),
                    "subprocess": SimpleNamespace(run=process)}
        original = {name: getattr(host, name) for name in replaced}
        vars(host).update(replaced)
        try:
            with contextlib.redirect_stdout(out):
                host.main(host.WRITE_PROGRAM, args)
        except Exception:  # like the last lines of the program
            return 1, "", ""
        finally:
            vars(host).update(original)
    return 0, out.getvalue(), ""


def _run_helper(root, args):
    from netops_core.plugins.lx.adapter import linux_account_host as host

    root = Path(root)
    state = load_state(root)
    action, *rest = args
    if action == "ready" or state.get("real_helper"):
        return _real_helper(root, state, args)
    if action == "inspect":
        return 0, json.dumps(user_state(root, state, *rest)) + "\n", ""
    if action == "verify":
        # like the helper: one answer for the expected digest of the state
        name, key, expected = rest
        current = user_state(root, state, name, key)["state"]
        return 0, ("match" if host.digest(host.encoded(current)) == expected else "differs") + "\n", ""
    if action == "shell":
        return (0 if host.SHELL.fullmatch(rest[0]) else 1), "", ""
    if action not in ("snapshot", "apply", "restore"):
        return None
    guard = root / "var/lib/netops-admin" / rest[0]
    if action == "snapshot":
        spec = json.loads(rest[1])
        current = user_state(root, state, spec["name"], spec["key"])["state"]
        if host.digest(host.encoded(current)) != spec["before"]:
            return 1, "", ""
        (guard / "backup").write_bytes(host.encoded(current))
        (guard / "account").write_bytes(host.encoded(spec))
        if spec["key"] != "-":
            path = root / "home" / spec["name"] / ".ssh/authorized_keys"
            _, prior, _ = host.split_block(path.read_bytes() if path.exists() else b"", spec["key"])
            (guard / "key").write_bytes(prior)
        return 0, "", ""
    spec = json.loads((guard / "account").read_bytes())
    name, key = spec["name"], spec["key"]
    before = json.loads((guard / "backup").read_bytes())
    after = spec["after"]
    expected, desired = (after, before) if action == "restore" else (before, after)
    now = user_state(root, state, name, key)
    if now["state"] == desired:
        return 0, "", ""
    same = now["state"] == expected
    if key != "-" and action == "restore":
        # like the helper: a return keeps the lines added since the change
        same = all(now["state"][field] == expected[field] for field in ("account", "key"))
    if not same:
        return 1, "", ""
    home = root / "home" / name
    if key == "-":
        target = desired["account"]
        accounts = state.setdefault("accounts", {})
        if target is None:
            if now["has_data"]:
                accounts[name]["expiry"] = 1
            else:
                del accounts[name]
                home.rmdir()
        else:
            accounts[name] = target
            home.mkdir(parents=True, exist_ok=True)
        save_state(root, state)
    else:
        path = home / ".ssh/authorized_keys"
        head, _, tail = host.split_block(path.read_bytes() if path.exists() else b"", key)
        source = (guard / "key") if action == "restore" else root / "etc/netops-admin/keys" / (key + ".pub")
        line = source.read_bytes().strip() if desired["key"] is not None else b""
        if not line and desired.get("files") in ("none", "dir"):
            # like the helper: the undo of a key creation removes the authorized_keys and .ssh it made, without the
            # lines that somebody else added
            if head + tail:
                path.write_bytes(head + tail)
                return 1, "", ""
            path.unlink(missing_ok=True)
            if desired["files"] == "none":
                path.parent.rmdir()
            return 0, "", ""
        path.parent.mkdir(exist_ok=True)
        path.write_bytes(host.assemble(head, line, tail, key))
    return 0, "", ""


COMMANDS = {"getent": getent, HELPER: _helper(HELPER), VERIFIER: _helper(VERIFIER), "netops-python3": python3}
# only sudo starts the Python of the host
PROGRAMS = ("getent", HELPER, VERIFIER)
PATHS = {LIBEXEC + HELPER: HELPER, LIBEXEC + VERIFIER: VERIFIER, "/usr/bin/python3": "netops-python3"}


def setup(host):
    install(host.root)


def handle(root, account, program, args):
    """The answer (exit status, stdout, stderr) of a command of this family, None for any other command."""
    if program == "find" and {HELPER, VERIFIER} & set(args):
        # the paths of the helper are named here as in the command of the host, not as the program that runs
        return find(root, account, [LIBEXEC + item if item in (HELPER, VERIFIER) else item for item in args])
    command = COMMANDS.get(program)
    return None if command is None else command(root, account, args)
