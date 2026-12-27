"""Simulated Ubuntu 24.04.5 host for the Linux Admin tests (netplan with systemd-networkd).

Only the SSH transport is replaced: ``ssh.run_command`` and the host key scan under ``DeviceAccess.linux_command``.
Every command of the write and the check account (reads, the netplan validation, the safeguard staging, the write and
reload, the restore script of the guard service, the confirmation and the cleanup) runs with the real /bin/sh and
coreutils in a private root: absolute device paths are rewritten under the root, and systemctl, netplan, rsyslogd,
sudo, ip, timedatectl, date, id, getent and flock (util-linux ``-w``; the test image has BusyBox) are stub commands
that call back into this module. The commands of the services and the network are answered by the family modules
(FAMILIES), which name their stubs themselves; a command that nobody answers exits with 127. The stubs
simulate systemd timers and services (an enabled timer is started again at boot; daemon-reload starts an OnActiveSec
interval again and keeps the OnBootSec and OnStartupSec points, the drop-ins under /run are gone after a restart, and
a point that passed before the timer started fires at once, all measured on systemd 257; the guard service waits for
the start jobs of the units in its After= that reboot(starting) left running), netplan (merge of all files, validation with
the real error format including the source line, apply, ``status --diff``), the kernel (a VLAN stays until
``ip link delete``) and sudo (the check account has one entry). Test controls cut the SSH path while a given address
is applied, take the login or sudo of an account away until the guard returns the change (access_faults), run the
guard service while Admin waits for its lock, let the guard service take return_seconds of the simulated clock (its
unit and the safeguard lock are held until then), refuse to start the guard service (masked) and stop a script by power loss. Reads are rendered
in the real formats of fixtures/linux_admin (PROVENANCE.md).
"""

from __future__ import annotations

# Every stub call is a new interpreter that imports this module: modules only some stubs need are imported where they
# are used (base64, fcntl, fnmatch, hashlib, ipaddress, subprocess, tempfile, uuid).
import importlib
import json
import os
import re
import signal
import sys
import time
from pathlib import Path
from types import SimpleNamespace

FIXTURES = Path(__file__).resolve().parent / "fixtures" / "linux_admin"
TESTS = str(Path(__file__).resolve().parent)
# device paths in commands and scripts; a path inside a base64 argument (letters, digits, + and /) is never rewritten
DEVICE_PATH = re.compile(r"(?<![\w./+-])/(etc|var/lib/netops-admin|run/netplan|run/systemd|lib/netplan|proc/uptime|"
                         r"proc/sys/kernel/random/boot_id|sys/class/net|proc/net/vlan|usr/lib/systemd/network|"
                         r"lib/systemd/network)(?![\w-])")
START = 1796337600.0
# The test image has no bytecode of the standard library or the application and its source directories are read-only:
# the stubs cache their bytecode in a directory of this test process (-X pycache_prefix, which -I does not disable)
_PYCACHE = []
WRITE_CLIENT, CHECK_CLIENT, SERVER = "203.0.113.50", "203.0.113.51", "203.0.113.9"
LOGINS = {"admin": ("netops-admin", "1001"), "check": ("netops-check", "1002")}
CHECK_NETPLAN = "/usr/bin/sha256sum"
# the command families: each module answers its own commands (handle) and names their stubs (PROGRAMS, PATHS)
FAMILIES = ("fake_linux_accounts", "fake_linux_ntp", "fake_linux_syslog", "fake_linux_firewall", "fake_linux_network")


# what a change took from an account (access_faults: account -> fault), until the guard returned the change:
# cut: no new login; name, empty: the login answers with another name or none; status: the right name, exit status 1;
# sudo: neither a command nor its listing; probe: sudo lists a command but runs none; confirm: only the confirmation
ACCESS_FAULTS = ("cut", "name", "empty", "status", "sudo", "probe", "confirm")
# one exec of Admin ends after this time (the transport timeout of a command)
EXEC_SECONDS = 60


class Killed(BaseException):
    """Admin stopped by SIGKILL right after a command: nothing after it runs, not even exception handlers."""


class FakeLinux:
    def __init__(self, root):
        self.root = Path(root)
        self.kill_after = None
        self.hooks = []
        self.log = []
        self.check_log = []
        for directory in ("tmp", "etc/netplan", "etc/systemd/system", "etc/rsyslog.d", "etc/network",
                          "proc/sys/kernel/random", "stub-bin", "stub-sbin"):
            (self.root / directory).mkdir(parents=True, exist_ok=True)
        (self.root / "etc/os-release").write_text((FIXTURES / "os-release").read_text())
        self.install_stubs((*STUB, *(name for family in families() for name in family.PROGRAMS)))
        for family in families():
            getattr(family, "setup", lambda host: None)(self)
        import uuid

        state = {"clock": START, "boot": START - 3600, "boot_id": str(uuid.uuid4()), "timers": {}, "services": {
            "systemd-networkd": "active", "NetworkManager": "inactive", "systemd-timesyncd": "active",
            "networking": "inactive", "chrony": "inactive", "rsyslog": "active"}, "ntp": [], "applied": {},
            "kernel_vlans": {}, "foreign_removed": [], "ignore": [], "backend": {}, "netplan_ids": {}, "restarts": [], "running": [],
            "breaks": [], "cut": False, "check_sudo": "restricted", "check_groups": ["netops-check"],
            "crash_on": None, "power_loss": False, "slow_apply": 0, "hang_apply": 0, "rsyslog_args": "",
            "rsyslog_apparmor": False, "check_writable": [], "check_masks": [], "check_unsearchable": [], "pve_manager": [1, ""]}
        save_state(self.root, state)
        network().apply_config(self.root)

    @classmethod
    def copy(cls, template, root):
        """A host of its own with the tree and state of an enrolled template host (the template stays unchanged)."""
        copy_tree(template.root, root)
        host = cls.__new__(cls)
        host.root = Path(root)
        host.kill_after = None
        host.hooks = []
        host.log = []
        host.check_log = []
        if hasattr(template, "client_port"):
            host.client_port = template.client_port
        if "networkd_loaded_usec" in host.state:
            # the copied files have new status change times (ctime); networkd of the copy loaded them after that
            host.update(networkd_loaded_usec=int(time.time() * 1e6))
        return host

    # -- test controls --------------------------------------------------------------------------------------------

    def install_stubs(self, names):
        """Make commands of the host: a tool that a host does not have has no stub (exit status 127)."""
        for name in names:
            path = self.root / ("stub-sbin" if name in network().SBIN else "stub-bin") / name
            path.write_text("#!%s -SIXpycache_prefix=%s\nimport sys\nsys.path[:0] = %r\nimport fake_linux\n"
                            "sys.exit(fake_linux.main(%r, sys.argv[1:]))\n"
                            % (sys.executable, pycache(), [TESTS, *filter(None, sys.path)], name))
            path.chmod(0o755)

    def native(self, family):
        network().native(self, family)

    @property
    def state(self):
        return load_state(self.root)

    def update(self, **values):
        """Change the simulated host; pve and ifupdown are files the device commands read (/etc/pve,
        /etc/network/interfaces)."""
        if "pve" in values:
            pve = self.root / "etc/pve"
            pve.mkdir(exist_ok=True) if values.pop("pve") == "yes" else (pve.rmdir() if pve.exists() else None)
        if "corosync" in values:
            self.path("/etc/pve/corosync.conf").write_text(values.pop("corosync"))
        if "ifupdown" in values:
            (self.root / "etc/network/interfaces").write_text(values.pop("ifupdown"))
        state = load_state(self.root)
        state.update(values)
        save_state(self.root, state)

    def path(self, device_path):
        return self.root / device_path.lstrip("/")

    def read(self, device_path):
        path = self.path(device_path)
        return path.read_bytes() if path.exists() else None

    @property
    def clock(self):
        return load_state(self.root)["clock"]

    def monotonic(self):
        return self.clock

    def advance(self, seconds):
        state = load_state(self.root)
        state["clock"] += seconds
        save_state(self.root, state)
        fire_due(self.root)

    def reboot(self, starting=None):
        """A restart: the kernel starts with the interfaces of the netplan files, networkd applies them, enabled
        timers start again with the settings without /run, disabled ones and their running services are gone.
        starting: {unit: seconds} of the units whose start takes that long after the boot."""
        import shutil
        import uuid

        shutil.rmtree(self.root / "run/systemd/system", ignore_errors=True)

        state = load_state(self.root)
        state.update(boot=state["clock"], boot_id=str(uuid.uuid4()), running=[], returning={}, kernel_vlans={},
                     foreign_removed=[], queued=[],
                     starting={unit: state["clock"] + seconds for unit, seconds in (starting or {}).items()})
        for unit, timer in list(state["timers"].items()):
            if not timer["enabled"] or not (self.root / "etc/systemd/system" / unit).exists():
                state["timers"].pop(unit)
                continue
            timer.update(next=next_elapse(self.root, unit, state), started=state["clock"], last=None)
        save_state(self.root, state)
        if state.get("native"):
            network().native_reload(self.root, state["native"])
        elif state.get("nm"):
            from fake_networkmanager import boot
            boot(self.root, state)
        else:
            network().apply_config(self.root)

    def stop_hung(self):
        """Stop the stubs a hang_apply left running (teardown of the test)."""
        pids = self.root / "hung-stubs"
        for pid in pids.read_text().split() if pids.exists() else ():
            try:
                os.kill(int(pid), signal.SIGKILL)
            except ProcessLookupError:
                pass

    def guard_units(self):
        """The guard units, or the drop-ins under /run that outlived their units."""
        units, drop_ins = (sorted(item.name for item in (self.root / directory).glob("netops-guard-*"))
                           for directory in ("etc/systemd/system", "run/systemd/system"))
        return units or drop_ins

    def staged(self):
        directory = self.root / "var/lib/netops-admin"
        return sorted(item.name for item in directory.iterdir() if item.name != "guard.lock") if directory.exists() else []

    def kernel_links(self):
        return [link["name"] for link in network().kernel(self.root)[0]]

    def guard_in_background(self):
        """The guard timer elapses now and its service starts while Admin waits; returns once the service holds the
        safeguard lock and runs its reload (slow_apply keeps the reload running until a step waits for the lock, at
        most that many seconds)."""
        state = load_state(self.root)
        unit = next(unit for unit, timer in state["timers"].items() if timer["next"] is not None)
        state["clock"] = max(state["clock"], state["timers"][unit]["next"])
        state["timers"][unit]["next"] = None
        save_state(self.root, state)
        import subprocess

        marker = self.root / "apply-started"
        marker.unlink(missing_ok=True)
        (self.root / "lock-waited").unlink(missing_ok=True)
        process = subprocess.Popen([str(self.root / "stub-bin/systemctl"), "start", unit[:-len(".timer")] + ".service"],
                                   env=environment(self.root, "admin"), stdout=subprocess.DEVNULL,
                                   stderr=subprocess.DEVNULL)
        deadline = time.monotonic() + 20
        while not marker.exists():
            if time.monotonic() > deadline or process.poll() is not None:
                raise AssertionError("the guard service did not reach its reload")
            time.sleep(0.05)
        return process

    # -- the SSH transport under DeviceAccess.linux_command --------------------------------------------------------

    def access_fault(self, account, fault):
        """The change that is active now took this from the account; the return of the guard gives it back."""
        assert fault in ACCESS_FAULTS
        self.update(access_faults={**self.state.get("access_faults", {}), account: fault})

    def run_command(self, address, port, login, credential, host_key_line, command, **_options):
        from netops_core import ssh

        account = "check" if credential.login == LOGINS["check"][0] else "admin"
        assert credential.login == LOGINS[account][0] and host_key_line.startswith(address + " ")
        assert "\n" not in command and "\r" not in command, "an SSH exec command is a single line"
        (self.check_log if account == "check" else self.log).append(command)
        if load_state(self.root)["cut"]:
            raise ssh.SshError("ssh: connect to host %s port %s: Connection timed out" % (address, port), rc=255)
        # a command that sudo only lists does not run: no hook of that command
        executed = command.split(" && sudo -n -l ", 1)[0]
        for item in list(self.hooks):
            pattern, hook = item
            if re.search(pattern, executed):
                self.hooks.remove(item)
                hook()
        if access_fault(self.root, account) == "cut":
            raise ssh.SshError("ssh: connect to host %s port %s: Connection timed out" % (address, port), rc=255)
        # every exec is its own SSH connection with its own client port (Admin keeps no shared Linux session)
        self.client_port = getattr(self, "client_port", 50000) + 1
        rc, out, err = run_sh(self.root, rewrite(self.root, command), account, port=self.client_port)
        if self.kill_after is not None and re.search(self.kill_after, executed):
            self.kill_after = None
            raise Killed(command)
        if load_state(self.root).get("exec_timeout"):
            self.update(exec_timeout=False)
            raise ssh.SshError("ssh command timed out", rc=255)
        if load_state(self.root)["cut"]:
            # the command ran on the host; its answer is lost with the path
            raise ssh.SshError("Connection to %s closed by remote host." % address, rc=255)
        return SimpleNamespace(rc=rc, stdout=out.encode(), stderr=err.encode())

    def scan(self, address, port, fingerprint, timeout, legacy=None):
        return "%s ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFakeLinuxHostKey" % address

    def install(self, monkeypatch):
        from netops_admin import access, plugin_host

        # Plugin adapters can retain the original cached host supplier across tests.
        undo = monkeypatch.undo

        def restore_transport():
            try:
                undo()
            finally:
                plugin_host.host.cache_clear()

        monkeypatch.setattr(monkeypatch, "undo", restore_transport)
        monkeypatch.setattr(access.ssh, "run_command", self.run_command)
        monkeypatch.setattr(access.hostkey, "scan", self.scan)
        plugin_host.host.cache_clear()

    def linux_command(self, command, *, check=False):
        """A direct command of one account through the same transport (test reads only)."""
        result = self.run_command(SERVER, 22, None, SimpleNamespace(login=LOGINS["check" if check else "admin"][0]),
                                  "%s ssh-ed25519 x" % SERVER, command)
        return result.rc, result.stdout.decode(), result.stderr.decode()


def pycache():
    """The bytecode directory of the stubs, one per test process (removed when it exits)."""
    if not _PYCACHE:
        import atexit
        import shutil
        import tempfile

        _PYCACHE.append(tempfile.mkdtemp(prefix="fake-linux-pycache-"))
        atexit.register(shutil.rmtree, _PYCACHE[0], True)
    return _PYCACHE[0]


def copy_tree(source, target):
    """Copy a directory tree; an absolute path of the source in a file (etc/nftables.conf) names the target instead.
    Modes and modification times are kept."""
    import shutil

    source, target = Path(source), Path(target)
    shutil.copytree(source, target, symlinks=True)
    old, new = str(source).encode(), str(target).encode()
    for directory, _names, files in os.walk(target):
        for name in files:
            path = Path(directory, name)
            if path.is_symlink():
                continue
            data = path.read_bytes()
            if old in data:
                info = path.stat()
                path.write_bytes(data.replace(old, new))
                os.utime(path, ns=(info.st_atime_ns, info.st_mtime_ns))


def write_vault(path):
    path.write_text(json.dumps({"version": 2, "credentials": {
        "netops-admin": {"kind": "password", "login": "netops-admin", "value": "write-account-test-value"},
        "netops-check": {"kind": "password", "login": "netops-check", "value": "check-account-test-value"}}}))
    path.chmod(0o600)
    return str(path)


# --- shared state ----------------------------------------------------------------------------------------------------

def load_state(root):
    return json.loads((Path(root) / "state.json").read_text())


def save_state(root, state):
    path = Path(root) / "state.json"
    temporary = path.with_name("state.%d.tmp" % os.getpid())
    temporary.write_text(json.dumps(state, sort_keys=True))
    os.replace(temporary, path)
    (Path(root) / "proc/uptime").write_text("%.2f 0.00\n" % (state["clock"] - state["boot"]))
    (Path(root) / "proc/sys/kernel/random/boot_id").write_text(state["boot_id"] + "\n")


def families():
    """The modules of the command families; they import this module, so the import runs on the call."""
    return tuple(importlib.import_module(name) for name in FAMILIES)


def network():
    return importlib.import_module("fake_linux_network")


def dispatch(root, account, program, args):
    """The answer of one command: of the family that knows it, else of this module; exit status 127 when none does."""
    for family in families():
        answer = family.handle(root, account, program, args)
        if answer is not None:
            return answer
    answer = STUB[program](root, account, args) if program in STUB else None
    return answer if answer is not None else (127, "", "sh: 1: %s: not found\n" % program)


# the restore script the device commands run themselves: its text has device paths as well
GUARD_SCRIPT = re.compile(r'/bin/sh (?="?(?:\$d|/var/lib/netops-admin/[0-9a-f]{32})/restore\b)')


def rewrite(root, text):
    text = GUARD_SCRIPT.sub("guard-script ", text)
    for family in families():
        for path, program in family.PATHS.items():
            text = text.replace(path, program)
    for name in network().SBIN:
        text = text.replace("/usr/sbin/" + name, "%s/stub-sbin/%s" % (root, name))
    return DEVICE_PATH.sub(lambda found: "%s/%s" % (root, found.group(1)), text)


def device_path(root, path):
    text = str(path)
    return text[len(str(root)):] if text.startswith(str(root) + "/") else text


def environment(root, account, port=50000, sbin=False):
    client = CHECK_CLIENT if account == "check" else WRITE_CLIENT
    path = "%s/stub-bin:%s/stub-sbin:/usr/bin:/bin" % (root, root) if sbin else "%s/stub-bin:/usr/bin:/bin" % root
    return {"PATH": path, "TMPDIR": "%s/tmp" % root, "HOME": "%s/tmp" % root,
            "LC_ALL": "C", "NETOPS_FAKE_ROOT": str(root), "NETOPS_FAKE_ACCOUNT": account,
            "NETOPS_FAKE_PORT": str(port), "SSH_CONNECTION": "%s %d %s 22" % (client, port, SERVER)}


def run_sh(root, command, account, args=(), port=50000, sbin=False):
    import subprocess

    completed = subprocess.run(["/bin/sh", "-c", command, *args], capture_output=True,
                               env=environment(root, account, port, sbin), timeout=120, check=False)
    rc = completed.returncode if completed.returncode >= 0 else 128 - completed.returncode
    return rc, completed.stdout.decode(), completed.stderr.decode()


def main(name, argv):
    root = Path(os.environ["NETOPS_FAKE_ROOT"])
    account = os.environ["NETOPS_FAKE_ACCOUNT"]
    rc, out, err = dispatch(root, account, name, argv)
    sys.stdout.write(out)
    sys.stderr.write(err)
    sys.stdout.flush()
    return rc


def access_fault(root, account):
    return load_state(root).get("access_faults", {}).get(account)


# --- sudo, accounts, clock --------------------------------------------------------------------------------------------

def sudo_listing(state):
    """The listing of sudo -l for the check account (check_sudo): None when sudo refuses to list its rights."""
    if state["check_sudo"] in ("none", "password"):
        return None
    if isinstance(state["check_sudo"], list):
        # the lines a test sets, in the listing form of sudo
        return "".join("    %s\n" % line for line in state["check_sudo"])
    if state["check_sudo"] == "nm":
        from netops_core.plugins.lx.plan.linux_networkmanager import CHECK_SUDO
        return "    (root) NOPASSWD: " + CHECK_SUDO + "\n"
    return (FIXTURES / ("sudo-l-check-%s.txt" % state["check_sudo"])).read_text()


def sudo_allows(root, listing, args):
    """Whether an entry of the listing allows the command without a password: the same command with the same arguments,
    with arguments that match its ^regular expression$, or with any when the entry names none."""
    programs = {path: program for family in families() for path, program in family.PATHS.items()}
    fedora = "ID=fedora" in (Path(root) / "etc/os-release").read_text().splitlines()
    given = " ".join(device_path(root, item) for item in args[1:])
    for entry in re.findall(r"(?m)^ +\([^)]*\) (.+)$", listing):
        if entry == "NOPASSWD: ALL":
            return True
        path, _, wanted = entry.removeprefix("NOPASSWD: ").partition(" ")
        if fedora and path.startswith("/usr/bin/") and path not in programs:
            # /usr/sbin is a link to bin there: an entry names the command of either one
            path = path if path == args[0] else path.replace("/usr/bin/", "/usr/sbin/", 1)
        if entry.startswith("NOPASSWD: ") and programs.get(path, path) == args[0] and (
                not wanted or wanted == given or wanted.startswith("^") and re.fullmatch(wanted[1:-1], given)):
            return True
    return False


def sudo(root, account, argv):
    args = argv[1:] if argv[:1] == ["-n"] else argv
    if account == "check":
        state = load_state(root)
        listing = sudo_listing(state)
        if args == ["-l"]:
            # without a sudo entry, and with an entry that needs a password, an account cannot list its rights
            # without a password (Debian 13.7, sudo 1.9.16p2, measured for the account without an entry)
            return (1, "", "sudo: a password is required\n") if listing is None else (0, listing, "")
        if not args or not sudo_allows(root, listing or "", args):
            return 1, "", "sudo: a password is required\n"
        if args[0] == CHECK_NETPLAN and len(args) == 2:
            # GNU sha256sum as root (the test image has BusyBox, whose messages differ): its C-locale message, named
            # as invoked through the sudo entry (measured on Ubuntu 24.04 with the real tools)
            path = device_path(root, args[1])
            hidden = [Path(root, item.lstrip("/")) for item in state.get("check_unsearchable", ())]
            for item in hidden:
                item.chmod(0o755)
            try:
                data = Path(args[1]).read_bytes()
            except FileNotFoundError:
                return 1, "", f"/usr/bin/sha256sum: {path}: No such file or directory\n"
            finally:
                for item in hidden:
                    item.chmod(0o000)
            return 0, f"{sha256(data)}  {path}\n", ""
    if account == "admin" and args[:2] == ["-l", "-U"] and len(args) == 3:
        # root's list of another account's rights (Debian 13.7, sudo 1.9.16p2: the form without an entry is measured,
        # the listing of an entry is the form of sudo -l)
        if load_state(root).get("sudo_rs"):
            # sudo-rs 0.2.13 of Ubuntu 26.04 refuses it also to an administrator (measured)
            return 1, "", "sudo: Sorry, user netops-admin is not allowed to execute 'list' as %s on host.\n" % args[2]
        check_sudo = load_state(root)["check_sudo"]
        if args[2] == LOGINS["check"][0] and check_sudo == "none":
            return 0, "User %s is not allowed to run sudo on debian-host.\n" % args[2], ""
        entry = "(ALL) ALL" if check_sudo == "password" else "(root) NOPASSWD: ALL"
        return 0, "User %s may run the following commands on debian-host:\n    %s\n" % (args[2], entry), ""
    if account == "admin":
        fault = access_fault(root, account)
        confirmation = args[-2:-1] == ["netops-confirm"]
        listing = args[:1] == ["-l"] and len(args) > 1
        if fault == "sudo" or fault == "probe" and not listing or fault == "confirm" and confirmation:
            # sudo -n -l of a command that is not allowed: exit status 1 without a text (measured on sudo and sudo-rs)
            return 1, "", "" if listing else "sudo: a password is required\n"
        if listing:
            # an allowed command is printed with its arguments, nothing runs (measured)
            return 0, " ".join(args[1:]) + "\n", ""
    # root searches every directory: a directory the test made unsearchable (mode 000, for the accounts that run as
    # the test user) is searchable for the time of a sudo command; a message names the device path, as on the host
    import subprocess

    env = dict(environment(root, account, sbin=True), NETOPS_FAKE_SUDO="1")
    hidden = [Path(root, path.lstrip("/")) for path in load_state(root).get("check_unsearchable", ())]
    for path in hidden:
        path.chmod(0o755)
    try:
        known = {*STUB, *(name for family in families() for name in family.COMMANDS)}
        if args and args[0] in known and args[0] not in SUDO_SUBPROCESS:
            # a stub command (first in the PATH) runs in this process with the environment it would get as a child
            saved = dict(os.environ)
            os.environ.clear()
            os.environ.update(env)
            try:
                rc, out, err = dispatch(root, account, args[0], args[1:])
            finally:
                os.environ.clear()
                os.environ.update(saved)
        else:
            completed = subprocess.run(args, capture_output=True, env=env, timeout=120, check=False)
            rc = completed.returncode if completed.returncode >= 0 else 128 - completed.returncode
            out, err = completed.stdout.decode(), completed.stderr.decode()
    finally:
        for path in hidden:
            path.chmod(0o000)
    return rc, out, err.replace(str(root), "")


def account_id(root, account, argv):
    login, uid = LOGINS[account]
    if argv == ["-un"]:
        fault = access_fault(root, account)
        name = {"name": "someone\n", "empty": ""}.get(fault, login + "\n")
        return (1 if fault == "status" else 0), name, ""
    if argv == ["-u"]:
        return 0, uid + "\n", ""
    if argv == ["-Gn"]:
        groups = load_state(root)["check_groups"] if account == "check" else [login, "sudo"]
        return 0, " ".join(groups) + "\n", ""
    return None


def date(root, account, argv):
    if argv == ["+%s"]:
        return 0, "%d\n" % int(load_state(root)["clock"]), ""
    return None


def flock(root, account, argv):
    """util-linux flock -w SECONDS FD, the form of the device scripts (the test image has BusyBox flock without -w):
    lock the descriptor inherited from the script, which keeps the lock after the stub exits, like util-linux."""
    import fcntl

    if len(argv) != 3 or argv[0] != "-w":
        raise AssertionError("unknown flock call %r" % argv)
    descriptor, seconds = int(argv[2]), float(argv[1])
    if not wait_for_return(root, seconds):
        return 1, "", ""
    try:
        fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
        return 0, "", ""
    except BlockingIOError:
        # a step waits for the lock another one holds (the slow_apply reload of a guard ends on it)
        (Path(root) / "lock-waited").touch()
    if seconds <= 0:
        return 1, "", ""

    def expired(_signal, _frame):
        raise TimeoutError

    signal.signal(signal.SIGALRM, expired)
    signal.setitimer(signal.ITIMER_REAL, seconds)
    try:
        fcntl.flock(descriptor, fcntl.LOCK_EX)
    except TimeoutError:
        return 1, "", ""
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
    return 0, "", ""


# --- systemd -------------------------------------------------------------------------------------------------------

def next_elapse(root, unit, state):
    """The earliest point of a timer that systemd starts or loads again now, from its unit file and its drop-ins under
    /run (an empty value resets all points). systemd starts with the boot of the simulated host."""
    files = [Path(root) / "etc/systemd/system" / unit,
             *sorted((Path(root) / "run/systemd/system" / (unit + ".d")).glob("*.conf"))]
    points = []
    for name, value in re.findall(r"^(On[A-Za-z]+Sec)=([0-9]*)$", "\n".join(file.read_text() for file in files), re.M):
        base = {"OnActiveSec": state["clock"], "OnBootSec": state["boot"], "OnStartupSec": state["boot"]}[name]
        points = [*points, base + int(value)] if value else []
    return min(points)


def crash_point(root, name):
    """Power loss at this step: the script that called the stub dies with it (SIGKILL), nothing after it runs."""
    state = load_state(root)
    if state["crash_on"] == name:
        # with power_loss the host is down until reboot(): the SSH session of the step is lost as well
        state.update(crash_on=None, cut=state["cut"] or state["power_loss"], power_loss=False)
        save_state(root, state)
        os.kill(os.getppid(), signal.SIGKILL)
        os.kill(os.getpid(), signal.SIGKILL)


def systemctl(root, account, argv):
    root = Path(root)
    units = root / "etc/systemd/system"
    state = load_state(root)
    command = argv[0]
    if command == "daemon-reload":
        assert account == "admin"
        crash_point(root, "daemon-reload")
        state = load_state(root)
        if state.get("reload_fails"):
            return 1, "", "Failed to reload daemon: No space left on device\n"
        for unit in list(state["timers"]):
            if not (units / unit).exists():
                if state["timers"][unit]["next"] is not None:
                    # the unit file of a running timer is gone: the timer fails (measured on systemd 252)
                    state["timers"][unit].update(next=None, enabled=False, failed=True)
                if state["timers"][unit].get("failed"):
                    # listed until its failed state is reset, also after disable, stop and further reloads (measured)
                    continue
                # timers_stay: systemd still lists the removed timer until that time (an unfinished cleanup)
                if state["clock"] < state.get("timers_stay", 0):
                    state["timers"][unit].update(next=None, enabled=False)
                    continue
                state["timers"].pop(unit)
            elif state["timers"][unit]["next"] is not None:
                state["timers"][unit]["next"] = next_elapse(root, unit, state)
        save_state(root, state)
        return 0, "", ""
    if command == "enable" and argv[1] == "--now":
        unit = argv[2]
        if not (units / unit).exists():
            return 1, "", "Failed to enable unit: Unit file %s does not exist.\n" % unit
        state["timers"][unit] = {"next": next_elapse(root, unit, state), "enabled": True, "started": state["clock"],
                                 "last": None}
        save_state(root, state)
        # a fresh timer (no last trigger) fires a point that already passed at once
        fire_due(root)
        return 0, "", "Created symlink /etc/systemd/system/timers.target.wants/%s.\n" % unit
    if command == "disable" and argv[1] == "--now":
        unit = argv[2]
        if unit in state["timers"]:
            state["timers"][unit].update(enabled=False, next=None)
            save_state(root, state)
            crash_point(root, "disabled")
            return 0, "", "Removed \"/etc/systemd/system/timers.target.wants/%s\".\n" % unit
        return 1, "", "Failed to disable unit: Unit file %s does not exist.\n" % unit
    if command == "reset-failed":
        timer = state["timers"].get(argv[1])
        if timer is None:
            return 1, "", "Failed to reset failed state of unit %s: Unit %s not loaded.\n" % (argv[1], argv[1])
        if timer.pop("failed", None) and not (units / argv[1]).exists():
            state["timers"].pop(argv[1])
        save_state(root, state)
        return 0, "", ""
    if command == "is-enabled":
        unit = argv[1]
        if not (units / unit).exists():
            return 4, "not-found\n", ""
        timer = state["timers"].get(unit)
        return (0, "enabled\n", "") if timer and timer["enabled"] else (1, "disabled\n", "")
    if command in ("is-active", "show"):
        unit = argv[-1]
        if unit.endswith(".timer"):
            timer = state["timers"].get(unit)
            value = "active" if timer and timer["next"] is not None else "inactive"
        elif unit.startswith("netops-guard-"):
            value = "activating" if unit in state["running"] else "inactive"
        else:
            value = state["services"].get(unit, "inactive")
        if command == "show":
            return 0, value + "\n", ""
        return (0 if value == "active" else 3), ("" if "--quiet" in argv else value + "\n"), ""
    if command == "list-timers":
        import fnmatch

        pattern = argv[3]
        rows = []
        for unit, timer in sorted(state["timers"].items()):
            if not (units / unit).exists() and state["clock"] >= state.get("timers_stay", float("inf")):
                continue
            # --all: every loaded timer, also one without a next elapse (an elapsed OnActiveSec timer stays loaded
            # until its unit file is removed and systemd reloaded): next and left are null
            if fnmatch.fnmatch(unit, pattern):
                rows.append({"next": None if timer["next"] is None else int(timer["next"] * 1e6),
                             "left": None if timer["next"] is None else int(timer["next"] * 1e6),
                             "last": int((timer["last"] or 0) * 1e6),
                             "passed": int((state["clock"] - timer["last"]) * 1e6) if timer["last"] else 0,
                             "unit": unit, "activates": unit[:-len(".timer")] + ".service"})
        return 0, json.dumps(rows) + "\n", ""
    if command == "start":
        if state.get("masked"):
            return 1, "", "Failed to start %s: Unit %s is masked.\n" % (argv[1], argv[1])
        held = held_until(root, argv[1], state) - state["clock"]
        if held > 0:
            # the start job waits in the queue for the units ordered before the service, also after the exec ended
            if argv[1] not in state["queued"]:
                state["queued"].append(argv[1])
            state["clock"] += min(held, EXEC_SECONDS)
            state["exec_timeout"] = held > EXEC_SECONDS
            save_state(root, state)
            fire_due(root)
            return (1 if held > EXEC_SECONDS else 0), "", ""
        if state.get("return_seconds") and argv[1] not in state.get("returning", {}):
            begin_return(root, argv[1], state["clock"])
        if argv[1] in load_state(root).get("returning", {}):
            # the start of a oneshot service waits for its end, also when it already runs
            if not wait_for_return(root, EXEC_SECONDS):
                state = load_state(root)
                state["exec_timeout"] = True
                save_state(root, state)
                return 1, "", ""
            return 0, "", ""
        return start_service(root, argv[1])
    return None


def guard_script(root, account, argv):
    path = Path(argv[0])
    if not path.exists():
        return 2, "", "/bin/sh: 0: cannot open %s: No such file\n" % argv[0]
    return run_sh(root, rewrite(root, path.read_text()), "admin", ["restore"], sbin=True)


def begin_return(root, unit, since):
    """The guard service starts and takes return_seconds of the simulated clock: systemd shows it running, it holds
    the safeguard lock and "restored" is missing; the login it returned works again at once (access_faults)."""
    state = load_state(root)
    state["running"].append(unit)
    state.setdefault("returning", {})[unit] = since + state["return_seconds"]
    state.pop("access_faults", None)
    save_state(root, state)


def wait_for_return(root, seconds):
    """A step waits for the lock or the end of a running guard service: the clock goes on, at most by seconds.
    Whether the service ended (at once when none runs)."""
    state = load_state(root)
    if not state.get("returning"):
        return True
    left = max(max(state["returning"].values()) - state["clock"], 0)
    state["clock"] += min(left, seconds)
    save_state(root, state)
    fire_due(root)
    return left <= seconds


def start_service(root, unit):
    root = Path(root)
    path = root / "etc/systemd/system" / unit
    if not path.exists():
        return 5, "", "Failed to start %s: Unit %s not found.\n" % (unit, unit)
    found = re.search(r"^ExecStart=/bin/sh (\S+)$", path.read_text(), re.M)
    script = (root / found.group(1).lstrip("/")).read_text()
    state = load_state(root)
    state["running"].append(unit)
    save_state(root, state)
    try:
        rc, _out, _err = run_sh(root, rewrite(root, script), "admin", ["restore"], sbin=True)
    finally:
        state = load_state(root)
        if unit in state["running"]:
            state["running"].remove(unit)
        if rc == 0:
            state.pop("access_faults", None)
        save_state(root, state)
    if rc != 0:
        return 1, "", "Job for %s failed because the control process exited with error code.\n" % unit
    return 0, "", ""


def held_until(root, unit, state):
    """When the last unit that After= of the service names ends its start (0: none is starting)."""
    path = Path(root) / "etc/systemd/system" / unit
    after = re.findall(r"^After=(.*)$", path.read_text(), re.M) if path.exists() else []
    return max((state.get("starting", {}).get(name, 0) for name in " ".join(after).split()), default=0)


def fire_due(root):
    while True:
        state = load_state(root)
        free = [unit for unit in state.get("queued", ()) if held_until(root, unit, state) <= state["clock"]]
        if free:
            state["queued"].remove(free[0])
            save_state(root, state)
            start_service(root, free[0])
            continue
        ended = sorted(unit for unit, until in state.get("returning", {}).items() if until <= state["clock"])
        if ended:
            # the slow service ends now: its script runs, and only then the lock is free and "restored" is written
            state["returning"].pop(ended[0])
            state["running"].remove(ended[0])
            save_state(root, state)
            start_service(root, ended[0])
            continue
        due = sorted(unit for unit, timer in state["timers"].items()
                     if timer["next"] is not None and timer["next"] <= state["clock"])
        if not due:
            return
        elapsed, service = state["timers"][due[0]]["next"], due[0][:-len(".timer")] + ".service"
        state["timers"][due[0]].update(next=None, last=state["clock"])
        if state.get("masked"):
            # systemd cannot start the service: nothing runs and the timer fails (measured on systemd 252)
            state["timers"][due[0]].update(last=None, failed=True)
            save_state(root, state)
            continue
        if held_until(root, service, state) > state["clock"]:
            state["queued"].append(service)
            save_state(root, state)
            continue
        save_state(root, state)
        if state.get("return_seconds"):
            begin_return(root, service, elapsed)
        else:
            start_service(root, service)


def stat_file(root, account, args):
    if args[:3] == ["-c", "%u:%a:%h", "--"] and len(args) == 4:
        info = Path(args[3]).stat()
        return 0, f"0:{info.st_mode & 0o777:o}:{info.st_nlink}\n", ""
    if args[:3] == ["-c", "%d", "--"] and len(args) == 4:
        return 0, f"{Path(args[3]).stat().st_dev}\n", ""
    if args[:3] == ["-c", "%.6Z", "--"] and len(args) == 4:
        # GNU stat: the status change time (ctime) with six decimals; it cannot be set back like the modification time
        return 0, "%.6f\n" % Path(args[3]).stat().st_ctime, ""
    return None


def dpkg_query(root, account, args):
    """The state of the package pve-manager (pve_manager: exit status and output), the only one Admin asks for."""
    if args != ["-W", "-f=${db:Status-Status} ${Version}", "pve-manager"]:
        return None
    rc, out = load_state(root)["pve_manager"]
    return rc, out, "" if rc == 0 else "dpkg-query: no packages found matching pve-manager\n"


def find(root, account, args):
    """find PATH... [-maxdepth 0] [! ( -type l -lname /dev/null )] -writable -print: the paths the account may write
    (access(2), ACLs included), with everything below each PATH without -maxdepth 0. Only the write account owns the
    simulated files; for the check account the paths in check_writable are writable (an ACL or a group the test
    grants) and so are the links to /dev/null in check_masks, because access(2) follows them."""
    assert args[-2:] == ["-writable", "-print"], args
    args, not_masked = args[:-2], ["!", "(", "-type", "l", "-lname", "/dev/null", ")"]
    filtered = args[-len(not_masked):] == not_masked
    args = args[:-len(not_masked)] if filtered else args
    single = args[-2:] == ["-maxdepth", "0"]
    args = args[:-2] if single else args
    assert args and all(item.startswith("/") for item in args), args
    paths = [device_path(root, item) for item in args]
    if account == "check":
        state = load_state(root)
        granted = state["check_writable"] + ([] if filtered else state["check_masks"])
        found = [item for item in granted if item in paths or not single and any(
            item.startswith(path.rstrip("/") + "/") for path in paths)]
        return 0, "".join(path + "\n" for path in found), ""
    return 0, "".join(path + "\n" for path in paths if Path(root, path.lstrip("/")).exists()), ""


# sudo runs these stubs as a child: crash_point (systemctl daemon-reload, disable) kills the caller of the stub
SUDO_SUBPROCESS = frozenset(("systemctl",))
STUB = {"systemctl": systemctl, "sudo": sudo, "date": date, "id": account_id, "flock": flock, "stat": stat_file,
        "find": find, "dpkg-query": dpkg_query, "guard-script": guard_script}


def sha256(data):
    import hashlib

    return hashlib.sha256(data).hexdigest()


def b64(data):
    import base64

    return base64.b64encode(data).decode()
