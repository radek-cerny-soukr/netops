"""Simulated Ubuntu 24.04.5 host for the Linux Admin tests (netplan with systemd-networkd).

Only the SSH transport is replaced: ``ssh.run_command`` and the host key scan under ``DeviceAccess.linux_command``.
Every command of the write and the check account (reads, the netplan validation, the safeguard staging, the write and
reload, the restore script of the guard service, the confirmation and the cleanup) runs with the real /bin/sh and
coreutils in a private root: absolute device paths are rewritten under the root, and systemctl, netplan, rsyslogd,
sudo, ip, timedatectl, date, id, getent and flock (util-linux ``-w``; the test image has BusyBox) are stub commands
that call back into this module. The stubs
simulate systemd timers and services (an enabled timer is started again at boot; an OnBootSec point that passed
before the timer started fires at once, as measured on systemd 255), netplan (merge of all files, validation with
the real error format including the source line, apply, ``status --diff``), the kernel (a VLAN stays until
``ip link delete``) and sudo (the check account has one entry). Test controls cut the SSH path while a given address
is applied, run the guard service while Admin waits for its lock and stop a script by power loss. Reads are rendered
in the real formats of fixtures/linux_admin (PROVENANCE.md).
"""

from __future__ import annotations

# Every stub call is a new interpreter that imports this module: modules only some stubs need are imported where they
# are used (base64, fcntl, fnmatch, hashlib, ipaddress, subprocess, tempfile, uuid).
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
ADMIN_FILE = "etc/netplan/00-installer-config.yaml"
ADMIN_NETPLAN = {"network": {"version": 2, "ethernets": {
    "eth0": {"addresses": ["203.0.113.9/24"], "routes": [{"to": "default", "via": "203.0.113.1"}]},
    "eth1": {"addresses": ["192.0.2.10/24"]},
    "eth2": {"addresses": ["198.51.100.10/24"]},
}}}
MACS = {"eth0": "00:00:5e:00:53:03", "eth1": "00:00:5e:00:53:01", "eth2": "00:00:5e:00:53:02"}
CHECK_NETPLAN = "/usr/bin/sha256sum"
RSYSLOG_CONF = ("# /etc/rsyslog.conf configuration file for rsyslog (abridged)\nmodule(load=\"imuxsock\")\n"
                "$IncludeConfig /etc/rsyslog.d/*.conf\n")
DEFINITION_KEYS = ("addresses", "routes", "link", "id", "dhcp4", "match", "set-name", "access-points", "mtu")
STUBS = ("systemctl", "netplan", "rsyslogd", "sudo", "ip", "timedatectl", "date", "id", "getent", "flock",
         "networkctl", "ifquery", "ifreload", "ss", "netops-linux-account", "nft", "nmcli", "stat", "find", "busctl")
# ifupdown2 installs its tools in /usr/sbin, outside the PATH of an account (Proxmox VE 9.3.1 on Debian 13.8, measured:
# PATH=/usr/local/bin:/usr/bin:/bin:/usr/games); sudo (secure_path) and systemd services find them: their stubs are
# in stub-sbin, named /usr/sbin/<tool> in a command, and only sudo and a started service search it
SBIN_STUBS = ("ifquery", "ifreload")
# ExecStart of rsyslog.service on Ubuntu 24.04 (rsyslog 8.2312) in the form of systemctl show -p ExecStart --value
# (systemd 255); derived, PROVENANCE.md
RSYSLOG_EXEC = ("{ path=/usr/sbin/rsyslogd ; argv[]=/usr/sbin/rsyslogd -n -iNONE%s ; ignore_errors=no ; "
                "start_time=[Fri 2026-12-04 08:00:01 UTC] ; stop_time=[n/a] ; pid=812 ; code=(null) ; status=0/0 }\n")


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
        (self.root / "etc/nftables.conf").write_text(f'include "{self.root}/etc/nftables.d/*.nft"\n')
        (self.root / "etc/os-release").write_text((FIXTURES / "os-release").read_text())
        (self.root / "etc/rsyslog.conf").write_text(RSYSLOG_CONF)
        admin = self.root / ADMIN_FILE
        admin.write_text("# administrator file (JSON flow form)\n" + json.dumps(ADMIN_NETPLAN) + "\n")
        admin.chmod(0o600)
        for name in STUBS:
            path = self.root / ("stub-sbin" if name in SBIN_STUBS else "stub-bin") / name
            path.write_text("#!%s -SIXpycache_prefix=%s\nimport sys\nsys.path[:0] = %r\nimport fake_linux\n"
                            "sys.exit(fake_linux.main(%r, sys.argv[1:]))\n"
                            % (sys.executable, pycache(), [TESTS, *filter(None, sys.path)], name))
            path.chmod(0o755)
        import uuid

        state = {"clock": START, "boot": START - 3600, "boot_id": str(uuid.uuid4()), "timers": {}, "services": {
            "systemd-networkd": "active", "NetworkManager": "inactive", "systemd-timesyncd": "active",
            "chrony": "inactive", "rsyslog": "active"}, "ntp": [], "applied": {}, "kernel_vlans": {},
            "foreign_removed": [], "ignore": [], "backend": {}, "netplan_ids": {}, "restarts": [], "running": [],
            "breaks": [], "cut": False, "check_sudo": "restricted", "check_groups": ["netops-check"],
            "crash_on": None, "power_loss": False, "slow_apply": 0, "hang_apply": 0, "rsyslog_args": "",
            "rsyslog_apparmor": False, "check_writable": [], "check_unsearchable": []}
        save_state(self.root, state)
        apply_config(self.root)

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

    def native(self, family):
        self.path(ADMIN_FILE).unlink()
        if family == "networkd":
            directory = self.path("/etc/systemd/network")
            directory.mkdir(parents=True)
            for name in ("eth0", "eth1", "eth2"):
                (directory / f"20_{name}.network").write_text(f"[Match]\nName={name}\n[Network]\n")
        else:
            directory = self.path("/etc/network/interfaces.d")
            directory.mkdir(parents=True)
            directory.parent.joinpath("interfaces").write_text(
                "auto lo\niface lo inet loopback\nauto eth0 eth1 eth2\n"
                "iface eth0 inet static\niface eth1 inet static\niface eth2 inet static\n"
                "source /etc/network/interfaces.d/*\n")
        self.path("/etc/os-release").write_text('ID=debian\nVERSION_ID="13"\n')
        # Debian names its point release only here (Debian 13.7, measured)
        self.path("/etc/debian_version").write_text("13.7\n")
        self.update(native=family, pve="yes" if family == "ifupdown2" else "no", routes6=[],
                    services={**self.state["services"], "systemd-networkd": "active" if family == "networkd" else "inactive"})
        native_reload(self.root, family)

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

    def reboot(self):
        """A restart: the kernel starts with the interfaces of the netplan files, networkd applies them, enabled
        timers start again (OnActiveSec from the boot), disabled ones and their running services are gone."""
        import uuid

        state = load_state(self.root)
        state.update(boot=state["clock"], boot_id=str(uuid.uuid4()), running=[], kernel_vlans={}, foreign_removed=[])
        for unit, timer in list(state["timers"].items()):
            if not timer["enabled"] or not (self.root / "etc/systemd/system" / unit).exists():
                state["timers"].pop(unit)
                continue
            active, boot = timer_settings(self.root, unit)
            points = [state["clock"] + active] + ([state["clock"] + boot] if boot is not None else [])
            timer.update(next=min(points), started=state["clock"], last=None)
        save_state(self.root, state)
        if state.get("native"):
            native_reload(self.root, state["native"])
        elif state.get("nm"):
            from fake_networkmanager import boot
            boot(self.root, state)
        else:
            apply_config(self.root)

    def stop_hung(self):
        """Stop the stubs a hang_apply left running (teardown of the test)."""
        pids = self.root / "hung-stubs"
        for pid in pids.read_text().split() if pids.exists() else ():
            try:
                os.kill(int(pid), signal.SIGKILL)
            except ProcessLookupError:
                pass

    def guard_units(self):
        return sorted(item.name for item in (self.root / "etc/systemd/system").iterdir()
                      if item.name.startswith("netops-guard-"))

    def staged(self):
        directory = self.root / "var/lib/netops-admin"
        return sorted(item.name for item in directory.iterdir() if item.name != "guard.lock") if directory.exists() else []

    def kernel_links(self):
        return [link["name"] for link in kernel(self.root)[0]]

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

    def run_command(self, address, port, login, credential, host_key_line, command, **_options):
        from netops_core import ssh

        account = "check" if credential.login == LOGINS["check"][0] else "admin"
        assert credential.login == LOGINS[account][0] and host_key_line.startswith(address + " ")
        assert "\n" not in command and "\r" not in command, "an SSH exec command is a single line"
        (self.check_log if account == "check" else self.log).append(command)
        if load_state(self.root)["cut"]:
            raise ssh.SshError("ssh: connect to host %s port %s: Connection timed out" % (address, port), rc=255)
        for item in list(self.hooks):
            pattern, hook = item
            if re.search(pattern, command):
                self.hooks.remove(item)
                hook()
        # every exec is its own SSH connection with its own client port (Admin keeps no shared Linux session)
        self.client_port = getattr(self, "client_port", 50000) + 1
        rc, out, err = run_sh(self.root, rewrite(self.root, command), account, port=self.client_port)
        if self.kill_after is not None and re.search(self.kill_after, command):
            self.kill_after = None
            raise Killed(command)
        if load_state(self.root)["cut"]:
            # the command ran on the host; its answer is lost with the path
            raise ssh.SshError("Connection to %s closed by remote host." % address, rc=255)
        return SimpleNamespace(rc=rc, stdout=out.encode(), stderr=err.encode())

    def scan(self, address, port, fingerprint, timeout, legacy=None):
        return "%s ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFakeLinuxHostKey" % address

    def install(self, monkeypatch):
        from netops_admin import access

        monkeypatch.setattr(access.ssh, "run_command", self.run_command)
        monkeypatch.setattr(access.hostkey, "scan", self.scan)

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


def rewrite(root, text):
    text = text.replace("/usr/sbin/nft", "nft").replace(
        "/usr/local/libexec/netops-linux-account", "netops-linux-account")
    for name in SBIN_STUBS:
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
    rc, out, err = STUB[name](root, account, argv)
    sys.stdout.write(out)
    sys.stderr.write(err)
    sys.stdout.flush()
    return rc


# --- sudo, accounts, clock --------------------------------------------------------------------------------------------

def sudo(root, account, argv):
    args = argv[1:] if argv[:1] == ["-n"] else argv
    if account == "check":
        state = load_state(root)
        if args == ["-l"] and state["check_sudo"] in ("none", "password"):
            # without a sudo entry, and with an entry that needs a password, an account cannot list its rights
            # without a password (Debian 13.7, sudo 1.9.16p2, measured for the account without an entry)
            return 1, "", "sudo: a password is required\n"
        if args == ["-l"]:
            if state["check_sudo"] == "nm":
                from netops_admin.linux_networkmanager import CHECK_SUDO
                return 0, "    (root) NOPASSWD: " + CHECK_SUDO + "\n", ""
            return 0, (FIXTURES / ("sudo-l-check-%s.txt" % state["check_sudo"])).read_text(), ""
        if state["check_sudo"] == "nm" and args[:1] == [CHECK_NETPLAN] and len(args) == 2:
            path = device_path(root, args[1])
            if re.fullmatch(r"/etc/NetworkManager/system-connections/netops-[A-Za-z0-9_-]+[.][1-9][0-9]*[.]nmconnection", path):
                try:
                    data = Path(args[1]).read_bytes()
                except FileNotFoundError:
                    return 1, "", f"/usr/bin/sha256sum: {path}: No such file or directory\n"
                return 0, f"{sha256(data)}  {path}\n", ""
        if args == [CHECK_NETPLAN, "%s/etc/netplan/90-netops.yaml" % root]:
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
        allowed = (args == ["nft", "-j", "list", "table", "inet", "netops"]
                   or args[:2] == ["netops-linux-account", "verify"])
        if not allowed and not (state["check_sudo"] == "all" and args):
            return 1, "", "sudo: a password is required\n"
    if account == "admin" and args[:2] == ["-l", "-U"] and len(args) == 3:
        # root's list of another account's rights (Debian 13.7, sudo 1.9.16p2: the form without an entry is measured,
        # the listing of an entry is the form of sudo -l)
        check_sudo = load_state(root)["check_sudo"]
        if args[2] == LOGINS["check"][0] and check_sudo == "none":
            return 0, "User %s is not allowed to run sudo on debian-host.\n" % args[2], ""
        entry = "(ALL) ALL" if check_sudo == "password" else "(root) NOPASSWD: ALL"
        return 0, "User %s may run the following commands on debian-host:\n    %s\n" % (args[2], entry), ""
    # root searches every directory: a directory the test made unsearchable (mode 000, for the accounts that run as
    # the test user) is searchable for the time of a sudo command; a message names the device path, as on the host
    import subprocess

    env = dict(environment(root, account, sbin=True), NETOPS_FAKE_SUDO="1")
    hidden = [Path(root, path.lstrip("/")) for path in load_state(root).get("check_unsearchable", ())]
    for path in hidden:
        path.chmod(0o755)
    try:
        if args and args[0] in STUB and args[0] not in SUDO_SUBPROCESS:
            # a stub command (first in the PATH) runs in this process with the environment it would get as a child
            saved = dict(os.environ)
            os.environ.clear()
            os.environ.update(env)
            try:
                rc, out, err = STUB[args[0]](root, account, args[1:])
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
        return 0, login + "\n", ""
    if argv == ["-u"]:
        return 0, uid + "\n", ""
    if argv == ["-Gn"]:
        groups = load_state(root)["check_groups"] if account == "check" else [login, "sudo"]
        return 0, " ".join(groups) + "\n", ""
    raise AssertionError("unknown id call %r" % argv)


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
        from fake_linux_l3 import getent as getent_user
        return getent_user(load_state(root), argv[1])
    raise AssertionError("unknown getent call %r" % argv)


def date(root, account, argv):
    if argv == ["+%s"]:
        return 0, "%d\n" % int(load_state(root)["clock"]), ""
    raise AssertionError("unknown date call %r" % argv)


def timedatectl(root, account, argv):
    if argv == ["show-timesync", "-p", "SystemNTPServers"]:
        return 0, "SystemNTPServers=%s\n" % " ".join(load_state(root)["ntp"]), ""
    raise AssertionError("unknown timedatectl call %r" % argv)


def flock(root, account, argv):
    """util-linux flock -w SECONDS FD, the form of the device scripts (the test image has BusyBox flock without -w):
    lock the descriptor inherited from the script, which keeps the lock after the stub exits, like util-linux."""
    import fcntl

    if len(argv) != 3 or argv[0] != "-w":
        raise AssertionError("unknown flock call %r" % argv)
    descriptor, seconds = int(argv[2]), float(argv[1])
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

def timer_settings(root, unit):
    text = (Path(root) / "etc/systemd/system" / unit).read_text()
    active = int(re.search(r"^OnActiveSec=([0-9]+)$", text, re.M).group(1))
    boot = re.search(r"^OnBootSec=([0-9]+)$", text, re.M)
    return active, None if boot is None else int(boot.group(1))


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
        for unit in list(state["timers"]):
            if not (units / unit).exists():
                state["timers"].pop(unit)
        save_state(root, state)
        return 0, "", ""
    if command == "enable" and argv[1] == "--now":
        unit = argv[2]
        if not (units / unit).exists():
            return 1, "", "Failed to enable unit: Unit file %s does not exist.\n" % unit
        active, boot = timer_settings(root, unit)
        state["timers"][unit] = {"next": state["clock"] + active, "enabled": True, "started": state["clock"],
                                 "last": None}
        save_state(root, state)
        if boot is not None and state["boot"] + boot <= state["clock"]:
            # systemd 255: a fresh timer (no last trigger) fires an OnBootSec point that already passed at once
            start_service(root, unit[:-len(".timer")] + ".service")
        return 0, "", "Created symlink /etc/systemd/system/timers.target.wants/%s.\n" % unit
    if command == "disable" and argv[1] == "--now":
        unit = argv[2]
        if unit in state["timers"]:
            state["timers"][unit].update(enabled=False, next=None)
            save_state(root, state)
            crash_point(root, "disabled")
            return 0, "", "Removed \"/etc/systemd/system/timers.target.wants/%s\".\n" % unit
        return 1, "", "Failed to disable unit: Unit file %s does not exist.\n" % unit
    if argv == ["is-enabled", "nftables.service"]:
        return (1, "disabled\n", "") if state.get("nft_boot_unverified") else (0, "enabled\n", "")
    if argv == ["show", "-p", "ExecStart", "--value", "nftables.service"]:
        return 0, "{ path=/usr/sbin/nft ; argv[]=/usr/sbin/nft -f /etc/nftables.conf ; }\n", ""
    if argv == ["show", "-p", "ExecStart", "--value", "rsyslog.service"]:
        # rsyslog_exec: a whole other command line of the unit (a wrapper that starts rsyslogd itself)
        return 0, state.get("rsyslog_exec") or RSYSLOG_EXEC % state["rsyslog_args"], ""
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
        return start_service(root, argv[1])
    if command in ("restart", "try-restart"):
        service = argv[1]
        state["restarts"].append(service)
        if service == "systemd-timesyncd":
            state["ntp"] = timesyncd_servers(root)
        save_state(root, state)
        return 0, "", ""
    raise AssertionError("unknown systemctl call %r" % argv)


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
        save_state(root, state)
    if rc != 0:
        return 1, "", "Job for %s failed because the control process exited with error code.\n" % unit
    return 0, "", ""


def fire_due(root):
    while True:
        state = load_state(root)
        due = sorted(unit for unit, timer in state["timers"].items()
                     if timer["next"] is not None and timer["next"] <= state["clock"])
        if not due:
            return
        state["timers"][due[0]].update(next=None, last=state["clock"])
        save_state(root, state)
        start_service(root, due[0][:-len(".timer")] + ".service")


def timesyncd_servers(root):
    servers = []
    directory = Path(root) / "etc/systemd/timesyncd.conf.d"
    for path in sorted(directory.glob("*.conf")) if directory.exists() else ():
        for line in path.read_text().splitlines():
            if line.startswith("NTP="):
                servers.extend(line[4:].split())
    return servers


# --- rsyslog -------------------------------------------------------------------------------------------------------

def rsyslogd(root, account, argv):
    if argv == ["-N1"]:
        return 0, "", (FIXTURES / "rsyslogd-N1-valid.txt").read_text()
    if argv[:2] == ["-N1", "-f"] and argv[3:] == ["-o", "/dev/stdout"]:
        return rsyslog_full(root, Path(argv[2]))
    if argv[:2] == ["-N1", "-f"]:
        config = device_path(root, argv[2])
        if load_state(root)["rsyslog_apparmor"] and not (
                config == "/etc/rsyslog.conf" or config.startswith("/etc/rsyslog.d/")):
            # the enforced AppArmor profile of rsyslogd (Ubuntu 26.04) lets it read only its configuration paths,
            # also as root (real output, PROVENANCE.md)
            return 1, "", (FIXTURES / "rsyslogd-N1-apparmor-denied.txt").read_text().replace(
                "/tmp/tmp.34lCMQRlHo", config)
        text = Path(argv[2]).read_text()
        if 'protocol="udp"' in text or 'protocol="tcp"' in text:
            return 0, "", (FIXTURES / "rsyslogd-N1-valid.txt").read_text()
        return 1, "", (FIXTURES / "rsyslogd-N1-invalid.txt").read_text()
    if argv == ["-N1", "-o", "/dev/stdout"]:
        return rsyslog_full(root, Path(root) / "etc/rsyslog.conf")
    raise AssertionError("unknown rsyslogd call %r" % argv)


def rsyslog_full(root, conf):
    """The consolidated configuration of one main file (format of rsyslogd 8.2312 -o, not stored as a fixture): include
    files follow their "##### BEGIN CONFIG" line only when the main file includes /etc/rsyslog.d/*.conf."""
    main_text = conf.read_text()
    out = ["##### BEGIN CONFIG: %s (put on stack)" % device_path(root, conf), *main_text.splitlines()]
    if re.search(r"(?m)^\$IncludeConfig /etc/rsyslog\.d/\*\.conf$", main_text):
        for path in sorted((Path(root) / "etc/rsyslog.d").glob("*.conf")):
            out += ["##### BEGIN CONFIG: %s (put on stack)" % device_path(root, path),
                    *path.read_text().splitlines()]
    return 0, "\n".join(out) + "\n", (FIXTURES / "rsyslogd-N1-valid.txt").read_text()


# --- netplan and the kernel ----------------------------------------------------------------------------------------

class NetplanError(Exception):
    pass


def netplan_files(base):
    """The netplan files of a root in netplan's order: a name in /run hides /etc, which hides /lib."""
    found = {}
    for directory in ("lib/netplan", "etc/netplan", "run/netplan"):
        for path in sorted((Path(base) / directory).glob("*.yaml")):
            found[path.name] = path
    return [found[name] for name in sorted(found)]


def _error(path, text, needle, message):
    """netplan's error: the location, the message, the source line and a caret (format of netplan 1.1.2)."""
    lines = text.split("\n")
    number = next((index for index, line in enumerate(lines) if needle in line), 0)
    column = max(lines[number].find(needle), 0)
    return "%s:%d:%d: Error in network definition: %s\n%s\n%s^" % (path, number + 1, column + 1, message,
                                                                    lines[number], " " * column)


def _document(path):
    text = path.read_text()
    body = "\n".join(line for line in text.split("\n") if not line.startswith("#"))
    try:
        return text, json.loads(body)
    except ValueError:
        raise NetplanError("%s:1:1: Invalid YAML: could not parse the file\n%s\n^" % (path, text.split("\n")[0])) \
            from None


def merged(base):
    config = {}
    documents = []
    for path in netplan_files(base):
        text, document = _document(path)
        documents.append((path, text, document))
        network = document["network"]
        for section in ("ethernets", "vlans", "wifis"):
            for definition, values in network.get(section, {}).items():
                for key, value in values.items():
                    if key not in DEFINITION_KEYS:
                        raise NetplanError(_error(path, text, '"%s"' % key, "unknown key '%s'" % key))
                    if key == "addresses":
                        for item in value:
                            if "/" not in item:
                                raise NetplanError(_error(path, text, item, "address '%s' is missing /prefixlength"
                                                          % item))
                entry = config.setdefault(section, {}).setdefault(definition, {})
                for key, value in values.items():
                    if key == "addresses":
                        entry.setdefault("addresses", [])
                        entry["addresses"].extend(item for item in value if item not in entry["addresses"])
                    elif key == "routes":
                        entry.setdefault("routes", []).extend(value)
                    else:
                        entry[key] = value
    defined = set(config.get("ethernets", {})) | set(config.get("vlans", {}))
    for path, text, document in documents:
        for definition, values in document["network"].get("vlans", {}).items():
            if values.get("link") not in defined:
                raise NetplanError(_error(path, text, values.get("link") or definition,
                                          "%s: interface '%s' is not defined" % (definition, values.get("link"))))
    return config


def generate_backend(base, config):
    """netplan generate: one systemd-networkd file per definition in <root>/run/systemd/network (10-netplan-ID.network,
    and 10-netplan-ID.netdev for a VLAN, the names netplan 1.1.2 writes); the content is derived from the merged
    definition, so an edit of any key (also one status --diff-only does not compare, such as mtu) changes it."""
    directory = Path(base) / "run/systemd/network"
    directory.mkdir(parents=True, exist_ok=True)
    for path in directory.glob("10-netplan-*"):
        path.unlink()
    for section in ("ethernets", "vlans", "wifis"):
        for definition, values in sorted(config.get(section, {}).items()):
            body = json.dumps({"section": section, "id": definition, **values}, sort_keys=True) + "\n"
            (directory / ("10-netplan-%s.network" % definition)).write_text(body)
            if section == "vlans":
                (directory / ("10-netplan-%s.netdev" % definition)).write_text(
                    "[NetDev]\nName=%s\nKind=vlan\n\n[VLAN]\nId=%s\n" % (definition, values.get("id")))


def apply_config(root):
    state = load_state(root)
    config = merged(root)
    generate_backend(root, config)
    state["applied"] = config
    state["foreign_removed"] = []
    for name, values in config.get("vlans", {}).items():
        state["kernel_vlans"].setdefault(name, {"link": values["link"], "id": values["id"]})
    save_state(root, state)
    update_cut(root)


def update_cut(root):
    state = load_state(root)
    _links, addresses, _routes = kernel(root)
    state["cut"] = any(str(item) in state["breaks"] for items in addresses.values() for item in items)
    save_state(root, state)


def netplan(root, account, argv):
    if load_state(root).get("native") and not os.environ.get("NETOPS_FAKE_SUDO"):
        # Debian keeps netplan in /usr/sbin, outside the PATH of an account (Debian 13.7, measured: exit status 127)
        return 127, "", "sh: 1: netplan: not found\n"
    if argv[:1] == ["generate"]:
        base = argv[2] if argv[1:2] == ["--root-dir"] else root
        try:
            generate_backend(base, merged(base))
        except NetplanError as exc:
            return 1, "", str(exc) + "\n"
        if base != root:
            # an unprivileged generate cannot reload systemd (measured on netplan 1.1.2): exit status 0
            return 0, "", ("Failed to send reload request: Permission denied\nReload daemon failed: Access denied\n"
                           "Command '['systemctl', 'daemon-reload', '--no-ask-password']' returned non-zero exit "
                           "status 1.\n")
        return 0, "", ""
    if argv == ["apply"]:
        state = load_state(root)
        if state["hang_apply"]:
            # a reload that hangs (a stuck networkd or udev) until it is killed; BusyBox timeout of the test image
            # kills only its child shell, so a stub left running gives up later without touching the host
            state["hang_apply"] -= 1
            save_state(root, state)
            (Path(root) / "apply-started").write_text("1")
            # the hanging stub keeps no descriptor of its callers (no pipe waits for it to end) and the test's teardown
            # stops it (FakeLinux.stop_hung)
            with (Path(root) / "hung-stubs").open("a") as pids:
                pids.write("%d\n" % os.getpid())
            null = os.open(os.devnull, os.O_RDWR)
            for descriptor in (0, 1, 2):
                os.dup2(null, descriptor)
            time.sleep(60)
            return 1, "", ""
        if state["slow_apply"]:
            (Path(root) / "apply-started").write_text("1")
            # the reload runs until a step waits for the safeguard lock it holds (flock leaves lock-waited), at most
            # slow_apply seconds
            deadline = time.monotonic() + state["slow_apply"]
            while not (Path(root) / "lock-waited").exists() and time.monotonic() < deadline:
                time.sleep(0.01)
        try:
            apply_config(root)
        except NetplanError as exc:
            return 1, "", str(exc) + "\n"
        return 0, "", ""
    if argv == ["status", "--all", "--format", "json"]:
        return 0, json.dumps(render_status(root)) + "\n", ""
    if argv == ["status", "--diff-only", "--format", "json"]:
        try:
            return 0, json.dumps(render_diff(root)) + "\n", ""
        except NetplanError as exc:
            return 1, "", str(exc) + "\n"
    raise AssertionError("unknown netplan call %r" % argv)



def native_models(root, family):
    from netops_admin import linux_network_files

    directory = Path(root)
    if family == "networkd":
        paths = sorted(directory.glob("etc/systemd/network/*.network.d/50-netops-*.conf"))
    else:
        paths = [directory / linux_network_files.INTERFACES_FILE.lstrip("/")]
    models = []
    markers = tuple(value.encode("ascii") for value in (linux_network_files.HEADER, linux_network_files.METADATA))
    for path in paths:
        if path.is_file():
            # The managers ignore comments. The planner still checks the original file byte for byte.
            data = b"".join(line for line in path.read_bytes().splitlines(keepends=True)
                            if not line.lstrip().startswith(b"#") or line.startswith(markers))
            models.append(linux_network_files.parse(family, data))
    return models


def native_reload(root, family):
    from netops_admin import linux_network_files

    state = load_state(root)
    config = json.loads(json.dumps(ADMIN_NETPLAN["network"]))
    vlans = config.setdefault("vlans", {})
    if family == "networkd":
        # Discarded netdev files do not remove an existing networkd VLAN from the kernel.
        vlans.update({name: {"link": entry["link"], "id": entry["id"]}
                      for name, entry in (state.get("applied") or {}).get("vlans", {}).items()})
    models = native_models(root, family)
    for model in models:
        for name in model.get("vlan", {}):
            parent, _, number = name.rpartition(".")
            if family == "networkd" and not all((Path(root) / path.lstrip("/")).exists()
                                               for path in linux_network_files.vlan_files(name)):
                continue
            vlans[name] = {"link": parent, "id": int(number)}
    for model in models:
        for key in model.get("ip-address", {}):
            name, _, address = key.partition(":")
            entry = vlans.get(name, config["ethernets"].get(name, {}))
            entry.setdefault("addresses", []).append(address)
        for key, route in model.get("static-route", {}).items():
            name = route["interface"]
            entry = vlans.get(name, config["ethernets"].get(name, {}))
            entry.setdefault("routes", []).append({"to": key, "via": route["via"]})
    state["applied"] = config
    if family == "networkd":
        state["kernel_vlans"].update(vlans)
        # networkd loaded its files now (the real clock of the files' modification times)
        state["networkd_loaded_usec"] = int(time.time() * 1e6)
    else:
        state["kernel_vlans"] = vlans
    state["restarts"].append(family)
    save_state(root, state)


def networkctl(root, account, args):
    from netops_admin import linux_network_files

    state = load_state(root)
    if args[:1] == ["list"]:
        rows = json.loads((FIXTURES / "networkctl-list.json").read_text())["Interfaces"]
        links = render_links(root)
        active = {link["ifname"] for link in links}
        facts = {row["Name"]: row for row in rows if row["Name"] in active}
        for row in links:
            iface = row["ifname"]
            owner = (f"/etc/systemd/network/20_{iface}.network" if "." not in iface
                     else linux_network_files.network_file(iface, "network"))
            entry = facts.setdefault(iface, {"Name": iface, "Index": row["ifindex"]})
            entry["AdministrativeState"] = "unmanaged"
            entry.pop("NetworkFile", None)
            if (Path(root) / owner.lstrip("/")).is_file():
                entry.update(AdministrativeState="configured", NetworkFile=owner)
                text = "".join(path.read_text() for path in (Path(root) / owner.lstrip("/")).parent.glob(
                    Path(owner).name + "*") if path.is_file())
                text += "".join(path.read_text() for path in (Path(root) / (owner.lstrip("/") + ".d")).glob("*.conf"))
                if "." in iface and "Address=" not in text and "IPv6AcceptRA=no" not in text:
                    # a link without a static address waits for an IPv6 router advertisement that the lab never
                    # sends (Debian 13.7, systemd 257, measured: a NetOps VLAN stayed "configuring")
                    entry["AdministrativeState"] = "configuring"
        facts.update(state.get("networkd_override", {}))
        return 0, json.dumps({"Interfaces": list(facts.values())}), ""
    if args == ["reload"]:
        native_reload(root, "networkd")
    else:
        assert args[:1] == ["reconfigure"], args
    return 0, "", ""


def ifquery(root, account, args):
    from netops_admin import linux_network_files

    state = load_state(root)
    if "-i" in args:
        candidate = Path(args[args.index("-i") + 1]).read_text()
        if args[-1] == "netops-proof":
            if candidate.startswith("source "):
                return 0, "iface netops-proof inet manual\n", ""
            return 1, "", ""
        return int(bool(state.get("invalid_candidate"))), "[]", ""
    if "-c" in args:
        return state.get("ifquery_rc", 0), (FIXTURES / "ifquery-check.txt").read_text(), ""
    rows = [row for row in json.loads((FIXTURES / "ifquery.json").read_text())
            if row["name"] in ("lo", "eth1") and row.get("addr_method")]
    for iface in ("eth0", "eth2"):
        rows.append({"name": iface, "auto": True, "addr_method": "static", "config": {}})
    models = native_models(root, "ifupdown2")
    if models:
        model, = models
        for iface in model.get("vlan", {}):
            rows.append({"name": iface, "auto": True, "config": {"vlan-id": iface.partition(".")[2]}})
        for to, values in model.get("static-route", {}).items():
            rows.append({"name": values["interface"], "auto": True, "config": {
                "post-up": linux_network_files.ifupdown_route_hook(to, values)}})
    return 0, json.dumps(rows + state.get("extra_ifquery", [])), ""


def ifreload(root, account, args):
    if "-s" in args:
        # syntax_err: the messages of the check (ifupdown2 3.3.0 logs them to stderr and exits 1 for a warning too)
        # syntax_new: further messages while the NetOps drop-in exists (a candidate that adds a warning or an error)
        state = load_state(root)
        new = state.get("syntax_new", "") if native_models(root, "ifupdown2") else ""
        return (1 if new else state.get("syntax_rc", 0)), "", state.get("syntax_err", "") + new
    assert args[:2] == ["-a", "-X"], args
    native_reload(root, "ifupdown2")
    return 0, "", ""


def ss(root, account, args):
    """The established sockets: only the SSH connection of this exec is open (one connection per command)."""
    assert args == ["-Htn", "state", "established"], args
    missing = load_state(root).get("missing_sockets", [])
    client = CHECK_CLIENT if account == "check" else WRITE_CLIENT
    port = os.environ.get("NETOPS_FAKE_PORT", "50000")
    return 0, "" if client in missing else f"0 0 {SERVER}:22 {client}:{port}\n", ""


def kernel(root):
    """The interfaces, IPv4 addresses and routes of the kernel: links of the hardware and the VLANs created (an apply
    never deletes a VLAN), addresses and routes networkd configured from the applied netplan state."""
    import ipaddress

    state = load_state(root)
    config = state["applied"]
    links = [{"name": name, "kind": "dummy", "mac": MACS[name]} for name in ("eth0", "eth1", "eth2")]
    for name, values in sorted(state["kernel_vlans"].items()):
        links.append({"name": name, "kind": "vlan", "mac": MACS.get(values["link"]), "link": values["link"],
                      "id": values["id"]})
    present = {link["name"] for link in links}
    addresses, routes = {}, []
    for section in ("ethernets", "vlans"):
        for name, values in config.get(section, {}).items():
            if name not in present:
                continue
            for text in values.get("addresses", ()):
                if [name, text] in state["foreign_removed"] or text in state["ignore"]:
                    continue
                addresses.setdefault(name, []).append(ipaddress.ip_interface(text))
            for route in values.get("routes", ()):
                if route["to"] in state["ignore"]:
                    continue
                routes.append({"dst": route["to"], "gateway": route["via"], "dev": name})
    return links, addresses, routes


def ip(root, account, argv):
    state = load_state(root)
    if state.get("nm") and argv[1:] == ["-j", "route", "show", "table", "all"]:
        from fake_networkmanager import route_rows
        return 0, json.dumps(route_rows(root, argv[0])), ""
    if account == "check" and argv == ["-j", "-d", "link", "show"] and state.get("nm_fail_check_when_vlan"):
        if state["kernel_vlans"]:
            return 0, "[]", ""
    if argv == ["-j", "-d", "link", "show"]:
        return 0, json.dumps(render_links(root)) + "\n", ""
    if argv == ["-j", "addr", "show"]:
        return 0, json.dumps(render_addresses(root)) + "\n", ""
    if argv == ["-j", "route", "show"]:
        return 0, json.dumps(render_routes(root)) + "\n", ""
    if argv == ["-6", "-j", "route", "show"]:
        return 0, json.dumps(load_state(root).get("routes6", [])), ""
    if argv[:4] == ["-d", "-o", "link", "show"]:
        name = argv[-1]
        entry = load_state(root)["kernel_vlans"].get(name)
        if entry is None:
            return 1, "", ""
        return 0, f"8: {name}@{entry['link']}: flags vlan protocol 802.1Q id {entry['id']} <REORDER_HDR>\n", ""
    if argv[:3] in (["-4", "address", "del"], ["-4", "route", "del"]):
        assert account == "admin"
        return 0, "", ""
    if argv[:3] == ["-j", "route", "get"]:
        return 0, json.dumps([route_get(root, argv[3])]) + "\n", ""
    if argv[:3] == ["link", "show", "dev"]:
        if argv[3] in [link["name"] for link in kernel(root)[0]]:
            return 0, "%s: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500\n" % argv[3], ""
        return 1, "", "Device \"%s\" does not exist.\n" % argv[3]
    if argv[:3] == ["link", "delete", "dev"]:
        assert account == "admin"
        state = load_state(root)
        if argv[3] not in state["kernel_vlans"]:
            return 1, "", "Cannot find device \"%s\"\n" % argv[3]
        if state.get("nm"):
            from fake_networkmanager import delete_link
            delete_link(root, state, argv[3])
        else:
            state["kernel_vlans"].pop(argv[3])
            save_state(root, state)
        return 0, "", ""
    raise AssertionError("unknown ip call %r" % argv)


def render_addresses(root):
    links, addresses, _routes = kernel(root)
    result = [{"ifindex": 1, "ifname": "lo", "flags": ["LOOPBACK"], "mtu": 65536, "qdisc": "noop", "operstate": "DOWN",
               "group": "default", "txqlen": 1000, "link_type": "loopback", "address": "00:00:00:00:00:00",
               "broadcast": "00:00:00:00:00:00", "addr_info": []}]
    for index, link in enumerate(links, start=2):
        item = {"ifindex": index, **({"link": link["link"]} if link["kind"] == "vlan" else {}),
                "ifname": link["name"], "flags": ["BROADCAST", "NOARP", "UP", "LOWER_UP"], "mtu": 1500,
                "qdisc": "noqueue", "operstate": "UNKNOWN", "group": "default", "txqlen": 1000, "link_type": "ether",
                "address": link["mac"], "broadcast": "ff:ff:ff:ff:ff:ff", "addr_info": []}
        for number, address in enumerate(addresses.get(link["name"], ())):
            item["addr_info"].append({"family": "inet", "local": str(address.ip), "prefixlen": address.network.prefixlen,
                                      "scope": "global", **({"secondary": True} if number else {}),
                                      "label": link["name"], "valid_life_time": 4294967295,
                                      "preferred_life_time": 4294967295})
        if load_state(root).get("nm") and link["kind"] == "vlan":
            result.append(item)
            continue
        item["addr_info"].append({"family": "inet6", "local": "2001:db8::5eff:fe10:%x" % index, "prefixlen": 64,
                                  "scope": "link", "valid_life_time": 4294967295, "preferred_life_time": 4294967295})
        result.append(item)
    return result


def render_links(root):
    links, _addresses, _routes = kernel(root)
    # link_masters: a port of a bridge or bond (ip -d link names its master)
    masters = load_state(root).get("link_masters", {})
    result = [{"ifindex": 1, "ifname": "lo", "flags": ["LOOPBACK"], "mtu": 65536, "qdisc": "noop", "operstate": "DOWN",
               "linkmode": "DEFAULT", "group": "default", "txqlen": 1000, "link_type": "loopback",
               "address": "00:00:00:00:00:00", "broadcast": "00:00:00:00:00:00", "promiscuity": 0, "allmulti": 0,
               "min_mtu": 0, "max_mtu": 0, "inet6_addr_gen_mode": "eui64", "num_tx_queues": 1, "num_rx_queues": 1,
               "gso_max_size": 65536, "gso_max_segs": 65535, "tso_max_size": 524280, "tso_max_segs": 65535,
               "gro_max_size": 65536}]
    for index, link in enumerate(links, start=2):
        info = ({"info_kind": "vlan", "info_data": {"protocol": "802.1Q", "id": link["id"], "flags": ["REORDER_HDR"]}}
                if link["kind"] == "vlan" else {"info_kind": "dummy"})
        result.append({"ifindex": index, **({"link": link["link"]} if link["kind"] == "vlan" else {}),
                       **({"master": masters[link["name"]]} if link["name"] in masters else {}),
                       "ifname": link["name"], "flags": ["BROADCAST", "NOARP", "UP", "LOWER_UP"], "mtu": 1500,
                       "qdisc": "noqueue", "operstate": "UNKNOWN", "linkmode": "DEFAULT", "group": "default",
                       "txqlen": 1000, "link_type": "ether", "address": link["mac"],
                       "broadcast": "ff:ff:ff:ff:ff:ff", "promiscuity": 0, "allmulti": 0, "min_mtu": 0,
                       "max_mtu": 65535 if link["kind"] == "vlan" else 0, "linkinfo": info,
                       "inet6_addr_gen_mode": "eui64", "num_tx_queues": 1, "num_rx_queues": 1, "gso_max_size": 65536,
                       "gso_max_segs": 65535, "tso_max_size": 65536, "tso_max_segs": 65535, "gro_max_size": 65536})
    return result


def render_routes(root):
    import ipaddress

    _links, addresses, routes = kernel(root)
    result = []
    for route in routes:
        if route["dst"] == "default":
            result.append({"dst": "default", "gateway": route["gateway"], "dev": route["dev"], "protocol": "static",
                           "metric": 100, "flags": []})
    for name, items in sorted(addresses.items()):
        for item in items:
            result.append({"dst": str(item.network), "dev": name, "protocol": "kernel", "scope": "link",
                           "prefsrc": str(item.ip), "flags": []})
    for route in routes:
        if route["dst"] != "default":
            network = ipaddress.ip_network(route["dst"])
            dst = str(network.network_address) if network.prefixlen == 32 else str(network)
            result.append({"dst": dst, "gateway": route["gateway"], "dev": route["dev"], "protocol": "static",
                           "flags": []})
    return result


def route_get(root, destination):
    import ipaddress

    _links, addresses, routes = kernel(root)
    target = ipaddress.ip_address(destination)
    best = None
    for name, items in addresses.items():
        for item in items:
            if target in item.network and (best is None or item.network.prefixlen > best[0]):
                best = (item.network.prefixlen, {"dst": destination, "dev": name, "prefsrc": str(item.ip)})
    for route in routes:
        network = ipaddress.ip_network("0.0.0.0/0" if route["dst"] == "default" else route["dst"])
        if target in network and (best is None or network.prefixlen > best[0]):
            source = addresses.get(route["dev"], [None])[0]
            best = (network.prefixlen, {"dst": destination, "gateway": route["gateway"], "dev": route["dev"],
                                        "prefsrc": str(source.ip) if source else None})
    return {**best[1], "flags": [], "uid": 1001, "cache": []}


def render_status(root):
    state = load_state(root)
    links, addresses, _routes = kernel(root)
    config = state["applied"]
    defined = set(config.get("ethernets", {})) | set(config.get("vlans", {}))
    status = json.loads((FIXTURES / "netplan-status.json").read_text())
    result = {"netplan-global-state": status["netplan-global-state"], "lo": status["lo"]}
    for index, link in enumerate(links, start=2):
        backend = state["backend"].get(link["name"], "networkd") if link["name"] in defined else None
        result[link["name"]] = {
            "index": index, "adminstate": "UP", "operstate": "UP",
            "type": "vlan" if link["kind"] == "vlan" else "ethernet",
            **({"backend": backend, "id": state["netplan_ids"].get(link["name"], link["name"])} if backend else {}),
            "macaddress": link["mac"],
            "addresses": [{str(item.ip): {"prefix": item.network.prefixlen}} for item in addresses.get(link["name"], ())],
            "routes": []}
    result["docker0"] = status["docker0"]
    return result


def render_diff(root):
    """netplan status --diff-only --format json (keys of netplan 1.1.2, fixtures/linux_admin/netplan-status-diff.json):
    the files against the kernel; IPv4 only, as the simulated host has no IPv6 configuration."""
    files = merged(root)
    links, addresses, routes = kernel(root)
    index = {link["name"]: number for number, link in enumerate(links, start=2)}
    result = {"interfaces": {}, "missing_interfaces_system": {},
              "missing_interfaces_netplan": {"lo": {"type": "loopback", "index": 1},
                                             "docker0": {"type": "bridge", "index": len(links) + 2}}}
    for section, kind in (("ethernets", "ethernet"), ("vlans", "vlan")):
        for name, values in sorted(files.get(section, {}).items()):
            if name not in index:
                result["missing_interfaces_system"][name] = {"type": kind}
                continue
            live = [str(item) for item in addresses.get(name, ())]
            wanted = values.get("addresses", [])
            live_routes = [(route["dst"], route["gateway"]) for route in routes if route["dev"] == name]
            wanted_routes = [(route["to"], route["via"]) for route in values.get("routes", ())]
            system, netplan_state = {}, {}
            if [item for item in wanted if item not in live]:
                system["missing_addresses"] = [item for item in wanted if item not in live]
            if [item for item in wanted_routes if item not in live_routes]:
                system["missing_routes"] = [_diff_route(*item) for item in wanted_routes if item not in live_routes]
            if [item for item in live if item not in wanted]:
                netplan_state["missing_addresses"] = [item for item in live if item not in wanted]
            if [item for item in live_routes if item not in wanted_routes]:
                netplan_state["missing_routes"] = [_diff_route(*item) for item in live_routes
                                                   if item not in wanted_routes]
            if system or netplan_state:
                result["interfaces"][name] = {"index": index[name], "name": name, "id": name, "system_state": system,
                                              "netplan_state": netplan_state}
    defined = set(files.get("ethernets", {})) | set(files.get("vlans", {}))
    for link in links:
        if link["name"] not in defined:
            result["missing_interfaces_netplan"][link["name"]] = {"type": link["kind"], "index": index[link["name"]]}
    return result


def _diff_route(to, via):
    return {"family": 2, "to": "0.0.0.0/0" if to == "default" else to, "via": via, "from": "", "metric": 4294967295,
            "table": 254, "type": "unicast"}


def nft(root, account, args):
    from fake_linux_l3 import nft as nft_tool

    state = load_state(root)
    if account == "check" and state.get("nft"):
        if state.get("nft_check_failed") or state.get("nft_check_missing_rule") in state["nft"]:
            return 1, "", "denied"
    return nft_tool(root, args)


def account_helper(root, account, args):
    from fake_linux_l3 import helper

    state = load_state(root)
    if account == "check" and args[0] == "verify" and args[1] in state.get("account_check_failed", ()):
        if args[1] in state.get("accounts", {}):
            return 1, "", "denied"
    return helper(root, args)


def nmcli(root, account, args):
    from fake_networkmanager import nmcli as nm_tool
    return nm_tool(root, account, args)


def stat_file(root, account, args):
    if args[:3] == ["-c", "%u:%a:%h", "--"] and len(args) == 4:
        info = Path(args[3]).stat()
        return 0, f"0:{info.st_mode & 0o777:o}:{info.st_nlink}\n", ""
    if args[:3] == ["-c", "%d", "--"] and len(args) == 4:
        return 0, f"{Path(args[3]).stat().st_dev}\n", ""
    if args[:3] == ["-c", "%.6Z", "--"] and len(args) == 4:
        # GNU stat: the status change time (ctime) with six decimals; it cannot be set back like the modification time
        return 0, "%.6f\n" % Path(args[3]).stat().st_ctime, ""
    raise AssertionError(f"unknown stat call {args!r}")



def find(root, account, args):
    """find PATH... [-maxdepth 0] -writable -print: the paths the account may write (access(2), ACLs included), with
    everything below each PATH without -maxdepth 0. Only the write account owns the simulated files; for the check
    account the paths in check_writable are writable (an ACL or a group the test grants)."""
    single = args[-4:] == ["-maxdepth", "0", "-writable", "-print"]
    assert single or args[-2:] == ["-writable", "-print"], args
    paths = [device_path(root, item) for item in args[:(-4 if single else -2)]]
    if account == "check":
        granted = load_state(root)["check_writable"]
        found = [item for item in granted if item in paths or not single and any(
            item.startswith(path.rstrip("/") + "/") for path in paths)]
        return 0, "".join(path + "\n" for path in found), ""
    return 0, "".join(path + "\n" for path in paths if Path(root, path.lstrip("/")).exists()), ""


def busctl(root, account, args):
    """busctl get-property of the StateChangeTimestamp of systemd-networkd.service: the realtime (microseconds) of
    its last start or reload (Type=notify-reload, RELOADING=1 also for networkctl reload)."""
    assert args == ["get-property", "org.freedesktop.systemd1",
                    "/org/freedesktop/systemd1/unit/systemd_2dnetworkd_2eservice", "org.freedesktop.systemd1.Unit",
                    "StateChangeTimestamp"], args
    return 0, "t %d\n" % load_state(root).get("networkd_loaded_usec", 0), ""


# sudo runs these stubs as a child: crash_point (systemctl daemon-reload, disable) kills the caller of the stub
SUDO_SUBPROCESS = frozenset(("systemctl",))
STUB = {"systemctl": systemctl, "netplan": netplan, "rsyslogd": rsyslogd, "sudo": sudo, "ip": ip,
        "timedatectl": timedatectl, "date": date, "id": account_id, "getent": getent, "flock": flock,
        "networkctl": networkctl, "ifquery": ifquery, "ifreload": ifreload, "ss": ss,
        "netops-linux-account": account_helper, "nft": nft, "nmcli": nmcli, "stat": stat_file,
        "find": find, "busctl": busctl}


def sha256(data):
    import hashlib

    return hashlib.sha256(data).hexdigest()


def b64(data):
    import base64

    return base64.b64encode(data).decode()
