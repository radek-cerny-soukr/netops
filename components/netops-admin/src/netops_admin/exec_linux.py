"""Linux Admin device protocol and safeguard (3.3).

Every device command is an exec request of one SSH session (DeviceAccess.linux_command). The write account (netops-admin,
effectively root through sudo) reads and writes; the check account (unprivileged, one fixed sudo entry) reads the result.

The safeguard is a persistent pair /etc/systemd/system/netops-guard-<id>.service and .timer (OnActiveSec=<safeguard>
only). Before the change Admin saves the own drop-in (or its absence), the boot ID, the deadline on the uptime clock
and a restore script under /var/lib/netops-admin/<id>/, enables the timer and reads it back (systemctl list-timers
--output=json, is-enabled). The timer is enabled, so a restart inside the window starts it again at boot and it fires
OnActiveSec after the boot (measured on systemd 255: an enabled OnActiveSec timer is re-armed from its start at boot).
OnBootSec is not used: systemd evaluates an OnBootSec point that has already passed when the timer starts (a fresh
timer has no last trigger), so on a running host it could fire the guard at once or leave only seconds.

One lock, /var/lib/netops-admin/guard.lock (flock), orders every step that decides the outcome:
- the write script (write + reload in one exec) proves under the lock that the guard is armed in this boot, has not
  run, was not confirmed and leaves at least the confirmation margin, and that the other files the reload of the
  family reads still have the digest of the plan; otherwise it writes nothing (exit 50, 52). Its reload runs under
  `timeout` (RELOAD_SECONDS, without the lock descriptor), so the lock is free again well before the guard stops
  waiting for it (GUARD_LOCK_SECONDS);
- the restore script (the guard service) takes the lock, restores only when neither "restored" nor "confirmed" exists,
  deletes the virtual links the change created, writes "restored" with its status and removes its units; the lock is
  held until its units are gone, and the cleanup of a return (CLEANUP) removes remaining units itself under the lock;
- the confirmation takes the lock, refuses when "restored" exists (exit 33), writes "confirmed" first and only then
  removes the units and the state directory.
A guard that fires while Admin writes or confirms waits for the lock; a confirmation that comes while the guard runs
waits for its end and then reads "restored". After an interruption the markers decide: "confirmed" finishes the
confirmation, "restored" is a return, neither runs the guard (the service or, when its units are gone, the restore
script itself). The service never restores after "confirmed", so a restart between the steps of a confirmation
cannot undo a confirmed change.
"""

from __future__ import annotations

import base64
import ipaddress
import json
import re
import shlex
from dataclasses import asdict, dataclass, field

from netops_admin.errors import Rejected
from netops_admin import linux_netplan as model

STATE_DIR = "/var/lib/netops-admin"
UNIT_DIR = "/etc/systemd/system"
GUARD_PREFIX = "netops-guard-"
GUARD_ID = re.compile(r"[0-9a-f]{32}")
GRACE_SECONDS = 20
POLL_SECONDS = 5
SELF_TEST_SECONDS = 60
# Admin steps wait for a running guard at most LOCK_SECONDS (below the 60 s limit of one exec read); the guard waits
# for an Admin step at most GUARD_LOCK_SECONDS (below TimeoutStartSec of its service)
LOCK_SECONDS = 30
GUARD_LOCK_SECONDS = 240
# a reload (write step or return) that hangs is stopped after RELOAD_SECONDS (SIGTERM, SIGKILL 5 s later): the write
# step holds the lock at most LOCK_SECONDS + RELOAD_SECONDS + 5 plus its file actions, inside GUARD_LOCK_SECONDS
RELOAD_SECONDS = 120
assert LOCK_SECONDS + RELOAD_SECONDS + 5 < GUARD_LOCK_SECONDS
SHA256_LINE = re.compile(r"([0-9a-f]{64})(?:\s+.*)?")

OS_RELEASE = "cat /etc/os-release"
SESSION = "printf '%s\\n' \"$SSH_CONNECTION\""
STATUS = "netplan status --all --format json"
# differences between the netplan configuration and the running system (netplan 1.1); root reads the 0600 files
NETPLAN_DIFF = "sudo -n netplan status --diff-only --format json"
LINKS = "ip -j -d link show"
ADDRESSES = "ip -j addr show"
ROUTES = "ip -j route show"
CLOCK = "date +%s"
NTP_SERVERS = "timedatectl show-timesync -p SystemNTPServers"
GUARDS = "systemctl list-timers --all --output=json 'netops-guard-*'"
SERVICES = ("for u in systemd-networkd NetworkManager systemd-timesyncd chrony rsyslog; do "
            "printf '%s=%s\\n' \"$u\" \"$(systemctl is-active \"$u\" 2>/dev/null)\"; done; "
            "if test -d /etc/pve; then echo pve=yes; else echo pve=no; fi")
IFUPDOWN = ("sh -c 'for f in /etc/network/interfaces /etc/network/interfaces.d/*; do "
            "[ -f \"$f\" ] && cat -- \"$f\"; done; exit 0'")
STAGED = "sudo -n /bin/sh -c 'ls -1 -- /var/lib/netops-admin 2>/dev/null; exit 0'"
RSYSLOG_ACTIVE = "systemctl is-active rsyslog"
# the command line of the rsyslog service (systemd 255: "{ path=... ; argv[]=... ; ... }" per ExecStart entry)
RSYSLOG_EXEC = "systemctl show -p ExecStart --value rsyslog.service"
RSYSLOG_DEFAULT_CONFIG = "/etc/rsyslog.conf"
FILE_READ = "test -e \"$1\" || exit 3; base64 -w0 -- \"$1\""
# the other netplan files are copied into a private root (read through sudo, never printed); the digest of their
# names and contents binds the plan to them; the candidate (or its absence for a removal) is validated with them
VALIDATE_NETPLAN = (
    'export LC_ALL=C; d=$(mktemp -d) || exit 10; trap \'rm -rf -- "$d"\' EXIT; '
    'c() { mkdir -p -- "$d/$2" || exit 11; for f in "$1"/*.yaml; do [ -e "$f" ] || continue; '
    '[ "$f" = "$3" ] && continue; sudo -n cat -- "$f" > "$d/$2/${f##*/}" || exit 12; done; }; '
    'c /etc/netplan etc/netplan "$1"; c /run/netplan run/netplan "$1"; c /lib/netplan lib/netplan "$1"; '
    's=$(for f in "$d/etc/netplan"/*.yaml "$d/run/netplan"/*.yaml "$d/lib/netplan"/*.yaml; do [ -e "$f" ] || continue; '
    'printf "%s %s\\n" "${f#"$d"/}" "$(sha256sum < "$f" | cut -d" " -f1)"; done | sha256sum | cut -d" " -f1); '
    'if [ -n "$2" ]; then printf %s "$2" | base64 -d > "$d/etc/netplan/${1##*/}" || exit 13; fi; '
    'chmod 600 -- "$d"/*/netplan/*.yaml 2>/dev/null; netplan generate --root-dir "$d" >/dev/null; rc=$?; '
    'printf "files=%s\\n" "$s"; for f in "$d/run/systemd/network"/10-netplan-*.netdev; do [ -e "$f" ] || continue; '
    'n=${f##*/10-netplan-}; printf "netdev=%s\\n" "${n%.netdev}"; done; exit $rc')
# the networkd files netplan generated for the running system against the ones the current netplan files generate
# (as the write account, in a private root): an edit of a netplan file that was not applied (MTU, a match, any key
# netplan status --diff-only does not compare) shows as a different file; names and digests only
NETPLAN_RUNNING = (
    'export LC_ALL=C; d=$(mktemp -d) || exit 10; trap \'rm -rf -- "$d"\' EXIT; '
    'c() { mkdir -p -- "$d/$2" || exit 11; for f in "$1"/*.yaml; do [ -e "$f" ] || continue; '
    'sudo -n cat -- "$f" > "$d/$2/${f##*/}" || exit 12; done; }; '
    'c /etc/netplan etc/netplan; c /run/netplan run/netplan; c /lib/netplan lib/netplan; '
    'chmod 600 -- "$d"/*/netplan/*.yaml 2>/dev/null; netplan generate --root-dir "$d" >/dev/null 2>&1 || exit 13; '
    'for f in "$d/run/systemd/network"/10-netplan-*; do [ -f "$f" ] || continue; '
    'printf "generated %s %s\\n" "${f##*/}" "$(sha256sum < "$f" | cut -d" " -f1)"; done; '
    'sudo -n /bin/sh -c \'for f in /run/systemd/network/10-netplan-*; do [ -f "$f" ] || continue; '
    'printf "running %s %s\\n" "${f##*/}" "$(sha256sum < "$f" | cut -d" " -f1)"; done\' || exit 14')
# the files the reload of a family reads besides the files of the change ($own): "label/name sha256" lines in a
# fixed order (the netplan lines are the ones of VALIDATE_NETPLAN); their digest binds the plan, and the write step
# checks it again under the lock before the reload
# a further file of the digest: an absolute literal path (no glob or shell character, no . or .. component)
OTHER_PATH = re.compile(r"(/(?!\.\.?(?:/|$))[A-Za-z0-9_.-]+)+")
OTHER_DIRECTORIES = {
    "netplan": (("/etc/netplan", "*.yaml"), ("/run/netplan", "*.yaml"), ("/lib/netplan", "*.yaml")),
    "networkd": tuple((directory, pattern) for pattern in ("*", "*/*") for directory in (
        "/etc/systemd/network", "/run/systemd/network", "/usr/lib/systemd/network")),
    "ifupdown2": (("/etc/network", "interfaces"), ("/etc/network/interfaces.d", "*")),
    "networkmanager": tuple((directory, "*") for directory in (
        "/etc/NetworkManager/system-connections", "/run/NetworkManager/system-connections",
        "/usr/lib/NetworkManager/system-connections")),
    "timesyncd": (("/etc/systemd", "timesyncd.conf"), *((directory, "*.conf") for directory in (
        "/etc/systemd/timesyncd.conf.d", "/run/systemd/timesyncd.conf.d", "/usr/lib/systemd/timesyncd.conf.d"))),
    "rsyslog": (("/etc", "rsyslog.conf"), ("/etc/rsyslog.d", "*")),
}


def others_function(family, paths=()):
    """The shell function others() of a family (reads $own); only the directories of that family and the further
    files paths (absolute literal names, such as the main file of rsyslog -f)."""
    entries = list(OTHER_DIRECTORIES.get(family, ()))
    for path in paths:
        if not OTHER_PATH.fullmatch(path):
            raise ValueError("invalid configuration path")
        directory, name = path.rsplit("/", 1)
        entries.append((directory or "/", name))
    calls = "".join('h %s %s %s; ' % (directory, directory.lstrip("/") or ".", shlex.quote(pattern))
                    for directory, pattern in entries)
    return ('others() { export LC_ALL=C; '
            'h() { for f in "$1"/$3; do [ -f "$f" ] || continue; case " $own " in *" $f "*) continue;; esac; '
            'printf "%s/%s %s\\n" "$2" "${f#"$1"/}" "$(sha256sum < "$f" | cut -d" " -f1)"; done; }; ' + calls + '}')


# The candidate is validated in a hidden directory under /etc/rsyslog.d: an AppArmor-confined rsyslogd (Ubuntu
# 26.04 enforces its profile) may read configuration only below /etc/rsyslog.conf and /etc/rsyslog.d, so a file in
# /tmp fails with "Permission denied" (error 2104) even for root. A dot name is matched by neither the *.conf include
# of the service nor the digest of the other files.
VALIDATE_RSYSLOG = ('d=$(mktemp -d /etc/rsyslog.d/.netops-validate-XXXXXX) || exit 10; '
                    'trap \'rm -rf -- "$d"\' EXIT; '
                    'printf %s "$1" | base64 -d > "$d/candidate" || exit 11; rsyslogd -N1 -f "$d/candidate"')


def _locked(seconds, code):
    """The shell prefix that takes the guard lock (file descriptor 9) or exits with code."""
    return ('mkdir -p -- /var/lib/netops-admin || exit %d; exec 9>>/var/lib/netops-admin/guard.lock || exit %d; '
            'flock -w %d 9 || exit %d; ' % (code, code, seconds, code))


STAGE = (
    'set -eu; id=$1; f=$2; d=/var/lib/netops-admin/$id; u=/etc/systemd/system/netops-guard-$id; umask 077; '
    + _locked(LOCK_SECONDS, 1) +
    'mkdir -- "$d"; '
    'if [ -n "$7" ]; then /bin/sh -c "$7" || exit 4; '
    'elif [ -e "$f" ]; then cp -p -- "$f" "$d/backup"; fi; '
    'if [ -e "$d/backup" ]; then sha256sum < "$d/backup" | cut -d" " -f1 > "$d/backup.sha256"; '
    'echo present > "$d/mode"; else echo absent > "$d/mode"; fi; '
    'cat /proc/sys/kernel/random/boot_id > "$d/boot_id"; '
    'echo $(( $(cut -d. -f1 /proc/uptime) + $6 )) > "$d/deadline"; '
    'printf %s "$3" | base64 -d > "$d/restore"; chmod 700 -- "$d/restore"; '
    'service=$4; timer=$5; shift 7; i=0; '
    'for f do i=$((i + 1)); p="$d/extra-$i"; mkdir -- "$p"; '
    'if [ -e "$f" ]; then cp -p -- "$f" "$p/backup"; sha256sum < "$p/backup" | cut -d" " -f1 > "$p/backup.sha256"; '
    'echo present > "$p/mode"; else echo absent > "$p/mode"; fi; done; umask 022; '
    'printf %s "$service" | base64 -d > "$u.service"; printf %s "$timer" | base64 -d > "$u.timer"; '
    'systemctl daemon-reload; systemctl enable --now "netops-guard-$id.timer" >/dev/null 2>&1; '
    'if [ -e "$d/backup" ]; then cat -- "$d/backup.sha256"; else echo absent; fi')
GUARD_FILES = ('d=/var/lib/netops-admin/$1; test -d "$d" || exit 3; printf "mode=%s\\n" "$(cat -- "$d/mode")"; '
               'if [ -e "$d/backup" ]; then printf "backup=%s\\n" "$(sha256sum < "$d/backup" | cut -d" " -f1)"; fi; '
               'if [ -e "$d/restored" ]; then printf "restored=%s\\n" "$(cat -- "$d/restored")"; fi; '
               'if [ -e "$d/confirmed" ]; then echo confirmed=1; fi; '
               'printf "restore=%s\\n" "$(sha256sum < "$d/restore" | cut -d" " -f1)"; '
               'for p in "$d"/extra-*; do [ -d "$p" ] || continue; '
               'case "$(cat -- "$p/mode")" in absent) sum=absent;; '
               'present) sum=$(sha256sum < "$p/backup" | cut -d" " -f1);; *) exit 4;; esac; '
               'printf "%s=%s\\n" "${p##*/}" "$sum"; done')
# ifupdown2 may read hidden files in an included directory. Place temporary files beside that directory.
TEMP_FILE = (
    'temp() { if [ "$family" = ifupdown2 ]; then '
    'dir="${1%/*}"; scratch="${dir%/*}"; '
    'source_dev=$(stat -c %d -- "$scratch") && target_dev=$(stat -c %d -- "$dir") || return 1; '
    '[ "$source_dev" = "$target_dev" ] || return 1; '
    'mktemp -- "$scratch/.netops-$id-XXXXXX"; else mktemp -- "$1.netops-XXXXXX"; fi; }')
# $1 id, $2 primary path, $3 margin, $4 family, $5 reload commands, $6 links to remove, $7 digest of the other files
# ("" for none), $8 the paths of the change (excluded from the digest), followed by file actions: mode (or
# remove/remove-dir), base64 data, and the next path, if any.
def write_script(family=None, paths=()):
    """The write step; the reload runs under timeout RELOAD_SECONDS without the lock descriptor (a hanging reload
    neither keeps the lock nor outlives the timeout). paths are the further files of the digest of the other files.
    The reload's stderr goes to a file of the guard state, not to the session (a reload that cuts the session must not
    fail on its output); its lines with the prefix netops-reload- (the warnings the ifupdown2 syntax check passed) are
    printed after the reload."""
    return (
        'trap "" HUP PIPE; id=$1; f=$2; d=/var/lib/netops-admin/$id; ' + _locked(LOCK_SECONDS, 51) +
        '[ -d "$d" ] && [ ! -e "$d/restored" ] && [ ! -e "$d/confirmed" ] || exit 50; '
        '[ "$(cat /proc/sys/kernel/random/boot_id)" = "$(cat -- "$d/boot_id")" ] || exit 50; '
        '[ "$(systemctl is-active "netops-guard-$id.timer" 2>/dev/null)" = active ] || exit 50; '
        '[ $(( $(cut -d. -f1 /proc/uptime) + $3 )) -le "$(cat -- "$d/deadline")" ] || exit 50; '
        'family=$4; reload=$5; links=$6; own=$8; ' + others_function(family, paths) + '; '
        'if [ -n "$7" ]; then [ "$(others | sha256sum | cut -d" " -f1)" = "$7" ] || exit 52; fi; '
        'shift 8; ' + TEMP_FILE + '; '
        'while [ "$#" -gt 0 ]; do '
        'case "$1" in remove|remove-dir) rm -f -- "$f" || exit 44; '
        '[ "$1" != remove-dir ] || rmdir -- "${f%/*}" 2>/dev/null || :;; '
        '*) mkdir -p -- "${f%/*}" || exit 40; t=$(temp "$f") || exit 41; '
        'printf %s "$2" | base64 -d > "$t" || { rm -f -- "$t"; exit 42; }; '
        'chmod "$1" -- "$t" && mv -fT -- "$t" "$f" || { rm -f -- "$t"; exit 43; };; esac; '
        'if [ "$#" -eq 2 ]; then break; fi; f=$3; shift 3; done; '
        'if [ "$family" = account ]; then ' + _bounded('"$reload"') + ' >/dev/null 2>&1 9>&- || exit 43; '
        'else ' + _bounded('"$reload"') + ' >/dev/null 2>"$d/reload.err" 9>&-; r=$?; '
        'sed -n "s/^netops-reload-//p" "$d/reload.err" 2>/dev/null; rm -f -- "$d/reload.err"; '
        '[ "$r" = 0 ] || exit 60; fi; '
        'for l in $links; do if ip link show dev "$l" >/dev/null 2>&1; then ip link delete dev "$l" || exit 62; fi; '
        'done; exit 0')


def _bounded(command):
    """A shell command (a quoted word) run by /bin/sh under timeout RELOAD_SECONDS."""
    return "timeout -k 5 %d /bin/sh -c %s" % (RELOAD_SECONDS, command)


WRITE = write_script()
CONFIRM = (
    'id=$1; u=/etc/systemd/system/netops-guard-$id; d=/var/lib/netops-admin/$id; ' + _locked(LOCK_SECONDS, 35) +
    '[ -e "$d/restored" ] && exit 33; '
    'if [ -d "$d" ]; then echo 1 > "$d/confirmed" || exit 36; fi; '
    'systemctl disable --now "netops-guard-$id.timer" >/dev/null 2>&1; '
    'rm -f -- "$u.timer" "$u.service" || exit 31; systemctl daemon-reload || exit 32; rm -rf -- "$d" || exit 34')
# the end of a return: under the lock (the guard holds it until its units are gone), after "restored" only, remove
# the units (and the loaded timer) a guard interrupted by a restart or a stop left, then the saved state
CLEANUP = ('id=$1; u=/etc/systemd/system/netops-guard-$id; d=/var/lib/netops-admin/$id; ' + _locked(LOCK_SECONDS, 35) +
           'test -e "$d/restored" || exit 3; '
           'systemctl disable --now "netops-guard-$id.timer" >/dev/null 2>&1; rm -f -- "$u.timer" "$u.service" || exit 31; '
           'systemctl daemon-reload || exit 32; rm -rf -- "$d" || exit 34')
# run the guard now: its service, or the restore script itself when an interrupted step removed the units
FIRE = ('if [ -e "/etc/systemd/system/netops-guard-$1.service" ]; then systemctl start "netops-guard-$1.service"; '
        'elif [ -e "/var/lib/netops-admin/$1/restore" ]; then /bin/sh "/var/lib/netops-admin/$1/restore"; '
        'else exit 3; fi')
# a drop-in directory Admin may have to create; it is removed with the last own file when it is empty
REMOVABLE_DIRECTORIES = (model.TIMESYNCD_FILE.rsplit("/", 1)[0],)
# the drop-in directory of a networkd .network file that Admin extends (measured live, Debian 13.7: the undo left it
# empty)
NETWORKD_DROP_IN_DIRECTORY = re.compile(r"/etc/systemd/network/[^/]+\.network\.d")


def removable_directory(directory):
    """A directory removed (rmdir, only when empty) with the last own file in it."""
    return directory in REMOVABLE_DIRECTORIES or NETWORKD_DROP_IN_DIRECTORY.fullmatch(directory) is not None
RELOAD = {"netplan": "netplan generate && netplan apply",
          "timesyncd": "systemctl restart systemd-timesyncd",
          "rsyslog": "systemctl restart rsyslog"}
WRITE_REFUSED = {50: ("linux_guard_expired", "the safeguard is no longer armed with the confirmation margin; "
                      "nothing was written"),
                 51: ("linux_guard_busy", "the safeguard lock is held by another step; nothing was written"),
                 52: ("plan_changed", "the other configuration files the reload reads changed after the plan; "
                      "nothing was written")}


class SessionLost(Exception):
    """An exec request failed in transport (lost session, timeout): its effect on the device is not known."""


class Session:
    """The write or the check SSH account of one Linux device: run(command) -> (rc, stdout, stderr); a transport
    failure is SessionLost."""

    def __init__(self, access, *, check=False):
        self.access, self.check = access, check

    def run(self, command):
        from netops_admin.access import AccessError

        try:
            return self.access.linux_command(command, check=self.check)
        except AccessError as exc:
            raise SessionLost(str(exc)) from None


def _sudo(script, label, *args):
    return " ".join(["sudo", "-n", "/bin/sh", "-c", shlex.quote(script), label, *map(shlex.quote, args)])


def _sh(script, label, *args):
    return " ".join(["sh", "-c", shlex.quote(script), label, *map(shlex.quote, args)])


def _b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def _read(shell, command, what, *, allow=(0,)):
    rc, out, err = shell.run(command)
    if rc not in allow:
        raise Rejected(["the %s read failed (exit status %s)" % (what, rc)], reason_codes=["linux_read_failed"])
    return rc, out


def _json(shell, command, what):
    _rc, out = _read(shell, command, what)
    try:
        return json.loads(out)
    except ValueError:
        raise Rejected(["the %s read is not JSON" % what], reason_codes=["linux_read_incomplete"]) from None


def session_pair(shell):
    _rc, out = _read(shell, SESSION, "SSH session")
    parts = out.split()
    try:
        client, server = str(ipaddress.ip_address(parts[0])), str(ipaddress.ip_address(parts[2]))
    except (IndexError, ValueError):
        raise Rejected(["the SSH session addresses cannot be read"], reason_codes=["linux_management_unknown"]) from None
    if len(parts) != 4:
        raise Rejected(["the SSH session addresses cannot be read"], reason_codes=["linux_management_unknown"])
    return client, server


def route_get(shell, address):
    rows = _json(shell, "ip -j route get " + str(ipaddress.ip_address(address)), "route to the management client")
    if not isinstance(rows, list) or len(rows) != 1 or not isinstance(rows[0], dict):
        raise Rejected(["the route to the management client cannot be read"], reason_codes=["linux_management_unknown"])
    return rows[0]


def own_file(shell, path, *, script=FILE_READ):
    rc, out = _read(shell, _sudo(script, "netops-read", path), "NetOps drop-in", allow=(0, 3))
    if rc == 3:
        return None
    try:
        return base64.b64decode(out.strip(), validate=True)
    except ValueError:
        raise Rejected(["the NetOps drop-in read is incomplete"], reason_codes=["linux_read_incomplete"]) from None


def guards(shell):
    rows = _json(shell, GUARDS, "safeguard timers")
    if not isinstance(rows, list) or not all(isinstance(row, dict) and isinstance(row.get("unit"), str)
                                             for row in rows):
        raise Rejected(["the safeguard timers read is incomplete"], reason_codes=["linux_read_incomplete"])
    return rows


def staged(shell):
    """The saved states of safeguards (/var/lib/netops-admin/<id>); the lock file is not one."""
    _rc, out = _read(shell, STAGED, "safeguard state directory")
    return tuple(line for line in out.split() if line and line != "guard.lock")


def services(shell):
    _rc, out = _read(shell, SERVICES, "service states")
    values = dict(line.split("=", 1) for line in out.splitlines() if "=" in line)
    if set(values) != {"systemd-networkd", "NetworkManager", "systemd-timesyncd", "chrony", "rsyslog", "pve"}:
        raise Rejected(["the service states read is incomplete"], reason_codes=["linux_read_incomplete"])
    return values


def ifupdown(shell):
    _rc, out = _read(shell, IFUPDOWN, "ifupdown files")
    names = set()
    for line in out.splitlines():
        words = line.split("#", 1)[0].split()
        if len(words) >= 2 and (words[0] in ("iface", "auto") or words[0].startswith("allow-")):
            names.update(words[1:2] if words[0] == "iface" else words[1:])
    return frozenset(names)


def ntp_servers(shell):
    _rc, out = _read(shell, NTP_SERVERS, "timesyncd servers")
    found = re.fullmatch(r"SystemNTPServers=([^\n]*)\n?", out)
    if found is None:
        raise Rejected(["the timesyncd servers read is incomplete"], reason_codes=["linux_read_incomplete"])
    return tuple(found.group(1).split())


def rsyslog_config(shell):
    """The main configuration file of the rsyslog service: the -f option of its one ExecStart command line, else
    /etc/rsyslog.conf. A command line Admin cannot resolve (several commands, variables, an unreadable option) is
    an incomplete read; a command that is not rsyslogd itself (a wrapper or a shell may pass another -f inside) is
    refused, as the file the service loads cannot be named."""
    _rc, out = _read(shell, RSYSLOG_EXEC, "rsyslog service command")
    commands = re.findall(r"argv\[\]=([^;]*?) ;", out)
    programs = re.findall(r"(?:^|[{;] )path=(\S+) ;", out)
    if (len(commands) != 1 or len(programs) != 1 or "$" in commands[0] or "\\" in commands[0] or '"' in commands[0]
            or "'" in commands[0]):
        raise Rejected(["the rsyslog service command line cannot be resolved"], reason_codes=["linux_read_incomplete"])
    words = commands[0].split()
    if not words or {programs[0].rsplit("/", 1)[-1], words[0].rsplit("/", 1)[-1]} != {"rsyslogd"}:
        raise Rejected(["the rsyslog service does not start rsyslogd itself; the file it loads cannot be named"],
                       reason_codes=["linux_family_unsupported"])
    config = RSYSLOG_DEFAULT_CONFIG
    for index, word in enumerate(words[1:], 1):
        value = None
        if word == "-f":
            value = words[index + 1] if index + 1 < len(words) else ""
        elif word.startswith("-f"):
            value = word[2:]
        if value is not None:
            if not OTHER_PATH.fullmatch(value):
                raise Rejected(["the rsyslog service command line cannot be resolved"],
                               reason_codes=["linux_read_incomplete"])
            config = value
    return config


def rsyslog_loaded(shell, path):
    """The forwarding lines of an own rsyslog drop-in in the configuration the rsyslog service loads at its start
    (its own -f file), or None when that configuration does not include the drop-in."""
    config = rsyslog_config(shell)
    _rc, out = _read(shell, "rsyslogd -N1 -f %s -o /dev/stdout 2>/dev/null" % shlex.quote(config),
                     "rsyslog configuration")
    marker = "##### BEGIN CONFIG: %s " % path
    if not any(line.startswith(marker) for line in out.splitlines()):
        return None
    return tuple(line for line in out.splitlines() if line.startswith('*.* action(type="omfwd" '))


def facts(writer, checker) -> model.Facts:
    """Fresh reads of the write account; the check account names its own session for the management protection."""
    release = model.os_release(_read(writer, OS_RELEASE, "os-release")[1])
    sessions = (session_pair(writer), session_pair(checker))
    management = {client: route_get(writer, client) for client, _server in sessions}
    values = services(writer)
    status = _json(writer, STATUS, "netplan status") if values.get("systemd-networkd") == "active" else {}
    found = model.Facts(
        os_release=release, sessions=sessions, management=management, status=status if isinstance(status, dict) else {},
        links=_json(writer, LINKS, "links"), addresses=_json(writer, ADDRESSES, "addresses"),
        routes=_json(writer, ROUTES, "routes"), services=values, ifupdown=ifupdown(writer),
        files={path: own_file(writer, path) for path in model.OWN_FILES.values()}, guards=guards(writer),
        staged=staged(writer),
        ntp_servers=ntp_servers(writer) if values.get("systemd-timesyncd") == "active" else ())
    return found


NETPLAN_LOCATION = re.compile(r"(?m)^(?:\S*/)?([^/\s:]+\.yaml):([0-9]+):([0-9]+): ")
RSYSLOG_ERROR = re.compile(r"/e/([0-9]+)\b")


def validation_detail(family, rc, err, path):
    """Where the validator failed, never what it printed: netplan prints the offending source line and values of the
    other files (which may hold secrets), so only the file name, the line and the exit status are kept."""
    if family == "netplan":
        found = NETPLAN_LOCATION.search(err or "")
        own = path.rsplit("/", 1)[1]
        where = ("no location reported" if found is None else "%s line %s" % (
            "the NetOps drop-in" if found.group(1) == own else "file " + found.group(1), found.group(2)))
        return "netplan generate exit status %s, %s" % (rc, where)
    codes = sorted(set(RSYSLOG_ERROR.findall(err or "")))
    return "rsyslogd -N1 exit status %s%s" % (rc, ", rsyslog error " + " ".join(codes) if codes else "")


def validate(writer, change):
    """Validate before the write: netplan generate in a private root with the other netplan files (as the write
    account, without root rights) also for a removal of the own drop-in, and rsyslogd -N1 for a new rsyslog drop-in;
    an invalid candidate is refused without a write. Returns the digest of the other netplan files."""
    if change.family == "timesyncd" or (change.family == "rsyslog" and change.after is None):
        return None
    if change.family == "netplan":
        rc, out, err = writer.run(_sh(VALIDATE_NETPLAN, "netops-validate", change.path,
                                      "" if change.after is None else _b64(change.after)))
    else:
        rc, out, err = writer.run(_sudo(VALIDATE_RSYSLOG, "netops-validate", _b64(change.after)))
    if rc != 0:
        message = ["the %s configuration with the new drop-in does not validate (%s)"
                   % (change.family, validation_detail(change.family, rc, err, change.path))]
        raise Rejected(message, reason_codes=["linux_%s_invalid" % change.family])
    if change.family != "netplan":
        return None
    found = re.search(r"(?m)^files=([0-9a-f]{64})$", out)
    if found is None:
        raise Rejected(["the netplan validation read is incomplete"], reason_codes=["linux_read_incomplete"])
    # a VLAN that the configuration with the candidate still defines (another netplan file has it) stays: its link
    # is not deleted after the reload, so its removal is refused
    defined = set(re.findall(r"(?m)^netdev=(\S+)$", out))
    shared = sorted(set(change.links_removed) & defined)
    if shared:
        raise Rejected(["VLAN %s is also defined by another netplan file" % ", ".join(shared)],
                       reason_codes=["linux_mixed_ownership"])
    return found.group(1)


def other_files(writer, change, paths=()):
    """The digest of the other files the reload of the change's family reads (None for a family whose reload reads
    no other file), with the further files paths (the main file of rsyslog -f); the write step checks it again under
    the lock before the reload."""
    if change.family not in OTHER_DIRECTORIES:
        return None
    own = " ".join([change.path, *sorted(change.extra_files)])
    script = 'own=$1; ' + others_function(change.family, paths) + '; others | sha256sum | cut -d" " -f1'
    _rc, out = _read(writer, _sudo(script, "netops-other-files", own), "configuration digest")
    if not re.fullmatch(r"[0-9a-f]{64}\n?", out):
        raise Rejected(["the configuration digest read is incomplete"], reason_codes=["linux_read_incomplete"])
    return out.strip()


def netplan_unapplied(writer):
    """Netplan files whose generated networkd configuration differs from the one the running system uses (the
    names of the generated files; an edit netplan status --diff-only does not compare, such as an MTU)."""
    _rc, out = _read(writer, _sh(NETPLAN_RUNNING, "netops-netplan-running"), "generated netplan configuration")
    generated, running = {}, {}
    for line in out.splitlines():
        found = re.fullmatch(r"(generated|running) (10-netplan-[A-Za-z0-9_.@:-]+) ([0-9a-f]{64})", line)
        if found is None:
            raise Rejected(["the generated netplan configuration read is incomplete"],
                           reason_codes=["linux_read_incomplete"])
        (generated if found.group(1) == "generated" else running)[found.group(2)] = found.group(3)
    return sorted("generated file %s %s" % (name, "not applied" if name not in running else
                                             "no longer generated" if name not in generated else "differs")
                  for name in set(generated) | set(running) if generated.get(name) != running.get(name))


def netplan_pending(writer):
    """Differences between the netplan configuration of all files and the running system that a global netplan apply
    would activate (3.5, 5): configuration items the system lacks, defined interfaces the system lacks and static IPv4
    addresses or routes the configuration no longer holds. Interfaces netplan does not manage and IPv6 items the
    system adds by itself (autoconfiguration, DHCPv6, router advertisements) are not differences of the files."""
    data = _json(writer, NETPLAN_DIFF, "netplan state difference")
    if not isinstance(data, dict) or not isinstance(data.get("interfaces", {}), dict):
        raise Rejected(["the netplan state difference read is incomplete"], reason_codes=["linux_read_incomplete"])
    pending = []
    for name, entry in sorted(data.get("interfaces", {}).items()):
        entry = entry if isinstance(entry, dict) else {}
        for item, values in sorted((entry.get("system_state") or {}).items()):
            if values:
                pending.append("%s: %s" % (name, item))
        extra = entry.get("netplan_state") or {}
        for text in extra.get("missing_addresses") or ():
            try:
                address = ipaddress.ip_interface(text)
            except ValueError:
                pending.append("%s: unreadable address" % name)
                continue
            if address.version == 4 and not address.ip.is_link_local:
                pending.append("%s: address not in the configuration" % name)
        for route in extra.get("missing_routes") or ():
            if not isinstance(route, dict) or route.get("family") == 2:
                pending.append("%s: route not in the configuration" % name)
    for name in sorted(data.get("missing_interfaces_system") or {}):
        pending.append("%s: defined interface missing" % name)
    return sorted(set(pending))


# --- guard units ---------------------------------------------------------------------------------------------------

def restore_script(guard_id, family, path, *, reload=True, links=(), extra_files=(), restore_reload=(), restore_account=None) -> bytes:
    """Restore and reload the saved state under the same lock as the write and confirmation."""
    _check_id(guard_id)
    for name in links:
        if not model.IFNAME.fullmatch(name):
            raise ValueError("invalid link name")
    lines = [
        "#!/bin/sh",
        'trap "" HUP PIPE',
        "id=" + guard_id,
        "family=" + shlex.quote(family),
        'd=%s/$id' % STATE_DIR,
        'u=%s/%s$id' % (UNIT_DIR, GUARD_PREFIX),
        _locked(GUARD_LOCK_SECONDS, 25),
        "rc=0",
        TEMP_FILE,
        'restore_file() {',
        '  p=$1; f=$2; mode=$(cat -- "$p/mode")',
        '  case "$mode" in',
        '  present)',
        '    if [ "$(sha256sum < "$p/backup" | cut -d" " -f1)" != "$(cat -- "$p/backup.sha256")" ]; then',
        '      rc=21; return',
        '    fi',
        '    mkdir -p -- "${f%/*}" && t=$(temp "$f") || { rc=20; return; }',
        '    cp -p -- "$p/backup" "$t" && mv -fT -- "$t" "$f" || { rm -f -- "$t"; rc=20; };;',
        '  absent)',
        '    rm -f -- "$f" || rc=22',
        '    [ "$3" != remove-dir ] || rmdir -- "${f%/*}" 2>/dev/null || :;;',
        '  *) rc=23;;',
        '  esac',
        '}',
        'if [ -d "$d" ] && [ ! -e "$d/restored" ] && [ ! -e "$d/confirmed" ]; then',
    ]
    if restore_account is not None:
        lines.append("  %s >/dev/null 2>&1 9>&- || rc=24" % _bounded(shlex.quote(restore_account)))
    for index, file in enumerate(() if restore_account else (path, *extra_files)):
        backup = '"$d"' if index == 0 else '"$d/extra-%d"' % index
        directory = "remove-dir" if removable_directory(file.rsplit("/", 1)[0]) else "keep"
        lines.append("  restore_file %s %s %s" % (backup, shlex.quote(file), directory))
    if family == "ifupdown2":
        lines.append('  rm -f -- /etc/network/.netops-"$id"-*')
    if reload and restore_account is None:
        command = " && ".join(restore_reload) if restore_reload else RELOAD[family]
        lines.append('  if [ "$rc" = 0 ]; then %s >/dev/null 2>&1 9>&- || rc=24; fi' % _bounded(shlex.quote(command)))
    if links:
        lines.extend([
            '  if [ "$rc" = 0 ]; then',
            '    for l in %s; do' % " ".join(links),
            '      if ip link show dev "$l" >/dev/null 2>&1; then ip link delete dev "$l" || rc=26; fi',
            '    done',
            '  fi',
        ])
    lines.extend([
        '  echo "$rc" > "$d/restored"',
        'fi',
        'systemctl disable --now %s%s.timer >/dev/null 2>&1' % (GUARD_PREFIX, guard_id),
        'rm -f -- "$u.timer" "$u.service"',
        'systemctl daemon-reload',
        'exit "$rc"',
    ])
    return ("\n".join(lines) + "\n").encode("ascii")


def service_unit(guard_id) -> bytes:
    _check_id(guard_id)
    # the guard waits for the lock, restores and reloads (bounded by RELOAD_SECONDS) inside TimeoutStartSec
    return ("[Unit]\nDescription=NetOps Admin safeguard %s\n\n[Service]\nType=oneshot\n"
            "ExecStart=/bin/sh %s/%s/restore\nTimeoutStartSec=%d\n"
            % (guard_id, STATE_DIR, guard_id, GUARD_LOCK_SECONDS + RELOAD_SECONDS + 60)).encode("ascii")


def timer_unit(guard_id, seconds) -> bytes:
    """OnActiveSec only: enabled, the timer starts again at boot and fires OnActiveSec after it (no OnBootSec)."""
    _check_id(guard_id)
    return ("[Unit]\nDescription=NetOps Admin safeguard %s\n\n[Timer]\nOnActiveSec=%d\nAccuracySec=1s\n"
            "Unit=%s%s.service\n\n[Install]\nWantedBy=timers.target\n"
            % (guard_id, seconds, GUARD_PREFIX, guard_id)).encode("ascii")


def _check_id(guard_id):
    if not GUARD_ID.fullmatch(guard_id or ""):
        raise ValueError("invalid safeguard id")


@dataclass
class Transaction:
    guard_id: str
    family: str
    path: str
    before_sha256: str | None
    after_sha256: str | None
    seconds: int
    reload: bool = True
    phase: str = "prepared"
    deadline: float | None = None
    reason: str | None = None
    links_created: tuple = ()
    links_removed: tuple = ()
    extra_files: dict = field(default_factory=dict)  # path -> before sha256
    restore_reload: tuple = ()
    files_sha256: str | None = None  # digest of the other files the reload reads, checked again before the reload
    other_paths: tuple = ()  # further files of that digest (the main rsyslog file the service names with -f)
    restored_proven: bool = False  # the guard's return was read back before the cleanup removed its marker
    warnings: tuple = ()  # the warnings of the reload's syntax check that did not stop it (ifupdown2), journaled


# phases in which the own drop-in was not written yet: a recovery removes the guard and refuses the change
UNWRITTEN = ("prepared", "staging", "armed")


class Executor:
    """One guarded change: stage the guard, prove it by reading, write and reload in one exec under the guard lock,
    verify with the check account and confirm, or return through the guard. journal(tx) records each phase before the
    device step it describes; check(expect, sha256) is the independent read of the check account (object state and
    own drop-in sha256)."""

    def __init__(self, writer, checker, *, journal, check, sleep, monotonic, confirm_margin_seconds, participant=None):
        self.participant = participant
        self.writer, self.checker = writer, checker
        self.journal, self.check, self.sleep, self.monotonic = journal, check, sleep, monotonic
        self.margin = confirm_margin_seconds

    def _set(self, tx, phase, reason=None):
        tx.phase, tx.reason = phase, reason
        self.journal(tx)
        return tx

    def _rows(self, shell, guard_id):
        return [row for row in guards(shell) if row["unit"] == "%s%s.timer" % (GUARD_PREFIX, guard_id)]

    def _guard_files(self, guard_id):
        rc, out, _err = self.writer.run(_sudo(GUARD_FILES, "netops-guard", guard_id))
        if rc == 3:
            return {}
        if rc != 0:
            raise Rejected(["the safeguard state cannot be read"], reason_codes=["linux_read_failed"])
        return dict(line.split("=", 1) for line in out.splitlines() if "=" in line)

    def _restore(self, tx):
        return restore_script(tx.guard_id, tx.family, tx.path, reload=tx.reload, links=tx.links_created,
                              extra_files=sorted(tx.extra_files), restore_reload=tx.restore_reload,
                              restore_account=self.participant.restore_command(tx.guard_id) if self.participant else None)

    # -- the guard ------------------------------------------------------------------------------------------------

    def stage(self, tx, change=None):
        self._set(tx, "staging")
        snapshot = self.participant.snapshot_command(tx, change) if self.participant else ""
        command = _sudo(STAGE, "netops-stage", tx.guard_id, tx.path, _b64(self._restore(tx)),
                        _b64(service_unit(tx.guard_id)), _b64(timer_unit(tx.guard_id, tx.seconds)), str(tx.seconds),
                        snapshot, *sorted(tx.extra_files))
        started = self.monotonic()
        rc, out, _err = self.writer.run(command)
        saved = out.strip().splitlines()[-1] if out.strip() else ""
        if rc != 0 or saved != (tx.before_sha256 or "absent"):
            reason = "linux_guard_unverified" if rc else "plan_changed"
            self._cancel(tx, reason)
            raise Rejected(["the safeguard could not be staged" if rc else
                            "the NetOps drop-in changed between the plan and the safeguard"], reason_codes=[reason])
        self.verify_guard(tx, started)

    def verify_guard(self, tx, started):
        """Read the armed guard back before the change (3.3): one timer row whose next elapse lies inside the window
        and leaves the confirmation margin, the timer enabled for the next boot, the saved drop-in with its sha256 and
        the restore script written."""
        try:
            rows = self._rows(self.writer, tx.guard_id)
            _rc, enabled = _read(self.writer, "systemctl is-enabled %s%s.timer" % (GUARD_PREFIX, tx.guard_id),
                                 "safeguard timer", allow=(0, 1))
            now = int(_read(self.writer, CLOCK, "device clock")[1].strip())
            files = self._guard_files(tx.guard_id)
        except (Rejected, ValueError):
            self._cancel(tx, "linux_guard_unverified")
            raise Rejected(["the safeguard cannot be read back"], reason_codes=["linux_guard_unverified"]) from None
        left = rows[0]["next"] / 1e6 - now if len(rows) == 1 and isinstance(rows[0].get("next"), int) else None
        saved = files.get("backup") if files.get("mode") == "present" else files.get("mode")
        script = model.sha256(self._restore(tx))
        expected_extras = {f"extra-{index}": tx.extra_files[path] or "absent"
                           for index, path in enumerate(sorted(tx.extra_files), 1)}
        read_extras = {key: value for key, value in files.items() if key.startswith("extra-")}
        if expected_extras != read_extras:
            self._cancel(tx, "plan_changed")
            raise Rejected(["a NetOps drop-in changed between the plan and the safeguard"],
                           reason_codes=["plan_changed"])
        if (left is None or not self.margin < left <= tx.seconds + 5 or enabled.strip() != "enabled"
                or saved != (tx.before_sha256 or "absent") or "restored" in files or "confirmed" in files
                or files.get("restore") != script):
            self._cancel(tx, "linux_guard_unverified")
            raise Rejected(["the safeguard read back differs from the one written"],
                           reason_codes=["linux_guard_unverified"])
        tx.deadline = started + left
        self._set(tx, "armed")

    def _cancel(self, tx, reason):
        """Remove a guard that never protected a write (the own drop-in was not written); a guard that already ran
        restored the unchanged drop-in, its saved state is removed."""
        rc, _out, _err = self.writer.run(_sudo(CONFIRM, "netops-confirm", tx.guard_id))
        if rc == 33:
            self.writer.run(_sudo(CLEANUP, "netops-cleanup", tx.guard_id))
        self._set(tx, "refused", reason)

    # -- the change -------------------------------------------------------------------------------------------------

    def apply(self, tx, change):
        self.stage(tx, change)
        if change.family == "nftables" and not self.check(change.restore, tx.before_sha256):
            self._cancel(tx, "linux_nft_foreign")
            raise Rejected(["the nftables state changed while arming the safeguard"], reason_codes=["linux_nft_foreign"])
        self._set(tx, "writing")
        actions = []
        reload = " && ".join(change.reload)
        if self.participant:
            reload = self.participant.apply_command(tx.guard_id)
        else:
            paths = {change.path: (change.before, change.after), **change.extra_files}
            for path, (_before, after) in paths.items():
                if path != change.path:
                    actions.append(path)
                if after is None:
                    directory = path.rsplit("/", 1)[0]
                    actions.extend(("remove-dir" if removable_directory(directory) else "remove", ""))
                else:
                    actions.extend((model.FILE_MODES.get(change.family, "644"), _b64(after)))
        try:
            rc, _out, _err = self.writer.run(_sudo(write_script(change.family, tx.other_paths), "netops-write",
                                                   tx.guard_id, change.path,
                                                   str(int(self.margin)), change.family, reload,
                                                   " ".join(tx.links_removed), tx.files_sha256 or "",
                                                   " ".join([change.path, *sorted(change.extra_files)]), *actions))
        except SessionLost:
            # the exec may have written and reloaded (a reload that cuts the session): the guard decides
            return self.await_expiry(tx, change, "linux_session_lost")
        if rc in WRITE_REFUSED:
            code, message = WRITE_REFUSED[rc]
            self._cancel(tx, code)
            raise Rejected([message], reason_codes=[code])
        warnings = tuple(line for line in _out.splitlines() if line.startswith("warning: "))
        if warnings:
            tx.warnings = warnings
        if rc != 0:
            return self.revert(tx, change, "linux_reload_failed" if rc >= 60 else "linux_write_failed")
        self._set(tx, "reloaded")
        try:
            verified = self._check_effect(tx, change.expect, tx.after_sha256, confirming=True)
        except SessionLost:
            return self.await_expiry(tx, change, "linux_session_lost")
        if not verified:
            return self.revert(tx, change, "linux_verification_failed")
        if tx.deadline - self.monotonic() < self.margin:
            return self.await_expiry(tx, change, "linux_confirm_late")
        return self.confirm(tx, change)

    def _check_effect(self, tx, expect, sha, *, confirming=False):
        if not tx.restore_reload:
            return self.check(expect, sha)
        # Reconfigure can queue kernel changes before the first readback.
        now = self.monotonic()
        limit = min(now + 10, tx.deadline - self.margin) if confirming else now + 10
        while not self.check(expect, sha):
            remaining = limit - self.monotonic()
            if remaining <= 0:
                return False
            self.sleep(min(2, remaining))
        return True

    def confirm(self, tx, change):
        self._set(tx, "confirming")
        rc, _out, _err = self.writer.run(_sudo(CONFIRM, "netops-confirm", tx.guard_id))
        if rc == 33:
            # the guard ran first: it holds no lock any more and its status is written
            return self.settle(tx, change, "linux_guard_fired")
        if rc == 35:
            # the guard holds the lock (it is returning the drop-in): wait for its status
            self._await(tx)
            return self.settle(tx, change, "linux_guard_fired")
        if rc != 0 or self._rows(self.checker, tx.guard_id) or self._guard_files(tx.guard_id):
            return self._set(tx, "unknown", "linux_confirm_unverified")
        if not self.check(change.expect, tx.after_sha256):
            return self._set(tx, "unknown", "linux_confirm_unverified")
        return self._set(tx, "confirmed")

    def revert(self, tx, change, reason):
        """Run the guard now and prove the return with the check account."""
        self._set(tx, "reverting", reason)
        try:
            self.writer.run(_sudo(FIRE, "netops-fire", tx.guard_id))
        except SessionLost:
            return self.await_expiry(tx, change, reason)
        return self.settle(tx, change, reason)

    def _cleanup(self, tx):
        """End a return: CLEANUP under the lock (units a guard interrupted after "restored" left, then the saved
        state); proven by fresh reads: no timer of the guard and no saved state."""
        rc, _out, _err = self.writer.run(_sudo(CLEANUP, "netops-cleanup", tx.guard_id))
        return rc == 0 and not self._rows(self.checker, tx.guard_id) and not self._guard_files(tx.guard_id)

    def _await(self, tx):
        """Poll the guard state until it ran, up to the deadline and the grace time; a lost session (a change that
        cut the management path) is polled again, as the guard's return restores it."""
        limit = self.monotonic() + max(tx.deadline - self.monotonic(), 0) + GRACE_SECONDS
        while self.monotonic() < limit:
            try:
                if "restored" in self._guard_files(tx.guard_id):
                    return
            except SessionLost:
                pass
            self.sleep(POLL_SECONDS)

    def await_expiry(self, tx, change, reason):
        self._set(tx, "awaiting_expiry", reason)
        self._await(tx)
        return self.settle(tx, change, reason)

    def settle(self, tx, change, reason, *, allow_confirmed=False):
        """The outcome from fresh reads: the guard ran (restored 0), its units are gone and the check account reads
        the state before the change (object and drop-in sha256): reverted; that proof is journaled (restored_proven)
        before the cleanup removes the marker, so a recovery after the cleanup needs only the absence of the units and
        the saved state and the state before the change. A confirmation that wrote its marker (and
        maybe did not finish) or finished (no units, no saved state) with the state after the change is confirmed only
        for a recovery after "confirming"; an unfinished one is finished first."""
        files = self._guard_files(tx.guard_id)
        restored = files.get("restored")
        if restored == "0" and self._check_effect(tx, change.restore, tx.before_sha256):
            # the proof of the return is journaled before the cleanup removes the "restored" marker with the saved
            # state: a session lost during the reads after the cleanup still finds it (recovery)
            tx.restored_proven = True
            self._set(tx, "restored", reason)
            if self._cleanup(tx):
                return self._set(tx, "reverted", reason)
        rows = self._rows(self.checker, tx.guard_id)
        if (restored is None and not files and not rows and tx.restored_proven
                and self._check_effect(tx, change.restore, tx.before_sha256)):
            # the guard's return was proven and journaled, then the cleanup removed its marker and units
            return self._set(tx, "reverted", reason)
        if allow_confirmed and restored is None and (not files or "confirmed" in files):
            if files:
                rc, _out, _err = self.writer.run(_sudo(CONFIRM, "netops-confirm", tx.guard_id))
                files = {} if rc == 0 else self._guard_files(tx.guard_id)
                rows = self._rows(self.checker, tx.guard_id)
            if not files and not rows and self.check(change.expect, tx.after_sha256):
                return self._set(tx, "confirmed")
        if restored not in (None, "0"):
            return self._set(tx, "revert-failed", "linux_revert_failed")
        return self._set(tx, "unknown", "linux_recovery_unverified")

    def recover(self, tx, change):
        """Decide an interrupted change from fresh reads (3.4). A confirmation marker finishes the confirmation; a
        guard that has not run is run now (its service, or its restore script when its units are gone): Admin cannot
        vouch for a confirmation it did not start."""
        files = self._guard_files(tx.guard_id)
        if tx.phase in UNWRITTEN:
            if "restored" not in files:
                self.writer.run(_sudo(CONFIRM, "netops-confirm", tx.guard_id))
                if (not self._guard_files(tx.guard_id) and not self._rows(self.checker, tx.guard_id)
                        and self.check(change.restore, tx.before_sha256)):
                    return self._set(tx, "refused", "linux_interrupted_before_write")
            return self.settle(tx, change, "linux_interrupted_before_write")
        if "confirmed" in files and "restored" not in files:
            return self.settle(tx, change, tx.reason or "interrupted", allow_confirmed=True)
        if files and "restored" not in files:
            self.writer.run(_sudo(FIRE, "netops-fire", tx.guard_id))
        return self.settle(tx, change, tx.reason or "interrupted", allow_confirmed=tx.phase == "confirming")

    # -- the enrollment self-test ---------------------------------------------------------------------------------

    def self_test(self, tx):
        """A guard with an empty change that must fire by itself and end as reverted (3.6)."""
        self.stage(tx)
        self._set(tx, "awaiting_expiry")
        self._await(tx)
        files = self._guard_files(tx.guard_id)
        if (files.get("restored") == "0" and model.sha256(own_file(self.writer, tx.path)) == tx.before_sha256
                and self._cleanup(tx)):
            return self._set(tx, "reverted")
        return self._set(tx, "unknown", "linux_self_test_failed")


def transaction(data) -> Transaction:
    data = dict(data)
    for name in ("links_created", "links_removed", "restore_reload", "other_paths", "warnings"):
        data[name] = tuple(data.get(name, ()))
    return Transaction(**data)


def transaction_data(tx) -> dict:
    data = asdict(tx)
    for name in ("links_created", "links_removed", "restore_reload", "other_paths", "warnings"):
        data[name] = list(data[name])
    return data
