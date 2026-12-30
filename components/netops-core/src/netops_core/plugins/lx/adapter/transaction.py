"""Linux Admin device protocol and safeguard (3.3).

Every device command is an exec request of one SSH session (DeviceAccess.linux_command). The write account (netops-admin,
effectively root through sudo) reads and writes; the check account (unprivileged, one fixed sudo entry) reads the result.

The safeguard is a persistent pair /etc/systemd/system/netops-guard-<id>.service and .timer. Before the change Admin
saves the own drop-in (or its absence), the boot ID, the deadline on the uptime clock and a restore script under
/var/lib/netops-admin/<id>/, enables the timer and reads it back (systemctl list-timers --output=json, is-enabled).
The deadline is a fixed point of the monotonic clock in each boot, because every systemctl daemon-reload on the host
starts an OnActiveSec interval again (measured on systemd 257); a step of the wall clock does not move it either:
- in the boot of the change a drop-in of the timer under /run sets OnBootSec to the saved deadline. OnActiveSec stays
  beside it: the earlier point fires, also where /proc/uptime is ahead of the monotonic clock (a suspended host);
- a restart inside the window removes /run, and the enabled timer fires OnStartupSec after the new start of systemd.
  Its service is ordered after the units in START_AFTER, so it does not overtake their start in a slow boot.
OnStartupSec needs the drop-in in the boot of the change: a point that passed before the timer starts fires at once.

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
confirmation, "restored" is a return, neither runs the guard (the service or, when its units are gone or systemd does
not start them, the restore script itself). The service never restores after "confirmed", so a restart between the
steps of a confirmation cannot undo a confirmed change.

Between the verified result and the confirmation both accounts log in again: each exec is its own SSH connection, so
the login read proves that a new login still works, and for the write account also that sudo runs a command and would
allow the confirmation. Only then the phase is login_verified and the confirmation may start. Admin holds the keys of
its two accounts only; logins of other accounts are not verified.
A session lost while Admin confirms proves nothing by itself: new logins read what the host shows until the guard is
over, and a change that stays undecided is left open for a recovery. So is a change whose guard is still on the host
(a return that takes longer than the grace time): only a recovery after its end can prove the outcome.
"""

from __future__ import annotations

import re
import shlex
from dataclasses import asdict, dataclass, field

from netops_core.api import AccessError, Rejected

from . import ntp_io, syslog_io
from .reads import CLOCK, SUDO_PROBE, _b64, _read, _sudo, guards, own_file
from ..plan import common as model

def export_armed(record):
    if "linux_transaction" not in record:
        return None
    return record["linux_transaction"]["phase"] in {"staging", "armed", "writing", "reloaded",
                                                    "login_verified", "confirming", "reverting",
                                                    "awaiting_expiry", "restored"}


STATE_DIR = "/var/lib/netops-admin"
UNIT_DIR = "/etc/systemd/system"
GUARD_PREFIX = "netops-guard-"
# the drop-in with the deadline of this boot (a word in double quotes, the script sets $id)
DEADLINE_DIR = "/run/systemd/system/netops-guard-$id.timer.d"
# what a return after a restart waits for: the network services (all are before network.target), the logins and the
# services a return reloads. Left out, because the return or a recovery right after the boot would wait too long:
# multi-user.target (pve-guests.service of Proxmox VE starts all guests, without a time limit),
# systemd-user-sessions.service (remote file systems) and network-online.target (up to 120 s for every interface)
START_AFTER = ("network.target ssh.service sshd.service rsyslog.service systemd-timesyncd.service chrony.service "
               "chronyd.service nftables.service")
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
    "timesyncd": ntp_io.OTHER_DIRECTORIES,
    # /run/chrony-dhcp is left out: DHCP changes it
    "chrony": (("/etc", "chrony.conf"), ("/etc/chrony.d", "*.conf"), ("/etc/chrony", "chrony.conf"),
               ("/etc/chrony/conf.d", "*.conf"), ("/etc/chrony/sources.d", "*.sources")),
    # the options of the service on Fedora (SYSLOGD_OPTIONS)
    "rsyslog": (*syslog_io.OTHER_DIRECTORIES, ("/etc/sysconfig", "rsyslog")),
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


def _locked(seconds, code):
    """The shell prefix that takes the guard lock (file descriptor 9) or exits with code."""
    return ('mkdir -p -- /var/lib/netops-admin || exit %d; exec 9>>/var/lib/netops-admin/guard.lock || exit %d; '
            'flock -w %d 9 || exit %d; ' % (code, code, seconds, code))


# the drop-in first: a removal that stops halfway leaves a unit, which the next cleanup finds
REMOVE_UNITS = 'rm -rf -- "' + DEADLINE_DIR + '" "$u.timer" "$u.service"'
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
    'service=$4; timer=$5; seconds=$6; shift 7; i=0; '
    'for f do i=$((i + 1)); p="$d/extra-$i"; mkdir -- "$p"; '
    'if [ -e "$f" ]; then cp -p -- "$f" "$p/backup"; sha256sum < "$p/backup" | cut -d" " -f1 > "$p/backup.sha256"; '
    'echo present > "$p/mode"; else echo absent > "$p/mode"; fi; done; umask 022; '
    'printf %s "$service" | base64 -d > "$u.service"; printf %s "$timer" | base64 -d > "$u.timer"; '
    'r="' + DEADLINE_DIR + '"; mkdir -p -- "$r"; '
    'printf "[Timer]\\nOnStartupSec=\\nOnActiveSec=%s\\nOnBootSec=%s\\n" "$seconds" "$(cat -- "$d/deadline")" '
    '> "$r/deadline.conf"; '
    'systemctl daemon-reload; systemctl enable --now "netops-guard-$id.timer" >/dev/null 2>&1; '
    'if [ -e "$d/backup" ]; then cat -- "$d/backup.sha256"; else echo absent; fi')
# the login read of an account
LOGIN = "id -un"
# an empty directory holds no proof and no backup (the last step of a removal was interrupted): it is removed under the
# lock and read as missing; exit 4 when it cannot be removed
GUARD_FILES = ('d=/var/lib/netops-admin/$1; test -d "$d" || exit 3; '
               'if [ -z "$(ls -A -- "$d")" ]; then ' + _locked(LOCK_SECONDS, 35) + 'rmdir -- "$d" 2>/dev/null; '
               '[ -d "$d" ] || exit 3; [ -n "$(ls -A -- "$d")" ] || exit 4; fi; '
               'printf "mode=%s\\n" "$(cat -- "$d/mode")"; '
               'if [ -e "$d/backup" ]; then printf "backup=%s\\n" "$(sha256sum < "$d/backup" | cut -d" " -f1)"; fi; '
               'if [ -e "$d/restored" ]; then printf "restored=%s\\n" "$(cat -- "$d/restored")"; fi; '
               'if [ -e "$d/confirmed" ]; then echo confirmed=1; fi; '
               'printf "restore=%s\\n" "$(sha256sum < "$d/restore" | cut -d" " -f1)"; '
               'for p in "$d"/extra-*; do [ -d "$p" ] || continue; '
               'case "$(cat -- "$p/mode")" in absent) sum=absent;; '
               'present) sum=$(sha256sum < "$p/backup" | cut -d" " -f1);; '
               # an interrupted cleanup may have removed a part of it; the marker still says how the change ended
               '*) [ -e "$d/restored" ] || [ -e "$d/confirmed" ] || exit 4; continue;; esac; '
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


def _running(unit):
    """The shell step that exits with 37 while the service unit runs."""
    return ('case "$(systemctl is-active "%s" 2>/dev/null)" in active|activating|deactivating|reloading) exit 37;; '
            'esac; ' % unit)


def _remove_state(marker):
    """The shell step that removes the saved state, its marker last: a removal that stops halfway keeps the proof of
    the outcome."""
    return ('for p in "$d"/*; do [ "$p" = "$d/%s" ] || rm -rf -- "$p" || exit 34; done; rm -rf -- "$d" || exit 34'
            % marker)


WRITE = write_script()
CONFIRM = (
    'id=$1; u=/etc/systemd/system/netops-guard-$id; d=/var/lib/netops-admin/$id; ' + _locked(LOCK_SECONDS, 35) +
    '[ -e "$d/restored" ] && exit 33; '
    'if [ -d "$d" ]; then echo 1 > "$d/confirmed" || exit 36; fi; '
    'systemctl disable --now "netops-guard-$id.timer" >/dev/null 2>&1; '
    + REMOVE_UNITS + ' || exit 31; systemctl daemon-reload || exit 32; ' + _remove_state("confirmed"))
# systemd keeps listing a failed timer without its unit file (its service could not be started, or the file was removed
# while the timer ran) until its failed state is reset (measured on systemd 252)
FORGET = 'systemctl reset-failed "netops-guard-$id.timer" >/dev/null 2>&1; '
# the end of a return: under the lock (the guard holds it until its units are gone), after "restored" only, remove
# the units (and the loaded timer) a guard interrupted by a restart or a stop left, then the saved state
def _cleanup_script(condition):
    return ('id=$1; u=/etc/systemd/system/netops-guard-$id; d=/var/lib/netops-admin/$id; ' + _locked(LOCK_SECONDS, 35) +
            condition +
            'systemctl disable --now "netops-guard-$id.timer" >/dev/null 2>&1; ' + REMOVE_UNITS + ' || exit 31; '
            'systemctl daemon-reload || exit 32; ' + FORGET + _remove_state("restored"))


CLEANUP = _cleanup_script('test -e "$d/restored" || exit 3; ')
# the rest of a guard no open change owns: only after a successful return, or an empty directory. Exit status 38: the
# return failed or its status is empty, so the saved state can be the only copy of what it did not return; 39: neither
# a marker nor a unit is left, but the line of a removed SSH key is (a guard at work has its units or holds the lock)
LEFTOVER = _cleanup_script(
    'rmdir -- "$d" 2>/dev/null || { if [ ! -e "$d/restored" ]; then '
    '[ -e "$d/confirmed" ] || [ -e "$u.timer" ] || [ -e "$u.service" ] || [ ! -s "$d/key" ] || exit 39; exit 3; fi; '
    '[ "$(cat -- "$d/restored")" = 0 ] || exit 38; }; ')
# a timer still listed after a confirmation or a return: under the lock, only when the state directory is gone or holds
# "restored" (else exit 3) and the service does not run (else exit 37), remove the units of this guard
DROP_UNITS = ('id=$1; u=/etc/systemd/system/netops-guard-$id; d=/var/lib/netops-admin/$id; ' + _locked(LOCK_SECONDS, 35)
              + '[ ! -e "$d" ] || [ -e "$d/restored" ] || exit 3; ' + _running("netops-guard-$id.service") +
              'systemctl disable --now "netops-guard-$id.timer" >/dev/null 2>&1; '
              + REMOVE_UNITS + ' || exit 31; systemctl daemon-reload || exit 32; ' + FORGET + 'exit 0')
# run the guard now: its service, or the restore script itself (it takes the lock and reads the markers again) when an
# interrupted step removed the units or systemd does not start the service. Exit status 37: the service is still
# running; 38: nothing returned the state, the output says why (no restore script, or its exit status)
FIRE = ('id=$1; s=netops-guard-$id.service; d=/var/lib/netops-admin/$id; '
        'if [ -e "/etc/systemd/system/$s" ]; then systemctl start "$s" && exit 0; '
        '[ ! -e "$d/restored" ] && [ ! -e "$d/confirmed" ] || exit 0; ' + _running("$s") + 'fi; '
        '[ -e "$d/restore" ] || { echo missing; exit 38; }; /bin/sh "$d/restore" >/dev/null 2>&1; r=$?; '
        '[ -e "$d/restored" ] || { echo "$r"; exit 38; }')
# a drop-in directory Admin may have to create; it is removed with the last own file when it is empty
REMOVABLE_DIRECTORIES = ntp_io.REMOVABLE_DIRECTORIES
# the drop-in directory of a networkd .network file that Admin extends (measured live, Debian 13.7: the undo left it
# empty)
NETWORKD_DROP_IN_DIRECTORY = re.compile(r"/etc/systemd/network/[^/]+\.network\.d")


def login_probe(guard_id):
    """One login of the write account: its name, a command run through sudo and the right to run the confirmation of
    this guard (sudo -l with a command runs nothing; its listing is dropped). Every part must succeed."""
    allowed = "sudo -n -l " + _sudo(CONFIRM, "netops-confirm", guard_id).removeprefix("sudo -n ")
    return " && ".join((LOGIN, SUDO_PROBE, allowed + " >/dev/null"))


def removable_directory(directory):
    """A directory removed (rmdir, only when empty) with the last own file in it."""
    return directory in REMOVABLE_DIRECTORIES or NETWORKD_DROP_IN_DIRECTORY.fullmatch(directory) is not None


# the reload of a return by family; the operation modules (ntp_io, syslog_io) name their own
RELOAD = {"netplan": "/usr/sbin/netplan generate && /usr/sbin/netplan apply",
          "timesyncd": ntp_io.RELOAD,
          "rsyslog": syslog_io.RELOAD}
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
        try:
            return self.access.linux_command(command, check=self.check)
        except AccessError as exc:
            raise SessionLost(str(exc)) from None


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
        # never an empty status: it is written beside the marker first; 27: it could not be saved (a full disk)
        '  { echo "$rc" > "$d/restored.new" && mv -fT -- "$d/restored.new" "$d/restored"; } 2>/dev/null || '
        '{ rm -f -- "$d/restored.new"; rc=27; }',
        'fi',
        'systemctl disable --now %s%s.timer >/dev/null 2>&1' % (GUARD_PREFIX, guard_id),
        REMOVE_UNITS,
        'systemctl daemon-reload',
        'exit "$rc"',
    ])
    return ("\n".join(lines) + "\n").encode("ascii")


def service_unit(guard_id) -> bytes:
    _check_id(guard_id)
    # the guard waits for the lock, restores and reloads (bounded by RELOAD_SECONDS) inside TimeoutStartSec
    return ("[Unit]\nDescription=NetOps Admin safeguard %s\nAfter=%s\n\n[Service]\nType=oneshot\n"
            "ExecStart=/bin/sh %s/%s/restore\nTimeoutStartSec=%d\n"
            % (guard_id, START_AFTER, STATE_DIR, guard_id, GUARD_LOCK_SECONDS + RELOAD_SECONDS + 60)).encode("ascii")


def timer_unit(guard_id, seconds) -> bytes:
    """The deadline after a restart; STAGE writes the drop-in with the deadline of this boot."""
    _check_id(guard_id)
    return ("[Unit]\nDescription=NetOps Admin safeguard %s\n\n[Timer]\nOnStartupSec=%d\nAccuracySec=1s\n"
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
# the open phase of an outcome that was journaled by a recovery that stopped before the record was closed: the recovery
# is repeated and proves it again
REOPENED = {"confirmed": "confirming", "reverted": "restored", "refused": "armed",
            "unknown": "awaiting_expiry"}


class Executor:
    """One guarded change: stage the guard, prove it by reading, write and reload in one exec under the guard lock,
    verify with the check account and confirm, or return through the guard. journal(tx) records each phase before the
    device step it describes; check(expect, sha256) is the independent read of the check account (object state and
    own drop-in sha256): True, False, or None when it cannot be read."""

    def __init__(self, writer, checker, *, journal, check, sleep, monotonic, confirm_margin_seconds, participant=None):
        self.participant = participant
        self.writer, self.checker = writer, checker
        self.journal, self.check, self.sleep, self.monotonic = journal, check, sleep, monotonic
        self.margin = confirm_margin_seconds
        self._logins = None  # the names of the write and the check account, read before the guard is staged
        self.stuck = None  # why the host needs a manual step: the output of FIRE, or the marker that proves nothing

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
        restored the unchanged drop-in, its saved state is removed. The change is refused only when fresh reads show
        nothing of the guard; otherwise (a full disk of the host) its phase stays one before the write, and a recovery
        finishes the cancellation."""
        if tx.phase not in UNWRITTEN:
            # the write step refused before its first file action
            self._set(tx, "armed", reason)
        self.writer.run(_sudo(CONFIRM, "netops-confirm", tx.guard_id))
        try:
            cancelled = self.clean_failed(tx, keep=False)
        except Rejected:
            cancelled = False
        if cancelled:
            self._set(tx, "refused", reason)

    # -- the change -------------------------------------------------------------------------------------------------

    def _read_logins(self, tx):
        """The names both accounts log in with, before anything is written to the device."""
        names = []
        try:
            for shell in (self.writer, self.checker):
                rc, out, _err = shell.run(LOGIN)
                names.append(out.strip() if rc == 0 else "")
        except SessionLost:
            names.append("")
        if not all(names):
            self._set(tx, "refused", "linux_read_unavailable")
            raise Rejected(["the login names of the write and the check account cannot be read"],
                           reason_codes=["linux_read_unavailable"])
        self._logins = tuple(names)

    def apply(self, tx, change):
        self._read_logins(tx)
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
        if not self._verify_ready(tx, change) or not self._verify_logins(tx, change):
            return tx
        return self.confirm(tx, change)

    def _verify_ready(self, tx, change):
        """Whether the confirmation may go on: the participant's own check of the change, if it has one. Otherwise the
        change was returned (a key that cannot be used is no lost access, so the guard runs at once)."""
        command = self.participant.ready_command(tx.guard_id) if self.participant else None
        if not command:
            return True
        try:
            rc, out, _err = self.writer.run("sudo -n " + command)
        except SessionLost:
            self.await_expiry(tx, change, "linux_session_lost")
            return False
        if rc != 0 or out.removesuffix("\n") != "ready":
            self.revert(tx, change, "linux_account_not_ready")
            return False
        return True

    def _login_fault(self, tx):
        """The reason the new logins refuse the confirmation, None when both accounts still work."""
        writer, checker = self._logins
        try:
            rc, out, _err = self.writer.run(login_probe(tx.guard_id))
            if out.strip() != writer:
                return "linux_login_failed"
            if rc != 0:
                return "linux_sudo_lost"
            rc, out, _err = self.checker.run(LOGIN)
        except SessionLost:
            return "linux_login_failed"
        return None if rc == 0 and out.strip() == checker else "linux_login_failed"

    def _verify_logins(self, tx, change):
        """Whether the confirmation may go on: a new login of each account answers with the name read before the
        change, and the write account may still confirm. Otherwise the guard returned the change by itself."""
        reason = self._login_fault(tx)
        if reason is not None:
            self.await_expiry(tx, change, reason)
            return False
        self._set(tx, "login_verified")
        return True

    def _check_effect(self, tx, expect, sha, *, confirming=False):
        if not tx.restore_reload:
            return self.check(expect, sha)
        # Reconfigure can queue kernel changes before the first readback.
        now = self.monotonic()
        limit = min(now + 10, tx.deadline - self.margin) if confirming else now + 10
        while not (read := self.check(expect, sha)):
            remaining = limit - self.monotonic()
            if remaining <= 0:
                return read
            self.sleep(min(2, remaining))
        return True

    def confirm(self, tx, change):
        # the last check before the confirmation starts: the logins took time as well
        if tx.deadline - self.monotonic() < self.margin:
            return self.await_expiry(tx, change, "linux_confirm_late")
        self._set(tx, "confirming")
        try:
            rc, _out, _err = self.writer.run(_sudo(CONFIRM, "netops-confirm", tx.guard_id))
            if rc == 33:
                # the guard ran first: it holds no lock any more and its status is written
                return self.settle(tx, change, "linux_guard_fired")
            if rc == 35:
                # the guard holds the lock (it is returning the drop-in): wait for its status
                self._set(tx, "confirming", "linux_guard_fired")
                self._await(tx)
                return self.settle(tx, change, "linux_guard_fired")
            rows, files = self._rows(self.checker, tx.guard_id), self._guard_files(tx.guard_id)
            if self._unfinished(files, rows):
                return self._leave_open(self._set(tx, "confirming", "linux_confirm_unverified"))
            # 34: only the removal of the saved state stopped, after the marker; the reads show that nothing is left
            if rc not in (0, 34) or files:
                return self._set(tx, "unknown", "linux_confirm_unverified")
            read = self.check(change.expect, tx.after_sha256)
            if read is None:
                return self._unread(tx)
            if not read:
                return self._set(tx, "unknown", "linux_confirm_unverified")
        except SessionLost:
            return self._confirm_lost(tx, change)
        return self._set(tx, "confirmed")

    def _confirm_lost(self, tx, change):
        """The session was lost during the confirmation or the reads after it: read with new logins what the host
        shows until the guard is over. A proven return (restored_proven) is only finished, never confirmed. A change
        still undecided at the limit keeps its open phase (confirming or restored); admin recover decides it."""
        if not tx.restored_proven:
            self._set(tx, "confirming", "linux_session_lost")
        limit = self._limit(tx)
        while self.monotonic() < limit:
            try:
                if self.settle(tx, change, tx.reason, allow_confirmed=not tx.restored_proven, decide=False):
                    return tx
            except (SessionLost, Rejected):
                pass
            self.sleep(POLL_SECONDS)
        tx.reason = "linux_session_lost"
        return tx

    def revert(self, tx, change, reason):
        """Run the guard now and prove the return with the check account."""
        self._set(tx, "reverting", reason)
        try:
            self._fire(tx)
        except SessionLost:
            return self.await_expiry(tx, change, reason)
        return self.settle(tx, change, reason)

    def _fire(self, tx):
        rc, out, _err = self.writer.run(_sudo(FIRE, "netops-fire", tx.guard_id))
        if rc == 38:
            self.stuck = out.strip() if re.fullmatch(r"missing|[0-9]+", out.strip()) else "unknown"

    def clean_failed(self, tx, *, keep):
        """Remove the guard of a failed return or of a cancelled change with the write account alone (the check account
        may have no access); whether fresh reads show neither its timer nor its saved state. With keep the saved state stays: it holds the
        only copy of the original content."""
        files = {} if keep else self._guard_files(tx.guard_id)
        if files:
            # CLEANUP needs "restored"; a saved state without it is removed like the one of a cancelled change
            step = (CLEANUP, "netops-cleanup") if "restored" in files else (CONFIRM, "netops-confirm")
            self.writer.run(_sudo(*step, tx.guard_id))
        elif self._rows(self.writer, tx.guard_id):
            self.writer.run(_sudo(DROP_UNITS, "netops-drop-units", tx.guard_id))
        return not self._rows(self.writer, tx.guard_id) and (keep or not self._guard_files(tx.guard_id))

    def saved(self, tx):
        """Whether the host still has the saved state of the guard."""
        return bool(self._guard_files(tx.guard_id))

    def _cleanup(self, tx):
        """End a return: CLEANUP under the lock (units a guard interrupted after "restored" left, then the saved
        state); proven by fresh reads: no timer of the guard and no saved state (also after 34, a removal that stopped
        at the empty directory)."""
        rc, _out, _err = self.writer.run(_sudo(CLEANUP, "netops-cleanup", tx.guard_id))
        return rc in (0, 34) and not self._rows(self.checker, tx.guard_id) and not self._guard_files(tx.guard_id)

    def _limit(self, tx):
        """The end of the polling: the deadline of the guard and the grace time."""
        return self.monotonic() + max(tx.deadline - self.monotonic(), 0) + GRACE_SECONDS

    @staticmethod
    def _unfinished(files, rows):
        """Whether the host still shows the guard at work: a unit of it, or its saved state without "restored"."""
        return bool(rows) or bool(files) and "restored" not in files

    @staticmethod
    def _failed(files):
        """Whether the guard ran and its status proves that the return failed."""
        restored = files.get("restored") or ""
        return re.fullmatch(r"[0-9]+", restored) is not None and int(restored) != 0

    def return_failed(self, tx):
        """A failed return that is already decided: journaled, or read with the write account from the status."""
        return tx.phase == "revert-failed" or self._failed(self._guard_files(tx.guard_id))

    def _leave_open(self, tx):
        """The guard is not over, so nothing is decided: the journal keeps the open phase and its reason, and the
        record asks for admin recover."""
        tx.reason = "linux_recovery_required"
        return tx

    def _unread(self, tx, *, decide=True):
        """The check account cannot read the state that decides the outcome: nothing is decided and nothing more is
        removed. With decide=False the caller reads again."""
        self.stuck = "unread"
        return self._leave_open(tx) if decide else None

    def _await(self, tx):
        """Poll the guard state until it ran, up to the deadline and the grace time; a lost session (a change that
        cut the management path) and a refused read (a change that took sudo away) are polled again, as the guard's
        return restores them."""
        limit = self._limit(tx)
        while self.monotonic() < limit:
            try:
                if "restored" in self._guard_files(tx.guard_id):
                    return
            except (SessionLost, Rejected):
                pass
            self.sleep(POLL_SECONDS)

    def await_expiry(self, tx, change, reason):
        self._set(tx, "awaiting_expiry", reason)
        self._await(tx)
        return self.settle(tx, change, reason)

    def _finish_confirmation(self, tx, *, wait):
        """Finish a confirmation whose marker the host shows, and read what is left of the guard (saved state and
        timers): the exit status alone proves no cleanup. With wait an unfinished cleanup is read again for the grace
        time; the confirmation is sent again only after its marker was read again."""
        limit = self.monotonic() + GRACE_SECONDS
        files = {"confirmed": "1"}
        while True:
            if "confirmed" in files:
                self.writer.run(_sudo(CONFIRM, "netops-confirm", tx.guard_id))
            files, rows = self._guard_files(tx.guard_id), self._rows(self.checker, tx.guard_id)
            if not (files or rows) or not wait or self.monotonic() >= limit:
                return files, rows
            self.sleep(POLL_SECONDS)
            files = self._guard_files(tx.guard_id)

    def settle(self, tx, change, reason, *, allow_confirmed=False, decide=True):
        """The outcome from fresh reads: the guard ran (restored 0), its units are gone and the check account reads
        the state before the change (object and drop-in sha256): reverted; that proof is journaled (restored_proven)
        before the cleanup removes the marker, so a recovery after the cleanup needs only the absence of the units and
        the saved state and the state before the change. A confirmation that wrote its marker (and
        maybe did not finish) or finished (no units, no saved state) with the state after the change is confirmed only
        after "confirming" (its recovery, or a session lost during it); an unfinished one is finished first.
        A failed return is reported from its status alone: the check account may have no access any more.
        A guard still at work leaves the phase open for admin recover; its return may only be slow.
        So does a guard that could not return the state (stuck), before any read of the check account, and a state the
        check account cannot read: only a read that shows another state ends as unknown.
        A proven return whose cleanup fails stays open as "restored": a recovery repeats the cleanup. It is never
        confirmed: a confirmation marker beside it stays on the host and leaves the change open.
        With decide=False missing proof returns None and leaves the phase open, so the caller reads again."""
        files = self._guard_files(tx.guard_id)
        restored = files.get("restored")
        if self._failed(files):
            return self._set(tx, "revert-failed", "linux_revert_failed")
        if restored is not None and restored != "0":
            # an empty status (a full disk) proves neither a return nor its failure: nothing is removed
            self.stuck = "empty"
            return self._leave_open(tx) if decide else None
        if restored is not None or self.stuck == "unread":
            # the guard ended after all: nothing about its start is left to report; the state is read again below
            self.stuck = None
        if self.stuck and files and restored is None and "confirmed" not in files:
            # nothing on the host returns the change, and the change may have cut the check account
            return self._leave_open(tx)
        read = self._check_effect(tx, change.restore, tx.before_sha256) if restored == "0" else False
        if read is None:
            return self._unread(tx, decide=decide)
        if read:
            # the proof of the return is journaled before the cleanup removes the "restored" marker with the saved
            # state: a session lost during the reads after the cleanup still finds it (recovery)
            if tx.phase != "restored" or not tx.restored_proven:
                tx.restored_proven = True
                self._set(tx, "restored", reason)
            if self._cleanup(tx):
                return self._set(tx, "reverted", reason)
            return self._leave_open(tx) if decide else None
        if tx.restored_proven and restored is None and "confirmed" in files:
            # the host contradicts the journal: neither outcome is reported and the marker stays
            self.stuck = "confirmed"
            return self._leave_open(tx) if decide else None
        rows = self._rows(self.checker, tx.guard_id)
        if restored is None and not files and not rows and tx.restored_proven:
            read = self._check_effect(tx, change.restore, tx.before_sha256)
            if read is None:
                return self._unread(tx, decide=decide)
            if read:
                # the guard's return was proven and journaled, then the cleanup removed its marker and units
                return self._set(tx, "reverted", reason)
        if allow_confirmed and restored is None and (not files or "confirmed" in files):
            if files:
                files, rows = self._finish_confirmation(tx, wait=decide)
            read = not files and not rows and self.check(change.expect, tx.after_sha256)
            if read is None:
                if tx.phase != "confirming":
                    # the marker proved the confirmation and is gone now: the journal keeps that proof
                    self._set(tx, "confirming", tx.reason)
                return self._unread(tx, decide=decide)
            if read:
                return self._set(tx, "confirmed")
        if not decide:
            return None
        if self._unfinished(files, rows):
            return self._leave_open(tx)
        return self._set(tx, "unknown", "linux_recovery_unverified")

    def recover(self, tx, change):
        """Decide an interrupted change from fresh reads (3.4). A confirmation marker finishes the confirmation; a
        guard that has not run is run now (its service, or its restore script when its units are gone or do not
        start): Admin cannot vouch for a confirmation it did not start (after login_verified as after reloaded). The
        start of a guard that already runs waits for its end, at most the time limit of one command. A timer still
        listed without the saved state is removed first, then the state of the host decides. An outcome that was
        journaled before the recovery stopped is proven again (confirmed: no guard and the state after the change) or
        kept (revert-failed: its status may be cleaned up)."""
        if tx.phase == "revert-failed":
            return tx
        tx.phase = REOPENED.get(tx.phase, tx.phase)
        if tx.phase in UNWRITTEN:
            # first of all: the saved state of an interrupted staging can be too incomplete to read; a guard that ran
            # keeps its status (exit status 33)
            self.writer.run(_sudo(CONFIRM, "netops-confirm", tx.guard_id))
        files = self._guard_files(tx.guard_id)
        if not files and self._rows(self.checker, tx.guard_id):
            self.writer.run(_sudo(DROP_UNITS, "netops-drop-units", tx.guard_id))
        if tx.phase in UNWRITTEN:
            read = (not files and not self._rows(self.checker, tx.guard_id)
                    and self.check(change.restore, tx.before_sha256))
            if read is None:
                return self._unread(tx)
            if read:
                return self._set(tx, "refused", "linux_interrupted_before_write")
            return self.settle(tx, change, "linux_interrupted_before_write")
        if "confirmed" in files and "restored" not in files:
            return self.settle(tx, change, tx.reason or "interrupted", allow_confirmed=not tx.restored_proven)
        if files and "restored" not in files:
            self._fire(tx)
        return self.settle(tx, change, tx.reason or "interrupted",
                           allow_confirmed=tx.phase == "confirming" and not tx.restored_proven)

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
