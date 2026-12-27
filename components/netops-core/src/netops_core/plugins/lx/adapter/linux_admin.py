"""Linux Admin: preview, guarded apply, undo, recovery, enrollment and doctor of the netplan family (3.1-3.6).

The common journal, budgets, locks, previews and notifications are the Admin's (its host services); the device reads
live in reads, ntp_io and syslog_io, the safeguard in transaction, the planning and the protections in the plan layer.
"""

from __future__ import annotations

import base64
import hashlib
import json
import re
import secrets
import time
from contextlib import contextmanager
from dataclasses import replace

from netops_core import __version__
from netops_core.admin_gate import CHANGE, UNDO
from netops_core.api import AccessError, Refused, Rejected
from netops_core.domain import Role
from netops_core.host import current_host, role_callback

from . import linux_network_io, ntp_io, reads as protocol, syslog_io, transaction
from ..identity import system
from ..plan import (common as netplan, linux_accounts, linux_firewall, linux_network, linux_networkmanager as nm,
                    netplan as netplan_family, ntp, support, syslog)

KIND = "linux-guarded"
PROTOCOL = "netops-linux-enrollment/1"
PLAN_FORMAT = "netops-admin-linux-plan/1"
CHECK_SHA256 = "sudo -n /usr/bin/sha256sum " + netplan.NETPLAN_FILE
# the sudo entry of the check account for netplan (the netplan drop-in is 0600 root) and how sudo -l lists it
CHECK_SUDOERS = "ALL=(root) NOPASSWD: /usr/bin/sha256sum " + netplan.NETPLAN_FILE
CHECK_SUDO_ENTRY = "(root) NOPASSWD: /usr/bin/sha256sum " + netplan.NETPLAN_FILE
CHECK_NFT_LIST = linux_firewall.LIST.removeprefix("sudo -n ")
CHECK_NFT_ENTRY = "(root) NOPASSWD: " + CHECK_NFT_LIST
# on Fedora /usr/sbin is a link to bin: sudo accepts the one command under both names
CHECK_NFT_BIN_ENTRY = CHECK_NFT_ENTRY.replace("/usr/sbin/nft", "/usr/bin/nft")
CHECK_NM_ENTRY = "(root) NOPASSWD: " + nm.CHECK_SUDO
CHECK_SUDO_LIST = "LC_ALL=C sudo -n -l"
# groups that grant root or the means to it; the check account belongs to none of them
PRIVILEGED_GROUPS = frozenset(("root", "sudo", "admin", "wheel", "docker", "lxd", "incus-admin", "libvirt", "disk",
                               "shadow"))
FINAL = {"confirmed": "confirmed", "reverted": "reverted", "refused": "rejected", "revert-failed": "revert-failed",
         "unknown": "unknown"}
# the reason of a change that is not decided yet (the record stays open)
UNDECIDED = ("the outcome of the Linux change is not decided yet: the safeguard on the host may still be returning the "
             "state before the change; wait a minute and run admin recover for this device")
# a change or a recovery that Admin itself could not record (the record stays open)
UNSAVED = ("Admin could not save its journal or its local audit, so it stopped; make the state and audit directories of "
           "Admin writable, free some space if their disk is full, and run admin recover")
# a change that was refused before the write and whose guard is still on the host (the record stays open)
UNCANCELLED = ("nothing was written, but the safeguard on the host is not removed yet; free some space if the disk of the "
               "host is full, wait a minute and run admin recover for this device")
# a proven return whose guard is still on the host (the record stays open)
RETURNED = ("the state before the change is back, but the rest of the safeguard could not be removed from the host; free "
            "some space if its disk is full and run admin recover for this device")
# the guard returned the state neither as a service nor as a script; a text of a record has at most 200 characters
STUCK = ("the safeguard does not start and its script ended with status %s; remove the cause and run as root: /bin/sh "
         "%s/restore; then run admin recover")
SCRIPT_MISSING = ("the safeguard does not start and its script is missing; return the earlier state by hand, write 0 to "
                  "%s/restored as root, then run admin recover")
# a return that the journal proves while the host shows the marker of a confirmation
CONTRADICTED = ("the return is proven, but the host shows a confirmation; return the earlier state by hand, write 0 to "
                "%s/restored as root, then run admin recover")
# a guard that ran and could not save its status (a full disk)
STATUS_EMPTY = ("the safeguard left an empty status (a full disk); return the earlier state by hand, write 0 to "
                "%s/restored as root, then run admin recover")
# the check account cannot read the state that decides the outcome (the record and the proof on the host stay)
UNREAD = ("the check account cannot read the state that proves the outcome; repair its access on the host, or the "
          "service it asks, then run admin recover")
# what the person does when the guard cannot go on (Executor.stuck); every other value is the status of its script
MANUAL = {"missing": SCRIPT_MISSING, "confirmed": CONTRADICTED, "empty": STATUS_EMPTY, "unread": UNREAD}
# a failed return whose guard is still on the host (the record stays open)
UNCLEANED = ("the return of the safeguard failed and its rest could not be removed from the host; run admin recover for "
             "this device")
# a failed return whose original content only the host has
KEPT = ("the return of the safeguard failed; the backup with the original content stays on the host; after the manual "
        "repair remove it as root: rm -rf %s")
# an enrollment that finds the saved state of a return that failed or has no status
UNPROVEN = ("an earlier safeguard did not prove its return, so its saved state stays on the host; put back what is missing "
            "there (the line of a removed SSH key is in the file key), then remove it as root: rm -rf %s")
# an enrollment that finds the saved line of a removed SSH key without the end of that change
UNFINISHED = ("the removal of an SSH key was not finished, and its saved state on the host can hold the only copy of the "
              "key: %s; run admin recover in the NetOps instance that started the change; only when that instance no "
              "longer exists, follow Open changes and recovery in docs/admin-linux.md")
# a failed return whose original content is neither in the record nor on the host any more
GONE = ("the return of the safeguard failed and its backup with the original content is no longer on the host; repair the "
        "host by hand, then run admin unblock")


def _host():
    return current_host(Role.ADMIN)


def _execute():
    return _host().execute


def _session_pair(access):
    """The write and the check session over the Admin's device access; its errors arrive as api errors."""
    access = _execute().as_api(access)
    return transaction.Session(access), transaction.Session(access, check=True)


@contextmanager
def sessions(runtime, device):
    """The write and check sessions; a transport failure of a read is a refusal with its own reason code (a timeout
    is not an unavailable host)."""
    try:
        yield _session_pair(role_callback(runtime.access_factory)(device))
    except (AccessError, transaction.SessionLost) as exc:
        code = "linux_read_timeout" if "timed out" in str(exc) or "timeout" in str(exc) else "linux_read_unavailable"
        raise Rejected(["the Linux host cannot be read: %s" % exc], reason_codes=[code]) from None


# --- check account reads -----------------------------------------------------------------------------------------

# The absence of a file is proven only when the account can search the nearest existing directory above it: test -e
# is false for a file under a directory the account cannot search (for example /etc/netplan 0700), which is no proof.
PROVEN_ABSENT = ('p=$1; while :; do p=${p%/*}; [ -n "$p" ] || p=/; if [ -e "$p" ]; then '
                 '[ -d "$p" ] && [ -x "$p" ] && echo absent && exit 0; exit 4; fi; [ "$p" != / ] || exit 4; done')


def check_file_command(path):
    """The check account's read of an own drop-in. A readable file is hashed; the absence comes from exit statuses
    (test -e and a searchable directory above it), not from a message. A file the account cannot reach is read
    through the one sudo entry of its family (the netplan drop-in, the NetworkManager keyfiles), where the absence is
    sha256sum's C-locale message; without such an entry it is an unproven read."""
    if path.startswith(nm.PREFIX):
        nm._name(path)
        # The unprivileged account may be unable to traverse system-connections.
        return "LC_ALL=C sudo -n /usr/bin/sha256sum " + path
    absent = protocol._sh(PROVEN_ABSENT, "netops-check", path)
    if path == netplan.NETPLAN_FILE:
        return "if test -e {p}; then {sudo}; elif {absent}; then :; else LC_ALL=C {sudo}; fi".format(
            p=path, sudo=CHECK_SHA256, absent=absent)
    return "if test -e {p}; then sha256sum -- {p}; else {absent}; fi".format(p=path, absent=absent)


def _sudo_messages(err):
    """The stderr lines of a command run through sudo without sudo's own host name warning (a host whose name does
    not resolve); GNU sha256sum names itself as invoked (/usr/bin/sha256sum through the sudo entry)."""
    return [line for line in err.splitlines() if line.strip() and not line.startswith("sudo: unable to resolve host ")]


def check_file(checker, path):
    """sha256 of an own drop-in read by the check account; None when the file does not exist."""
    rc, out, err = checker.run(check_file_command(path))
    if rc == 0 and out.strip() == "absent":
        return None
    if (path.startswith(nm.PREFIX) or path == netplan.NETPLAN_FILE) and rc == 1 and not out.strip() and (
            _sudo_messages(err) in ([f"{program}: {path}: No such file or directory"]
                                    for program in ("/usr/bin/sha256sum", "sha256sum"))):
        return None
    found = protocol.SHA256_LINE.fullmatch(out.strip()) if rc == 0 else None
    if found is None:
        raise Rejected(["the check account cannot read the NetOps drop-in"], reason_codes=["linux_check_read_failed"])
    return found.group(1)


def check_reads(checker, expect):
    kind = expect["kind"]
    reads = {}
    if kind == "address":
        reads["addresses"] = protocol._json(checker, protocol.ADDRESSES, "addresses")
    elif kind == "vlan":
        reads["links"] = protocol._json(checker, protocol.LINKS, "links")
    elif kind == "route":
        reads["routes"] = protocol._json(checker, protocol.ROUTES, "routes")
        if not expect["present"] and reads["routes"] == []:
            reads["all_routes"] = protocol._json(checker, protocol.ALL_ROUTES, "all IPv4 routes")
    elif kind == "ntp":
        return ntp_io.check_reads(checker, expect)
    else:
        return syslog_io.check_reads(checker, expect)
    return reads


# refusals of a readback that did read the host: it holds something else than expected
OTHER_STATE = frozenset(("linux_nft_foreign", "linux_family_unsupported"))


def checker_for(checker, path, *, native=False):
    def check(expect, sha):
        """Whether the check account reads the expected state; None when it cannot read it, which proves nothing."""
        try:
            if expect["kind"] == linux_accounts.FAMILY:
                return linux_accounts.check(checker, expect, sha)
            if expect["kind"] == linux_firewall.FAMILY:
                return check_file(checker, path) == sha and linux_firewall.live(checker) == expect["rules"]
            if check_file(checker, path) != sha or any(
                    check_file(checker, extra) != digest for extra, digest in expect.get("files", {}).items()):
                return False
            if expect["kind"] == nm.FAMILY:
                return nm.observed(checker, expect)
            reads = check_reads(checker, expect)
            if native and not linux_network_io.valid_readback(checker, expect, reads):
                return False
            return netplan.observed(expect, reads)
        except Rejected as exc:
            return False if OTHER_STATE.intersection(exc.reason_codes) else None
    return check


# --- enrollment ----------------------------------------------------------------------------------------------------

def _binding(device, host, writer_login, checker_login) -> str:
    document = {"device": device.name, "address": device.address, "port": device.port,
                "host_key_fingerprint": device.host_key_fingerprint, "credential": device.credential,
                "check_credential": device.check_credential, "os": [host.system.name, host.system.major, host.manager],
                "accounts": [writer_login, checker_login], "protocol": PROTOCOL}
    return hashlib.sha256(json.dumps(document, sort_keys=True).encode("utf-8")).hexdigest()


def _login(shell):
    rc, out, _err = shell.run("id -un; id -u")
    lines = out.split()
    if rc != 0 or len(lines) != 2:
        raise Rejected(["the account identity cannot be read"], reason_codes=["linux_read_failed"])
    return lines[0], lines[1]


def sudo_entries(text):
    """The command entries of sudo -l (each starts with its run-as list), without the Defaults lines."""
    return [line.strip() for line in text.splitlines() if re.match(r"\s+\(", line)]


# what Admin writes and what decides a return, for every family: the check account may write none of it (also not
# through an ACL or a group that is not in PRIVILEGED_GROUPS); find -writable asks the kernel (access(2)), which
# applies ACLs. The trees are searched with every file and directory below them; the single paths also name files in
# a directory the account may search but not list (the own drop-ins), the parents Admin creates files in and the
# account files. A home's authorized_keys belongs to its user; the check account's own home is not Admin's.
MANAGED_TREES = ("/etc/netplan", "/etc/rsyslog.d", "/etc/systemd/timesyncd.conf.d", "/etc/systemd/network",
                 "/etc/network", nm.DIRECTORY, linux_firewall.FILE.rsplit("/", 1)[0], "/etc/chrony", "/etc/chrony.d",
                 "/etc/netops-admin", "/etc/sudoers.d", transaction.STATE_DIR)
MANAGED_PATHS = ("/etc", "/etc/systemd", "/etc/systemd/system", "/etc/systemd/system/netops-guard-*",
                 *netplan.OWN_FILES.values(), linux_firewall.FILE, "/etc/nftables.conf", "/etc/rsyslog.conf",
                 "/etc/systemd/timesyncd.conf", "/etc/chrony.conf", "/etc/chrony.d/90-netops.conf", "/etc/sysconfig",
                 "/etc/sysconfig/rsyslog", "/etc/sysconfig/nftables.conf", "/etc/passwd", "/etc/shadow", "/etc/group", "/etc/gshadow",
                 "/etc/sudoers", linux_accounts.HELPER, linux_accounts.VERIFIER,
                 linux_accounts.HELPER.rsplit("/", 1)[0], "/var/lib", "/home", "/home/*/.ssh", "/home/*/.ssh/authorized_keys")
# A link to /dev/null masks a file or a unit (systemd): -writable follows it to the device, which everyone may write,
# but the write changes nothing. Who may replace the link may write its directory, and that is reported.
NOT_MASKED = "! \\( -type l -lname /dev/null \\)"
CHECK_WRITABLE = ("find {0} {2} -writable -print 2>/dev/null; "
                  "find {1} -maxdepth 0 {2} -writable -print 2>/dev/null; exit 0".format(
                      " ".join(MANAGED_TREES), " ".join(MANAGED_PATHS), NOT_MASKED))


def _writable(checker, login=None):
    """The managed paths the check account may write (its own home excluded)."""
    rc, out, _err = checker.run(CHECK_WRITABLE)
    if rc != 0:
        raise Rejected(["the write permissions of the check account cannot be read"],
                       reason_codes=["linux_read_failed"])
    own = "/home/%s/" % login if login else None
    return [line for line in out.splitlines()
            if line.startswith("/") and not (own and (line + "/").startswith(own))]


def no_sudo_rights(writer, login):
    """Root's list of the check account's sudo rights proves that it has none: an account without a sudo entry
    cannot list them itself without a password (sudo 1.9 prints "a password is required" for sudo -n -l, as it does
    for an entry that needs a password)."""
    if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_.-]{0,31}", login):
        return False
    rc, out, _err = writer.run("LC_ALL=C sudo -n -l -U " + login)
    return rc == 0 and re.fullmatch(r"User %s is not allowed to run sudo on [^\s/]+\.\n?" % re.escape(login),
                                    out) is not None


def required_entry(host):
    """The one sudo entry the check account must have on the host (the network drop-in it reads through sudo), None
    when the host needs none. Ubuntu always keeps it, also without a supported network."""
    network = support.any_supported(host.system, host.manager, support.NETWORK)
    if host.system.name == system.UBUNTU or (host.manager == system.NETPLAN and network):
        return CHECK_SUDO_ENTRY
    return CHECK_NM_ENTRY if host.manager == system.NETWORKMANAGER and network else None


def allowed_entries(host):
    """Every sudo entry the check account may have on the host: whole lines of sudo -l, no general command."""
    # an older guide gave the netplan entry to every host that needs none
    found = {required_entry(host) or CHECK_SUDO_ENTRY}
    if support.any_supported(host.system, system.NETWORKMANAGER, support.NETWORK):
        # the entry of the enrolled host stays valid when another network manager runs now: the enrollment then
        # refuses the host with its own reason
        found.add(CHECK_NM_ENTRY)
    if host.system.name == system.UBUNTU:
        found.add(linux_accounts.OLD_CHECK_ENTRY)
    if support.any_supported(host.system, host.manager, (linux_accounts.USER, linux_accounts.KEY)):
        found.add(linux_accounts.CHECK_ENTRY)
    if support.any_supported(host.system, host.manager, (linux_firewall.TABLE,)):
        found.add(CHECK_NFT_ENTRY)
        if host.system.name == system.FEDORA:
            found.add(CHECK_NFT_BIN_ENTRY)
    return found


def check_rights(checker, host, writer, login):
    """Check the sudo read allowlist and group membership (3.6)."""
    if checker.run("sudo -n true")[0] == 0:
        raise Rejected(["the check account must not have unrestricted sudo"],
                       reason_codes=["linux_check_account_privileged"])
    rc, out, _err = checker.run(CHECK_SUDO_LIST)
    entries = set(sudo_entries(out)) if rc == 0 else set()
    required = required_entry(host)
    if entries:
        approved = entries <= allowed_entries(host) and (required is None or required in entries)
    else:
        # an account without any entry cannot list its rights (Debian 13.7, sudo 1.9.16: rc 1, "sudo: a password is
        # required"); the write account proves the absence. sudo-rs (Ubuntu 26.04) refuses that proof, but Ubuntu
        # always has a required entry
        approved = required is None and rc == 1 and no_sudo_rights(writer, login)
    if not approved:
        raise Rejected(["the check account sudo entries must match the family's approved read commands"],
                       reason_codes=["linux_check_account_privileged"])
    writable = sorted(set(_writable(checker, login)))
    if writable:
        raise Rejected(["the check account can write %s" % ", ".join(
            writable[:5] + (["and %d more" % (len(writable) - 5)] if len(writable) > 5 else []))],
                       reason_codes=["linux_check_account_privileged"])
    rc, out, _err = checker.run("id -Gn")
    groups = set(out.split())
    if rc != 0 or not groups:
        raise Rejected(["the groups of the check account cannot be read"], reason_codes=["linux_read_failed"])
    if groups & PRIVILEGED_GROUPS:
        raise Rejected(["the check account is in the privileged group %s" % ", ".join(sorted(
            groups & PRIVILEGED_GROUPS))], reason_codes=["linux_check_account_privileged"])


def read_system(writer):
    """The os-release values and the system of the host; an unknown system is refused before any other decision."""
    results = {"os_release": (0, protocol._read(writer, system.COMMANDS["os_release"], "os-release")[1])}
    release = system.os_release(results["os_release"][1])
    if release.get("ID") == "debian":
        results.update((key, writer.run(command)[:2]) for key, command in system.COMMANDS.items()
                       if key != "os_release")
    found = system.identify(results)
    if found.name is None:
        raise Rejected([found.problem], reason_codes=["linux_system_unknown"])
    if release["ID"] == "debian":
        # os-release has only the main version of Debian
        release["DEBIAN_VERSION"] = found.base or found.version
    return release, found


def read_manager(writer):
    rc, out, _err = writer.run(protocol._sudo(system.MANAGER_READ, "netops-manager"))
    try:
        return system.manager(system.manager_states(rc, out))
    except ValueError:
        raise Rejected(["the network manager of the host cannot be read"], reason_codes=["linux_read_failed"]) from None


def _main_version_supported(found) -> bool:
    """Whether Admin has an operation for the main version of the system with any network manager."""
    return any(support.any_supported(found, manager) for manager in (
        system.NETPLAN, system.NETWORKD, system.NETWORKMANAGER, system.IFUPDOWN, system.IFUPDOWN2))


def _require_family(host):
    if host.manager is None:
        raise Rejected(["the network manager of the host cannot be determined"],
                       reason_codes=["linux_family_unsupported"])
    if not support.any_supported(host.system, host.manager):
        raise Rejected(["the operating system has no Linux Admin family"],
                       reason_codes=["linux_family_unsupported"])


def identity(writer, checker, *, enrolling=False):
    """The host with its system and network manager. The write account has passwordless sudo and is not root; the
    check account is unprivileged and has only the approved read commands through sudo (3.6). An enrollment refuses an
    unsupported main version before the rights: no sudo entry is approved there."""
    release, found = read_system(writer)
    write_login, write_uid = _login(writer)
    check_login, check_uid = _login(checker)
    if "0" in (write_uid, check_uid):
        raise Rejected(["Admin never logs in as root"], reason_codes=["linux_root_login"])
    if write_login == check_login:
        raise Rejected(["the check account must differ from the write account"],
                       reason_codes=["linux_check_account_rights"])
    if writer.run(protocol.SUDO_PROBE)[0] != 0:
        raise Rejected(["the write account has no passwordless sudo"], reason_codes=["linux_write_account_rights"])
    host = system.Host(release, found, read_manager(writer))
    if enrolling and not _main_version_supported(host.system):
        _require_family(host)
    check_rights(checker, host, writer, check_login)
    path = {CHECK_NM_ENTRY: nm.CHECK_PATH, CHECK_SUDO_ENTRY: netplan.NETPLAN_FILE}.get(required_entry(host))
    if path is not None:
        check_file(checker, path)
    return host, write_login, check_login


def baseline(writer, *, wheel=False):
    """Users with a login UID, members of the sudo and admin groups and the sha256 of the sudoers files at enrollment
    (names and digests only); the Auditor compares later states with it."""
    passwd = protocol._read(writer, "getent passwd", "accounts")[1]
    users = sorted(fields[0] for fields in (line.split(":") for line in passwd.splitlines())
                   if len(fields) >= 7 and fields[2].isdigit() and 1000 <= int(fields[2]) < 65534)
    groups = {}
    for name in (("sudo", "admin", "wheel") if wheel else ("sudo", "admin")):
        rc, out, _err = writer.run("getent group " + name)
        fields = out.strip().split(":")
        groups[name] = sorted(item for item in fields[3].split(",") if item) if rc == 0 and len(fields) == 4 else []
    rc, out, _err = writer.run("sudo -n /bin/sh -c 'sha256sum /etc/sudoers /etc/sudoers.d/* 2>/dev/null; exit 0'")
    sudoers = {}
    for line in out.splitlines():
        parts = line.split(None, 1)
        if len(parts) == 2 and re.fullmatch(r"[0-9a-f]{64}", parts[0]):
            sudoers[parts[1]] = parts[0]
    return {"users": users, "groups": groups, "sudoers": sudoers}


def require_enrollment(runtime, device, writer, checker, *, with_logins=False):
    host, write_login, check_login = identity(writer, checker)
    stored = runtime.store.enrollment(device.name) or {}
    if stored.get("protocol") != PROTOCOL or stored.get("binding") != _binding(device, host, write_login,
                                                                               check_login):
        raise Rejected(["Linux Admin requires enrollment for this device, accounts and operating system"],
                       reason_codes=["enrollment_required"])
    return (host, (write_login, check_login)) if with_logins else host


def enroll(runtime, device):
    execute = _execute()
    with runtime.store.lock(device.name), execute.device_lock(device):
        execute.write_preflight(runtime, device)
        _require_settled(runtime, device)
        with sessions(runtime, device) as (writer, checker):
            host, write_login, check_login = identity(writer, checker, enrolling=True)
            _require_family(host)
            fedora = host.system.name == system.FEDORA
            kept = _clean_leftovers(writer)
            if kept:
                raise Rejected([text % " ".join(directories) for text, directories in kept.items()],
                               reason_codes=["linux_guard_pending"])
            if protocol.guards(writer) or protocol.staged(writer):
                raise Rejected(["a NetOps safeguard is pending on the device"], reason_codes=["linux_guard_pending"])
            recorded = baseline(writer, wheel=fedora)
            variant = ntp.variant(protocol.services(writer))
            family, path = "netplan", transaction.STATE_DIR + "/enrollment-self-test"
            if host.system.name == system.UBUNTU:
                path = netplan.NETPLAN_FILE
            elif fedora:
                nm.check_family(writer)
                if nm.file_sha(writer, nm.CHECK_PATH) is not None:
                    raise nm.refuse("linux_nm_connection_foreign", "the enrollment keyfile path is occupied")
                family, path = nm.FAMILY, nm.CHECK_PATH
            current = protocol.own_file(writer, path)
            if path != netplan.NETPLAN_FILE and current is not None:
                raise Rejected(["the enrollment safeguard test path is already occupied"],
                               reason_codes=["linux_dropin_foreign"])
            tx = transaction.Transaction(secrets.token_hex(16), family, path,
                                         netplan.sha256(current), netplan.sha256(current),
                                         transaction.SELF_TEST_SECONDS, reload=False)
            steps = []
            executor = transaction.Executor(writer, checker, journal=lambda item: steps.append(item.phase),
                                            check=checker_for(checker, path), sleep=runtime.sleep,
                                            monotonic=runtime.monotonic,
                                            confirm_margin_seconds=device.confirm_margin_seconds)
            executor.self_test(tx)
            runtime.audit.event("administrative", device=device.name, action="linux_enrollment_self_test",
                                reason_characters=0, change_id=tx.guard_id)
            if tx.phase != "reverted":
                raise Rejected(["the safeguard self-test did not return by itself"],
                               reason_codes=[tx.reason or "linux_self_test_failed"])
            runtime.store.save_enrollment(device.name, {
                "protocol": PROTOCOL, "binding": _binding(device, host, write_login, check_login),
                "baseline": recorded, "self_test": {"result": "reverted", "guard_id": tx.guard_id, "steps": steps},
                "os": {"id": host.release.get("ID"), "version": system.os_version(host.release),
                       "system": host.system.build, "manager": host.manager},
                "completed_at": _host().audit.now_utc()})
            runtime.audit.event("administrative", device=device.name, action="enrollment", reason_characters=0)
    return {"result": "confirmed", "enrollment": "valid", "device": device.name, "self_test": "reverted",
            "baseline": {"users": len(recorded["users"]), "sudo_members": len(recorded["groups"]["sudo"]),
                         "sudoers_files": len(recorded["sudoers"])},
            "firmware": host.system.build, **_operations(host, variant)}


def _operations(host, variant):
    """The operations of the Linux profiles on the host and the support of each table, for enrollment and doctor."""
    profiles = {table: profile for (platform, table), profile in _host().profiles.load_profiles().items()
                if platform == "linux"}
    return {"operations": support.operations(host, profiles, variant),
            "firmware_support": {table: support.table_support(host, table, profile, variant)
                                 for table, profile in profiles.items()}}


def _clean_leftovers(writer, keep=None):
    """Remove the saved state of a guard that already returned its change by itself (restored 0), except the guard
    keep. Returns {message: directories} of the guards whose return failed, has no status or was not finished: they
    can hold the only copy of a removed SSH key and stay."""
    kept = {}
    for name in protocol.staged(writer):
        if transaction.GUARD_ID.fullmatch(name) and name != keep:
            rc = writer.run(protocol._sudo(transaction.LEFTOVER, "netops-cleanup", name))[0]
            text = {38: UNPROVEN, 39: UNFINISHED}.get(rc)
            if text:
                kept.setdefault(text, []).append("%s/%s" % (transaction.STATE_DIR, name))
    return kept


# --- plans -------------------------------------------------------------------------------------------------------

def _gate_kind(original):
    """admin_gate: a new Linux change is gated, its undo never."""
    return CHANGE if original is None else UNDO


def _digest(plan) -> str:
    body = {name: value for name, value in plan.items() if name != "plan_sha256"}
    return hashlib.sha256(json.dumps(body, sort_keys=True, separators=(",", ":"),
                                     ensure_ascii=True).encode("ascii")).hexdigest()


def _last_finished(runtime, device, path):
    """The journal entry for the last finished change that touched a file."""
    finished = [record for record in runtime.store.records()
                if record.get("kind") == KIND and record.get("device") == device.name
                and record.get("status") == "finished" and record.get("result") in ("confirmed", "reverted")
                and ((record.get("linux_change") or {}).get("path") == path
                     or path in (record.get("linux_change") or {}).get("extra_files", {}))]
    return max(finished, key=lambda record: record.get("finished_at_epoch", 0), default=None)


def _last_known(runtime, device, path):
    last = _last_finished(runtime, device, path)
    if last is None:
        return None, False
    digest = "after_sha256" if last["result"] == "confirmed" else "before_sha256"
    files = last["plan"].get("extra_files", {})
    return (files[path] if path in files else last["plan"])[digest], True


def _last_keyfile(runtime, device, path):
    last = _last_finished(runtime, device, path)
    if last is None:
        return None, False
    field = "after" if last["result"] == "confirmed" else "before"
    encoded = last["linux_change"][field]
    return (base64.b64decode(encoded) if encoded is not None else None), True


def _profile(request, version, *, undo=False):
    profile = _host().profiles.find_profile("linux", request.table, version)
    if request.op not in profile.ops and not (undo and request.op in profile.undo_ops):
        raise Rejected(["Linux %s has no operation %s" % (request.table, request.op)],
                       reason_codes=["linux_request_invalid"])
    if request.key in profile.protected_keys and request.table in (linux_accounts.USER, linux_accounts.KEY):
        raise netplan.refuse("linux_protected", "the account is protected by the Linux profile")
    if not profile.key_pattern.fullmatch(request.key) or request.key in profile.protected_keys:
        if request.table == netplan.VLAN:
            raise netplan.refuse("linux_request_invalid", netplan_family.VLAN_KEY_ERROR)
        raise Rejected(["the key does not match the Linux %s profile" % request.table], reason_codes=["linux_request_invalid"])
    unknown = set(request.changes) - set(profile.attributes)
    if unknown:
        raise Rejected(["unknown attributes: %s" % ", ".join(sorted(unknown))], reason_codes=["linux_request_invalid"])
    return profile


def prepared(runtime, device, request, writer, checker, *, original=None):
    host, logins = require_enrollment(runtime, device, writer, checker, with_logins=True)
    _profile(request, host.system.build, undo=original is not None)
    # native networkd or ifupdown2: their own preflight, validation and readback
    native = request.table in linux_network.TABLES and host.manager in (system.NETWORKD, system.IFUPDOWN2)
    services = protocol.services(writer) if native or request.table == netplan.NTP else None
    variant = None
    if request.table == netplan.NTP:
        variant = ntp.variant(services)
        if variant is None:
            raise netplan.refuse("linux_family_unsupported",
                                 "NTP changes need exactly one active time service, systemd-timesyncd or chrony")
    support.require(host.system, host.manager, request.table, request.op, variant, undo=original is not None)

    def verify_file(path, data):
        expected, known = _last_known(runtime, device, path)
        if known and netplan.sha256(data) != expected:
            raise Rejected(["the NetOps drop-in %s differs from the state the journal recorded" % path],
                           reason_codes=["linux_dropin_changed"])

    if request.table in (linux_accounts.USER, linux_accounts.KEY, linux_firewall.TABLE):
        if protocol.guards(writer) or protocol.staged(writer):
            raise netplan.refuse("linux_guard_pending", "another NetOps safeguard is pending on the device")
        if request.table == linux_firewall.TABLE:
            change = linux_firewall.plan(device, request, writer, checker)
            verify_file(change.path, change.before)
        else:
            change = linux_accounts.plan(device, request, writer, checker, logins, original)
    elif request.table == netplan.NTP:
        item = ntp.RestoreServer(request) if original is not None and request.op == "create" else request
        change = ntp_io.prepare(device, item, writer, checker, host, verify_file, variant)
    elif request.table == netplan.SYSLOG:
        change = syslog_io.prepare(device, request, writer, checker, host, verify_file)
    elif host.manager == system.NETWORKMANAGER:
        change = nm.plan(device, writer, checker, host.release, request,
                         lambda path: _last_keyfile(runtime, device, path),
                         undo=None if original is None else _stored_change(original))
    elif native:
        facts = linux_network_io.facts(writer, checker, host.release, services, host.manager)

        def read_owned(path):
            return protocol.own_file(writer, path, script=linux_network_io.NATIVE_READ)

        change = linux_network.plan(device, facts, host.manager, request.table, request.op, request.key,
                                    dict(request.changes), request.endpoint_impact, read_owned,
                                    lambda path, name: linux_network_io.match_base(writer, path, name),
                                    undo=original is not None)
        verify_file(change.path, change.before)
        for path, (before, _after) in change.extra_files.items():
            verify_file(path, before)
        change.expect["files"] = {path: netplan.sha256(after) for path, (_, after) in change.extra_files.items()}
        change.restore["files"] = {path: netplan.sha256(before) for path, (before, _) in change.extra_files.items()}
    else:
        facts = protocol.facts(writer, checker)
        netplan.parse_own("netplan", facts.files.get(netplan.NETPLAN_FILE))
        verify_file(netplan.NETPLAN_FILE, facts.files.get(netplan.NETPLAN_FILE))
        change = netplan_family.plan(device, facts, request.table, request.op, request.key, dict(request.changes),
                                     request.endpoint_impact, undo=original is not None)
    if original is not None:
        stored = original["linux_change"]
        if (stored["family"] != change.family or stored["path"] != change.path
                or not checker_for(checker, change.path, native=native)(stored["expect"],
                                                                        netplan.sha256(change.before))):
            raise Rejected(["the device no longer shows the state the approved change left"],
                           reason_codes=["linux_object_changed"])
    rsyslog_config = None
    if change.family == "rsyslog":
        # the main file the restarted service loads decides the verification; one Admin cannot name is a refusal
        rsyslog_config = syslog_io.rsyslog_config(writer)
        change.reload = syslog.reload(rsyslog_config)
    files_sha256 = None
    # the other files a global reload of the family reads (netplan: the digest of the validation) bind the plan;
    # for rsyslog also the main file the service loads with -f (a restart activates its content)
    other_sha256 = (transaction.other_files(writer, change, other_paths(rsyslog_config))
                    if change.family != "netplan" else None)
    if native:
        linux_network_io.validate(writer, change)
    elif change.family in netplan.OWN_FILES:
        files_sha256 = protocol.validate(writer, change)
    if change.family == "netplan":
        # a global netplan apply activates every file: differences of the other files that are not applied yet would
        # take effect with this change and survive its return
        pending = protocol.netplan_pending(writer) + protocol.netplan_unapplied(writer)
        if pending:
            raise Rejected(["the netplan configuration has changes that are not applied (%s); apply or remove them "
                            "first" % "; ".join(pending)], reason_codes=["linux_netplan_pending"])
    plan = {
        "format": PLAN_FORMAT, "platform": "linux", "device": device.name, "admin_version": __version__,
        "table": request.table, "op": request.op, "key": request.key, "changes": dict(request.changes),
        "endpoint_impact": request.endpoint_impact, "firmware": host.system.build, "network_manager": host.manager,
        "family": change.family,
        "file": change.path, "before_sha256": netplan.sha256(change.before),
        "after_sha256": netplan.sha256(change.after),
        "drop_in": [] if change.family == linux_accounts.FAMILY else netplan.preview_text(change.before, change.after),
        "reload": list(change.reload), "prechecks": change.checks, "expect": change.expect,
        **({"netplan_files_sha256": files_sha256, "netplan_pending": "none"} if change.family == "netplan" else {}),
        **({"other_files_sha256": other_sha256} if other_sha256 else {}),
        **({"rsyslog_config": rsyslog_config} if rsyslog_config else {}),
        **({"link_delete_after_reload": list(change.links_removed)} if change.links_removed else {}),
        **({"link_delete_on_return": list(change.links_created)} if change.links_created else {}),
        "safeguard": {"units": "netops-guard-<change>.service and .timer", "on_active_seconds":
                      device.safeguard_seconds, "after_restart": "the enabled timer fires on_active_seconds after "
                      "the boot"},
        "firmware_support": support.firmware_support(host.system, host.manager, request.table, request.op, variant),
        # the approval of an undo belongs to one attempt: the next attempt has another ID, so another hash
        **({"undo_of": original["change_id"], "request_id": request.request_id} if original is not None else {}),
    }
    if change.extra_files:
        plan["extra_files"] = {path: {"before_sha256": netplan.sha256(before), "after_sha256": netplan.sha256(after),
                                      "drop_in": netplan.preview_text(before, after)}
                               for path, (before, after) in change.extra_files.items()}
    if change.restore_reload:
        plan["restore_reload"] = list(change.restore_reload)
    plan["plan_sha256"] = _digest(plan)
    return change, plan


def other_paths(rsyslog_config):
    """The further files of the digest of the other files: the main rsyslog file of the service when it is not
    /etc/rsyslog.conf (that one is a file of the family's directories)."""
    return (rsyslog_config,) if rsyslog_config and rsyslog_config != syslog_io.RSYSLOG_DEFAULT_CONFIG else ()


def _stored_change(record):
    data = record["linux_change"]
    decode = (lambda value: None if value is None else base64.b64decode(value))
    return netplan.Change(data["family"], data["path"], decode(data["before"]), decode(data["after"]),
                          data["expect"], data["restore"], data["inverse"], [], tuple(data["reload"]),
                          links_created=tuple(data.get("links_created", ())),
                          links_removed=tuple(data.get("links_removed", ())),
                          extra_files={path: tuple(map(decode, values))
                                       for path, values in data.get("extra_files", {}).items()},
                          restore_reload=tuple(data.get("restore_reload", ())))


def _change_data(change):
    encode = (lambda value: None if value is None else base64.b64encode(value).decode("ascii"))
    return {"family": change.family, "path": change.path, "before": encode(change.before),
            "after": encode(change.after), "expect": change.expect, "restore": change.restore,
            "inverse": change.inverse, "reload": list(change.reload), "links_created": list(change.links_created),
            "links_removed": list(change.links_removed),
            "extra_files": {path: [encode(before), encode(after)]
                            for path, (before, after) in change.extra_files.items()},
            "restore_reload": list(change.restore_reload)}


def _require_settled(runtime, device):
    if any(record.get("kind") == KIND for record in runtime.store.running(device.name)):
        raise Rejected(["the device has an unresolved Linux change; run admin recover"],
                       reason_codes=["linux_recovery_required"])


def preview(runtime, device, request, *, original=None, issue=False):
    execute = _execute()
    with runtime.store.lock(device.name), execute.device_lock(device):
        if original is not None:
            request = _undo_attempt(runtime, original, request)
            if execute.known(runtime, device, request) is not None:
                raise Rejected([execute.UNDO_DONE], reason_codes=["undo_already_done"])
        _require_settled(runtime, device)
        execute.budgets(runtime, device)
        with sessions(runtime, device) as (writer, checker):
            _change, plan = prepared(runtime, device, request, writer, checker, original=original)
            try:
                execute.gate_plan(device, plan, _gate_kind(original), preview=True, digest=_digest)
            except Refused as exc:
                return execute.gate_refused(device, exc)
    if issue and original is not None:
        execute.issue_preview(runtime, device.name, "undo", original["change_id"], plan["plan_sha256"])
    # beside the plan, as on the other platforms: the plan, its hash and the journal do not hold the text
    profile = _host().profiles.find_profile("linux", request.table, plan["firmware"])
    return {"result": "ready", "plan": linux_network.public_plan(plan),
            "rollback_evidence": profile.rollback_evidence, "plan_sha256": plan["plan_sha256"]}


def _start(runtime, device, request, plan, change, undo_of):
    execute = _execute()
    record = {
        "kind": KIND, "change_id": secrets.token_hex(16), "request_id": request.request_id,
        "request_sha256": request.fingerprint(), "device": device.name, "status": "running", "result": None,
        "plan": linux_network.public_plan(plan), "steps": [], "created_at": _host().audit.now_utc(),
        "created_at_epoch": time.time(),
        "budget_at_epoch": runtime.store.budget_now(), "linux_change": _change_data(change),
        **({"undo_of": undo_of} if undo_of is not None else {}),
    }
    with runtime.store.admission():
        execute.check_submission_owner(runtime, request.request_id)
        known = execute.known(runtime, device, request)
        if known is not None:
            return known, False
        execute.budgets(runtime, device)
        runtime.store.save(record)
        runtime.store.remember_request(request.request_id, record["change_id"], record["request_sha256"], device.name)
    execute.audit_start(runtime, record, platform="linux", firmware=plan["firmware"], table=request.table,
                         op=request.op, key=request.key, request_sha256=record["request_sha256"],
                         plan_sha256=plan["plan_sha256"])
    return record, True


def _executor(runtime, device, writer, checker, record, path):
    execute = _execute()

    def journal(tx):
        tx.warnings = tuple(linux_network.public_warning(line) for line in tx.warnings)
        record["linux_transaction"] = transaction.transaction_data(tx)
        if tx.warnings and not any(step["step"] == "linux_reload_warnings" for step in record.get("steps", ())):
            # warnings of the ifupdown2 syntax check that did not stop the reload (bridge-fd 0 of Proxmox VE)
            # one step each: an audit event holds a single line
            for line in tx.warnings:
                execute.step(runtime, record, "linux_reload_warnings", line)
        execute.step(runtime, record, "linux_" + tx.phase.replace("-", "_"), tx.reason)

    family = record["linux_change"]["family"]
    native = family in ("networkd", "ifupdown2")
    participant = linux_accounts if family == linux_accounts.FAMILY else None
    return transaction.Executor(writer, checker, journal=journal, check=checker_for(checker, path, native=native),
                                sleep=runtime.sleep, monotonic=runtime.monotonic, participant=participant,
                                confirm_margin_seconds=device.confirm_margin_seconds)


def _undecided(runtime, record, code, reason=UNDECIDED, reasons=()):
    """The operation stays open: the record says what is going on and which command decides it; reasons are the texts
    of a refused recovery."""
    record.update(result="unknown", reason=reason, reason_codes=[code])
    if reasons:
        record["reasons"] = list(reasons)
    runtime.store.save(record)
    return record


def _original_recorded(record, tx):
    """Whether the record holds the original content of every file of the change (or its absence), as the guard saved
    it. Of an SSH key the record has only the fingerprint; the line itself is in the saved state alone."""
    change = _stored_change(record)
    files = {path: netplan.sha256(before) for path, (before, _after) in change.extra_files.items()}
    if netplan.sha256(change.before) != tx.before_sha256 or files != tx.extra_files:
        return False
    return change.family != linux_accounts.FAMILY or change.restore["state"].get("key") is None


def _settled(runtime, record, tx, executor):
    """The outcome of a change or a recovery. A failed return first removes its own guard, so that the next plan is
    possible after the repair and admin unblock; the phase is already journaled, so admin recover repeats a cleanup
    that did not finish."""
    directory = "%s/%s" % (transaction.STATE_DIR, tx.guard_id)
    if tx.phase == "revert-failed":
        keep = not _original_recorded(record, tx)
        try:
            kept = keep and executor.saved(tx)
            cleaned = executor.clean_failed(tx, keep=kept)
        except (transaction.SessionLost, Rejected):
            cleaned = False
        if not cleaned:
            return _undecided(runtime, record, "linux_recovery_required", UNCLEANED)
        if keep:
            return _outcome(runtime, record, tx, KEPT % directory if kept else GONE)
    elif tx.phase not in FINAL and executor.stuck:
        manual = MANUAL.get(executor.stuck)
        reason = manual.replace("%s", directory) if manual else STUCK % (executor.stuck, directory)
        return _undecided(runtime, record, tx.reason or "linux_recovery_required", reason)
    elif tx.phase == "restored":
        return _undecided(runtime, record, tx.reason or "linux_recovery_required", RETURNED)
    elif tx.phase in transaction.UNWRITTEN:
        return _undecided(runtime, record, tx.reason or "linux_recovery_required", UNCANCELLED)
    return _outcome(runtime, record, tx)


def _outcome(runtime, record, tx, unproven="the state of the device is not proven"):
    execute = _execute()
    result = FINAL.get(tx.phase)
    if result is None:
        return _undecided(runtime, record, tx.reason or "linux_recovery_required")
    record.pop("reason_codes", None)  # of the open record
    if result == "confirmed":
        record["linux_inverse"] = record["linux_change"]["inverse"]
        return execute.finish(runtime, record, "confirmed")
    if result == "rejected":
        return execute.finish(runtime, record, "rejected", "the Linux change was refused before the write",
                               reason_code=tx.reason)
    if result == "reverted":
        return execute.finish(runtime, record, "reverted", "the safeguard returned the state before the change",
                               reason_code=tx.reason)
    if tx.reason:
        record["reason_codes"] = [tx.reason]
    return execute.finish(runtime, record, result, unproven,
                           reason_code=tx.reason, block=True)


def apply(runtime, device, request, expected_plan, *, original=None):
    execute = _execute()
    if expected_plan is None:
        raise Rejected(["a Linux change requires the approved preview's plan_sha256"],
                       reason_codes=["linux_preview_required"])
    with runtime.store.lock(device.name), execute.device_lock(device):
        if original is not None:
            request = _undo_attempt(runtime, original, request)
        execute.check_submission_owner(runtime, request.request_id)
        known = execute.known(runtime, device, request)
        if known is not None:
            if original is not None:
                execute.check_known_plan(known, expected_plan)
            return known
        _require_settled(runtime, device)
        execute.write_preflight(runtime, device)
        with sessions(runtime, device) as (writer, checker):
            change, plan = prepared(runtime, device, request, writer, checker, original=original)
            execute.gate_plan(device, plan, _gate_kind(original), preview=False, digest=_digest)
            if plan["plan_sha256"] != expected_plan:
                raise Rejected([execute.PLAN_CHANGED], reason_codes=["plan_changed"])
            if original is not None:
                execute.redeem_preview(runtime, device.name, "undo", original["change_id"], expected_plan,
                                        "plan_changed")
            record, created = _start(runtime, device, request, plan, change,
                                     None if original is None else original["change_id"])
            if not created:
                return record
            tx = transaction.Transaction(record["change_id"], change.family, change.path, plan["before_sha256"],
                                         plan["after_sha256"], device.safeguard_seconds,
                                         links_created=change.links_created, links_removed=change.links_removed,
                                         extra_files={path: netplan.sha256(before)
                                                      for path, (before, _) in change.extra_files.items()},
                                         restore_reload=change.restore_reload,
                                         files_sha256=plan.get("netplan_files_sha256") or plan.get(
                                             "other_files_sha256"),
                                         other_paths=other_paths(plan.get("rsyslog_config")))
            executor = _executor(runtime, device, writer, checker, record, change.path)
            executor.journal(tx)
            try:
                executor.apply(tx, change)
            except Rejected as exc:
                if tx.phase == "refused":
                    return execute.finish(runtime, record, "rejected", exc.reasons[0],
                                           reason_codes=list(exc.reason_codes))
                tx.reason = (exc.reason_codes or ["linux_recovery_required"])[0]
            except OSError:
                # as in recover: the journal or the local audit of Admin, not the session
                return _undecided(runtime, record, "linux_recovery_required", UNSAVED)
            except Exception:
                if tx.phase == "revert-failed":
                    # the phase was not saved: its proof stays on the host and admin recover decides it again
                    raise
                # a lost session leaves the change to the guard; admin recover decides it from fresh reads
                tx.reason = "linux_session_lost"
            return _settled(runtime, record, tx, executor)


def _undo_id(runtime, change_id):
    """The request ID of the undo: a settled attempt that changed nothing or was returned (rejected, reverted) allows
    the next one; a confirmed, open or unproven attempt keeps its ID, so nothing is sent again."""
    attempts = [record for record in runtime.store.records()
                if record.get("kind") == KIND and record.get("undo_of") == change_id]
    settled = all(record["status"] == "finished" and record["result"] in ("rejected", "reverted")
                  for record in attempts)
    number = len(attempts) + settled
    return "undo-%s" % change_id if number == 1 else "undo-%s-%d" % (change_id, number)


def _undo_attempt(runtime, original, request):
    """The request with the ID of the current attempt; the caller holds the device lock."""
    return replace(request, request_id=_undo_id(runtime, original["change_id"]))


def undo_request(runtime, original, reason, endpoint_impact):
    if (original.get("status") != "finished" or original.get("result") != "confirmed"
            or "linux_inverse" not in original):
        raise Rejected(["the Linux change has no approved inverse"], reason_codes=["undo_not_applicable"])
    device = runtime.config.devices.get(original["device"])
    if device is None or device.platform != "linux":
        raise Rejected(["the Linux device of the change is no longer configured"], reason_codes=["plan_changed"])
    inverse = original["linux_inverse"]
    request = _host().request.parse_request(json.dumps(dict(
        device=device.name, table=inverse["table"], op=inverse["op"], key=inverse["key"], changes=inverse["changes"],
        reason=reason, user_request="Undo approved Linux change", request_id=_undo_id(runtime, original["change_id"]),
        **({"endpoint_impact": endpoint_impact} if endpoint_impact is not None else {}))).encode())
    return device, request


def undo(runtime, original, reason, expected_plan, endpoint_impact=None):
    device, request = undo_request(runtime, original, reason, endpoint_impact)
    return apply(runtime, device, request, expected_plan, original=original)


def preview_undo(runtime, original, reason, *, issue=False, endpoint_impact=None):
    device, request = undo_request(runtime, original, reason, endpoint_impact)
    return preview(runtime, device, request, original=original, issue=issue)


def recover(runtime, device, record):
    data = record.get("linux_transaction")
    record.pop("reasons", None)  # of an earlier refused recovery
    execute = _execute()
    if data is None:
        return execute.finish(runtime, record, "rejected", "no Linux write was started",
                               reason_code="linux_interrupted_before_write")
    tx = transaction.transaction(data)
    change = _stored_change(record)
    try:
        with sessions(runtime, device) as (writer, checker):
            executor = _executor(runtime, device, writer, checker, record, change.path)
            if change.family == linux_accounts.FAMILY and not executor.return_failed(tx):
                # the return runs the account helper as root: a helper that is not verified is not started; a return
                # that already failed is only reported and starts no helper
                linux_accounts.recover_check(writer, checker)
            executor.recover(tx, change)
            if tx.phase in FINAL:
                # the saved state of an open change holds the only proof of its return
                _clean_leftovers(writer, keep=tx.guard_id if tx.phase == "revert-failed" else None)
    except Rejected as exc:
        code = (exc.reason_codes or ["linux_recovery_required"])[0]
        if code == "linux_login_failed":
            # only a person can give the check account its access back: no text that asks to wait
            return _undecided(runtime, record, code, exc.reasons[0])
        return _undecided(runtime, record, code, reasons=exc.reasons)
    except OSError:
        # a lost session arrives as a refusal of sessions(): this is the journal or the local audit of Admin
        return _undecided(runtime, record, "linux_recovery_required", UNSAVED)
    except Exception:
        return _undecided(runtime, record, "linux_recovery_required")
    return _settled(runtime, record, tx, executor)


# --- doctor --------------------------------------------------------------------------------------------------------

def doctor(runtime, device, report):
    readiness = _host().readiness
    reached, access = report.attempt("credentials", lambda: runtime.access_factory(device))
    if not reached:
        report.skip("write account and host key", "check account", "enrollment", "leftover safeguards")
        return readiness.result(report, device, None)
    writer, checker = _session_pair(access)
    reached, found = report.attempt("write account and host key", lambda: identity(writer, checker),
                                    lambda value: "%s, network manager %s" % (
                                        value[0].system.build, value[0].manager or "undetermined"))
    if not reached:
        report.skip("check account", "enrollment", "leftover safeguards")
        return readiness.result(report, device, None)
    host = found[0]
    report.add("check account", readiness.OK, {
        CHECK_SUDO_ENTRY: "unprivileged; reads the netplan drop-in sha256 through sudo",
        CHECK_NM_ENTRY: "unprivileged; reads NetOps VLAN keyfile sha256 through sudo",
    }.get(required_entry(host), "unprivileged; reads native drop-in sha256"))
    report.attempt("enrollment", lambda: require_enrollment(runtime, device, writer, checker))

    def leftovers():
        if protocol.guards(writer) or protocol.staged(writer):
            raise Rejected(["a NetOps safeguard is pending on the device"], reason_codes=["linux_guard_pending"])
    report.attempt("leftover safeguards", leftovers)
    _account_helper(report, writer, checker)
    try:
        variant = ntp.variant(protocol.services(writer))
    except (Rejected, transaction.SessionLost):
        variant = None
    return {**readiness.result(report, device, host.system.build), **_operations(host, variant)}


def _account_helper(report, writer, checker):
    """The row of the account helper; a host without the helper has none."""
    try:
        text = linux_accounts.helper_report(writer, checker)
    except Rejected as exc:
        fault = exc

        def failed():
            raise fault
        report.attempt("account helper", failed)
    else:
        if text is not None:
            report.add("account helper", _host().readiness.OK, text)
