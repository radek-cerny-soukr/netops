"""Linux Admin: preview, guarded apply, undo, recovery, enrollment and doctor of the netplan family (3.1-3.6).

The common journal, budgets, locks, previews and notifications of execute.py are reused; the device protocol and the
safeguard live in exec_linux, the planning and the protections in linux_netplan.
"""

from __future__ import annotations

import base64
import hashlib
import json
import re
import secrets
import time
from contextlib import contextmanager

import netops_admin
from netops_admin import audit, exec_linux, linux_netplan as netplan
from netops_admin import gate
from netops_admin import linux_accounts, linux_firewall, linux_network, linux_network_io, linux_networkmanager as nm
from netops_admin.errors import Rejected
from netops_admin.profiles import find_profile, firmware_support, load_profiles
from netops_admin.request import parse_request

KIND = "linux-guarded"
PROTOCOL = "netops-linux-enrollment/1"
PLAN_FORMAT = "netops-admin-linux-plan/1"
CHECK_SHA256 = "sudo -n /usr/bin/sha256sum " + netplan.NETPLAN_FILE
# the only sudo entry of the check account (the netplan drop-in is 0600 root) and how sudo -l lists it
CHECK_SUDOERS = "ALL=(root) NOPASSWD: /usr/bin/sha256sum " + netplan.NETPLAN_FILE
CHECK_SUDO_ENTRY = "(root) NOPASSWD: /usr/bin/sha256sum " + netplan.NETPLAN_FILE
CHECK_ACCOUNT_VERIFY = (linux_accounts.HELPER + " ^verify [a-z_][a-z0-9_-]* (-|[a-z][a-z0-9_-]*) [0-9a-f]{64}$")
CHECK_NFT_LIST = linux_firewall.LIST.removeprefix("sudo -n ")
CHECK_UBUNTU_READS = {CHECK_SUDO_ENTRY, *(("(root) NOPASSWD: " + cmd) for cmd in (CHECK_ACCOUNT_VERIFY, CHECK_NFT_LIST))}
CHECK_NM_ENTRY = "(root) NOPASSWD: " + nm.CHECK_SUDO
CHECK_SUDO_LIST = "LC_ALL=C sudo -n -l"
# groups that grant root or the means to it; the check account belongs to none of them
PRIVILEGED_GROUPS = frozenset(("root", "sudo", "admin", "wheel", "docker", "lxd", "incus-admin", "libvirt", "disk",
                               "shadow"))
# the families measured live (2026-12-04: netplan, timesyncd, rsyslog, accounts and inet netops on Ubuntu 26.04.1,
# native systemd-networkd on Debian 13.7); ifupdown2 (Proxmox VE) and NetworkManager were verified offline only, so
# their operations stay untested even where the version is a version of the profile
LIVE_FAMILIES = frozenset(("netplan", "timesyncd", "rsyslog", "networkd", linux_accounts.FAMILY, linux_firewall.FAMILY))
FINAL = {"confirmed": "confirmed", "reverted": "reverted", "refused": "rejected", "revert-failed": "revert-failed",
         "unknown": "unknown"}


def _execute():
    from netops_admin import execute

    return execute


@contextmanager
def sessions(runtime, device):
    """The write and check sessions; a transport failure of a read is a refusal with its own reason code (a timeout
    is not an unavailable host)."""
    from netops_admin.access import AccessError

    try:
        access = runtime.access_factory(device)
        yield exec_linux.Session(access), exec_linux.Session(access, check=True)
    except (AccessError, exec_linux.SessionLost) as exc:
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
    absent = exec_linux._sh(PROVEN_ABSENT, "netops-check", path)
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
    found = exec_linux.SHA256_LINE.fullmatch(out.strip()) if rc == 0 else None
    if found is None:
        raise Rejected(["the check account cannot read the NetOps drop-in"], reason_codes=["linux_check_read_failed"])
    return found.group(1)


def check_reads(checker, kind):
    reads = {}
    if kind == "address":
        reads["addresses"] = exec_linux._json(checker, exec_linux.ADDRESSES, "addresses")
    elif kind == "vlan":
        reads["links"] = exec_linux._json(checker, exec_linux.LINKS, "links")
    elif kind == "route":
        reads["routes"] = exec_linux._json(checker, exec_linux.ROUTES, "routes")
    elif kind == "ntp":
        reads["ntp_servers"] = exec_linux.ntp_servers(checker)
    else:
        reads["rsyslog"] = checker.run(exec_linux.RSYSLOG_ACTIVE)[1].strip()
        reads["rsyslog_loaded"] = exec_linux.rsyslog_loaded(checker, netplan.RSYSLOG_FILE)
    return reads


def checker_for(checker, path, *, native=False):
    def check(expect, sha):
        if expect["kind"] == linux_accounts.FAMILY:
            return linux_accounts.check(checker, expect, sha)
        if expect["kind"] == linux_firewall.FAMILY:
            try:
                return check_file(checker, path) == sha and linux_firewall.check(checker, expect)
            except Rejected:
                return False
        try:
            if check_file(checker, path) != sha or any(
                    check_file(checker, extra) != digest for extra, digest in expect.get("files", {}).items()):
                return False
            if expect["kind"] == nm.FAMILY:
                return nm.observed(checker, expect)
            if expect["kind"] == linux_firewall.FAMILY:
                return linux_firewall.check(checker, expect)
            reads = check_reads(checker, expect["kind"])
            if native and not linux_network_io.valid_readback(checker, expect, reads):
                return False
            return netplan.observed(expect, reads)
        except Rejected:
            return False
    return check


# --- enrollment ----------------------------------------------------------------------------------------------------

def _binding(device, release, writer_login, checker_login) -> str:
    document = {"device": device.name, "address": device.address, "port": device.port,
                "host_key_fingerprint": device.host_key_fingerprint, "credential": device.credential,
                "check_credential": device.check_credential, "os": [release.get("ID"), release.get("VERSION_ID")],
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
                 "/etc/network", nm.DIRECTORY, linux_firewall.FILE.rsplit("/", 1)[0], "/etc/netops-admin",
                 "/etc/sudoers.d", exec_linux.STATE_DIR)
MANAGED_PATHS = ("/etc", "/etc/systemd", "/etc/systemd/system", "/etc/systemd/system/netops-guard-*",
                 *netplan.OWN_FILES.values(), linux_firewall.FILE, "/etc/nftables.conf", "/etc/rsyslog.conf",
                 "/etc/systemd/timesyncd.conf", "/etc/passwd", "/etc/shadow", "/etc/group", "/etc/gshadow",
                 "/etc/sudoers", linux_accounts.HELPER, linux_accounts.HELPER.rsplit("/", 1)[0], "/var/lib",
                 "/home", "/home/*/.ssh", "/home/*/.ssh/authorized_keys")
CHECK_WRITABLE = ("find %s -writable -print 2>/dev/null; find %s -maxdepth 0 -writable -print 2>/dev/null; exit 0"
                  % (" ".join(MANAGED_TREES), " ".join(MANAGED_PATHS)))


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


def check_rights(checker, release, writer=None, login=None):
    """Check the sudo read allowlist and group membership (3.6)."""
    if checker.run("sudo -n true")[0] == 0:
        raise Rejected(["the check account must not have unrestricted sudo"],
                       reason_codes=["linux_check_account_privileged"])
    rc, out, _err = checker.run(CHECK_SUDO_LIST)
    entries = sudo_entries(out) if rc == 0 else None
    netplan_host = release.get("ID") == netplan.SUPPORTED_ID
    nm_host = nm.supports_os(release)
    # the native families need no sudo entry of the check account (Debian 13.7, sudo 1.9.16: rc 1, "sudo: a
    # password is required"); the write account proves the absence
    no_sudo = (rc == 1 and not (netplan_host or nm_host) and writer is not None and login is not None
               and no_sudo_rights(writer, login))
    required = CHECK_NM_ENTRY if nm_host else CHECK_SUDO_ENTRY
    allowed = CHECK_UBUNTU_READS if netplan_host else {required}
    if not no_sudo and (entries is None or required not in entries or not set(entries) <= allowed):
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


def identity(writer, checker):
    """The write account has passwordless sudo and is not root; the check account is unprivileged and may read only
    the sha256 of the netplan drop-in through sudo (3.6)."""
    release = netplan.os_release(exec_linux._read(writer, exec_linux.OS_RELEASE, "os-release")[1])
    if release.get("ID") == "debian":
        # the point release of Debian (os-release has only the major version); a value that does not belong to
        # VERSION_ID is ignored
        rc, out, _err = writer.run("cat /etc/debian_version")
        found = re.fullmatch(r"([0-9]+)\.[0-9]+\n?", out) if rc == 0 else None
        if found and found.group(1) == release.get("VERSION_ID"):
            release["DEBIAN_VERSION"] = out.strip()
    write_login, write_uid = _login(writer)
    check_login, check_uid = _login(checker)
    if "0" in (write_uid, check_uid):
        raise Rejected(["Admin never logs in as root"], reason_codes=["linux_root_login"])
    if write_login == check_login:
        raise Rejected(["the check account must differ from the write account"],
                       reason_codes=["linux_check_account_rights"])
    if writer.run("sudo -n true")[0] != 0:
        raise Rejected(["the write account has no passwordless sudo"], reason_codes=["linux_write_account_rights"])
    check_rights(checker, release, writer, check_login)
    if nm.supports_os(release):
        check_file(checker, nm.CHECK_PATH)
    elif release.get("ID") == netplan.SUPPORTED_ID:
        check_file(checker, netplan.NETPLAN_FILE)
    return release, write_login, check_login


def baseline(writer, *, wheel=False):
    """Users with a login UID, members of the sudo and admin groups and the sha256 of the sudoers files at enrollment
    (names and digests only); the Auditor compares later states with it."""
    passwd = exec_linux._read(writer, "getent passwd", "accounts")[1]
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
    release, write_login, check_login = identity(writer, checker)
    stored = runtime.store.enrollment(device.name) or {}
    if stored.get("protocol") != PROTOCOL or stored.get("binding") != _binding(device, release, write_login,
                                                                               check_login):
        raise Rejected(["Linux Admin requires enrollment for this device, accounts and operating system"],
                       reason_codes=["enrollment_required"])
    return (release, (write_login, check_login)) if with_logins else release


def enroll(runtime, device):
    execute = _execute()
    with runtime.store.lock(device.name), execute._target_lock(device):
        execute._write_preflight(runtime, device)
        _require_settled(runtime, device)
        with sessions(runtime, device) as (writer, checker):
            release, write_login, check_login = identity(writer, checker)
            is_nm = nm.supports_os(release)
            if release.get("ID") not in {netplan.SUPPORTED_ID, "debian"} and not is_nm:
                raise Rejected(["the operating system has no Linux Admin family"],
                               reason_codes=["linux_family_unsupported"])
            _clean_leftovers(writer)
            if exec_linux.guards(writer) or exec_linux.staged(writer):
                raise Rejected(["a NetOps safeguard is pending on the device"], reason_codes=["linux_guard_pending"])
            recorded = baseline(writer, wheel=is_nm)
            offline_only = is_nm or (release.get("ID") == "debian"
                                     and linux_network.family(release, exec_linux.services(writer)) not in LIVE_FAMILIES)
            family, path = "netplan", netplan.NETPLAN_FILE
            if is_nm:
                nm.check_family(writer)
                if nm.file_sha(writer, nm.CHECK_PATH) is not None:
                    raise nm.refuse("linux_nm_connection_foreign", "the enrollment keyfile path is occupied")
                family, path = nm.FAMILY, nm.CHECK_PATH
            if release.get("ID") == "debian":
                path = exec_linux.STATE_DIR + "/enrollment-self-test"
            current = exec_linux.own_file(writer, path)
            if path != netplan.NETPLAN_FILE and current is not None:
                raise Rejected(["the enrollment safeguard test path is already occupied"],
                               reason_codes=["linux_dropin_foreign"])
            tx = exec_linux.Transaction(secrets.token_hex(16), family, path,
                                        netplan.sha256(current), netplan.sha256(current),
                                        exec_linux.SELF_TEST_SECONDS, reload=False)
            steps = []
            executor = exec_linux.Executor(writer, checker, journal=lambda item: steps.append(item.phase),
                                           check=checker_for(checker, path), sleep=runtime.sleep,
                                           monotonic=runtime.monotonic,
                                           confirm_margin_seconds=device.confirm_margin_seconds)
            executor.self_test(tx)
            runtime.audit.event("administrative", device=device.name, action="linux_enrollment_self_test",
                                reason_characters=0, change_id=tx.guard_id)
            if tx.phase != "reverted":
                raise Rejected(["the safeguard self-test did not return by itself"],
                               reason_codes=[tx.reason or "linux_self_test_failed"])
            version = netplan.os_version(release)
            runtime.store.save_enrollment(device.name, {
                "protocol": PROTOCOL, "binding": _binding(device, release, write_login, check_login),
                "baseline": recorded, "self_test": {"result": "reverted", "guard_id": tx.guard_id, "steps": steps},
                "os": {"id": release.get("ID"), "version": version}, "completed_at": audit.now_utc()})
            runtime.audit.event("administrative", device=device.name, action="enrollment", reason_characters=0)
    support = {table: firmware_support(profile, version, unmeasured_operation=offline_only)
               for (platform, table), profile in load_profiles().items() if platform == "linux"}
    return {"result": "confirmed", "enrollment": "valid", "device": device.name, "self_test": "reverted",
            "baseline": {"users": len(recorded["users"]), "sudo_members": len(recorded["groups"]["sudo"]),
                         "sudoers_files": len(recorded["sudoers"])},
            "firmware": version, "firmware_support": support}


def _clean_leftovers(writer):
    """Remove the saved state of a guard that already ran by itself (restored, its units gone)."""
    for name in exec_linux.staged(writer):
        if exec_linux.GUARD_ID.fullmatch(name):
            writer.run(exec_linux._sudo(exec_linux.CLEANUP, "netops-cleanup", name))


# --- plans -------------------------------------------------------------------------------------------------------

def _gate_kind(original):
    """admin_gate: a new Linux change is gated, its undo never."""
    return gate.CHANGE if original is None else gate.UNDO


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
    profile = find_profile("linux", request.table, version)
    if request.op not in profile.ops and not (undo and request.op in profile.undo_ops):
        raise Rejected(["Linux %s has no operation %s" % (request.table, request.op)],
                       reason_codes=["linux_request_invalid"])
    if request.key in profile.protected_keys and request.table in (linux_accounts.USER, linux_accounts.KEY):
        raise netplan.refuse("linux_protected", "the account is protected by the Linux profile")
    if not profile.key_pattern.fullmatch(request.key) or request.key in profile.protected_keys:
        raise Rejected(["the key does not match the Linux %s profile" % request.table], reason_codes=["linux_request_invalid"])
    unknown = set(request.changes) - set(profile.attributes)
    if unknown:
        raise Rejected(["unknown attributes: %s" % ", ".join(sorted(unknown))], reason_codes=["linux_request_invalid"])
    return profile


def prepared(runtime, device, request, writer, checker, *, original=None):
    release, logins = require_enrollment(runtime, device, writer, checker, with_logins=True)
    version = netplan.os_version(release)
    profile = _profile(request, version, undo=original is not None)
    backend = None
    if release.get("ID") == "debian" and request.table in linux_network.TABLES:
        services = exec_linux.services(writer)
        backend = linux_network.family(release, services)

    def verify_file(path, data):
        expected, known = _last_known(runtime, device, path)
        if known and netplan.sha256(data) != expected:
            raise Rejected(["the NetOps drop-in %s differs from the state the journal recorded" % path],
                           reason_codes=["linux_dropin_changed"])

    if request.table in (linux_accounts.USER, linux_accounts.KEY, linux_firewall.TABLE):
        if release.get("ID") != netplan.SUPPORTED_ID:
            raise netplan.refuse("linux_family_unsupported", "this Linux profile requires Ubuntu")
        if exec_linux.guards(writer) or exec_linux.staged(writer):
            raise netplan.refuse("linux_guard_pending", "another NetOps safeguard is pending on the device")
        if request.table == linux_firewall.TABLE:
            change = linux_firewall.plan(device, request, writer, checker)
            verify_file(change.path, change.before)
        else:
            change = linux_accounts.plan(device, request, writer, checker, logins, original)
    elif nm.supports_os(release):
        if request.table not in nm.TABLES:
            raise nm.refuse("linux_family_unsupported", "the NetworkManager family has no %s profile" % request.table)
        change = nm.plan(device, writer, checker, release, request, lambda path: _last_keyfile(runtime, device, path),
                         undo=None if original is None else _stored_change(original))
    elif backend:
        facts = linux_network_io.facts(writer, checker, release, services, backend)

        def read_owned(path):
            return exec_linux.own_file(writer, path, script=linux_network_io.NATIVE_READ)

        change = linux_network.plan(device, facts, backend, request.table, request.op, request.key,
                                    dict(request.changes), request.endpoint_impact, read_owned,
                                    lambda path, name: linux_network_io.match_base(writer, path, name))
        verify_file(change.path, change.before)
        for path, (before, _after) in change.extra_files.items():
            verify_file(path, before)
        change.expect["files"] = {path: netplan.sha256(after) for path, (_, after) in change.extra_files.items()}
        change.restore["files"] = {path: netplan.sha256(before) for path, (before, _) in change.extra_files.items()}
    else:
        if release.get("ID") != netplan.SUPPORTED_ID:
            # decided from the enrolled os-release before any read of the Ubuntu families (on Debian the account
            # has no netplan in its PATH, which made this a failed read)
            raise netplan.refuse("linux_family_unsupported", "the host is not Ubuntu with netplan (os-release ID %s)"
                                 % (release.get("ID") or "missing"))
        facts = exec_linux.facts(writer, checker)
        family = netplan.FAMILY[request.table]
        path = netplan.OWN_FILES[family]
        netplan.parse_own(family, facts.files.get(path))
        verify_file(path, facts.files.get(path))
        change = netplan.plan(device, facts, request.table, request.op, request.key, dict(request.changes),
                              request.endpoint_impact)
    if original is not None:
        stored = original["linux_change"]
        if (stored["family"] != change.family or stored["path"] != change.path
                or not checker_for(checker, change.path, native=bool(backend))(stored["expect"],
                                                                               netplan.sha256(change.before))):
            raise Rejected(["the device no longer shows the state the approved change left"],
                           reason_codes=["linux_object_changed"])
    rsyslog_config = None
    if change.family == "rsyslog":
        # the main file the restarted service loads decides the verification; one Admin cannot name is a refusal
        rsyslog_config = exec_linux.rsyslog_config(writer)
    files_sha256 = None
    # the other files a global reload of the family reads (netplan: the digest of the validation) bind the plan;
    # for rsyslog also the main file the service loads with -f (a restart activates its content)
    other_sha256 = (exec_linux.other_files(writer, change, other_paths(rsyslog_config))
                    if change.family != "netplan" else None)
    if backend:
        linux_network_io.validate(writer, change)
    elif change.family in netplan.OWN_FILES:
        files_sha256 = exec_linux.validate(writer, change)
    if change.family == "netplan":
        # a global netplan apply activates every file: differences of the other files that are not applied yet would
        # take effect with this change and survive its return
        pending = exec_linux.netplan_pending(writer) + exec_linux.netplan_unapplied(writer)
        if pending:
            raise Rejected(["the netplan configuration has changes that are not applied (%s); apply or remove them "
                            "first" % "; ".join(pending)], reason_codes=["linux_netplan_pending"])
    plan = {
        "format": PLAN_FORMAT, "platform": "linux", "device": device.name, "admin_version": netops_admin.__version__,
        "table": request.table, "op": request.op, "key": request.key, "changes": dict(request.changes),
        "endpoint_impact": request.endpoint_impact, "firmware": version, "family": change.family,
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
        "firmware_support": firmware_support(profile, version, unmeasured_operation=change.family not in LIVE_FAMILIES),
        **({"undo_of": original["change_id"]} if original is not None else {}),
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
    return (rsyslog_config,) if rsyslog_config and rsyslog_config != exec_linux.RSYSLOG_DEFAULT_CONFIG else ()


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
    with runtime.store.lock(device.name), execute._target_lock(device):
        _require_settled(runtime, device)
        execute._budgets(runtime, device)
        with sessions(runtime, device) as (writer, checker):
            _change, plan = prepared(runtime, device, request, writer, checker, original=original)
            try:
                execute.gate_plan(device, plan, _gate_kind(original), preview=True, digest=_digest)
            except gate.Refused as exc:
                return execute.gate_refused(device, exc)
    if issue and original is not None:
        execute._issue_preview(runtime, device.name, "undo", original["change_id"], plan["plan_sha256"])
    return {"result": "ready", "plan": linux_network.public_plan(plan), "plan_sha256": plan["plan_sha256"]}


def _start(runtime, device, request, plan, change, undo_of):
    execute = _execute()
    record = {
        "kind": KIND, "change_id": secrets.token_hex(16), "request_id": request.request_id,
        "request_sha256": request.fingerprint(), "device": device.name, "status": "running", "result": None,
        "plan": linux_network.public_plan(plan), "steps": [], "created_at": audit.now_utc(), "created_at_epoch": time.time(),
        "budget_at_epoch": runtime.store.budget_now(), "linux_change": _change_data(change),
        **({"undo_of": undo_of} if undo_of is not None else {}),
    }
    with runtime.store.admission():
        execute._check_submission_owner(runtime, request.request_id)
        known = execute._known(runtime, device, request)
        if known is not None:
            return known, False
        execute._budgets(runtime, device)
        runtime.store.save(record)
        runtime.store.remember_request(request.request_id, record["change_id"], record["request_sha256"], device.name)
    execute._audit_start(runtime, record, platform="linux", firmware=plan["firmware"], table=request.table,
                         op=request.op, key=request.key, request_sha256=record["request_sha256"],
                         plan_sha256=plan["plan_sha256"])
    return record, True


def _executor(runtime, device, writer, checker, record, path):
    execute = _execute()

    def journal(tx):
        tx.warnings = tuple(linux_network.public_warning(line) for line in tx.warnings)
        record["linux_transaction"] = exec_linux.transaction_data(tx)
        if tx.warnings and not any(step["step"] == "linux_reload_warnings" for step in record.get("steps", ())):
            # warnings of the ifupdown2 syntax check that did not stop the reload (bridge-fd 0 of Proxmox VE)
            # one step each: an audit event holds a single line
            for line in tx.warnings:
                execute._step(runtime, record, "linux_reload_warnings", line)
        execute._step(runtime, record, "linux_" + tx.phase.replace("-", "_"), tx.reason)

    family = record["linux_change"]["family"]
    native = family in ("networkd", "ifupdown2")
    participant = linux_accounts if family == linux_accounts.FAMILY else None
    return exec_linux.Executor(writer, checker, journal=journal, check=checker_for(checker, path, native=native),
                               sleep=runtime.sleep, monotonic=runtime.monotonic, participant=participant,
                               confirm_margin_seconds=device.confirm_margin_seconds)


def _outcome(runtime, record, tx):
    execute = _execute()
    result = FINAL.get(tx.phase)
    if result is None:
        record.update(result="unknown", reason_codes=[tx.reason or "linux_recovery_required"])
        runtime.store.save(record)
        return record
    if result == "confirmed":
        record["linux_inverse"] = record["linux_change"]["inverse"]
        return execute._finish(runtime, record, "confirmed")
    if result == "rejected":
        return execute._finish(runtime, record, "rejected", "the Linux change was refused before the write",
                               reason_code=tx.reason)
    if result == "reverted":
        return execute._finish(runtime, record, "reverted", "the safeguard returned the state before the change",
                               reason_code=tx.reason)
    return execute._finish(runtime, record, result, "the state of the device is not proven",
                           reason_code=tx.reason, block=True)


def apply(runtime, device, request, expected_plan, *, original=None):
    execute = _execute()
    if expected_plan is None:
        raise Rejected(["a Linux change requires the approved preview's plan_sha256"],
                       reason_codes=["linux_preview_required"])
    with runtime.store.lock(device.name), execute._target_lock(device):
        execute._check_submission_owner(runtime, request.request_id)
        known = execute._known(runtime, device, request)
        if known is not None:
            return known
        _require_settled(runtime, device)
        execute._write_preflight(runtime, device)
        with sessions(runtime, device) as (writer, checker):
            change, plan = prepared(runtime, device, request, writer, checker, original=original)
            execute.gate_plan(device, plan, _gate_kind(original), preview=False, digest=_digest)
            if plan["plan_sha256"] != expected_plan:
                raise Rejected([execute.PLAN_CHANGED], reason_codes=["plan_changed"])
            if original is not None:
                execute._redeem_preview(runtime, device.name, "undo", original["change_id"], expected_plan,
                                        "plan_changed")
            record, created = _start(runtime, device, request, plan, change,
                                     None if original is None else original["change_id"])
            if not created:
                return record
            tx = exec_linux.Transaction(record["change_id"], change.family, change.path, plan["before_sha256"],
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
                    return execute._finish(runtime, record, "rejected", exc.reasons[0],
                                           reason_codes=list(exc.reason_codes))
                tx.reason = (exc.reason_codes or ["linux_recovery_required"])[0]
            except Exception:
                # a lost session leaves the change to the guard; admin recover decides it from fresh reads
                tx.reason = "linux_session_lost"
            return _outcome(runtime, record, tx)


def undo_request(runtime, original, reason, endpoint_impact):
    if (original.get("status") != "finished" or original.get("result") != "confirmed"
            or "linux_inverse" not in original):
        raise Rejected(["the Linux change has no approved inverse"], reason_codes=["undo_not_applicable"])
    device = runtime.config.devices.get(original["device"])
    if device is None or device.platform != "linux":
        raise Rejected(["the Linux device of the change is no longer configured"], reason_codes=["plan_changed"])
    inverse = original["linux_inverse"]
    request = parse_request(json.dumps(dict(
        device=device.name, table=inverse["table"], op=inverse["op"], key=inverse["key"], changes=inverse["changes"],
        reason=reason, user_request="Undo approved Linux change", request_id="undo-" + original["change_id"],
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
    execute = _execute()
    if data is None:
        return execute._finish(runtime, record, "rejected", "no Linux write was started",
                               reason_code="linux_interrupted_before_write")
    tx = exec_linux.transaction(data)
    change = _stored_change(record)
    try:
        with sessions(runtime, device) as (writer, checker):
            executor = _executor(runtime, device, writer, checker, record, change.path)
            executor.recover(tx, change)
            _clean_leftovers(writer)
    except Rejected as exc:
        tx.reason = (exc.reason_codes or ["linux_recovery_required"])[0]
        record.update(result="unknown", reason_codes=[tx.reason])
        runtime.store.save(record)
        return record
    except Exception:
        record.update(result="unknown", reason_codes=["linux_session_lost"])
        runtime.store.save(record)
        return record
    return _outcome(runtime, record, tx)


# --- doctor --------------------------------------------------------------------------------------------------------

def doctor(runtime, device, report):
    from netops_admin import readiness

    version = None
    reached, access = report.attempt("credentials", lambda: runtime.access_factory(device))
    if not reached:
        report.skip("write account and host key", "check account", "enrollment", "leftover safeguards")
        return readiness._result(report, device, None)
    writer, checker = exec_linux.Session(access), exec_linux.Session(access, check=True)
    reached, found = report.attempt("write account and host key", lambda: identity(writer, checker),
                                    lambda value: "%s %s" % (value[0].get("ID"), netplan.os_version(value[0])))
    offline_only = False
    if reached:
        version = netplan.os_version(found[0])
        try:
            offline_only = nm.supports_os(found[0]) or (found[0].get("ID") == "debian" and linux_network.family(
                found[0], exec_linux.services(writer)) not in LIVE_FAMILIES)
        except Rejected:
            offline_only = True
        detail = ("unprivileged; reads the netplan drop-in sha256 through sudo"
                  if found[0].get("ID") == netplan.SUPPORTED_ID else "unprivileged; reads native drop-in sha256")
        if nm.supports_os(found[0]):
            detail = "unprivileged; reads NetOps VLAN keyfile sha256 through sudo"
        report.add("check account", readiness.OK, detail)
        report.attempt("enrollment", lambda: require_enrollment(runtime, device, writer, checker))

        def leftovers():
            if exec_linux.guards(writer) or exec_linux.staged(writer):
                raise Rejected(["a NetOps safeguard is pending on the device"], reason_codes=["linux_guard_pending"])
        report.attempt("leftover safeguards", leftovers)
    else:
        report.skip("check account", "enrollment", "leftover safeguards")
    result = readiness._result(report, device, version)
    if offline_only and version is not None:
        # a family verified offline only: its operations stay untested also for a version of the profile
        result["firmware_support"] = {table: firmware_support(profile, version, unmeasured_operation=True)
                                      for (platform, table), profile in load_profiles().items() if platform == "linux"}
    return result
