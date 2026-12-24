"""Reads and validations of a Linux device over the two accounts: the commands, their parsing and the netplan checks.

The reads and the validation of NTP and syslog are in ntp_io and syslog_io, which import this module.
"""

from __future__ import annotations

import base64
import ipaddress
import json
import re
import shlex

from netops_core.api import Rejected

from ..identity import system
from ..plan import common as model

SHA256_LINE = re.compile(r"([0-9a-f]{64})(?:\s+.*)?")

OS_RELEASE = "cat /etc/os-release"
SESSION = "printf '%s\\n' \"$SSH_CONNECTION\""
# netplan is /usr/sbin/netplan, outside the PATH of an account on Debian (a bare name exits 127)
STATUS = "/usr/sbin/netplan status --all --format json"
NETWORKCTL = "networkctl list --json=short"
# differences between the netplan configuration and the running system (netplan 1.1); root reads the 0600 files
NETPLAN_DIFF = "sudo -n /usr/sbin/netplan status --diff-only --format json"
LINKS = "ip -j -d link show"
ADDRESSES = "ip -j addr show"
# the main table, where Admin keeps its routes
ROUTES = "ip -j route show"
# the routes of every table (policy routing, VRF), which decide what a change may touch
ALL_ROUTES = "ip -4 -j route show table all"
ALL_ROUTES6 = "ip -6 -j route show table all"
CLOCK = "date +%s"
GUARDS = "systemctl list-timers --all --output=json 'netops-guard-*'"
# chrony is chronyd on Fedora; on Debian, Ubuntu and Proxmox VE chronyd is an alias and both names are active. For the
# time services an answer is active with exit status 0, or inactive or failed with 3 or 4 (a unit that is not installed
# is inactive with either one, by the version of systemd); anything else is a failed query, never an inactive service
UNDETERMINED = "undetermined"
SERVICES = ("for u in systemd-networkd NetworkManager rsyslog; do "
            "printf '%s=%s\\n' \"$u\" \"$(systemctl is-active \"$u\" 2>/dev/null)\"; done; "
            "for u in systemd-timesyncd chrony chronyd; do s=$(systemctl is-active \"$u\" 2>/dev/null); "
            "case \"$?:$s\" in 0:active|[34]:inactive|[34]:failed) ;; *) s=" + UNDETERMINED + ";; esac; "
            "printf '%s=%s\\n' \"$u\" \"$s\"; done; "
            "if test -d /etc/pve; then echo pve=yes; else echo pve=no; fi")
IFUPDOWN = ("sh -c 'for f in /etc/network/interfaces /etc/network/interfaces.d/*; do "
            "[ -f \"$f\" ] && cat -- \"$f\"; done; exit 0'")
STAGED = "sudo -n /bin/sh -c 'ls -1 -- /var/lib/netops-admin 2>/dev/null; exit 0'"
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
    'chmod 600 -- "$d"/*/netplan/*.yaml 2>/dev/null; '
    '/usr/sbin/netplan generate --root-dir "$d" >/dev/null; rc=$?; '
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
    'chmod 600 -- "$d"/*/netplan/*.yaml 2>/dev/null; '
    '/usr/sbin/netplan generate --root-dir "$d" >/dev/null 2>&1 || exit 13; '
    'for f in "$d/run/systemd/network"/10-netplan-*; do [ -f "$f" ] || continue; '
    'printf "generated %s %s\\n" "${f##*/}" "$(sha256sum < "$f" | cut -d" " -f1)"; done; '
    'sudo -n /bin/sh -c \'for f in /run/systemd/network/10-netplan-*; do [ -f "$f" ] || continue; '
    'printf "running %s %s\\n" "${f##*/}" "$(sha256sum < "$f" | cut -d" " -f1)"; done\' || exit 14')


def _sudo(script, label, *args):
    return " ".join(["sudo", "-n", "/bin/sh", "-c", shlex.quote(script), label, *map(shlex.quote, args)])


# runs an empty script through the same shell and sudo as the confirmation of a change
SUDO_PROBE = _sudo("exit 0", "netops-probe")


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


def all_routes(shell):
    """The IPv4 and the IPv6 routes of every routing table; the one read of all network managers."""
    found = []
    for command, what in ((ALL_ROUTES, "IPv4 routes"), (ALL_ROUTES6, "IPv6 routes")):
        rows = _json(shell, command, what)
        if not isinstance(rows, list) or not all(isinstance(row, dict) and "dst" in row for row in rows):
            raise Rejected(["the %s read is incomplete" % what], reason_codes=["linux_read_incomplete"])
        found.append(rows)
    return tuple(found)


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
    """The states of the services. chrony stands for both names of its service: active when one of them is, else
    UNDETERMINED when one of them could not be asked. Only the time services have that state."""
    _rc, out = _read(shell, SERVICES, "service states")
    values = dict(line.split("=", 1) for line in out.splitlines() if "=" in line)
    if set(values) != {"systemd-networkd", "NetworkManager", "systemd-timesyncd", "chrony", "chronyd", "rsyslog",
                       "pve"}:
        raise Rejected(["the service states read is incomplete"], reason_codes=["linux_read_incomplete"])
    names = (values["chrony"], values.pop("chronyd"))
    values["chrony"] = next((state for state in ("active", UNDETERMINED) if state in names), names[0])
    return values


def ifupdown(shell):
    _rc, out = _read(shell, IFUPDOWN, "ifupdown files")
    names = set()
    for line in out.splitlines():
        words = line.split("#", 1)[0].split()
        if len(words) >= 2 and (words[0] in ("iface", "auto") or words[0].startswith("allow-")):
            names.update(words[1:2] if words[0] == "iface" else words[1:])
    return frozenset(names)


def network_files(shell):
    """The file systemd-networkd uses for each interface that has one. Ubuntu 22.04 (systemd 249) does not print the
    administrative state, which is not needed here."""
    data = _json(shell, NETWORKCTL, "networkctl list")
    rows = data.get("Interfaces") if isinstance(data, dict) else None
    if not isinstance(rows, list) or not all(
            isinstance(row, dict) and isinstance(row.get("Name"), str)
            and isinstance(row.get("NetworkFile") or "", str) for row in rows):
        raise Rejected(["the networkctl interface list is incomplete"], reason_codes=["linux_read_incomplete"])
    return {row["Name"]: row["NetworkFile"] for row in rows if row.get("NetworkFile")}


def _netplan_host(services, files):
    """Whether netplan manages the network by the rule of the enrollment. Only then a netplan command runs: elsewhere
    netplan status can change the host (as root on Proxmox VE it starts systemd-networkd)."""
    return system.manager({"NetworkManager": services["NetworkManager"], "networking": "inactive", "ifupdown2": "no",
                           "systemd-networkd": services["systemd-networkd"],
                           "network_files": tuple(files.values())}) == system.NETPLAN


def facts(writer, checker) -> model.Facts:
    """Fresh reads of the write account; the check account names its own session for the management protection."""
    from . import ntp_io

    release = model.os_release(_read(writer, OS_RELEASE, "os-release")[1])
    sessions = (session_pair(writer), session_pair(checker))
    management = {client: route_get(writer, client) for client, _server in sessions}
    values = services(writer)
    files = network_files(writer) if values.get("systemd-networkd") == "active" else {}
    status = _json(writer, STATUS, "netplan status") if _netplan_host(values, files) else {}
    routes = _json(writer, ROUTES, "routes")
    if not isinstance(routes, list) or not all(isinstance(row, dict) for row in routes):
        raise Rejected(["the routes read is incomplete"], reason_codes=["linux_read_incomplete"])
    found = model.Facts(
        os_release=release, sessions=sessions, management=management, status=status if isinstance(status, dict) else {},
        links=_json(writer, LINKS, "links"), addresses=_json(writer, ADDRESSES, "addresses"),
        routes=routes, services=values, ifupdown=ifupdown(writer),
        files={path: own_file(writer, path) for path in model.OWN_FILES.values()}, guards=guards(writer),
        staged=staged(writer),
        ntp_servers=ntp_io.ntp_servers(writer) if values.get("systemd-timesyncd") == "active" else (),
        extra={"network_files": files, "all_routes": sum(all_routes(writer), []),
               "management_devices": {route["dev"] for route in management.values() if route.get("dev")}})
    return found


NETPLAN_LOCATION = re.compile(r"(?m)^(?:\S*/)?([^/\s:]+\.yaml):([0-9]+):([0-9]+): ")


def validation_detail(family, rc, err, path):
    """Where the validator failed, never what it printed: netplan prints the offending source line and values of the
    other files (which may hold secrets), so only the file name, the line and the exit status are kept."""
    from . import syslog_io

    if family == "netplan":
        found = NETPLAN_LOCATION.search(err or "")
        own = path.rsplit("/", 1)[1]
        where = ("no location reported" if found is None else "%s line %s" % (
            "the NetOps drop-in" if found.group(1) == own else "file " + found.group(1), found.group(2)))
        return "netplan generate exit status %s, %s" % (rc, where)
    return syslog_io.validation_detail(rc, err)


def validate(writer, change):
    """Validate before the write: netplan generate in a private root with the other netplan files (as the write
    account, without root rights) also for a removal of the own drop-in, and rsyslogd -N1 for a new rsyslog drop-in;
    an invalid candidate is refused without a write. Returns the digest of the other netplan files."""
    from . import ntp_io, syslog_io

    if change.family == "netplan":
        answer = writer.run(_sh(VALIDATE_NETPLAN, "netops-validate", change.path,
                                "" if change.after is None else _b64(change.after)))
    else:
        answer = {"timesyncd": ntp_io, "rsyslog": syslog_io}[change.family].validate(writer, change)
    if answer is None:
        return None
    rc, out, err = answer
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
