"""The time service on the device (systemd-timesyncd or chrony): its reads and what the transaction needs."""

from __future__ import annotations

import re

from netops_core.api import Rejected

from ..plan import common, ntp
from ..plan.common import TIMESYNCD_FILE
from .reads import _read, _sh, _sudo, guards, own_file, services, staged

NTP_SERVERS = "timedatectl show-timesync -p SystemNTPServers"
# the whole configuration with the files of its confdir directories; /usr/sbin is not in the PATH of every account
CHRONY_CONFIG = "/usr/sbin/chronyd -p"
# whether the main file loads the directory: exactly this argument of confdir, compared as text
CHRONY_INCLUDE = ('test -d "$2" || exit 3; [ -f "$1" ] && [ -r "$1" ] || exit 4; '
                  'awk -v d="$2" \'tolower($1) == "confdir" && NF == 2 && $2 == d {f = 1} '
                  'END {exit f ? 0 : 3}\' "$1"')
# chronyd -p names a sourcedir but omits its files. Only the persistent directory is in the transaction digest.
CHRONY_SOURCES = "/etc/chrony/sources.d"
CHRONY_DHCP = "/run/chrony-dhcp"
# With both directories on one line, check for shadowed file names without reading any DHCP sources.
CHRONY_SOURCES_READ = ('[ -e "$1" ] || exit 0; [ -d "$1" ] && [ -r "$1" ] && [ -x "$1" ] || exit 4; '
                       'if [ -n "$2" ] && [ -e "$2" ]; then [ -d "$2" ] && [ -x "$2" ] || exit 5; fi; '
                       'for f in "$1"/*.sources; do [ -e "$f" ] || continue; '
                       'if [ -n "$2" ] && [ -e "$2/${f##*/}" ]; then exit 5; fi; '
                       'cat -- "$f" || exit 4; echo; done')
# what the transaction takes: the reload of a return, the other files the reload reads (directory, pattern) and the
# drop-in directory Admin may have to create
RELOAD = "systemctl restart systemd-timesyncd"
OTHER_DIRECTORIES = (("/etc/systemd", "timesyncd.conf"), *((directory, "*.conf") for directory in (
    "/etc/systemd/timesyncd.conf.d", "/run/systemd/timesyncd.conf.d", "/usr/lib/systemd/timesyncd.conf.d")))
REMOVABLE_DIRECTORIES = (TIMESYNCD_FILE.rsplit("/", 1)[0],)


def ntp_servers(shell):
    _rc, out = _read(shell, NTP_SERVERS, "timesyncd servers")
    found = re.fullmatch(r"SystemNTPServers=([^\n]*)\n?", out)
    if found is None:
        raise Rejected(["the timesyncd servers read is incomplete"], reason_codes=["linux_read_incomplete"])
    return tuple(found.group(1).split())


def _directives(text):
    return [(words[0].lower(), words[1:]) for words in map(str.split, text.splitlines()) if words]


def _source_files(shell, directives):
    """Validate all directories before reading the fixed path, once even if it occurs on several lines."""
    persistent = mixed = False
    for name, args in directives:
        if name != "sourcedir":
            continue
        paths = {path.rstrip("/") for path in args}
        if not paths or paths - {CHRONY_SOURCES, CHRONY_DHCP}:
            raise common.refuse("linux_read_incomplete", "chrony uses an unsupported sourcedir")
        if CHRONY_SOURCES in paths:
            persistent = True
            mixed |= CHRONY_DHCP in paths
    if not persistent:
        return []
    command = _sh(CHRONY_SOURCES_READ, "netops-chrony-sources", CHRONY_SOURCES, CHRONY_DHCP if mixed else "")
    rc, out = _read(shell, command, "chrony sources", allow=(0, 5))
    if rc == 5:
        raise common.refuse("linux_read_incomplete", "chrony source file precedence is unclear")
    return _directives(out)


def chrony_servers(shell):
    """The configured sources of chrony (server, pool, peer) without the ones DHCP adds, for the plan and for the
    readback. Both accounts read them without sudo; a file the account cannot read is a failed read."""
    _rc, out = _read(shell, CHRONY_CONFIG, "chrony configuration")
    found = _directives(out)
    found += _source_files(shell, found)
    return tuple(dict.fromkeys(args[0] for name, args in found if args and name in ("server", "pool", "peer")))


def _require_include(writer, chrony):
    """Refuse a host whose chrony does not load the directory of the own file; Admin never edits the main file."""
    rc, _out, _err = writer.run(_sudo(CHRONY_INCLUDE, "netops-chrony", chrony.config, chrony.directory))
    if rc == 3:
        raise common.refuse("linux_chrony_include_missing",
                            'chrony does not load {0}; create the directory and add "confdir {0}" to {1} once'.format(
                                chrony.directory, chrony.config))
    if rc != 0:
        raise common.refuse("linux_read_failed", "the chrony include read failed (exit status %s)" % rc)


def validate(writer, change):
    """No answer: the timesyncd drop-in has no validation command."""
    return None


def prepare(device, request, writer, checker, host, verify_file, variant):
    """The change of the own file of the running time service; verify_file(path, data) refuses a file the journal does
    not know. variant is the service whose support was checked: the file, the restart and the evidence of the plan are
    of that one, so a host that answers with another one now is refused."""
    if ntp.variant(services(writer)) != variant:
        raise common.refuse("linux_read_incomplete", "the running time service changed while the plan was prepared")
    if guards(writer) or staged(writer):
        raise common.refuse("linux_guard_pending",
                            "another NetOps safeguard (netops-guard-*) is pending on the device")
    if variant == ntp.TIMESYNCD:
        chrony = None
        before = own_file(writer, TIMESYNCD_FILE)
        servers = ntp_servers(writer)
        common.parse_own("timesyncd", before)
        verify_file(TIMESYNCD_FILE, before)
    else:
        chrony = ntp.chrony_layout(host.system)
        _require_include(writer, chrony)
        before = own_file(writer, chrony.path)
        servers = chrony_servers(writer)
        if servers != chrony_servers(checker):
            raise common.refuse("linux_read_incomplete", "the two accounts read different chrony servers")
        ntp.parse_chrony(before)
        verify_file(chrony.path, before)
    return ntp.change(device, request, before, servers, chrony)


def check_reads(checker, expect):
    """The configured servers the check account reads; an expectation without a service is of systemd-timesyncd."""
    if expect.get("service") != ntp.CHRONY:
        return {"ntp_servers": ntp_servers(checker)}
    rc, _out = _read(checker, "systemctl is-active " + expect["unit"], "chrony service state", allow=(0, 3))
    if rc:
        # an answer, not a failed read: the service does not run
        raise common.refuse("linux_family_unsupported", "chrony is not active")
    return {"ntp_servers": chrony_servers(checker)}
