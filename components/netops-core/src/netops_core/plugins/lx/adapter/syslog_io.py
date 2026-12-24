"""rsyslog on the device: its reads, its validation and what the transaction needs for its reload and return."""

from __future__ import annotations

import re
import shlex

from netops_core.api import Rejected

from ..plan import common, syslog
from ..plan.common import RSYSLOG_FILE
from .reads import _b64, _read, _sudo, guards, own_file, services, staged

RSYSLOG_ACTIVE = "systemctl is-active rsyslog"
# the command line of the rsyslog service (systemd 255: "{ path=... ; argv[]=... ; ... }" per ExecStart entry)
RSYSLOG_EXEC = "systemctl show -p ExecStart --value rsyslog.service"
RSYSLOG_DEFAULT_CONFIG = syslog.DEFAULT_CONFIG
# the one variable of a service command Admin resolves: Fedora starts rsyslogd -n $SYSLOGD_OPTIONS
OPTIONS_WORD = "$SYSLOGD_OPTIONS"
OPTIONS_FILE = "/etc/sysconfig/rsyslog"
OPTIONS_READ = "cat " + OPTIONS_FILE
# rsyslogd -o marks where each file begins and ends; an included file is inside the file that includes it, and files
# of one include can also be inside each other (Proxmox VE 9.3.1)
CONFIG_MARK = re.compile(r"##### (BEGIN|END  ) CONFIG: (\S+)(?: \(put on stack\))?\s*")
RSYSLOG_ERROR = re.compile(r"/e/([0-9]+)\b")
# what the transaction takes: the reload of a return and the other files the reload reads (directory, pattern)
RELOAD = "systemctl restart rsyslog"
OTHER_DIRECTORIES = (("/etc", "rsyslog.conf"), ("/etc/rsyslog.d", "*"))
# The candidate is validated in a hidden directory under /etc/rsyslog.d: an AppArmor-confined rsyslogd (Ubuntu
# 26.04 enforces its profile) may read configuration only below /etc/rsyslog.conf and /etc/rsyslog.d, so a file in
# /tmp fails with "Permission denied" (error 2104) even for root. A dot name is matched by neither the *.conf include
# of the service nor the digest of the other files.
VALIDATE_RSYSLOG = ('d=$(mktemp -d /etc/rsyslog.d/.netops-validate-XXXXXX) || exit 10; '
                    'trap \'rm -rf -- "$d"\' EXIT; '
                    'printf %s "$1" | base64 -d > "$d/candidate" || exit 11; '
                    + syslog.RSYSLOGD + ' -N1 -f "$d/candidate"')


def _require_empty_options(shell):
    """The service passes no option through SYSLOGD_OPTIONS: every assignment in its file is empty, or there is none."""
    _rc, out = _read(shell, OPTIONS_READ, "rsyslog service options")
    for line in out.splitlines():
        name, assigned, value = line.partition("=")
        if assigned and name.strip() == OPTIONS_WORD[1:] and value.strip() not in ("", '""', "''"):
            raise Rejected(["SYSLOGD_OPTIONS in %s must be empty" % OPTIONS_FILE],
                           reason_codes=["linux_read_incomplete"])


def rsyslog_config(shell):
    """The main configuration file of the rsyslog service: the -f option of its one ExecStart command line, else
    /etc/rsyslog.conf. A command line Admin cannot resolve (several commands, variables, an unreadable option) is
    an incomplete read; only an empty $SYSLOGD_OPTIONS is resolved. A command that is not rsyslogd itself (a wrapper
    or a shell may pass another -f inside) is refused, as the file the service loads cannot be named."""
    from .transaction import OTHER_PATH

    _rc, out = _read(shell, RSYSLOG_EXEC, "rsyslog service command")
    commands = re.findall(r"argv\[\]=([^;]*?) ;", out)
    programs = re.findall(r"(?:^|[{;] )path=(\S+) ;", out)
    found = commands[0].split() if len(commands) == 1 else []
    words = [word for word in found if word != OPTIONS_WORD]
    if len(commands) != 1 or len(programs) != 1 or re.search(r"""[$\\"']""", " ".join(words)):
        raise Rejected(["the rsyslog service command line cannot be resolved"], reason_codes=["linux_read_incomplete"])
    if words != found:
        _require_empty_options(shell)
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
    (its own -f file), or None when that configuration does not include the drop-in. rsyslogd leaves out a file it
    cannot read without an error. The same line in another file is not a line of the drop-in."""
    config = rsyslog_config(shell)
    _rc, out = _read(shell, "%s -N1 -f %s -o /dev/stdout 2>/dev/null" % (syslog.RSYSLOGD, shlex.quote(config)),
                     "rsyslog configuration")
    loaded, files = None, []
    for line in out.splitlines():
        mark = CONFIG_MARK.fullmatch(line)
        if mark is None:
            if files and files[-1] == path and line.startswith('*.* action(type="omfwd" '):
                loaded.append(line)
        elif mark.group(1) == "BEGIN":
            files.append(mark.group(2))
            if mark.group(2) == path and loaded is None:
                loaded = []
        elif files:
            files.pop()
    return None if loaded is None else tuple(loaded)


def validate(writer, change):
    """The answer of rsyslogd -N1 for a new drop-in; None for a removal, which needs no validation."""
    if change.after is None:
        return None
    return writer.run(_sudo(VALIDATE_RSYSLOG, "netops-validate", _b64(change.after)))


def validation_detail(rc, err):
    codes = sorted(set(RSYSLOG_ERROR.findall(err or "")))
    return "rsyslogd -N1 exit status %s%s" % (rc, ", rsyslog error " + " ".join(codes) if codes else "")


def prepare(device, request, writer, checker, host, verify_file):
    """The change of the rsyslog drop-in; verify_file(path, data) refuses a file the journal does not know."""
    syslog.require_active(services(writer))
    if guards(writer) or staged(writer):
        raise common.refuse("linux_guard_pending",
                            "another NetOps safeguard (netops-guard-*) is pending on the device")
    before = own_file(writer, RSYSLOG_FILE)
    model = common.parse_own("rsyslog", before)
    verify_file(RSYSLOG_FILE, before)
    # the return is proven by the same read: a drop-in the service does not load now could not be verified after it
    if rsyslog_loaded(checker, RSYSLOG_FILE) != (
            None if before is None else tuple(syslog.syslog_line(item) for item in model)):
        raise common.refuse("linux_read_incomplete",
                            "the configuration rsyslog loads does not match the NetOps drop-in %s" % RSYSLOG_FILE)
    return syslog.change(device, request, before)


def check_reads(checker, expect):
    return {"rsyslog": checker.run(RSYSLOG_ACTIVE)[1].strip(), "rsyslog_loaded": rsyslog_loaded(checker, RSYSLOG_FILE)}
