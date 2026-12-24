"""Syslog commands of the simulated host (fake_linux): rsyslogd and its service."""

from __future__ import annotations

import re
from pathlib import Path

from fake_linux import FIXTURES, device_path, load_state, save_state

RSYSLOG_CONF = ("# /etc/rsyslog.conf configuration file for rsyslog (abridged)\nmodule(load=\"imuxsock\")\n"
                "$IncludeConfig /etc/rsyslog.d/*.conf\n")
# the include of Debian, Ubuntu and Proxmox VE and the one of Fedora
INCLUDE = re.compile(r'(?m)^(\$IncludeConfig /etc/rsyslog\.d/\*\.conf'
                     r'|include\(file="/etc/rsyslog\.d/\*\.conf" mode="optional"\))$')
# ExecStart of rsyslog.service on Ubuntu 24.04 (rsyslog 8.2312) in the form of systemctl show -p ExecStart --value
# (systemd 255); derived, PROVENANCE.md
RSYSLOG_EXEC = ("{ path=/usr/sbin/rsyslogd ; argv[]=/usr/sbin/rsyslogd -n -iNONE%s ; ignore_errors=no ; "
                "start_time=[Fri 2026-12-04 08:00:01 UTC] ; stop_time=[n/a] ; pid=812 ; code=(null) ; status=0/0 }\n")


def setup(host):
    (host.root / "etc/rsyslog.conf").write_text(RSYSLOG_CONF)


def systemctl(root, account, args):
    if args in (["restart", "rsyslog"], ["try-restart", "rsyslog"]):
        state = load_state(root)
        state["restarts"].append("rsyslog")
        save_state(root, state)
        return 0, "", ""
    if args == ["is-active", "rsyslog"] and load_state(root).get("rsyslog_missing"):
        # a unit that is not installed (rsyslog_missing: the exit status, 4 on Debian 13 and 3 on Debian 12, measured)
        return load_state(root)["rsyslog_missing"], "inactive\n", ""
    if args != ["show", "-p", "ExecStart", "--value", "rsyslog.service"]:
        return None
    # rsyslog_exec: a whole other command line of the unit (a wrapper that starts rsyslogd itself)
    state = load_state(root)
    return 0, state.get("rsyslog_exec") or RSYSLOG_EXEC % state["rsyslog_args"], ""


def rsyslogd(root, account, argv):
    if argv == ["-N1"] or len(argv) == 3 and argv[:2] == ["-N1", "-f"] and not device_path(root, argv[2]).startswith(
            "/etc/rsyslog.d/"):
        # the check of a whole configuration: its main file must exist (rsyslog_invalid: a main file with an error)
        main = Path(argv[2]) if len(argv) == 3 else Path(root) / "etc/rsyslog.conf"
        if not main.exists() or load_state(root).get("rsyslog_invalid") == device_path(root, main):
            return 1, "", (FIXTURES / "rsyslogd-N1-invalid.txt").read_text()
        return 0, "", (FIXTURES / "rsyslogd-N1-valid.txt").read_text()
    if argv[:2] == ["-N1", "-f"] and argv[3:] == ["-o", "/dev/stdout"]:
        return rsyslog_full(root, Path(argv[2]), account)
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
        return rsyslog_full(root, Path(root) / "etc/rsyslog.conf", account)
    return None


def without_path(root, account, argv):
    """rsyslogd without its path: the PATH of an account has no /usr/sbin (Debian and Proxmox VE, measured)."""
    return 127, "", "sh: 1: rsyslogd: not found\n"


def rsyslog_full(root, conf, account):
    """The consolidated configuration of one main file (the BEGIN and END lines and their nesting as rsyslogd 8.2302 to
    8.2604 -o prints them, measured): the files of /etc/rsyslog.d only when the main file includes them, the first one
    innermost. A file the account cannot read is left out without an error (measured with mode 0600)."""
    main_text = conf.read_text()
    out = ["##### BEGIN CONFIG: %s (put on stack)" % device_path(root, conf), *main_text.splitlines()]
    if INCLUDE.search(main_text):
        paths = [path for path in sorted((Path(root) / "etc/rsyslog.d").glob("*.conf"))
                 if account != "check" or path.stat().st_mode & 0o004]
        for path in reversed(paths):
            out += ["##### BEGIN CONFIG: %s (put on stack)" % device_path(root, path), ""]
        for path in paths:
            out += [*path.read_text().splitlines(), "", "##### END   CONFIG: %s" % device_path(root, path)]
    out.append("##### END   CONFIG: %s" % device_path(root, conf))
    return 0, "\n".join(out) + "\n", (FIXTURES / "rsyslogd-N1-valid.txt").read_text()


COMMANDS = {"rsyslogd": without_path, "sbin-rsyslogd": rsyslogd, "systemctl": systemctl}
PROGRAMS = ("rsyslogd", "sbin-rsyslogd")
PATHS = {"/usr/sbin/rsyslogd": "sbin-rsyslogd"}


def handle(root, account, program, args):
    """The answer (exit status, stdout, stderr) of a command of this family, None for any other command."""
    command = COMMANDS.get(program)
    return None if command is None else command(root, account, args)
