"""Linux Auditor fixtures (catalog `linux`): see tests/fixtures/linux/PROVENANCE.md.

The identity sources (os-release, kernel release) are the real captures stored with the Helper
fixtures. Every other source is a synthetic answer of a hardened host (clean.json); the per-rule
variants in variants.json change it into a positive, a negative and a not-evaluated case.
`python3 tests/support/linux_fixtures.py` regenerates tests/fixtures/rules/linux.*; the test suite
checks that the committed files equal this output. The module imports no product code.
"""
from __future__ import annotations

import json
import re
import shlex
import subprocess
import sys
from pathlib import Path

TESTS = Path(__file__).resolve().parents[1]
FIXTURES = TESTS / "fixtures" / "linux"
RULE_FIXTURES = TESTS / "fixtures" / "rules"
HELPER_SCENARIOS = TESTS.parents[1] / "netops-helper" / "tests" / "fixtures" / "real" / "scenarios"
IDENTITIES = {
    "ubuntu-24.04.5": "linux_ubuntu_24.04.5.json",
    "debian-13.7": "linux_debian13_batch_b.json",
    "pve-debian-13.7": "linux_proxmox_batch_b.json",
}
DEFAULT_IDENTITY = "ubuntu-24.04.5"
CASES = ("positive", "negative", "not-evaluated")
MAGIC = "# netops-linux-snapshot 1"
# Source order and commands; l1_linux.SOURCES must list the same names and commands (checked by a test).
COMMANDS = {
    "os-release": "cat /etc/os-release",
    "kernel": "uname -r",
    "sshd": "sudo -n /usr/sbin/sshd -T",
    "passwd": "getent passwd",
    "group": "getent group",
    "passwd-status": "sudo -n /usr/bin/passwd -S -a",
    "sudoers": "sh -c 'p=$(command -v cvtsudoers || command -v cvtsudoers.ws) ||"
               " { echo \"cvtsudoers: command not found\" >&2; exit 1; };"
               " exec sudo -n \"$p\" -f sudoers /etc/sudoers'",
    "sudoers-files": "sudo -n /usr/bin/find /etc/sudoers /etc/sudoers.d -maxdepth 1 -ls",
    "timedatectl": "timedatectl show",
    "timesync": "timedatectl show-timesync --all",
    "chrony": "sh -c 'out=$(chronyc -n sources </dev/null 2>/dev/null); rc=$?; printf \"%s\\n\" \"$out\"; exit $rc'",
    "rsyslog": "grep -rsHZ -e '' /etc/rsyslog.conf /etc/rsyslog.d",
    "journald": "systemd-analyze cat-config systemd/journald.conf",
    "journal-dir": "stat -c %F /var/log/journal",
    "nft": "sudo -n /usr/sbin/nft list ruleset",
    "iptables-legacy": "sudo -n /usr/sbin/iptables-legacy-save",
    "pve-firewall": "sudo -n /usr/sbin/pve-firewall status",
    "snmpd": "sudo -n /usr/bin/cat /etc/snmp/snmpd.conf",
    "listeners": "sudo -n /usr/bin/ss -lntupH",
    "unit-files": "systemctl list-unit-files --type=service,timer --no-legend --no-pager",
    "running": "systemctl list-units --type=service --state=running --no-legend --no-pager --plain",
    "sysctl": "/usr/sbin/sysctl -e net.ipv4.ip_forward net.ipv6.conf.all.forwarding"
              " net.ipv4.conf.all.accept_redirects net.ipv4.conf.default.accept_redirects"
              " net.ipv6.conf.all.accept_redirects net.ipv6.conf.default.accept_redirects"
              " net.ipv4.conf.all.send_redirects net.ipv4.conf.default.send_redirects"
              " net.ipv4.conf.all.accept_source_route net.ipv4.conf.default.accept_source_route"
              " net.ipv6.conf.all.accept_source_route net.ipv6.conf.default.accept_source_route"
              " net.ipv4.conf.all.rp_filter net.ipv4.conf.default.rp_filter",
    "rp-filter": "/usr/sbin/sysctl -a -r '[./]rp_filter$'",
    "apt-upgradable": "apt list --upgradable",
    "apt-lists": "stat -c %Y /var/lib/apt/lists",
    "apt-config": "apt-config dump",
    "reboot-required": "stat -c %n /var/run/reboot-required",
    "clock": "date -u +%s",
    "dnf-security": "sh -c 'd=$(mktemp -d) || exit 1; trap \"rm -rf \\\"$d\\\"\" EXIT; export HOME=\"$d\""
                    " XDG_CACHE_HOME=\"$d/cache\" XDG_STATE_HOME=\"$d/state\";"
                    " dnf -q --cacheonly updateinfo list --security --json'",
    "dnf-lists": "stat -c %Y /var/cache/libdnf5/updates-????????????????/repodata/repomd.xml",
    "dnf-automatic": "sh -c 'n=0; for d in /usr/share/dnf5/dnf5-plugins/automatic.conf.d /etc/dnf/automatic.conf.d; do"
                     " [ ! -d \"$d\" ] || { [ -r \"$d\" ] && [ -x \"$d\" ]; } || exit 1; done;"
                     " for f in /usr/share/dnf5/dnf5-plugins/automatic.conf"
                     " /usr/share/dnf5/dnf5-plugins/automatic.conf.d/*.conf /etc/dnf/dnf5-plugins/automatic.conf"
                     " /etc/dnf/automatic.conf /etc/dnf/automatic.conf.d/*.conf; do"
                     " [ -e \"$f\" ] || [ -L \"$f\" ] || continue; [ -f \"$f\" ] && [ -r \"$f\" ] || exit 1;"
                     " awk \"/^[ \\t]*\\[/ {s=\\$0} s ~ /^[ \\t]*\\[commands\\]/ &&"
                     " /^[ \\t]*apply_updates[ \\t]*=/\" \"$f\" || exit 1; n=$((n+1)); done; echo \"read=$n\"'",
    "dnf-reboot": "sh -c 'd=$(mktemp -d) || exit 1; trap \"rm -rf \\\"$d\\\"\" EXIT; export HOME=\"$d\""
                  " XDG_CACHE_HOME=\"$d/cache\" XDG_STATE_HOME=\"$d/state\";"
                  " dnf --cacheonly --disablerepo=\"*\" needs-restarting -r; printf \"\\nrc=%s\\n\" \"$?\"'",
}
# The sources that the collector reads only on Fedora.
FEDORA_ONLY = tuple(name for name in COMMANDS if name.startswith("dnf-"))
# What the fake transport writes on standard error for each class (only the class is kept).
STDERR_TEXT = {
    "none": "",
    "command-missing": "sudo: the-command: command not found\n",
    "file-missing": "stat: cannot statx '/var/run/reboot-required': No such file or directory\n",
    "denied": "sudo: a password is required\n",
    "other": "Failed to query server: Connection refused\n",
}


def command_key(command):
    """The argument vector of a source command, as one string (the shell recipe sees the same)."""
    return " ".join(shlex.split(command))


def run_rsyslog(root, command=None):
    """The answer of the rsyslog source for the files under root, run by the real shell and grep."""
    command = (command or COMMANDS["rsyslog"]).replace("/etc/rsyslog", "etc/rsyslog")
    done = subprocess.run(["sh", "-c", "env LC_ALL=C " + command], cwd=root, capture_output=True, timeout=30)
    output = done.stdout
    if done.returncode == 2 and b"BusyBox" in done.stderr and b"unrecognized option: Z" in done.stderr:
        # The Alpine test image has only BusyBox grep. Keep its file order, line bytes and status,
        # supplying the missing -Z delimiter from the known fixture paths. Never guess at a colon.
        assert command == COMMANDS["rsyslog"].replace("/etc/rsyslog", "etc/rsyslog")
        plain = command.replace("-rsHZ", "-rsH")
        done = subprocess.run(["sh", "-c", "env LC_ALL=C " + plain], cwd=root, capture_output=True, timeout=30)
        paths = [bytes(p.relative_to(root)) for p in (root / "etc").rglob("*") if p.is_file()]
        names = b"|".join(map(re.escape, sorted(paths, key=len, reverse=True)))
        output = re.sub(rb"(?m)^(" + names + b"):", lambda m: m[1] + b"\0", done.stdout)
    return done.returncode, re.sub(rb"(?m)^(?=etc/)", b"/", output), done.stderr


def _load(name):
    return json.loads((FIXTURES / name).read_text(encoding="utf-8"))


def variants():
    return _load("variants.json")


def identity_sources(identity=DEFAULT_IDENTITY):
    scenario = json.loads((HELPER_SCENARIOS / IDENTITIES[identity]).read_text(encoding="utf-8"))
    environment = scenario["environment"]
    release = environment["os_release"]
    if isinstance(release, dict):
        release = release["stdout"]
    # Derived: the third field of the captured `uname -a` is the `uname -r` answer.
    kernel = environment["version"]["stdout"].split()[2] + "\n"
    return {"os-release": {"rc": 0, "stderr": "none", "text": release},
            "kernel": {"rc": 0, "stderr": "none", "text": kernel}}


def sources(rule=None, case=None, identity=DEFAULT_IDENTITY):
    merged = {**identity_sources(identity), **_load("clean.json")}
    if rule is not None:
        for name, change in variants()[rule][case].items():
            if change is None:
                merged.pop(name)
            elif "replace" in change:
                text = merged[name]["text"]
                for old, new in change["replace"]:
                    if text.count(old) != 1:
                        raise ValueError("%s %s: %r is not unique in %s" % (rule, case, old, name))
                    text = text.replace(old, new)
                merged[name] = {**merged[name], "text": text}
            else:
                merged[name] = change
    if rule == "logging.no-remote":
        # The stored form of a continued comment, a blank terminator and a single comment.
        prefix = "/etc/rsyslog.d/60-remote.conf"
        rows = {"positive": ["#\\", "#"], "negative": ["#\\", ""], "not-evaluated": ["#"]}
        markers = "".join(f"{prefix}:{row}\n" for row in rows[case])
        merged["rsyslog"]["text"] = merged["rsyslog"]["text"].replace(prefix, markers + prefix)
    return {name: merged[name] for name in COMMANDS if name in merged}


# Measured on Fedora 45 and 44 (dnf5 5.4.6 and 5.4.1); the address of the vendor article is left out.
REBOOT_NONE = ("No core libraries or services have been updated since boot-up.\nReboot should not be necessary.\n"
               "\nrc=0\n")
REBOOT_PENDING = ("Core libraries or services have been updated since boot-up:\n  * glibc\n\n"
                  "Reboot is required to fully utilize these updates.\n\nrc=1\n")
FEDORA_TIMERS = ("dnf-automatic.timer                          alias           -\n"
                 "dnf-makecache.timer                          enabled         enabled\n"
                 "dnf5-automatic.timer                         enabled         disabled\n"
                 "dnf5-makecache.timer                         alias           -\n")


def fedora_sources(version="45", **changes):
    """A Fedora host without a finding of the package rules; a change replaces the text or the whole source."""
    def answer(text):
        return {"rc": 0, "stderr": "none", "text": text}

    merged = {**identity_sources(), **_load("clean.json")}
    merged["os-release"] = answer('NAME="Fedora Linux"\nVERSION="%s (Server Edition)"\nID=fedora\nVERSION_ID=%s\n'
                                  % (version, version))
    merged["unit-files"] = answer(merged["unit-files"]["text"] + FEDORA_TIMERS)
    for name in ("apt-upgradable", "apt-lists", "apt-config"):
        merged[name] = {"rc": 127, "stderr": "command-missing", "text": ""}
    merged["reboot-required"] = {"rc": 1, "stderr": "file-missing", "text": ""}
    merged.update({"dnf-security": answer("[]\n"), "dnf-reboot": answer(REBOOT_NONE),
                   "dnf-lists": answer("%d\n" % (int(merged["clock"]["text"]) - 3600)),
                   "dnf-automatic": answer("apply_updates = no\napply_updates = yes\nread=2\n")})
    for name, change in changes.items():
        name = name.replace("_", "-")
        if change is None:
            merged.pop(name)
        else:
            merged[name] = answer(change) if isinstance(change, str) else change
    return {name: merged[name] for name in COMMANDS if name in merged}


def intent(rule):
    return variants()[rule].get("intent", {})


def merged_intent():
    result = {}
    for item in variants().values():
        result.update(item.get("intent", {}))
    return result


def snapshot_text(items):
    blocks = [MAGIC + "\n"]
    for name, item in items.items():
        body = item["text"]
        if body and not body.endswith("\n"):
            body += "\n"
        blocks.append("### netops-linux %s rc=%d stderr=%s\n%s" % (name, item["rc"], item["stderr"], body))
    return "".join(blocks)


def rule_fixture(rule, case):
    return snapshot_text(sources(rule, case))


def write_all():
    for rule in variants():
        folder = RULE_FIXTURES / ("linux." + rule)
        folder.mkdir(parents=True, exist_ok=True)
        for case in CASES:
            (folder / (case + ".conf")).write_text(rule_fixture(rule, case), encoding="utf-8")


if __name__ == "__main__":
    write_all()
    sys.exit(0)
