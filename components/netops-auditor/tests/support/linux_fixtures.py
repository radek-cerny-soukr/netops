"""Linux Auditor fixtures (catalog `linux`): see tests/fixtures/linux/PROVENANCE.md.

The identity sources (os-release, kernel release) are the real captures stored with the Helper
fixtures. Every other source is a synthetic answer of a hardened host (clean.json); the per-rule
variants in variants.json change it into a positive, a negative and a not-evaluated case.
`python3 tests/support/linux_fixtures.py` regenerates tests/fixtures/rules/linux.*; the test suite
checks that the committed files equal this output. The module imports no product code.
"""
from __future__ import annotations

import json
import shlex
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
    "sudoers": "sudo -n /usr/bin/cvtsudoers -f sudoers /etc/sudoers",
    "sudoers-files": "sudo -n /usr/bin/find /etc/sudoers /etc/sudoers.d -maxdepth 1 -ls",
    "timedatectl": "timedatectl show",
    "timesync": "timedatectl show-timesync --all",
    "chrony": "chronyc -n sources",
    "rsyslog": "grep -rsHv -e '^[[:space:]]*#' -e '^[[:space:]]*$' /etc/rsyslog.conf /etc/rsyslog.d",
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
}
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
