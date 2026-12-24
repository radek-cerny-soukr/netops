"""The Linux query and table `system_support` through the real engine; only the device answer is replaced.

The answers of the systems are the measured ones (2026-12-22, ten virtual machines), reduced to the lines and keys
that decide; interface and file names are generic.
"""
from dataclasses import replace
import json
import subprocess

import pytest

from conftest import _target
from netops_core.plugins.lx.adapter import linux_admin
from netops_core.plugins.lx.identity import system, tested_builds
from netops_core.plugins.lx.read import read_policy_linux
from netops_helper import engine, read_policy
from netops_helper.query_catalog import READ_QUERIES

DEBIAN_13 = 'PRETTY_NAME="Debian GNU/Linux 13 (trixie)"\nVERSION_ID="13"\nVERSION="13 (trixie)"\nID=debian\n'
DEBIAN_12 = 'NAME="Debian GNU/Linux"\nVERSION_ID="12"\nVERSION="12 (bookworm)"\nID=debian\n'
KEYS = ("os_release", "debian_version", "pve_manager", "pve_dir", "rpi_issue", "manager")
COMMAND = read_policy.render_read_query("linux", "system_support", None, {})[1]


def ubuntu(version, main, name):
    return 'NAME="Ubuntu"\nVERSION_ID="%s"\nVERSION="%s LTS (%s)"\nID=ubuntu\nID_LIKE=debian\n' % (main, version, name)


def fedora(version):
    return 'NAME="Fedora Linux"\nVERSION="%s (Server Edition)"\nID=fedora\nVERSION_ID=%s\n' % (version, version)


def manager(units, files=None, ifupdown2="no"):
    """The answer of MANAGER_READ: the units in its order, the network files of networkctl, the ifupdown2 mark."""
    lines = ["%s=%s" % (unit, "active" if on else "inactive") for unit, on in zip(system.UNITS, units, strict=True)]
    if units[1]:
        rows = [{"Name": "lo", "NetworkFile": None}] + [{"Name": "nic0", "NetworkFile": path} for path in files or ()]
        lines.append("networkctl=" + json.dumps({"Interfaces": rows}, separators=(",", ":")))
    return 0, "\n".join([*lines, "ifupdown2=" + ifupdown2]) + "\n"


def answers(release, debian=(1, ""), package=(1, ""), pve=1, rpi=1, network=(0, "")):
    return dict(zip(KEYS, ((0, release), debian, package, (pve, ""), (rpi, ""), network), strict=True))


NATIVE, GENERATED = ["/etc/systemd/network/10-management.network"], ["/run/systemd/network/10-netplan-nic0.network"]
NETWORKD, NETWORKMANAGER, IFUPDOWN = (False, True, False), (True, False, False), (False, False, True)
# name: (answers, (system, version, major, base), network manager, tested operations)
HOSTS = {
    "debian-12.15": (answers(DEBIAN_12, (0, "12.15\n"), network=manager(NETWORKD, NATIVE)),
                     ("debian", "12.15", "12", None), "networkd", 16),
    # A netplan package or an unused YAML file does not appear in the answers: networkd uses its own file.
    "debian-13.7-networkd": (answers(DEBIAN_13, (0, "13.7\n"), network=manager(NETWORKD, NATIVE)),
                             ("debian", "13.7", "13", None), "networkd", 16),
    "debian-13.7-ifupdown": (answers(DEBIAN_13, (0, "13.7\n"), network=manager(IFUPDOWN)),
                             ("debian", "13.7", "13", None), "ifupdown", 10),
    "debian-13.8-netplan": (answers(DEBIAN_13, (0, "13.8\n"), network=manager(NETWORKD, GENERATED)),
                            ("debian", "13.8", "13", None), "netplan", 18),
    "raspberry-13.7": (answers(DEBIAN_13, (0, "13.7\n"), rpi=0, network=manager(NETWORKMANAGER)),
                       (system.RASPBERRY, "13.7", "13", None), "networkmanager", 16),
    # dpkg-query prints no final line feed
    "proxmox-ve-9.3.1": (answers(DEBIAN_13, (0, "13.8\n"), (0, "installed 9.3.1"), pve=0,
                                 network=manager(IFUPDOWN, ifupdown2="yes")),
                         ("proxmox-ve", "9.3.1", "9", "13.8"), "ifupdown2", 14),
    "fedora-45": (answers(fedora("45"), package=(127, ""), network=manager(NETWORKMANAGER)),
                  ("fedora", "45", "45", None), "networkmanager", 16),
    "fedora-44": (answers(fedora("44"), package=(127, ""), network=manager(NETWORKMANAGER)),
                  ("fedora", "44", "44", None), "networkmanager", 14),
    "ubuntu-22.04.5": (answers(ubuntu("22.04.5", "22.04", "Jammy Jellyfish"), (0, "bookworm/sid\n"),
                               network=manager(NETWORKD, GENERATED)),
                       ("ubuntu", "22.04.5", "22.04", None), "netplan", 10),
    "ubuntu-24.04.5": (answers(ubuntu("24.04.5", "24.04", "Noble Numbat"), (0, "trixie/sid\n"),
                               network=manager(NETWORKD, GENERATED)),
                       ("ubuntu", "24.04.5", "24.04", None), "netplan", 18),
    "ubuntu-26.04.1": (answers(ubuntu("26.04.1", "26.04", "Resolute Raccoon"), (0, "forky/sid\n"),
                               network=manager(NETWORKD, GENERATED)),
                       ("ubuntu", "26.04.1", "26.04", None), "netplan", 18),
}


def output(results):
    return "".join("netops:%s\n%s\nnetops:%s:%d\n" % (key, results[key][1], key, results[key][0]) for key in KEYS)


def read(monkeypatch, text):
    def device(_auth, profile, command):
        assert profile == "linux"
        return 0, {"uname -a": "Linux host01 6.12.0-test #1 SMP x86_64 GNU/Linux\n", COMMAND: text}[command]

    monkeypatch.setattr(engine, "read_from_device", device)
    monkeypatch.setattr(engine, "record", lambda *args, **kwargs: None)
    monkeypatch.setattr(engine, "_SSH_PAGE_CACHE", {})
    auth = replace(_target("linux", "system_support"), enabled_queries=("system_support",))
    return engine.switch_read(auth, "system_support")


@pytest.mark.parametrize("name", HOSTS)
def test_measured_systems(monkeypatch, name):
    results, (found, version, major, base), network, count = HOSTS[name]
    result = read(monkeypatch, output(results))
    assert result["ok"] and result["status"] == "ok" and result["coverage"]["complete"], result
    row, = result["records"]
    operations = row.pop("tested_operations")
    assert row == {"system": found, "version": version, "major": major, "base": base, "build": found + " " + version,
                   "network_manager": network, "problem": None, "admin_support": "tested" if count else "untested"}
    assert len(operations) == count
    assert operations == sorted(tested_builds.ADMIN.get((found + " " + version, network), ()))


class Writer:
    """The answers of the same host to the separate commands of the Admin."""

    def __init__(self, results):
        self.answers = {command: results[key] for key, command in system.COMMANDS.items()}
        self.manager = results["manager"]

    def run(self, command, *_args, **_kwargs):
        rc, out = self.manager if "networkctl list" in command else self.answers[command]
        return rc, out, ""


@pytest.mark.parametrize("name", HOSTS)
def test_the_admin_and_the_helper_decide_alike(monkeypatch, name):
    results = HOSTS[name][0]
    row, = read(monkeypatch, output(results))["records"]
    writer = Writer(results)
    host = linux_admin.read_system(writer)[1]
    assert (row["system"], row["version"], row["major"], row["base"], row["build"]) == (
        host.name, host.version, host.major, host.base, host.build)
    assert row["network_manager"] == linux_admin.read_manager(writer)


def test_unknown_system_is_a_complete_answer_with_the_reason(monkeypatch):
    results = answers('ID=alpine\nVERSION_ID=3.20.3\n', package=(127, ""), network=manager(NETWORKMANAGER))
    result = read(monkeypatch, output(results))
    assert result["ok"] and result["coverage"]["complete"]
    row, = result["records"]
    assert row["system"] is row["version"] is row["build"] is None and "does not know" in row["problem"]
    assert (row["network_manager"], row["admin_support"], row["tested_operations"]) == ("networkmanager", "unknown", [])


def test_contradicting_debian_versions_are_unknown(monkeypatch):
    row, = read(monkeypatch, output(answers(DEBIAN_13, (0, "12.15\n"), network=manager(NETWORKD, NATIVE))))["records"]
    assert row["system"] is None and "/etc/debian_version" in row["problem"] and row["admin_support"] == "unknown"


def test_failed_manager_read_keeps_the_system(monkeypatch):
    result = read(monkeypatch, output({**HOSTS["ubuntu-26.04.1"][0], "manager": (4, "")}))
    row, = result["records"]
    assert (row["build"], row["network_manager"], row["admin_support"], row["tested_operations"]) == (
        "ubuntu 26.04.1", None, "unknown", [])
    assert result["status"] == "unparsed" and not result["coverage"]["complete"]
    assert [item["text"] for item in result["unparsed"]] == ["network manager read failed"]


def test_undecided_manager_is_no_failed_read(monkeypatch):
    results = {**HOSTS["ubuntu-26.04.1"][0], "manager": manager(NETWORKD, NATIVE + GENERATED)}
    result = read(monkeypatch, output(results))
    row, = result["records"]
    assert result["ok"] and result["unparsed"] == []
    assert (row["build"], row["network_manager"], row["admin_support"]) == ("ubuntu 26.04.1", None, "unknown")


def test_evidence_of_another_manager_or_system_does_not_count(monkeypatch):
    # Debian 13.7 has evidence with networkd: not with netplan, and not for Raspberry Pi OS 13.7 with networkd.
    debian = HOSTS["debian-13.7-networkd"][0]
    assert ("debian 13.7", "networkd") in tested_builds.ADMIN
    for changed in ({"manager": manager(NETWORKD, GENERATED)}, {"rpi_issue": (0, "")}):
        row, = read(monkeypatch, output({**debian, **changed}))["records"]
        assert (row["version"], row["admin_support"], row["tested_operations"]) == ("13.7", "untested", [])


GOOD = output(HOSTS["proxmox-ve-9.3.1"][0])
PART = "netops:pve_dir\n\nnetops:pve_dir:0\n"


@pytest.mark.parametrize("text", [
    GOOD.replace(PART, ""), GOOD.replace(PART, PART * 2), GOOD.replace("netops:pve_dir:0\n", ""),
    GOOD.replace("netops:pve_dir\n", ""), GOOD.replace("netops:rpi_issue", "x").replace("pve_dir", "rpi_issue"),
    GOOD.replace("netops:pve_dir:0", "netops:pve_dir:"), GOOD.replace("13.8\n", "13.8\nnetops:pve_dir\n"),
    GOOD.split("netops:manager")[0], "banner\n" + GOOD, GOOD + "more\n",
], ids=["missing", "doubled", "no-end", "no-start", "swapped", "no-status", "inside", "cut", "before", "after"])
def test_another_shape_gives_no_row(monkeypatch, text):
    assert GOOD.count(PART) == 1 and text != GOOD
    result = read(monkeypatch, text)
    assert result["records"] == [] and result["status"] == "unparsed" and len(result["unparsed"]) == 1
    assert "13.8" not in json.dumps(result["unparsed"])


def test_the_command_runs_in_a_shell_and_the_failed_manager_does_not_end_it(tmp_path):
    """The command text itself, with /etc moved to a directory and stand-ins for the tools of the host."""
    etc, tools = tmp_path / "etc", tmp_path / "bin"
    etc.mkdir()
    tools.mkdir()
    (etc / "os-release").write_text(DEBIAN_13)
    (etc / "debian_version").write_text("13.8\n")
    (etc / "pve").mkdir()
    for name, body in (("dpkg-query", "printf 'installed 9.3.1'"), ("systemctl", "echo broken; exit 1")):
        (tools / name).write_text("#!/bin/sh\n%s\n" % body)
        (tools / name).chmod(0o755)
    done = subprocess.run(["/bin/sh", "-c", COMMAND.replace("/etc/", str(etc) + "/")], capture_output=True, text=True,
                          timeout=30, env={"PATH": "%s:/usr/bin:/bin" % tools})
    expected = {**HOSTS["proxmox-ve-9.3.1"][0], "manager": (4, "")}
    assert (done.returncode, done.stdout, done.stderr) == (0, output(expected), "")


def test_the_read_policy_accepts_the_exact_command_only():
    template = READ_QUERIES["linux"]["system_support"].command
    assert template == read_policy_linux.SYSTEM_SUPPORT_TEMPLATE and template.format_map({}) == COMMAND
    assert COMMAND == read_policy_linux.SYSTEM_SUPPORT and "sudo" not in COMMAND
    assert all(command in COMMAND for command in system.COMMANDS.values())
    read_policy._validate_query_command("linux", template)
    for index in range(len(template)):
        for changed in (template[:index] + template[index + 1:], template[:index] + "#" + template[index + 1:]):
            with pytest.raises(RuntimeError):
                read_policy._validate_query_command("linux", changed)
    for command in ("uname -a; id", "cat /etc/os-release", COMMAND + "; id", "hostname "):
        with pytest.raises(RuntimeError):
            read_policy._validate_query_command("linux", command)
