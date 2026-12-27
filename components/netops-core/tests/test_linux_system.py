"""The Linux system and network manager decided from measured command outputs (2026-12-22, nine virtual machines).

Each host is the set of answers of the commands of identity.system, reduced to the lines and keys the module reads;
interface and file names are generic. MANAGER_READ runs in a real shell with the measured answers of systemctl and
networkctl.
"""

import json
from pathlib import Path
import shlex
import subprocess

import pytest

from netops_core.plugins.lx.identity import system

DEBIAN_13 = 'PRETTY_NAME="Debian GNU/Linux 13 (trixie)"\nVERSION_ID="13"\nVERSION="13 (trixie)"\nID=debian\n'
DEBIAN_12 = 'NAME="Debian GNU/Linux"\nVERSION_ID="12"\nVERSION="12 (bookworm)"\nID=debian\n'
ABSENT, PRESENT = (1, ""), (0, "")
NO_PACKAGE, NO_DPKG = (1, ""), (127, "")
ACTIVE, STOPPED, MISSING = (0, "active"), (3, "inactive"), (4, "inactive")
SYSTEMCTL_CALLS = ["systemctl is-active NetworkManager", "systemctl is-active systemd-networkd",
                   "systemctl is-active networking"]
NETWORKCTL_CALL = "networkctl list --json=short"


def ubuntu(version, main, name):
    return 'NAME="Ubuntu"\nVERSION_ID="%s"\nVERSION="%s LTS (%s)"\nID=ubuntu\nID_LIKE=debian\n' % (main, version, name)


def fedora(version):
    return 'NAME="Fedora Linux"\nVERSION="%s (Server Edition)"\nID=fedora\nVERSION_ID=%s\n' % (version, version)


def answers(release, debian=ABSENT, package=NO_PACKAGE, pve=ABSENT, rpi=ABSENT):
    return {"os_release": (0, release), "debian_version": debian, "pve_manager": package, "pve_dir": pve,
            "rpi_issue": rpi}


def generated(*names):
    return ["/run/systemd/network/10-netplan-%s.network" % name for name in names]


NATIVE = ["/etc/systemd/network/10-management.network", "/etc/systemd/network/20-data0.network"]
# system: (answers of COMMANDS, (NetworkManager, systemd-networkd, networking), NetworkFile of the interfaces,
#          tools of the host, (build, main version, base), network manager)
HOSTS = {
    "debian-12.15-networkd": (answers(DEBIAN_12, (0, "12.15\n")), (STOPPED, ACTIVE, STOPPED), NATIVE, "dpkg",
                              ("debian 12.15", "12", None), "networkd"),
    "debian-13.7": (answers(DEBIAN_13, (0, "13.7\n")), (MISSING, ACTIVE, MISSING), NATIVE[:1], "dpkg",
                    ("debian 13.7", "13", None), "networkd"),
    "debian-13.7-ifupdown": (answers(DEBIAN_13, (0, "13.7\n")), (MISSING, STOPPED, ACTIVE), None, "dpkg",
                             ("debian 13.7", "13", None), "ifupdown"),
    "debian-13.8-netplan": (answers(DEBIAN_13, (0, "13.8\n")), (MISSING, ACTIVE, MISSING),
                            generated("nic0", "data0", "dport0"), "dpkg", ("debian 13.8", "13", None), "netplan"),
    "proxmox-ve-9.3.1": (answers(DEBIAN_13, (0, "13.8\n"), (0, "installed 9.3.1"), PRESENT),
                         (MISSING, STOPPED, ACTIVE), None, "dpkg ifreload", ("proxmox-ve 9.3.1", "9", "13.8"),
                         "ifupdown2"),
    "fedora-45": (answers(fedora("45"), package=NO_DPKG), (ACTIVE, STOPPED, MISSING), None, "",
                  ("fedora 45", "45", None), "networkmanager"),
    "fedora-44": (answers(fedora("44"), package=NO_DPKG), (ACTIVE, STOPPED, MISSING), None, "",
                  ("fedora 44", "44", None), "networkmanager"),
    "rpios13": (answers(DEBIAN_13, (0, "13.7\n"), rpi=PRESENT), (ACTIVE, STOPPED, MISSING), None, "dpkg",
                ("raspberry-pi-os 13.7", "13", None), "networkmanager"),
    "ubuntu-22.04.5": (answers(ubuntu("22.04.5", "22.04", "Jammy Jellyfish"), (0, "bookworm/sid\n")),
                       (STOPPED, ACTIVE, STOPPED), generated("nic0", "data0"), "dpkg",
                       ("ubuntu 22.04.5", "22.04", None), "netplan"),
    "ubuntu-26.04.1": (answers(ubuntu("26.04.1", "26.04", "Resolute Raccoon"), (0, "forky/sid\n")),
                       (MISSING, ACTIVE, MISSING), generated("eth0"), "dpkg", ("ubuntu 26.04.1", "26.04", None),
                       "netplan"),
}


def networkctl(files):
    rows = [{"Name": "lo", "AdministrativeState": "unmanaged", "NetworkFile": None}]
    return json.dumps({"Interfaces": rows + [{"Name": "nic%d" % index, "NetworkFile": path}
                                             for index, path in enumerate(files)]}, separators=(",", ":"))


def read(tmp_path, units, files=None, tools="dpkg"):
    """Run MANAGER_READ with /bin/sh on stand-ins for the tools of the host; returns its answer and the calls made."""
    bin_dir, log = tmp_path / "bin", tmp_path / "calls"
    bin_dir.mkdir()
    log.touch()

    def tool(name, body):
        path = bin_dir / name
        path.write_text('#!/bin/sh\necho "%s $*" >> %s\n%s\n' % (name, shlex.quote(str(log)), body))
        path.chmod(0o755)
    cases = "".join("%s) echo %s; exit %d;; " % (unit, text, rc)
                    for unit, (rc, text) in zip(system.UNITS, units, strict=True))
    tool("systemctl", 'case "$2" in %s esac' % cases)
    # The networkctl fixture is a single line. Keep cat local so PATH needs no system directories.
    cat = bin_dir / "cat"
    cat.write_text('#!/bin/sh\nIFS= read -r line < "$1" && printf "%s\\n" "$line"\n')
    cat.chmod(0o755)
    listing = tmp_path / "list.json"
    listing.write_text((networkctl(files) if files is not None else "") + "\n")
    tool("networkctl", "cat %s || exit 1; exit %d" % (shlex.quote(str(listing)), 1 if files is None else 0))
    tool("netplan", "exit 0")
    if "dpkg" in tools:
        tool("dpkg-query", "exit 1")
    if "ifreload" in tools:
        tool("ifreload", "exit 0")
    script = system.MANAGER_READ.replace("/usr/sbin/ifreload", shlex.quote(str(bin_dir / "ifreload")))
    done = subprocess.run(["/bin/sh", "-c", script], capture_output=True, text=True, timeout=30,
                          env={"PATH": str(bin_dir)})
    return done.returncode, done.stdout, log.read_text().splitlines()


def assert_manager(tmp_path, units, files, tools, expected):
    rc, out, calls = read(tmp_path, units, files, tools)
    assert rc == 0
    # netplan status would start systemd-networkd on Proxmox VE. Only ask networkctl when networkd runs.
    assert calls == SYSTEMCTL_CALLS + ([NETWORKCTL_CALL] if units[1] == ACTIVE else [])
    assert system.manager(system.manager_states(rc, out)) == expected


@pytest.mark.parametrize("directory", ["plain", "two words", "café", "two cafés"])
@pytest.mark.parametrize(("units", "files", "tools", "expected"), [
    ((MISSING, STOPPED, ACTIVE), None, "ifreload", "ifupdown"),
    ((MISSING, STOPPED, ACTIVE), None, "dpkg ifreload", "ifupdown2"),
    ((MISSING, ACTIVE, MISSING), NATIVE, "dpkg", "networkd"),
])
def test_network_manager_is_independent_of_host_and_path(tmp_path, directory, units, files, tools, expected):
    path = tmp_path / directory
    path.mkdir()
    assert_manager(path, units, files, tools, expected)


@pytest.mark.parametrize("name", HOSTS)
def test_measured_hosts_are_identified(name):
    results, _units, _files, _tools, expected, _manager = HOSTS[name]
    found = system.identify(results)
    assert (found.build, found.major, found.base, found.problem) == (*expected, None)
    assert found.build == "%s %s" % (found.name, found.version)
    # Ubuntu and Fedora are decided by os-release alone, as the Admin asks; the Helper may pass every answer
    if found.name in ("ubuntu", "fedora"):
        assert system.identify({"os_release": results["os_release"]}) == found


@pytest.mark.parametrize("name", HOSTS)
def test_measured_hosts_have_their_network_manager(tmp_path, name):
    _results, units, files, tools, _system, expected = HOSTS[name]
    assert_manager(tmp_path, units, files, tools, expected)


@pytest.mark.parametrize("package", [True, False])
@pytest.mark.parametrize("pve", [True, False])
@pytest.mark.parametrize("rpi", [True, False])
def test_every_combination_of_the_debian_evidence(package, pve, rpi):
    found = system.identify(answers(DEBIAN_13, (0, "13.8\n"), (0, "installed 9.3.1") if package else NO_PACKAGE,
                                    PRESENT if pve else ABSENT, PRESENT if rpi else ABSENT))
    expected = {(True, True, False): "proxmox-ve 9.3.1", (False, False, True): "raspberry-pi-os 13.8",
                (False, False, False): "debian 13.8"}.get((package, pve, rpi))
    assert found.build == expected
    assert (found.problem is None) == (expected is not None)
    if expected is None:
        assert found == system.System(problem=found.problem) and "13.8" not in found.problem


@pytest.mark.parametrize("state", ["config-files 9.3.1", "not-installed ", "not-installed"])
def test_a_removed_proxmox_package_leaves_debian(state):
    assert system.identify(answers(DEBIAN_13, (0, "13.8\n"), (0, state))).build == "debian 13.8"


@pytest.mark.parametrize("changed", [
    {"debian_version": (0, "12.15\n")}, {"debian_version": (0, "trixie/sid\n")}, {"debian_version": (0, "13\n")},
    {"debian_version": (1, "")}, {"pve_manager": (127, "")}, {"pve_manager": (2, "")},
    {"pve_manager": (0, "half-configured 9.3.1")}, {"pve_manager": (0, "installed ")}, {"pve_manager": (1, "text")},
    {"pve_dir": (126, "")}, {"rpi_issue": (255, "")}, {"os_release": (1, "")},
])
def test_an_unproven_debian_is_unknown(changed):
    base = answers(DEBIAN_13, (0, "13.8\n"))
    assert system.identify(base).build == "debian 13.8"
    found = system.identify({**base, **changed})
    assert found.name is found.version is found.build is None and found.problem
    missing = {key: value for key, value in base.items() if key not in changed}
    assert system.identify(missing).name is None, "an answer that was not read proves nothing"


@pytest.mark.parametrize("release", [
    'ID="rhel"\nID_LIKE="fedora"\nVERSION_ID="10.1"\n', 'ID="centos"\nID_LIKE="rhel fedora"\nVERSION_ID="10"\n',
    'ID=alpine\nVERSION_ID=3.22.1\n', 'VERSION_ID="13"\n', "ID=fedora\n", 'ID=ubuntu\nVERSION="26.04.1 LTS"\n'])
def test_another_system_is_unknown(release):
    assert system.identify(answers(release)).build is None


@pytest.mark.parametrize(("release", "build"), [
    ('ID=ubuntu\nVERSION_ID="24.04"\nVERSION="24.04.5 LTS (Noble Numbat)"\n', "ubuntu 24.04.5"),
    ('ID=ubuntu\nVERSION_ID="24.04"\nVERSION="24.04 LTS (Noble Numbat)"\n', "ubuntu 24.04"),
    ('ID=ubuntu\nVERSION_ID="24.04"\nVERSION="26.04.1 LTS (Resolute Raccoon)"\n', None),
    ('ID=ubuntu\nVERSION_ID="24.04"\nVERSION="24.10 (Oracular Oriole)"\n', None),
    # the parts are compared, not the text: 24.04 is no beginning of 24.041
    ('ID=ubuntu\nVERSION_ID="24.04"\nVERSION="24.041 LTS"\n', None),
    ('ID=ubuntu\nVERSION_ID="24.04"\nVERSION="24 LTS"\n', None),
    ('ID=ubuntu\nVERSION_ID="24"\nVERSION="24.04.5 LTS"\n', None),
    ('ID=ubuntu\nVERSION_ID="noble"\nVERSION="24.04.5 LTS"\n', None),
    ('ID=fedora\nVERSION_ID=45\nVERSION="45 (Server Edition)"\n', "fedora 45"),
    ('ID=fedora\nVERSION_ID=45\nVERSION="44 (Server Edition)"\n', None),
    ('ID=fedora\nVERSION_ID=4\nVERSION="45 (Server Edition)"\n', None),
    ('ID=fedora\nVERSION_ID=rawhide\nVERSION="45 (Server Edition)"\n', None),
    # a missing VERSION, or one without a number, is no contradiction
    ('ID=fedora\nVERSION_ID=45\n', "fedora 45"),
    ('ID=fedora\nVERSION_ID=45\nVERSION="Rawhide"\n', "fedora 45"),
])
def test_the_two_versions_of_os_release_agree(release, build):
    found = system.identify({"os_release": (0, release)})
    assert found.build == build and (found.problem is None) == (build is not None)


@pytest.mark.parametrize("name", ["debian-13.7", "rpios13", "proxmox-ve-9.3.1"])
@pytest.mark.parametrize(("version", "consistent"), [
    ("13 (trixie)", True), (None, True), ("trixie", True), ("14 (trixie)", False), ("130", False),
])
def test_debian_version_agrees_with_the_base_before_identifying_the_variant(name, version, consistent):
    results, _units, _files, _tools, expected, _manager = HOSTS[name]
    release = 'ID=debian\nVERSION_ID="13"\n'
    if version is not None:
        release += f'VERSION="{version}"\n'
    found = system.identify({**results, "os_release": (0, release)})
    if consistent:
        assert (found.build, found.major, found.base, found.problem) == (*expected, None)
    else:
        assert found.problem and "VERSION" in found.problem and "VERSION_ID" in found.problem
        assert found == system.System(problem=found.problem)


def test_raspberry_pi_os_and_debian_of_one_version_differ():
    debian, raspberry = (system.identify(answers(DEBIAN_13, (0, "13.7\n"), rpi=rpi)) for rpi in (ABSENT, PRESENT))
    assert debian.version == raspberry.version == "13.7" and debian.build != raspberry.build


@pytest.mark.parametrize(("units", "files", "tools", "expected"), [
    ((ACTIVE, ACTIVE, MISSING), generated("eth0"), "dpkg", None),
    ((MISSING, ACTIVE, MISSING), [*generated("eth0"), NATIVE[0]], "dpkg", None),
    ((MISSING, ACTIVE, MISSING), ["/usr/lib/systemd/network/80-container-host0.network"], "dpkg", None),
    ((MISSING, ACTIVE, MISSING), ["/run/systemd/network/zzzz-default.network"], "dpkg", None),
    ((MISSING, ACTIVE, MISSING), [], "dpkg", None),
    ((MISSING, MISSING, MISSING), None, "dpkg", None),
    (((3, "failed"), (3, "failed"), ACTIVE), None, "dpkg", "ifupdown"),
    # the package is not asked for on a system without dpkg
    ((MISSING, STOPPED, ACTIVE), None, "ifreload", "ifupdown"),
])
def test_an_ambiguous_network_has_no_manager(tmp_path, units, files, tools, expected):
    assert_manager(tmp_path, units, files, tools, expected)


@pytest.mark.parametrize(("units", "count"), [
    (((3, "activating"), ACTIVE, MISSING), 1), ((MISSING, (1, ""), MISSING), 2),
    ((MISSING, ACTIVE, (0, "reloading")), 3)])
def test_any_other_service_answer_is_a_failed_read(tmp_path, units, count):
    rc, out, calls = read(tmp_path, units, generated("eth0"))
    assert calls == SYSTEMCTL_CALLS[:count]
    assert rc == 4
    with pytest.raises(ValueError):
        system.manager_states(rc, out)


def test_a_failed_networkctl_is_a_failed_read(tmp_path):
    rc, out, calls = read(tmp_path, (MISSING, ACTIVE, MISSING), None)
    assert calls == SYSTEMCTL_CALLS + [NETWORKCTL_CALL]
    assert rc == 4
    with pytest.raises(ValueError):
        system.manager_states(rc, out)


@pytest.mark.parametrize("out", [
    "", "NetworkManager=inactive\n", "NetworkManager=inactive\nsystemd-networkd=active\nnetworking=inactive\n"
    "ifupdown2=no\n", "NetworkManager=inactive\nsystemd-networkd=active\nnetworking=inactive\nnetworkctl={\n"
    "ifupdown2=no\n"])
def test_an_incomplete_manager_read_is_an_error(out):
    with pytest.raises(ValueError):
        system.manager_states(0, out)


def test_the_module_has_no_input_or_output():
    source = Path(system.__file__).read_text(encoding="utf-8")
    assert not [name for name in ("subprocess", "socket", "open(", "import os") if name in source]
