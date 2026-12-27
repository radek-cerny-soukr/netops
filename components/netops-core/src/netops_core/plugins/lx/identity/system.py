"""The operating system and the network manager of a Linux host, decided from the outputs of fixed read commands.

This module has no input or output: a role runs the commands (COMMANDS and MANAGER_READ) in its own way and passes
their exit statuses and outputs here. The Admin runs MANAGER_READ through sudo, the Helper without it.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass

COMMANDS = {
    "os_release": "cat /etc/os-release",
    "debian_version": "cat /etc/debian_version",
    "pve_manager": "dpkg-query -W -f='${db:Status-Status} ${Version}' pve-manager",
    "pve_dir": "test -e /etc/pve",
    "rpi_issue": "test -e /etc/rpi-issue",
}
PROXMOX, DEBIAN, RASPBERRY, UBUNTU, FEDORA = "proxmox-ve", "debian", "raspberry-pi-os", "ubuntu", "fedora"
NETPLAN, NETWORKD, NETWORKMANAGER = "netplan", "networkd", "networkmanager"
IFUPDOWN, IFUPDOWN2 = "ifupdown", "ifupdown2"
# (pve-manager installed, /etc/pve, /etc/rpi-issue) -> system with ID=debian; any other combination is unknown
DEBIAN_SYSTEMS = {(True, True, False): PROXMOX, (False, False, True): RASPBERRY, (False, False, False): DEBIAN}
# VERSION_ID of the systems whose os-release names their version: 26.04 and 45
VERSION_IDS = {UBUNTU: re.compile(r"[0-9]+\.[0-9]+"), FEDORA: re.compile(r"[0-9]+")}
PVE_INSTALLED = re.compile(r"installed (([0-9]+)(?:[.~+-][A-Za-z0-9.~+-]*)?)\n?")

UNITS = ("NetworkManager", "systemd-networkd", "networking")
# One line key=value per answer. systemctl is-active exits 3 or 4 for a unit that does not run (4 also for a unit that
# is not installed; Debian 12 and Ubuntu 22.04 answer 3 there): these are answers, any other one is a failed read,
# which exits 4. networkctl fails while networkd does not run, so it is asked only when it does. The status command of
# netplan is never used here: run as root on Proxmox VE it starts systemd-networkd (measured on 9.3.1).
MANAGER_READ = (
    'export LC_ALL=C; networkd=; for u in ' + " ".join(UNITS) + '; do '
    's=$(systemctl is-active "$u" 2>/dev/null); rc=$?; '
    'case "$rc:$s" in 0:active) ;; 3:inactive|4:inactive|3:failed|4:failed) s=inactive;; *) exit 4;; esac; '
    '[ "$u" != systemd-networkd ] || networkd=$s; printf "%s=%s\\n" "$u" "$s"; done; '
    'if [ "$networkd" = active ]; then l=$(networkctl list --json=short 2>/dev/null) || exit 4; '
    'printf "networkctl=%s\\n" "$l"; fi; '
    'i=no; if command -v dpkg-query >/dev/null 2>&1 && [ -x /usr/sbin/ifreload ]; then i=yes; fi; '
    'printf "ifupdown2=%s\\n" "$i"')


@dataclass(frozen=True)
class System:
    name: str | None = None      # proxmox-ve, debian, raspberry-pi-os, ubuntu or fedora
    version: str | None = None   # the exact version: 9.3.1, 13.8, 26.04.1, 45
    major: str | None = None     # the main version: 9, 13, 26.04, 45
    base: str | None = None      # Proxmox VE only: the exact version of its Debian
    problem: str | None = None   # why the system is unknown

    @property
    def build(self) -> str | None:
        return None if self.name is None else "%s %s" % (self.name, self.version)


@dataclass(frozen=True)
class Host:
    release: dict
    system: System
    manager: str | None


def os_release(text: str) -> dict:
    values = {}
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        name, value = line.split("=", 1)
        if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
            value = value[1:-1]
        values[name] = value
    return values


def os_version(release: dict) -> str | None:
    """Ubuntu names its point release only in VERSION ("24.04.5 LTS (Noble Numbat)"); VERSION_ID is "24.04". Debian
    names it only in /etc/debian_version ("13.7"; VERSION_ID is "13"), which the Admin adds as DEBIAN_VERSION."""
    if release.get("ID") == "debian" and release.get("DEBIAN_VERSION"):
        return release["DEBIAN_VERSION"]
    version = release.get("VERSION", "").split(" ", 1)[0]
    if re.fullmatch(r"[0-9]+(\.[0-9]+){1,3}", version or ""):
        return version
    return release.get("VERSION_ID") or None


def _same_version(release, version_id) -> bool:
    """Whether the number VERSION starts with agrees with VERSION_ID in all of its parts (24.04.5 with 24.04). A
    VERSION without a number says nothing against VERSION_ID."""
    number = re.match(r"[0-9]+(?:\.[0-9]+)*", release.get("VERSION", ""))
    parts = version_id.split(".")
    return number is None or number.group().split(".")[:len(parts)] == parts


def _unknown(problem) -> System:
    return System(problem=problem)


def _package(answer):
    """Whether dpkg-query shows an installed pve-manager: (installed, version, main version), None when unreadable."""
    rc, out = answer
    found = PVE_INSTALLED.fullmatch(out) if rc == 0 else None
    if found:
        return True, found.group(1), found.group(2)
    if (rc == 1 and not out.strip()) or (rc == 0 and out.split(" ", 1)[0].strip() in ("config-files", "not-installed")):
        return False, None, None
    return None


def identify(results) -> System:
    """The system from {key of COMMANDS: (exit status, stdout)}; Ubuntu and Fedora need only os_release."""
    unread = (None, "")
    rc, text = results.get("os_release", unread)
    if rc != 0:
        return _unknown("/etc/os-release cannot be read")
    release = os_release(text)
    name, major = release.get("ID"), release.get("VERSION_ID")
    if name in (UBUNTU, FEDORA):
        if not VERSION_IDS[name].fullmatch(major or ""):
            return _unknown("/etc/os-release names no version of the system")
        if not _same_version(release, major):
            return _unknown("VERSION and VERSION_ID in /etc/os-release contradict each other")
        return System(name, os_version(release), major)
    if name != "debian":
        return _unknown("/etc/os-release names a system that NetOps does not know")
    rc, text = results.get("debian_version", unread)
    found = re.fullmatch(r"([0-9]+)\.[0-9]+\n?", text) if rc == 0 else None
    if found is None or found.group(1) != major:
        return _unknown("/etc/debian_version does not name a point release of the Debian version in /etc/os-release")
    if not _same_version(release, major):
        return _unknown("VERSION and VERSION_ID in /etc/os-release contradict each other")
    debian = text.strip()
    package = _package(results.get("pve_manager", unread))
    if package is None:
        return _unknown("the state of the package pve-manager cannot be read")
    present = []
    for key, path in (("pve_dir", "/etc/pve"), ("rpi_issue", "/etc/rpi-issue")):
        rc = results.get(key, unread)[0]
        if rc not in (0, 1):
            return _unknown("the presence of %s cannot be read" % path)
        present.append(rc == 0)
    installed, version, pve_major = package
    system = DEBIAN_SYSTEMS.get((installed, *present))
    if system is None:
        return _unknown("the package pve-manager, /etc/pve and /etc/rpi-issue contradict each other")
    if system == PROXMOX:
        return System(system, version, pve_major, base=debian)
    return System(system, debian, major)


def manager_states(rc, stdout) -> dict:
    """The answers of MANAGER_READ; ValueError when the read failed or is incomplete."""
    values = dict(line.split("=", 1) for line in stdout.splitlines() if "=" in line) if rc == 0 else {}
    networkctl = values.pop("networkctl", None)
    if (set(values) != {*UNITS, "ifupdown2"} or any(values[unit] not in ("active", "inactive") for unit in UNITS)
            or values["ifupdown2"] not in ("yes", "no")
            or (networkctl is None) != (values["systemd-networkd"] == "inactive")):
        raise ValueError("the network manager read is incomplete")
    try:
        rows = json.loads(networkctl)["Interfaces"] if networkctl is not None else []
        files = tuple(row["NetworkFile"] for row in rows if row.get("NetworkFile"))
        if not all(isinstance(path, str) for path in files):
            raise TypeError
    except (ValueError, KeyError, TypeError, AttributeError):
        raise ValueError("the network manager read is incomplete") from None
    return {**values, "network_files": files}


def manager(states) -> str | None:
    """The one manager of the host's network, None when it cannot be told. Neither a netplan file nor the installed
    netplan package decides: the file networkd uses for an interface shows who wrote its configuration."""
    networkd, files = states["systemd-networkd"] == "active", states["network_files"]
    if states["NetworkManager"] == "active":
        return None if networkd else NETWORKMANAGER
    if networkd:
        for name, prefix in ((NETPLAN, "/run/systemd/network/10-netplan-"), (NETWORKD, "/etc/systemd/network/")):
            if files and all(path.startswith(prefix) for path in files):
                return name
        return None
    if states["networking"] == "active":
        return IFUPDOWN2 if states["ifupdown2"] == "yes" else IFUPDOWN
    return None
