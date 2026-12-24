"""Every Linux catalogue command runs for an account whose PATH lacks /usr/sbin, as on Debian.

The commands run in a real shell over a directory with the measured program locations of Debian 12 and 13, Ubuntu,
Raspberry Pi OS and Proxmox VE: `bridge` is only in /usr/sbin, every other program is in /usr/bin.
"""
import subprocess

import pytest

from netops_helper import read_policy
from netops_helper.query_catalog import READ_QUERIES

BIN = ("cat", "df", "dpkg-query", "free", "hostname", "ip", "journalctl", "networkctl", "ss", "systemctl", "uname",
       "uptime")
SBIN = ("bridge",)
VALUES = {"interface": "eth0", "service": "ssh.service"}
INVENTORY = {"interfaces": ("eth0",), "services": ("ssh.service",)}


def run(root, command):
    for directory, names in (("usr/bin", BIN), ("usr/sbin", SBIN)):
        (root / directory).mkdir(parents=True)
        for name in names:
            program = root / directory / name
            program.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            program.chmod(0o755)
    (root / "usr/bin/sh").symlink_to("/bin/sh")
    return subprocess.run(["/bin/sh", "-c", command.replace("/usr/sbin/", f"{root}/usr/sbin/")],
                          env={"PATH": f"{root}/usr/bin"}, capture_output=True, text=True, timeout=30)


@pytest.mark.parametrize("query", READ_QUERIES["linux"])
def test_command_is_found_without_sbin_in_path(tmp_path, query):
    parameters = {name: VALUES[name] for name in READ_QUERIES["linux"][query].slots}
    result = run(tmp_path, read_policy.render_read_query("linux", query, parameters, INVENTORY)[1])
    assert result.returncode == 0 and "not found" not in result.stderr, result
    # `system_support` reports the exit status of each of its commands instead of failing.
    assert ":127" not in result.stdout, result


def test_a_program_outside_path_is_detected(tmp_path):
    assert run(tmp_path, "bridge fdb show").returncode == 127
