"""Cisco IOS / IOS XE, NX-OS and Arista EOS configuration captures of the Helper over real fixtures.

The configuration consumers (config_cisco_ios, config_indented) run over the anonymised running configurations of
the repository with the shared dialect rules (netops_core.plugins.cs.disclosure.secret_syntax_cisco): every line comes back and
only secret values change.  The rules themselves are tested in the Core suite (test_secret_syntax_cisco.py).
"""
from __future__ import annotations

from pathlib import Path
import re

import pytest

from netops_core.plugins.cs.disclosure import secret_syntax_cisco as cisco
from netops_core.plugins.ar.read.hcfg import EosStreamRedactor
from netops_core.plugins.cs.read import config_cisco_ios, hcfg
from netops_helper import config_indented, engine

R = cisco.REDACTED
COMPONENTS = Path(__file__).resolve().parents[2]


# ---------------------------------------------------------------------------------------------------------------
# Real fixtures: every line returned, only secret values masked, network facts unchanged
# ---------------------------------------------------------------------------------------------------------------

REAL = {
    "ios": ("netops-helper/tests/fixtures/real/cisco_ios/router-config/iosv-running.out",
            "netops-helper/tests/fixtures/real/cisco_xe/xe-config/iol-xe-router-running.out",
            "netops-admin/tests/fixtures/ios_ios_access_control/iosv/admin-show-running-config__baseline.txt",
            "netops-admin/tests/fixtures/ios_c45/iolxe/show-running-config__exec.txt"),
    "nxos": ("netops-helper/tests/fixtures/real/cisco_nxos/nxos_config_9.3.12/nexus9300v-running.out",
             "netops-admin/tests/fixtures/nxos_9_3_12/show-running-config__baseline.txt"),
    "eos": ("netops-helper/tests/fixtures/real/arista_eos/eos_config_ceos_4.36.1F/running.out",
            "netops-admin/tests/fixtures/eos_4_36_1F/show-running-config__baseline.txt"),
}
# Values of the secret positions of these fixtures (all anonymised); nothing else may change.
SECRET_LINE = re.compile(r"^(?:enable secret|username \S+ .*(?:secret|password)|snmp-server user |"
                         r"snmp-server community |\s*key-string |tacacs-server key|radius-server key)")


def _capture(dialect, data):
    platform = {"ios": "cisco_ios", "nxos": "cisco_nxos", "eos": "arista_eos"}[dialect]
    consumer = engine._ios_family_redactor(platform)
    expected = (config_cisco_ios.StreamRedactor if dialect == "ios" else
                hcfg.NxosStreamRedactor if dialect == "nxos" else
                config_indented.bind_redactor(EosStreamRedactor))
    assert consumer is expected
    redactor = consumer((), "all")
    try:
        redactor.feed(data)
        content, hidden, count = redactor.finish()
    finally:
        redactor.close()
    return content.page(0, content.total)[0], count


@pytest.mark.parametrize("dialect, path", [(dialect, path) for dialect, paths in REAL.items() for path in paths])
def test_real_running_configurations_return_every_line(dialect, path):
    raw = (COMPONENTS / path).read_bytes()
    text, count = _capture(dialect, raw)
    source = raw.decode().splitlines()
    lines = text.splitlines()
    assert len(lines) == len(source)
    changed = [(before, after) for before, after in zip(source, lines) if before != after]
    assert len(changed) <= count
    for before, after in changed:
        assert SECRET_LINE.match(before.lstrip(" ") if dialect != "ios" else before), before
        # The line keeps its keywords: only marker positions differ.
        pattern = "^" + re.escape(after).replace(re.escape(R), r"\S+(?: \S+)*?") + "$"
        assert re.match(pattern, before), (before, after)
    for line in source:
        if re.match(r"\s*(?:ip address|ip route|interface |vlan |description |router |network |neighbor |"
                    r"ntp server|logging |hostname |ip access-list|route-map |switchport )", line):
            assert line in lines, line
