"""Network-fact canaries in configuration reads: the inputs and the configuration read that returns them.

Shared by test_disclosure_strict_canaries.py (the current standard read, then the strict view) and
support/freeze_fact_canaries_1_0_17.py (the read of the released 1.0.17, which froze what that release showed in
fixtures/disclosure-strict/fact-canaries-1.0.17.json).  ``capture`` only uses functions both trees have, so it runs
with whichever ``netops_helper`` is on the path.  The configuration bodies are the ones of
test_network_fact_canaries.py plus interface lines that every allowlist of 1.0.17 kept; every value is synthetic.
"""
from __future__ import annotations

from netops_helper import configuration as config_host
from pathlib import Path

REPOSITORY = Path(__file__).resolve().parents[3]
FIXTURES = Path(__file__).resolve().parent / "fixtures"
BASES = {
    "exos": REPOSITORY / "tests/v1/fixtures/exos_clean.conf",
    "junos": FIXTURES / "real/juniper_junos_els/junos_config_vjunosswitch_26.2R1.7/config_display_set_admin.out",
    "fortios": REPOSITORY / "tests/v1/fixtures/fortios_clean.conf",
}
# The identity the configuration read of fortios_clean.conf names (it selects the field policy).
FORTIOS_FIRMWARE = ("FortiGate-60F", "7.6.8", "3744")

# (name, platform, configuration body, facts)
CASES = (
    ("ios-static-route-and-ntp", "ios", "ip route 0.0.0.0 0.0.0.0 192.0.2.254\nntp server 192.0.2.123\n",
     ("192.0.2.254", "192.0.2.123")),
    ("ios-interface", "ios", "interface GigabitEthernet0/1\n description uplink-core-1\n ip address 192.0.2.17 "
     "255.255.255.240\n no shutdown\n", ("GigabitEthernet0/1", "uplink-core-1", "192.0.2.17")),
    ("nxos-logging-host", "nxos", "logging server 192.0.2.55 5 use-vrf management\n", ("192.0.2.55",)),
    ("nxos-interface", "nxos", "interface Ethernet1/1\n  description uplink-core-2\n  switchport access vlan 20\n",
     ("Ethernet1/1", "uplink-core-2", "vlan 20")),
    ("eos-interface", "eos", "interface Ethernet1\n   description uplink-core-3\n   switchport access vlan 20\n",
     ("Ethernet1", "uplink-core-3", "vlan 20")),
    ("exos-ospf-vlan", "exos", "configure ospf add vlan v-uplink area 0.0.0.0\n", ("v-uplink",)),
    ("junos-security-policy", "junos",
     "set security policies from-zone trust to-zone untrust policy allow-web match source-address any\n",
     ("allow-web",)),
    ("fortios-policy-name", "fortios",
     'config firewall policy\n    edit 7\n        set name "allow-lan-wan"\n        set srcaddr "lan-users"\n'
     '    next\nend\n', ("allow-lan-wan", "lan-users")),
    # fortios_clean.conf: set hostname "fw-example", edit "wan1" with set ip 192.0.2.1 255.255.255.0
    ("fortios-hostname-and-address", "fortios", "", ("fw-example", "wan1", "192.0.2.1")),
    ("fabric-engine-vrf-and-isid", "fabric_engine",
     'ip vrf blue-vrf vrfid 2\nvlan create 20 name "users" type port-mstprstp 0\nvlan i-sid 20 1000020\n',
     ("blue-vrf", "1000020")),
    ("ruckus-vlan-pool", "ruckus",
     "show config\nWLAN Service:\n  SSID= users\nVLAN Pooling:\n  Name= pool-users\n  VLANs= 20,30\n"
     "DHCP Server:\n  Pool Start= 192.0.2.10\n", ("pool-users", "20,30", "192.0.2.10")),
)


def _stream(redactor, text):
    try:
        redactor.feed(text.encode("utf-8"))
        content, _, _ = redactor.finish()
    finally:
        redactor.close()
    return content.page(0, content.total)[0]


def capture(platform: str, body: str) -> str:
    """The text the configuration read of the platform stores for a device configuration with this body (the
    framing of test_secret_class_canaries.config_capture)."""
    from netops_core.plugins.cs.read import config_cisco_ios, hcfg
    from netops_helper import config_indented, sanitize
    from netops_core.plugins.xt.disclosure import config_exos, config_fabric_engine_adapter
    from netops_core.plugins.ft.disclosure import config_fortios
    from netops_helper import configuration
    from netops_core.plugins.ar.read.hcfg import EosStreamRedactor
    from netops_core.plugins.ju.read.config_junos_adapter import JunosSetRedactor
    if platform == "ios":
        return _stream(config_cisco_ios.StreamRedactor((), "all"),
                       "Building configuration...\n\nCurrent configuration : 512 bytes\n!\nversion 15.9\n!\n"
                       + body + "!\nend\n")
    if platform == "nxos":
        return _stream(hcfg.NxosStreamRedactor((), "all"),
                       "\n!Command: show running-config\n!Time: Sat Nov 14 18:01:46 2026\n\nversion 9.3(12)\n" + body)
    if platform == "eos":
        return _stream(config_indented.bind_redactor(EosStreamRedactor)((), "all"),
                       "! Command: show running-config\n!\n" + body
                       + "!\nend\n")
    if platform == "exos":
        return _stream(config_exos.StreamRedactor((), "all"), BASES["exos"].read_text() + body)
    if platform == "junos":
        return _stream(config_indented.bind_redactor(JunosSetRedactor)((), "all"), BASES["junos"].read_text() + body)
    if platform == "fortios":
        return _stream(configuration.StreamRedactor((), "all", policy=config_fortios.policy_for(FORTIOS_FIRMWARE, configuration=config_host)),
                       BASES["fortios"].read_text() + body)
    if platform == "fabric_engine":
        return config_fabric_engine_adapter.project("config terminal\n" + body + "end\n", "snapshot",
                                                    transport_complete=True)[0]
    if platform == "ruckus":
        return sanitize.ruckus_config_allowlist(body, ())
    raise ValueError("no configuration read for " + platform)
