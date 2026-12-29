"""Network-fact canaries: facts that decide whether there is a network problem must reach the client unchanged.

Contract (docs/security/secret-classes.md): only the value of a secret class is hidden. Every case below is a
network fact that a Helper redaction step hid before 1.0.18; the section headings name the work package that
returned it. A fact that a redaction step hides again needs ``pending`` (a strict xfail, ``raises=AssertionError``
so a crash does not count as the expected failure) and an entry under the known gaps of secret-classes.md.
Every value is synthetic (documentation addresses, invented names).
"""
from __future__ import annotations

from functools import partial
import json
from pathlib import Path

import pytest

from netops_helper import configuration, plugin_host, sanitize

REPOSITORY = Path(__file__).resolve().parents[3]


def pending(package: str, why: str):
    return pytest.mark.xfail(strict=True, raises=AssertionError, reason="%s returns it: %s" % (package, why))


def response(text: str) -> str:
    return sanitize.redact_response(text, ())


def assert_kept(result, *facts):
    rendered = result if isinstance(result, str) else json.dumps(result)
    missing = [fact for fact in facts if fact not in rendered]
    assert not missing, (missing, rendered)


# ---- the response chain (Helper, proxy, product) ------------------------------------------------------------

def test_bgp_community_of_a_fortios_route():
    # a BGP community is not an SNMP community
    text = "  Community: 65000:100 no-export\n"
    assert response(text) == text


def test_evpn_route_target_of_an_nxos_route():
    # an EVPN route target is a routing fact
    text = "      Extcommunity: RT:65000:20 ENCAP:8\n"
    assert response(text) == text


def test_bgp_community_entries_of_a_summary():
    # BGP community counters of a summary
    text = "BGP community entries 2/80, BGP clusterlist entries 0/0\n"
    assert response(text) == text


def test_bgp_community_of_a_json_path():
    # the community attribute of a JSON BGP path
    text = '{"prefix": "198.51.100.0/24", "community": "65000:100 no-export"}'
    assert_kept(response(text), "65000:100 no-export")


def test_remote_syslog_target_of_a_linux_host():
    # a remote syslog target in a grep listing is not a shadow hash
    text = "/etc/rsyslog.d/60-remote.conf:*.* @@192.0.2.50:514\n"
    assert response(text) == text


def test_sudoers_rule_of_a_linux_host():
    # a sudoers NOPASSWD rule names commands, not a password
    text = "    (root) NOPASSWD: /usr/sbin/sshd -T\n"
    assert response(text) == text


def test_vrf_heading_of_a_fabric_engine_configuration():
    # a VRF name next to the word community in a comment heading
    text = "# IP COMMUNITY LIST CONFIGURATION - VRF blue-vrf\n"
    assert response(text) == text


# ---- Fabric Engine reads and configuration projection --------------------------------------------------------

def _fabric(query, output):
    return plugin_host.xt_layer("read.fabric_engine_reads").project(query, output, "ok")[0]


def test_complete_log_line_of_fabric_engine():
    line = "2026-12-05T10:00:00.000Z CP1 GlobalRouter ISIS INFO Adjacency with core-sw2 on 1/3 is UP\n"
    assert_kept(_fabric("log_messages", line), "Adjacency with core-sw2 on 1/3 is UP")


def test_ntp_server_of_fabric_engine():
    output = "ntp server 192.0.2.123 auth enable authentication-key 1\nntp server ntp1.example.net auth enable\n"
    assert_kept(_fabric("ntp", output), "192.0.2.123", "ntp1.example.net")


def test_snmp_target_of_fabric_engine():
    # The read is `snmp_hosts` (the table path of fabric_engine_reads._snmp_table), not `snmp_host` (review W5).
    output = ("TAddress             Port   Timeout  RetryCount  TagList\n"
              "--------------------------------------------------------\n"
              "192.0.2.61           162    1500     3           TagV2\n"
              "--------------------------------------------------------\n"
              "Total number of hosts: 1\n")
    assert_kept(_fabric("snmp_hosts", output), "192.0.2.61           162    1500     3           TagV2")


def test_vrf_and_isid_of_fabric_engine_configuration():
    from netops_core.plugins.xt.disclosure import config_fabric_engine_adapter
    output = "ip vrf blue-vrf vrfid 2\nvlan create 20 name \"users\" type port-mstprstp 0\nvlan i-sid 20 1000020\n"
    projected, _ = config_fabric_engine_adapter.project(output, "snapshot", transport_complete=True)
    assert_kept(projected, "blue-vrf", "1000020")


# ---- FortiOS configuration read (the default profile; minimal is an alias of full) ---------------------------

def _fortios_capture(block: str) -> str:
    base = (REPOSITORY / "tests/v1/fixtures/fortios_clean.conf").read_text()
    # No policy: the default read, with the field policy of the newest tested build.
    redactor = configuration.StreamRedactor((), "all")
    try:
        redactor.feed((base + block).encode())
        content, _, _ = redactor.finish()
    finally:
        redactor.close()
    return content.page(0, content.total)[0]


def test_policy_name_of_the_fortios_configuration():
    block = ('config firewall policy\n    edit 7\n        set name "allow-lan-wan"\n'
             '        set srcaddr "lan-users"\n    next\nend\n')
    assert_kept(_fortios_capture(block), "allow-lan-wan", "lan-users")


def test_hostname_and_address_of_the_fortios_configuration():
    # fortios_clean.conf: set hostname "fw-example", edit "wan1" with set ip 192.0.2.1 255.255.255.0
    assert_kept(_fortios_capture(""), "fw-example", "wan1", "192.0.2.1")


# ---- Ruckus Unleashed --------------------------------------------------------------------------------------

def test_vlan_pool_section_of_ruckus_config():
    output = ("show config\nWLAN Service:\n  SSID= users\nVLAN Pooling:\n  Name= pool-users\n"
              "  VLANs= 20,30\nDHCP Server:\n  Pool Start= 192.0.2.10\n")
    assert sanitize.ruckus_config_allowlist(output) == output


def test_key_index_of_a_ruckus_wlan():
    output = ("      Authentication Server Key Index= 1\n      Encryption Key Type= AES\n"
              "      Dynamic PSK= Enabled\n      Guest Friendly Key= Disabled\n")
    assert sanitize.redact_ruckus_secrets(output) == output


# ---- Fortinet operational reads ------------------------------------------------------------------------------

def test_ipv6_peer_of_a_fortios_ipsec_gateway():
    text = "  remote-gw: 2001:0db8:0000:0000:0000:0000:0000:0001\n"
    from netops_core.plugins.ft.disclosure import sanitize_forti
    assert_kept(sanitize_forti.redact_fortios_ipsec_keys(text), "2001:0db8:0000:0000:0000:0000:0000:0001")


def test_ntp_server_of_fortiadc():
    from test_adc_monitoring_monitoring import safe_text
    text = "        set server 192.0.2.1 key 1\n"
    assert safe_text(text) == text


def test_imsi_and_mac_of_a_fortiextender_modem():
    from netops_helper import plugin_host
    output = ("Modem 0:\nphysical_port: usb1\nIMSI: 001010123456789\nICCID: 8901260000000000001\n"
              "MSISDN: +12025550122\n"
              "connection_status: connected\nsignal_strength: -70 dBm\nrssi: -70 dBm\n"
              "usb_wan_mac: 00:00:5e:00:53:01\n")
    assert_kept(plugin_host.plugin_call("extender_modem_status", "fortios",
                                        dict(output=output, serial="FXE11FTQ00000001")),
                "001010123456789", "8901260000000000001", "+12025550122", "00:00:5e:00:53:01")


# ---- ExtremeXOS logs -----------------------------------------------------------------------------------------

def _exos_log(body: str) -> str:
    return plugin_host.xt_layer("disclosure.sanitize_exos").redact_exos_log_commands(
        "12/05/2026 10:00:00.00 " + body + "\n", sanitize.redact_device_log)


def test_snmp_authfail_line_of_exos():
    result = _exos_log("<Warn:SNMP.Master.AuthFail> SNMP Master Agent: Authentication failure, "
                       "bad community name (Kcbadcommunity) from 192.0.2.5")
    assert_kept(result, "Authentication failure", "192.0.2.5")
    assert "Kcbadcommunity" not in result


def test_complete_bootp_line_of_exos():
    body = "<Info:BOOTP.Client.AutoPrvsnDHCPUnrch> DHCP server unreachable on VLAN Default, retrying"
    assert_kept(_exos_log(body), "DHCP server unreachable on VLAN Default")


def test_user_name_of_an_exos_authfail(tmp_path, monkeypatch):
    # 1.0.19: the name of a failed management login stays when it is an account of the target (here the NetOps
    # login); a name that is no account gets its stable pseudonym user#xxxxxxxx (secret-classes.md, Behavior).
    from dataclasses import replace

    from conftest import _target
    from netops import files
    from netops_core import pseudonym
    from netops_helper import login_pseudonyms

    (tmp_path / "helper").mkdir()
    monkeypatch.setattr(files, "STATE", tmp_path)
    monkeypatch.setattr(pseudonym, "_KEYS", {})
    body = ("<Warn:AAA.authFail> Login failed due to invalid username/password for user netops-op "
            "through ssh (192.0.2.9)")
    auth = replace(_target("exos", "log_warnings"), login="netops-op")
    assert_kept(login_pseudonyms.pseudonymize(_exos_log(body), auth, "exos"), "user netops-op")
    unknown = login_pseudonyms.pseudonymize(_exos_log(body.replace("netops-op", "netops-typo")), auth, "exos")
    assert "netops-typo" not in unknown
    assert_kept(unknown, "Login failed due to invalid username/password for user user#", "through ssh (192.0.2.9)")


# ---- Cisco and Arista logs ----------------------------------------------------------------------------------

def test_logged_key_generation_of_ios():
    line = "*Dec  5 10:00:00: %PARSER-5-CFGLOG_LOGGEDCMD: User:admin  logged command:crypto key generate rsa modulus 2048\n"
    assert_kept(sanitize.redact_device_log(line, platform="cisco_ios"), "modulus 2048")


def test_logged_snmpv3_user_of_ios():
    line = ("*Dec  5 10:00:00: %PARSER-5-CFGLOG_LOGGEDCMD: User:admin  logged command:"
            "snmp-server user netops-ro NETOPS-RO v3 auth sha Kcauthkey priv aes 128 Kcprivkey\n")
    result = sanitize.redact_device_log(line, platform="cisco_ios")
    assert_kept(result, "netops-ro NETOPS-RO")
    assert "Kcauthkey" not in result and "Kcprivkey" not in result


# ---- management and state projections -----------------------------------------------------------------------

def test_snmp_receiver_of_exos():
    from netops_helper import plugin_host
    redact_credentials = partial(plugin_host.xt_layer("read.read_exos_services").redact_credentials,
                                 mask_log_values=sanitize._mask_log_values)
    output = ("SNMP Notification Receivers  :\n    IP Address         Port    Community              Version\n"
              "    192.0.2.61         162     Kcreceivercommunity   v2c\n")
    result = redact_credentials(output)
    assert_kept(result, "192.0.2.61", "162", "v2c")
    assert "Kcreceivercommunity" not in result


def test_fhrp_key_chain_of_ios():
    from netops_core.plugins.cs.read.fhrp import xe_redact_fhrp
    assert_kept(xe_redact_fhrp('  Authentication MD5, key-chain "HSRP-KC"\n'), "MD5", "HSRP-KC")


def test_dhcp_options_of_eos():
    output = ("IPv4 DHCP Server is active\nSubnet: 192.0.2.0/24\nDefault gateway address: 192.0.2.1\n"
              "DNS server(s): 192.0.2.53\n")
    assert_kept(sanitize.eos_management_status("dhcp_server", output), "192.0.2.1", "192.0.2.53")


# ---- configuration captures of the CLI platforms ------------------------------------------

def _capture(platform: str, text: str) -> str:
    from test_secret_class_canaries import config_capture
    content = config_capture(platform, text)
    assert content is not None, "the capture was withheld"
    return content if isinstance(content, str) else content.page(0, content.total)[0]


def test_static_route_of_the_ios_configuration():
    assert_kept(_capture("ios", "ip route 0.0.0.0 0.0.0.0 192.0.2.254\nntp server 192.0.2.123\n"),
                "192.0.2.254", "192.0.2.123")


def test_logging_host_of_the_nxos_configuration():
    assert_kept(_capture("nxos", "logging server 192.0.2.55 5 use-vrf management\n"), "192.0.2.55")


def test_ospf_vlan_of_the_exos_configuration():
    # W3 (redaction version 2): the EXOS capture returns every line.
    assert_kept(_capture("exos", "configure ospf add vlan v-uplink area 0.0.0.0\n"), "v-uplink")


def test_security_policy_of_the_junos_configuration():
    text = ("set security policies from-zone trust to-zone untrust policy allow-web match source-address any\n")
    assert_kept(_capture("junos", text), "allow-web")
