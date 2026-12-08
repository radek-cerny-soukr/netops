"""Dialect rules of the secret classes for Cisco IOS / IOS XE, NX-OS and Arista EOS (secret_syntax.cisco).

The rules mask only the value of a secret class; the keyword, type, algorithm, key id, names, addresses and the
rest of the line stay (docs/security/secret-classes.md).  The syntax forms come from netops_core.secret_classes;
the exceptions and the network facts from the review of the removal plan (A1-A3, B7) and the W2 review.  The
real-fixture tests run the configuration consumers over the anonymised running configurations of the repository and
check that every line comes back and only secret values change.  All other inputs are SYNTHETIC.
"""
from __future__ import annotations

from pathlib import Path
import re

import pytest

from netops_core.secret_classes import CLASSES
from netops_helper import config_cisco_ios, config_indented
from netops_helper.secret_syntax import cisco

R = cisco.REDACTED
COMPONENTS = Path(__file__).resolve().parents[2]
CISCO = ("ios", "nxos", "eos")


def masked(line, dialect="ios", secrets=()):
    return cisco.mask_command(line, dialect, secrets)[0]


# ---------------------------------------------------------------------------------------------------------------
# Every syntax form of the taxonomy for the three dialects
# ---------------------------------------------------------------------------------------------------------------

# Show-command outputs that no configuration or logged command prints; their read steps mask them
# (test_secret_class_canaries.py READ_STEPS: management outputs and SA listings).
READ_OUTPUTS = ("{secret}  network-operator", "user: {secret}   security model: v2c", "  inbound esp sas: / key: {secret}")
TAXONOMY = [(item.id, syntax.platform, index, syntax.form) for item in CLASSES if item.id != "known-target-secret"
            for index, syntax in enumerate(item.syntax) if syntax.platform in CISCO and "{secret}" in syntax.form
            and syntax.form not in READ_OUTPUTS]


@pytest.mark.parametrize("case", TAXONOMY, ids=lambda case: "%s-%s-%d" % case[:3])
def test_every_taxonomy_form_of_the_dialects_is_masked(case):
    class_id, platform, index, form = case
    value = "Kv%s%s%02dQz" % (re.sub(r"[^a-z]", "", class_id)[:6], platform, index)
    masker = cisco.Masker(platform)
    lines = [masker.command(line)[0] for line in form.replace("{secret}", value).split(" / ")]
    assert value not in "\n".join(lines), (form, lines)
    # Only the value is replaced: the text before the first secret position stays as it was.
    prefix = form.split("{secret}")[0].split(" / ")[-1]
    assert any(line.startswith(prefix.rstrip('"')) for line in lines), (form, lines)


def test_the_taxonomy_covers_the_classes_of_the_dialects():
    classes = {case[0] for case in TAXONOMY}
    assert {"password-hash", "protocol-key", "snmp-community", "snmp-v3-key", "psk", "aaa-shared-secret",
            "private-key", "url-secret", "token"} <= classes


# ---------------------------------------------------------------------------------------------------------------
# Syntax -> what is masked (the table of RESULT.md)
# ---------------------------------------------------------------------------------------------------------------

@pytest.mark.parametrize("dialect, line, expected", [
    ("ios", "enable secret 9 $9$abc", "enable secret 9 " + R),
    ("ios", "enable algorithm-type scrypt secret 9 $9$abc", "enable algorithm-type scrypt secret 9 " + R),
    ("ios", "enable password level 15 0 two words", "enable password level 15 0 " + R),
    ("eos", "enable password sha512 $6$abc", "enable password sha512 " + R),
    ("ios", "username op privilege 15 secret 9 my two words", "username op privilege 15 secret 9 " + R),
    ("ios", "username op algorithm-type scrypt secret x", "username op algorithm-type scrypt secret " + R),
    ("nxos", "username admin password 5 $5$x  role network-admin", "username admin password 5 " + R + "  role network-admin"),
    ("eos", "username admin role network-admin secret sha512 $6$x", "username admin role network-admin secret sha512 " + R),
    ("ios", "snmp-server community pub view V RO 10", "snmp-server community " + R + " view V RO 10"),
    ("nxos", "snmp-server community pub group network-operator", "snmp-server community " + R + " group network-operator"),
    ("ios", "snmp-server host 192.0.2.1 vrf MGMT traps version 2c pub udp-port 162",
     "snmp-server host 192.0.2.1 vrf MGMT traps version 2c " + R + " udp-port 162"),
    ("ios", "snmp-server host 192.0.2.1 pub", "snmp-server host 192.0.2.1 " + R),
    ("ios", "snmp-server host 192.0.2.1 informs version 3 priv v3user", "snmp-server host 192.0.2.1 informs version 3 priv v3user"),
    ("nxos", "snmp-server host 192.0.2.1 use-vrf management", "snmp-server host 192.0.2.1 use-vrf management"),
    ("ios", "snmp-server user u G v3 auth sha a1 priv aes 256 p1", "snmp-server user u G v3 auth sha " + R + " priv aes 256 " + R),
    ("ios", "snmp-server user u G v3 encrypted auth md5 a1 priv 3des p1",
     "snmp-server user u G v3 encrypted auth md5 " + R + " priv 3des " + R),
    ("nxos", "snmp-server user u network-admin auth sha a1 priv aes-128 p1 localizedkey",
     "snmp-server user u network-admin auth sha " + R + " priv aes-128 " + R + " localizedkey"),
    ("nxos", "snmp-server user u auth md5 a1 priv p1 localizedV2key", "snmp-server user u auth md5 " + R + " priv " + R + " localizedV2key"),
    ("eos", "snmp-server user u G v3 localized 8000000903 auth sha256 a1 priv aes256 p1",
     "snmp-server user u G v3 localized 8000000903 auth sha256 " + R + " priv aes256 " + R),
    ("ios", "tacacs-server key 7 0822455D", "tacacs-server key 7 " + R),
    ("ios", "radius-server host 192.0.2.5 auth-port 1812 key 7 0822455D", "radius-server host 192.0.2.5 auth-port 1812 key 7 " + R),
    ("nxos", 'radius-server host 192.0.2.5 key 7 "abc def" authentication accounting',
     "radius-server host 192.0.2.5 key 7 " + R + " authentication accounting"),
    ("ios", " key 7 0822455D", " key 7 " + R),
    ("ios", " key plain-secret", " key " + R),
    ("ios", " server-key 7 0822455D", " server-key 7 " + R),
    ("ios", " client 192.0.2.9 server-key x", " client 192.0.2.9 server-key " + R),
    ("ios", " server-private 192.0.2.5 auth-port 1812 key 0 x", " server-private 192.0.2.5 auth-port 1812 key 0 " + R),
    ("ios", "key config-key password-encrypt master", "key config-key password-encrypt " + R),
    ("ios", "  key-string 7 0822455D", "  key-string 7 " + R),
    ("nxos", "    key-string 3 abc", "    key-string 3 " + R),
    ("ios", " ip ospf authentication-key 7 abc", " ip ospf authentication-key 7 " + R),
    ("nxos", "  ip ospf authentication-key 3 abc", "  ip ospf authentication-key 3 " + R),
    ("ios", " ip ospf message-digest-key 1 md5 7 abc", " ip ospf message-digest-key 1 md5 7 " + R),
    ("ios", " area 1 virtual-link 192.0.2.1 authentication-key x", " area 1 virtual-link 192.0.2.1 authentication-key " + R),
    ("ios", " neighbor 192.0.2.2 password 7 abc", " neighbor 192.0.2.2 password 7 " + R),
    ("eos", "   neighbor 192.0.2.2 password 7 abc", "   neighbor 192.0.2.2 password 7 " + R),
    ("nxos", "    password 3 abc", "    password 3 " + R),
    ("ios", " standby 1 authentication text abc", " standby 1 authentication text " + R),
    ("ios", " standby 1 authentication md5 key-string 7 abc timeout 30",
     " standby 1 authentication md5 key-string 7 " + R + " timeout 30"),
    ("ios", " standby 1 authentication plainkey", " standby 1 authentication " + R),
    ("eos", "   vrrp 1 authentication ietf-md5 key-string 7 abc", "   vrrp 1 authentication ietf-md5 key-string 7 " + R),
    ("nxos", "    authentication text abc", "    authentication text " + R),
    ("ios", "ntp authentication-key 1 md5 0822455D 7", "ntp authentication-key 1 md5 " + R + " 7"),
    ("eos", "ntp authentication-key 1 md5 7 0822455D", "ntp authentication-key 1 md5 7 " + R),
    ("ios", "crypto isakmp key abc address 192.0.2.9", "crypto isakmp key " + R + " address 192.0.2.9"),
    ("ios", "  pre-shared-key local abc", "  pre-shared-key local " + R),
    ("ios", " pre-shared-key address 192.0.2.9 key abc", " pre-shared-key address 192.0.2.9 key " + R),
    ("ios", " wpa-psk ascii 0 two words", " wpa-psk ascii 0 " + R),
    ("ios", " security wpa psk set-key ascii 0 abc", " security wpa psk set-key ascii 0 " + R),
    ("ios", " isis password abc level-1", " isis password " + R + " level-1"),
    ("ios", " area-password abc", " area-password " + R),
    ("ios", " domain-password abc authenticate snp validate", " domain-password " + R + " authenticate snp validate"),
    ("ios", " ip nhrp authentication abc", " ip nhrp authentication " + R),
    ("ios", "ip msdp password peer 192.0.2.1 7 abc", "ip msdp password peer 192.0.2.1 7 " + R),
    ("eos", "token abc", "token " + R),
    ("eos", "   exec /usr/bin/TerminAttr -cvauth=key,abc -cvvrf=MGMT", "   exec /usr/bin/TerminAttr -cvauth=key," + R + " -cvvrf=MGMT"),
    ("ios", "boot system tftp://user:pw@192.0.2.7/image.bin", "boot system tftp://user:" + R + "@192.0.2.7/image.bin"),
    ("ios", "Community name: pub", "Community name: " + R),
    # Fallback: compound labels on a line no dialect rule decides.
    ("ios", "ppp chap password 0 abc", "ppp chap password 0 " + R),
    ("ios", "vtp password abc", "vtp password " + R),
    ("ios", "ip http client password 7 abc", "ip http client password 7 " + R),
    ("eos", "aaa root secret sha512 $6$abc", "aaa root secret sha512 " + R),
    ("ios", " l2tp tunnel password 0 abc", " l2tp tunnel password 0 " + R),
    ("ios", ' action 1.0 cli command "username x secret abc"', ' action 1.0 cli command "username x secret ' + R),
    ("ios", "no snmp-server community pub RO", "no snmp-server community " + R + " RO"),
    # MACsec CAK (integration N4, review W2 3): the CKN, the type and the algorithm stay.
    ("nxos", "    key-octet-string 7 075e731f1a5c4f52 cryptographic-algorithm AES_256_CMAC",
     "    key-octet-string 7 " + R + " cryptographic-algorithm AES_256_CMAC"),
    ("nxos", "    key-octet-string 0abc cryptographic-algorithm AES_128_CMAC",
     "    key-octet-string " + R + " cryptographic-algorithm AES_128_CMAC"),
    ("eos", "      key 01 7 0A1B2C3D4E", "      key 01 7 " + R),
    ("eos", "      key 1234abcd 7 0A1B2C3D4E fallback", "      key 1234abcd 7 " + R + " fallback"),
    ("eos", "      key 1234 0 cakvalue", "      key 1234 0 " + R),
    ("nxos", "      key 01 7 0A1B2C3D4E", "      key 01 7 " + R),
    # A CKN in capital letters is an identifier too (review sanit-integ-r2: the rules are re.I).
    ("eos", "      key 1234ABCD 7 0A1B2C3D4E", "      key 1234ABCD 7 " + R),
    ("eos", "      key ABCDEF0123456789 0 CakValue1 fallback", "      key ABCDEF0123456789 0 " + R + " fallback"),
    ("eos", "      KEY 0A1B 7 CakValue2", "      KEY 0A1B 7 " + R),
    # IKEv2 profile pre-share key (review W2 1).
    ("ios", " authentication remote pre-share key cisco123", " authentication remote pre-share key " + R),
    ("ios", " authentication local pre-share key 6 FLgBaJHXd two", " authentication local pre-share key 6 " + R),
    # IPsec keys of OSPFv3 and of a manual crypto map (review W2 2): SPI, algorithms and sizes stay.
    ("ios", " ipv6 ospf authentication ipsec spi 256 md5 1234567890ABCDEF1234567890ABCDEF",
     " ipv6 ospf authentication ipsec spi 256 md5 " + R),
    ("ios", " ipv6 ospf encryption ipsec spi 1001 esp aes-cbc 128 0123ABCD sha1 4567EF01",
     " ipv6 ospf encryption ipsec spi 1001 esp aes-cbc 128 " + R + " sha1 " + R),
    ("ios", " ipv6 ospf encryption ipsec spi 1001 esp null sha1 7 4567EF01",
     " ipv6 ospf encryption ipsec spi 1001 esp null sha1 7 " + R),
    ("ios", " area 1 authentication ipsec spi 500 sha1 0123ABCD", " area 1 authentication ipsec spi 500 sha1 " + R),
    ("ios", " ospfv3 authentication ipsec spi 500 md5 0 0123ABCD", " ospfv3 authentication ipsec spi 500 md5 0 " + R),
    ("ios", " set session-key inbound esp 256 cipher 0123ABCD authenticator 4567EF01",
     " set session-key inbound esp 256 cipher " + R + " authenticator " + R),
    ("ios", " set session-key outbound ah 257 0123ABCD", " set session-key outbound ah 257 " + R),
    # IS-IS of EOS (review W2 4): the type and the level stay.
    ("eos", "   isis authentication key 7 0207165218120E", "   isis authentication key 7 " + R),
    ("eos", "   isis authentication key 0 arista level-2", "   isis authentication key 0 " + R + " level-2"),
    ("eos", "   authentication key 0 arista", "   authentication key 0 " + R),
    ("eos", "   isis authentication key-id 2 algorithm sha-256 key 0 arista level-1",
     "   isis authentication key-id 2 algorithm sha-256 key 0 " + R + " level-1"),
    # A type before an FHRP text key and the SHA-2 algorithm of IOS XE SNMPv3 (W2 non-blocking).
    ("ios", " standby 1 authentication text 7 0822455D", " standby 1 authentication text 7 " + R),
    ("eos", "   vrrp 1 peer authentication text 7 0822455D", "   vrrp 1 peer authentication text 7 " + R),
    ("ios", "snmp-server user u G v3 auth sha-2 256 a1 priv aes 256 p1",
     "snmp-server user u G v3 auth sha-2 256 " + R + " priv aes 256 " + R),
])
def test_syntax_masks_only_the_value(dialect, line, expected):
    assert masked(line, dialect) == expected


# ---------------------------------------------------------------------------------------------------------------
# Exceptions and network facts are returned unchanged
# ---------------------------------------------------------------------------------------------------------------

UNCHANGED = (
    "key chain HSRP-KC", " key 1", "  key 7", " standby 1 authentication md5 key-chain HSRP-KC",
    " ip ospf authentication key-chain OSPF-KC", " ip ospf authentication message-digest", "  key-id 3",
    "crypto key generate rsa modulus 2048", "crypto key zeroize rsa", "ssh key rsa 2048", "ip ssh version 2",
    "ip ssh server algorithm mac hmac-sha2-256", "ntp trusted-key 1", "ntp server 192.0.2.123 key 1 prefer",
    "service password-encryption", "no service password-recovery", "security passwords min-length 8",
    "password encryption aes", "password strength-check", "feature password encryption aes",
    "username admin passphrase  lifetime 99999 warntime 14 gracetime 3", "   password encryption-key common",
    "snmp-server user u G v3", "snmp-server group G v3 priv read V", "snmp-server enable traps snmp authentication",
    "snmp-server location Room secret 5", " description the password is in the vault",
    " remark permit the key server", "! Last configuration change at 10:00:00 UTC by netops",
    "route-map RM permit 10", " set community 65000:100 no-export additive", " set extcommunity rt 65000:20",
    "ip community-list standard CL permit 65000:100", " neighbor 192.0.2.2 send-community both",
    "ip route vrf BLUE 0.0.0.0 0.0.0.0 192.0.2.254", "router isis CORE", " net 49.0001.1921.6800.1001.00",
    "logging host 192.0.2.55 vrf MGMT", "ip access-list extended ACL-MGMT", " 10 permit tcp any any eq 22",
    " tunnel key 1234", " crypto isakmp policy 10", " authentication pre-share", " keyring local KR",
    " mka pre-shared-key key-chain MKA-KC", " named-key peer-router", "username x ssh-key ssh-rsa AAAAB3",
    " security wpa akm psk", "   exec /usr/bin/TerminAttr -cvauth=token,/tmp/token -cvvrf=MGMT",
    "aaa authentication login default group tacacs+ local", " ip rip authentication mode md5",
    "spanning-tree mode rapid-pvst", " switchport trunk allowed vlan 10,20", "interface Ethernet1/1",
    "rmon event 1 description FATAL(1) owner PMON@FATAL", "   authentication mode password",
    "key chain MKA-KC macsec", "   isis authentication mode md5", " authentication remote pre-share",
    " ip rip authentication key-chain RIP-KC", " ipv6 ospf encryption disable", " crypto map CM 10 ipsec-manual",
)


@pytest.mark.parametrize("dialect", CISCO)
@pytest.mark.parametrize("line", UNCHANGED)
def test_exceptions_and_network_facts_are_returned_unchanged(dialect, line):
    assert cisco.mask_command(line, dialect) == (line, 0)


def test_free_text_masks_only_hashes_known_secrets_urls_and_private_keys():
    assert cisco.mask_text("contact admin; password policy applies") == ("contact admin; password policy applies", 0)
    assert cisco.mask_text("old hash $9$abcdef and pw") == ("old hash " + R + " and pw", 1)
    assert cisco.mask_text("pw Kn0wn-s3cret here", ("Kn0wn-s3cret",)) == ("pw " + R + " here", 1)
    assert cisco.mask_text("ftp://u:pw@192.0.2.1/x") == ("ftp://u:" + R + "@192.0.2.1/x", 1)


def test_known_secrets_are_masked_in_every_line_and_merge_with_rule_values():
    assert masked("snmp-server community Kn0wn RO", "ios", ("Kn0wn",)) == "snmp-server community " + R + " RO"
    assert cisco.mask_command("description uplink Kn0wn-x", "nxos", ("Kn0wn",)) == ("description uplink " + R + "-x", 1)
    assert cisco.mask_command("hostname edge-Kn0wn", "eos", ("Kn0wn", "")) == ("hostname edge-" + R, 1)


def test_multi_line_private_keys_and_public_blocks():
    masker = cisco.Masker("ios")
    lines = ["crypto pki certificate chain TP", " certificate ca 01", "  3082FF00 password 0102", "  quit",
             "crypto key pubkey-chain rsa", " named-key peer", "  key-string", "   30819F30 secret 5", "  quit",
             "-----BEGIN ENCRYPTED PRIVATE KEY-----", "MIIBkey", " body2", "-----END ENCRYPTED PRIVATE KEY-----",
             "snmp-server community c RO"]
    out = [masker.command(line)[0] for line in lines]
    assert out[:9] == lines[:9]            # certificate and public-key bodies: public material, no rule reads them
    assert out[9] == lines[9] and out[10] == R and out[11] == " " + R and out[12] == lines[12]
    assert out[13] == "snmp-server community " + R + " RO" and not masker.open
    open_key = cisco.Masker("eos")
    open_key.command("-----BEGIN RSA PRIVATE KEY-----")
    assert open_key.open and open_key.command("end") == (R, 1)
    # An unindented line always ends a public block (a missing quit does not hide later rules).
    public = cisco.Masker("ios")
    for line in (" certificate ca 01", "  3082"):
        public.command(line)
    assert public.command("snmp-server community c RO")[0] == "snmp-server community " + R + " RO"
    # NX-OS and EOS have no IOS public blocks: their key-string always carries a value.
    assert cisco.Masker("nxos").command("  key-string x")[0] == "  key-string " + R


def test_unknown_dialect_is_refused():
    with pytest.raises(ValueError):
        cisco.Masker("junos")
    with pytest.raises(ValueError):
        cisco.command_spans("snmp-server community x", "exos")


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
    redactor = (config_cisco_ios.StreamRedactor if dialect == "ios" else
                config_indented.NxosStreamRedactor if dialect == "nxos" else config_indented.EosStreamRedactor)((), "all")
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
