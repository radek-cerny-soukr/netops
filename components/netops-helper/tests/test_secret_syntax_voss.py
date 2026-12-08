"""VOSS / Fabric Engine dialect rules of the secret classes (secret_syntax.voss).

Each syntax of netops_core.secret_classes for the platform ``voss`` and each dialect form of the module docstring
masks only the value; the command, the label, the algorithm, the key id and every network fact stay.
"""
from __future__ import annotations

import pytest

from netops_core.secret_classes import CLASSES
from netops_helper.secret_syntax import voss

M = voss.MASK
VALUE = "Kv0ssValueQ1"


@pytest.mark.parametrize(("line", "masked"), [
    # password-hash
    ('username "operator" password {v}', 'username "operator" password ' + M),
    ("username operator level rwa password {v}", "username operator level rwa password " + M),
    ('username read-user secret "{v}"', 'username read-user secret "' + M + '"'),
    # cli password WORD<1-20> <level>: WORD is an account name, the device prompts for the password (review W5 2).
    ("cli password alice read-write-all", "cli password alice read-write-all"),
    ("cli password operator read-write-all", "cli password operator read-write-all"),
    ("cli password rwa read-only", "cli password rwa read-only"),
    ("cli password access-level ro default-lockout-time 60", "cli password access-level ro default-lockout-time 60"),
    ("cli password sample encrypted {v}", "cli password sample encrypted " + M),
    # an account named `encrypted` is a name, its access level stays (review sanit-integ-r2, non-blocking)
    ("cli password encrypted read-only", "cli password encrypted read-only"),
    ("cli password encrypted encrypted {v}", "cli password encrypted encrypted " + M),
    ("2026-12-05T10:00:00Z CP1 CLI INFO User ran: cli password alice layer3",
     "2026-12-05T10:00:00Z CP1 CLI INFO User ran: cli password alice layer3"),
    # a RADIUS key 7 at the end of the line is the key (integration review): `key WORD<0-32>` needs a value, so a
    # lone 7 or 0 is the value and not a type flag (_value skips a flag only when another token follows it)
    ("radius server host 192.0.2.50 key 7", "radius server host 192.0.2.50 key " + M),
    ("radius server host 192.0.2.50 key 0", "radius server host 192.0.2.50 key " + M),
    ("radius server host 192.0.2.50 key 7 used-by cli", "radius server host 192.0.2.50 key " + M + " used-by cli"),
    ("radius server host 192.0.2.50 key encrypted {v} used-by cli",
     "radius server host 192.0.2.50 key encrypted " + M + " used-by cli"),
    # SNMPv3 SHA-2 algorithms (review W5)
    ("snmp-server user netops-ro sha-512 {v} aes {v}", "snmp-server user netops-ro sha-512 " + M + " aes " + M),
    ("snmp-server user netops-ro sha-384 {v} aes-256 {v}", "snmp-server user netops-ro sha-384 " + M + " aes-256 " + M),
    # protocol-key
    ("ntp authentication-key 1 {v}", "ntp authentication-key 1 " + M),
    ("ntp authentication-key 2 md5 {v}", "ntp authentication-key 2 md5 " + M),
    ("ntp authentication-key 3 sha {v}", "ntp authentication-key 3 sha " + M),
    (" ip ospf message-digest-key 1 md5 {v}", " ip ospf message-digest-key 1 md5 " + M),
    (" ip ospf authentication-key {v}", " ip ospf authentication-key " + M),
    (" ip ospf authentication-key encrypted {v}", " ip ospf authentication-key encrypted " + M),
    (" isis hello-auth type hmac-md5 key {v}", " isis hello-auth type hmac-md5 key " + M),
    (" isis hello-auth type hmac-sha-256 key {v} key-id 3",
     " isis hello-auth type hmac-sha-256 key " + M + " key-id 3"),
    (" isis auth-key {v}", " isis auth-key " + M),
    (" neighbor 192.0.2.9 password {v}", " neighbor 192.0.2.9 password " + M),
    ("ip bgp neighbor 192.0.2.9 password {v}", "ip bgp neighbor 192.0.2.9 password " + M),
    # snmp-community
    ("snmp-server community {v} index first secname readgrp",
     "snmp-server community " + M + " index first secname readgrp"),
    ('no snmp-server community "{v}"', 'no snmp-server community "' + M + '"'),
    ("snmp-server host 192.0.2.61 v2c {v}", "snmp-server host 192.0.2.61 v2c " + M),
    ("snmp-server host 192.0.2.61 port 1162 v1 {v} inform filter F1",
     "snmp-server host 192.0.2.61 port 1162 v1 " + M + " inform filter F1"),
    ("SNMP: bad community name ({v}) from 192.0.2.5", "SNMP: bad community name (" + M + ") from 192.0.2.5"),
    ("Community Name: {v}", "Community Name: " + M),
    # snmp-v3-key
    ("snmp-server user netops-ro sha {v} aes {v}", "snmp-server user netops-ro sha " + M + " aes " + M),
    ("snmp-server user netops-ro group ops md5 {v} des {v}", "snmp-server user netops-ro group ops md5 " + M
     + " des " + M),
    ("snmp-server user engine-id 0x8000 netops-ro sha256 {v} aes 256 {v}",
     "snmp-server user engine-id 0x8000 netops-ro sha256 " + M + " aes 256 " + M),
    # aaa-shared-secret
    ("radius server host 192.0.2.50 key {v} used-by cli", "radius server host 192.0.2.50 key " + M + " used-by cli"),
    ("tacacs server host 192.0.2.51 key {v} port 49", "tacacs server host 192.0.2.51 key " + M + " port 49"),
    # a key that reads like a type flag is the value when an option follows it
    ("radius server host 192.0.2.50 key 7 used-by cli", "radius server host 192.0.2.50 key " + M + " used-by cli"),
    ("radius dynamic-server client 192.0.2.52 secret {v}", "radius dynamic-server client 192.0.2.52 secret " + M),
    # ipsec, psk and fallback
    ("ipsec security-association SA1 esp hmac-sha1 auth-key {v}",
     "ipsec security-association SA1 esp hmac-sha1 auth-key " + M),
    ("ipsec policy P1 pre-shared-key {v}", "ipsec policy P1 pre-shared-key " + M),
    ("2026-12-05T10:00:00Z CP1 CLI INFO User ran: password {v}",
     "2026-12-05T10:00:00Z CP1 CLI INFO User ran: password " + M),
    ("2026-12-05T10:00:00Z CP1 CLI INFO User ran: snmp-server community {v} index first",
     "2026-12-05T10:00:00Z CP1 CLI INFO User ran: snmp-server community " + M + " index first"),
    ("application client-secret {v}", "application client-secret " + M),
    ("web-server password=" + "{v}", "web-server password=" + M),
    # hashes
    ("rwa:$6$rounds${v}:20000", "rwa:" + M + ":20000"),
])
def test_dialect_rule_masks_only_the_value(line, masked):
    assert voss.mask_line(line.replace("{v}", VALUE)) == masked


@pytest.mark.parametrize("line", [
    # network facts and metadata that look like secret labels
    "ntp server 192.0.2.123 auth-enable authentication-key 1",
    "ntp server ntp1.example.net auth-enable",
    "snmp-server host 192.0.2.3 v3 authPriv example-user",
    "snmp-server host 192.0.2.61 port 162 v2c",
    "snmp-server community-by-index first",
    "password hash sha2",
    "password password-history 3",
    "password min-passwd-len 8",
    "password aging-time day 90",
    "web-server password rwa admin",
    "ip ospf authentication-type message-digest",
    "ip ospf primary-md5-key 2",
    "isis hello-auth type none",
    "key 1",
    "key-chain OSPF-KC",
    "keychain RIP-KC",
    "ssh rsa-host-key-size 2048",
    "action rsa-host key : rsa-hostkeysize 2048",
    "key-exchange-method : diffie-hellman-group14-sha1",
    "authentication-type : hmac-sha1 hmac-sha2-256",
    "crypto key generate rsa modulus 2048",
    "ip ospf message-digest-key 1",
    "route-map \"rm-out\" 10",
    " set community 65000:100 no-export",
    " set extcommunity rt 65000:20",
    "ip vrf blue-vrf vrfid 2",
    "router vrf blue-vrf",
    "i-sid name 1000020 \"tenant users\"",
    "logical-intf isis 1 dest-ip 192.0.2.77 name \"wan-core\"",
    "ip route 0.0.0.0 0.0.0.0 192.0.2.1 weight 10",
    "router-id 192.0.2.250",
    "system-id 0200.0000.0001",
    "neighbor 192.0.2.9 remote-as 65001",
    "logging host 1 address 192.0.2.50",
    "syslog host 1 address 192.0.2.50",
    "prompt \"example-switch-2\"",
    "# IP COMMUNITY LIST CONFIGURATION - VRF blue-vrf",
    "use default password prompt : true",
    "default password prompt     : Password:",
    "Username              Access Level  Type",
    "2026-12-05T10:00:00.000Z CP1 GlobalRouter ISIS INFO Adjacency with core-sw2 on 1/3 is UP",
    "2026-12-05T10:00:00Z CP1 GlobalRouter SW INFO User rwa logged in via SSH from 192.0.2.9",
    "Index                Name              Secname",
])
def test_network_facts_and_exceptions_stay(line):
    assert voss.mask_line(line) == line


def test_every_voss_syntax_of_the_taxonomy_is_masked():
    forms = [(item.id, syntax.form) for item in CLASSES for syntax in item.syntax
             if syntax.platform == "voss" and "{secret}" in syntax.form and item.id != "known-target-secret"]
    assert {class_id for class_id, _ in forms} >= {
        "password-hash", "protocol-key", "snmp-community", "snmp-v3-key", "aaa-shared-secret"}
    for class_id, form in forms:
        text = form.replace(" / ", "\n").replace("{secret}", VALUE) + "\n"
        masked = voss.mask_text(text)
        assert VALUE not in masked, (class_id, form, masked)
        # only the value went: the label words of the form remain
        assert masked == form.replace(" / ", "\n").replace("{secret}", M) + "\n", (class_id, form, masked)


def test_words_keep_their_number_and_quotes():
    words = ["snmp-server", "user", "u1", "sha", '"' + VALUE + '"', "aes", VALUE]
    assert voss.mask_words(words) == ["snmp-server", "user", "u1", "sha", '"' + M + '"', "aes", M]


def test_value_to_the_end_of_the_command_is_one_mask():
    assert voss.mask_line("username u1 password two words") == "username u1 password " + M
    assert voss.mask_words(["username", "u1", "password", "two", "words"]) == ["username", "u1", "password", M, M]


def test_pem_private_key_body_is_masked_and_certificates_stay():
    text = ("certificate ca-chain\n-----BEGIN CERTIFICATE-----\nMIIBcertificatebody\n-----END CERTIFICATE-----\n"
            "-----BEGIN RSA PRIVATE KEY-----\n  " + VALUE + "\n  second" + VALUE + "\n-----END RSA PRIVATE KEY-----\n"
            "ip route 0.0.0.0 0.0.0.0 192.0.2.1 weight 10\n")
    masked = voss.mask_text(text)
    assert VALUE not in masked
    assert "MIIBcertificatebody" in masked and "-----BEGIN RSA PRIVATE KEY-----" in masked
    assert "-----END RSA PRIVATE KEY-----" in masked and "ip route 0.0.0.0 0.0.0.0 192.0.2.1 weight 10" in masked
    assert masked.count("\n") == text.count("\n")
    one_line = "private-key -----BEGIN PRIVATE KEY----- " + VALUE + " -----END PRIVATE KEY-----"
    assert voss.mask_line(one_line) != one_line and VALUE not in voss.mask_text(one_line)


def test_a_value_that_contains_a_secret_word_is_still_masked():
    assert voss.mask_line("username u1 password MySecretKey-psk") == "username u1 password " + M
    assert voss.mask_line("isis auth-key topsecret") == "isis auth-key " + M
    assert voss.mask_line("User ran: password passphrase-like") == "User ran: password " + M


def test_known_target_secret_is_masked_on_token_boundaries_only():
    assert voss.mask_line("hostname sw-" + VALUE + "x", known=(VALUE,)) == "hostname sw-" + VALUE + "x"
    assert voss.mask_line("echo " + VALUE + " done", known=(VALUE,)) == "echo " + M + " done"


def test_only_a_line_feed_ends_a_line():
    # str.splitlines would cut the command at \v, \f or \u2028: no rule sees `community` after `snmp-server` and
    # the value stays visible (review W5).
    for separator in ("\x0b", "\x0c", "\u2028"):
        text = "snmp-server" + separator + "community " + VALUE + " index first\nx\n"
        assert voss.mask_text(text) == "snmp-server" + separator + "community " + M + " index first\nx\n"


def test_line_endings_and_structure_are_kept():
    text = "a\r\nsnmp-server community " + VALUE + "\r\n\n# c d\n"
    assert voss.mask_text(text) == "a\r\nsnmp-server community " + M + "\r\n\n# c d\n"
