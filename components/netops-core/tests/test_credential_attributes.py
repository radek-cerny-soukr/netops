"""Class credential-attribute (1.0.19): the attribute name rule, the value gate and the masking step
(netops_core.secret_classes.credential_name / credential_value_exception, netops_core.credential_attributes).

The rule applies only to configuration lines `set <attribute> <value>` of FortiOS, FortiSwitch (through FortiOS),
FortiADC and Junos display set (and a Junos hierarchical leaf of the same configuration). Lines come from the real
fixtures of the repository where one exists (secret value probes in the syntax of the FortiOS 7.6.8 CLI reference,
FortiSwitch captures of the Auditor, the FortiADC export of tests/v1); the remaining forms are marked synthetic.
"""
from __future__ import annotations

from pathlib import Path
import runpy

import pytest

from netops_core import credential_attributes
from netops_core.credential_attributes import mask_credential_attributes, mask_set_line
from netops_core.plugins.ju.disclosure.kmask import mask_junos_leaf
from netops_core.secret_classes import (BY_ID, NOT_SECRET, classify, credential_name, credential_value_exception,
                                        secret_at)

# Synthetic probes are split so secret scanners do not flag them.
_AWS_ACCESS_ID = "".join(('ASIA', 'PRB0EXAMPLE7Q2LM'))

ROOT = Path(__file__).resolve().parents[3]
PROBES = runpy.run_path(str(Path(__file__).with_name("fixtures") / "secret_value_probes.py"))
M = "<M>"


def _mask():
    return M


@pytest.mark.parametrize("name", [
    "password", "passwd", "login-passwd", "admin-password", "sae-password", "auth-pwd", "pass", "passphrase",
    "secret", "secret-key", "client-secret", "ppk-secret", "psk", "psksecret", "token", "secret-token", "api-key",
    "aws-api-key", "ddns-key", "private-data-encryption-key", "preshared-key", "key", "wep-key1", "apiKey",
    "authentication-text", "auth-string", "password-hash", "key-string", "credential", "vcenter-password",
    "switch-dhcp_opt43_key",
])
def test_credential_names(name):
    assert credential_name(name), name


# Design 1.0.19 (b): solved by the last word, by an explicit prefix of `key` or by the explicit exceptions.
@pytest.mark.parametrize("name", [
    "auth-type", "authentication-method", "auth-port", "auth-timeout", "auth-cert", "auth-keychain", "key-id",
    "access-key-id", "client-id", "tenant-id", "token-lifetime", "token-server", "token-url", "pass-through",
    "passive-interface", "bypass", "keepalive", "keylife", "key-type", "key-chain", "keychain", "password-policy",
    "password-expire", "passwd-time", "secret-ref", "psk-identity", "api-key-name", "PasswordAuthentication",
    "AuthorizedKeysFile", "KEYMAP", "cookie-name", "rekey", "sshkey", "public-key", "ssh-public-key1", "host-key",
    "HostKey", "ca-key", "trusted-key", "verify-key", "mkey", "hash-key", "enhanced-hash-key", "auth", "community",
    "private-key-file", "rest-api-key-url-query", "user-history-password-threshold", "mac-password-delimiter",
    "login-passwd-override", "password-renewal", "auth-password-required", "admin-ssh-password-x", "description",
    "wifi-private-key", "sam-private-key", "sso-attribute-key", "search-key", "parent-key", "gch-cryptokey",
])
def test_names_that_are_not_credentials(name):
    assert not credential_name(name), name


@pytest.mark.parametrize("name,value,following,exception", [
    ("auth-password", "", (), "attribute-state"),
    ("admin-ssh-password", "enable", (), "attribute-state"),
    ("token", "valid", (), "attribute-state"),
    ("secret-hash", "sha256", ("x",), "attribute-algorithm"),
    ("auth-key", "md5", ("x",), "attribute-algorithm"),
    ("key", "3", (), "attribute-key-id"),
    ("ntp-key", "12345", (), "attribute-key-id"),
    ("client-key", "/etc/ssl/srv.pem", (), "credential-reference"),
    ("private-key", "srv.key", (), "credential-reference"),
    ("ssh-key", "~/.ssh/id_ed25519", (), "credential-reference"),
    ("secret", "/run/secrets/db", (), "credential-reference"),
    ("client-key", "/srv.pem", (), "credential-reference"),
    ("ssh-key", "ssh-ed25519 AAAAC3Nz", (), "public-material"),
    pytest.param("access-key", _AWS_ACCESS_ID, (), "access-key-id", id="access-key-id"),
    ("key", "Authorization", (), "http-header-name"),
    ("key", "X-Auth-Token", (), "http-header-name"),
    ("vpn-key", "192.0.2.0/24", (), "attribute-network-fact"),
    ("password", "<REDACTED:credential#4>", (), "own-mark"),
    ("login-passwd", "*", (), "own-mark"),
    ("psk", "<vault-secret:SITE-PSK>", (), "own-mark"),
])
def test_value_gate(name, value, following, exception):
    assert credential_value_exception(name, value, following) == exception
    assert any(entry[0] == exception for entry in NOT_SECRET)


@pytest.mark.parametrize("name,value", [
    ("password", "1111"),          # a numeric password stays a password (only a key id after `key` is a number)
    ("ddns-key", "Leto2024"),      # no entropy rule: a human password is masked
    ("secret-key", "none-of-these"),
    ("key", "Basic-Value"),        # not a header name of the list
    # a base64 secret that starts with / is no path: one segment without a suffix, or a + or = of base64
    ("secret-key", "/9xQm2LkP7vTZa4Wb8Nc1Rd6Hf3Jg5Ks0Lt2MuQ"),
    ("secret-key", "/9xQm2LkP7vT+Za4Wb8Nc1Rd/6Hf3Jg5Ks0Lt2Mu"),
    ("secret-key", "/9xQm2LkP7vTZa4Wb8Nc/1Rd6Hf3Jg5Ks0Lt2Mu="),
])
def test_values_that_are_masked(name, value):
    assert credential_value_exception(name, value) == ""


def test_the_class_closes_the_list_and_its_forms_are_classified_as_it():
    item = BY_ID["credential-attribute"]
    assert {syntax.platform for syntax in item.syntax} == {"fortios", "fortiadc", "junos"}
    value = "KcValue01"
    for syntax in item.syntax:
        line = syntax.form.split(" / ")[-1].replace("{secret}", value)
        start = line.index(value)
        verdict = classify(line[:start], value, line=line)
        assert (verdict.verdict, verdict.name) == ("secret", "credential-attribute"), (line, verdict)


def _probe(identifier):
    probe = next(item for item in PROBES["PROBES"] if item["id"] == identifier)
    return probe, PROBES["text"](probe)


@pytest.mark.parametrize("identifier", ["fos-private-data-encryption-key", "fos-fortianalyzer-preshared-key",
                                        "fos-sdn-kubernetes-secret-token"])
def test_fortios_probes_without_another_class_are_masked_keeping_the_network_facts(identifier):
    probe, text = _probe(identifier)
    masked, count = mask_credential_attributes(text, _mask, platform="fortios")
    assert count == len(probe["values"])
    for value in probe["values"].values():
        assert value not in masked
    for kept in probe["keep"]:
        assert kept in masked
    assert '"' + M + '"' in masked     # the quotes of a quoted value stay
    # The response chain reads the same text without a platform: the `config` block names the Fortinet form.
    assert mask_credential_attributes(text, _mask) == (masked, count)


@pytest.mark.parametrize("identifier", ["fos-http-headers-table", "fos-http-headers-xtoken", "fos-sdn-aws"])
def test_header_names_and_access_key_ids_stay(identifier):
    probe, text = _probe(identifier)
    masked, _ = mask_credential_attributes(text, _mask, platform="fortios")
    for line in ('set key "Authorization"', 'set key "X-Auth-Token"', f'set access-key "{_AWS_ACCESS_ID}"'):
        if line in text:
            assert line in masked


def test_fortiswitch_device_placeholder_and_empty_values_stay():
    # FortiSwitch profiles of a FortiGate print a hidden login password as `*` and an empty DHCP option 43 key as ''.
    base = ROOT / "components/netops-auditor/tests/fixtures/fortiswitch/fg80f-ha-8.0.3/good/sa"
    for name in ("041-show_full_configuration_switch_controller_switch_profile.txt",
                 "047-show_full_configuration_switch_controller_managed_switch_serial3.txt"):
        text = (base / name).read_text(encoding="utf-8")
        assert mask_credential_attributes(text, _mask, platform="fortios") == (text, 0)


def test_fortiadc_ospf_authentication_text_and_mkey():
    # Synthetic in the syntax of the FortiADC 7.6.7 export (tests/v1/fixtures/fortiadc_7_6_7_full_export.conf).
    text = ("config router ospf\n  config ospf-interface\n    edit 1\n      set authentication-text Kx7ospfAuth\n"
            "      set authentication simple\n      set interface port1\n    next\n  end\nend\n"
            "config load-balance pool\n  edit \"P1\"\n    set mkey P1\n  next\nend\n")
    masked, count = mask_credential_attributes(text, _mask, platform="fortiadc")
    assert count == 1 and "Kx7ospfAuth" not in masked and "set authentication-text " + M in masked
    assert "set mkey P1" in masked and "set authentication simple" in masked
    # FortiADC load-balance profile mysql-sharding: the bare `key` names a column (tests/v1 test_config_semantic_redaction).
    sharding = "config load-balance profile\n  edit MYSQL\n    set key account_id\n  next\nend\n"
    assert mask_credential_attributes(sharding, _mask, platform="fortiadc") == (sharding, 0)


def test_enc_prefix_stays_and_a_placeholder_is_not_masked_again():
    line = "        set ddns-key ENC Kq2Lw9Xc4Vn8"
    once, count = mask_set_line(line, _mask, platform="fortios")
    assert (once, count) == ("        set ddns-key ENC " + M, 1)
    assert mask_set_line(once, _mask, platform="fortios") == (once, 0)
    for marker in ("<REDACTED>", "<REDACTED:credential#3>", "ENC <redacted-secret>", '"<REDACTED>"'):
        assert mask_set_line("    set ddns-key " + marker, _mask, platform="fortios")[1] == 0


def test_junos_display_set_and_its_exceptions():
    lines = {
        'set system license keys key "Kq2LicenseKey"': 'set system license keys key "' + M + '"',
        "set forwarding-options enhanced-hash-key symmetric": None,
        "set forwarding-options hash-key family inet layer-3": None,
        "set protocols ospf area 0.0.0.0 interface ge-0/0/0.0 authentication md5 1 key " + M: None,
        "set policy-options prefix-list vpn-key 192.0.2.0/24": None,
        "set interfaces ge-0/0/0 description \"api key rotation\"": None,
        # A list is no attribute value (Auditor fixture rules/juniper-junos.aaa.external-login).
        "set system authentication-order [ tacplus radius password ]": None,
        # A trailing comment of a secret leaf (the hierarchical form prints it; the display set of the vJunos
        # 26.2R1.7 capture does not): the attribute is the word before the value, the comment stays.
        'set system login user user01 authentication encrypted-password "$6$Kq2Lw9$Xc4Vn8" ## SECRET-DATA':
            'set system login user user01 authentication encrypted-password "' + M + '" ## SECRET-DATA',
        'set snmp v3 usm local-engine user u1 authentication-sha authentication-key "$9$Kq2Lw9Xc4" ## SECRET-DATA':
            'set snmp v3 usm local-engine user u1 authentication-sha authentication-key "' + M + '" ## SECRET-DATA',
    }
    for line, expected in lines.items():
        masked, count = mask_set_line(line, _mask, platform="junos")
        assert (masked, count) == ((expected, 1) if expected else (line, 0)), line
    commented = 'set system root-authentication encrypted-password "$6$Kq2Lw9$Xc4Vn8" ## SECRET-DATA'
    masked, _ = mask_set_line(commented, _mask, platform="junos")
    assert mask_set_line(masked, _mask, platform="junos") == (masked, 0)
    assert credential_attributes.hits(commented, platform="junos") == [(1, "encrypted-password", commented.index('"'))]
    assert mask_junos_leaf('+    key "Kq2LicenseKey";', _mask) == ('+    key "' + M + '";', 1)
    assert mask_junos_leaf("    enhanced-hash-key symmetric;", _mask)[1] == 0
    assert mask_junos_leaf("    key 1;", _mask)[1] == 0


def test_only_set_lines_of_the_configuration_syntax():
    # No JSON key, NAME=value, XML, positional CLI, free text or log line; an indented `set` line outside a FortiOS or
    # FortiADC block (an IOS route map or crypto map) is not read.
    texts = ('{"password": "Kq2Json"}', "PASSWORD=Kq2Env", "<password>Kq2Xml</password>",
             "username op secret Kq2Ios", "route-map RM permit 10\n set session-key inbound esp 256 cipher Kq2\n",
             "Dec  8 10:00:01 host app[1]: set api-key Kq2Log", "the operator will set the password Kq2Text")
    for text in texts:
        assert mask_credential_attributes(text, _mask) == (text, 0), text


def test_idempotent_over_every_fixture_of_the_golden_audit():
    import json
    hits = json.loads((ROOT / "docs/security/credential-attribute-hits.json").read_text(encoding="utf-8"))["hits"]
    files = sorted({location.split("#")[0].rsplit(":", 1)[0] for _, location, _ in hits})
    assert files
    for relative in files:
        text = (ROOT / relative).read_text(encoding="utf-8")
        once, count = mask_credential_attributes(text, _mask)
        assert mask_credential_attributes(once, _mask) == (once, 0), relative


def test_secret_at_names_the_class_on_a_set_line():
    text = "config system ddns\n    edit 1\n        set ddns-key \"Kq2Lw9Xc4Vn8\"\n    next\nend\n"
    position = text.index("Kq2Lw9")
    assert secret_at(text, position)
    assert not secret_at(text, text.index("ddns-key"))
    assert credential_attributes.hits(text, platform="fortios") == [(3, "ddns-key", text.split("\n")[2].index('"'))]
