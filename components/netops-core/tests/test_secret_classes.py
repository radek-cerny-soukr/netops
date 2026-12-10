"""The closed list of secret classes (netops_core.secret_classes): data, exceptions and the context classifier."""
from __future__ import annotations

import re

import pytest

from netops_core import secret_classes
from netops_core.secret_classes import BY_ID, CLASSES, NOT_SECRET, PLATFORMS, classify

EXPECTED_CLASSES = (
    "password-hash", "protocol-key", "snmp-community", "snmp-v3-key", "token", "http-credential", "url-secret",
    "psk", "aaa-shared-secret", "ipsec-sa-key", "private-key", "known-target-secret", "credential-attribute",
)
# A syntax form whose class needs more than its own line: a table column, a Junos block or an IOS server block.
# The dialect modules see that context; the one-line classifier names them a fact or a suspect.
NEEDS_BLOCK = {
    ("snmp-community", "nxos", "{secret}  network-operator"),
    ("snmp-community", "junos", "community {secret} {"),
    ("aaa-shared-secret", "ios", " key 7 {secret}"),
    ("aaa-shared-secret", "linux", "192.0.2.0/24 {secret}"),
    ("ipsec-sa-key", "ios", "key: {secret}"),
}


def test_the_list_of_classes_is_closed():
    assert tuple(item.id for item in CLASSES) == EXPECTED_CLASSES
    assert secret_classes.CLASS_IDS == EXPECTED_CLASSES and set(BY_ID) == set(EXPECTED_CLASSES)
    assert secret_classes.REDACTION_VERSION == 1 and secret_classes.SECRET_CLASS_REDACTION_VERSION == 2
    assert secret_classes.ADMIN_SNAPSHOT_INPUTS == {1: "redacted-v1", 2: "redacted-v2"}
    assert secret_classes.REDACTION_ALIASES == {"minimal": "full"}


def test_every_syntax_form_holds_a_placeholder_and_names_a_known_platform():
    for item in CLASSES:
        assert item.syntax and item.title and item.covers
        for syntax in item.syntax:
            assert syntax.platform in PLATFORMS
            assert "{secret}" in syntax.form, (item.id, syntax.form)
            assert syntax.source == "synthetic" or syntax.source.startswith("components/netops-")


def test_every_platform_has_password_community_and_shared_secret_syntax():
    for class_id, minimum in (("password-hash", 9), ("snmp-community", 9), ("aaa-shared-secret", 8),
                              ("protocol-key", 8), ("snmp-v3-key", 8)):
        assert len({syntax.platform for syntax in BY_ID[class_id].syntax}) >= minimum, class_id


def test_c9800_psk_forms_set_the_key_without_akm():
    # `security wpa akm psk` is a line of its own without a key; no captured C9800 WLAN configuration exists in
    # the repository, so the set-key forms are synthetic and say so.
    syntax = [item for item in BY_ID["psk"].syntax if "set-key" in item.form]
    assert [item.form for item in syntax] == [
        f" security wpa psk set-key {encoding} {kind} {{secret}}" for encoding in ("ascii", "hex") for kind in (0, 8)]
    assert {item.source for item in syntax} == {"synthetic"}
    assert not any(re.search(r"\bakm\b", item.form) for item in BY_ID["psk"].syntax)


def _section(lines, index):
    parents = " / ".join(lines[:index])
    return parents.removeprefix("config ")


def _positions():
    for item in CLASSES:
        if item.id == "known-target-secret":
            continue
        for syntax in item.syntax:
            lines = syntax.form.split(" / ")
            for index, line in enumerate(lines):
                if "{secret}" in line:
                    for match in re.finditer(r"\{secret\}", line):
                        yield item.id, syntax.platform, line, _section(lines, index), match.start()


@pytest.mark.parametrize("class_id,platform,line,section,start", list(_positions()))
def test_the_classifier_names_the_class_of_its_own_syntax(class_id, platform, line, section, start):
    value = "KcValue01"
    verdict = classify(line[:start].replace("{secret}", value), value, line=line.replace("{secret}", value),
                       section=section)
    if (class_id, platform, line) in NEEDS_BLOCK:
        assert verdict.verdict in ("fact", "suspect", "secret")
        return
    assert (verdict.verdict, verdict.name) == ("secret", class_id), verdict


def _other_tokens():
    # Every token of every taxonomy line that is not (or does not hold) the placeholder: keywords, names, ids,
    # addresses, algorithms, key sizes, types and the lines of the enclosing sections.
    value = "KcValue01"
    for item in CLASSES:
        if item.id == "known-target-secret":
            continue
        for syntax in item.syntax:
            lines = syntax.form.split(" / ")
            for index, line in enumerate(lines):
                text = line.replace("{secret}", value)
                for match in re.finditer(r"\S+", text):
                    if value not in match.group():
                        yield item.id, syntax.platform, text, _section(lines, index), match.start(), match.group()


@pytest.mark.parametrize("class_id,platform,line,section,start,token", list(_other_tokens()),
                         ids=lambda item: item if isinstance(item, str) else str(item))
def test_no_token_of_a_taxonomy_form_but_the_value_is_a_secret(class_id, platform, line, section, start, token):
    # Review sanit-integ-r2, blocking 1: SPIs, algorithms, key sizes, types and keywords of a form stay visible; only
    # the placeholder position is a secret (classify with the whole line, as the redaction analysis calls it).
    verdict = classify(line[:start], token, line=line, section=section)
    assert verdict.verdict != "secret", (class_id, platform, line, token, verdict)


@pytest.mark.parametrize("line,token,name", [
    (" ipv6 ospf encryption ipsec spi 1001 esp aes-cbc 128 K1 sha1 K2", "aes-cbc", "auth-algorithm"),
    (" ipv6 ospf encryption ipsec spi 1001 esp aes-cbc 128 K1 sha1 K2", "128", None),
    (" ipv6 ospf encryption ipsec spi 1001 esp aes-cbc 128 K1 sha1 K2", "esp", None),
    (" ipv6 ospf encryption ipsec spi 1001 esp aes-cbc 128 K1 sha1 K2", "sha1", "auth-algorithm"),
    (" ipv6 ospf authentication ipsec spi 256 md5 K", "md5", "auth-algorithm"),
    (" ipv6 ospf encryption ipsec spi 1001 esp aes-cbc 256 7 K1 sha1 7 K2", "256", None),
    (" ipv6 ospf encryption ipsec spi 1001 esp aes-cbc 256 7 K1 sha1 7 K2", "7", "encrypted-flag"),
    (" ospfv3 authentication ipsec spi 500 md5 0 K", "0", "encrypted-flag"),
    (" ipv6 ospf encryption ipsec spi 1001 esp null sha1 7 K", "7", "encrypted-flag"),
    (" ipv6 ospf encryption ipsec spi 1001 esp 3des 7 K1 md5 K2", "3des", None),
    (" set session-key inbound esp 256 cipher K1 authenticator K2", "cipher", None),
    (" set session-key inbound esp 256 cipher K1 authenticator K2", "authenticator", None),
    (" set session-key inbound esp 256 cipher K1 authenticator K2", "256", None),
    (" set session-key outbound ah 257 K", "257", None),
    # IS-IS of EOS and the IKEv2 pre-share key (review sanit-integ-r2, non-blocking): the type before the key
    ("   isis authentication key 7 K level-2", "7", "encrypted-flag"),
    ("   isis authentication key 0 K level-2", "level-2", None),
    ("   isis authentication key-id 2 algorithm sha-256 key 0 K level-1", "sha-256", None),
    ("   isis authentication key-id 2 algorithm sha-256 key 0 K level-1", "0", "encrypted-flag"),
    ("   authentication key 0 K", "0", "encrypted-flag"),
    (" authentication local pre-share key 6 K", "6", "encrypted-flag"),
    (" authentication local pre-share key 0 K", "0", "encrypted-flag"),
])
def test_ipsec_isis_and_ikev2_keywords_algorithms_and_types_are_not_secrets(line, token, name):
    start = re.search(r"(?<=\s)%s(?=\s|$)" % re.escape(token), line).start()
    verdict = classify(line[:start], token, line=line)
    assert verdict.verdict != "secret", verdict
    if name:
        assert (verdict.verdict, verdict.name) == ("not-secret", name), verdict


@pytest.mark.parametrize("line,key", [
    (" ipv6 ospf encryption ipsec spi 1001 esp aes-cbc 128 K1 sha1 K2", "K1"),
    (" ipv6 ospf encryption ipsec spi 1001 esp aes-cbc 128 K1 sha1 K2", "K2"),
    (" ipv6 ospf encryption ipsec spi 1001 esp aes-cbc 256 7 K1 sha1 7 K2", "K1"),
    (" ipv6 ospf encryption ipsec spi 1001 esp 3des 7 K1 md5 K2", "K1"),
    (" ipv6 ospf encryption ipsec spi 1001 esp des K1 md5 K2", "K1"),
    (" ipv6 ospf encryption ipsec spi 1001 esp null sha1 7 K", "K"),
    (" ipv6 ospf authentication ipsec spi 256 md5 K", "K"),
    (" ospfv3 authentication ipsec spi 500 md5 0 K", "K"),
    (" area 1 authentication ipsec spi 500 sha1 K", "K"),
    (" set session-key inbound esp 256 cipher K1 authenticator K2", "K1"),
    (" set session-key inbound esp 256 cipher K1 authenticator K2", "K2"),
    (" set session-key outbound ah 257 K", "K"),
])
def test_manual_sa_keys_are_secrets_only_at_their_positions(line, key):
    start = re.search(r"(?<=\s)%s(?=\s|$)" % key, line).start()
    verdict = classify(line[:start], key, line=line)
    assert (verdict.verdict, verdict.name, verdict.rule) == ("secret", "ipsec-sa-key", "manual-sa-key"), verdict


@pytest.mark.parametrize("prefix,value,class_id", [
    ("radius-server key ", "4711", "aaa-shared-secret"),
    ("radius-server key ", "6", "aaa-shared-secret"),
    ("radius-server key 6 ", "failed", "aaa-shared-secret"),
    ("tacacs-server host 192.0.2.50 key 7 ", "down", "aaa-shared-secret"),
    ("neighbor 192.0.2.2 password 6 ", "disabled", "protocol-key"),
    ("PresharedKey = ", "false", "psk"),
    ("", "$apr1$salt$KcValue01", "password-hash"),
])
def test_unambiguous_labels_take_precedence_over_value_heuristics(prefix, value, class_id):
    verdict = classify(prefix, value)
    assert (verdict.verdict, verdict.name) == ("secret", class_id)


@pytest.mark.parametrize("line,position,verdict,name", [
    ("ntp authentication-key 1 md5 X 7", 2, "not-secret", "key-id"),
    ("ntp authentication-key 1 md5 X 7", 3, "not-secret", "auth-algorithm"),
    ("ntp authentication-key 1 md5 X 7", 4, "secret", "protocol-key"),
    ("ntp authentication-key 1 md5 X 7", 5, "not-secret", "encrypted-flag"),
    ("ntp authentication-key 1 md5", 3, "secret", "protocol-key"),
    ("ntp authentication-key 7 md5 X", 2, "not-secret", "key-id"),
    ("ntp key 7 md5 X", 2, "not-secret", "key-id"),
    ("ip ospf message-digest-key 7 md5 X", 3, "not-secret", "key-id"),
    ("key-string 7 X", 1, "not-secret", "encrypted-flag"),
    ("key-string 7 X", 2, "secret", "protocol-key"),
    ("key-string 7", 1, "secret", "protocol-key"),
    ("radius-server key 7 X", 2, "not-secret", "encrypted-flag"),
    ("radius-server key 7 X", 3, "secret", "aaa-shared-secret"),
    ("radius-server key 7", 2, "secret", "aaa-shared-secret"),
    ("radius-server key 6 7", 3, "secret", "aaa-shared-secret"),
    ("neighbor 192.0.2.2 password encrypted X", 3, "not-secret", "auth-algorithm"),
    ("standby 1 authentication md5 key-string 7 X", 5, "not-secret", "encrypted-flag"),
    ("password 7 X", 1, "not-secret", "encrypted-flag"),
    ("password 7 X", 2, "secret", "password-hash"),
    ("password 7", 1, "secret", "password-hash"),
    ("key-octet-string 7 X cryptographic-algorithm AES_256_CMAC", 1, "not-secret", "encrypted-flag"),
    ("key-octet-string 7 X cryptographic-algorithm AES_256_CMAC", 2, "secret", "protocol-key"),
    ("key-octet-string X cryptographic-algorithm AES_256_CMAC", 1, "secret", "protocol-key"),
    # 3 is the 3DES-encrypted storage type of NX-OS (_TYPE_TOKEN).
    ("    key-string 3 X", 1, "not-secret", "encrypted-flag"),
    ("    key-string 3 X", 2, "secret", "protocol-key"),
    ("  ip ospf authentication-key 3 X", 3, "not-secret", "encrypted-flag"),
    ("  ip ospf authentication-key 3 X", 4, "secret", "protocol-key"),
    # key chain KC / key 7: a key id, also where cisco-typed matches `key 7 `.
    ("key 7", 1, "not-secret", "key-id"),
    (" key 7", 1, "not-secret", "key-id"),
])
def test_following_token_distinguishes_a_type_or_algorithm_from_a_value(line, position, verdict, name):
    token = list(re.finditer(r"\S+", line))[position]
    actual = classify(line[:token.start()], token.group(), line=line)
    assert (actual.verdict, actual.name) == (verdict, name)


@pytest.mark.parametrize("prefix,value,name", [
    ("key chain ", "OSPF-KC", "key-chain-name"),
    ("set auth-keychain ", "OSPF-KC", "key-chain-name"),
    ("ntp authentication-key ", "1", "key-id"),
    ("  Authentication Server Key Index= ", "1", "key-metadata"),
    ("set rekey ", "enable", "rekey"),
    ("set public-key ", "AAAAexample", "public-key"),
    ("crypto key generate rsa modulus ", "2048", "crypto-key-generate"),
    (" ip ospf authentication ", "message-digest", "auth-algorithm"),
    ("snmp-server user netops-ro NETOPS-RO v3 auth ", "sha", "auth-algorithm"),
    ("Community: ", "65000:100 no-export", "bgp-community"),
    ("      Extcommunity: ", "RT:65000:20", "bgp-community"),
    ("BGP community ", "entries", "label-word"),
    ("host key fingerprint ", "SHA256:abcdef", "fingerprint"),
    ("Login failed due to invalid username/password for user ", "netops-op", "user-name"),
    ("password ", "hash sha2", "password-setting"),
    ("    (root) ", "NOPASSWD: /usr/sbin/sshd -T", "sudoers-tag"),
])
def test_explicit_exceptions_are_not_secrets(prefix, value, name):
    verdict = classify(prefix, value)
    assert (verdict.verdict, verdict.name) == ("not-secret", name), verdict
    assert any(name == entry[0] for entry in NOT_SECRET) or name in ("label-word", "password-setting", "sudoers-tag")


@pytest.mark.parametrize("prefix,value,kind", [
    ("/etc/rsyslog.d/60-remote.conf:", "*.* @@192.0.2.50:514", "text"),
    ("remote-gw: ", "192.0.2.9", "ipv4"),
    ("usb_wan_mac: ", "00:00:5e:00:53:01", "mac"),
    ("IMSI: ", "001010123456789", "number"),
    ("PSK ", "mismatch error", "diagnostic-word"),
    ("PSK ", "disabled", "state"),
])
def test_network_facts_are_facts(prefix, value, kind):
    assert classify(prefix, value) == secret_classes.Verdict("fact", kind)


@pytest.mark.parametrize("position,verdict,name", [
    (2, "not-secret", "key-id"), (3, "not-secret", "auth-algorithm"), (4, "secret", "protocol-key"),
    (5, "not-secret", "encrypted-flag"),
])
@pytest.mark.parametrize("before", ["hostname R1\n", "hostname R1\r\n!\n", "x" * 200 + "\n"])
def test_a_prefix_taken_from_a_whole_text_is_aligned_with_its_last_line(before, position, verdict, name):
    # P0a r3 review: a prefix longer than the line (several lines of a text) decides like the line alone.
    line = "ntp authentication-key 1 md5 X 7"
    token = list(re.finditer(r"\S+", line))[position]
    actual = classify(before + line[:token.start()], token.group(), line=line)
    assert (actual.verdict, actual.name) == (verdict, name)
    assert classify(before + "key chain KC\n key ", "7", line=" key 7", section="key chain KC") == \
        classify(" key ", "7", line=" key 7", section="key chain KC")


def test_a_prefix_without_the_indentation_of_the_line_is_found_inside_it():
    actual = classify("key-string 7 ", "X", line="   key-string 7 X")
    assert (actual.verdict, actual.name) == ("secret", "protocol-key")
    flag = classify("key-string ", "7", line="   key-string 7 X")
    assert (flag.verdict, flag.name) == ("not-secret", "encrypted-flag")


def test_every_positional_type_rule_name_exists():
    names = {rule for _, rule, _ in secret_classes._CLASS_RULES}
    assert secret_classes._POSITIONAL_TYPE_RULE_NAMES <= names
    # Against a literal list (review sanit-r3, non-blocking): a rule added to or dropped from the positional rules
    # changes this test; every rule of a listed name is positional.
    assert secret_classes._POSITIONAL_TYPE_RULE_NAMES == {
        "authentication-key", "aaa-key", "key-string", "neighbor-password", "ntp-key", "fhrp-text", "cisco-typed",
        "macsec-key-octet-string", "wpa-psk-set-key", "manual-sa-key"}
    assert len(secret_classes._POSITIONAL_TYPE_RULES) == 10
    assert not any("akm" in rule for _, rule, _ in secret_classes._CLASS_RULES)
    assert not any(re.search(r"\bakm\b", pattern.pattern) for _, _, pattern in secret_classes._CLASS_RULES)


@pytest.mark.parametrize("before", ["router isis CORE\n", "router isis CORE\n   is-type level-2\n"])
def test_isis_authentication_key_under_router_isis_with_a_multi_line_prefix(before):
    # Review sanit-integ-r2, non-blocking: the prefix of a whole text is normalised to one line.
    line = "   authentication key 0 K"
    key = classify(before + "   authentication key 0 ", "K", line=line, section="router isis CORE")
    assert (key.verdict, key.name, key.rule) == ("secret", "protocol-key", "isis-authentication-key")
    flag = classify(before + "   authentication key ", "0", line=line, section="router isis CORE")
    assert (flag.verdict, flag.name) == ("not-secret", "encrypted-flag")


@pytest.mark.parametrize("line,token,name", [
    ("set password ENC Kv1", "ENC", "encrypted-flag"),
    ("set psksecret ENC Kv1", "ENC", "encrypted-flag"),
    ("rocommunity Kv1 192.0.2.0/24", "192.0.2.0/24", None),
    ("snmp-server host 192.0.2.61 traps version 2c Kv1", "version", None),
    ("snmp-server host 192.0.2.61 traps version 2c Kv1", "traps", None),
    ("Proxy-Authorization: Basic Kv1", "Basic", None),
    ("-----BEGIN RSA PRIVATE KEY----- Kv1 -----END RSA PRIVATE KEY-----", "-----END", "label-word"),
    ("-----BEGIN RSA PRIVATE KEY----- Kv1 -----END RSA PRIVATE KEY-----", "RSA", None),
])
def test_flags_armor_and_keywords_around_a_value_are_not_secrets(line, token, name):
    start = [match.start() for match in re.finditer(r"\S+", line) if match.group() == token][-1]
    verdict = classify(line[:start], token, line=line)
    assert verdict.verdict != "secret", verdict
    if name:
        assert (verdict.verdict, verdict.name) == ("not-secret", name), verdict
    assert classify(line[:line.index("Kv1")], "Kv1", line=line).verdict == "secret"


@pytest.mark.parametrize("line,token,expected", [
    # Review sanit-r3, 1: only a word of the closed list of schemes is skipped; a continued line keeps the token secret.
    ("Authorization: PVEAPIToken=root@pam!netops=5f1e2d3c-0a1b-4c5d-8e9f-0123456789ab Accept: application/json",
     "PVEAPIToken=root@pam!netops=5f1e2d3c-0a1b-4c5d-8e9f-0123456789ab", ("secret", "http-credential")),
    ("Authorization: dXNlcjpwYXNzd29yZA Host: 192.0.2.10", "dXNlcjpwYXNzd29yZA", ("secret", "http-credential")),
    ("Proxy-Authorization: dXNlcjpwYXNzd29yZA Host: 192.0.2.10", "dXNlcjpwYXNzd29yZA", ("secret", "http-credential")),
    ("Authorization: Basic dXNlcjpwYXNzd29yZA Host: 192.0.2.10", "Basic", ("not-secret", "label-word")),
    ("authorization: BEARER Kv1 Host: 192.0.2.10", "BEARER", ("not-secret", "label-word")),
    ("Authorization: NTLM Kv1 Host: 192.0.2.10", "NTLM", ("not-secret", "label-word")),
    ("Authorization: AWS4-HMAC-SHA256 Credential=Kv1 Host: 192.0.2.10", "AWS4-HMAC-SHA256", ("not-secret", "label-word")),
])
def test_only_a_listed_authorization_scheme_is_skipped_on_a_continued_line(line, token, expected):
    start = line.index(token)
    verdict = classify(line[:start], token, line=line)
    assert verdict.verdict == expected[0], verdict
    if expected[1]:
        assert verdict.name == expected[1], verdict


@pytest.mark.parametrize("prefix,value,expected", [
    # Review sanit-r3, non-blocking: without ``line=`` the key size after aes-cbc and a lone type 0|7 after the
    # algorithm are not keys; the key after them stays a secret.
    (" ipv6 ospf encryption ipsec spi 1001 esp aes-cbc ", "128", None),
    (" ipv6 ospf encryption ipsec spi 1001 esp aes-cbc 256 ", "7", ("not-secret", "encrypted-flag")),
    (" ipv6 ospf encryption ipsec spi 1001 esp aes-cbc 128 K1 sha1 ", "7", ("not-secret", "encrypted-flag")),
    (" ospfv3 authentication ipsec spi 500 md5 ", "0", ("not-secret", "encrypted-flag")),
    (" ipv6 ospf encryption ipsec spi 1001 esp aes-cbc 128 ", "K1", ("secret", "ipsec-sa-key")),
    (" ipv6 ospf encryption ipsec spi 1001 esp aes-cbc 256 7 ", "K1", ("secret", "ipsec-sa-key")),
    (" ospfv3 authentication ipsec spi 500 md5 0 ", "K", ("secret", "ipsec-sa-key")),
    (" ipv6 ospf authentication ipsec spi 256 md5 ", "0123456789abcdef0123456789abcdef", ("secret", "ipsec-sa-key")),
])
def test_manual_sa_key_sizes_and_types_without_the_line(prefix, value, expected):
    verdict = classify(prefix, value)
    if expected is None:
        assert verdict.verdict != "secret", verdict
    else:
        assert (verdict.verdict, verdict.name) == expected, verdict


@pytest.mark.parametrize("line,cak_type", [("   key 1234ABCD 7 K", "7"), ("   key 1234abcd 0 K", "0"),
                                           ("   key 0A1B 8a K", "8a")])
def test_eos_macsec_key_types_match_the_dialect(line, cak_type):
    # Review sanit-r3, non-blocking: the classifier knows the types 0|7|8a that the EOS dialect masks.
    section = "mac security"
    key = classify(line[:line.rindex(" K") + 1], "K", line=line, section=section)
    assert (key.verdict, key.name, key.rule) == ("secret", "protocol-key", "macsec-key"), key
    flag = classify(line[:line.index(" %s " % cak_type) + 1], cak_type, line=line, section=section)
    assert flag.verdict != "secret", flag
    ckn = line.split()[1]
    assert classify(line[:line.index(ckn)], ckn, line=line, section=section).verdict != "secret"


# W13 doplnění: one URL userinfo rule (RFC 3986 authority) for Helper, Admin and Auditor collection errors (§83)
@pytest.mark.parametrize(("text", "userinfo"), [
    ("https://hooks.example.test?to=ops@example.org", None),
    ("https://hooks.example.test:8443?to=ops@example.org", None),
    ("https://hooks.example.test:8443/notify#ops@example.org", None),
    ("http://[2001:db8::7]:8080?to=ops@example.org", None),
    ("https://T0KEN@hooks.example.test?to=ops@example.org", "T0KEN"),
    ("https://user:pa?ss#1@host/notify", "user:pa?ss#1"),
    ("https://user:p@ss@hooks.example.test:8443/notify?to=ops@example.org", "user:p@ss"),
    ("ftp://backup:pw7@192.0.2.7/image.bin", "backup:pw7"),
])
def test_url_userinfo_ends_at_the_rfc_3986_authority(text, userinfo):
    match = secret_classes.URL_USERINFO.search(text)
    assert (match[2] if match else None) == userinfo
    if match:
        # the host, port, path and query after the userinfo stay whole
        assert text[match.end():] == text.split(userinfo + "@", 1)[1]


# w13-dopl-r2 (1): Helper, Admin and Auditor mask the whole userinfo through one function
@pytest.mark.parametrize(("text", "masked"), [
    ("https://sk_live_KEY:@api.example.test/v1", "https://<m>@api.example.test/v1"),
    ("https://ghp_TOKEN:x-oauth-basic@github.com/org/repo", "https://<m>@github.com/org/repo"),
    ("https://user:pa?ss#1@host/notify", "https://<m>@host/notify"),
    ("https://hooks.example.test:8443?to=ops@example.org", "https://hooks.example.test:8443?to=ops@example.org"),
    ("https://<m>@host/notify", "https://<m>@host/notify"),
])
def test_mask_url_userinfo_masks_the_whole_userinfo_once(text, masked):
    assert secret_classes.mask_url_userinfo(text, lambda: "<m>", keep=lambda userinfo: userinfo == "<m>") == masked


@pytest.mark.parametrize("line,token,secret", [
    # W1 (sanitize.FORTI_ENC): ENC is a word of its own outside FortiOS and FortiADC.
    ("set vlans ENC vlan-id 30", "vlan-id", False),
    ("set security address-book global address ENC 192.0.2.5/32", "192.0.2.5/32", False),
    ('set interfaces ge-0/0/1 description "ENC uplink"', 'uplink"', False),
    ("set password ENC Kv1", "Kv1", True),
    ("ENC U2VjcmV0VmFsdWVBQkNERUY= more words", "U2VjcmV0VmFsdWVBQkNERUY=", True),
])
def test_a_word_after_enc_is_a_value_only_at_the_end_of_its_line(line, token, secret):
    start = line.index(token)
    assert (classify(line[:start], token, line=line).verdict == "secret") is secret


def test_secret_at_classifies_the_token_of_a_position_in_a_whole_text():
    text = "hostname r1\nsnmp-server community Kv1 RO\n  Community: 65000:100 no-export\n"
    assert secret_classes.secret_at(text, text.index("Kv1") + 1)
    assert not secret_classes.secret_at(text, text.index("65000"))
    assert not secret_classes.secret_at(text, text.index("r1"))
    assert secret_classes.token_at(text, text.index("Kv1") + 1) == (text.index("Kv1"), text.index("Kv1") + 3)


def _webhook_probes():
    import runpy
    from pathlib import Path

    loaded = runpy.run_path(str(Path(__file__).resolve().parent / "fixtures" / "secret_value_probes.py"))
    return [pytest.param(probe, loaded["text"](probe), id=probe["id"]) for probe in loaded["PROBES"]
            if any(form.search(loaded["text"](probe)) for form in secret_classes.WEBHOOK_PATH_SECRETS)]


@pytest.mark.parametrize("probe,text", _webhook_probes())
def test_a_second_pass_of_the_webhook_path_rule_changes_nothing(probe, text):
    """The response chain applies the webhook path rule to a text the capture masked already: the second pass finds no
    token, and the IDs of the path (keep) stay."""
    counter = iter(range(1, 100))
    first = secret_classes.mask_webhook_path_secrets(text, lambda: "<REDACTED:credential#%d>" % next(counter))
    assert all(value not in first for value in probe["values"].values())
    assert secret_classes.mask_webhook_path_secrets(first, lambda: "<SECOND>") == first
    for form in secret_classes.WEBHOOK_PATH_SECRETS:
        assert form.sub(lambda match: match[1] + "<SECOND>", first) == first
    for fact in probe["keep"]:
        assert fact in first, (probe["id"], fact)


# Slack IDs of the workflow and trigger probes (a team, an app and a workflow ID).
_SLACK_IDS = ("T0PRB1A2B3C", "A0PRB4D5E6F", "581392746021395813")


@pytest.mark.parametrize("path", [
    "workflows/%s/%s/%s/" % _SLACK_IDS,
    "triggers/%s/%s/" % (_SLACK_IDS[0], _SLACK_IDS[2]),
    "services/%s/B0PRB4D5E6F/" % _SLACK_IDS[0],
])
@pytest.mark.parametrize("scheme", ["https://", ""])
def test_slack_ids_stay_after_any_number_of_passes(path, scheme):
    kept = scheme + "hooks.slack.com/" + path
    text = kept + "Pr0bWfX7qLm2Wv9Nc4Tz8Hd3Kq6Jx"
    for _ in range(3):
        text = secret_classes.mask_webhook_path_secrets(text, lambda: "<REDACTED:credential#1>")
        assert text == kept + "<REDACTED:credential#1>"


# --- values after a label (1.0.19): routing_key, service_key and activation-code in any text -----------------------

_KEY = "9d8c7b6a5f4e3d2c1b0a9f8e7d6c5b4a"
_CODE = "PRB7Q2LM9XC4VN8B"


@pytest.mark.parametrize("prefix", [
    '{"routing_key": "', '{"service_key":"', 'body {"routing_key" : "', '{\\"routing_key\\": \\"',
    'set http-body "{\\"service_key\\": \\"', "routing_key: ",
])
def test_a_json_integration_key_is_a_token_in_plain_and_escaped_json(prefix):
    """The plain JSON member reaches the class rules without its quotes (_JSON_KEY); one rule takes both forms."""
    assert classify(prefix, _KEY) == secret_classes.Verdict("secret", "token", "json-integration-key")


@pytest.mark.parametrize("text,masked", [
    ('{"routing_key": "%s", "event_action": "trigger"}' % _KEY, '{"routing_key": "<M>", "event_action": "trigger"}'),
    ('set http-body "{\\"routing_key\\": \\"%s\\", \\"event_action\\": \\"trigger\\"}"' % _KEY,
     'set http-body "{\\"routing_key\\": \\"<M>\\", \\"event_action\\": \\"trigger\\"}"'),
    ('body {"service_key":"%s"} sent' % _KEY, 'body {"service_key":"<M>"} sent'),
    ('set comment "FortiToken Mobile for alice, activation-code %s until Friday"' % _CODE,
     'set comment "FortiToken Mobile for alice, activation-code <M> until Friday"'),
    ("activation-code: %s" % _CODE, "activation-code: <M>"),
    ('set activation-code "%s"' % _CODE, 'set activation-code "<M>"'),
])
def test_mask_labeled_secret_values_masks_only_the_value(text, masked):
    masked = masked.replace("<M>", "<redacted-secret>")
    assert secret_classes.mask_labeled_secret_values(text, lambda: "<redacted-secret>") == masked
    # a second pass finds the placeholder, not a value
    assert secret_classes.mask_labeled_secret_values(masked, lambda: "<SECOND>") == masked


@pytest.mark.parametrize("text", [
    'set activation-code ""', '{"routing_key": "", "event_action": "trigger"}', "service_key rotation pending",
    "activation-code\n%s" % _CODE, "activation-code <redacted-secret>", "activation-code ENC <redacted-secret>",
    '{"routing_key": "<REDACTED:credential#3>"}', '{"routing_key": "<vault-secret:pagerduty>"}',
    "set activation-expire 72", "the routing_keys list", "activation-code-expiry 7",
])
def test_mask_labeled_secret_values_leaves_text_without_such_a_value(text):
    assert secret_classes.labeled_redaction_spans(text) == []
    assert secret_classes.mask_labeled_secret_values(text, lambda: "<M>") == text


def test_the_masks_are_taken_in_text_order():
    text = "activation-code %s and {\"routing_key\": \"%s\"}" % (_CODE, _KEY)
    numbers = iter(range(1, 9))
    assert secret_classes.mask_labeled_secret_values(text, lambda: "<REDACTED:credential#%d>" % next(numbers)) == (
        'activation-code <REDACTED:credential#1> and {"routing_key": "<REDACTED:credential#2>"}')


def test_skip_separators_always_moves_forward():
    text = 'activation-code: "x"\n"y"'
    assert secret_classes.skip_separators(text, len("activation-code")) == text.index("x")
    assert secret_classes.skip_separators(text, text.index("x")) == text.index("x")
    assert secret_classes.skip_separators(text, text.index("\n") - 1) == text.index("\n")
    assert secret_classes.skip_separators("", 0) == 0


def test_every_webhook_path_form_names_a_webhook_path_word():
    for prefix, _token in secret_classes.WEBHOOK_PATH_FORMS:
        assert any(word in prefix.lower() for word in secret_classes.WEBHOOK_PATH_WORDS), prefix
    assert set(secret_classes.SECRET_VALUE_LABELS) == {"routing_key", "service_key", "activation-code"}
