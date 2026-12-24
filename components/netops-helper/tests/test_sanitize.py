#!/usr/bin/env python3
"""Dependency-free regression tests for contextual secret redaction."""

from __future__ import annotations

import pytest

from netops_helper.sanitize import redact


def test_log_language_is_preserved() -> None:
    source = "sshd: Failed password for invalid user admin from host.invalid"
    assert redact(source) == source


def test_snmp_status_redacts_the_value_not_the_neighboring_word() -> None:
    source = "SNMP community string configured: public"
    cleaned = redact(source)
    assert cleaned == "SNMP community string configured: <REDACTED>"
    assert "public" not in cleaned


@pytest.mark.parametrize("signature", ["synthetic-signature", '"synthetic signature"'])
def test_parameterized_http_authorization_keeps_only_the_scheme(signature):
    # Fail closed (1.0.24): the parameters after the scheme (also the public scope) are one marker.
    import json
    from netops_helper.sanitize import redact_response

    text = ("Authorization: AWS4-HMAC-SHA256 Credential=id/date/region/service/aws4_request, "
            f"SignedHeaders=host;x-amz-date, Signature={signature}, Proof=synthetic-proof")
    expected = "Authorization: AWS4-HMAC-SHA256 <REDACTED>"
    assert redact(text) == expected
    assert redact_response(text) == expected
    assert json.loads(redact_response(json.dumps({"header": text}))) == {"header": expected}


def test_snmp_community_value_is_redacted_and_a_bgp_community_kept() -> None:
    # Secret classes (docs/security/secret-classes.md): `community` is a secret only in SNMP syntax.
    cleaned = redact("set snmp community private-community authorization read-only")
    assert cleaned == "set snmp community <REDACTED> authorization read-only"
    assert redact("rocommunity private-community 192.0.2.0/24") == "rocommunity <REDACTED> 192.0.2.0/24"
    for fact in ("community 65000:100", "  Community: 65000:100 no-export", "      Extcommunity: RT:65000:20",
                 "BGP community entries 2/80", " set community 65000:100 additive"):
        assert redact(fact) == fact


def test_a_radius_client_record_masks_the_secret_and_keeps_the_prefix() -> None:
    # aaa-shared-secret, Linux `192.0.2.0/24 {secret}` (netops_core.secret_classes): a clients-file record. The rule
    # is the Linux read step (engine._ssh_read), not a rule of the generic chain.
    from netops_core.plugins.lx.disclosure.sanitize_linux import redact_linux_radius_clients
    from netops_helper.sanitize import redact_response

    for record, masked in (("192.0.2.0/24 Rk7clientSecret", "192.0.2.0/24 <REDACTED>"),
                           ("  2001:db8:10::/48\tRk7client+Secret/9  ", "  2001:db8:10::/48\t<REDACTED>  ")):
        assert redact_linux_radius_clients(record) == masked
        assert redact_response(redact_linux_radius_clients("ok\n" + record + "\nend")) == "ok\n" + masked + "\nend"
    crlf = "ok\r\n198.51.100.0/24 testing123\r\nend"
    text = redact_linux_radius_clients(crlf)
    assert text == "ok\r\n198.51.100.0/24 <REDACTED>\r\nend"
    for published in (redact(text), redact_response(text)):
        assert "testing123" not in published and "198.51.100.0/24 <REDACTED>" in published
    # Network facts in the same shape stay: states, statement ends, route-filter keywords, next hops, longer lines.
    for fact in ("    2001:db8:900::1/128 [VALID]", "\t\t\t 2001:db8:45::1/64 (Tentative)",
                 "                  203.0.113.2/32 exact", "    192.0.2.0/24 except;", "192.0.2.0/24 orlonger;",
                 "192.0.2.0/24 198.51.100.1", "2001:db8:1::/48 2001:db8::1", "192.0.2.0/24 {", "192.0.2.0/24,",
                 "192.0.2.0/24 dev eth0 proto kernel scope link src 192.0.2.10",
                 "192.0.2.0/24 via 198.51.100.1 dev eth0", "192.0.2.1 localhost", "S* 192.0.2.0/24 [10/0] via 198.51.100.1"):
        assert redact_linux_radius_clients(fact) == fact
        assert redact(fact) == fact
        assert redact_response(fact) == fact


# Cisco IOS / IOS XE `show ip cef` rows of a prefix and its forwarding state, without an interface, and `ipset list`
# members with the nomatch flag: network facts (no secret) of the `<prefix> <word>` shape.
SHOW_IP_CEF = (
    "Prefix               Next Hop             Interface\n"
    "0.0.0.0/0            192.0.2.1            GigabitEthernet0/0\n"
    "0.0.0.0/8            drop\n"
    "127.0.0.0/8          drop\n"
    "192.0.2.0/24         attached             GigabitEthernet0/0\n"
    "192.0.2.0/32         receive              GigabitEthernet0/0\n"
    "192.0.2.1/32         attached             GigabitEthernet0/0\n"
    "192.0.2.255/32       receive              GigabitEthernet0/0\n"
    "198.51.100.0/24      glean\n"
    "203.0.113.0/24       punt\n"
    "203.0.113.128/25     discard\n"
    "224.0.0.0/4          drop\n"
    "224.0.0.0/24         receive\n"
    "240.0.0.0/4          drop\n"
    "255.255.255.255/32   receive\n"
)
IPSET_LIST = (
    "Name: blocklist\n"
    "Type: hash:net\n"
    "Revision: 7\n"
    "Header: family inet hashsize 1024 maxelem 65536 bucketsize 12 initval 0x2c1a9b37\n"
    "Size in memory: 552\n"
    "References: 1\n"
    "Number of entries: 2\n"
    "Members:\n"
    "192.0.2.0/24 nomatch\n"
    "198.51.100.0/24\n"
)


@pytest.mark.parametrize("text", [SHOW_IP_CEF, SHOW_IP_CEF.replace("\n", "\r\n"), IPSET_LIST],
                         ids=["show-ip-cef", "show-ip-cef-crlf", "ipset-list"])
def test_prefix_and_state_rows_stay_on_the_generic_chain(text) -> None:
    from netops_helper.sanitize import redact_response

    # `redact` drops terminal controls (CR); the rows themselves stay as they are.
    for published in (redact_response(text), redact(text)):
        assert published.replace("\r", "") == text.replace("\r", "")
        assert "<REDACTED>" not in published


def test_structured_and_cli_secrets_are_redacted() -> None:
    source = (
        'password=hunter2 token: abc "secret": "quoted value"\n'
        "enable secret 5 hashvalue\n"
        "username reader password 7 encoded\n"
        "snmp-server community public RO"
    )
    cleaned = redact(source)
    for hidden in ("hunter2", "abc", "quoted value", "hashvalue", "encoded", "public"):
        assert hidden not in cleaned
    for context in ("password=", "token:", '"secret":', "enable secret 5", "username reader"):
        assert context in cleaned


def test_inline_passphrase_assignment_masks_only_the_value() -> None:
    from netops_helper.proxy_sanitize import sanitize_text

    text = 'status=ok passphrase = "synthetic passphrase" mode=active'
    for clean in (redact, sanitize_text):
        assert clean(text) == "status=ok passphrase = <REDACTED> mode=active"


def test_exact_injected_secrets_and_diagnostic_context() -> None:
    from netops_helper.proxy_sanitize import sanitize_text

    source = (
        "time=10:23:45 host=host.invalid serial=DEVICE123 "
        "credential material-is-secret\n"
        "      128-length passwd            : enabled\n"
    )
    for sanitize in (redact, sanitize_text):
        cleaned = sanitize(source, secrets=("material-is-secret",))
        for visible in ("10:23:45", "host.invalid", "DEVICE123",
                        "      128-length passwd            : enabled\n"):
            assert visible in cleaned
        assert "material-is-secret" not in cleaned


def test_redaction_limit_is_still_enforced() -> None:
    try:
        redact("x" * 20, limit=10)
    except ValueError as exc:
        assert "explicit limit" in str(exc)
    else:
        raise AssertionError("redaction limit was not enforced")


def test_community_and_bearer_do_not_cross_line_breaks() -> None:
    source = 'config system snmp community\n    edit 1\n        set name "public"'
    assert redact(source) == 'config system snmp community\n    edit 1\n        set name <REDACTED:credential#1>'
    neighbor = "Neighbor 192.0.2.1 community\nlocalpref 100"
    assert redact(neighbor) == neighbor
    bearer = "The bearer\nof this packet"
    assert redact(bearer) == bearer


def test_type7_and_preshared_secrets_are_redacted() -> None:
    cleaned = redact(
        "radius-server host 192.0.2.9 key 7 0A1B2C\n"
        "ip ospf message-digest-key 1 md5 7 0A1B2C\n"
        "key-string 7 0A1B2C\n"
        "user reader password 7 0822455D0A16\n"
        "set psksecret ENC-free-value\n"
        "pre-shared-key: \"abc def\"\n"
        "wpa-passphrase=abc\n"
    )
    assert "0A1B2C" not in cleaned
    assert "0822455D0A16" not in cleaned
    assert "ENC-free-value" not in cleaned
    assert "abc def" not in cleaned
    assert "wpa-passphrase=<REDACTED>" in cleaned
    assert "radius-server host 192.0.2.9 key 7 <REDACTED>" in cleaned


def main() -> int:
    test_log_language_is_preserved()
    test_snmp_status_redacts_the_value_not_the_neighboring_word()
    test_legacy_whitespace_community_value_is_redacted()
    test_structured_and_cli_secrets_are_redacted()
    test_exact_injected_secrets_and_diagnostic_context()
    test_redaction_limit_is_still_enforced()
    test_community_and_bearer_do_not_cross_line_breaks()
    test_type7_and_preshared_secrets_are_redacted()
    print("sanitize_tests=passed")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())


PEM_BODY = "MIIBOgIBAAJBAKj34GkxFhD90vcNLYLInFEX6Ppy1tPf9Cnzj4p4WGeKLs1Pt8Qu\nKUpRKfFLfRYC9AIKjbJTWit+CqvjWYzvQwECAwEAAQ==\n"
PEM_FORMS = {
    "rsa": "RSA PRIVATE KEY", "ec": "EC PRIVATE KEY", "openssh": "OPENSSH PRIVATE KEY",
    "pkcs8": "PRIVATE KEY", "pkcs8-encrypted": "ENCRYPTED PRIVATE KEY",
    "dsa": "DSA PRIVATE KEY", "pgp": "PGP PRIVATE KEY BLOCK",
}


def test_every_private_key_pem_form_is_redacted_by_server_and_proxy() -> None:
    from netops_helper.proxy_sanitize import sanitize_text

    public = "-----BEGIN PUBLIC KEY-----\n" + PEM_BODY + "-----END PUBLIC KEY-----"
    certificate = "-----BEGIN CERTIFICATE-----\n" + PEM_BODY + "-----END CERTIFICATE-----"
    for clean in (redact, sanitize_text):
        assert clean("before\n" + public + "\nafter") == "before\n" + public + "\nafter"
        assert clean(certificate) == certificate
        for name, label in sorted(PEM_FORMS.items()):
            document = f"-----BEGIN {label}-----\n{PEM_BODY}-----END {label}-----"
            cleaned = clean(f"key {name}:\n{document}\nshow done")
            assert cleaned == f"key {name}:\n<PRIVATE-KEY-REDACTED>\nshow done", (clean, name)
        for name, label in sorted(PEM_FORMS.items()):
            truncated = clean(f"key {name}:\n-----BEGIN {label}-----\n{PEM_BODY[:40]}")
            assert truncated == f"key {name}:\n<PRIVATE-KEY-REDACTED>", (clean, name)
        assert clean("before\n" + public + "\nafter") == "before\n" + public + "\nafter"


def test_secret_length_threshold_is_three_utf8_bytes() -> None:
    from netops_helper.proxy_sanitize import sanitize_text

    for clean in (redact, sanitize_text):
        assert clean("device says abc here", ["abc"]) == "device says <REDACTED> here"
        for secret in ("žž", "éé", "ž1", "€"):
            cleaned = clean(f"device says {secret} here", [secret])
            assert cleaned == "device says <REDACTED> here", (clean, secret)
        for short in ("ab", "ž", "7"):
            assert clean(f"device says {short} here", [short]) == f"device says {short} here"
        assert clean("device says abc here", ["abc"]) == "device says <REDACTED> here"


QUOTED_SECRET_CASES = {
    "assigned-double": ('password="SYNTHHEAD\\" SYNTHTAIL42" user=reader', "user=reader"),
    "assigned-single": ("token: 'SYNTHHEAD\\' SYNTHTAIL42' user=reader", "user=reader"),
    "assigned-double-odd-backslashes": ('password="SYNTHHEAD\\\\\\" SYNTHTAIL42" user=reader', "user=reader"),
    "assigned-double-trailing-backslash-pair": ('password="SYNTHHEAD\\" SYNTHTAIL42\\\\" user=reader', "user=reader"),
    "assigned-double-unclosed": ('password="SYNTHHEAD SYNTHTAIL42\nuser=reader', "user=reader"),
    "assigned-single-unclosed": ("token: 'SYNTHHEAD SYNTHTAIL42\nuser=reader", "user=reader"),
    "assigned-double-unclosed-trailing-backslash": ('password="SYNTHHEAD SYNTHTAIL42\\\nuser=reader', "user=reader"),
    "cli-option-double": ('--password "SYNTHHEAD\\" SYNTHTAIL42" --host=sw1', "--host=sw1"),
    "cli-option-single": ("--token 'SYNTHHEAD\\' SYNTHTAIL42' --host=sw1", "--host=sw1"),
    "cli-option-double-trailing-backslash-pair": ('--password "SYNTHHEAD\\" SYNTHTAIL42\\\\" --host=sw1', "--host=sw1"),
    "cli-option-double-unclosed": ('--password "SYNTHHEAD SYNTHTAIL42\n--host=sw1', "--host=sw1"),
    "cli-option-single-unclosed": ("--token 'SYNTHHEAD SYNTHTAIL42\n--host=sw1", "--host=sw1"),
    "preshared-double": ('set psksecret "SYNTHHEAD\\" SYNTHTAIL42" ssid=lab', "ssid=lab"),
    "preshared-double-trailing-backslash-pair": ('set psksecret "SYNTHHEAD\\" SYNTHTAIL42\\\\" ssid=lab', "ssid=lab"),
    "preshared-double-unclosed": ('set psksecret "SYNTHHEAD SYNTHTAIL42\nset ssid=lab', "set ssid=lab"),
    "preshared-single": ("set psksecret 'SYNTHHEAD\\' SYNTHTAIL42' ssid=lab", "ssid=lab"),
    "preshared-single-trailing-backslash-pair": ("set psksecret 'SYNTHHEAD\\' SYNTHTAIL42\\\\' ssid=lab", "ssid=lab"),
    "preshared-single-unclosed": ("set psksecret 'SYNTHHEAD SYNTHTAIL42\nset ssid=lab", "set ssid=lab"),
    "snmp-cli-double": ('snmp-server community "SYNTHHEAD\\" SYNTHTAIL42" RO', "RO"),
    "snmp-cli-double-trailing-backslash-pair": ('set community "SYNTHHEAD\\" SYNTHTAIL42\\\\" RO', None),
    "snmp-cli-single": ("snmp-server community 'SYNTHHEAD\\' SYNTHTAIL42' RO", "RO"),
    "snmp-cli-single-trailing-backslash-pair": ("set community 'SYNTHHEAD\\' SYNTHTAIL42\\\\' RO", None),
    "snmp-cli-single-unclosed": ("snmp-server community 'SYNTHHEAD SYNTHTAIL42\nsnmp-server host 192.0.2.1", "snmp-server host 192.0.2.1"),
    "snmp-cli-double-unclosed": ('snmp-server community "SYNTHHEAD SYNTHTAIL42\nsnmp-server host 192.0.2.1', "snmp-server host 192.0.2.1"),
}


@pytest.mark.parametrize("source,public", QUOTED_SECRET_CASES.values(), ids=QUOTED_SECRET_CASES.keys())
def test_quoted_secret_leaves_no_fragment_in_the_output(source: str, public: str | None) -> None:
    cleaned = redact(source)
    assert "SYNTH" not in cleaned
    assert "TAIL42" not in cleaned
    assert "<REDACTED>" in cleaned
    if public is None:
        # set community carries the complete remaining line under the O1 policy.
        assert cleaned == "set community <REDACTED>"
    else:
        assert public in cleaned


def test_quoted_secret_without_escapes_keeps_the_neighboring_value() -> None:
    assert redact('password="plain value" user=reader') == "password=<REDACTED> user=reader"


@pytest.mark.parametrize("keyword", ["ENC", "bearer"])
def test_closed_quoted_secret_with_a_token_keyword_keeps_the_neighboring_value(keyword: str) -> None:
    assert redact(f'password="{keyword} value" user=reader') == "password=<REDACTED> user=reader"


@pytest.mark.parametrize("keyword", ["ENC", "bearer"])
def test_unclosed_quoted_secret_with_a_token_keyword_is_redacted_to_the_end_of_the_line(keyword: str) -> None:
    assert redact(f'password="{keyword} value user=reader\nnext=public') == "password=<REDACTED>\nnext=public"


@pytest.mark.parametrize("keyword", ["ENC", "bearer"])
@pytest.mark.parametrize("quote", ['"', "'"])
@pytest.mark.parametrize("punctuation", [",", "}", "]"])
def test_token_with_an_inner_quote_and_punctuation_is_redacted_whole(keyword: str, quote: str, punctuation: str) -> None:
    token = f"SYNTHHEAD{quote}{punctuation}SYNTHTAIL42"
    assert redact(f"{keyword} {token}") == f"{keyword} <REDACTED>"
    if keyword == "ENC":
        # A FortiOS ENC value ends its line (`set <attribute> ENC <value>`); a word after ENC that the line continues
        # after is no value (Junos `set vlans ENC vlan-id 30`), unless it has the base64 shape of an ENC value.
        cleaned = redact(f"set key ENC {token}\nset passwd ENC SECONDSECRET")
        assert cleaned == "set key ENC <REDACTED>\nset passwd ENC <REDACTED>"
        assert redact(f"ENC {token} more") == f"ENC {token} more"
        assert redact("ENC U2VjcmV0VmFsdWVBQkNERUY= more") == "ENC <REDACTED> more"
        return
    cleaned = redact(f"{keyword} {token} {keyword} SECONDSECRET")
    assert cleaned == f"{keyword} <REDACTED> {keyword} <REDACTED>"


@pytest.mark.parametrize("keyword", ["ENC", "bearer"])
@pytest.mark.parametrize("quote", ['"', "'"])
def test_escaped_quote_after_a_token_keyword_does_not_end_the_quoted_secret(keyword: str, quote: str) -> None:
    source = f"password={quote}{keyword} SYNTHHEAD\\{quote} SYNTHTAIL42{quote} user=reader"
    assert redact(source) == "password=<REDACTED> user=reader"


@pytest.mark.parametrize("keyword", ["ENC", "bearer"])
def test_closed_quoted_secret_with_only_a_token_keyword_keeps_the_neighboring_value(keyword: str) -> None:
    assert redact(f'password="{keyword} " user=reader') == "password=<REDACTED> user=reader"


@pytest.mark.parametrize("keyword", ["ENC", "bearer"])
def test_token_keyword_does_not_shift_the_next_quoted_secret(keyword: str) -> None:
    source = f'password="{keyword} value" token="SYNTHHEAD SYNTHTAIL42"'
    assert redact(source) == "password=<REDACTED> token=<REDACTED>"


# Quoted cookie values, Digest/OAuth parameter lists and a second Authorization header of the same line:
# fail closed (1.0.24) the whole value after the scheme, a whole Cookie value and a Set-Cookie value but its standard
# attributes at the end are one marker. Synthetic values only.
HTTP_QUOTED_CREDENTIALS = (
    ('Set-Cookie: sid="synthcookie1"; Path=/; HttpOnly', "Set-Cookie: <REDACTED>; Path=/; HttpOnly"),
    ('Cookie: sid="synthcookie2"; theme=dark', "Cookie: <REDACTED>"),
    ('Authorization: OAuth oauth_consumer_key="client", oauth_token="synthtok5", oauth_signature="synthsig3", '
     'oauth_nonce="n1"', "Authorization: OAuth <REDACTED>"),
    ('Authorization: Digest username="reader", realm="r", nonce="n1", uri="/x", response="synthresp4", opaque="o1"',
     "Authorization: Digest <REDACTED>"),
    ("authorization: Digest username=reader, nc=00000001, response=synthresp6", "authorization: Digest <REDACTED>"),
    ("Authorization: Bearer synthA1 and Proxy-Authorization: Basic synthB2 tail", "Authorization: Bearer <REDACTED>"),
)


@pytest.mark.parametrize(("text", "expected"), HTTP_QUOTED_CREDENTIALS)
def test_quoted_cookie_values_and_authorization_parameters_are_masked(text: str, expected: str) -> None:
    import json
    from netops_helper.sanitize import _http_credentials, redact_response

    assert _http_credentials(text) == expected
    assert redact(text) == expected
    assert redact_response(text) == expected
    # A JSON response stays a valid JSON document, also after a masked Bearer token.
    assert json.loads(redact_response(json.dumps({"header": text}))) == {"header": expected}
    assert json.loads(redact(json.dumps({"header": text}))) == {"header": expected}


# Cookie and Authorization grammar (RFC 6265, RFC 7616/8187, RFC 6750): an apostrophe inside a cookie
# value, blanks around `=`, the quote around a shell field, an extended Digest parameter, a parameter list that does
# not parse, a Bearer token that reads like the next header. Fail closed (1.0.24). Synthetic values only.
HTTP_GRAMMAR = (
    ("Cookie: pref=O'Brien; sid=synthck01", "Cookie: <REDACTED>"),
    ('Cookie: pref=O\'Reilly; sid="synthck02"', "Cookie: <REDACTED>"),
    ('Set-Cookie: sid= "synthck03"; Path=/', "Set-Cookie: <REDACTED>; Path=/"),
    ('Set-Cookie: sid = "synthck04"; Path=/; HttpOnly', "Set-Cookie: <REDACTED>; Path=/; HttpOnly"),
    # An apostrophe never ends a value: the shell quote and what follows it on the line are masked with it.
    ("curl -H 'Cookie: sid=synthck06' https://h.example.test/x", "curl -H 'Cookie: <REDACTED>"),
    ('Authorization: Digest realm="r", username*=UTF-8\'\'J%C3%A1n, response="synthresp7"',
     "Authorization: Digest <REDACTED>"),
    ('Authorization: Digest realm="r", ;bad, response="synthresp8"', "Authorization: Digest <REDACTED>"),
    ("Authorization: Digest username=O'Brien, response=synthresp9", "Authorization: Digest <REDACTED>"),
    ("Authorization: Bearer Proxy-Authorization=", "Authorization: Bearer <REDACTED>"),
)


@pytest.mark.parametrize(("text", "expected"), HTTP_GRAMMAR)
def test_cookie_and_authorization_grammar_masks_the_whole_credential(text: str, expected: str) -> None:
    import json
    from netops_helper.sanitize import _http_credentials, redact_response

    assert _http_credentials(text) == expected
    assert redact(text) == expected
    assert redact_response(text) == expected
    document = redact_response(json.dumps({"header": text}))
    assert json.loads(document) == {"header": expected}
    assert "synth" not in document and "Authorization=" not in document


# HTTP regression cases use (text, the result of
# _http_credentials, the synthetic secrets). Fail closed: no secret survives in _http_credentials, redact,
# redact_response and a JSON response, in a shell argument, a quoted log field and a JSON string too.
HTTP_REPRODUCTIONS = (
    ('Set-Cookie: sid="synthr1a"; Path=/; HttpOnly', "Set-Cookie: <REDACTED>; Path=/; HttpOnly", ("synthr1a",)),
    ('Cookie: sid="synthr1b"', "Cookie: <REDACTED>", ("synthr1b",)),
    ('Authorization: OAuth oauth_consumer_key="client", oauth_signature="synthr1c"', "Authorization: OAuth <REDACTED>",
     ("synthr1c",)),
    ('Authorization: Digest username="reader", realm="r", nonce="n1", uri="/x", response="synthr1d", opaque="o1"',
     "Authorization: Digest <REDACTED>", ("synthr1d",)),
    ('Cookie: pref=O\'Reilly; sid="synthr2a"', "Cookie: <REDACTED>", ("Reilly", "synthr2a")),
    ('Set-Cookie: sid= "synthr2b"; Path=/', "Set-Cookie: <REDACTED>; Path=/", ("synthr2b",)),
    ('Authorization: Digest realm="r", username*=UTF-8\'\'J%C3%A1n, response="synthr2c"',
     "Authorization: Digest <REDACTED>", ("synthr2c",)),
    ("Authorization: Bearer Proxy-Authorization=", "Authorization: Bearer <REDACTED>", ("Proxy-Authorization=",)),
    ("Cookie: pref=a')b; sid=synthr3a", "Cookie: <REDACTED>", ("synthr3a",)),
    ("Cookie: pref=a']b; sid=synthr3b", "Cookie: <REDACTED>", ("synthr3b",)),
    ("Cookie: pref=a'}b; sid=synthr3c", "Cookie: <REDACTED>", ("synthr3c",)),
    ("Cookie: sid=abc.Cookie:synthr3d; theme=light", "Cookie: <REDACTED>", ("synthr3d", "abc.")),
    ('Authorization: Digest realm="r", authorization=x, response="synthr3e"', "Authorization: Digest <REDACTED>",
     ("synthr3e",)),
    ("Authorization: Bearer Proxy-Authorization= status=200", "Authorization: Bearer <REDACTED>",
     ("Proxy-Authorization=",)),
    ('{"h":"Authorization: Digest realm=\\"r\\", nonce=\\"n\\", response=\\"synthr3f\\"","note":"x, y=z"}',
     '{"h":"Authorization: Digest <REDACTED>","note":"x, y=z"}', ("synthr3f",)),
)


@pytest.mark.parametrize(("text", "expected", "secrets"), HTTP_REPRODUCTIONS)
def test_every_review_reproduction_is_masked_in_all_four_paths(text: str, expected: str, secrets: tuple) -> None:
    import json
    from netops_helper.sanitize import _http_credentials, redact_response

    assert _http_credentials(text) == expected
    forms = [text, f"curl -H '{text}' https://h.example.test/x", f'msg="{text}" host=h1']
    documents = [json.dumps({"header": text})] + ([text, json.dumps({"log": text, "n": 1})] if text.startswith("{")
                                                  else [])
    for form in forms + documents:
        for path, result in (("_http_credentials", _http_credentials(form)), ("redact", redact(form)),
                             ("redact_response", redact_response(form))):
            assert not [secret for secret in secrets if secret in result], (path, form, result)
            if form in documents:
                json.loads(result)


# A Bearer token masked by the HTTP rules ends at the closing quote of its JSON string; the later
# rule BEARER_SECRET keeps that marker and the quote, the response stays a valid JSON document. Synthetic values only.
BEARER_JSON = (
    ('{"header":"Authorization: Bearer synthA1 and Proxy-Authorization: Basic synthB2 tail"}',
     {"header": "Authorization: Bearer <REDACTED>"}),
    ('{"h":"Authorization: Bearer synthA4","n":"public1"}', {"h": "Authorization: Bearer <REDACTED>", "n": "public1"}),
    ('{"r": "GET / HTTP/1.1\\r\\nAuthorization: Bearer synthA5\\r\\nX-Site: s1", "n": 1}',
     {"r": "GET / HTTP/1.1\r\nAuthorization: Bearer <REDACTED>\r\nX-Site: s1", "n": 1}),
    ('[{"h": "Proxy-Authorization: Bearer synthA6"}, {"h": "Authorization: Bearer synthA7=="}]',
     [{"h": "Proxy-Authorization: Bearer <REDACTED>"}, {"h": "Authorization: Bearer <REDACTED>"}]),
)


@pytest.mark.parametrize(("document", "expected"), BEARER_JSON)
def test_a_masked_bearer_token_keeps_the_closing_quote_of_its_json_string(document: str, expected: object) -> None:
    import json
    from netops_helper.sanitize import redact_response

    json.loads(document)
    assert json.loads(redact_response(document)) == expected
    assert json.loads(redact(document)) == expected


@pytest.mark.parametrize("scalar", ["401", "true", "false", "null", "-7", "0.25", "-1.2E+3"])
@pytest.mark.parametrize("response", [False, True])
def test_compact_json_after_bearer(scalar: str, response: bool) -> None:
    import json
    from netops_helper.sanitize import redact_response

    document = '{"rows":[["Authorization: Bearer synthA1 and Proxy-Authorization: Basic synthB2 tail",' + scalar + ']]}'
    result = (redact_response if response else redact)(document)
    assert json.loads(result) == {"rows": [["Authorization: Bearer <REDACTED>", json.loads(scalar)]]}


@pytest.mark.parametrize("suffix", ["401tail]", "trueX,", "FALSE]", "01]", "-2.", "null", "1e+]", "0.5x}"])
def test_invalid_scalar_does_not_end_bearer(suffix: str) -> None:
    assert redact('bearer SYNTHHEAD",' + suffix) == "bearer <REDACTED>"


@pytest.mark.parametrize("partial", [False, True])
def test_invalid_json_keeps_the_response_floor(partial: bool) -> None:
    from netops_helper.sanitize import redact_response

    # A Python repr can look like a JSON object with quoted strings containing invalid JSON escapes.
    text = repr({"h": 'authorization=Basic Syn02054x\\"q (x), Authorization: OAuth oauth_consumer_key="client" '
                      ', oauth_token=\'Syn03002x\' , oauth_signature=\'Syn03001x\' , oauth_nonce="n1"'})
    result = redact_response(text[:-3] if partial else text)
    assert "REDACTED" in result
    assert all(value not in result for value in ("Syn02054x", "Syn03002x", "Syn03001x"))


# The bearer rule itself (also in the 1.0.8 order of the floor): the token ends before the quote that closes its JSON
# string or log field and before an escaped line break; a quote inside the token does not end it.
BEARER_TOKEN_END = (
    ('{"h": "Bearer synthA8"}', '{"h": "Bearer <REDACTED>"}'),
    ('{"h":"Bearer synthA9","n":"public2"}', '{"h":"Bearer <REDACTED>","n":"public2"}'),
    ('{"h":"Bearer synth\\/A10==","n":1}', '{"h":"Bearer <REDACTED>","n":1}'),
    ('{"r": "Bearer synthA11\\r\\nX-Site: s1"}', '{"r": "Bearer <REDACTED>\\r\\nX-Site: s1"}'),
    ('{"log": "{\\"h\\": \\"Bearer synthA12\\"}"}', '{"log": "{\\"h\\": \\"Bearer <REDACTED>\\"}"}'),
    ('msg="Bearer synthA13==" status=401 host=h1', 'msg="Bearer <REDACTED>" status=401 host=h1'),
    ('x Bearer synth"A14 y', "x Bearer <REDACTED> y"),
)


@pytest.mark.parametrize(("text", "expected"), BEARER_TOKEN_END)
def test_a_bearer_token_ends_before_the_closing_quote_of_its_value(text: str, expected: str) -> None:
    import json
    from netops_helper.sanitize import BEARER_SECRET, _redact_1_0_8, redact_response

    assert BEARER_SECRET.sub(lambda match: match.group(1) + "<REDACTED>", text) == expected
    assert _redact_1_0_8(text, ()) == expected
    assert redact(text) == expected
    if text.startswith("{"):
        assert json.loads(redact_response(text)) == json.loads(expected)
    else:
        assert redact_response(text) == expected


# The `=` padding of a Basic or Bearer token68 before the quote that closes the log field opened before
# the label opens no quoted parameter value; the field stays closed and the next fields stay. One and two `=`.
# Without a field opened before the label, or with a list going on after the quote, the value runs on (fail closed).
TOKEN68_PADDING = (
    ('msg="Authorization: Basic dTpwYQ==" status=401 host=h1', 'msg="Authorization: Basic <REDACTED>" status=401 host=h1'),
    ('msg="Authorization: Basic dTpwYTE=" status=401 host=h1', 'msg="Authorization: Basic <REDACTED>" status=401 host=h1'),
    ('msg="Authorization: Bearer synthP1==" status=401 host=h1',
     'msg="Authorization: Bearer <REDACTED>" status=401 host=h1'),
    ('msg="Authorization: Bearer synthP2=" status=401 host=h1',
     'msg="Authorization: Bearer <REDACTED>" status=401 host=h1'),
    ('msg="Authorization: Bearer Proxy-Authorization=" host=h1', 'msg="Authorization: Bearer <REDACTED>" host=h1'),
    ('msg="Authorization: Bearer Proxy-Authorization==" host=h1', 'msg="Authorization: Bearer <REDACTED>" host=h1'),
    ('msg="GET /x Proxy-Authorization: Basic dTpwYQ==") host=h1',
     'msg="GET /x Proxy-Authorization: Basic <REDACTED>") host=h1'),
    ('authorization="Basic dTpwYQ==" next="n1"', 'authorization="Basic <REDACTED>" next="n1"'),
    ('Authorization: Basic synthP3==" status=401 host=h1', "Authorization: Basic <REDACTED>"),
    ('msg="Authorization: Basic synthP4==", realm=r host=h1', 'msg="Authorization: Basic <REDACTED>'),
    ('msg="Authorization: Digest synthP5==" status=401 host=h1', 'msg="Authorization: Digest <REDACTED>'),
)


@pytest.mark.parametrize(("text", "expected"), TOKEN68_PADDING)
def test_the_padding_of_a_basic_or_bearer_token_does_not_open_a_quoted_value(text: str, expected: str) -> None:
    from netops_helper.sanitize import _http_credentials, redact_response

    assert _http_credentials(text) == expected
    assert redact(text) == expected
    assert redact_response(text) == expected


def test_http_credentials_keep_the_closing_quote_after_an_empty_authorization() -> None:
    from netops_helper.sanitize import _http_credentials

    document = '{"h": "x Authorization="}'
    assert _http_credentials(document) == document


@pytest.mark.parametrize("prefix", ["", "https://example.org/?"])
@pytest.mark.parametrize("response", [False, True])
def test_empty_token_at_the_end_of_a_json_string(prefix, response):
    import json
    from netops_helper.sanitize import redact_response

    clean = redact_response if response else redact
    empty = prefix + "token="
    for source in ([empty], [empty, 1, True, None, "adjacent"], {"text": empty, "count": 2}):
        assert json.loads(clean(json.dumps(source, separators=(",", ":")))) == source
    assert "TOKEN_CANARY" not in clean('token=",TOKEN_CANARY"')
    adjacent = clean(json.dumps([empty, "https://example.org/?token=TOKEN_CANARY"]))
    assert "TOKEN_CANARY" not in adjacent
    assert json.loads(adjacent)[0] == empty
