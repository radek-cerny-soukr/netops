#!/usr/bin/env python3
"""Cisco IOS / IOS XE running-config stream consumer (redaction version 2, docs/security/secret-classes.md).

These tests drive the real ``config_cisco_ios.StreamRedactor`` with the real shared ``ContentBuilder``/
``Content``/``HiddenRecords``/``ConfigurationLimits`` and the shared error classes.  Nothing is mocked.  Every
line is returned; only the values of the secret classes (``secret_syntax.cisco``) and the known secrets of the
target are replaced by ``<REDACTED>``.

All inputs are SYNTHETIC and invented for this test.  Values containing ``FAKE`` or ``NOTREAL`` are secret
sentinels where they stand in a secret position; they must never appear in Content, HiddenRecords, summary,
repr or errors.  None of the data is a vendor capture, a "real" fixture or a configuration of any device.
"""

from __future__ import annotations

import hashlib
import json
import random
import traceback
import tracemalloc
from pathlib import Path

import pytest

from netops_helper import configuration
from netops_helper.config_buffers import Content, HiddenRecords
from netops_helper.config_limits import ConfigurationLimits

# Synthetic probes are split so secret scanners do not flag them.
_PEM_BEGIN = '-----BEGIN'

SOURCE = Path(__file__).resolve().parents[1] / "src" / "netops_helper"
SENTINELS = ("FAKE", "NOTREAL")
R = "<REDACTED>"


def ios():
    from netops_core.plugins.cs.read import config_cisco_ios
    from netops_helper import engine

    redactor = engine._ios_family_redactor("cisco_ios")
    assert redactor is config_cisco_ios.StreamRedactor
    return config_cisco_ios


# ---------------------------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------------------------

def K(text):
    """A line returned unchanged."""
    return (text, text)


def M(text, expected):
    """A line returned with its secret values replaced by the marker (``expected``)."""
    return (text, expected)


def doc(rows, eol="\r\n"):
    """Raw bytes and the exact expected Content text for rows of (input, expected output) lines."""
    raw = "".join(text + eol for text, unused in rows).encode("utf-8")
    expected = "".join(out + eol for unused, out in rows)
    return raw, expected


def masks(rows):
    return sum(out.count(R) for unused, out in rows)


def at(data, *cuts):
    edges = [0, *sorted(set(cut for cut in cuts if 0 < cut < len(data))), len(data)]
    return [data[a:b] for a, b in zip(edges, edges[1:]) if b > a]


def splittings(data, seed=96):
    """Single feed, every byte, cuts around each CR/LF/delimiter/quote and seeded random cuts."""
    rng = random.Random(seed)
    special = [i for i, value in enumerate(data) if value in b"\r\n\x03^#@\"\\!"]
    utf8 = [i for i, value in enumerate(data) if value >= 0x80]
    return {
        "single": [data],
        "every-byte": [data[i:i + 1] for i in range(len(data))],
        "before-special": at(data, *special),
        "after-special": at(data, *(i + 1 for i in special)),
        "inside-utf8": at(data, *utf8),
        "random-a": at(data, *rng.sample(range(1, max(2, len(data))), min(len(data) - 1, 40))),
        "random-b": at(data, *rng.sample(range(1, max(2, len(data))), min(len(data) - 1, 7))),
        "two-halves": at(data, len(data) // 2),
    }


def run(chunks, forbidden=(), limits=None):
    redactor = ios().StreamRedactor(forbidden, "all", limits=limits)
    try:
        for chunk in chunks:
            redactor.feed(chunk)
        content, hidden, count = redactor.finish()
        return content, hidden, count, redactor.summary(), repr(redactor)
    finally:
        redactor.close()


def fail(chunks, forbidden=(), limits=None):
    redactor = ios().StreamRedactor(forbidden, "all", limits=limits)
    try:
        for chunk in chunks:
            redactor.feed(chunk)
        redactor.finish()
    except ValueError as exc:
        rendered = repr(redactor)
        # After a refusal nothing partial can be obtained from the same consumer.
        with pytest.raises(configuration.ConfigurationRedactionError) as again:
            redactor.finish()
        assert again.value.reason == "stream-incomplete"
        assert redactor.summary()["unverified_truncated"] is False
        return exc, rendered
    finally:
        redactor.close()
    pytest.fail("stream was accepted")


def text_of(content):
    return content.page(0, content.total)[0]


def hidden_bytes(hidden):
    return b"".join(key + value for key, value in hidden.records())


def fragments(value, minimum=4):
    return {value[start:end] for start in range(len(value))
            for end in range(start + minimum, len(value) + 1)}


def assert_no_leak(values, *texts, hidden=None):
    joined = "\n".join(texts)
    for value in values:
        for fragment in fragments(value):
            assert fragment not in joined, fragment
            if hidden is not None:
                assert fragment.encode() not in hidden_bytes(hidden), fragment


def assert_safe_error(exc, *raw):
    assert isinstance(exc, ValueError)
    assert exc.__context__ is None and exc.__cause__ is None
    rendered = " ".join((str(exc), repr(exc), repr(exc.args), "".join(traceback.format_exception(exc))))
    assert "output withheld" in str(exc)
    for value in raw:
        assert value not in rendered, value
    for sentinel in SENTINELS:
        assert sentinel not in rendered


def reason(exc):
    assert isinstance(exc, configuration.ConfigurationRedactionError), type(exc)
    return exc.reason


def small(**values):
    base = dict(section_bytes=4096, all_bytes=1 << 20, physical_line_bytes=128,
                logical_record_bytes=512, memory_bytes=8 << 20)
    base.update(values)
    return ConfigurationLimits(**base)


# ---------------------------------------------------------------------------------------------
# Synthetic documents
# ---------------------------------------------------------------------------------------------

BASIC_ROWS = [
    K("Building configuration..."),
    K(""),
    K("Current configuration : 2048 bytes"),
    K("!"),
    K("version 15.2"),
    K("service timestamps debug datetime msec"),
    K("no service password-encryption"),
    K("!"),
    K("hostname LAB-SW1"),
    K("!"),
    M("enable secret 9 $9$FAKEenableNOTREAL", "enable secret 9 " + R),
    K("!"),
    M("username operator privilege 15 secret 5 $1$FAKEhashNOTREAL", "username operator privilege 15 secret 5 " + R),
    K("aaa new-model"),
    K("!"),
    K("vlan 20"),
    K(" name LAB_USERS"),
    K(" state active"),
    K("!"),
    K("interface GigabitEthernet0/1"),
    K(" description Uplink to core"),
    K(" switchport trunk allowed vlan 10,20,30-40"),
    K(" switchport mode trunk"),
    M(" ip ospf authentication-key 7 FAKEospfNOTREAL", " ip ospf authentication-key 7 " + R),
    K(" no shutdown"),
    K("!"),
    K("interface Vlan20"),
    K(" ip address 192.0.2.1 255.255.255.0"),
    K(" ipv6 address 2001:DB8:20::1/64"),
    K(" ip helper-address 192.0.2.9"),
    K(" standby 1 ip 192.0.2.254"),
    K(" standby 1 authentication md5 key-chain HSRP-KC"),
    M(" standby 2 authentication text FAKEhsrpNOTREAL", " standby 2 authentication text " + R),
    K(" shutdown"),
    K("!"),
    K("router ospf 1"),
    K(" router-id 192.0.2.1"),
    K(" area 0 authentication message-digest"),
    K(" network 192.0.2.0 0.0.0.255 area 0"),
    K("!"),
    K("router bgp 65000"),
    K(" neighbor 198.51.100.2 remote-as 65001"),
    M(" neighbor 198.51.100.2 password 7 FAKEbgp NOTREAL", " neighbor 198.51.100.2 password 7 " + R),
    K(" neighbor 198.51.100.2 route-map RM-IN in"),
    K(" neighbor 198.51.100.2 send-community both"),
    K("!"),
    K("ip route 0.0.0.0 0.0.0.0 192.0.2.254"),
    K("ip access-list extended ACL-MGMT"),
    K(" permit tcp 192.0.2.0 0.0.0.255 any eq 22"),
    K("route-map RM-IN permit 10"),
    K(" set community 65000:100 additive"),
    K("!"),
    M("snmp-server community FAKEcommunityNOTREAL RO 10", "snmp-server community " + R + " RO 10"),
    M("snmp-server host 192.0.2.61 traps version 2c FAKEtrapNOTREAL", "snmp-server host 192.0.2.61 traps version 2c " + R),
    K("snmp-server host 192.0.2.62 informs version 3 priv netops-v3"),
    M("snmp-server user netops-v3 NETOPS v3 auth sha FAKEauthNOTREAL priv aes 256 FAKEprivNOTREAL",
      "snmp-server user netops-v3 NETOPS v3 auth sha " + R + " priv aes 256 " + R),
    M("tacacs-server host 192.0.2.50 key 7 FAKEtacacsNOTREAL", "tacacs-server host 192.0.2.50 key 7 " + R),
    M("radius-server key FAKEradiusNOTREAL", "radius-server key " + R),
    K("ntp server 192.0.2.123 key 1"),
    K("ntp trusted-key 1"),
    M("ntp authentication-key 1 md5 FAKEntpNOTREAL 7", "ntp authentication-key 1 md5 " + R + " 7"),
    K("logging host 192.0.2.55"),
    M("ppp chap password FAKEpppNOTREAL", "ppp chap password " + R),
    K("key chain HSRP-KC"),
    K(" key 1"),
    M("  key-string 7 FAKEkeystringNOTREAL", "  key-string 7 " + R),
    K("crypto key generate rsa modulus 2048"),
    M("crypto isakmp key FAKEisakmpNOTREAL address 192.0.2.9", "crypto isakmp key " + R + " address 192.0.2.9"),
    M("boot system tftp://backup:FAKEurlNOTREAL@192.0.2.7/image.bin", "boot system tftp://backup:" + R + "@192.0.2.7/image.bin"),
    K("!"),
    K("interface GigabitEthernet0/3"),
    K(" description Later real port"),
    K("!"),
    K("line vty 0 4"),
    M(" password 7 FAKElineNOTREAL", " password 7 " + R),
    K(" transport input ssh"),
    K("!"),
    K("end"),
]
BASIC_MASKS = masks(BASIC_ROWS)


def test_module_is_standalone_and_shares_existing_building_blocks():
    module = ios()
    from netops_core.plugins.xt.disclosure import config_exos
    assert module.StreamRedactor is not config_exos.StreamRedactor
    assert not issubclass(module.StreamRedactor, config_exos.StreamRedactor)
    assert module.ContentBuilder is config_exos.ContentBuilder
    assert module.ConfigurationLimits is ConfigurationLimits
    assert module.ConfigurationRedactionError is configuration.ConfigurationRedactionError
    assert module.ConfigurationBudgetError is configuration.ConfigurationBudgetError
    assert module.MARKER == R and module.REDACTION_VERSION == 2
    # Wired only through the adapters and the public config_read path.
    layer = Path(module.__file__).parent
    wired = {
        root.name + "/" + path.relative_to(root).as_posix()
        for root in (SOURCE, layer) for path in root.rglob("*.py")
        if path != Path(module.__file__) and "config_cisco_ios" in path.read_text()
    }
    assert wired == {
        "netops_helper/plugin_host.py",
        "read/config_cisco_ios_adapter.py",
        "read/config_cisco_xe_adapter.py",
        "read/family_cisco_config_rules.py",
        "read/family_cisco_engine.py",
        "read/family_cisco_proxy.py",
        "read/proxy.py",
    }
    with pytest.raises(ValueError):
        module.StreamRedactor((), "system")
    with pytest.raises(ValueError):
        module.StreamRedactor((), "all", limits={"memory_bytes": 1})
    with pytest.raises(ValueError):
        module.StreamRedactor((b"bytes-not-str",), "all")


def test_every_line_is_returned_and_only_secret_values_are_masked():
    raw, expected = doc(BASIC_ROWS)
    content, hidden, count, summary, rendered = run([raw])
    page = text_of(content)
    assert page == expected
    assert isinstance(content, Content) and isinstance(hidden, HiddenRecords)
    assert content.sha256 == hashlib.sha256(page.encode("ascii")).hexdigest()
    assert count == BASIC_MASKS == len(hidden) == summary["credential_redactions"] == 17
    assert summary == {"credential_redactions": BASIC_MASKS, "unverified_count": 0, "unsupported_format_count": 0,
                       "unverified_fields": [], "unverified_truncated": False}
    for fact in ("192.0.2.254", "ACL-MGMT", "RM-IN", "65000:100", "HSRP-KC", "192.0.2.123", "192.0.2.55",
                 "netops-v3", "Uplink to core", "message-digest", "modulus 2048"):
        assert fact in page, fact
    assert_no_leak(SENTINELS, page, json.dumps(summary), rendered, repr(content), repr(hidden), hidden=hidden)


def test_line_endings_are_preserved_lf_cr_and_missing_final_newline():
    rows = [K("hostname R1"), K("!"), K("interface Vlan1"), M(" ip ospf authentication-key FAKE", " ip ospf "
            "authentication-key " + R), K("!"), K("end")]
    for eol in ("\n", "\r\n", "\r"):
        raw, expected = doc(rows, eol)
        content, hidden, count, unused, unused2 = run([raw])
        assert text_of(content) == expected and count == len(hidden) == 1
        content, hidden, count, unused, unused2 = run([raw[:-len(eol)]])
        assert text_of(content) == expected[:-len(eol)]
    mixed = b"hostname R1\r\n!\n!\rend\r\n\r\nR1#"
    content, unused, count, unused2, unused3 = run([mixed])
    assert text_of(content) == mixed.decode("ascii") and count == 0


def test_echo_prompt_and_preamble_are_exact_frames_only():
    raw = (b"LAB-SW1#show running-config\r\nBuilding configuration...\r\n\r\n"
           b"Current configuration : 99 bytes\r\n!\r\nhostname LAB-SW1\r\n!\r\nend\r\n\r\nLAB-SW1#")
    content, hidden, count, unused, unused2 = run([raw])
    assert text_of(content) == raw.decode("ascii") and count == 0 and len(hidden) == 0
    # The same frame text inside the body is an ordinary line.
    body = b"hostname R1\r\n!\r\nBuilding configuration...\r\n!\r\nend\r\n"
    content, unused, count, unused2, unused3 = run([body])
    assert text_of(content) == body.decode("ascii") and count == 0
    # Anything other than blank lines or an exact prompt after the global end is refused.
    for trailer in (b"hostname FAKEafterNOTREAL\n", b"R1#show FAKE NOTREAL\n", b" !\n"):
        exc, rendered = fail([b"hostname R1\n!\nend\n" + trailer])
        assert reason(exc) == "redaction-unverifiable"
        assert_safe_error(exc, "after")


# ---------------------------------------------------------------------------------------------
# Known secrets of the target
# ---------------------------------------------------------------------------------------------

def test_known_secret_is_masked_where_it_appears_and_the_rest_of_the_line_stays():
    secret, other = "FAKEcollideNOTREAL", "FAKExyzzyNOTREAL"
    rows = [
        K("hostname LAB-SW1"),
        K("!"),
        K("vlan 30"),
        M(" name " + secret, " name " + R),
        K("!"),
        K("vlan 31"),
        K(" name Printers"),
        K("!"),
        K("interface GigabitEthernet0/4"),
        M(" description link " + other + " here", " description link " + R + " here"),
        K(" switchport access vlan 30"),
        K(" description Plain text"),
        K("!"),
        K("end"),
    ]
    raw, expected = doc(rows, "\n")
    content, hidden, count, summary, rendered = run([raw], forbidden=(secret, other, ""))
    page = text_of(content)
    assert page == expected
    assert count == len(hidden) == summary["credential_redactions"] == 2
    assert_no_leak((secret, other), page, json.dumps(summary), rendered, repr(content), repr(hidden),
                   hidden=hidden)
    # A known secret in a stanza header masks the value only; the body stays.
    raw = b"hostname R1\n!\ninterface Gi0/" + secret.encode() + b"\n description Body\n!\nend\n"
    content, hidden, count, summary, unused = run([raw], forbidden=(secret,))
    assert text_of(content) == "hostname R1\n!\ninterface Gi0/" + R + "\n description Body\n!\nend\n"
    assert count == len(hidden) == 1
    content, hidden, count, summary, unused = run([b"hostname " + secret.encode() + b"\n!\nend\n"],
                                                  forbidden=(secret,))
    assert text_of(content) == "hostname " + R + "\n!\nend\n" and count == 1


def test_identical_structure_with_other_secret_values_yields_identical_hidden_records():
    raw, unused = doc(BASIC_ROWS)
    other = raw.replace(b"FAKE", b"FAKX").replace(b"NOTREAL", b"NOTREAX")
    first = run([raw])
    second = run([other])
    assert first[0] == second[0] and first[2] == second[2] and first[3] == second[3]
    assert list(first[1].records()) == list(second[1].records())
    assert all(len(key) == 16 and len(value) == 16 for key, value in first[1].records())
    assert len({value for unused, value in first[1].records()}) == 1


# ---------------------------------------------------------------------------------------------
# Multi-line records: banners, macros, PEM private keys, public certificate bodies
# ---------------------------------------------------------------------------------------------

BLOCK_ROWS = [
    K("hostname LAB-SW1"),
    K("!"),
    K("banner motd ^C"),
    K("Authorized access only; password policy applies"),
    K("!"),
    K("hostname BANNER-HOST"),
    K("interface GigabitEthernet9/9"),
    K("end"),
    M("hash $9$FAKEbannerNOTREAL in a banner", "hash " + R + " in a banner"),
    K("^C"),
    K("banner login #Inline login banner end hostname X#"),
    K("banner exec \x03"),
    K("!"),
    K("Exec banner text"),
    K("trailing\x03 trailing"),
    K("banner incoming XInbound banner"),
    K("!"),
    K("end"),
    K("closing X"),
    K("!"),
    K("macro name ACCESS-PORT"),
    K(" switchport mode access"),
    M(" username macro password 0 FAKEmacroNOTREAL", " username macro password 0 " + R),
    K("end"),
    K("@"),
    K("!"),
    K("crypto pki trustpoint TP-self-signed-1"),
    K(" enrollment selfsigned"),
    K(" rsakeypair TP-self-signed-1"),
    K("crypto pki certificate chain TP-self-signed-1"),
    K(" certificate self-signed 01"),
    K("  30820330 30820218 A0030201 02020101"),
    K("  \tquit"),
    K("!"),
    K("crypto key pubkey-chain rsa"),
    K(" named-key peer-router"),
    K("  key-string"),
    K("  30819F30 0D06092A 864886F7"),
    K("  quit"),
    K("!"),
    K("crypto pki import TP pem terminal"),
    K(f"{_PEM_BEGIN} RSA PRIVATE KEY-----"),
    M("MIIEFAKEprivateNOTREALbody", R),
    M(" FAKEsecondNOTREALline", " " + R),
    K("-----END RSA PRIVATE KEY-----"),
    M(f"{_PEM_BEGIN} EC PRIVATE KEY----- FAKEinlineNOTREAL -----END EC PRIVATE KEY-----",
      f"{_PEM_BEGIN} EC PRIVATE KEY----- " + R + " -----END EC PRIVATE KEY-----"),
    K("!"),
    K('alias exec showrun "show running-config'),
    K("!"),
    K("interface GigabitEthernet0/5"),
    K(' description 19" rack, port 5'),
    K(" no shutdown"),
    K("!"),
    K("vlan 40"),
    K(" name After_Blocks"),
    K("!"),
    K("end"),
]
BLOCK_MASKS = masks(BLOCK_ROWS)


def check_blocks(content, hidden, count, summary, rendered, expected):
    page = text_of(content)
    assert page == expected.replace("\x03", "\\x03")
    assert count == len(hidden) == BLOCK_MASKS == summary["credential_redactions"] == 5
    assert summary["unverified_count"] == summary["unsupported_format_count"] == 0
    assert page.count("\nend\r\n") == 4 and page.endswith("\nend\r\n")
    assert "interface GigabitEthernet0/5\r\n description 19\" rack, port 5\r\n" in page
    assert " name After_Blocks\r\n" in page and "30820330" in page and "peer-router" in page
    assert_no_leak(SENTINELS, page, json.dumps(summary), rendered, repr(content), repr(hidden), hidden=hidden)


def test_blocks_are_returned_and_only_their_secret_values_are_masked():
    raw, expected = doc(BLOCK_ROWS)
    check_blocks(*run([raw]), expected)


def test_blocks_are_split_independent():
    raw, expected = doc(BLOCK_ROWS)
    results = set()
    for name, chunks in splittings(raw).items():
        assert b"".join(chunks) == raw
        content, hidden, count, summary, rendered = run(chunks)
        check_blocks(content, hidden, count, summary, rendered, expected)
        results.add((content.sha256, count, tuple(hidden.records()), json.dumps(summary)))
    assert len(results) == 1


def test_crlf_utf8_and_control_delimiter_exactly_on_chunk_boundaries():
    raw = ("hostname R1\r\n!\r\nbanner motd \x03\r\nŽluťoučký kůň ✓\r\nend\r\n\x03\r\n!\r\n"
           "interface Vlan1\r\n description After\r\n!\r\nend\r\n").encode("utf-8")
    # The stored content is ASCII: UTF-8 text and the raw delimiter are written as backslash escapes.
    expected = ("hostname R1\r\n!\r\nbanner motd \\x03\r\n" + "Žluťoučký kůň ✓".encode("ascii", "backslashreplace").decode()
                + "\r\nend\r\n\\x03\r\n!\r\ninterface Vlan1\r\n description After\r\n!\r\nend\r\n")
    for index in range(1, len(raw)):
        content, hidden, count, unused, unused2 = run([raw[:index], raw[index:]])
        assert text_of(content) == expected, index
        assert count == len(hidden) == 0
    cr = raw.index(b"\r\n")
    content, unused, unused2, unused3, unused4 = run([raw[:cr + 1], b"", raw[cr + 1:cr + 2], raw[cr + 2:]])
    assert text_of(content) == expected


@pytest.mark.parametrize("data", [
    b"hostname R1\n!\nbanner motd ^C\nFAKE NOTREAL\nend\n",
    b"hostname R1\n!\nbanner motd ^C\nFAKE NOTREAL\n!\nend\n^",
    b"hostname R1\n!\nbanner login #\nFAKE NOTREAL\nend\n",
    b"hostname R1\n!\nbanner exec \x03FAKE NOTREAL\nend\n",
    b"hostname R1\n!\nmacro name FAKEmacro\n hostname NOTREAL\nend\n",
    b"hostname R1\n!\nmacro name FAKEmacro\n hostname NOTREAL\n @\nend\n",
    b"".join((b"hostname R1\n!\n-----BEGIN", b" RSA PRIVATE KEY-----\nFAKE NOTREAL\n!\nend\n")),
    b"hostname R1\n!\ninterface Vlan1\n description FAKE NOTREAL\n!\n",
    b"hostname R1\n!\ncrypto pki certificate chain FAKE\n NOTREAL\n",
    b"",
], ids=["banner-caret", "banner-caret-half", "banner-hash", "banner-raw", "macro", "macro-indented-at",
        "pem-private", "no-end", "crypto-no-end", "empty"])
def test_unclosed_block_or_missing_end_is_refused_without_partial_result(data):
    for name, chunks in splittings(data).items() if data else [("empty", [])]:
        exc, rendered = fail(chunks)
        assert reason(exc) == "stream-incomplete", name
        assert_safe_error(exc, "hostname")
        assert "FAKE" not in rendered


@pytest.mark.parametrize("header", [
    b"banner motd", b"banner motd ", b"banner", b"banner  ", b"banner motd \tX",
    "banner motd é FAKE NOTREAL é".encode(), b"banner MOTD #x#", b"banner motd \x00x\x00",
    b"banner motd \x03FAKE\x07NOTREAL\x03",
])
def test_unknown_or_malformed_banner_delimiter_is_refused(header):
    data = b"hostname R1\n!\n" + header + b"\n!\nend\n"
    exc, rendered = fail([data])
    assert reason(exc) == "redaction-unverifiable"
    assert_safe_error(exc, "banner", "motd")


def test_banner_after_any_statement_is_free_text_up_to_its_delimiter():
    rows = [K("hostname R1"), K("!"), K("logging host 192.0.2.7"),
            K("banner motd ^C"), K("!"), K("interface GigabitEthernet9/3"), K(" description Inside the banner"),
            K("snmp-server community is not configured here"), M("known FAKEbannerNOTREAL", "known " + R),
            K("^C"), K("!"), K("end")]
    raw, expected = doc(rows, "\n")
    content, hidden, count, summary, unused = run([raw], forbidden=("FAKEbannerNOTREAL",))
    assert text_of(content) == expected and count == len(hidden) == 1
    assert summary["unsupported_format_count"] == 0


# ---------------------------------------------------------------------------------------------
# Invalid input, refusals and lifecycle
# ---------------------------------------------------------------------------------------------

@pytest.mark.parametrize("data,expected", [
    (b"hostname R1\n!\nusername FAKE secret \xff\xfeNOTREAL\n!\nend\n", "redaction-unverifiable"),
    (b"hostname R1\n!\nhostname FAKE\x07NOTREAL\n!\nend\n", "redaction-unverifiable"),
    (b"hostname R1\n!\n description FAKE\xc2\x85NOTREAL\n!\nend\n", "redaction-unverifiable"),
    (b"hostname R1\n!\n --More-- FAKE NOTREAL\n!\nend\n", "redaction-unverifiable"),
    (b"hostname R1\n!\nend\n\xc3", "stream-incomplete"),
])
def test_invalid_utf8_controls_and_pager_are_refused_safely(data, expected):
    for name, chunks in splittings(data).items():
        exc, rendered = fail(chunks)
        assert reason(exc) == expected, name
        assert_safe_error(exc, "hostname", "username")


def test_device_error_line_is_a_refusal_without_input():
    exc, unused = fail([b"% Invalid input detected FAKE NOTREAL\nhostname R1\n!\nend\n"])
    assert isinstance(exc, configuration.ConfigurationRefusedError)
    assert_safe_error(exc, "Invalid")


def test_lifecycle_close_feed_finish():
    module = ios()
    redactor = module.StreamRedactor(("FAKEsecretNOTREAL",), "all")
    redactor.feed(b"hostname R1\n!\nend\n")
    content, hidden, count = redactor.finish()
    assert text_of(content) == "hostname R1\n!\nend\n" and count == 0
    assert "FAKE" not in repr(redactor) and "finished" in repr(redactor)
    late = b"hostname LATE" + b"VALUE\n"  # not a literal on the raising source line
    with pytest.raises(configuration.ConfigurationRedactionError) as caught:
        redactor.feed(late)
    assert_safe_error(caught.value, "LATEVALUE")
    with pytest.raises(configuration.ConfigurationRedactionError):
        redactor.finish()
    redactor.close()
    redactor.close()

    closed = module.StreamRedactor((), "all")
    closed.feed(b"hostname R1\n")
    closed.close()
    for action in (lambda: closed.feed(b"!\nend\n"), closed.finish):
        with pytest.raises(configuration.ConfigurationRedactionError) as caught:
            action()
        assert_safe_error(caught.value, "R1")

    typed = module.StreamRedactor((), "all")
    with pytest.raises(configuration.ConfigurationRedactionError):
        typed.feed(bytearray(b"hostname R1\n"))
    assert "closed" in repr(typed)
    typed.close()

    never = module.StreamRedactor((), "all")
    with pytest.raises(configuration.ConfigurationRedactionError) as caught:
        never.finish()
    assert caught.value.reason == "stream-incomplete"

    interrupted = module.StreamRedactor((), "all")
    interrupted.feed(b"hostname R1\n!\nbanner motd ^C\nFAKE NOTREAL")
    interrupted.close()
    with pytest.raises(configuration.ConfigurationRedactionError) as caught:
        interrupted.finish()
    assert caught.value.reason == "stream-incomplete"
    assert_safe_error(caught.value, "R1")


# ---------------------------------------------------------------------------------------------
# Budget boundaries
# ---------------------------------------------------------------------------------------------

def test_physical_line_boundary():
    limits = small(physical_line_bytes=64)
    exact = b"hostname " + b"A" * 55          # 64 bytes without the terminator
    content, unused, count, unused2, unused3 = run([exact + b"\r\n!\r\nend\r\n"], limits=limits)
    assert text_of(content).startswith(exact.decode()) and count == 0
    over = b"username FAKE" + b"N" * 52      # 65 bytes
    for name, chunks in splittings(over + b"\n!\nend\n").items():
        exc, unused = fail(chunks, limits=limits)
        assert reason(exc) == "capture-limit-exceeded", name
        assert_safe_error(exc, "username")


def test_logical_record_boundary_for_banner_and_macro():
    limits = small(physical_line_bytes=64, logical_record_bytes=128)
    bodies = {
        "banner": (b"banner motd ^C\n", b"^C\n"),
        "macro": (b"macro name FAKE\n", b"@\n"),
    }
    for name, (head, tail) in bodies.items():
        fill = 128 - len(head) - len(tail)
        lines = b"".join(b"N" * 39 + b"\n" for unused in range(fill // 40)) + b"N" * (fill % 40 - 1) + b"\n"
        data = head + lines + tail
        assert len(data) == 128
        content, unused, count, unused2, unused3 = run([b"hostname R1\n!\n" + data + b"!\nend\n"],
                                                       limits=limits)
        assert count == 0 and text_of(content) == "hostname R1\n!\n" + data.decode() + "!\nend\n", name
        exc, unused = fail([b"hostname R1\n!\n" + head + b"N" + lines + tail + b"!\nend\n"], limits=limits)
        assert reason(exc) == "capture-limit-exceeded", name
        assert_safe_error(exc, "alias", "macro")


def test_capture_limit_on_raw_input_and_on_redacted_output():
    limits = small(all_bytes=4096, section_bytes=4096, logical_record_bytes=512)
    exc, unused = fail([b"hostname R1\n!\n" + b"!\n" * 2100 + b"end\n"], limits=limits)
    assert reason(exc) == "capture-limit-exceeded"
    # Raw input fits, but the markers of many short masked values do not.
    data = b"snmp-server community a RO\n" * 150 + b"!\nend\n"
    assert len(data) < 4096
    exc, unused = fail([data], limits=limits)
    assert reason(exc) == "capture-limit-exceeded"
    assert_safe_error(exc)


def test_hidden_record_limit_boundary(monkeypatch):
    module = ios()
    monkeypatch.setattr(module, "MAX_HIDDEN_RECORDS", 3)
    three = b"enable secret 0 a\nradius-server key b\nsnmp-server community c RO\n"
    content, hidden, count, unused, unused2 = run([three + b"!\nend\n"])
    assert count == len(hidden) == 3
    exc, unused = fail([three + b"username FAKE password 0 NOTREAL\n!\nend\n"])
    assert reason(exc) == "capture-limit-exceeded"
    assert_safe_error(exc, "username")


def test_work_reservation_refuses_before_processing():
    limits = small(memory_bytes=600)
    redactor = ios().StreamRedactor((), "all", limits=limits)
    try:
        with pytest.raises(configuration.ConfigurationBudgetError) as caught:
            redactor.feed(b"hostname R1\n" * 100)
        rendered = repr(redactor)
    finally:
        redactor.close()
    assert "output withheld" in str(caught.value) and caught.value.__context__ is None
    assert "lines=0 " in rendered


def test_memory_budget_boundary_on_retained_output():
    data = b"hostname R1\n" + b"!\n" * 3000 + b"end\n"
    content, hidden, count, unused, unused2 = run([data], limits=small(memory_bytes=1 << 20))
    assert content.total == len(data)
    exc, unused = fail([data], limits=small(memory_bytes=4096 + 1024))
    assert isinstance(exc, configuration.ConfigurationBudgetError)
    assert_safe_error(exc)


def warmed(limits):
    warm = ios().StreamRedactor((), "all", limits=limits)
    warm.feed(b"hostname R1\r\n\r\n x\r\nbanner motd ^C\r\n^C\r\n!\rend\n")
    warm.finish()
    warm.close()
    return ios().StreamRedactor((), "all", limits=limits)


@pytest.mark.parametrize("data", [
    b"!\r\n" * 20000 + b"end\r\n",
    b"\n" * 60000 + b"hostname R1\n!\nend\n",
], ids=["20000-short-lines", "60000-newlines"])
def test_single_large_feed_peak_stays_within_memory_budget(data):
    """Peak of NEW Python allocations (tracemalloc, this CPython) while one ``feed`` runs.  The input
    is created before the tracer starts.  Not an RSS or whole-process measurement."""
    limits = small(physical_line_bytes=65536, logical_record_bytes=65536, memory_bytes=200_000)
    redactor = warmed(limits)
    tracemalloc.start()
    try:
        tracemalloc.reset_peak()
        redactor.feed(data)
        unused, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()
    try:
        content, hidden, count = redactor.finish()
    finally:
        redactor.close()
    assert peak <= limits.memory_bytes, peak
    assert text_of(content) == data.decode("ascii") and count == 0 and len(hidden) == 0


def test_large_feed_has_no_whole_input_decode_or_split_copy():
    data = b"!\n" * 400_000 + b"end\n"
    limits = small(all_bytes=4 << 20, section_bytes=4096, physical_line_bytes=65536,
                   logical_record_bytes=65536, memory_bytes=16 << 20)
    redactor = warmed(limits)
    tracemalloc.start()
    try:
        tracemalloc.reset_peak()
        redactor.feed(data)
        current, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()
    try:
        content, unused, count = redactor.finish()
    finally:
        redactor.close()
    # Transient working memory above what is retained stays far below one copy of the input.
    assert peak - current < 384 * 1024 < len(data), (peak, current)
    assert content.total == len(data) and count == 0


def test_newline_only_chunks_and_split_crlf_stream():
    redactor = ios().StreamRedactor((), "all", limits=small())
    try:
        for unused in range(2000):
            redactor.feed(b"\n")
        for unused in range(500):
            redactor.feed(b"\r")
            redactor.feed(b"\n")
        redactor.feed(b"hostname R1\r")
        redactor.feed(b"\n!\r")
        redactor.feed(b"\nend\r")
        content, hidden, count = redactor.finish()
    finally:
        redactor.close()
    assert text_of(content) == "\n" * 2000 + "\r\n" * 500 + "hostname R1\r\n!\r\nend\r"
    assert count == 0 and len(hidden) == 0
