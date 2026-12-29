#!/usr/bin/env python3
"""Indentation-based running-config consumers for NX-OS and EOS (redaction version 2).

The module under test, ``netops_helper.config_indented``, is the consumer that the public NX-OS and EOS
``config_read`` uses through their adapters and the engine; it adds no SSH command.  These tests drive the real
``NxosStreamRedactor`` / ``EosStreamRedactor`` the way the engine does (fresh redactor, section ``all``,
``ConfigurationLimits``, bytes fed through ``configuration.bounded_consumer``, ``finish()``) with the real shared
``ContentBuilder``/``Content``/``HiddenRecords``.  Nothing is mocked.  Every line is returned; only the values of
the secret classes (``secret_syntax.cisco``, docs/security/secret-classes.md) and the known secrets of the target
are replaced by ``<REDACTED>``.

All configurations are SYNTHETIC, invented for these tests; none is a capture of any device.
* NX-OS: shape of the Cisco Nexus 9000 Series NX-OS 9.3(x) Fundamentals, Security, System Management and Unicast
  Routing Configuration Guides (``!Command:``/``!Time:`` header, two-space indentation, no ``end``;
  ``username ... password 5``, ``tacacs-server key 7 "..."``, ``snmp-server user ... auth md5 ... priv ...
  localizedkey``, ``ip ospf authentication-key 3``, ``ip ospf message-digest-key ... md5 3``, ``key chain`` /
  ``key-string 7``, BGP ``neighbor`` block with ``password 3``).
* EOS: built from the Arista EOS User Manual (https://www.arista.com/en/um-eos): ``username ... secret sha512``,
  ``enable password sha512``, ``tacacs-server host ... key 7``, ``snmp-server user ... v3 auth sha ... priv aes``,
  ``router bgp`` / ``neighbor ... password 7``, ``ip ospf authentication-key 7``, ``management api
  http-commands``, ``daemon TerminAttr`` with ``-cvauth=key,``, ``banner login`` ... ``EOF``; ``! Command:`` /
  ``! device:`` frame, three-space indentation, final ``end``.

Values containing ``FAKE``/``NOTREAL``/``SECRET`` are secret sentinels; no fragment of 8 or more characters of
them may appear in Content, summary, repr or an error.
"""

from __future__ import annotations

import hashlib
from pathlib import Path

import pytest

from netops_core.plugins.ar.read import hcfg
from netops_core.plugins.cs.read import hcfg as cs_hcfg
from netops_helper import config_buffers, configuration
from netops_helper.config_buffers import Content, HiddenRecords
from netops_helper.config_limits import ConfigurationLimits

# Synthetic probes are split so secret scanners do not flag them.
_PEM_BEGIN = '-----BEGIN'

SOURCE = Path(__file__).resolve().parents[1] / "src" / "netops_helper"
R = "<REDACTED>"


def module():
    from netops_helper import config_indented
    return config_indented


def K(text):
    """A line returned unchanged."""
    return (text, text)


def M(text, expected):
    """A line returned with its secret values replaced by the marker."""
    return (text, expected)


def masks(rows):
    return sum(out.count(R) for unused, out in rows)


# ---------------------------------------------------------------------------------------------
# SYNTHETIC NX-OS running-config
# ---------------------------------------------------------------------------------------------

NXOS_SESSION = "FAKEsessionNOTREAL1"
NXOS_SECRETS = (
    "$5$FAKEsalt$NOTREALhashAbCdEfGhIjKlMnOpQrStUvWxYz0123456",
    "0x5ec7e7aa11bb22cc33dd44ee55ff6601",
    "0x5ec7e7bb99887766554433221100ffee",
    "FAKEtqzxNOTREAL",
    "FAKEospfKey3NOTREAL",
    "FAKEmd5Key3NOTREAL",
    "FAKEchainKey7NOTREAL",
    "FAKEcmqzNOTREAL",
    "FAKEbgpPeer3NOTREAL",
    NXOS_SESSION,
)

NXOS_ROWS = (
    K(""),
    K("!Command: show running-config"),
    K("!Running configuration last done at: Sat Nov 14 09:12:44 2026"),
    K("!Time: Sat Nov 14 10:05:31 2026"),
    K(""),
    K("version 9.3(12) Bios:version"),
    K("hostname host01"),
    K("vdc host01 id 1"),
    K("  limit-resource vlan minimum 16 maximum 4094"),
    K("  limit-resource vrf minimum 2 maximum 4096"),
    K(""),
    K("feature tacacs+"),
    K("feature ospf"),
    K("feature interface-vlan"),
    K("feature lldp"),
    K(""),
    M("username admin password 5 " + NXOS_SECRETS[0] + "  role network-admin",
      "username admin password 5 " + R + "  role network-admin"),
    K("username admin passphrase  lifetime 99999 warntime 14 gracetime 3"),
    K("ip domain-lookup"),
    M('tacacs-server key 7 "' + NXOS_SECRETS[3] + '"', "tacacs-server key 7 " + R),
    K("tacacs-server host 192.0.2.10"),
    K("aaa group server tacacs+ TACACS"),
    K("    server 192.0.2.10"),
    K("copp profile strict"),
    M("snmp-server user admin network-admin auth md5 " + NXOS_SECRETS[1] + " priv " + NXOS_SECRETS[2]
      + " localizedkey", "snmp-server user admin network-admin auth md5 " + R + " priv " + R + " localizedkey"),
    M("snmp-server community " + NXOS_SECRETS[7] + " group network-operator",
      "snmp-server community " + R + " group network-operator"),
    K("snmp-server host 192.0.2.61 use-vrf management"),
    M("snmp-server host 192.0.2.61 traps version 2c " + NXOS_SECRETS[7],
      "snmp-server host 192.0.2.61 traps version 2c " + R),
    K("rmon event 1 description FATAL(1) owner PMON@FATAL"),
    K("ntp server 192.0.2.123 use-vrf management"),
    K("logging server 192.0.2.55 5 use-vrf management"),
    K("ssh key rsa 2048"),
    K(""),
    K("vlan 1,10,20"),
    K("vlan 10"),
    K("  name USERS"),
    K("vlan 20"),
    K("  name SERVERS"),
    K(""),
    K("key chain OSPF-KEYS"),
    K("  key 1"),
    M("    key-string 7 " + NXOS_SECRETS[6], "    key-string 7 " + R),
    K("vrf context management"),
    K("  ip route 0.0.0.0/0 192.0.2.1"),
    K(""),
    K(""),
    K("interface Vlan10"),
    K("  no shutdown"),
    K("  ip address 203.0.113.1/24"),
    K("  ip router ospf 1 area 0.0.0.0"),
    K("  hsrp 10"),
    K("    authentication md5 key-chain HSRP-KC"),
    K("    ip 203.0.113.254"),
    K(""),
    K("interface Ethernet1/1"),
    K("  description uplink-core"),
    K("  no switchport"),
    K("  ip address 198.51.100.1/30"),
    M("  ip ospf authentication-key 3 " + NXOS_SECRETS[4], "  ip ospf authentication-key 3 " + R),
    M("  ip ospf message-digest-key 1 md5 3 " + NXOS_SECRETS[5], "  ip ospf message-digest-key 1 md5 3 " + R),
    K("  ip ospf authentication message-digest"),
    K("  ip router ospf 1 area 0.0.0.0"),
    K("  no shutdown"),
    K(""),
    K("interface Ethernet1/2"),
    K("  switchport access vlan 10"),
    K(""),
    K("interface Ethernet1/3"),
    K("  switchport mode trunk"),
    K("  switchport trunk allowed vlan 10,20"),
    K(""),
    K("interface mgmt0"),
    K("  vrf member management"),
    K("  ip address 192.0.2.5/24"),
    K("line console"),
    K("line vty"),
    K("boot nxos bootflash:/nxos.9.3.12.bin"),
    K("router ospf 1"),
    K("  router-id 192.0.2.254"),
    K(""),
    K("spanning-tree mode mst"),
    K("spanning-tree port type edge bpduguard default"),
    K("ip route 198.51.100.0/24 192.0.2.1"),
    K("ip access-list ACL-MGMT"),
    K("  10 permit tcp 192.0.2.0/24 any eq 22"),
    K("route-map RM-IN permit 10"),
    K("  set community 65000:100 additive"),
    K("interface Ethernet1/4"),
    K("  description server-a"),
    K("  switchport mode trunk"),
    K("  switchport trunk native vlan 99"),
    K("  channel-group 10 mode active"),
    K("  mtu 9216"),
    K("  speed 10000"),
    K("  duplex full"),
    K("  spanning-tree port type edge trunk"),
    K("  shutdown"),
    K("router bgp 65000"),
    K("  router-id 192.0.2.254"),
    K("  address-family ipv4 unicast"),
    K("    network 203.0.113.0/24"),
    K("    maximum-paths 4"),
    K("  neighbor 198.51.100.2"),
    K("    remote-as 65001"),
    M("    password 3 " + NXOS_SECRETS[8], "    password 3 " + R),
    K("    address-family ipv4 unicast"),
    K("      send-community"),
    K("      route-map RM-IN in"),
    K(""),
)

# ---------------------------------------------------------------------------------------------
# SYNTHETIC EOS running-config
# ---------------------------------------------------------------------------------------------

EOS_SESSION = "LOGIN-SECRET-FAKE-0143"
EOS_SECRETS = (
    "$6$SECRETsaltAdm1n$FAKEhashADMINa1b2c3d4e5f6g7h8i9j0kLmNoPqRsTuVwXyZ0123456789abcdefABCDEFghij",
    "$6$SECRETsaltEnab$FAKEhashENABLEz9y8x7w6v5u4t3s2r1q0pOnMlKjIhGfEdCbA9876543210zyxwvuZYXWVUts",
    "0xSECRET5f1d2e3c4b5a69788796a5b4c3d2e1f0FAKEAUTH",
    "0xSECRET0a1b2c3d4e5f60718293a4b5c6d7e8f9FAKEPRIV",
    "070C2E5F4D0A16SECRETFAKETACACS",
    "094F471A1A0ASECRETFAKEBGP",
    "0207165218120ESECRETFAKEOSPF",
    "SECRET-FAKE-EAPI-KEY",
    EOS_SESSION,
)

EOS_ROWS = (
    K("! Command: show running-config"),
    K("! device: ceos-lab1 (cEOSLab, EOS-4.36.1F)"),
    K("!"),
    K("! boot system flash:/cEOS-lab.swi"),
    K("!"),
    K("no aaa root"),
    K("!"),
    M("username admin privilege 15 role network-admin secret sha512 " + EOS_SECRETS[0],
      "username admin privilege 15 role network-admin secret sha512 " + R),
    K("!"),
    M("enable password sha512 " + EOS_SECRETS[1], "enable password sha512 " + R),
    K("!"),
    K("management api http-commands"),
    K("   no shutdown"),
    K("   !"),
    K("   vrf MGMT"),
    K("      no shutdown"),
    K("!"),
    K("daemon TerminAttr"),
    M("   exec /usr/bin/TerminAttr -cvauth=key," + EOS_SECRETS[7] + " -taillogs",
      "   exec /usr/bin/TerminAttr -cvauth=key," + R + " -taillogs"),
    K("   no shutdown"),
    K("daemon Onboarding"),
    K("   exec /usr/bin/TerminAttr -cvauth=token,/tmp/cv-onboarding-token -cvvrf=MGMT"),
    K("!"),
    K("service routing protocols model multi-agent"),
    K("!"),
    K("hostname ceos-lab1"),
    K("ip name-server vrf default 192.0.2.53"),
    K("!"),
    M("snmp-server user u1 g1 v3 auth sha " + EOS_SECRETS[2] + " priv aes " + EOS_SECRETS[3],
      "snmp-server user u1 g1 v3 auth sha " + R + " priv aes " + R),
    K("snmp-server host 192.0.2.62 version 3 priv u1"),
    K("!"),
    M("tacacs-server host 198.51.100.1 key 7 " + EOS_SECRETS[4], "tacacs-server host 198.51.100.1 key 7 " + R),
    K("!"),
    K("spanning-tree mode mstp"),
    K("!"),
    K("vlan 10"),
    K("   name users"),
    K("!"),
    K("vlan 20"),
    K("   name servers"),
    K("!"),
    K("interface Ethernet1"),
    K("   description uplink to spine1"),
    K("   no switchport"),
    K("   ip address 198.51.100.1/31"),
    M("   ip ospf authentication-key 7 " + EOS_SECRETS[6], "   ip ospf authentication-key 7 " + R),
    K("!"),
    K("interface Ethernet2"),
    K("   switchport access vlan 10"),
    K("!"),
    K("interface Loopback0"),
    K("   ip address 192.0.2.1/32"),
    K("!"),
    K("interface Management0"),
    K("   ip address 203.0.113.10/24"),
    K("!"),
    K("ip routing"),
    K("!"),
    K("ip route 0.0.0.0/0 203.0.113.1"),
    K("!"),
    K("router bgp 65000"),
    K("   router-id 192.0.2.1"),
    K("   neighbor 198.51.100.2 remote-as 65001"),
    M("   neighbor 198.51.100.2 password 7 " + EOS_SECRETS[5], "   neighbor 198.51.100.2 password 7 " + R),
    K("   neighbor 198.51.100.2 route-map RM-IN in"),
    K("   !"),
    K("   address-family ipv4"),
    K("      neighbor 198.51.100.2 activate"),
    K("      network 192.0.2.1/32"),
    K("!"),
    K("router ospf 1"),
    K("   network 198.51.100.0/31 area 0.0.0.0"),
    K("!"),
    K("end"),
)

NXOS_READABLE = (
    "hostname host01", "vlan 10", "  name USERS", "interface Ethernet1/1", "  description uplink-core",
    "  ip address 198.51.100.1/30", "  switchport access vlan 10", "  switchport mode trunk",
    "  switchport trunk allowed vlan 10,20", "  ip route 0.0.0.0/0 192.0.2.1", "ip route 198.51.100.0/24 192.0.2.1",
    "router ospf 1", "  router-id 192.0.2.254", "router bgp 65000", "    network 203.0.113.0/24",
    "  neighbor 198.51.100.2", "    remote-as 65001", "feature ospf", "spanning-tree mode mst",
    "snmp-server host 192.0.2.61 use-vrf management", "ntp server 192.0.2.123 use-vrf management",
    "logging server 192.0.2.55 5 use-vrf management", "ip access-list ACL-MGMT", "  set community 65000:100 additive",
    "    authentication md5 key-chain HSRP-KC", "tacacs-server host 192.0.2.10",
)
EOS_READABLE = (
    "hostname ceos-lab1", "vlan 10", "   name users", "interface Ethernet1", "   description uplink to spine1",
    "   ip address 198.51.100.1/31", "   switchport access vlan 10", "ip route 0.0.0.0/0 203.0.113.1",
    "router bgp 65000", "   neighbor 198.51.100.2 remote-as 65001", "      network 192.0.2.1/32", "router ospf 1",
    "   network 198.51.100.0/31 area 0.0.0.0", "spanning-tree mode mstp", "end", "daemon TerminAttr",
    "! device: ceos-lab1 (cEOSLab, EOS-4.36.1F)", "snmp-server host 192.0.2.62 version 3 priv u1",
)

DIALECTS = {
    "nxos": ("NxosStreamRedactor", NXOS_ROWS, NXOS_SECRETS, (NXOS_SESSION,), NXOS_READABLE),
    "eos": ("EosStreamRedactor", EOS_ROWS, EOS_SECRETS, (EOS_SESSION,), EOS_READABLE),
}


# ---------------------------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------------------------

def redactor_class(dialect):
    name = DIALECTS[dialect][0]
    return module().bind_redactor(getattr(hcfg if dialect == "eos" else cs_hcfg, name))


def doc(dialect, rows, eol="\n"):
    raw = "".join(text + eol for text, unused in rows).encode("ascii")
    expected = "".join(out + eol for unused, out in rows)
    return raw, expected


def chunks(data, size):
    if size is None:
        return [data]
    return [data[i:i + size] for i in range(0, len(data), size)]


def capture(dialect, data, forbidden=None, size=None, limits=None):
    """Engine-like capture: budget context, bounded consumer, finish.

    Returns ``(outcome, text, count, hidden, summary, rendered)``; ``outcome`` is ``'accepted'`` or the
    refusal category, ``rendered`` joins every observable string for leak checks."""
    if forbidden is None:
        forbidden = DIALECTS[dialect][3]
    limits = ConfigurationLimits() if limits is None else limits
    with configuration.capture(limits):
        redactor = redactor_class(dialect)(forbidden, "all", limits=limits)
        feed = configuration.bounded_consumer(redactor.feed)
        try:
            try:
                for part in chunks(data, size):
                    feed(part)
                content, hidden, count = redactor.finish()
            except (ValueError, configuration.core_ssh.OutputLimitError) as exc:
                # bounded_consumer turns a capture limit during feed into the SSH output limit error.
                if isinstance(exc, configuration.core_ssh.OutputLimitError):
                    outcome = "capture-limit-exceeded"
                else:
                    outcome = getattr(exc, "reason", type(exc).__name__)
                rendered = " ".join((str(exc), repr(exc), repr(redactor), repr(redactor.summary()),
                                     repr(getattr(exc, "line", None)), getattr(exc, "location", "")))
                return outcome, None, None, None, redactor.summary(), rendered
            summary = redactor.summary()
        finally:
            redactor.close()
    assert isinstance(content, Content) and isinstance(hidden, HiddenRecords)
    text = content.page(0, content.total)[0]
    assert content.sha256 == hashlib.sha256(text.encode("ascii")).hexdigest()
    rendered = " ".join((text, repr(content), repr(hidden), repr(list(hidden)), repr(redactor),
                         repr(summary), repr(count)))
    return "accepted", text, count, hidden, summary, rendered


def fragments(value, minimum=8):
    return {value[start:end] for start in range(len(value)) for end in range(start + minimum, len(value) + 1)}


def assert_no_secret(rendered, secrets):
    for secret in secrets:
        for fragment in fragments(secret):
            assert fragment not in rendered, "secret fragment leaked"


def accepted(dialect, data, **options):
    outcome, text, count, hidden, summary, rendered = capture(dialect, data, **options)
    assert outcome == "accepted", outcome
    return text, count, summary, rendered


def refused(dialect, data, reason, **options):
    outcome, text, count, hidden, summary, rendered = capture(dialect, data, **options)
    assert outcome == reason
    return rendered


NXOS_HEAD = "!Command: show running-config\n"


def frame(dialect, body):
    """``body`` inside the frame of the dialect (NX-OS command header, EOS final end)."""
    return (NXOS_HEAD if dialect == "nxos" else "") + body + ("" if dialect == "nxos" else "end\n")


def pad(dialect):
    return "  " if dialect == "nxos" else "   "


# ---------------------------------------------------------------------------------------------
# API and module boundaries
# ---------------------------------------------------------------------------------------------

def test_api_matches_the_ios_consumer_and_shares_building_blocks():
    mod = module()
    from netops_core.plugins.cs.read import config_cisco_ios
    for cls in (redactor_class("nxos"), redactor_class("eos")):
        assert cls is not config_cisco_ios.StreamRedactor
        assert not issubclass(cls, config_cisco_ios.StreamRedactor)
        for method in ("feed", "finish", "close", "summary"):
            assert callable(getattr(cls, method))
        with pytest.raises(ValueError):
            cls((), "system")
        with pytest.raises(ValueError):
            cls((), "all", limits={"memory_bytes": 1})
        with pytest.raises(ValueError):
            cls((b"bytes-not-str",), "all")
        redactor = cls(("x",), "all", limits=ConfigurationLimits())
        assert redactor.summary() == {"credential_redactions": 0, "unverified_count": 0,
                                      "unsupported_format_count": 0, "unverified_fields": [],
                                      "unverified_truncated": False}
        redactor.close()
    assert redactor_class("nxos").MARKER == cs_hcfg.config_indented__NXOS_MARKER == R
    assert redactor_class("eos").MARKER == hcfg.EOS_MARKER == R
    assert mod.REDACTION_VERSION == 2
    assert mod.ContentBuilder is config_buffers.ContentBuilder
    assert mod.HiddenRecords is config_buffers.HiddenRecords
    assert mod.ConfigurationLimits is ConfigurationLimits
    assert mod.ConfigurationRedactionError is configuration.ConfigurationRedactionError
    assert mod.ConfigurationBudgetError is configuration.ConfigurationBudgetError
    assert mod.ConfigurationRefusedError is configuration.ConfigurationRefusedError


def test_module_is_used_only_by_the_nxos_and_eos_config_read_path():
    # Only the host binds the Junos grammar. EOS retains the historical policy descriptor.
    from netops_core.plugins.ar.read import config_arista_eos_adapter
    from netops_core.plugins.ju.read import config_junos_adapter

    layer = Path(cs_hcfg.__file__).parent
    plugins = layer.parents[1]
    adapters = (Path(config_arista_eos_adapter.__file__), Path(config_junos_adapter.__file__))
    decoders = (Path(module().__file__), Path(cs_hcfg.__file__))
    users = {path.relative_to(SOURCE.parent if path.is_relative_to(SOURCE) else plugins).as_posix()
             for path in (*SOURCE.rglob("*.py"), *layer.rglob("*.py"), *adapters)
             if path not in decoders and "config_indented" in path.read_text()}
    assert users == {"netops_helper/configuration.py", "netops_helper/plugin_host.py",
                     "ar/read/config_arista_eos_adapter.py", "cs/read/config_cisco_nxos_adapter.py",
                     "cs/read/family_cisco_engine.py"}
    from netops_helper import engine

    assert engine._ios_family_redactor("cisco_nxos") is cs_hcfg.NxosStreamRedactor
    assert engine._ios_family_redactor("arista_eos") is redactor_class("eos")
    for platform in ("juniper_junos", "juniper_junos_els"):
        assert engine._ios_family_redactor(platform) is module().bind_redactor(config_junos_adapter.JunosSetRedactor)


# ---------------------------------------------------------------------------------------------
# Every line returned, secret values masked; chunking and line endings
# ---------------------------------------------------------------------------------------------

@pytest.mark.parametrize("eol", ["\n", "\r\n"], ids=["lf", "crlf"])
@pytest.mark.parametrize("size", [None, 1, 7, 4096], ids=["single", "1", "7", "4096"])
@pytest.mark.parametrize("dialect", ["nxos", "eos"])
def test_synthetic_running_config_exact_result(dialect, size, eol):
    unused, rows, secrets, forbidden, readable = DIALECTS[dialect]
    raw, expected = doc(dialect, rows, eol)
    text, count, summary, rendered = accepted(dialect, raw, size=size)
    assert text == expected
    assert_no_secret(rendered, secrets)
    for fragment in ("FAKE", "NOTREAL", "SECRET", "$5$", "$6$"):
        assert fragment not in text
    lines = text.split(eol)
    missing = [line for line in readable if line not in lines]
    assert not missing
    assert count == masks(rows) == text.count(R) == summary["credential_redactions"] == (10 if dialect == "nxos" else 8)
    assert summary["unverified_count"] == summary["unsupported_format_count"] == 0
    assert summary["unverified_fields"] == []


@pytest.mark.parametrize("dialect", ["nxos", "eos"])
def test_chunking_gives_identical_results(dialect):
    unused, rows, secrets, forbidden, readable = DIALECTS[dialect]
    for eol in ("\n", "\r\n"):
        raw, unused = doc(dialect, rows, eol)
        results = []
        for size in (None, 1, 7, 4096):
            outcome, text, count, hidden, summary, rendered = capture(dialect, raw, size=size)
            results.append((outcome, text, count, list(hidden), summary))
        assert all(result == results[0] for result in results[1:])


@pytest.mark.parametrize("dialect", ["nxos", "eos"])
def test_lf_and_crlf_differ_only_in_line_endings(dialect):
    unused, rows, secrets, forbidden, readable = DIALECTS[dialect]
    lf = accepted(dialect, doc(dialect, rows, "\n")[0])
    crlf = accepted(dialect, doc(dialect, rows, "\r\n")[0])
    assert crlf[0] == lf[0].replace("\n", "\r\n")
    assert crlf[1:3] == lf[1:3]


@pytest.mark.parametrize("dialect", ["nxos", "eos"])
def test_known_secret_is_masked_in_place_and_free_text_stays(dialect):
    p = pad(dialect)
    session = DIALECTS[dialect][3][0]
    body = ("hostname h1\n"
            "interface Ethernet1/9\n"
            + p + "description peer " + session + "\n"
            + p + "description the password is not here\n"
            + p + "description hash $6$FAKEcryptNOTREAL end\n"
            + p + "description backup tftp://user:FAKEurlNOTREAL@192.0.2.7/cfg\n"
            + p + "no shutdown\n"
            "interface Ethernet1/10\n")
    text, count, summary, rendered = accepted(dialect, frame(dialect, body).encode("ascii"))
    expected = ("hostname h1\ninterface Ethernet1/9\n" + p + "description peer " + R + "\n"
                + p + "description the password is not here\n" + p + "description hash " + R + " end\n"
                + p + "description backup tftp://user:" + R + "@192.0.2.7/cfg\n" + p + "no shutdown\n"
                "interface Ethernet1/10\n")
    assert text == frame(dialect, expected)
    assert_no_secret(rendered, (session, "FAKEcryptNOTREAL", "FAKEurlNOTREAL"))
    assert summary["credential_redactions"] == count == 3 and summary["unverified_count"] == 0


HASH_VARIANTS = (
    "$5$saltsalt$0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefg",
    "$1$FAKEsalt$NOTREALmd5cryptHash01",
    "$y$j9T$FAKEyescryptSalt$NOTREALyescryptHash",
    "$2a$10$FAKEbcryptSaltNOTREALbcryptHashValue0",
    "$2b$12$FAKEbcryptSaltNOTREALbcryptHashValue1",
    "$2y$10$FAKEbcryptSaltNOTREALbcryptHashValue2",
    "$6$FAKEsha512$NOTREALsha512cryptHash",
    "$8$FAKEtype8salt$NOTREALtype8HashValue",
    "$9$FAKEtype9salt$NOTREALtype9HashValue",
)


@pytest.mark.parametrize("value", HASH_VARIANTS, ids=range(len(HASH_VARIANTS)))
@pytest.mark.parametrize("dialect", ["nxos", "eos"])
def test_password_hash_anywhere_is_masked_whatever_forbidden_holds(dialect, value):
    p = pad(dialect)
    raw = frame(dialect, "interface Ethernet1/2\n" + p + "description " + value + "\n"
                + p + "description peer " + value + " uplink\n"
                + p + "description cost $5 and 7 rooms\n").encode("ascii")
    for forbidden in ((), ("FAKEunrelatedNOTREAL",)):
        text, count, summary, rendered = accepted(dialect, raw, forbidden=forbidden)
        assert text == frame(dialect, "interface Ethernet1/2\n" + p + "description " + R + "\n"
                             + p + "description peer " + R + " uplink\n" + p + "description cost $5 and 7 rooms\n")
        assert summary["credential_redactions"] == 2 and summary["unverified_count"] == 0 and count == 2
        assert_no_secret(rendered, (value,))


@pytest.mark.parametrize("dialect", ["nxos", "eos"])
def test_type7_shapes_in_free_text_are_returned(dialect):
    # A description is free text: only a known secret, a crypt hash, a URL password or a PEM key is masked in it.
    p = pad(dialect)
    body = "".join(p + "description " + value + "\n" for value in (
        "rack 7 2026", "peer 7 0822455D0A165B1E0A1F1C, uplink", "room 7 1500", "item7 0512AB34CD"))
    text, count, summary, rendered = accepted(dialect, frame(dialect, "interface Ethernet1/3\n" + body).encode(),
                                              forbidden=())
    assert text == frame(dialect, "interface Ethernet1/3\n" + body) and count == 0


@pytest.mark.parametrize("dialect", ["nxos", "eos"])
def test_known_secret_in_a_block_header_masks_the_value_and_keeps_the_block(dialect):
    p = pad(dialect)
    raw = frame(dialect, "vlan 10\n" + p + "name users\n" + "interface Vlan10\n" + p + "shutdown\n").encode()
    text, count, summary, rendered = accepted(dialect, raw, forbidden=("Vlan10",))
    assert text == frame(dialect, "vlan 10\n" + p + "name users\n" + "interface " + R + "\n" + p + "shutdown\n")
    assert summary["credential_redactions"] == 1 and count == 1


@pytest.mark.parametrize("dialect", ["nxos", "eos"])
def test_unknown_lines_and_any_indentation_are_returned(dialect):
    p = pad(dialect)
    other = "   " if dialect == "nxos" else "  "
    body = ("interface Ethernet1/1\n" + other + "description wrong-indent\n" + p + p + "description too-deep\n"
            + p + "ip router ospf 1 area 0.0.0.0\nsome unknown global statement\n" + p + "hostname nested\n"
            "logging server 192.0.2.9\nvlan 5000\n" + p + "name bad name with spaces\n"
            "ip route 198.51.100.0/24 999.0.0.1\nrouter eigrp 1\n" + p + "router-id 198.51.100.1\n"
            "\thostname tabbed\n" + "".join(" " * level + "x\n" for level in range(70)))
    text, count, summary, rendered = accepted(dialect, frame(dialect, body).encode("ascii"))
    assert text == frame(dialect, body) and count == 0


# ---------------------------------------------------------------------------------------------
# Banners, here-documents and PEM blocks
# ---------------------------------------------------------------------------------------------

def test_eos_banner_is_returned_up_to_its_real_end():
    raw = ("hostname h1\n!\nbanner login\nhostname BANNER-HOST\n   interface Ethernet9\n!\nend\n"
           "password policy reminder $6$FAKEbannerNOTREAL\nEOF\n!\nbanner motd\nEOF\n!\nend\n")
    text, count, summary, rendered = accepted("eos", raw.encode("ascii"))
    assert text == raw.replace("$6$FAKEbannerNOTREAL", R)
    assert_no_secret(rendered, ("FAKEbannerNOTREAL",))
    assert count == 1 and summary["unsupported_format_count"] == 0


@pytest.mark.parametrize("size", [None, 1, 7, 4096])
def test_eos_banner_without_end_refuses_the_stream(size):
    raw = b"hostname h1\n!\nbanner login\nFAKEbannerTextNOTREAL\n EOF\nEOF \n!\nend\n"
    rendered = refused("eos", raw, "stream-incomplete", size=size)
    assert_no_secret(rendered, ("FAKEbannerTextNOTREAL",))


@pytest.mark.parametrize("header", ["banner login FAKEinlineNOTREAL", "banner exec", "banner"])
def test_eos_unknown_banner_form_is_refused(header):
    raw = ("hostname h1\n" + header + "\nEOF\nend\n").encode("ascii")
    rendered = refused("eos", raw, "redaction-unverifiable")
    assert_no_secret(rendered, ("FAKEinlineNOTREAL",))


@pytest.mark.parametrize("dialect", ["nxos", "eos"])
def test_indented_banner_header_is_refused(dialect):
    head = NXOS_HEAD if dialect == "nxos" else ""
    raw = (head + "interface Ethernet1\n" + pad(dialect) + "banner motd #\nFAKEbodyNOTREAL\n#\nend\n").encode()
    rendered = refused(dialect, raw, "redaction-unverifiable")
    assert_no_secret(rendered, ("FAKEbodyNOTREAL",))


def test_nxos_banner_with_delimiter_is_returned():
    body = ("hostname h1\nbanner motd #Inline banner#\nbanner exec ^C\nhostname IN-BANNER\n"
            "  description x\n^C\ninterface mgmt0\n  ip address 192.0.2.5/24\n")
    text, count, summary, rendered = accepted("nxos", (NXOS_HEAD + body).encode("ascii"))
    assert text == NXOS_HEAD + body and count == 0 and summary["unsupported_format_count"] == 0


@pytest.mark.parametrize("size", [None, 1, 7])
def test_nxos_banner_without_end_refuses_the_stream(size):
    raw = (NXOS_HEAD + "hostname h1\nbanner motd #\nFAKEopenBannerNOTREAL\ninterface mgmt0\n").encode("ascii")
    rendered = refused("nxos", raw, "stream-incomplete", size=size)
    assert_no_secret(rendered, ("FAKEopenBannerNOTREAL",))


def test_nxos_banner_without_delimiter_is_refused():
    raw = (NXOS_HEAD + "banner motd\nFAKEnoDelimNOTREAL\n").encode("ascii")
    rendered = refused("nxos", raw, "redaction-unverifiable")
    assert_no_secret(rendered, ("FAKEnoDelimNOTREAL",))


@pytest.mark.parametrize("size", [None, 1, 7])
@pytest.mark.parametrize("dialect", ["nxos", "eos"])
def test_certificate_is_returned_and_private_key_body_is_masked(dialect, size):
    p = pad(dialect)
    cert = ("crypto ca certificate TP-1\n-----BEGIN CERTIFICATE-----\nMIIBcertificateBodyPublic\n"
            "-----END CERTIFICATE-----\n")
    key = (p + f"{_PEM_BEGIN} EC PRIVATE KEY-----\n" + p + "MIIFAKEecKeyBodyNOTREAL\nhostname FAKEkeyBodyNOTREAL\n\n"
           + p + "-----END EC PRIVATE KEY-----\n")
    raw = frame(dialect, cert + key + "hostname h1\n").encode("ascii")
    text, count, summary, rendered = accepted(dialect, raw, forbidden=(), size=size)
    assert text == frame(dialect, cert + p + f"{_PEM_BEGIN} EC PRIVATE KEY-----\n" + p + R + "\n" + R + "\n\n"
                         + p + "-----END EC PRIVATE KEY-----\nhostname h1\n")
    assert count == 2 and summary["unsupported_format_count"] == 0
    assert_no_secret(rendered, ("MIIFAKEecKeyBodyNOTREAL", "FAKEkeyBodyNOTREAL"))


@pytest.mark.parametrize("dialect", ["nxos", "eos"])
def test_private_key_without_end_is_refused_and_any_end_line_closes_it(dialect):
    raw = frame(dialect, f"{_PEM_BEGIN} PRIVATE KEY-----\nMIIFAKEpemBodyNOTREAL\nhostname h1\n").encode("ascii")
    rendered = refused(dialect, raw, "stream-incomplete")
    assert_no_secret(rendered, ("MIIFAKEpemBodyNOTREAL",))
    raw = frame(dialect, f"{_PEM_BEGIN} PRIVATE KEY-----\nMIIFAKEpemBodyNOTREAL\n-----END CERTIFICATE-----\n"
                         "hostname h1\n").encode("ascii")
    text, count, summary, rendered = accepted(dialect, raw, forbidden=())
    assert text == frame(dialect, f"{_PEM_BEGIN} PRIVATE KEY-----\n" + R + "\n-----END CERTIFICATE-----\nhostname h1\n")
    assert_no_secret(rendered, ("MIIFAKEpemBodyNOTREAL",))
    raw = frame(dialect, f"description {_PEM_BEGIN} RSA PRIVATE KEY----- FAKEinlineNOTREAL -----END RSA PRIVATE KEY-----\n"
                         "hostname h1\n").encode("ascii")
    text, count, summary, rendered = accepted(dialect, raw, forbidden=())
    assert text == frame(dialect, f"description {_PEM_BEGIN} RSA PRIVATE KEY----- " + R
                         + " -----END RSA PRIVATE KEY-----\nhostname h1\n")


def test_eos_here_documents_are_returned_and_script_commands_masked():
    raw = ("hostname h1\n!\nmanagement api http-commands\n   protocol https\n   !\n   vrf MGMT\n      no shutdown\n!\n"
           "event-handler h\n   action bash\nFastCli -p 15 -c 'username x secret FAKEscriptNOTREAL'\n      EOF\n"
           "   delay 5\n!\ninterface Ethernet1\n   comment\n   password policy of the room\n   EOF\n!\nend\n")
    text, count, summary, rendered = accepted("eos", raw.encode("ascii"))
    assert text == raw.replace("FAKEscriptNOTREAL'", R)
    assert_no_secret(rendered, ("FAKEscriptNOTREAL",))
    raw = b"hostname h1\n!\nevent-handler h\n   action bash\n      FAKEopenScriptNOTREAL\n!\nend\n"
    rendered = refused("eos", raw, "stream-incomplete")
    assert_no_secret(rendered, ("FAKEopenScriptNOTREAL",))


@pytest.mark.parametrize("dialect", ["nxos", "eos"])
def test_unbalanced_quotes_are_returned(dialect):
    body = 'alias exec x "show run\nhostname leak\nstill" open\nhostname h1\n'
    text, count, summary, rendered = accepted(dialect, frame(dialect, body).encode("ascii"))
    assert text == frame(dialect, body) and count == 0


@pytest.mark.parametrize("dialect", ["nxos", "eos"])
def test_non_ascii_text_is_escaped(dialect):
    body = "interface Ethernet1\n" + pad(dialect) + "description Přízemí \\ sál\n"
    text, count, summary, rendered = accepted(dialect, frame(dialect, body).encode("utf-8"))
    assert text == frame(dialect, "interface Ethernet1\n" + pad(dialect) + "description P\\u0159\\xedzem\\xed \\\\ s\\xe1l\n")


# ---------------------------------------------------------------------------------------------
# stream completeness and refusals
# ---------------------------------------------------------------------------------------------

def test_nxos_requires_the_command_header():
    refused("nxos", b"hostname h1\ninterface mgmt0\n", "redaction-unverifiable")
    refused("nxos", b"!Command: show running-config all\nhostname h1\n", "redaction-unverifiable")
    refused("nxos", b"!Time: Sat Nov 14 10:05:31 2026\n!Command: show running-config\n", "redaction-unverifiable")
    refused("nxos", b"", "stream-incomplete")
    refused("nxos", b"\n\n", "stream-incomplete")
    text, count, summary, rendered = accepted("nxos", b"\r\n!Command: show running-config\r\n")
    assert text == "\r\n!Command: show running-config\r\n" and count == 0


@pytest.mark.parametrize("data", [b"!Command: show running-config\nhostname h1",
                                  b"!Command: show running-config\nhostname h1\n  ",
                                  b"!Command: show running-config\nhostname FAKEtruncNOTREAL"])
def test_nxos_unterminated_last_line_is_incomplete(data):
    rendered = refused("nxos", data, "stream-incomplete")
    assert_no_secret(rendered, ("FAKEtruncNOTREAL",))


def test_nxos_trailing_cr_terminates_the_last_line():
    text, count, summary, rendered = accepted("nxos", b"!Command: show running-config\rhostname h1\r")
    assert text == "!Command: show running-config\rhostname h1\r"


def test_eos_requires_end_and_nothing_after_it():
    refused("eos", b"hostname h1\n!\n", "stream-incomplete")
    refused("eos", b"hostname h1\n!\n   end\n", "stream-incomplete")
    refused("eos", b"", "stream-incomplete")
    refused("eos", b"hostname h1\nend\nhostname h2\n", "redaction-unverifiable")
    text, count, summary, rendered = accepted("eos", b"hostname h1\nend\n\n")
    assert text == "hostname h1\nend\n\n"
    text, count, summary, rendered = accepted("eos", b"hostname h1\nend")
    assert text == "hostname h1\nend"


@pytest.mark.parametrize("dialect", ["nxos", "eos"])
@pytest.mark.parametrize("line", ["hostname h1 --More-- ", "hostname h1\x00", "hostname h1\x1b[0m"])
def test_unsupported_input_refuses_the_stream(dialect, line):
    head = NXOS_HEAD if dialect == "nxos" else ""
    raw = (head + "interface Ethernet1\n" + line + "\nend\n").encode("ascii")
    refused(dialect, raw, "redaction-unverifiable")


@pytest.mark.parametrize("dialect", ["nxos", "eos"])
def test_device_error_line_is_a_refusal(dialect):
    head = NXOS_HEAD if dialect == "nxos" else ""
    raw = (head + "% Invalid command at '^' marker.\nend\n").encode("ascii")
    outcome, text, count, hidden, summary, rendered = capture(dialect, raw)
    assert outcome == "ConfigurationRefusedError"


@pytest.mark.parametrize("dialect", ["nxos", "eos"])
def test_invalid_utf8_is_refused(dialect):
    head = NXOS_HEAD if dialect == "nxos" else ""
    refused(dialect, (head + "hostname h1\n").encode("ascii") + b"\xc3\n", "redaction-unverifiable")
    refused(dialect, (head + "hostname h1\n").encode("ascii") + b"\xc3", "stream-incomplete")


@pytest.mark.parametrize("dialect", ["nxos", "eos"])
def test_limits_are_enforced(dialect):
    head = NXOS_HEAD if dialect == "nxos" else ""
    limits = ConfigurationLimits(physical_line_bytes=64, logical_record_bytes=128, all_bytes=4096,
                                 section_bytes=4096)
    refused(dialect, (head + "hostname " + "a" * 100 + "\n").encode("ascii"), "capture-limit-exceeded",
            limits=limits)
    refused(dialect, (head + "hostname h1\n" * 400).encode("ascii"), "capture-limit-exceeded", limits=limits)
    if dialect == "eos":
        banner = "banner motd\n" + "FAKEbannerLineNOTREAL\n" * 8 + "EOF\nend\n"
    else:
        banner = "banner motd #\n" + "FAKEbannerLineNOTREAL\n" * 8 + "#\n"
    rendered = refused(dialect, (head + banner).encode("ascii"), "capture-limit-exceeded", limits=limits)
    assert_no_secret(rendered, ("FAKEbannerLineNOTREAL",))


@pytest.mark.parametrize("dialect", ["nxos", "eos"])
def test_feed_after_finish_or_close_is_refused(dialect):
    cls = redactor_class(dialect)
    redactor = cls((), "all")
    head = NXOS_HEAD if dialect == "nxos" else "end\n"
    redactor.feed(head.encode("ascii"))
    redactor.finish()
    with pytest.raises(configuration.ConfigurationRedactionError):
        redactor.feed(b"hostname h1\n")
    redactor = cls((), "all")
    redactor.close()
    with pytest.raises(configuration.ConfigurationRedactionError):
        redactor.finish()
