"""Key material that programs of a systemd service print into its log, read with both Linux log queries.

Every row was measured on Debian 13 (2026-12-23, unless marked "source") with synthetic keys: `journalctl -u` and
`systemctl status` of a unit that ran the program, the second group the message of the program itself; the host name is
generic. chrony, ntpsec and net-snmp name only the line and the key number of a broken key file; those rows show that
they stay unchanged.
"""
from dataclasses import replace

import pytest

from conftest import _target
from netops_core import security_modes
from netops_core.disclosure_strict import project
from netops_helper import disclosure, engine, read_visibility
from netops_helper.query_catalog import READ_QUERIES

SERVICE = "keys.service"
QUERIES = {"service_logs_recent": "journalctl --no-pager -u keys.service --since -1h",
           "service_status": "systemctl --no-pager --full status keys.service"}
HEX = "00112233445566778899aabbccddeeff"
# Synthetic values, split so that secret scanners do not flag them.
PRIVATE = "UHludGhldGljUHJpdmF0ZUtl" + "eUZvckxvZ1Byb2JlMHE="
SHARED = "U3ludGhldGljUHJlc2hhcmVk" + "Rm9yTG9nUHJvYmUwMDI="
PUBLIC, PEER = "M2OCHkY/2ncSZ/SyyN+Cwb42SphpFr9psQBk6flxgDQ=", "A96ZMEB+WDQ5RnX/8dMQPzdWgodTHIe3LKZRVe9MBjo="
STATE = "/usr/sbin/ip xfrm state add src 192.0.2.1 dst 192.0.2.2 proto esp spi 0x100 mode transport "


def journal(program, text):
    return "Dec 23 06:05:33 host01 %s[1908]: %s" % (program, text)


def process(command):
    return "    Process: 1889 ExecStart=%s (code=exited, status=0/SUCCESS)" % command


# name: (row with {0}, {1} for the secrets, secrets)
SECRETS = {
    "xfrm-argv-enc": (process(STATE + "enc cbc(aes) 0x{0}"), [HEX]),
    "xfrm-argv-aead": (process(STATE + "aead rfc4106(gcm(aes)) 0x{0} 128"), [HEX + "01020304"]),
    "xfrm-argv-both": (process(STATE + "enc cbc(aes) 0x{0} auth-trunc hmac(sha256) 0x{1} 96"), [HEX, HEX * 2]),
    "xfrm-argv-text": (process(STATE + "enc cbc(aes) {0}"), ["sixteen-byte-key"]),
    "xfrm-argv-sudo": (journal("sudo", "    root : PWD=/ ; USER=root ; COMMAND=" + STATE + "enc cbc(aes) 0x{0}"), [HEX]),
    "xfrm-state-enc": (journal("ip", "        enc cbc(aes) 0x{0}"), [HEX]),
    "xfrm-state-auth": (journal("ip", "        auth-trunc hmac(sha256) 0x{0} 96"), [HEX * 2]),
    "xfrm-state-aead": (journal("ip", "        aead rfc4106(gcm(aes)) 0x{0} 128"), [HEX + "01020304"]),
    "xfrm-continuation": ("        enc cbc(aes) 0x{0}", [HEX]),
    "wg-private": (journal("wg", "PrivateKey = {0}"), [PRIVATE]),
    "wg-preshared": (journal("wg", "PresharedKey = {0}"), [SHARED]),
    "wg-continuation": ("PresharedKey = {0}", [SHARED]),
    "wg-bad-key": (journal("wg-quick", "Key is not the correct length or format: `{0}'"), [PRIVATE[:-5]]),
    "wg-misspelled": (journal("wg-quick", "Line unrecognized: `PrivatKey={0}'"), [PRIVATE]),
    "wg-misspelled-name": (journal("wg-quick", "Line unrecognized: `Privat={0}'"), [PRIVATE]),
    "wg-dump-interface": (journal("wg", "{0}        " + PUBLIC + "        42560        off"), [PRIVATE]),
    "wg-dump-peer": (journal("wg", "wgz        " + PEER + "        {0}        192.0.2.77:51820        "
                                   "192.0.2.10/32        0        0        0        off"), [SHARED]),
    "radius-prefix": (journal("freeradius", "/etc/freeradius/3.0/clients.conf[1]: Expecting section start brace '{{' "
                                            'after "192.0.2.0/24 {0}"'), ["SynthRadius2"]),
    "radius-address": (journal("freeradius", "/etc/freeradius/3.0/clients.conf[1]: Expecting section start brace '{{' "
                                             'after "192.0.2.5 {0}"'), ["SynthRadius3"]),
    "radius-secret": (journal("freeradius", "/etc/freeradius/3.0/clients.conf[3]: Expecting section start brace '{{' "
                                            'after "secret {0}"'), ["SynthRadius4"]),
}


def unrecognized(line):
    return journal("wg-quick", "Line unrecognized: `" + line + "'")


def clients(line, number=1):
    return journal("freeradius", "/etc/freeradius/3.0/clients.conf[%d]: Expecting section start brace '{{' after \"%s\""
                                 % (number, line))


# The same programs with other spellings of the broken line. `wg` drops every blank of the line before it prints it,
# FreeRADIUS the quotes around the second word. Rows marked "source" follow the source code of the measured version
# (iproute2 6.15.0 ip/ipxfrm.c, wireguard-tools 1.0.20210914 src/show.c), the others were measured on 2026-12-23.
SECRETS |= {
    "wg-private-no-equals": (unrecognized("PrivateKey{0}"), [PRIVATE]),
    "wg-preshared-no-equals": (unrecognized("PresharedKey{0}"), [SHARED]),
    "wg-misspelled-no-equals": (unrecognized("Privat{0}"), [PRIVATE]),
    "wg-no-equals-no-padding": (unrecognized("PrivateKey{0}"), [PRIVATE[:-1]]),
    "wg-no-equals-semicolon": (unrecognized("PrivateKey{0}"), [PRIVATE + ";"]),
    "wg-colon": (unrecognized("PrivateKey:{0}"), [PRIVATE]),
    "wg-only-key": (unrecognized("{0}"), [PRIVATE]),
    "wg-quoted-name": (unrecognized("'PrivateKey'={0}"), [PRIVATE]),
    "wg-quoted-key-no-equals": (unrecognized("PrivateKey'{0}"), [PRIVATE + "'"]),
    "wg-bad-key-quoted": (journal("wg-quick", "Key is not the correct length or format: `'{0}''"), [PRIVATE]),
    "wg-continuation-no-equals": ("Line unrecognized: `PrivateKey{0}'", [PRIVATE]),
    # source: `wg show` with WG_HIDE_KEYS=never, `wg show <interface> preshared-keys`
    "wg-show-private": (journal("wg", "  private key: {0}"), [PRIVATE]),
    "wg-show-preshared": (journal("wg", "  preshared key: {0}"), [SHARED]),
    "wg-show-preshared-keys": (journal("wg", PEER + "        {0}"), [SHARED]),
    "xfrm-invalid-key": (journal("ip", 'Error: argument "0x{0}" is wrong: ALGO-KEYMAT value is invalid'), [HEX + "zz"]),
    "xfrm-long-key": (journal("ip", 'Error: argument "0x{0}" is wrong: ALGO-KEYMAT value makes buffer overflow'),
                      ["ab" * 600]),
    "xfrm-long-text-key": (journal("ip", 'Error: argument "{0}" is wrong: ALGO-KEYMAT value makes buffer overflow'),
                           ["k" * 600]),
    # source: `ip -o xfrm state` ends each part with a backslash instead of a new line
    "xfrm-state-oneline": (journal("ip", "src 192.0.2.1 dst 192.0.2.2\\        proto esp spi 0x00000100 reqid 0 mode "
                                         "transport\\        auth-trunc hmac(sha256) 0x{0} 96\\        enc cbc(aes) 0x{1}"
                                         "\\"), [HEX * 2, HEX]),
    "radius-name": (clients("localhost {0}"), ["SynthRadius5"]),
    "radius-fqdn": (clients("radius.example.net {0}"), ["SynthRadius5"]),
    "radius-any": (clients("* {0}"), ["SynthRadius5"]),
    "radius-name-blank": (clients("localhost {0}"), ["Synth Radius5"]),
    "radius-name-quote": (clients("localhost {0}"), ['Synth"Rad5']),
    "radius-address-quote": (clients("192.0.2.5 {0}"), ['Synth"Rad5']),
    "radius-secret-blank": (clients("secret {0}", 2), ["Synth Radius5"]),
    "radius-secret-colon": (clients("secret: {0}", 2), ["SynthRadius5"]),
    # `secret = Synth Radius5` without quotes
    "radius-comma": (journal("freeradius", "/etc/freeradius/3.0/clients.conf[2]: Syntax error: Expected comma after "
                                           "'{0}"), ["Synth': Radius5"]),
}
PLAIN = [
    journal("ip", "src 192.0.2.1 dst 192.0.2.2"),
    journal("ip", "        proto esp spi 0x00000103 reqid 0 mode transport"),
    journal("ip", "        anti-replay context: seq 0x0, oseq 0x0, bitmap 0x00000000"),
    process("/usr/sbin/ip xfrm state"),
    journal("wg-quick", "[#] ip link set mtu 1420 up dev wgz"),
    journal("wg", "PublicKey = " + PEER),
    journal("wg", "AllowedIPs = 192.0.2.10/32"),
    journal("wg", "Endpoint = 192.0.2.77:51820"),
    journal("wg", "  public key: " + PUBLIC),
    journal("wg", "peer: " + PEER),
    journal("wg-quick", "Line unrecognized: `AlowedIPs=192.0.2.10/32'"),
    journal("chronyd", "Could not decode key 2"),
    journal("chronyd", "Could not parse key at line 5 in file /etc/chrony/chrony.keys"),
    journal("ntpd", "AUTH: authreadkeys: unknown auth type 3, NIC"),
    journal("snmpd", "/etc/snmp/snmpd.conf: line 3: Error: cannot resolve IPv4 source hostname"),
    journal("freeradius", "/etc/freeradius/3.0/clients.conf[1]: Expecting section start brace '{' after \"client lab\""),
    clients("ipaddr 192.0.2.1", 2).replace("{{", "{"),
    clients("shortname lab1", 2).replace("{{", "{"),
    clients("server lab").replace("clients.conf", "sites-enabled/default").replace("{{", "{"),
    journal("ip", "Error: argument \"transport\" is wrong: unknown"),
]


def read(monkeypatch, query, text, mode=disclosure.STANDARD):
    outputs = {"uname -a": "Linux host01 6.12.0-test #1 SMP x86_64 GNU/Linux\n", QUERIES[query]: text}
    monkeypatch.setattr(engine, "_exec_read", lambda _auth, _platform, command, **_: (0, outputs[command]))
    monkeypatch.setattr(engine, "record", lambda *args, **kwargs: None)
    monkeypatch.setattr(engine, "_SSH_PAGE_CACHE", {})
    auth = replace(_target("linux", query), read_inventory={"services": (SERVICE,)})
    with disclosure.use(disclosure.Input({"schema": security_modes.SCHEMA, "disclosure": mode})):
        page = read_visibility.ssh_read(auth, "wire-test", "linux", query, {"service": SERVICE}, 0, 48_000, None)
    assert page["ok"] and page["next_offset"] is None, page
    return page["untrusted_device_output"]


@pytest.mark.parametrize("query", QUERIES)
@pytest.mark.parametrize("name", SECRETS)
def test_only_the_key_is_masked(monkeypatch, query, name):
    row, secrets = SECRETS[name]
    around = "%s\n" + "\n".join(PLAIN) + "\n"
    assert read(monkeypatch, query, around % row.format(*secrets)) == (
        around % row.format(*["<REDACTED>"] * len(secrets)))


@pytest.mark.parametrize("query", QUERIES)
@pytest.mark.parametrize("name", SECRETS)
def test_strict_view_is_the_view_of_the_masked_text(monkeypatch, query, name):
    row, secrets = SECRETS[name]
    masked = row.format(*["<REDACTED>"] * len(secrets)) + "\n"
    shown = read(monkeypatch, query, row.format(*secrets) + "\n", disclosure.STRICT)
    assert not [secret for secret in secrets if secret in shown]
    assert shown == project("linux", READ_QUERIES["linux"][query].visibility, masked).text


@pytest.mark.parametrize("query", QUERIES)
def test_network_facts_and_key_file_errors_stay(monkeypatch, query):
    text = "\n".join(PLAIN) + "\n"
    assert read(monkeypatch, query, text) == text
