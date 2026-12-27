"""Replay captured CLI logs through the Helper with only SSH exec replaced."""

import asyncio
from contextlib import nullcontext
import hashlib
import json
import re
from dataclasses import replace
from pathlib import Path

import pytest

from conftest import IDENTITY_FIXTURES, _target
from netops_helper import engine, plugin_host, sanitize, server
from netops_helper.read_policy import READ_QUERIES

# Synthetic probes are split so secret scanners do not flag them.
_PEM_BEGIN = '-----BEGIN'


FIXTURES = Path(__file__).parent / "fixtures"
REAL = FIXTURES / "real"
X435 = "exos/x435-8p-4s_33.7.1.6"
DIAGNOSTIC = "Unknown event on Port 11: VLAN 42, 192.0.2.99, 00:00:5e:00:53:12, STP BLOCKING"


def _user_key():
    """The pseudonym key the Helper uses in this test (conftest._pseudonym_root)."""
    from netops_core import pseudonym
    from netops_helper import login_pseudonyms

    return pseudonym.key_for(login_pseudonyms.root_path())


def _read(monkeypatch, platform, query, command, source, *, parameters=None, inventory=None, complete=True,
          expected_snapshot=None, secrets=(), linux_version=None, status=None):
    identity = FIXTURES / "identity" / IDENTITY_FIXTURES.get(platform, platform + ".txt")
    outputs = {READ_QUERIES[platform]["version"].command: identity.read_text()} if identity.is_file() else {}
    if platform == "linux":
        outputs["uname -a"] = linux_version or "Linux log-reader 6.12.0-test #1 SMP x86_64 GNU/Linux\n"
    if platform == "fortinet":
        outputs["get system status"] = (REAL / "fortinet/fortigate80f_8.0.3_build0253/status.txt").read_text()
        monkeypatch.setattr(engine, "_paced_connection", lambda *_: nullcontext())
    outputs[command] = source
    calls = []

    def transport(auth, actual_platform, actual, **kwargs):
        assert actual_platform == platform
        calls.append(actual)
        return 0, outputs[actual]

    monkeypatch.setattr(engine, "_exec_read", transport)
    monkeypatch.setattr(engine, "record", lambda *args, **kwargs: None)
    monkeypatch.setattr(engine, "_SSH_PAGE_CACHE", {})
    auth = replace(_target(platform, query), read_inventory=inventory or {})
    monkeypatch.setattr(server, "_auth", lambda *_: auth)

    def read_page(**pagination):
        result = asyncio.run(server.mcp.call_tool("ssh_read", {
            "target": auth.alias, "platform": platform, "query": query, "parameters": parameters,
            "max_bytes": 1000, "redaction_context": list(secrets), **pagination,
        }))
        assert not result.is_error
        assert json.loads(result.content[0].text) == result.structured_content
        return result.structured_content

    first = page = read_page()
    assert first["ok"], first
    if expected_snapshot is not None:
        assert first["next_offset"] is not None
        cached, = engine._SSH_PAGE_CACHE.items()
        assert cached[0][-1] == first["content_sha256"]
        assert cached[1][2] == expected_snapshot
        assert hashlib.sha256(expected_snapshot.encode()).hexdigest() == first["content_sha256"]
    pages, offset = [], 0
    while True:
        assert page["ok"], page
        pages.append(page["untrusted_device_output"])
        if page["next_offset"] is None:
            break
        assert type(page["next_offset"]) is int and page["next_offset"] > offset, "paging does not advance"
        offset = page["next_offset"]
        page = read_page(offset=offset, content_sha256=first["content_sha256"])
        assert page["pagination_source"] == "cached"
    assert calls.count(command) == 1
    assert page["complete"] is complete
    if status:
        assert first["status"] == page["status"] == status
    if complete:
        assert page.get("status") != "incomplete"
    body = "".join(pages)
    assert hashlib.sha256(body.encode()).hexdigest() == first["content_sha256"]
    return body


@pytest.mark.parametrize("query,command", [
    ("log_messages", "show log messages memory-buffer"),
    ("log_warnings", "show log messages memory-buffer severity warning"),
    ("log_configuration", "show log configuration"),
])
def test_exos_real_log_snapshot_preserves_rows_and_masks_authfail(monkeypatch, query, command):
    capture = (REAL / X435 / (query + ".txt")).read_text()
    # 1.0.19: user01 and user02 have no account list here and no successful login in the warnings.
    expected = re.sub(r"(<Warn:exsshd\.KeyAuthFail> Key authentication failed for user )(\S+)",
                      lambda found: found[1] + _user_key().user(found[2]), capture)
    assert expected != capture or query != "log_warnings"
    if query != "log_configuration":
        prefix = "11/20/2026 08:04:00.01 "
        extra_rows = (
            f"{prefix}<Warn:SNMP.Master.AuthFail> Login failed from 192.0.2.99 with bad community name "
            "(fixture-community-42, 127.0.0.1) via VLAN 42 on Port 11\n"
            f"{prefix}<Warn:Vendor.NewEvent> {DIAGNOSTIC}   \n"
        )
        total = re.compile(r"(A total of )(\d+)( log messages (?:were|was) displayed\.)")
        assert total.search(capture)

        def append_events(value, rows):
            return total.sub(lambda m: f"{m[1]}{int(m[2]) + 2}{m[3]}", rows + value)

        capture = append_events(capture, extra_rows)
        expected = append_events(expected, extra_rows.replace("fixture-community-42", "<REDACTED>"))
    assert _read(monkeypatch, "exos", query, command, capture,
                 expected_snapshot=expected if query != "log_configuration" else None) == expected


@pytest.mark.parametrize("platform,command,capture", [
    ("cisco_ios", "show logging", "cisco_ios/iosvl2_15.2.20200924/log_messages.admin.txt"),
    ("cisco_xe", "show logging", "cisco_xe/iolxe_17.18.2/log_messages.admin.txt"),
    ("arista_eos", "show logging 200", "arista_eos/ceos_4.36.1F/log_messages.txt"),
])
def test_log_messages_preserve_real_cli_output(monkeypatch, platform, command, capture):
    source = (REAL / capture).read_text()
    assert _read(monkeypatch, platform, "log_messages", command, source) == source


@pytest.mark.parametrize("count", [30, 200])
def test_nxos_preserves_real_log_rows_even_at_device_count_limit(monkeypatch, count):
    source = (REAL / "cisco_nxos/nexus9300v_9.3.12/log_messages.txt").read_text()
    source = "".join(source.splitlines(keepends=True)[-count:])
    assert _read(monkeypatch, "cisco_nxos", "log_messages", "show logging last 200", source) == source


def test_nxos_vshd_diagnostics_and_snmp_host_options_are_preserved(monkeypatch):
    prefix = "2026 Nov 20 06:57:00 switch %VSHD-5-VSHD_SYSLOG_CONFIG_I: "
    source = "".join(prefix + message + "\n" for message in (
        "snmp-server host 192.0.2.9 use-vrf management",
        "snmp-server host 192.0.2.9 source-interface Ethernet 1/2 use-vrf default",
        "auth: local, retry in 10 seconds on port 22",
        "auth: local.",
        "snmp-server host 192.0.2.9 use-vrf-fixture",
    ))
    _check_snapshot(monkeypatch, "cisco_nxos", "log_messages", "show logging last 200", source,
                    source.replace("use-vrf-fixture", "<REDACTED>"))


def test_ios_audit_preserves_key_chain_references_and_masks_typed_password(monkeypatch):
    prefix = "Nov 10 10:00:05 %PARSER-5-CFGLOG_LOGGEDCMD: User:reader logged command: "
    source = "".join(prefix + command + "\n" for command in (
        "key chain CORE-KEYCHAIN", "key 1", "standby 1 authentication md5 key-chain CORE-KEYCHAIN",
        "snmp-server host 192.0.2.9 traps version 3 priv reader udp-port 162",
        "username reader privilege 15 algorithm-type scrypt secret 9 fixture-scrypt-hash",
    ))
    assert _read(monkeypatch, "cisco_ios", "log_messages", "show logging", source) == (
        source.replace("fixture-scrypt-hash", "<REDACTED>"))


def test_exos_audit_masks_encrypted_password_value(monkeypatch):
    source = ("11/20/2026 08:04:00.01 <Warn:CLI.Audit> CLI command: "
              "configure account reader encrypted fixture-password-hash\n")
    assert _read(monkeypatch, "exos", "log_warnings", "show log messages memory-buffer severity warning",
                 source) == source.replace("fixture-password-hash", "<REDACTED>")


def test_plugin_layer_redact_exos_log_commands_returns_the_masked_text():
    # The test calls the layer of the Extreme plugin directly; it takes the role's device log redaction
    # (V3 p-xt-d2) and returns only the masked text.
    row = ("11/20/2026 08:04:00.01 <Warn:CLI.Audit> CLI command: "
           "configure account reader encrypted fixture-password-hash\n")
    layer = plugin_host.xt_layer("disclosure.sanitize_exos")
    masked = layer.redact_exos_log_commands(row, sanitize.redact_device_log)
    assert isinstance(masked, str)
    assert masked == sanitize.redact_device_log(row, platform="exos")
    assert masked == row.replace("fixture-password-hash", "<REDACTED>")


# The names of the Switch Engine (EXOS) log part that moved into the Extreme plugin (V3 p-xt-d2,
# plugins/xt/disclosure/sanitize_exos.py); none of them may survive in the role's sanitize module.
_MOVED_EXOS_LOG_NAMES = (
    "EXOS_LOG_EMPTY", "EXOS_LOG_ENTRY", "EXOS_LOG_TOTAL", "_LOG_EXOS_COMMAND", "_LOG_EXOS_CONTINUATIONS",
    "_LOG_EXOS_CONTINUATION_VALUE", "_LOG_EXOS_CREDENTIAL", "_LOG_EXOS_PRIVACY_ALGORITHM", "_LOG_EXOS_SNMP_USER",
    "_LOG_EXOS_SNMP_USER_START", "redact_exos_log_commands")


@pytest.mark.parametrize("name", _MOVED_EXOS_LOG_NAMES)
def test_the_moved_exos_log_names_are_read_from_the_plugin_layer_only(name):
    layer = plugin_host.xt_layer("disclosure.sanitize_exos")
    assert hasattr(layer, name)
    assert not hasattr(sanitize, name)
    with pytest.raises(ImportError):
        exec(f"from netops_helper.sanitize import {name}", {})


def test_linux_journal_preserves_unrecognized_diagnostics(monkeypatch):
    # There is no captured journalctl response in the Linux fixtures.
    source = f"Dec 05 10:00:00 host service[42]: {DIAGNOSTIC}\n    retry after LLDP convergence\n"
    source += (
        "Dec 05 10:00:01 host sshd[43]: Failed password for operator from 192.0.2.9 port 41234 ssh2\n"
        "Dec 05 10:00:02 host sshd[43]: Failed password for invalid user synthetic-typo from 192.0.2.9 port 41234 ssh2\n"
    )
    options = {"parameters": {"service": "ssh.service"}, "inventory": {"services": ("ssh.service",)}}
    command = "journalctl --no-pager -u ssh.service --since -1h"
    # 1.0.19: sshd says synthetic-typo does not exist (pseudonym); operator exists and stays.
    assert _read(monkeypatch, "linux", "service_logs_recent", command, source, **options) == source.replace(
        "invalid user synthetic-typo", "invalid user " + _user_key().user("synthetic-typo"))
    assert _read(monkeypatch, "linux", "service_logs_recent", command, source, secrets=("synthetic-typo",),
                 **options) == source.replace("synthetic-typo", "<REDACTED>")


def _check_snapshot(monkeypatch, platform, query, command, source, expected, **options):
    # Force a cache and a continuation with the credential syntax on both pages.
    source = source * 20
    expected = expected * 20
    assert _read(monkeypatch, platform, query, command, source, expected_snapshot=expected, **options) == expected


@pytest.mark.parametrize("platform", ["cisco_ios", "cisco_xe"])
@pytest.mark.parametrize("command", [
    "snmp-server host 192.0.2.9 {value}",
    "snmp-server host 192.0.2.9 informs version 2c {value} udp-port 162",
    "snmp-server host 192.0.2.9 traps version 1 {value}",
    "radius-server host 192.0.2.9 key {value}",
    "radius-server host 192.0.2.9 auth-port 1812 acct-port 1813 key 7 {value}",
    "radius-server host 192.0.2.9 acct-port 1813 key 0 {value}",
    "radius-server key {value}",
    "tacacs-server key {value}",
    "tacacs-server host 192.0.2.9 key {value}",
    "tacacs-server host 192.0.2.9 port 49 key {value}",
    "neighbor 192.0.2.9 password {value}",
    "neighbor 192.0.2.9 password 7 {value}",
    "neighbor 192.0.2.9 password 0 {value}",
    "ip ospf authentication-key {value}",
    "ip ospf authentication-key 7 {value}",
    "ip ospf authentication-key 0 {value}",
    "ip ospf message-digest-key 11 md5 {value}",
    "ip ospf message-digest-key 11 md5 7 {value}",
    "ip ospf message-digest-key 11 md5 0 {value}",
    "crypto isakmp key {value} address 192.0.2.9",
    "crypto isakmp key 6 {value} address 192.0.2.9",
    "key 0 {value}",
    "key-string {value}",
    "radius-server host 192.0.2.9 alias 192.0.2.10 non-standard key {value}",
    "radius-server host 192.0.2.9 key-wrap encryption-key {value} message-auth-code-key {value} format ascii",
    "tacacs-server host 192.0.2.9 nat key 7 {value}",
    "area 1 virtual-link 192.0.2.1 authentication-key {value}",
    "area 1 virtual-link 192.0.2.1 authentication-key 7 {value}",
    "area 1 virtual-link 192.0.2.1 message-digest-key 11 md5 {value}",
    "area 1 virtual-link 192.0.2.1 message-digest-key 11 md5 0 {value}",
])
def test_ios_audited_credentials_are_masked_in_mcp_cache_and_hash(monkeypatch, platform, command):
    # Cisco IOS SNMP Support and OSPF command references. The PARSER envelope
    # follows the recorded IOS audit examples in cisco_ios/router-health.
    row = "*Nov 19 22:00:01.500: %PARSER-5-CFGLOG_LOGGEDCMD: User:reader logged command: " + command + "\n"
    _check_snapshot(monkeypatch, platform, "log_messages", "show logging",
                    row.format(value="synthetic-value"), row.format(value="<REDACTED>"))


@pytest.mark.parametrize("command,value", [
    ("username reader privilege 15 password {value}", "several words; inside"),
    ("username reader secret 0 {value}", "ab;cd"),
    ('username reader secret 9 "{value}"', "hash,with;punctuation"),
    ("radius-server host 192.0.2.9 ignore-acct-port test username reader timeout 5 auth-port 1812 "
     "ignore-auth-port retransmit 3 acct-port 1813 key 7 {value}", "several words; inside"),
    ("radius-server host 192.0.2.9 timeout 5 acct-port 1813 ignore-auth-port auth-port 1812 "
     "test username reader ignore-acct-port retransmit 3 key {value}", "several words; inside"),
    ("tacacs-server host 192.0.2.9 timeout 5 single-connection port 49 key {value}", "several words; inside"),
    ('tacacs-server host 192.0.2.9 port 49 single-connection timeout 5 key 0 "{value}"', "quoted words"),
    ("neighbor 192.0.2.9 password {value}", "several words; inside"),
    ("neighbor 192.0.2.9 password 7 {value}", "several words; inside"),
    ('neighbor 192.0.2.9 password 0 "{value}"', "quoted words"),
    # Cisco IOS radius-server host syntax: key is the last argument after any options.
    ("radius-server host 192.0.2.9 alias 192.0.2.10 auth-port 1812 acct-port 1813 timeout 5 retransmit 3 "
     "test username reader idle-time 5 ignore-auth-port ignore-acct-port backoff exponential max-delay 60 "
     "backoff-retry 3 non-standard key 7 {value}", "several words; inside"),
    ("radius-server host 192.0.2.9 key-wrap encryption-key {value} message-auth-code-key {value} format hex "
     "key 0 {value}", "ab;cd&ef"),
    ("radius-server host 192.0.2.9 key-wrap encryption-key 7 {value} message-auth-code-key 7 {value} "
     "format ascii", "ab;cd"),
    ("tacacs-server host 192.0.2.9 port 49 nat single-connection timeout 5 key {value}", "several words; inside"),
    ("area 0.0.0.1 virtual-link 192.0.2.1 authentication message-digest hello-interval 5 dead-interval 20 "
     "message-digest-key 11 md5 7 {value}", "ab;cd"),
    ("area 1 virtual-link 192.0.2.1 retransmit-interval 5 transmit-delay 1 authentication-key 0 {value}",
     "ab;cd"),
])
def test_ios_audited_trailing_credential_can_span_multiple_tokens(monkeypatch, command, value):
    row = "*Nov 19 22:00:01.500: %PARSER-5-CFGLOG_LOGGEDCMD: User:reader logged command: " + command + "  \n"
    _check_snapshot(monkeypatch, "cisco_ios", "log_messages", "show logging",
                    row.format(value=value), row.format(value="<REDACTED>"))


@pytest.mark.parametrize("platform", ["cisco_ios", "cisco_xe"])
def test_ios_warnings_use_log_redaction_and_keep_continuations(monkeypatch, platform):
    warning = "*Nov 19 22:00:01.500: %SEC_LOGIN-4-LOGIN_FAILED: Login failed [user:reader] [Source:192.0.2.9]\n"
    continuation = "    password=synthetic-value, port 22, VLAN 42\n"
    unrelated = ("19: *Nov 19 22:00:02.500 UTC: Diagnostic without facility\n"
                 "    separate event detail\n")
    informational = "*Nov 19 22:00:02.500: %SYS-5-CONFIG_I: Configured by reader\n    other event\n"
    source = (warning + continuation.replace("VLAN", "--More--VLAN") + "  --More--\n" + unrelated + informational) * 20
    expected = (warning + continuation.replace("synthetic-value", "<REDACTED>")) * 20
    assert _read(monkeypatch, platform, "log_warnings", "show logging", source, expected_snapshot=expected) == expected


@pytest.mark.parametrize("platform", ["cisco_ios", "cisco_xe"])
def test_ios_warnings_with_year_timestamp_keep_time_led_continuations(monkeypatch, platform):
    # service timestamps log datetime msec year show-timezone prints the year after the day.
    warning = ("*Nov 19 2026 22:00:01.500 UTC: %SEC_LOGIN-4-LOGIN_FAILED: Login failed [user:reader] "
               "[Source:192.0.2.9]\n")
    continuation = "2d ago the same source failed, port 22\n22:00:00 first attempt, VLAN 42\n"
    unrelated = ("19: *Nov 19 2026 22:00:02.500 UTC: Diagnostic without facility\n"
                 "    separate event detail\n"
                 "*Nov 19 2026 22:00:03.500 UTC: Diagnostic without sequence number\n"
                 "2d separate event detail\n")
    source = (warning + continuation + unrelated) * 20
    expected = (warning + continuation) * 20
    assert _read(monkeypatch, platform, "log_warnings", "show logging", source, expected_snapshot=expected) == expected


def test_ios_warning_pager_is_removed_without_marking_capture_complete(monkeypatch):
    warning = "*Nov 19 22:00:01.500: %SEC_LOGIN-4-LOGIN_FAILED: Login failed [user:reader] [Source:192.0.2.9]\n"
    expected = warning * 20
    assert _read(monkeypatch, "cisco_ios", "log_warnings", "show logging", expected + "--More--",
                 expected_snapshot=expected, complete=False, status="truncated") == expected


@pytest.mark.parametrize("command", [
    'set snmp community "{value}" authorization read-only',
    'set system radius-server 192.0.2.9 secret "{value}"',
    'set security ike policy policy1 pre-shared-key ascii-text "{value}"',
    "set security ike policy policy1 pre-shared-key hexadecimal {value}",
    'set protocols bgp group peers neighbor 192.0.2.9 authentication-key "{value}"',
    'set protocols isis level 2 authentication-key "{value}"',
    'set protocols isis interface ge-0/0/1 level 2 hello-authentication-key "{value}"',
    "set protocols isis interface ge-0/0/1 level 1 hello-authentication-key {value}",
    'set protocols rip group peers neighbor ge-0/0/1.0 authentication-key "{value}"',
    'set interfaces ge-0/0/1 unit 0 family inet address 192.0.2.9/24 vrrp-group 11 authentication-key "{value}"',
    'set snmp v3 usm local-engine user reader privacy-aes128 privacy-password "{value}"',
    'set protocols ospf area 0 interface ge-0/0/1 authentication simple-password "{value}"',
    'set protocols ospf area 0 interface ge-0/0/1 authentication md5 11 key "{value}"',
])
def test_junos_interactive_command_credentials(monkeypatch, command):
    # The envelope is from vjunosswitch_26.2R1.7/log_interactive_commands.admin.txt.
    row = "Nov  9 01:19:30  host05   mgd[33786]: UI_CMDLINE_READ_LINE: User 'user01', command '" + command + "'\n"
    _check_snapshot(monkeypatch, "juniper_junos_els", "log_interactive_commands",
                    "show log interactive-commands | last 200 | no-more",
                    row.format(value="aabbccdd1122334455"), row.format(value="<REDACTED>"))


@pytest.mark.parametrize("command", [
    'configure radius primary server 192.0.2.9 client-vlan vlan42 vr VR-Default shared-secret "{value}"',
    'configure tacacs primary server 192.0.2.9 client-vlan vlan42 vr VR-Default shared-secret encrypted "{value}"',
    'configure snmpv3 add user reader authentication md5 "{value}" privacy des "{value}"',
    'configure snmpv3 add user reader authentication sha hex {value} privacy aes "{value}"',
    'configure snmpv3 add user reader authentication sha "{value}" privacy aes 128 hex {value}',
    'configure snmpv3 add user reader authentication sha "{value}" privacy aes 192 localized-key {value}',
    'configure snmpv3 add user reader authentication sha "{value}" privacy aes 256 "{value}"',
    'configure snmpv3 add user reader authentication sha "{value}" privacy aes-128 "{value}"',
    'configure snmp add community readonly encrypted "{value}"',
    'configure snmp add community readwrite hex {value}',
    'configure snmp add trapreceiver 192.0.2.9 community "{value}"',
    'configure snmp add trapreceiver 192.0.2.9 community hex {value} port 162',
    'configure snmp add trapreceiver 192.0.2.9 port 162 community hex {value}',
    'configure snmpv3 add community "index42" name "{value}" user reader',
    'configure snmpv3 add community "index42" encrypted name "{value}" user reader',
])
def test_exos_audited_credentials(monkeypatch, command):
    # Command arguments follow the ExtremeXOS command reference, with an audit
    # prefix modelled on the EXOS switch-health log-audit capture.
    row = "11/20/2026 08:04:00.01 <Warn:CLI.Audit> CLI command: " + command + "\n"
    _check_snapshot(monkeypatch, "exos", "log_warnings", "show log messages memory-buffer severity warning",
                    row.format(value="synthetic-value"), row.format(value="<REDACTED>"))


@pytest.mark.parametrize("algorithm", ["aes 128", "aes 192", "aes 256", "aes-128"])
def test_exos_audited_snmpv3_privacy_on_continuation(monkeypatch, algorithm):
    row = ("11/20/2026 08:04:00.01 <Warn:CLI.Audit> CLI command: configure snmpv3 add user reader\n"
           f"    authentication sha hex {{value}}\n    privacy {algorithm} hex {{value}}\n    volatile\n")
    _check_snapshot(monkeypatch, "exos", "log_warnings", "show log messages memory-buffer severity warning",
                    row.format(value="synthetic-value"), row.format(value="<REDACTED>"))


def test_exos_password_policy_and_snmpv3_index_with_no_community_name_are_preserved(monkeypatch):
    prefix = "11/20/2026 08:04:00.01 <Warn:CLI.Audit> CLI command: "
    source = prefix + 'configure snmpv3 add community "index42" user reader\n'
    source += prefix + "configure account reader password-policy\n"
    _check_snapshot(monkeypatch, "exos", "log_messages", "show log messages memory-buffer", source, source)


@pytest.mark.parametrize("label", ["bad community name ", "invalid community string: ", "community string ",
                                   "unknown SNMP community name="])
def test_exos_authfail_bare_community_value(monkeypatch, label):
    row = ("11/20/2026 08:04:00.01 <Warn:SNMP.Master.AuthFail> Request from 192.0.2.9 failed: "
           + label + "{value}, port 11 VLAN 42\n")
    _check_snapshot(monkeypatch, "exos", "log_messages", "show log messages memory-buffer",
                    row.format(value="synthetic-community"), row.format(value="<REDACTED>"))


@pytest.mark.parametrize("address", ["192.0.2.9", "2001:db8::9"])
def test_exos_authfail_masks_community_with_punctuation(monkeypatch, address):
    row = ("11/20/2026 08:04:00.01 <Warn:SNMP.Master.AuthFail> Request failed: bad community name "
           f"({{value}}, {address}) via VLAN 42 on Port 11\n")
    _check_snapshot(monkeypatch, "exos", "log_messages", "show log messages memory-buffer",
                    row.format(value="synthetic,with;(punctuation)"), row.format(value="<REDACTED>"))


@pytest.mark.parametrize("query,command,prefix", [
    ("service_logs_recent", "journalctl --no-pager -u logs.service --since -1h",
     "Dec  5 10:00:01 host sudo[1099]: reader : TTY=pts/0 ; PWD=/home/reader ; USER=root ; COMMAND="),
    ("service_status", "systemctl --no-pager --full status logs.service", "             └─1465 "),
])
@pytest.mark.parametrize("argv", [
    '/usr/bin/mysql --password={value} --host=192.0.2.9',
    '/usr/bin/mysql --password="{value}" --host=192.0.2.9',
    '/usr/bin/tool --password "{value}" --host=192.0.2.9',
    '/usr/bin/env PGPASSWORD={value} /usr/bin/psql -h 192.0.2.9',
    '/usr/bin/env MYSQL_PWD="{value}" /usr/bin/mysql inventory',
    "/usr/bin/mysql --user=reader -p'{value}' --host=192.0.2.9",
    "/usr/bin/mysql --user=reader -p{value} --host=192.0.2.9",
    "/usr/bin/mysqldump -p{value} inventory",
    "/usr/bin/mysqladmin -p'{value}' status",
    '/usr/bin/curl -u reader:{value} https://192.0.2.9/health',
    '/usr/bin/curl -u "reader:{value}" https://192.0.2.9/health',
    '/usr/bin/curl --user reader:{value} https://192.0.2.9/health',
    '/usr/bin/curl --user="reader:{value}" https://192.0.2.9/health',
    '/usr/bin/sshpass -p "{value}" ssh reader@192.0.2.9',
])
def test_linux_process_credentials(monkeypatch, query, command, prefix, argv):
    row = prefix + argv + "\n"
    _check_snapshot(monkeypatch, "linux", query, command, row.format(value="synthetic-value"),
                    row.format(value="<REDACTED>"), parameters={"service": "logs.service"},
                    inventory={"services": ("logs.service",)})


_LINUX_ARGV_PREFIXES = pytest.mark.parametrize("query,command,prefix", [
    ("service_logs_recent", "journalctl --no-pager -u logs.service --since -1h",
     "Dec  5 10:00:01 host sudo[1099]: reader : TTY=pts/0 ; PWD=/home/reader ; USER=root ; COMMAND="),
    ("service_status", "systemctl --no-pager --full status logs.service", "             └─1465 "),
])


@_LINUX_ARGV_PREFIXES
@pytest.mark.parametrize("argv,value", [
    # sudo writes argv joined by blanks without shell quotes: ;&|<> belong to the value.
    ("/usr/bin/mysql --user=reader -p{value} inventory", "ab;cd"),
    ("/usr/bin/mysql --password={value} inventory", "a|b<c>"),
    ("/usr/bin/tool --password={value} --host=192.0.2.9", "ab&cd"),
    ("/usr/bin/tool --password {value} --host=192.0.2.9", "ab;cd"),
    ("/usr/bin/env PGPASSWORD={value} /usr/bin/psql -h 192.0.2.9", "a|b"),
    ("/usr/bin/env MYSQL_PWD={value} /usr/bin/mariadb inventory", "a;b"),
    ("/usr/bin/curl -u reader:{value} https://192.0.2.9/health", "ab;cd"),
    ("/usr/bin/curl -ureader:{value} https://192.0.2.9/health", "ab|cd"),
    ("/usr/bin/curl -U proxy-reader:{value} -x http://192.0.2.10:3128 https://192.0.2.9/health", "a&b"),
    ("/usr/bin/curl --proxy-user proxy-reader:{value} https://192.0.2.9/health", "a|b"),
    ("/usr/bin/curl --proxy-user=proxy-reader:{value} https://192.0.2.9/health", "a>b"),
    ("/usr/bin/sshpass -p {value} ssh reader@192.0.2.9", "a<b"),
    ("/usr/bin/sshpass -p{value} ssh reader@192.0.2.9", "a>b;c"),
    ("/usr/bin/sshpass -e -p{value} /usr/bin/ssh -p 22 reader@192.0.2.9", "ab"),
    # Debian 13 and Proxmox VE install the MariaDB client names.
    ("/usr/bin/mariadb -p{value} inventory", "ab;cd&ef"),
    ("/usr/bin/mariadb-dump -p{value} inventory", "synthetic-value"),
    ("/usr/bin/mariadb-admin -p{value} status", "a|b"),
    ("/usr/bin/env -u HOME LANG=C /usr/bin/mariadb-dump --user=reader -p{value} inventory", "ab;cd"),
    ("/usr/bin/sshpass -f /run/reader.pw /usr/bin/mysql -p{value} inventory", "ab;cd"),
    # A client name that is only an argument of another tool keeps the generic rule.
    ("/usr/local/bin/backup --engine mysql --password {value}", "S3cret;x"),
    ("/usr/local/bin/tool --config /etc/mysql --password {value}", "S3cret|x"),
    ("/usr/local/bin/backup --engine mariadb --password {value} --verbose", "ab<cd"),
])
def test_linux_argv_credentials_extend_to_the_next_blank(monkeypatch, query, command, prefix, argv, value):
    row = prefix + argv + "\n"
    _check_snapshot(monkeypatch, "linux", query, command, row.format(value=value),
                    row.format(value="<REDACTED>"), parameters={"service": "logs.service"},
                    inventory={"services": ("logs.service",)})


@_LINUX_ARGV_PREFIXES
@pytest.mark.parametrize("argv", [
    "/usr/bin/mariadb --password inventory",
    "/usr/bin/mariadb-dump --password inventory",
    "/usr/bin/env LANG=C mysql --password inventory",
    "/usr/bin/sshpass -f /run/reader.pw ssh -p 22 reader@192.0.2.9",
    "/usr/bin/sshpass -f /run/reader.pw /usr/bin/mysql -p inventory",
    "/usr/bin/curl -u reader https://192.0.2.9/health",
    "/usr/bin/ssh -p 22 reader@192.0.2.9",
])
def test_linux_argv_without_inline_credentials_is_preserved(monkeypatch, query, command, prefix, argv):
    row = prefix + argv + "\n"
    _check_snapshot(monkeypatch, "linux", query, command, row, row, parameters={"service": "logs.service"},
                    inventory={"services": ("logs.service",)})


def test_linux_mysql_prompt_preserves_database_and_masks_credentials_on_proxmox(monkeypatch):
    proxmox = json.loads((REAL / "scenarios/linux_proxmox_batch_b.json").read_text())
    row = ("Dec  5 10:00:01 host sudo[1099]: reader : COMMAND=/usr/bin/mysql --password inventory; "
           "/usr/bin/mysql -p inventory; /usr/bin/mysql --password \"inventory two\"; "
           "MYSQL_PWD={value} mysql --password inventory\n")
    _check_snapshot(monkeypatch, "linux", "service_logs_recent", "journalctl --no-pager -u logs.service --since -1h",
                    row.format(value="synthetic-value"), row.format(value="<REDACTED>"),
                    parameters={"service": "logs.service"}, inventory={"services": ("logs.service",)},
                    linux_version=proxmox["environment"]["version"]["stdout"])


@pytest.mark.parametrize("field", ["password", "passwd", "psksecret", "key", "ppk-secret", "secret",
                                   "auth-pwd", "priv-pwd", "passphrase"])
@pytest.mark.parametrize("encoding", ["", '"ENC" '])
def test_fortios_quoted_config_error_credential(monkeypatch, field, encoding):
    # Quoted form produced by diagnose debug config-error-log read.
    row = f'>>> "set" "{field}" {encoding}"{{value}}" @ vpn.ipsec.phase1-interface:9 (VLAN 42)\n'
    _check_snapshot(monkeypatch, "fortinet", "config_error_log", "diagnose debug config-error-log read",
                    row.format(value="synthetic-value"), row.format(value="<REDACTED>"))


@pytest.mark.parametrize("indent", ["", "    ", "\t"])
def test_linux_journal_masks_the_entire_private_pem_block(monkeypatch, indent):
    prefix = "Dec  5 10:00:01 host service[42]: "
    block = (f"{_PEM_BEGIN} OPENSSH PRIVATE KEY-----\n"
             f"{indent}opaque-test-material\n{indent}additional-material\n{indent}-----END OPENSSH PRIVATE KEY-----")
    tail = "\nDec  5 10:00:02 host service[42]: writing to 192.0.2.9 port 22\n"
    _check_snapshot(monkeypatch, "linux", "service_logs_recent", "journalctl --no-pager -u logs.service --since -1h",
                    prefix + block + tail, prefix + "<REDACTED>" + tail, parameters={"service": "logs.service"},
                    inventory={"services": ("logs.service",)})
