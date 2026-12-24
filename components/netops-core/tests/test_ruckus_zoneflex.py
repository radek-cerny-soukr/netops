from __future__ import annotations

import json
import sys
import tempfile
from dataclasses import replace
from pathlib import Path

import pytest

from netops_core import hostkey, inventory, platforms, session, ssh, vault
from netops_core.plugins.ru.identity import ruckus_zoneflex, ruckus_zoneflex_ssh as transport
from test_fortinet_session import PIN, PUBLIC_KEY

CAPTURE = json.loads((Path(__file__).parent / "fixtures" / "ruckus-zoneflex" / "pty.json").read_text())
COMMANDS = CAPTURE["commands"]
ACCOUNT = "super"
CANARY = "fixture-only-cli-password"
CLI_ERRORS = {"get ?", "get help", "get sysinfo", "get ethinfo", "get vlan", "get mgmt", "get station all"}

FAKE_CLIENT = r"""
import os
import signal
import sys
import tty
from pathlib import Path

options = [sys.argv[i + 1] for i, value in enumerate(sys.argv[:-1]) if value == "-o"]
assert "-tt" in sys.argv and sys.argv[-1] == f"{ACCOUNT}@192.0.2.10"
assert {"StrictHostKeyChecking=yes", "GlobalKnownHostsFile=/dev/null", "UpdateHostKeys=no",
        "HostKeyAlgorithms=+ssh-rsa", "ControlMaster=no"} <= set(options)
for name, expected in {"PreferredAuthentications": "none", "PasswordAuthentication": "no",
                       "KbdInteractiveAuthentication": "no", "PubkeyAuthentication": "no"}.items():
    assert next(value for value in options if value.startswith(name + "=")) == name + "=" + expected
known_hosts = Path(next(value.split("=", 1)[1] for value in options if value.startswith("UserKnownHostsFile=")))
assert known_hosts.read_text() == KEY_LINE and known_hosts.stat().st_mode & 0o777 == 0o600
assert not (known_hosts.parent / "secret").exists() and "SSH_ASKPASS" not in os.environ
assert all(CANARY not in value for value in [*sys.argv, *os.environ.values()])
tty.setraw(0)

def output(text):
    os.write(1, text.replace("\n", LINE_ENDING).encode())

if DIAGNOSTIC is not None:
    if DIAGNOSTIC:
        Path(sys.argv[sys.argv.index("-E") + 1]).write_text(DIAGNOSTIC + "\n")
    sys.exit(255)

def interrupt_after(received):
    if received == INTERRUPT_AFTER:
        os.kill(os.getppid(), signal.SIGINT)
        assert not sys.stdin.buffer.readline()
        sys.exit(0)

output(FRAMES["login"])
assert sys.stdin.buffer.readline() == ACCOUNT.encode() + b"\n"
interrupt_after(ACCOUNT)
output(FRAMES["password"])
assert sys.stdin.buffer.readline() == CANARY.encode() + b"\n"
if REFUSE:
    output(FRAMES["login"])
    assert not sys.stdin.buffer.readline()
    sys.exit(0)
output(FRAMES["banner"])
for command, reply in STEPS:
    assert sys.stdin.buffer.readline() == command.encode() + b"\n"
    interrupt_after(command)
    if reply is not None:
        output(reply)
if LOGOUT:
    assert sys.stdin.buffer.readline() == b"exit\n"
    output(FRAMES["logout"])
    Path(EVENTS).write_text("exit")
    if STAY_OPEN:
        assert not sys.stdin.buffer.readline()
else:
    assert not sys.stdin.buffer.readline()
"""


@pytest.fixture
def fake_ap(monkeypatch, tmp_path):
    monkeypatch.setenv("PATH", str(tmp_path))
    monkeypatch.setattr(tempfile, "tempdir", str(tmp_path))
    events = tmp_path / "events"

    def install(steps, *, account=ACCOUNT, refuse=False, logout=True, banner=CAPTURE["banner"],
                line_ending="\r\n", stay_open=False, diagnostic=None, interrupt_after=None, quit_frame=None):
        inventory_path = tmp_path / "inventory.json"
        inventory_path.write_text(json.dumps({"version": 2, "devices": [{
            "name": "ap", "platform": "ruckus_zoneflex", "address": "192.0.2.10", "port": 2222,
            "role": "internal", "credential": "cli", "legacy_ssh": None,
            "host_key_fingerprint": PIN, "host_key": PUBLIC_KEY, "auditor": None, "helper": {},
        }]}))
        vault_path = tmp_path / "vault.json"
        vault_path.write_text(json.dumps({"version": 2, "credentials": {
            "cli": {"kind": "password", "login": account, "value": CANARY},
        }}))
        vault_path.chmod(0o600)
        frames = {**CAPTURE, "password": CAPTURE["password"].replace(ACCOUNT, account), "banner": banner}
        if quit_frame is not None:
            frames["logout"] = quit_frame
        values = {"ACCOUNT": account, "CANARY": CANARY, "KEY_LINE": f"[192.0.2.10]:2222 {PUBLIC_KEY}\n",
                  "FRAMES": frames, "STEPS": steps, "REFUSE": refuse, "LOGOUT": logout, "EVENTS": str(events),
                  "LINE_ENDING": line_ending, "STAY_OPEN": stay_open, "DIAGNOSTIC": diagnostic,
                  "INTERRUPT_AFTER": interrupt_after}
        client = tmp_path / "ssh"
        client.write_text(f"#!{sys.executable}\n" + "".join(f"{key} = {value!r}\n" for key, value in values.items())
                          + FAKE_CLIENT)
        client.chmod(0o700)
        devices = inventory.load(inventory_path)
        (device,) = inventory.for_consumer(devices, "helper")
        return device, vault.load(vault_path).credential(device.credential), events

    return install


@pytest.mark.parametrize("line_ending", ["\r\n", "\n"], ids=["crlf", "lf"])
def test_replay_every_observed_read_and_the_logout_through_core_pty(fake_ap, line_ending, monkeypatch):
    # The fake AP answers each of the ~60 commands in one write; the 0.12 s settle time after each reply only slows
    # the replay down, so it is shortened here (every command, line ending and assertion stays).
    monkeypatch.setattr(transport, "_QUIET", 0.02)
    commands = list(COMMANDS)
    assert commands[0] == ruckus_zoneflex.VERSION
    assert commands[43] == "get mgmt"  # End of the original Core capture.
    assert commands[-1] == "get station wlan103 list all"
    device, credential, events = fake_ap(list(COMMANDS.items()), line_ending=line_ending)
    with transport.open_session(device, credential) as cli:
        for command in ("set ssid wlan0 example", "reboot", "exit", "get version; exit", "get version\nexit"):
            with pytest.raises(session.SessionError) as caught:
                cli.run(command)
            assert caught.value.code == "invalid_command"
        for command in COMMANDS:
            result = cli.run(command)
            if command in CLI_ERRORS:
                assert (result.rc, result.complete, result.refusal) == (1, False, "device_cli_error"), command
                assert result.stdout
            elif command == "get ipaddr mgmt":
                assert (result.rc, result.complete, result.refusal) == (1, False, "not_applicable")
                assert result.stdout == b"Network mgmt: n/a\n"
            else:
                assert (result.rc, result.complete, result.refusal) == (0, True, None), command
            assert b"\x1b" not in result.stdout and b"rkscli:" not in result.stdout
            assert not result.stdout.startswith(command.encode() + b"\n")
            assert not result.stdout.endswith(b"\nOK\n")
            if command.startswith("get station wlan"):
                assert result.stdout == b""
    assert events.read_text() == "exit"


@pytest.mark.parametrize(("account", "write_capable"), [("super", True), ("operator", None)])
def test_doctor_replays_inventory_vault_identity_and_read_probe(fake_ap, account, write_capable):
    device, credential, events = fake_ap(
        [(command, COMMANDS[command]) for command in (ruckus_zoneflex.VERSION, ruckus_zoneflex.READ_PROBE)],
        account=account,
    )
    report = transport.doctor(device, credential)
    assert report.reachable and report.authenticated and report.read_capable
    assert report.write_capable is write_capable and report.failure is None
    assert report.identity == ruckus_zoneflex.Identity("7055", "104.0.0.0.1347", "000000000001")
    assert report.firmware_support["status"] == "tested"
    assert events.read_text() == "exit"


def test_doctor_records_cli_credential_refusal_without_repeating_the_attempt(fake_ap):
    device, credential, events = fake_ap([], refuse=True)
    report = transport.doctor(device, credential)
    assert report.reachable and not report.authenticated and not report.read_capable
    assert report.failure == "credential_refused" and report.write_capable is None
    assert not events.exists()


@pytest.mark.parametrize(("diagnostic", "reachable", "code"), [
    ("super@192.0.2.10: Permission denied (password).", True, "credential_refused"),
    ("Connection closed by 192.0.2.10 port 2222", True, "disconnected"),
    ("ssh: connect to host 192.0.2.10 port 2222: Connection refused", True, "disconnected"),
    ("Host key verification failed.", True, "host_key_mismatch"),
    ("Unable to negotiate with 192.0.2.10: no matching host key type found.", True, "ssh_negotiation"),
    ("ssh: connect to host 192.0.2.10 port 2222: No route to host", False, "disconnected"),
    ("ssh: connect to host 192.0.2.10 port 2222: Connection timed out", None, "disconnected"),
    ("", None, "disconnected"),
])
def test_doctor_records_reachability_from_ssh_diagnostics_before_cli_login(fake_ap, diagnostic, reachable, code):
    device, credential, events = fake_ap([], diagnostic=diagnostic)
    report = transport.doctor(device, credential)
    assert report == transport.Doctor(reachable, False, failure=code)
    assert not events.exists()


def test_doctor_reads_an_untested_firmware(fake_ap):
    version = COMMANDS["get version"].replace("104.0.0.0.1347", "104.0.0.0.1348")
    device, credential, _ = fake_ap([("get version", version), ("get wlanlist", COMMANDS["get wlanlist"])])
    report = transport.doctor(device, credential)
    assert report.read_capable and report.firmware_support["status"] == "untested"


def test_doctor_reports_logout_timeout_after_the_quit_status(fake_ap):
    device, credential, events = fake_ap(
        [(command, COMMANDS[command]) for command in (ruckus_zoneflex.VERSION, ruckus_zoneflex.READ_PROBE)],
        stay_open=True,
    )
    report = transport.doctor(device, credential, idle_timeout_seconds=0.7)
    assert events.read_text() == "exit"
    assert report.reachable and report.authenticated and report.read_capable
    assert report.identity.model == "7055"
    assert report.failure == "logout_failed"


def test_doctor_reports_terminal_start_failure(fake_ap, monkeypatch):
    device, credential, events = fake_ap([])
    monkeypatch.setattr(ssh, "SSH_BINARY", "missing-ssh-client")
    report = transport.doctor(device, credential)
    assert report == transport.Doctor(None, False, failure="terminal_start_failed")
    assert not events.exists()


def test_doctor_reports_an_invalid_connection_timeout(fake_ap):
    device, credential, events = fake_ap([])
    assert transport.doctor(device, credential, connect_timeout_seconds=0) == transport.Doctor(
        None, False, failure="terminal_start_failed",
    )
    assert not events.exists()


def test_open_session_refuses_an_unknown_platform_before_spawning(fake_ap):
    device, credential, _ = fake_ap([])

    def unexpected_spawn(*args):
        pytest.fail("the SSH client must not start")

    with pytest.raises(session.SessionError) as caught:
        transport.open_session(replace(device, platform="unknown-platform"), credential, spawn=unexpected_spawn)
    assert caught.value.code == "invalid_platform"


def test_doctor_keeps_identity_when_the_read_probe_stops_responding(fake_ap):
    device, credential, events = fake_ap([
        (ruckus_zoneflex.VERSION, COMMANDS[ruckus_zoneflex.VERSION]),
        (ruckus_zoneflex.READ_PROBE, None),
    ], logout=False)
    report = transport.doctor(device, credential, idle_timeout_seconds=0.7)
    assert report.reachable and report.authenticated and not report.read_capable
    assert report.failure == "idle_timeout"
    assert report.identity.model == "7055"
    assert report.firmware_support["status"] == "tested"
    assert not events.exists()


def test_close_releases_the_pty_when_the_ap_omits_the_quit_status(fake_ap, tmp_path):
    device, credential, events = fake_ap([], quit_frame="")
    connection = transport.open_session(device, credential)
    connection.close()

    assert events.read_text() == "exit"
    assert not list(tmp_path.glob(ssh.WORKSPACE_PREFIX + "*"))
    with pytest.raises(session.SessionError) as caught:
        connection.run(ruckus_zoneflex.VERSION)
    assert caught.value.code == "disconnected"


@pytest.mark.parametrize("command", [None, "get version", "set device-name test-ap"], ids=["login", "read", "write"])
def test_sigint_during_a_pty_exchange_releases_the_session(fake_ap, tmp_path, command):
    steps = [(command, None)] if command else []
    device, credential, events = fake_ap(steps, logout=False, interrupt_after=command or ACCOUNT)

    if command is None:
        with pytest.raises(KeyboardInterrupt):
            transport.open_session(device, credential)
    else:
        cli = transport.open_session(device, credential)
        try:
            with pytest.raises(KeyboardInterrupt):
                if command.startswith("get "):
                    cli.run(command)
                else:
                    cli.write(command, allowed=lambda candidate: candidate == command)
            with pytest.raises(session.SessionError) as caught:
                cli.run(ruckus_zoneflex.VERSION)
            assert caught.value.code == "disconnected"
        finally:
            cli.close()

    assert not events.exists()
    assert not list(tmp_path.glob(ssh.WORKSPACE_PREFIX + "*"))


def test_shell_login_options_take_precedence_in_the_ssh_client(fake_ap, monkeypatch):
    monkeypatch.setattr(ssh, "OPTIONS", ssh.OPTIONS + (
        "PreferredAuthentications=password", "PasswordAuthentication=yes",
        "KbdInteractiveAuthentication=yes", "PubkeyAuthentication=yes",
    ))
    command = "get version"
    device, credential, events = fake_ap([(command, COMMANDS[command])])
    with transport.open_session(device, credential) as cli:
        assert cli.run(command).rc == 0
    assert events.read_text() == "exit"


@pytest.mark.parametrize(("timeout_seconds", "idle_timeout_seconds", "reason"), [
    (0.65, 2, "timeout"), (2, 0.65, "idle_timeout"),
])
def test_silent_ap_stops_at_the_command_deadline_or_idle_limit(fake_ap, timeout_seconds, idle_timeout_seconds, reason):
    device, credential, events = fake_ap([("get eth", None)], logout=False)
    with transport.open_session(device, credential, timeout_seconds=timeout_seconds) as cli:
        # The measured idle limit applies to the command only: the login keeps the default idle limit, so a fake AP
        # that answers the login slowly on a loaded runner does not end the test before the command.
        cli._idle = idle_timeout_seconds
        with pytest.raises(session.SessionError) as caught:
            cli.run("get eth")
        assert caught.value.code == reason
        assert caught.value.transcript_bytes == 0
    assert not events.exists()


def test_open_session_passes_the_public_idle_limit_to_the_session(fake_ap):
    # The idle case above sets the measured limit after the login; this checks that the public parameter reaches the
    # session that reads the command replies.
    command = "get version"
    device, credential, events = fake_ap([(command, COMMANDS[command])])
    with transport.open_session(device, credential, timeout_seconds=5, idle_timeout_seconds=7.5) as cli:
        assert cli._idle == 7.5
        assert cli.run(command).rc == 0
    assert events.read_text() == "exit"


def test_write_without_a_reply_closes_the_pty(fake_ap):
    command = "set device-name test-ap"
    device, credential, events = fake_ap([(command, None)], logout=False)

    with transport.open_session(device, credential, timeout_seconds=2, idle_timeout_seconds=0.65) as cli:
        with pytest.raises(session.SessionError, match="did not return a write response") as caught:
            cli.write(command, allowed=lambda candidate: candidate == command)
        assert caught.value.code == "idle_timeout"
        assert caught.value.transcript_bytes == 0
        with pytest.raises(session.SessionError) as second:
            cli.run(ruckus_zoneflex.VERSION)
        assert second.value.code == "disconnected"

    assert not events.exists()


def test_prompt_without_status_or_known_refusal_is_incomplete(fake_ap):
    truncated = COMMANDS["get eth"].replace("OK\n", "")
    device, credential, events = fake_ap([("get eth", truncated)], logout=False)
    with transport.open_session(device, credential) as cli:
        result = cli.run("get eth")
        assert (result.rc, result.complete, result.refusal) == (2, False, None)
        with pytest.raises(session.SessionError) as caught:
            cli.run("get version")
        assert caught.value.code == "disconnected"
        assert not events.exists()


@pytest.mark.parametrize(("command", "captured", "name"), [
    ("get ssid wlan0", "ssid01", "Invalid guests"),
    ("get device-name", "host01", "Invalid-AP"),
])
def test_ok_terminates_data_named_like_a_cli_refusal(fake_ap, command, captured, name):
    response = COMMANDS[command].replace(captured, name)
    device, credential, _ = fake_ap([(command, response)])
    with transport.open_session(device, credential) as cli:
        result = cli.run(command)
        assert (result.rc, result.complete, result.refusal) == (0, True, None)
        assert name.encode() in result.stdout


@pytest.mark.parametrize("command", [
    "get passphrase wlan0", "get key wifi0", "get rpmkey example", "get encryption wlan0",
    "get aaa", "get radius", "get radius-secret wlan0", "get tacacs_plus", "get eth1x supplicant",
    "get eth1x authsvr", "get hotspot example", "get tr069", "get tr-069", "get acs", "get acs-password",
    "get snmpv3", "get snmpv3 ro auth-key", "get snmpv3 rw privacy-key", "get snmpv3 trap auth-key",
    "get snmpv3 trap privacy-key", "get pppoe wan", "get l2tp", "get password", "get wlantext wlan0",
    "get snmp v3", "get snmpv3 ro privacy-key", "get snmpv3 rw auth-key", "get  PassPhrase  wlan0",
    "get syslog log", "get capture wifi0 copy ftp example file user password", "get airtime wlan0 reset",
])
def test_sensitive_or_unverified_get_is_rejected_before_it_reaches_the_client(fake_ap, command):
    device, credential, events = fake_ap([("get version", COMMANDS["get version"])])
    with transport.open_session(device, credential) as cli:
        with pytest.raises(session.SessionError) as caught:
            cli.run(command)
        assert caught.value.code == "invalid_command"
        assert cli.run("get version").rc == 0
    assert events.read_text() == "exit"


@pytest.mark.parametrize("audit_reads", [False, True])
def test_merged_read_allowlists_send_only_the_approved_query(fake_ap, audit_reads):
    admin_read = "get interface wlan0"
    audit_read = "get ap-mode"
    version = "get version"
    steps = [(version, COMMANDS[version]), (admin_read, f"{admin_read}\nOK\nrkscli: ")]
    if audit_reads:
        steps.append((audit_read, f"{audit_read}\nOK\nrkscli: "))
    device, credential, events = fake_ap(steps)

    def additional_read(query):
        assert query.startswith("get ") and query.isascii() and query.isprintable()
        return query == admin_read

    with transport.open_session(device, credential, audit_reads=audit_reads) as cli:
        for command in ("set ssid wlan0 example", "get interface\twlan0", "get interface wlan1000"):
            with pytest.raises(session.SessionError) as caught:
                cli.run(command, additional_read=additional_read)
            assert caught.value.code == "invalid_command"
        assert cli.run(version).rc == 0
        if not audit_reads:
            for command in (admin_read, audit_read):
                with pytest.raises(session.SessionError) as caught:
                    cli.run(command)
                assert caught.value.code == "invalid_command"
        assert cli.run("get  interface wlan0 ", additional_read=additional_read).rc == 0
        if audit_reads:
            assert cli.run(audit_read, timeout_seconds=2, capture_max_bytes=1024).rc == 0
    assert events.read_text() == "exit"


def test_snmp_community_columns_are_masked(fake_ap):
    command = "get snmp"
    response = COMMANDS[command].replace(
        "ro community       : [REDACTED]", "ro community       : a",
    ).replace("rw community       : [REDACTED]", "rw community       : another value")
    device, credential, _ = fake_ap([(command, response)])
    with transport.open_session(device, credential) as cli:
        result = cli.run(command)
        assert result.rc == 0
        assert b"ro community       : [REDACTED]\n" in result.stdout
        assert b"rw community       : [REDACTED]\n" in result.stdout
        version = next(line for line in response.splitlines() if line.startswith("SNMP   version"))
        assert (version + "\n").encode() in result.stdout


def test_public_key_must_match_the_pin_before_spawning(fake_ap):
    device, credential, _ = fake_ap([])
    key = inventory.Device(**{**vars(device), "host_key_fingerprint": "SHA256:" + "A" * 43})

    def unexpected_spawn(*args):
        pytest.fail("the SSH client must not start")

    with pytest.raises(hostkey.HostKeyError, match="does not match"):
        transport.open_session(key, credential, spawn=unexpected_spawn)
    assert transport.doctor(key, credential, spawn=unexpected_spawn) == transport.Doctor(
        None, False, failure="host_key_invalid",
    )


def test_version_detection_is_distinct_from_unleashed():
    version = COMMANDS["get version"]
    assert platforms.require_identity("ruckus_zoneflex", version) == "ruckus_zoneflex"
    assert platforms.normalize("ruckus_unleashed") != ruckus_zoneflex.PLATFORM
    assert ruckus_zoneflex.identity(version.replace("Wireless AP", "Unleashed AP")) is None
    assert ruckus_zoneflex.identity(version + "\nVersion: 104.0.0.0.1348") is None
    assert ruckus_zoneflex.identity(version, CAPTURE["banner"].replace("7055", "7372")) is None
