"""Replay Fabric Engine ACLI and SFTP wire shapes through backup and restore."""

import base64
from dataclasses import replace
from hashlib import sha256
import os
from pathlib import Path
from subprocess import CompletedProcess
import sys
import tempfile
from types import SimpleNamespace

import pytest

from netops_admin import plugin_host
from netops_admin.errors import Rejected
from netops_core import hostkey, ssh, vault
from netops_core.plugins.xt.adapter import sftp_exos
from netops_core.plugins.xt.identity import fabric_engine as fe

backup = plugin_host.xt_layer("adapter.backup_fabric_engine")
restore = plugin_host.xt_layer("adapter.fabric_engine_restore")

FIXTURES = Path(__file__).parent / "fixtures" / "fabric_engine_backup"
RUNNING = (FIXTURES / "running.txt").read_bytes()
STARTUP = (FIXTURES / "startup.txt").read_bytes()
BOOT = (FIXTURES / "boot-choice.txt").read_bytes()
IMAGE = (FIXTURES.parent / "fabric_engine_exec" / "software-idle.txt").read_bytes()
DESCRIPTION = (FIXTURES / "sys-info.txt").read_bytes()
LISTING = (FIXTURES / "sftp-list.txt").read_bytes()
PATH = "/intflash/config.cfg"
CANDIDATE = "/intflash/maintenance.cfg"
PUBLIC_KEY_DATA = base64.b64encode(b"\x00\x00\x00\x0bssh-ed25519\x00\x00\x00 " + b"a" * 32).decode()
PUBLIC_KEY = "ssh-ed25519 " + PUBLIC_KEY_DATA
PIN = hostkey.fingerprint_of(PUBLIC_KEY_DATA)

FAKE_SSH = r"""
import os
from pathlib import Path
import sys
import tty

assert "-tt" in sys.argv and sys.argv[-1].endswith("@192.0.2.10")
assert "StrictHostKeyChecking=yes" in sys.argv
known_hosts = Path(next(arg.split("=", 1)[1] for arg in sys.argv if arg.startswith("UserKnownHostsFile=")))
assert known_hosts.read_text().strip() == PINNED
tty.setraw(0)
os.write(1, b"example:1>")
for command, body in STEPS:
    assert sys.stdin.buffer.readline() == command + b"\n"
    os.write(1, command + b"\r\n" + body.replace(b"\n", b"\r\n") + b"example:1#")
    assert sys.stdin.buffer.readline() == b"\n"
    os.write(1, b"\r\nexample:1#")
assert sys.stdin.buffer.readline() == b"logout\n"
Path(sys.argv[sys.argv.index("-E") + 1]).write_text(
    "Received disconnect from 192.0.2.10 port 2222:7: Logged out.\n"
)
sys.exit(255)
"""


@pytest.fixture
def wire(tmp_path, monkeypatch):
    device = SimpleNamespace(platform=fe.PLATFORM, address="192.0.2.10", port=2222,
                             host_key_fingerprint=PIN, host_key=PUBLIC_KEY, legacy_ssh=None)
    credential = vault.Credential("backup", "password", "example-not-a-device-password", login="backupuser")
    state = {"get_rc": 0, "payload": STARTUP}
    calls = []
    pinned = f"[{device.address}]:{device.port} {PUBLIC_KEY}"

    def install(*, running=RUNNING, first_choice=BOOT, second_choice=BOOT, software=IMAGE, final_software=None,
                recheck=True):
        steps = [(b"enable", b""), (fe.SYS_INFO.encode(), DESCRIPTION),
                 (fe.SOFTWARE.encode(), software), (backup.BOOT_CHOICE_COMMAND.encode(), first_choice),
                 (backup.RUNNING_COMMAND.encode(), running)]
        if recheck:
            steps.append((backup.BOOT_CHOICE_COMMAND.encode(), second_choice))
        steps.append((fe.SOFTWARE.encode(), software if final_software is None else final_software))
        fake = tmp_path / "ssh"
        fake.write_text(f"#!{sys.executable}\nPINNED = {pinned!r}\nSTEPS = {steps!r}\n" + FAKE_SSH)
        fake.chmod(0o700)

    def transfer(argv, *, input, capture_output, timeout, env, pass_fds):
        assert argv[0] == "sftp" and "StrictHostKeyChecking=yes" in argv
        assert argv.index("BatchMode=no") < argv.index("-b")
        key_file = next(arg.split("=", 1)[1] for arg in argv if arg.startswith("UserKnownHostsFile="))
        assert Path(key_file).read_text().strip() == pinned
        listed = f"ls -ln {PATH}\n"
        assert input == (listed + f"get {PATH} /proc/self/fd/{pass_fds[0]}\n" + listed).encode()
        calls.append("get")
        os.pwrite(pass_fds[0], state["payload"], 0)
        listing = LISTING.replace(b"9844", str(state.get("size", len(state["payload"]))).encode())
        listing = state.get("listing", listing)
        return CompletedProcess(argv, state["get_rc"], listing + state.get("second_listing", listing), b"")

    monkeypatch.setenv("PATH", str(tmp_path))
    monkeypatch.setenv("NETOPS_BACKUP_KEY", "db" * 32)
    monkeypatch.setattr(tempfile, "tempdir", str(tmp_path))
    monkeypatch.setattr(sftp_exos.subprocess, "run", transfer)
    monkeypatch.setattr(sftp_exos.os, "memfd_create", lambda *_: os.open(tmp_path, os.O_TMPFILE | os.O_RDWR, 0o600))
    install()
    directory = tmp_path / "private"
    directory.mkdir(mode=0o700)
    return SimpleNamespace(device=device, credential=credential, state=state, calls=calls,
                           install=install, directory=directory)


def test_seals_and_authenticates_native_bytes_and_masks_preview(wire):
    secret = b"fixture-canary-0"
    native = STARTUP.replace(b"ssh\n", b"ssh\nsnmp-server community " + secret + b" index first secname readgrp\n"
                                                  b"cli password alice read-write-all\n").replace(b"\n", b"\r\n")
    wire.state["payload"] = native
    wire.install(running=RUNNING.replace(b"ssh\n", b"ssh\nusername user password " + secret + b"\n"))
    result = backup.run(wire.device, wire.credential, wire.directory, 1)
    assert wire.calls == ["get"]
    assert result["result"] == "confirmed" and result["configurations_complete"]
    assert result["device_result"] == "partial" and result["uncaptured"] == ("auxiliary_files",)
    assert result["build"] == "FEGNS3.9.3.1.0.GA" and result["captured_at"].endswith("+00:00")
    assert result["components"]["startup"] == {"sha256": sha256(native).hexdigest(), "bytes": len(native)}

    sealed = wire.directory / result["artifact"]
    assert sealed.stat().st_mode & 0o777 == 0o600
    assert native not in sealed.read_bytes() and secret not in sealed.read_bytes()
    assert backup.load(sealed).startup.data == native
    inspected = backup.inspect(sealed)
    assert "ssh" in inspected["configuration"]["running"]
    assert "snmp-server community <REDACTED> index first secname readgrp" in inspected["configuration"]["startup"]
    # cli password names an account; the switch prompts for the password (review W5 2).
    assert "cli password alice read-write-all" in inspected["configuration"]["startup"]
    assert "username user password <REDACTED>" in inspected["configuration"]["running"]
    assert inspected["preview_redaction"] == "redacted-v2"
    assert secret.decode() not in repr(inspected)

    with pytest.raises(Rejected, match="separate private directory"):
        restore.prepare_startup(sealed, wire.directory / "candidate.cfg")
    staging = wire.directory.parent / "staging"
    staging.mkdir(mode=0o700)
    candidate = staging / "candidate.cfg"
    prepared = restore.prepare_startup(sealed, candidate)
    assert prepared["sha256"] == sha256(native).hexdigest()
    assert "plaintext" in prepared["warning"]
    assert candidate.read_bytes() == native and candidate.stat().st_mode & 0o777 == 0o600
    with pytest.raises(Rejected, match="private restore file"):
        restore.prepare_startup(sealed, candidate)
    sealed.write_bytes(sealed.read_bytes()[:-1])
    with pytest.raises(Rejected, match="authenticate"):
        backup.inspect(sealed)


@pytest.mark.parametrize("reason,state,running,recheck,expected_calls", [
    ("backup_startup_transfer_failed", {"size": 1}, RUNNING, False, ["get"]),
    ("backup_startup_transfer_failed", {"get_rc": 1}, RUNNING, False, ["get"]),
    ("backup_startup_transfer_failed", {"second_listing": LISTING.replace(b"-rw-------", b"lrw-------")},
     RUNNING, False, ["get"]),
    ("backup_startup_transfer_failed", {"listing": LISTING.replace(b"-rw-------", b"lrw-------")},
     RUNNING, False, ["get"]),
    ("backup_startup_transfer_failed", {"size": ssh.CAPTURE_MAX_BYTES + 1},
     RUNNING, False, ["get"]),
    ("backup_incomplete", {"payload": STARTUP.removesuffix(b"end\n")}, RUNNING, False, ["get"]),
    ("running_incomplete", {}, RUNNING.removesuffix(b"end\n"), True, ["get"]),
    ("running_refused", {}, b"% Access denied\n", True, ["get"]),
])
def test_incomplete_capture_preserves_complete_archive(wire, reason, state, running, recheck, expected_calls):
    full = backup.run(wire.device, wire.credential, wire.directory, 1)
    wire.calls.clear()
    wire.state.update(state)
    wire.install(running=running, recheck=recheck)
    partial = backup.run(wire.device, wire.credential, wire.directory, 1)
    assert wire.calls == expected_calls
    assert partial["result"] == "partial" and reason in partial["issues"]
    assert list(wire.directory.glob("*.netops-backup")) and (wire.directory / full["artifact"]).exists()
    with pytest.raises(Rejected) as rejected:
        restore.prepare_startup(wire.directory / partial["artifact"], wire.directory.parent / "candidate.cfg")
    assert rejected.value.reason_codes == ["fabric_engine_restore_backup_partial"]


def test_boot_choice_change_discards_startup_from_previous_path(wire):
    wire.install(second_choice=BOOT.replace(b"/config.cfg", b"/changed.cfg"))
    result = backup.capture(wire.device, wire.credential)
    assert result.running is not None and result.startup is None
    assert result.issues == ("startup_choice_unverified",)


@pytest.mark.parametrize("choice", [
    BOOT + BOOT.splitlines(keepends=True)[0],
    BOOT.replace(b"/intflash/config.cfg", b"/intflash/../other.cfg"),
    BOOT.replace(b'"/intflash/config.cfg"', b'"/intflash/config.cfg | reset"'),
])
def test_invalid_boot_choice_is_never_transferred(wire, choice):
    wire.install(first_choice=choice, recheck=False)
    result = backup.capture(wire.device, wire.credential)
    assert result.running is not None and result.startup is None and wire.calls == []


def test_bad_identity_prevents_all_capture(wire):
    wire.device.host_key_fingerprint = "SHA256:" + "x" * 43
    with pytest.raises(Rejected) as rejected:
        backup.capture(wire.device, wire.credential)
    assert rejected.value.reason_codes == ["backup_identity_mismatch"] and wire.calls == []


def test_no_complete_source_is_not_archived(wire):
    wire.install(running=b"% Access denied\n", recheck=False)
    wire.state["get_rc"] = 1
    with pytest.raises(Rejected, match="Neither"):
        backup.run(wire.device, wire.credential, wire.directory, 1)
    assert list(wire.directory.iterdir()) == []


@pytest.mark.parametrize(("credential_line", "masked"), [
    (b"snmp-server community z ro", "snmp-server community <REDACTED> ro"),
    (b"cli password alice read-write-all", "cli password alice read-write-all"),
    (b"ip ospf authentication-key encrypted z", "ip ospf authentication-key encrypted <REDACTED>"),
    (b"isis auth-key z", "isis auth-key <REDACTED>"),
    (b"isis hello-auth type hmac-md5 key z key-id 2", "isis hello-auth type hmac-md5 key <REDACTED> key-id 2"),
    (b"ip bgp neighbor 192.0.2.9 password z", "ip bgp neighbor 192.0.2.9 password <REDACTED>"),
    (b'username read-user secret "z"', 'username read-user secret "<REDACTED>"'),
    (b"# snmp-server host 192.0.2.9 v2c z", "# snmp-server host 192.0.2.9 v2c <REDACTED>"),
])
def test_only_secret_values_are_masked_in_the_preview(credential_line, masked):
    data = RUNNING.replace(b"ssh\n", b"ssh\n" + credential_line + b"\n")
    preview = backup.redact_configuration(backup.accept_configuration(data, "running"))
    assert preview == data.decode().replace(credential_line.decode(), masked).split("\n")


def test_preview_keeps_unrecognized_lines_comments_and_network_facts():
    payload = (b"ssh\n# uplink to core, SNMP community for the NMS\nunknown-format 192.0.2.7\n"
               b"ip route 198.51.100.0 255.255.255.0 192.0.2.1 weight 10\n"
               b"ntp server 192.0.2.123 auth-enable authentication-key 1\n"
               b"isis hello-auth type hmac-md5 key-id 2\nip vrf blue-vrf vrfid 2\n")
    data = RUNNING.replace(b"ssh\n", payload)
    preview = backup.redact_configuration(backup.accept_configuration(data, "running"))
    assert preview == data.decode().split("\n")


@pytest.mark.parametrize("separator", ["\u0085", "\u2028", "\u2029"])
def test_preview_preserves_parser_line_numbers(separator):
    payload = f"ssh\n# comment{separator}continued\nunknown-format fixture-kept\nsnmp-server community z\n"
    data = RUNNING.replace(b"ssh\n", payload.encode())
    config = backup.accept_configuration(data, "running")
    preview = backup.redact_configuration(config)
    lines = data.decode().split("\n")
    assert len(preview) == len(lines)
    assert preview[lines.index("unknown-format fixture-kept")] == "unknown-format fixture-kept"
    assert preview[lines.index("snmp-server community z")] == "snmp-server community <REDACTED>"
    assert {entry.line for entry in config.parsed.unparsed} <= {
        number for number, line in enumerate(preview, 1) if line == lines[number - 1]}


@pytest.mark.parametrize("status,pending", [(b"Reset in : 57 seconds\n", True), (b"Reset in : unknown\n", None)])
def test_verify_rejects_timer_that_appears_during_capture(wire, status, pending):
    result = backup.run(wire.device, wire.credential, wire.directory, 1)
    source = wire.directory / result["artifact"]
    wire.install(final_software=IMAGE + status)
    current = backup.capture(wire.device, wire.credential)
    assert current.timer_pending is pending
    with pytest.raises(Rejected, match="timer is pending or unverified"):
        restore.verify_configuration(wire.device, wire.credential, source, PATH,
                                     collect=lambda *_: current)


def test_release_only_recognizes_one_standalone_vlan():
    staged = backup.accept_configuration(STARTUP, "startup")
    extra_vlan = b'vlan create 3998 name "standalone" type port-mstprstp 0\n'
    dirty = STARTUP.replace(b"ssh\n", b"ssh\n" + extra_vlan)
    assert restore.guarded_vlan_delete(backup.accept_configuration(dirty, "running"), staged) == "3998"
    reference = b"vlan members add 3998 1/1 portmember\n"
    referenced = backup.accept_configuration(dirty.replace(b"ssh\n", b"ssh\n" + reference), "running")
    assert restore.guarded_vlan_delete(referenced, staged) is None


def test_restore_preview_stable_across_framing_and_refuses_automatic_write(wire):
    initial = backup.run(wire.device, wire.credential, wire.directory, 1)
    source = wire.directory / initial["artifact"]
    saved = backup.load(source)
    current_cfg = STARTUP.replace(b"ssh\n", b"ssh\nvlan create 300 type port-mstprstp 0\n")
    wire.state["payload"] = current_cfg
    wire.install(running=b"Command Execution Time: 1 ms\n" + current_cfg)

    def candidate(device, credential, path):
        assert (device, credential, path) == (wire.device, wire.credential, CANDIDATE)
        return saved.startup

    args = wire.device, wire.credential, source, CANDIDATE
    first = restore.run(*args, read_candidate=candidate)
    assert first["activation"] == "manual_maintenance" and first["result"] == "ready"
    assert first["plan"]["may_interrupt_service"]
    assert "-vlan create 300 type port-mstprstp 0" in first["difference"]["lines"]

    wire.install(running=b"Command Execution Time: 47 ms\n" + current_cfg)
    with pytest.raises(Rejected) as denied:
        restore.run(*args, expected_plan_sha256=first["plan_sha256"], read_candidate=candidate)
    assert denied.value.reason_codes == ["fabric_engine_restore_automatic_unavailable"]

    with pytest.raises(Rejected) as stale:
        restore.run(*args, expected_plan_sha256="a" * 64, read_candidate=candidate)
    assert stale.value.reason_codes == ["plan_changed"]


def test_sealed_backup_keeps_numbered_management_vlan_comparison(wire):
    management = b"mgmt vlan 10\n enable\nexit\nmgmt vlan 20\n no enable\nexit\n"
    original = STARTUP.replace(b"ssh\n", b"ssh\n" + management)
    wire.state["payload"] = original
    wire.install(running=original)
    captured = backup.run(wire.device, wire.credential, wire.directory, 1)
    startup = backup.load(wire.directory / captured["artifact"]).startup
    current = backup.accept_configuration(b"Command Execution Time: 1 ms\n" + original, "running")
    key = startup.parsed.comparison_key()
    # G6 stores native configuration in the sealed archive. Numbered stanza keys are stable.
    assert startup.data == original
    assert [(path[0].key, verb) for path, _, verb, _ in key if path and path[0].kind == "management"
            and path[0].key in ("10", "20")] == [("10", "mgmt vlan"), ("10", "enable"),
                                               ("20", "mgmt vlan"), ("20", "no enable")]
    assert restore._diff(current, startup)["identical"]
    drift = original.replace(management, management.replace(b"vlan 10", b"vlan 30", 1))
    assert not restore._diff(backup.accept_configuration(drift, "running"), startup)["identical"]


@pytest.mark.parametrize("condition,expected", [
    ("mismatch", "fabric_engine_restore_candidate_mismatch"),
    ("existing", "fabric_engine_restore_candidate_in_use"),
    ("timer", "fabric_engine_restore_reset_state"),
    ("unsaved", "fabric_engine_restore_unsaved_changes"),
    ("unparsed", "fabric_engine_restore_comparison_unavailable"),
    ("build", "fabric_engine_restore_identity_mismatch"),
])
def test_restore_declines_unverified_conditions(wire, condition, expected):
    result = backup.run(wire.device, wire.credential, wire.directory, 1)
    source = wire.directory / result["artifact"]
    saved = backup.load(source)
    current = saved
    path = PATH if condition == "existing" else CANDIDATE
    staged = backup.accept_configuration(STARTUP.replace(b"ssh\n", b"ssh\nno telnet\n"), "startup")
    if condition == "timer":
        current = replace(saved, timer_pending=True)
    if condition in ("unsaved", "unparsed"):
        command = b"no telnet" if condition == "unsaved" else b"unknown-setting sample"
        current = replace(saved, running=backup.accept_configuration(
            RUNNING.replace(b"ssh\n", b"ssh\n" + command + b"\n"), "running"))
    if condition == "build":
        current = replace(saved, identity=replace(saved.identity, build="different-image"))

    with pytest.raises(Rejected) as rejected:
        restore.run(wire.device, wire.credential, source, path, collect=lambda *_: current,
                    read_candidate=lambda *_: staged)
    assert rejected.value.reason_codes == [expected]


def test_checks_running_startup_and_primary_after_maintenance(wire):
    result = backup.run(wire.device, wire.credential, wire.directory, 1)
    source = wire.directory / result["artifact"]
    active = backup.load(source)
    args = wire.device, wire.credential, source, CANDIDATE
    first = restore.verify_configuration(*args, collect=lambda *_: active)
    assert first == {"result": "mismatch", "primary_choice_matches": False,
                     "startup_matches": True, "running_matches": True}
    choices = (("primary", "config-file", "/intflash/MAINTENANCE.cfg"),)
    after = restore.verify_configuration(*args, collect=lambda *_: replace(active, choices=choices))
    assert after == {"result": "mismatch", "primary_choice_matches": False,
                     "startup_matches": True, "running_matches": True}


def test_restore_is_gated_only_for_a_backup_of_another_build(wire):
    """admin_gate (1.0.19): a backup of the build the switch runs is not gated, also on an untested build; a backup of
    another build meets the gate first (enforce: firmware_not_verified) and still needs the exact build in warn."""
    from netops_admin import gate
    from netops_core import security_modes

    result = backup.run(wire.device, wire.credential, wire.directory, 1)
    source = wire.directory / result["artifact"]
    saved = backup.load(source)
    other = replace(saved.identity, build="FEGNS9.9.9.9.0.GA")
    staged = backup.accept_configuration(STARTUP.replace(b"ssh\n", b"ssh\nno telnet\n"), "startup")
    enforce = gate.parse({"document": {"schema": security_modes.SCHEMA}, "error": None, "header": {}})
    warn = gate.parse({"document": {"schema": security_modes.SCHEMA, "admin_gate": "warn"}, "error": None,
                       "header": {}})

    def run(backup_identity, running_identity, **options):
        return restore.run(wire.device, wire.credential, source, CANDIDATE,
                           load=lambda *_: replace(saved, identity=backup_identity),
                           collect=lambda *_: replace(saved, identity=running_identity),
                           read_candidate=lambda *_: staged, **options)

    assert other.firmware_support()["status"] == "untested"
    with gate.use(enforce), pytest.raises(Rejected) as same:
        run(other, other)
    # past the gate: the next restore check refuses the staged file that differs from the backup
    assert same.value.reason_codes == ["fabric_engine_restore_candidate_mismatch"]
    with gate.use(enforce):
        refused = run(saved.identity, other)
    assert refused["result"] == "refused" and "plan_sha256" not in refused
    assert refused["reason_codes"] == ["firmware_not_verified"] and refused["backup_build"] == saved.identity.build
    assert refused["firmware_support"]["observed"] == "FEGNS9.9.9.9.0.GA"
    with gate.use(enforce), pytest.raises(Rejected) as applied:
        run(saved.identity, other, expected_plan_sha256="a" * 64)
    assert applied.value.reason_codes == ["firmware_not_verified"]
    with gate.use(warn), pytest.raises(Rejected) as mismatch:
        run(saved.identity, other)
    assert mismatch.value.reason_codes == ["fabric_engine_restore_identity_mismatch"]


REDISTRIBUTED = (Path(__file__).resolve().parents[2] / "netops-core/tests/fixtures/fabric-engine-9.3.1.0"
                 / "running-ip-redistribute.txt").read_bytes()
APPLY = b"isis apply redistribute direct\n"


def test_backup_and_restore_compare_the_apply_commands_after_the_end(wire):
    applied = STARTUP.replace(b"end\n", REDISTRIBUTED[REDISTRIBUTED.index(b"end\n"):])
    assert applied.index(b"end\n") < applied.index(APPLY)
    wire.state["payload"] = applied
    wire.install(running=applied)
    result = backup.run(wire.device, wire.credential, wire.directory, 1)
    assert result["result"] == "confirmed" and result["configurations_complete"]
    source = wire.directory / result["artifact"]
    startup = backup.load(source).startup
    assert startup.data == applied
    assert restore._diff(backup.accept_configuration(applied, "running"), startup)["identical"]
    dropped = restore._diff(backup.accept_configuration(applied.replace(APPLY, b""), "running"), startup)
    assert not dropped["identical"] and "+" + APPLY.decode().strip() in dropped["lines"]
    preview = restore.run(wire.device, wire.credential, source, CANDIDATE, read_candidate=lambda *_: startup)
    assert preview["result"] == "ready" and preview["difference"]["identical"]
