"""Cisco backup failures through the operator CLI, with real private files and a scripted SSH peer."""

import fcntl
import json

import pytest

from netops_admin import cli
from netops_core import hostkey, ssh
from test_backup_ios import FIXTURES as IOS, PIN
from test_backup_nxos import VERSION as NXOS_VERSION
from test_backup_xe import FIXTURES as XE

VERSION = "show version"
CONFIG = "show running-config"


@pytest.fixture(params=["ios", "xe", "nxos"])
def platform(request):
    return request.param


@pytest.fixture
def operator(tmp_path, monkeypatch, capsys, platform):
    directory = tmp_path / "private"
    directory.mkdir(mode=0o700)
    target = ["--host", "192.0.2.10", "--directory", str(directory)]
    option = "--ssh-host-key" if platform == "nxos" else "--ssh-sha256"
    args = [f"backup-{platform}", *target, "--login", "admin", option, PIN]
    status = [*args, "--status"] if platform == "nxos" else [f"backup-{platform}-status", *target]
    events = []
    replies = {
        "scan": "fixture peer",
        VERSION: {
            "ios": (IOS / "iosv-version.out").read_bytes(),
            "nxos": NXOS_VERSION,
            "xe": (XE / "iol-xe-router-version.out").read_bytes(),
        }[platform],
    }

    def reply(command):
        events.append(command)
        value = replies[command]
        if isinstance(value, Exception):
            raise value
        return value

    def scan(host, port, pin, timeout, **options):
        assert (host, port, pin) == ("192.0.2.10", 22, PIN)
        return reply("scan")

    def read(host, port, login, credential, peer, command, **options):
        assert peer == "fixture peer"
        return ssh.Result(rc=0, stdout=reply(command), said="", started_at="t0", finished_at="t1")

    monkeypatch.setattr(hostkey, "scan", scan)
    monkeypatch.setattr(ssh, "run_command", read)
    monkeypatch.setenv("NETOPS_BACKUP_KEY", "ab" * 32)
    monkeypatch.setenv("NETOPS_BACKUP_PASSWORD", "fixture-password")

    def invoke(argv):
        rc = cli.main(argv)
        shown = capsys.readouterr()
        assert "fixture-password" not in shown.out + shown.err
        return rc, json.loads(shown.out)

    return directory, args, status, events, replies, invoke


def confirmed(args, invoke):
    rc, plan = invoke(args)
    assert rc == 0 and plan["result"] == "ready"
    return [*args, "--confirm", plan["plan_sha256"]]


def rejected(response, code):
    rc, failure = response
    assert rc == 3 and failure["reason_codes"] == [code]


@pytest.mark.parametrize("failure, code", [
    (ssh.OutputLimitError, "backup_incomplete"),
    (ssh.SshError, "backup_transport_failed"),
])
def test_config_transfer_stops_before_publication(operator, failure, code):
    directory, args, _, events, replies, invoke = operator
    replies[CONFIG] = failure() if failure is ssh.OutputLimitError else failure("connection lost")
    rejected(invoke(confirmed(args, invoke)), code)
    assert events == ["scan", VERSION, CONFIG]
    assert not list(directory.iterdir())


def test_unrecognized_identity_stops_before_config(operator):
    directory, args, _, events, replies, invoke = operator
    replies[VERSION] = b"System uptime is 5 days\n"
    rejected(invoke(confirmed(args, invoke)), "backup_identity_mismatch")
    assert events == ["scan", VERSION]
    assert not list(directory.iterdir())


@pytest.mark.parametrize("platform, failure, code", [
    (platform, error, code)
    for error, code, platforms in [
        (hostkey.HostKeyError, "backup_identity_mismatch", ("ios", "xe", "nxos")),
        (hostkey.HostKeyUnavailable, "backup_transport_failed", ("xe", "nxos")),
    ]
    for platform in platforms
])
def test_scan_failure_stops_before_login(operator, failure, code):
    directory, args, _, events, replies, invoke = operator
    replies["scan"] = failure("scan failed")
    rejected(invoke(confirmed(args, invoke)), code)
    assert events == ["scan"]
    assert not list(directory.iterdir())


def test_malformed_pin_prevents_preview(operator):
    directory, args, _, events, _, invoke = operator
    rejected(invoke([*args[:-1], "invalid"]), "backup_request_invalid")
    assert not events and not list(directory.iterdir())


def test_missing_password_prevents_scan(operator, monkeypatch):
    directory, args, _, events, _, invoke = operator
    monkeypatch.delenv("NETOPS_BACKUP_PASSWORD")
    rejected(invoke(confirmed(args, invoke)), "backup_credentials_unavailable")
    assert not events and not list(directory.iterdir())


def test_status_lock_failure_is_not_missing(operator, monkeypatch):
    directory, _, status, events, _, invoke = operator

    def unavailable(fd, mode):
        assert mode == fcntl.LOCK_SH
        raise OSError("directory lock unavailable")

    monkeypatch.setattr(fcntl, "flock", unavailable)
    rejected(invoke(status), "backup_storage_failed")
    assert not events and not list(directory.iterdir())


@pytest.mark.parametrize("platform", ["xe"])
def test_restore_preserves_existing_file_and_archive(operator):
    directory, args, _, events, replies, invoke = operator
    replies[CONFIG] = (XE / "iol-xe-router-running.out").read_bytes()
    rc, published = invoke(confirmed(args, invoke))
    assert rc == 0 and published["result"] == "confirmed"
    archive = directory / published["artifact"]
    original = archive.read_bytes()
    output = directory / "restore.cfg"
    output.write_bytes(b"keep this file")
    rejected(invoke(["backup-unseal", "--platform", "xe", "--input", str(archive),
                     "--output", str(output)]), "backup_storage_failed")
    assert events == ["scan", VERSION, CONFIG]
    assert set(directory.iterdir()) == {archive, output}
    assert archive.read_bytes() == original and output.read_bytes() == b"keep this file"
