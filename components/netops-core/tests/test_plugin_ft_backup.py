"""FortiOS backup adapter with real files and AES-GCM, replaying only the HTTPS transport.

See netops-admin/tests/fixtures/fortios_restore/PROVENANCE.md for the measured
header and interfaces in config-a.conf, derived sections and released archive.
REST envelopes are modeled as in test_fortios_backup.py and test_fortios_restore.py.
"""
import base64
import hashlib
from http.client import HTTPResponse
from io import BytesIO
import json
import os
from pathlib import Path
import stat
from types import SimpleNamespace
from typing import get_protocol_members, get_type_hints

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
import pytest

from netops_core.api import CapabilityKind, PluginResources, Rejected
from netops_core.domain import Operation, Role
from netops_core.host import AdminHost, operation_context
from netops_core.plugins.ft.adapter import backup
from test_ft_collect_rest import conflicting_reply, tls_replies


FIXTURES = Path(__file__).resolve().parents[2] / "netops-admin/tests/fixtures/fortios_restore"
EXPORT = (FIXTURES / "config-a.conf").read_bytes()
IDENTITY = dict(model="FGT60F", version="7.6.9", build=3752, serial="FGTEXAMPLE0000001")
CERT = b"fixture certificate"
PIN = hashlib.sha256(CERT).hexdigest()
TARGET = "192.0.2.10"


@pytest.fixture
def admin():
    groups = {name: SimpleNamespace(**dict.fromkeys(get_protocol_members(protocol), object()))
              for name, protocol in get_type_hints(AdminHost).items()}
    return SimpleNamespace(**groups, aesgcm=AESGCM, invalid_tag=InvalidTag, ssh_identity=None)


def call(admin, name, **request):
    capability, = (cap for cap in backup.CAPABILITIES if cap.operation == name)
    assert (capability.role, capability.kind) == (Role.ADMIN, CapabilityKind.STEP_ADAPTER)
    context = operation_context(Operation(Role.ADMIN, "fortios", name), admin)
    return capability.handler(PluginResources(TARGET, services=context), request)


@pytest.fixture
def wire(monkeypatch):
    state = SimpleNamespace(events=[], export=EXPORT, status=dict(serial=IDENTITY["serial"], version="v7.6.9",
                                                               build=3752), restore=None)

    class Connection:
        def __init__(self, host, port, *, timeout, context):
            assert (host, port) == (TARGET, 443)

        def connect(self):
            self.sock = SimpleNamespace(getpeercert=lambda binary_form: CERT)
            state.events.append("connected")

        def request(self, method, path, *, headers, body):
            state.events.append((method, path))
            self.path = path
            if path == backup.RESTORE:
                upload = json.loads(body)
                assert upload["scope"] == "global" and upload["source"] == "upload"
                assert base64.b64decode(upload["file_content"]) == EXPORT

        def getresponse(self):
            if self.path == backup.RESTORE:
                if state.restore is None:
                    raise ConnectionResetError
                data = state.restore
            elif self.path == backup.EXPORT:
                data = state.export
            else:
                assert self.path == backup.STATUS
                data = json.dumps(state.status).encode()
            raw = b"HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n" % len(data) + data
            response = HTTPResponse(SimpleNamespace(makefile=lambda mode: BytesIO(raw)))
            response.begin()
            return response

        def close(self):
            state.events.append("closed")

    monkeypatch.setattr(backup, "HTTPSConnection", Connection)
    monkeypatch.setenv("NETOPS_BACKUP_KEY", os.urandom(32).hex())
    monkeypatch.setenv("NETOPS_BACKUP_TOKEN", os.urandom(16).hex())
    return state


@pytest.fixture
def options(tmp_path):
    tmp_path.chmod(0o700)
    return dict(host=TARGET, port=443, login=None, pin=PIN, directory=tmp_path, keep=1)


def confirm(admin, options):
    plan = call(admin, "backup", **options, confirmation=None)
    assert plan["result"] == "ready"
    return call(admin, "backup", **options, confirmation=plan["plan_sha256"])


def test_confirmed_export_retention_and_unseal(admin, wire, options, tmp_path):
    plan = call(admin, "backup", **options, confirmation=None)
    assert plan["plan"] == dict(host=TARGET, port=443, login=None, tls_sha256=PIN, directory=str(tmp_path), keep=1)
    assert plan["plan_sha256"] == hashlib.sha256(json.dumps(plan["plan"], sort_keys=True).encode()).hexdigest()
    with pytest.raises(Rejected) as error:
        call(admin, "backup", **dict(options, keep=2), confirmation=plan["plan_sha256"])
    assert error.value.reason_codes == ["plan_changed"]
    assert not wire.events
    first = confirm(admin, options)
    assert first["serial_bound"] and first["serial_source"] == "rest"
    assert first["firmware_support"]["status"] == "untested"
    assert wire.events == ["connected", ("POST", backup.EXPORT), "closed",
                           "connected", ("GET", backup.STATUS), "closed"]
    old = tmp_path / first["artifact"]
    assert stat.S_IMODE(old.stat().st_mode) == 0o600
    assert old.read_bytes().startswith(backup.MAGIC_V2) and EXPORT not in old.read_bytes()
    assert backup.read_archive(old, backup._key(), admin=admin) == (EXPORT, IDENTITY)
    wire.export = (FIXTURES / "fg60f-7.6.9-header.conf").read_bytes()
    with pytest.raises(Rejected) as error:
        confirm(admin, options)
    assert error.value.reason_codes == ["backup_incomplete"]
    assert list(tmp_path.iterdir()) == [old]
    wire.export = EXPORT
    latest = confirm(admin, options)
    archive = tmp_path / latest["artifact"]
    assert latest["retention_ok"] and archive != old and list(tmp_path.iterdir()) == [archive]
    output = tmp_path / "restore.conf"
    result = call(admin, "backup-unseal", source=archive, output=output)
    assert result == dict(result="confirmed", bytes=len(EXPORT), sha256=hashlib.sha256(EXPORT).hexdigest())
    assert output.read_bytes() == EXPORT and stat.S_IMODE(output.stat().st_mode) == 0o600


def test_ssh_identity_only_for_the_export_target(admin, wire, options):
    wire.status = {}
    reads = []

    def identity():
        reads.append(TARGET)
        return IDENTITY

    admin.ssh_identity = identity
    options.update(device="edge", device_address="192.0.2.11")
    with pytest.raises(Rejected) as error:
        confirm(admin, options)
    assert error.value.reason_codes == ["backup_serial_unproven"] and not reads
    options["device_address"] = TARGET
    assert confirm(admin, options)["serial_source"] == "ssh"
    assert reads == [TARGET]


def test_format_one_and_authenticated_format_two_preimage(admin, tmp_path):
    original = tmp_path / "released"
    original.write_bytes((FIXTURES / "archive-1.0.20.netops-backup").read_bytes())
    original.chmod(0o600)
    assert backup.read_archive(original, bytes([0xc3]) * 32, admin=admin) == (EXPORT, None)
    key = os.urandom(32)
    digest = backup.seal_new(tmp_path, "preimage", EXPORT, key, IDENTITY, admin=admin)
    preimage = tmp_path / "preimage"
    sealed = preimage.read_bytes()
    assert hashlib.sha256(sealed).hexdigest() == digest
    assert backup.read_archive(preimage, key, admin=admin) == (EXPORT, IDENTITY)
    serial = IDENTITY["serial"].encode()
    preimage.write_bytes(sealed.replace(serial, serial[:-1] + b"2", 1))
    with pytest.raises(Rejected) as error:
        backup.read_archive(preimage, key, admin=admin)
    assert error.value.reason_codes == ["backup_invalid"]


def test_pin_failure_stops_before_sending(admin, wire, options):
    with pytest.raises(Rejected) as error:
        confirm(admin, dict(options, pin="0" * 64))
    assert error.value.reason_codes == ["backup_identity_mismatch"]
    assert wire.events == ["connected", "closed"]


@pytest.mark.parametrize("reply, expected", [
    (None, ("dropped", None)),
    (b'{"status":"success","message":"private"}', ("accepted", {"http_status": 200, "status": "success"})),
    (b'{"status":"error","error":-3,"results":"private"}',
     ("refused-200", {"http_status": 200, "status": "error", "error": -3})),
])
def test_restore_sent_once_even_if_the_answer_is_lost(wire, reply, expected):
    wire.restore = reply
    with backup._authorization(TARGET, 443, PIN, None) as credentials:
        result = backup.upload_restore(TARGET, 443, PIN, credentials, EXPORT, lambda: wire.events.append("sent"))
    assert result == expected
    assert wire.events == ["connected", "sent", ("POST", backup.RESTORE), "closed"]


@pytest.mark.parametrize("reverse", [False, True])
@pytest.mark.parametrize("status", [200, 403])
def test_tls_framing_restore_conflict_after_upload_is_dropped(tmp_path, reverse, status):
    reply = conflicting_reply(status, b'{"status":"success"}', reverse)
    with tls_replies(tmp_path, reply) as (port, pin, peers):
        sent = []
        result = backup.upload_restore("127.0.0.1", port, pin, {}, EXPORT, lambda: sent.append(True))
        assert sent == [True] and len(peers) == 1
        assert result == ("dropped", None)


@pytest.mark.parametrize("reverse", [False, True])
def test_tls_framing_backup_refuses_conflict(tmp_path, reverse):
    with tls_replies(tmp_path, conflicting_reply(200, b"config", reverse)) as (port, pin, peers):
        with pytest.raises(Rejected) as caught:
            backup._request("127.0.0.1", port, pin, "POST", backup.EXPORT)
        assert caught.value.reason_codes == ["backup_transport_failed"]
