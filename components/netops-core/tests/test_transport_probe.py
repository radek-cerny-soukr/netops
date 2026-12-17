"""Synthetic transport transcripts and a public self-signed test certificate."""

import json
from pathlib import Path
import ssl
from types import SimpleNamespace
from unittest.mock import Mock

import pytest
from cryptography import x509

from netops_core import transport_probe as probe
from netops_core.api import PolicyScopeError
from netops_core.plugins.ft.read import transport_probe as ft

CERT = Path(__file__).with_name("fixtures") / "probe.pem"
DIGEST = "a012d94f79c209c899ca9d26d365c3e6d4c2b29245ee3012db35fcbcd88d3c7a"


@pytest.mark.parametrize("redact,principal,san", [
    (str, "CN=probe.example", "probe.example"),
    (lambda s: "<r>", "<r>", "<r>"),
])
def test_certificate(redact, principal, san):
    der = ssl.PEM_cert_to_DER_cert(CERT.read_text())
    assert probe._certificate_details(
        der, x509=x509, redact=redact,
        pin_match=lambda fp: ft._pin_match(fp, 443, "probe.example", digest=DIGEST,
                                           rest_port=443, host="probe.example"),
    ) == {
        "certificate_sha256": DIGEST, "issuer": principal, "subject": principal,
        "san": [san], "pin_match": True,
        "not_before": "2026-12-15T22:23:03+00:00", "not_after": "2027-12-15T22:23:03+00:00",
    }
    assert probe._name_tuple(((("CN", "test"), ("O", "org")),)) == [{"CN": "test", "O": "org"}]


@pytest.mark.parametrize("port,name,digest,expected", [
    (443, "a", DIGEST, True), (443, "a", "0" * 64, False), (443, "a", None, None),
    (444, "a", DIGEST, None), (443, "b", DIGEST, None),
])
def test_pin_scope(port, name, digest, expected):
    assert ft._pin_match(DIGEST, port, name, digest=digest, rest_port=443, host="a") is expected


def test_snapshot():
    exc = ft.SnapshotIncomparable("config_snapshot_incomparable", "different scope")
    assert (exc.code, str(exc), exc.restartable) == ("config_snapshot_incomparable", "different scope", False)


def test_path():
    assert probe._safe_remote_path(("/data",), "/data/a") == "/data/a"
    for path, error in [(None, "remote path must be a string"),
                        ("/data/../a", "remote path must be an absolute POSIX path"),
                        ("/data2", "remote path is outside the target SFTP allowlist")]:
        with pytest.raises(ValueError) as caught:
            probe._safe_remote_path(("/data",), path)
        assert str(caught.value) == error


@pytest.mark.parametrize("missing", ["pins_path", "cert_dir"])
def test_context_requires_paths(tmp_path, missing):
    paths = {"pins_path": tmp_path / "pins.json", "cert_dir": tmp_path}
    del paths[missing]
    with pytest.raises(TypeError, match=missing):
        probe._ftps_context("test", unique_object=dict, **paths)


@pytest.mark.parametrize("contents,message", [
    ("{", "FTPS pin configuration is invalid"),
    (json.dumps({"test": {"certificate": str(CERT), "sha256": DIGEST}}),
     "FTPS pin certificate is unavailable"),
], ids=["invalid-json", "outside-cert-dir"])
def test_invalid_context(tmp_path, contents, message):
    pins = tmp_path / "pins.json"
    pins.write_text(contents)
    with pytest.raises(probe.FtpsPinError) as caught:
        probe._ftps_context("test", unique_object=dict, pins_path=pins, cert_dir=tmp_path)
    assert str(caught.value) == message


def test_transport_limits():
    assert probe.TLS_PINS_MAX_BYTES == 1_048_576
    assert probe._FTP_LIST_MAX_BYTES == 2_000_000
    assert probe._FTP_LIST_MAX_NAMES == 500
    assert probe._FTP_TOTAL_TIMEOUT_SECONDS == 30.0
    assert probe._FTP_CONTROL_MAX_BYTES == 262_144
    assert probe.PLAIN_FTP_WARNING == (
        "WARNING: Plain FTP is unencrypted. Credentials and directory listing data "
        "are transmitted in plaintext."
    )


def test_context(tmp_path):
    pins = tmp_path / "pins.json"

    def context():
        return probe._ftps_context("test", unique_object=dict, pins_path=pins, cert_dir=CERT.parent)

    default, digest = context()
    assert (default.check_hostname, digest) == (True, None)
    pins.write_text(json.dumps({"test": {"certificate": str(CERT), "sha256": DIGEST.upper()}}))
    pinned, digest = context()
    assert (pinned.minimum_version, pinned.check_hostname, digest) == (ssl.TLSVersion.TLSv1_2, False, DIGEST)
    pins.write_text('{"test": {}}')
    with pytest.raises(probe.FtpsPinError, match="^FTPS pin digest is invalid$"):
        context()


def passive_client(reply, allows):
    """A client whose passive reply is ``reply``; returns it with the guarded ports and the asked addresses."""
    client = SimpleNamespace(makepasv=lambda: reply)
    ports, asked = [], []

    def allows_address(address):
        asked.append(address)
        return allows(address)

    probe._install_ftp_passive_guard(client, "192.0.2.1", host="a",
                                     require_passive_tcp_port=ports.append, allows_address=allows_address)
    return client, ports, asked


def test_passive_scope_accepts_the_enrolled_target():
    client, ports, asked = passive_client(("A.", 2000), lambda address: address == "192.0.2.1")
    assert client.makepasv() == ("192.0.2.1", 2000)
    assert (ports, asked) == ([2000], ["192.0.2.1"])


@pytest.mark.parametrize("reply,allows,asked_addresses", [
    (("192.0.2.2", 2001), lambda address: True, []),                  # another peer: refused before the range check
    (("192.0.2.1", 2001), lambda address: address != "192.0.2.1", ["192.0.2.1"]),   # the target outside the ranges
    (("other.example", 2001), lambda address: True, []),              # another passive name
])
def test_passive_scope_refuses(reply, allows, asked_addresses):
    client, ports, asked = passive_client(reply, allows)
    with pytest.raises(PolicyScopeError, match="^FTP passive host differs from the enrolled control target$"):
        client.makepasv()
    assert (ports, asked) == ([2001], asked_addresses)


def test_control_budget():
    replies = iter(["ok", "x" * 262139])
    client = SimpleNamespace(getline=lambda: next(replies), encoding="utf-8")
    probe._install_ftp_control_budget(client)
    assert client.getline() == "ok"
    with pytest.raises(ValueError, match="^FTP control replies exceed the receive byte budget$"):
        client.getline()


def test_data_pin():
    peer = Mock(spec=ssl.SSLSocket)
    peer.getpeercert.return_value = ssl.PEM_cert_to_DER_cert(CERT.read_text())
    client = SimpleNamespace(ntransfercmd=lambda cmd, rest: (peer, 10))
    probe._install_ftps_data_pin(client, DIGEST)
    assert client.ntransfercmd("NLST") == (peer, 10)
    peer.getpeercert.return_value = b"other"
    with pytest.raises(ssl.SSLCertVerificationError, match="pinned FTPS certificate mismatch on the data connection"):
        client.ntransfercmd("NLST")
    peer.close.assert_called_once_with()


@pytest.mark.parametrize("chunks,expected", [
    ([b"a\r", b"\nb\nc", b""], (["a", "b", "c"], False)),
    ([b""], ([], False)),
    ([b"x\n" * 500, b""], (["x"] * 500, False)),
    ([b"x\n" * 500 + b"x", b""], (["x"] * 500, True)),
    ([b"x\n" * 501], (["x"] * 500, True)),
])
def test_listing(chunks, expected):
    peer = Mock()
    peer.recv.side_effect = chunks
    client = Mock(encoding="utf-8", sock=None)
    client.transfercmd.return_value = peer
    budget = probe._FTPBudget(client)
    try:
        assert probe._bounded_ftp_names(client, "/data", budget) == expected
        client.voidcmd.assert_called_once_with("TYPE A")
        client.transfercmd.assert_called_once_with("NLST /data")
        if expected[1]:
            client.voidresp.assert_not_called()
        else:
            client.voidresp.assert_called_once_with()
        assert budget.data is None
        peer.close.assert_called_once_with()
        budget._expire()
        with pytest.raises(TimeoutError, match="^FTP operation exceeded its total time budget$"):
            budget.remaining()
    finally:
        budget.close()


def test_sftp_entry(monkeypatch):
    from netops_core import transport_sftp

    def stat(address, port, login, credential, line, path, **options):
        assert (address, port, login, line, path) == ("192.0.2.1", 22, "reader", "line", "/data/a")
        assert options == {"legacy_ssh": None, "timeout_seconds": 60.0, "roots": ("/data",)}
        return transport_sftp.Entry("file", 420, 42, None, "a", None, "", "start", "end")

    monkeypatch.setattr(transport_sftp, "stat", stat)
    entry = ft._sftp_entry("192.0.2.1", 22, "reader", object(), "line", "/data/a",
                           legacy_ssh=None, timeout_seconds=60.0, roots=("/data",))
    assert (entry.kind, entry.name, entry.size) == ("file", "a", 42)


def test_sftp_invalid_path():
    from netops_core.transport_sftp import SftpError

    with pytest.raises(SftpError) as caught:
        ft._sftp_entry("192.0.2.1", 22, "reader", object(), "line", "relative",
                       legacy_ssh=None, timeout_seconds=60.0, roots=("/data",))
    assert str(caught.value) == "remote_path must be an absolute POSIX path, got str"
    assert "relative" not in str(caught.value)


def test_continuations():
    handlers = probe.continuation_handlers(
        lambda *args: (None, None, args),
        "SSH pagination state expired; restart at offset 0",
        "SSH pagination needs the content_sha256 of its first page; restart at offset 0",
        str, "schema pagination state expired; restart at offset 0",
        "schema pagination needs the content_sha256 of its first page; restart at offset 0",
    )
    key, expired, unnamed = handlers["ssh_read"]
    args = {"platform": "os", "query": "q", "parameters": {}}
    assert key("target", args) == ("target", "os", "q", {})
    assert expired == "SSH pagination state expired; restart at offset 0"
    assert unnamed == "SSH pagination needs the content_sha256 of its first page; restart at offset 0"
    assert handlers["schema_read"][1:] == (
        "schema pagination state expired; restart at offset 0",
        "schema pagination needs the content_sha256 of its first page; restart at offset 0",
    )
