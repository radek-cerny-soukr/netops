"""Replay the 1.0.23 transport probe cases through the Helper, including refusals."""
import hashlib
from pathlib import Path
import ssl
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from netops_helper import engine

CERT = Path(__file__).parents[2] / "netops-core/tests/fixtures/probe.pem"
DIGEST = "a012d94f79c209c899ca9d26d365c3e6d4c2b29245ee3012db35fcbcd88d3c7a"


@pytest.mark.parametrize("port,name,digest,match", [
    (443, "a", DIGEST, True), (443, "a", "0" * 64, False), (443, "a", None, None),
    (444, "a", DIGEST, None), (443, "b", DIGEST, None),
])
def test_certificate(port, name, digest, match):
    assert hashlib.sha256(CERT.read_bytes()).hexdigest() == "9226fe0f1635de3b2ef251b47151e58593fbb02f9d58e505c0602b1f57e4e28a"
    auth = SimpleNamespace(host="a", fortios_rest_port=443, fortios_rest_certificate_sha256=digest,
                           secrets=("probe.example",))
    result = engine._certificate_details(ssl.PEM_cert_to_DER_cert(CERT.read_text()), auth, port, name)
    assert result == {
        "certificate_sha256": DIGEST, "issuer": "CN=<REDACTED>", "subject": "CN=<REDACTED>",
        "san": ["<REDACTED>"], "pin_match": match,
        "not_before": "2026-12-15T22:23:03+00:00", "not_after": "2027-12-15T22:23:03+00:00",
    }


def test_path_and_snapshot_refusals():
    auth = SimpleNamespace(sftp_roots=("/data",))
    assert engine._safe_remote_path(auth, "/data/a") == "/data/a"
    for path, error in [(None, "remote path must be a string"),
                        ("/data/../a", "remote path must be an absolute POSIX path"),
                        ("/data2", "remote path is outside the target SFTP allowlist")]:
        with pytest.raises(ValueError) as caught:
            engine._safe_remote_path(auth, path)
        assert str(caught.value) == error
    exc = engine.SnapshotIncomparable("config_snapshot_incomparable", "different scope")
    assert isinstance(exc, ValueError) and not isinstance(exc, engine.PaginationRefused)
    assert (exc.code, str(exc), exc.restartable) == ("config_snapshot_incomparable", "different scope", False)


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
    budget = engine._FTPBudget(client)
    try:
        assert engine._bounded_ftp_names(client, "/data", budget) == expected
        peer.close.assert_called_once_with()
        assert client.voidresp.call_count == int(not expected[1])
    finally:
        budget.close()
