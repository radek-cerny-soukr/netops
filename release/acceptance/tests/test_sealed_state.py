"""Format and restart checks for an already encrypted instance."""
import hashlib
import io
import json
from pathlib import Path
import subprocess
import sys
import tarfile
import tempfile
import unittest

# Synthetic probes are split so secret scanners do not flag them.

HERE = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(HERE))
import verify_state as verify

GATEWAY, HELPER, AUDITOR, ADMIN = 51000, 51001, 51002, 51003
SEALED_BYTES = b"NETOPS-SEALED\x00\x01" + b"\x07" * 40
TOKEN_BYTES = b'{"format":"netops-token/2","salt":"' + b"0" * 32 + b'"}\n'


class SealedState(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.manifest = {}
        for path, uid, data in (
            ("gateway/ca.pem", GATEWAY, b"certificate"),
            ("gateway/server.key", GATEWAY, b"server key"),
            ("gateway/ca.key", GATEWAY, SEALED_BYTES),
            ("gateway/token", GATEWAY, TOKEN_BYTES),
            ("gateway/state-key.json", GATEWAY, b"key identifier"),
            ("helper/vault.json", HELPER, SEALED_BYTES),
            ("auditor/vault.json", AUDITOR, SEALED_BYTES),
            ("admin/vault.json", ADMIN, SEALED_BYTES),
        ):
            target = self.root / path
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(data)
            self.manifest[path] = [uid, uid, 0o644 if path == "gateway/ca.pem" else 0o600, len(data),
                                   hashlib.sha256(data).hexdigest()]

    def test_report_requires_a_current_start_without_conversion(self):
        params = {"FROM_VERSION": "1.0.22", "TO_VERSION": "1.0.23", "FROM_IMAGE": "from", "TO_IMAGE": "to"}
        (self.root / "params.json").write_text(json.dumps(params))
        current = {"version": params["TO_VERSION"], "roles": ["helper", "auditor"]}
        for direction, payload, expected in (
                ("instance_start", current, "OK"),
                ("instance_stop", current, "FAIL"),
                ("instance_start", dict(current, version="1.0.22"), "FAIL"),
                ("instance_start", dict(current, upgrade={"from": "1.0.22", "to": "1.0.23"}), "FAIL")):
            with self.subTest(direction=direction, payload=payload), tempfile.TemporaryDirectory() as out:
                data = (json.dumps({"direction": direction, "payload": payload}) + "\n").encode()
                with tarfile.open(self.root / "after-gw.tar", "w") as archive:
                    info = tarfile.TarInfo("gateway/audit/current.jsonl")
                    info.size = len(data)
                    archive.addfile(info, io.BytesIO(data))
                # Only the start evidence is supplied, so the overall report must fail.
                result = subprocess.run([sys.executable, "-B", str(HERE / "verify_state.py"), "report",
                                         "--work", str(self.root), "--out", out], capture_output=True)
                self.assertEqual(result.returncode, 1)
                checks = json.loads((Path(out) / "report.json").read_text())["checks"]
                self.assertEqual({row["check"]: row["result"] for row in checks}["audit-instance-start"], expected)

    def test_private_files_require_their_own_format_even_if_unchanged(self):
        headers = verify.state_headers(self.root)
        self.assertEqual(headers, {"gateway/ca.key": "NETOPS-SEALED", "gateway/token": "netops-token/2",
                                   "helper/vault.json": "NETOPS-SEALED", "auditor/vault.json": "NETOPS-SEALED",
                                   "admin/vault.json": "NETOPS-SEALED"})
        self.assertEqual(verify.unsealed(self.manifest, headers), [])
        self.assertEqual(verify.unsealed(self.manifest, {}), sorted(headers))
        for path in headers:
            wrong_format = SEALED_BYTES if path == "gateway/token" else TOKEN_BYTES
            for data in (b"plain", wrong_format):
                with self.subTest(path=path, wrong_format=data == wrong_format):
                    target = self.root / path
                    original = target.read_bytes()
                    target.write_bytes(data)
                    self.assertEqual(verify.unsealed(self.manifest, verify.state_headers(self.root)), [path])
                    target.write_bytes(original)

    def test_restart_preserves_identity_sealed_files_and_private_metadata(self):
        self.assertEqual(verify.diff_manifest(self.manifest, self.manifest, verify.MAY_CHANGE), [])
        for path, row in self.manifest.items():
            for field, value, reason in ((0, 0, "owner/mode"), (1, 0, "owner/mode"), (2, 0o666, "owner/mode"),
                                         (4, "b" * 64, "changed")):
                with self.subTest(path=path, field=field):
                    changed = row.copy()
                    changed[field] = value
                    after = {**self.manifest, path: changed}
                    self.assertEqual(verify.diff_manifest(self.manifest, after, verify.MAY_CHANGE), [reason + " " + path])
            missing = self.manifest.copy()
            del missing[path]
            self.assertEqual(verify.diff_manifest(self.manifest, missing, verify.MAY_CHANGE), ["missing " + path])

    def test_new_state_key_record_must_be_private_and_owned_by_the_gateway(self):
        path = "gateway/state-key.json"
        before = self.manifest.copy()
        record = before.pop(path)
        headers = verify.state_headers(self.root)
        self.assertEqual(verify.diff_manifest(before, self.manifest, verify.MAY_CHANGE, sealed=headers), [])
        for field, value in ((0, 0), (1, 0), (2, 0o644), (4, None)):
            with self.subTest(field=field):
                unsafe = record.copy()
                unsafe[field] = value
                after = {**before, path: unsafe}
                self.assertEqual(verify.diff_manifest(before, after, verify.MAY_CHANGE, sealed=headers),
                                 ["unsafe private file " + path])

    def test_headers_name_the_format_of_the_encrypted_files_only(self):
        for name, data in (("gateway/token-read", b"plain-token-value\n"),
                           ("gateway/retired-ca-1/ca.key", b"".join((b"-----BEGIN", b" PRIVATE KEY-----\n"))),
                           ("auditor/delegated/ops/vault.json", SEALED_BYTES),
                           ("helper/vault.json", b'{"version":2}')):
            (self.root / name).parent.mkdir(parents=True, exist_ok=True)
            (self.root / name).write_bytes(data)
        result = subprocess.run([sys.executable, "-B", "-", "headers", "--root", str(self.root)],
                                input=(HERE / "verify_state.py").read_bytes(), capture_output=True, check=True)
        self.assertEqual(json.loads(result.stdout), {
            "gateway/ca.key": verify.SEALED, "gateway/token": verify.TOKEN_RECORD,
            "gateway/token-read": "plain", "gateway/retired-ca-1/ca.key": "plain",
            "auditor/delegated/ops/vault.json": verify.SEALED, "helper/vault.json": "plain",
            "auditor/vault.json": verify.SEALED, "admin/vault.json": verify.SEALED})
        self.assertNotIn(b"plain-token-value", result.stdout)


if __name__ == "__main__":
    unittest.main()
