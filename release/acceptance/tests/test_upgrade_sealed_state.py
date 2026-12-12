"""Upgrade acceptance of the state encrypted at rest by NetOps 1.0.22 (verify_state report and headers).

The upgrade from 1.0.21 replaces the plain CA key, token files and role vaults by encrypted files; the report
accepts them only in their encrypted format, with the same owner and mode, the original token accepted over the
original CA, while ca.pem and server.key stay byte-identical. Upgrades between releases before 1.0.22 keep the
byte comparison of all four gateway files.
"""
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

HERE = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(HERE))
import verify_state as verify

GATEWAY, HELPER, AUDITOR, ADMIN = 51000, 51001, 51002, 51003
SEALED_BYTES = b"NETOPS-SEALED\x00\x01" + b"\x07" * 40
TOKEN_BYTES = b'{"format":"netops-token/2","salt":"' + b"0" * 32 + b'"}\n'


def row(path, owner, digest, mode=0o600, size=64):
    return [path, owner, owner, mode, size, digest]


def plain_state():
    return [row("gateway/ca.pem", GATEWAY, "a1", 0o644), row("gateway/ca.key", GATEWAY, "a2"),
            row("gateway/server.key", GATEWAY, "a3"), row("gateway/token", GATEWAY, "a4"),
            row("gateway/config.json", GATEWAY, "a5"), row("helper/vault.json", HELPER, "b1"),
            row("helper/inventory.json", HELPER, "b2"), row("auditor/vault.json", AUDITOR, "c1"),
            row("auditor/store.sqlite", AUDITOR, "c2"), row("admin/vault.json", ADMIN, "d1"),
            row("admin/requests.json", ADMIN, "d2")]


def sealed_state():
    """The same state after the converting first start of 1.0.22."""
    changed = {"gateway/ca.key": "e2", "gateway/token": "e4", "helper/vault.json": "f1",
               "auditor/vault.json": "f2", "admin/vault.json": "f3"}
    rows = [r[:5] + [changed.get(r[0], r[5])] for r in plain_state()]
    return rows + [row(verify.STATE_KEY_RECORD, GATEWAY, "e9")]


SEALED_HEADERS = {"gateway/ca.key": verify.SEALED, "gateway/token": verify.TOKEN_RECORD,
                  "helper/vault.json": verify.SEALED, "auditor/vault.json": verify.SEALED,
                  "admin/vault.json": verify.SEALED}


class SealedUpgradeReport(unittest.TestCase):
    def report(self, versions, m0, m1, headers=None, token=200, m2=None):
        with tempfile.TemporaryDirectory() as directory:
            work, out = Path(directory) / "work", Path(directory) / "out"
            work.mkdir()
            out.mkdir()
            (work / "params.json").write_text(json.dumps({
                "FROM_VERSION": versions[0], "TO_VERSION": versions[1], "FROM_IMAGE": "from", "TO_IMAGE": "to",
                "SERVER_NAME": "localhost", "PORT": "18443", "NONCE": "n"}))
            (work / "backup.tar.source-manifest.json").write_text(json.dumps(m0))
            (work / "m1.json").write_text(json.dumps(m1))
            (work / "m2.json").write_text(json.dumps(m1 if m2 is None else m2))
            (work / "from-ca.pem").write_text("CA\n")
            (work / "to-ca.pem").write_text("CA\n")
            (work / "to-mcp.json").write_text(json.dumps({"probes": {"no_token": 401, "wrong_token": 401, "token": token}}))
            if headers is not None:
                (work / verify.HEADERS).write_text(json.dumps(headers))
            subprocess.run([sys.executable, "-B", str(HERE / "verify_state.py"), "report", "--work", str(work),
                            "--out", str(out)], capture_output=True, text=True, cwd=HERE)
            checks = json.loads((out / "report.json").read_text())["checks"]
        return {c["check"]: (c["result"], c["detail"]) for c in checks}

    def test_upgrade_to_1_0_22_accepts_the_encrypted_ca_key_token_and_vaults(self):
        checks = self.report(("1.0.21", "1.0.22"), plain_state(), sealed_state(), SEALED_HEADERS)
        self.assertEqual(checks["CA-key-token-unchanged"][0], "OK", checks["CA-key-token-unchanged"])
        self.assertIn("gateway/ca.key NETOPS-SEALED", checks["CA-key-token-unchanged"][1])
        self.assertIn("gateway/token netops-token/2", checks["CA-key-token-unchanged"][1])
        self.assertIn("original token with original CA accepted", checks["CA-key-token-unchanged"][1])
        self.assertIn("only allowed changes", checks["role-data-unchanged"][1])

    def test_candidate_suffix_keeps_the_sealing_boundary(self):
        checks = self.report(("1.0.21", "1.0.22-rc1"), plain_state(), sealed_state(), SEALED_HEADERS)
        self.assertEqual(checks["CA-key-token-unchanged"][0], "OK")
        self.assertFalse(verify.seals_state(("1.0.22-rc1", "1.0.22")))
        self.assertFalse(verify.seals_state(("1.0.21", "1.0.22invalid")))

    def test_upgrade_to_1_0_22_refuses_plain_or_unsafe_files(self):
        plain = dict(SEALED_HEADERS, **{"gateway/token": "plain"})
        checks = self.report(("1.0.21", "1.0.22"), plain_state(), sealed_state(), plain)
        self.assertEqual(checks["CA-key-token-unchanged"][0], "FAIL")
        self.assertIn("not encrypted gateway/token", checks["role-data-unchanged"][1])
        vault = dict(SEALED_HEADERS, **{"auditor/vault.json": "plain"})
        checks = self.report(("1.0.21", "1.0.22"), plain_state(), sealed_state(), vault)
        self.assertIn("not encrypted auditor/vault.json", checks["role-data-unchanged"][1])
        unconverted = [r for r in plain_state()] + [row(verify.STATE_KEY_RECORD, GATEWAY, "e9")]
        checks = self.report(("1.0.21", "1.0.22"), plain_state(), unconverted, {})
        self.assertEqual(checks["CA-key-token-unchanged"][0], "FAIL")
        self.assertIn("not encrypted helper/vault.json", checks["role-data-unchanged"][1])
        checks = self.report(("1.0.21", "1.0.22"), plain_state(), sealed_state(), None)
        self.assertEqual(checks["CA-key-token-unchanged"][0], "FAIL")
        moved = [r if r[0] != "gateway/ca.key" else row(r[0], GATEWAY, r[5], 0o644) for r in sealed_state()]
        checks = self.report(("1.0.21", "1.0.22"), plain_state(), moved, SEALED_HEADERS)
        self.assertEqual(checks["CA-key-token-unchanged"][0], "FAIL")
        self.assertIn("owner/mode gateway/ca.key", checks["role-data-unchanged"][1])
        record = [r if r[0] != verify.STATE_KEY_RECORD else row(r[0], GATEWAY, r[5], 0o644) for r in sealed_state()]
        checks = self.report(("1.0.21", "1.0.22"), plain_state(), record, SEALED_HEADERS)
        self.assertIn("unsafe private file gateway/state-key.json", checks["role-data-unchanged"][1])

    def test_upgrade_to_1_0_22_requires_unchanged_ca_certificate_server_key_and_access(self):
        changed = [r if r[0] != "gateway/server.key" else r[:5] + ["zz"] for r in sealed_state()]
        checks = self.report(("1.0.21", "1.0.22"), plain_state(), changed, SEALED_HEADERS)
        self.assertEqual(checks["CA-key-token-unchanged"][0], "FAIL")
        checks = self.report(("1.0.21", "1.0.22"), plain_state(), sealed_state(), SEALED_HEADERS, token=401)
        self.assertEqual(checks["CA-key-token-unchanged"][0], "FAIL")
        self.assertIn("refused", checks["CA-key-token-unchanged"][1])
        second = [r if r[0] != "gateway/token" else r[:5] + ["e5"] for r in sealed_state()]
        checks = self.report(("1.0.21", "1.0.22"), plain_state(), sealed_state(), SEALED_HEADERS, m2=second)
        self.assertEqual(checks["CA-key-token-unchanged"][0], "FAIL")

    def test_upgrades_before_1_0_22_and_after_it_keep_the_byte_comparison(self):
        for versions in (("1.0.20", "1.0.21"), ("1.0.22", "1.0.23")):
            with self.subTest(versions=versions):
                checks = self.report(versions, plain_state(), sealed_state(), SEALED_HEADERS)
                self.assertEqual(checks["CA-key-token-unchanged"][0], "FAIL")
                self.assertIn("identical 2/4", checks["CA-key-token-unchanged"][1])
                self.assertIn("changed gateway/ca.key", checks["role-data-unchanged"][1])
                self.assertIn("new gateway/state-key.json", checks["role-data-unchanged"][1])
                checks = self.report(versions, plain_state(), plain_state())
                self.assertEqual(checks["CA-key-token-unchanged"][0], "OK", checks["CA-key-token-unchanged"])
                self.assertIn("identical 4/4", checks["CA-key-token-unchanged"][1])

    def test_headers_name_the_format_of_the_encrypted_files_only(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for name, data in (("gateway/ca.key", SEALED_BYTES), ("gateway/token", TOKEN_BYTES),
                               ("gateway/token-read", b"plain-token-value\n"),
                               ("gateway/retired-ca-1/ca.key", b"-----BEGIN PRIVATE KEY-----\n"),
                               ("auditor/delegated/ops/vault.json", SEALED_BYTES),
                               ("helper/vault.json", b'{"version":2}'), ("gateway/ca.pem", b"-----BEGIN CERT")):
                (root / name).parent.mkdir(parents=True, exist_ok=True)
                (root / name).write_bytes(data)
            result = subprocess.run([sys.executable, "-B", "-", "headers", "--root", str(root)],
                                    input=(HERE / "verify_state.py").read_bytes(), capture_output=True, check=True)
            self.assertEqual(json.loads(result.stdout), {
                "gateway/ca.key": verify.SEALED, "gateway/token": verify.TOKEN_RECORD,
                "gateway/token-read": "plain", "gateway/retired-ca-1/ca.key": "plain",
                "auditor/delegated/ops/vault.json": verify.SEALED, "helper/vault.json": "plain"})
            self.assertNotIn(b"plain-token-value", result.stdout)


if __name__ == "__main__":
    unittest.main()
