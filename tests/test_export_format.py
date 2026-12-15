"""Schema 1 compatibility contract. All fixture credentials and both CAs are public test data.

The reference bytes were produced independently with Node crypto.hkdfSync and
createCipheriv('aes-256-gcm'), using the inputs below and the sorted UTF-8 example.
Keep this vector when adding a new format.
"""
import base64
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF


ROOT = Path(__file__).resolve().parents[1]
SOURCES = [str(ROOT / "src"), *(str(path) for path in (ROOT / "components").glob("netops-*/src"))]
FIXTURES = ROOT / "tests/fixtures/export"
GOLDEN = (FIXTURES / "v1-golden.netops-export").read_bytes()
KEY = base64.b64decode((FIXTURES / "test-source-state.key").read_bytes().strip(), validate=True)
LIMIT = 32 * 1024 * 1024
MAGIC = b"NETOPS-EXPORT\x00\x01"
STAMP = "2026-12-20T10:15:00Z"
GOLDEN_VERSION = "1.0.22"


def canonical(obj):
    return json.dumps(obj, sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode()


def prefix(raw):
    return MAGIC + len(raw).to_bytes(4, "big") + raw


def split(data):
    end = 19 + int.from_bytes(data[15:19], "big")
    return json.loads(data[19:end]), data[end:]


def reference_cipher(header):
    key = HKDF(hashes.SHA256(), 32, bytes.fromhex(header["salt"]), b"netops-export-v1").derive(KEY)
    return AESGCM(key)


def example():
    """Read the independent vector without keeping a second copy of its test keys in plaintext."""
    header, body = split(GOLDEN)
    raw = reference_cipher(header).decrypt(body[:12], body[12:], prefix(canonical(header)))
    return json.loads(raw)


def authenticated(header, plaintext, *, raw_header=None):
    """Encrypt deliberately invalid documents with a valid tag, independently of seal()."""
    aad = prefix(canonical(header) if raw_header is None else raw_header)
    nonce = os.urandom(12)
    return aad + nonce + reference_cipher(header).encrypt(nonce, plaintext, aad)


class ExportFormat(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        with patch.object(sys, "path", SOURCES + sys.path):
            from netops import export_format, state_seal
        cls.fmt = export_format
        cls.state = state_seal

    def setUp(self):
        self.payload = example()
        self.data = self.fmt.seal(self.payload, KEY)
        self.header, self.body = split(self.data)

    def test_known_answer(self):
        self.assertEqual(hashlib.sha256(canonical(self.payload)).hexdigest(),
                         "f5dff879843d22369cf673c77b1263d2ca5f697d8771db953486aaa03e971df2")
        self.assertEqual(hashlib.sha256(GOLDEN).hexdigest(),
                         "76b791873df4f1920520d8929af70c97feea5781794c8c239e0c3b4c9a2170d5")
        with patch.object(self.fmt, "__version__", GOLDEN_VERSION):
            with patch.object(self.fmt, "datetime", wraps=datetime) as clock, \
                    patch.object(os, "urandom", side_effect=[bytes(range(32, 64)), bytes(range(12))]):
                clock.now.return_value = datetime(2026, 12, 20, 10, 15, tzinfo=timezone.utc)
                self.assertEqual(self.fmt.seal(self.payload, KEY), GOLDEN)
        header, payload = self.fmt.open_export(GOLDEN, KEY)
        self.assertEqual(header["product_version"], GOLDEN_VERSION)
        self.assertEqual(header["created"], STAMP)
        self.assertTrue(payload == self.payload)

    def test_round_trip(self):
        header, payload = self.fmt.open_export(self.data, KEY)
        self.assertEqual(header, self.header)
        self.assertEqual(header["product_version"], self.fmt.__version__)
        self.assertEqual(header["roles"], self.payload["roles"])
        self.assertTrue(payload == self.payload)
        self.assertTrue(self.data.startswith(prefix(canonical(header))))
        for value in (KEY, self.payload["gateway"]["tokens"]["owner"].encode(), b"firewall-a", b"PRIVATE KEY"):
            self.assertFalse(value in self.data)
        other, body = split(self.fmt.seal(self.payload, KEY))
        self.assertNotEqual(header["salt"], other["salt"])
        self.assertNotEqual(self.body[:12], body[:12])
        self.assertEqual(header["key_id"], other["key_id"])

    def test_example_with_role_readers(self):
        from cryptography import x509
        from cryptography.hazmat.primitives.serialization import load_pem_private_key
        with patch.object(sys, "path", SOURCES + sys.path):
            from netops_admin.config import load_config
            from netops_auditor import inventory, suppressions
            from netops_core import vault

            gateway = self.payload["gateway"]
            for ca in (gateway["ca"], *gateway["retired_cas"].values()):
                cert = x509.load_pem_x509_certificate(ca["certificate_pem"].encode())
                key = load_pem_private_key(ca["key_pem"].encode(), password=None)
                self.assertEqual(cert.public_key(), key.public_key())
                self.assertTrue(cert.extensions.get_extension_for_class(x509.BasicConstraints).value.ca)

            with tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary)

                def write(name, obj):
                    path = root / name
                    path.write_bytes(canonical(obj))
                    path.chmod(0o600)
                    return path

                auditor = self.payload["auditor"]
                vault.load(write("helper.json", self.payload["helper"]["vault"]))
                for profile in (auditor, *auditor["delegated"].values()):
                    entries = inventory.load(write("inventory.json", profile["inventory"]))
                    store = vault.load(write("vault.json", profile["vault"]))
                    for entry in entries:
                        store.credential(entry.credential)
                    document = dict(version=2, tenant=auditor["tenant"], suppressions=profile["suppressions"])
                    loaded = suppressions.load(write("suppressions.json", document), auditor["tenant"])
                    self.assertEqual(len(loaded), len(profile["suppressions"]))

                admin = self.payload["admin"]
                config = dict(admin["config"], state_dir=str(root / "changes"), audit_file=str(root / "operations.jsonl"))
                path = write("admin-vault.json", admin["vault"])
                store = vault.load(path)
                for device in config["devices"].values():
                    device["vault"] = str(path)
                for device in load_config(write("config.json", config)).devices.values():
                    store.credential(device.credential)
                    store.credential(device.check_credential)

    def test_initial_state_without_admin_or_optional_data(self):
        p = self.payload
        del p["admin"], p["gateway"]["retired_cas"]
        p["roles"].remove("admin")
        p["gateway"]["settings"]["admin_enabled"] = False
        p["gateway"]["tokens"]["read"] = None
        p["gateway"]["auditor_delegation"] = {}
        p["auditor"].update(inventory=None, vault=None, suppressions=[], delegated={})
        header, payload = self.fmt.open_export(self.fmt.seal(p, KEY), KEY)
        self.assertEqual(header["roles"], p["roles"])
        self.assertTrue(payload == p)

    def test_foreign_magic_and_state_are_distinct(self):
        for data in (b"", b"foreign", MAGIC[:-1] + b"\x02" + self.data[15:],
                     self.state.seal(b"{}", KEY, "vault")):
            with self.assertRaisesRegex(self.fmt.ExportFormatError, "input is not a NetOps export file"):
                self.fmt.open_export(data, KEY)
        with self.assertRaises(self.state.SealError):
            self.state.unseal(self.data, KEY, "vault")

    def test_wrong_key(self):
        with self.assertRaisesRegex(self.fmt.ExportFormatError, "is not the state key of the instance"):
            self.fmt.open_export(self.data, bytes(32))
        with self.assertRaisesRegex(self.fmt.ExportFormatError, "/source/state.key is not the state key"):
            self.fmt.open_export(self.data, bytes(32), source_key_path="/source/state.key")
        for key in (b"", bytes(31), bytes(33)):
            with self.assertRaises(self.fmt.ExportFormatError):
                self.fmt.seal(self.payload, key)
            with self.assertRaises(self.fmt.ExportFormatError):
                self.fmt.open_export(self.data, key)

    def test_damage(self):
        start = len(self.data) - len(self.body)
        for offset in (self.data.index(b'"created":"') + 11,
                       start, start + 12, -1):
            damaged = bytearray(self.data)
            damaged[offset] ^= 1
            with self.subTest(offset=offset), self.assertRaisesRegex(self.fmt.ExportFormatError, "cannot be authenticated"):
                self.fmt.open_export(bytes(damaged), KEY)
        for end in (15, 18, start - 1, start + 11, start + 27, -1, -16):
            with self.assertRaises(self.fmt.ExportFormatError):
                self.fmt.open_export(self.data[:end], KEY)

    def test_header_shape_canonical_encoding_and_bounds(self):
        raw = canonical(self.header)
        missing = dict(self.header)
        del missing["created"]
        for invalid in (b"", b"x" * 4097, b" " + raw, b'{"schema":1,' + raw[1:],
                        canonical(missing), canonical(dict(self.header, other=True)),
                        canonical(dict(self.header, created="2026-02-31T12:00:00Z")),
                        canonical(dict(self.header, schema=True)), canonical(dict(self.header, cipher="other")),
                        canonical(dict(self.header, salt=" " * 64)), canonical(dict(self.header, key_id="0")),
                        canonical(dict(self.header, product_version="bad\nversion")), b"\xff", b"[" * 1500):
            with self.assertRaises(self.fmt.ExportFormatError):
                self.fmt.open_export(authenticated(self.header, canonical(self.payload), raw_header=invalid), KEY)
        with self.assertRaises(self.fmt.ExportFormatError):
            self.fmt.open_export(MAGIC + b"\xff" * 4 + raw + self.body, KEY)

    def test_future_versions_before_decryption(self):
        for update in ({"schema": 2}, {"product_version": "1.0.100"}, {"product_version": "2.0.0"}):
            header = dict(self.header, **update)
            with self.assertRaisesRegex(self.fmt.ExportFormatError, "imports schema 1"):
                self.fmt.open_export(prefix(canonical(header)) + self.body, KEY)

    def test_authenticated_mismatches_and_malformed_payload(self):
        for changes, body in (({"roles": self.payload["roles"][1:]}, canonical(self.payload)),
                              ({}, canonical(dict(self.payload, schema=2))),
                              ({}, canonical(dict(self.payload, history=[]))),
                              ({}, b"\xff"), ({}, b"null"), ({}, b'{"schema":1,' + canonical(self.payload)[1:])):
            with self.assertRaises(self.fmt.ExportFormatError):
                self.fmt.open_export(authenticated(dict(self.header, **changes), body), KEY)

    def test_closed_schema(self):
        for path in ((), ("gateway",), ("gateway", "settings"), ("gateway", "tokens"), ("gateway", "ca"),
                     ("helper",), ("helper", "vault"), ("helper", "inventory"), ("auditor",),
                     ("auditor", "delegated", "perimeter"), ("auditor", "suppressions", 0), ("admin",),
                     ("admin", "config", "devices", "firewall-a")):
            for extra in (False, True):
                payload = example()
                section = payload
                for field in path:
                    section = section[field]
                if extra:
                    section["private-canary"] = "private-canary"
                else:
                    del section[next(iter(section))]
                with self.subTest(path=path, extra=extra):
                    with self.assertRaises(self.fmt.ExportFormatError) as error:
                        self.fmt.check_payload(payload)
                    self.assertNotIn("private-canary", str(error.exception))

    def test_disallowed_state_and_invalid_roles(self):
        for section, field in (("admin", "state_dir"), ("admin", "audit_file"), ("helper", "../history")):
            p = example()
            p[section]["config" if section == "admin" else "files"][field] = "unexpected"
            with self.assertRaises(self.fmt.ExportFormatError):
                self.fmt.seal(p, KEY)
        for invalid in (None, [], {"schema": 1}, dict(self.payload, schema=True),
                        dict(self.payload, roles=list(reversed(self.payload["roles"]))),
                        dict(self.payload, roles=["admin"] + self.payload["roles"])):
            with self.assertRaises(self.fmt.ExportFormatError):
                self.fmt.check_payload(invalid)
        self.payload["gateway"]["settings"]["admin_enabled"] = False
        with self.assertRaises(self.fmt.ExportFormatError):
            self.fmt.check_payload(self.payload)

    def test_size_limits_include_overhead(self):
        p = self.payload
        space = LIMIT - len(self.data)
        p["gateway"]["ca"]["key_pem"] += "x" * space
        data = self.fmt.seal(p, KEY)
        self.assertEqual(len(data), LIMIT)
        self.assertTrue(self.fmt.open_export(data, KEY)[1] == p)
        with self.assertRaises(self.fmt.ExportFormatError):
            self.fmt.open_export(data + b"x", KEY)
        for size in (1, 4096):
            p["gateway"]["ca"]["key_pem"] += "x" * size
            with self.assertRaises(self.fmt.ExportFormatError):
                self.fmt.seal(p, KEY)


class TransferCLI(unittest.TestCase):
    def invoke(self, *args):
        env = dict(os.environ, PYTHONPATH=os.pathsep.join(SOURCES))
        return subprocess.run([sys.executable, "-B", "-m", "netops", *args], env=env,
                              input=b"", capture_output=True, timeout=15)

    def test_help(self):
        for command in ("export", "import"):
            result = self.invoke(command, "--help")
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn(b"--check", result.stdout)
            self.assertEqual(b"--source-key PATH" in result.stdout, command == "import")

    def test_source_key_required(self):
        result = self.invoke("import", "--check")
        self.assertEqual(result.returncode, 2)
        self.assertIn(b"--source-key", result.stderr)
        self.assertFalse(result.stdout)

    def test_import_reads_stdin(self):
        result = self.invoke("import", "--source-key", "state.key")
        self.assertEqual(result.returncode, 2)
        self.assertFalse(result.stdout)
        self.assertIn(b"no export on standard input" if os.geteuid() == 0 else b"default container user",
                      result.stderr)
