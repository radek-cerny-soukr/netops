"""Privileged export integration tests. Run in the engine image as the default product user."""
import base64
import fcntl
import hashlib
from importlib.metadata import PackageNotFoundError, distribution
from itertools import pairwise
import json
import os
from pathlib import Path
import pty
import re
import secrets
import subprocess
import sys
import tempfile
import unittest

# Other tooling tests add the source tree to sys.path, but our subprocesses need the installed product.
try:
    distribution("netops")
except PackageNotFoundError:
    raise unittest.SkipTest("requires the product engine") from None

BUSY = ("Export refused: NetOps is running or another operator command holds the state. "
        "Stop NetOps with docker compose stop, then run the export again. Nothing was written.")
UNFINISHED = ("Export refused: an Admin change is not finished on {device} (operation {operation}). "
              "Finish it or resolve it with the Admin recover command, then export again. Nothing was written.")
ARMED = ("Export refused: a safeguard is armed on {device} (operation {operation}). Wait until the change "
         "is confirmed or reverted, or resolve it with the Admin recover command, then export again. Nothing was written.")
BLOCKED = ("Export refused: Admin device {device} is blocked ({reason}). Resolve it with the Admin recover or "
           "unblock command, then export again. A block is not exported, so the new instance would not know about "
           "it. Nothing was written.")
LAUNCH = "from netops.launcher import main; raise SystemExit(main(container=True))"


def transfer_versions(candidate):
    line, _, patch = candidate.rpartition(".")
    if line != "1.0" or not patch.isdecimal() or int(patch) < 1:
        raise SystemExit(f"Expected a NetOps 1.0.x candidate, got {candidate!r}")
    return f"{line}.{int(patch) - 1}", candidate


def check_transfer(source, target, installed, *, sample, expected_sample):
    previous, candidate = transfer_versions(target)
    if (source or previous, installed) != (previous, candidate):
        raise SystemExit(f"Expected a NetOps {previous} export and a NetOps {candidate} candidate")
    if sample != expected_sample:
        raise SystemExit(f"Expected a NetOps {expected_sample} export sample")


def fingerprint(*roots):
    return [(p.relative_to(root.parent), s.st_mode, s.st_uid, s.st_gid, s.st_mtime_ns,
             hashlib.sha256(p.read_bytes()).digest() if p.is_file() else None)
            for root in roots for p in [root, *sorted(root.rglob("*"))] for s in [p.lstat()]]


@unittest.skipUnless(os.geteuid() == 0, "needs the privileged product environment")
class ExportTests(unittest.TestCase):
    def setUp(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        root.chmod(0o711)
        self.state, self.runtime, self.keys = root / "state", root / "runtime", root / "keys"
        for directory in (self.state, self.runtime, self.keys):
            directory.mkdir()
        self.env = dict(os.environ, NETOPS_STATE_DIR=str(self.state), NETOPS_RUNTIME_DIR=str(self.runtime),
                        NETOPS_STATE_KEY_DIR=str(self.keys), NETOPS_SERVER_NAME="localhost",
                        NETOPS_BIND_IP="127.0.0.1", NETOPS_PORT="8443")
        self.env.pop("NETOPS_STATE_KEY_FILE", None)
        flags = ["--disable-admin"] if self._testMethodName == "test_disabled" else []
        self.command("init", "--audit", "local", "--accept-local-audit", *flags)

    def command(self, *args, document=None):
        result = subprocess.run([sys.executable, "-B", "-c", LAUNCH, *args], env=self.env,
                                input=json.dumps(document).encode(), capture_output=True, timeout=30)
        self.assertEqual(result.returncode, 0, result.stderr.decode())
        return result.stdout.strip()

    def export(self, *args, refusal=None, tty=False):
        before = fingerprint(self.state, self.keys)
        output = subprocess.PIPE
        if tty:
            master, output = pty.openpty()
            self.addCleanup(os.close, master)
            self.addCleanup(os.close, output)
        result = subprocess.run([sys.executable, "-B", "-c", LAUNCH, "export", *args], env=self.env,
                                stdout=output, stderr=subprocess.PIPE, timeout=30)
        self.assertTrue(before == fingerprint(self.state, self.keys), "source changed")
        self.assertEqual(result.returncode, 2 if refusal else 0, result.stderr.decode())
        if refusal or "--check" in args:
            self.assertFalse(result.stdout)
        if isinstance(refusal, str):
            self.assertEqual(result.stderr.decode(), refusal + "\n")
        return result

    def payload(self):
        from netops.export_format import open_export
        key = base64.b64decode((self.keys / "state.key").read_bytes())
        return open_export(self.export().stdout, key)[1]

    def test_disabled(self):
        payload = self.payload()
        self.assertEqual(payload["roles"], ["auditor", "gateway", "helper"])
        self.assertNotIn("admin", payload)
        self.assertIsNone(payload["gateway"]["tokens"]["read"])
        self.assertIsNone(payload["auditor"]["inventory"])
        self.assertIsNone(payload["auditor"]["vault"])

    def test_initial_state_and_check(self):
        self.assertIn(b"0 confirmed", self.export("--check").stderr)
        payload = self.payload()
        self.assertEqual(payload["admin"]["config"], {"version": 1, "devices": {}})
        self.assertIsNone(payload["admin"]["notification"])
        self.journal("""
store.save(dict(status='finished', result='confirmed', change_id='a'*32, device='one', request_id='request-1'))
store.save(dict(status='finished', result='rejected', change_id='b'*32, device='two', request_id='request-2'))
""")
        self.assertIn(b"1 confirmed", self.export("--check").stderr)
        self.assertTrue(self.payload() == payload)

    def test_payload_and_output(self):
        from cryptography import x509
        from cryptography.hazmat.primitives import serialization
        from v1.test_config_block import HOST_KEY, HOST_KEY_PIN
        from v1.test_state_at_rest import auditor_document, vault_document

        helper = {"inventory": {"version": 2, "devices": []}, "vault": vault_document(secrets.token_hex())}
        auditor = auditor_document()
        auditor["inventory"]["devices"][0].update(host_key=HOST_KEY, host_key_fingerprint=HOST_KEY_PIN)
        profile = {k: auditor[k] for k in ("inventory", "vault")}
        delegate = secrets.token_urlsafe(48)
        grant = {"profile": "example", "collect": False}
        admin = {"config": {"version": 1, "notify": {"server": "https://notify.example.invalid"},
                            "devices": {"example": {"platform": "fortios", "address": "192.0.2.1",
                                "host_key_fingerprint": HOST_KEY_PIN, "credential": "example-credential",
                                "check_credential": "reader"}}}, "vault": vault_document(secrets.token_hex()),
                 "notification_topic": "synthetic_topic"}
        admin["vault"]["credentials"]["reader"] = dict(kind="password", login="reader", value=secrets.token_hex())
        for role, doc in (("helper", helper), ("admin", admin), ("auditor", auditor),
                          ("auditor-delegation", {"profiles": {"example": profile},
                                                  "callers": {"reader": dict(grant, token=delegate)}})):
            self.command("configure", role, document=doc)
        self.command("ca", "rotate")
        self.command("token", "rotate", "--scope", "read")
        owner = self.command("token", "show")
        reader = self.command("token", "show", "--scope", "read")
        for relative in ("admin/operations.jsonl", "admin/changes/enrollments/example.json",
                         "helper/snapshots/history", "helper/baseline", "gateway/audit/old.jsonl"):
            path = self.state / relative
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(b"EXCLUDED")
        backup_key = secrets.token_hex(16).encode()
        key_file = self.state / "helper/fortiadc-backup.key"
        key_file.write_bytes(backup_key)
        self.env["NETOPS_FORTIADC_BACKUP_KEY_FILE"] = str(key_file)
        payload = self.payload()
        raw = json.dumps(payload).encode()
        self.assertFalse(backup_key in raw)
        self.assertFalse(b"EXCLUDED" in raw or delegate.encode() in raw or self.keys.joinpath("state.key").read_bytes().strip() in raw)
        from test_export_format import example
        schema = example()
        self.assertEqual(set(payload), set(schema))
        self.assertEqual(payload["schema"], schema["schema"])
        self.assertEqual(payload["roles"], schema["roles"])
        for role in payload["roles"]:
            self.assertEqual(set(payload[role]), set(schema[role]))
        self.assertTrue(payload["helper"] == dict(helper, files={}))
        self.assertTrue(payload["admin"] == dict(config=admin["config"], vault=admin["vault"],
                                                  notification="NTFY_TOPIC=synthetic_topic\n"))
        self.assertTrue(payload["auditor"] == dict(auditor, suppressions=[],
                                                   delegated={"example": dict(profile, suppressions=[])}))
        gw = payload["gateway"]
        settings = json.loads((self.state / "gateway/config.json").read_bytes())
        self.assertEqual(gw["settings"], {k: settings[k] for k in ("server_name", "external_port", "admin_enabled", "audit")})
        self.assertTrue(gw["tokens"] == {"owner": owner.decode(), "read": reader.decode()})
        self.assertTrue(gw["auditor_delegation"] == {hashlib.sha256(delegate.encode()).hexdigest(): dict(grant, caller="reader")})
        self.assertEqual(len(gw["retired_cas"]), 1)
        for ca in [gw["ca"], *gw["retired_cas"].values()]:
            self.assertEqual(set(ca), {"certificate_pem", "key_pem"})
            cert = x509.load_pem_x509_certificate(ca["certificate_pem"].encode())
            key = serialization.load_pem_private_key(ca["key_pem"].encode(), password=None)
            self.assertEqual(cert.public_key(), key.public_key())
        result = self.export()
        self.assertIn(hashlib.sha256(result.stdout).hexdigest().encode(), result.stderr)
        protected = [entry["value"].encode() for doc in (admin, auditor, helper)
                     for entry in doc["vault"]["credentials"].values()] + [owner, reader]
        self.assertFalse(any(value in result.stderr for value in protected))
        self.assertFalse(any(value in result.stdout for value in protected))
        self.assertTrue(self.payload() == payload)

    def test_check_validates_payload(self):
        inventory = self.state / "helper/inventory.json"
        inventory.write_text(json.dumps({"version": 2, "devices": [], "history": []}))
        for args in (("--check",), ()):
            self.export(*args, refusal="Invalid NetOps export payload: check inventory against schema 1.")

    def test_unreadable_suppressions_refuse_export(self):
        from netops.files import UIDS, write_private

        path = self.state / "auditor/waivers.json"
        self.env["NETOPS_AUDITOR_SUPPRESSIONS"] = str(path)
        refusal = "Export refused: cannot read the private auditor state. Nothing was written."
        self.export(refusal=refusal)
        write_private(path, b'{"version":"invalid-private-value"}', UIDS["auditor"])
        self.export("--check", refusal=refusal)
        self.export(refusal=refusal)

    def journal(self, program):
        subprocess.run([sys.executable, "-B", "-c",
                        "from netops.files import STATE, UIDS\nfrom netops.bootstrap import demote\n"
                        "from netops_admin.state import Store\ndemote(UIDS['admin'])\n"
                        "store = Store(STATE / 'admin/changes')\n" + program],
                       check=True, env=self.env, timeout=30)

    def test_blocks(self):
        for reason in ("unknown", "revert-failed", "foreign change"):
            with self.subTest(reason=reason):
                self.journal(f"store.block('removed', None, {reason!r})")
                self.export(refusal=BLOCKED.format(device="removed", reason=reason))

    def test_all_problems(self):
        self.journal("""
store.save(dict(status='running', change_id='a'*32, device='one', request_id='request-1'))
store.save(dict(status='running', change_id='b'*32, device='two', request_id='request-2',
                safeguard={'fire_at': 'pending'}, steps=[{'step': 'safeguard_verified'}]))
store.block('other', None, 'administrator table')
""")
        expected = [UNFINISHED.format(device="one", operation="a"*32),
                    UNFINISHED.format(device="two", operation="b"*32),
                    ARMED.format(device="two", operation="b"*32),
                    BLOCKED.format(device="other", reason="administrator table")]
        for args in ((), ("--check",)):
            self.export(*args, refusal="\n".join(expected))

    def test_lock(self):
        self.command("configure", "auditor", document={"tenant": "default", "catalog": "fortios"})
        for name in ("gateway/instance.lock", "auditor/store.lock"):
            with (self.state / name).open("rb") as stream:
                fcntl.flock(stream, fcntl.LOCK_EX)
                self.export(refusal=BUSY)

    def test_old_volumes_refused_before_lock_or_export(self):
        from netops import __version__

        self.assertEqual(__version__, distribution("netops").version)
        previous, candidate = transfer_versions(__version__)
        advice = f"Using NetOps image {previous}, run netops export --check, then netops export.".encode()
        path = self.state / "gateway/config.json"
        settings = json.loads(path.read_bytes())
        (self.state / "gateway/instance.lock").unlink()
        older, _ = transfer_versions(previous)
        for version in (*transfer_versions(older), previous):
            path.write_text(json.dumps(dict(settings, product_version=version)))
            for args in ((), ("--check",)):
                with self.subTest(version=version, args=args):
                    result = self.export(*args, refusal=True)
                    self.assertIn(advice, result.stderr)
                    self.assertIn(f"empty NetOps {candidate} instance".encode(), result.stderr)
                    self.assertIn(b"docs/transfer.md", result.stderr)
                    self.assertNotIn(b"Start NetOps", result.stderr)

    def test_future_volume_refused_without_transfer_advice(self):
        series, patch = distribution("netops").version.rsplit(".", 1)
        path = self.state / "gateway/config.json"
        settings = json.loads(path.read_bytes())
        settings["product_version"] = f"{series}.{int(patch) + 1}"
        path.write_text(json.dumps(settings))
        (self.state / "gateway/instance.lock").unlink()
        for args in ((), ("--check",)):
            with self.subTest(args=args):
                result = self.export(*args, refusal=True)
                self.assertIn(b"Use the matching release.", result.stderr)
                self.assertNotIn(b"netops export", result.stderr)

    def test_current_state_missing_lock(self):
        (self.state / "gateway/instance.lock").unlink()
        self.export(refusal="Export refused: the instance lock is missing. Start NetOps once, then stop it.")

    def test_bad_keys(self):
        from netops import state_key
        path = self.keys / "state.key"
        path.unlink()
        for content, message in ((None, state_key.MISSING_ENCRYPTED), (b"x", state_key.INVALID),
                                 (base64.b64encode(os.urandom(32)), state_key.MISMATCH)):
            if content:
                path.write_bytes(content)
                path.chmod(0o600)
            self.export(refusal=message.format(path=path))

    def test_terminal(self):
        self.export(tty=True, refusal="Export refused: the export is binary; redirect the output to a file, "
                    "for example: docker compose run --rm -T netops export > netops.export")

    def test_broken_vault_is_not_exported_or_echoed(self):
        (self.state / "helper/vault.json").write_bytes(b"PRIVATE")
        self.export(refusal="Export refused: cannot read the private helper state. Nothing was written.")


class TransferVersionTests(unittest.TestCase):
    candidate = distribution("netops").version
    series, patch = candidate.rsplit(".", 1)
    previous = f"{series}.{int(patch) - 1}"
    sample = "1.0.22"  # Fixed export used by the offline transfer check.

    def test_supported_pairs(self):
        releases = (f"{self.series}.{number}" for number in range(23, int(self.patch) + 1))
        for source, target in pairwise(releases):
            with self.subTest(source=source, target=target):
                self.assertEqual(transfer_versions(target), (source, target))

    def test_older_sample_is_independent(self):
        check_transfer(self.previous, self.candidate, self.candidate, sample=self.sample, expected_sample=self.sample)

    def test_wrong_predecessor(self):
        with self.assertRaisesRegex(SystemExit, f"Expected a NetOps {re.escape(self.previous)} export"):
            check_transfer(self.sample, self.candidate, self.candidate, sample=self.sample, expected_sample=self.sample)

    def test_wrong_candidate(self):
        with self.assertRaisesRegex(SystemExit, f"NetOps {re.escape(self.candidate)} candidate"):
            check_transfer(self.previous, self.candidate, self.previous, sample=self.sample, expected_sample=self.sample)

    def test_wrong_sample(self):
        with self.assertRaisesRegex(SystemExit, "sample"):
            check_transfer(self.previous, self.candidate, self.candidate, sample=self.previous, expected_sample=self.sample)
