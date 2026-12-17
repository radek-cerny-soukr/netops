"""Schema 1 import into a fresh volume, using real role UIDs and synthetic credentials."""
import base64
import contextlib
import copy
import io
from importlib.metadata import PackageNotFoundError, distribution
import json
import os
from pathlib import Path
import secrets
import sqlite3
import subprocess
import sys
import tempfile
import traceback
import unittest
from unittest.mock import patch

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519

try:
    distribution("netops")
except PackageNotFoundError:
    raise unittest.SkipTest("requires the product engine") from None

from netops import (access_tokens, auditor_delegation, bootstrap, certificates, export_format, files, gateway,
                    import_state, init, operator, state_key, state_seal, worker)
from netops_admin.config import load_config
from netops_auditor.findings import fingerprint_of
from netops_auditor.store import Store
from netops_core.hostkey import fingerprint_of as host_pin

# Derived from the configure examples in test_state_at_rest and test_worker_snmp_get.
DEVICE = {"name": "edge", "platform": "fortios", "address": "192.0.2.1", "port": 22,
          "role": "perimeter", "credential": "ro", "host_key_fingerprint": "SHA256:" + "A" * 43,
          "legacy_ssh": None, "helper": None, "auditor": {"channel": "ssh", "source": None,
          "required_sections": ["system global"], "tls_fingerprint": None}}
HELPER = dict(DEVICE, platform="linux", auditor=None, helper={
    "account_role": "read-only", "ssh_platform": "linux", "enabled_queries": ["kernel"],
    "egress": {"addresses": ["192.0.2.1"], "tcp_ports": [22], "udp_ports": [], "tcp_port_ranges": [],
               "udp_port_ranges": [], "allow_icmp": False, "allow_dns": False, "tls_server_names": []}})
ACCEPTANCE = {"tenant": "default", "device": "edge", "rule_id": "example", "object_key": "item",
               "fingerprint": fingerprint_of("example", 1, "default", "edge", "item"),
               "accepted_by": "operator", "accepted_at": "2026-01-01T00:00:00Z", "note": "accepted"}
CONFIGURE = {
    "helper": {"inventory": {"version": 2, "devices": [HELPER]}},
    "admin": {"config": {"version": 1, "devices": {"edge": {
        "address": DEVICE["address"], "platform": "fortios", "credential": "rw",
        "check_credential": "ro", "host_key_fingerprint": DEVICE["host_key_fingerprint"]}},
        "notify": {"server": "https://example.invalid"}}},
    "auditor": {"tenant": "default", "catalog": "fortios", "inventory": {"version": 2, "devices": [DEVICE]}},
}


def volume(base):
    paths = {name: str(base / name) for name in ("NETOPS_STATE_DIR", "NETOPS_RUNTIME_DIR", "NETOPS_STATE_KEY_DIR")}
    for path in paths.values():
        Path(path).mkdir()
    return dict(paths, NETOPS_BIND_IP="127.0.0.1", NETOPS_SERVER_NAME="test.example.invalid", NETOPS_PORT="8443")


def command(env, *args, data=b""):
    result = subprocess.run([sys.executable, "-B", "-m", "netops", *args], env={**os.environ, **env},
                            input=data, capture_output=True, check=False)
    if result.returncode:
        raise AssertionError(f"{args[0]} failed: {result.stderr.decode()}")
    return result.stdout


@unittest.skipUnless(os.geteuid() == 0, "needs container bootstrap capabilities")
class ImportHarness(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        source = Path(cls.enterClassContext(tempfile.TemporaryDirectory()))
        source.chmod(0o711)
        cls.source = volume(source)
        command(cls.source, "init", "--audit", "local", "--accept-local-audit")
        command(cls.source, "token", "rotate", "--scope", "read")
        cls.source_key = Path(cls.source["NETOPS_STATE_KEY_DIR"]) / "state.key"
        cls.original = base64.b64decode(cls.source_key.read_bytes())
        for role, document in copy.deepcopy(CONFIGURE).items():
            document["vault"] = {"version": 2, "credentials": {
                name: {"kind": "password", "login": login, "value": secrets.token_urlsafe(24)}
                for name, login in (("ro", "netops-check"), ("rw", "netops-rw"))}}
            if role == "admin":
                document["notification_topic"] = secrets.token_urlsafe(16)
            command(cls.source, "configure", role, data=json.dumps(document).encode())
        cls.exported = command(cls.source, "export")
        _, cls.template = export_format.open_export(cls.exported, cls.original)

    def setUp(self):
        base = Path(self.enterContext(tempfile.TemporaryDirectory()))
        base.chmod(0o711)
        self.env = volume(base)
        self.state = Path(self.env["NETOPS_STATE_DIR"])
        self.runtime = Path(self.env["NETOPS_RUNTIME_DIR"])
        self.keys = Path(self.env["NETOPS_STATE_KEY_DIR"])
        self.enterContext(patch.dict(os.environ, self.env))
        for module in (import_state, files, bootstrap, init, operator, gateway, state_key, worker, auditor_delegation):
            self.enterContext(patch.object(module, "STATE", self.state))
        for module in (files, bootstrap, state_key):
            self.enterContext(patch.object(module, "RUNTIME", self.runtime))
        self.enterContext(patch.object(state_key, "KEY_DIRECTORY", self.keys))
        self.enterContext(patch.object(certificates, "DIRECTORY", self.state / "gateway"))
        self.payload = copy.deepcopy(self.template)

    def verify_import(self):
        source = state_key.derive(self.original, state_key.STATE_PURPOSE)
        target = state_key.key()
        for role in ("gateway", "admin", "helper", "auditor"):
            name, purpose = ("ca.key", "ca-key") if role == "gateway" else ("vault.json", "vault")
            path = self.state / role / name
            self.assertEqual(path.stat().st_uid, files.UIDS[role])
            sealed = path.read_bytes()
            self.assertTrue(sealed.startswith(state_seal.MAGIC))
            with self.assertRaises(state_seal.SealError):
                state_seal.unseal(sealed, source, purpose)
            raw = state_seal.unseal(sealed, target, purpose)
            if role != "gateway":
                self.assertTrue(json.loads(raw) == self.payload[role]["vault"])
        certificates.verify_pairs()
        leaf = x509.load_pem_x509_certificate((self.state / "gateway/server.pem").read_bytes())
        leaf.verify_directly_issued_by(x509.load_pem_x509_certificate(self.payload["gateway"]["ca"]["certificate_pem"].encode()))
        owner = self.payload["gateway"]["tokens"]["owner"]
        self.assertTrue(gateway.AuditBoundary(None, None).still_authorized(owner))
        self.assertTrue(access_tokens.matches(access_tokens.read_record(self.state), self.payload["gateway"]["tokens"]["read"]))
        admin = self.state / "admin"
        config = load_config(admin / "config.json")
        self.assertEqual(config.state_dir, str(admin / "changes"))
        self.assertEqual(config.audit_file, str(admin / "operations.jsonl"))
        self.assertEqual(config.notify.topic_file, str(admin / "notification.env"))
        self.assertFalse(Path(config.state_dir).exists())
        self.assertFalse(Path(config.audit_file).exists())
        self.as_role("admin", self.admin_cycle, config)
        self.as_role("helper", self.helper_read)

    def as_role(self, role, check, *args):
        uid = files.UIDS[role]
        state_key.provide(uid)
        pid = os.fork()
        if not pid:
            try:
                bootstrap.demote(uid)
                bootstrap.role_environment(role)
                check(*args)
            except BaseException as error:
                traceback.print_tb(error.__traceback__)
                print(type(error).__name__, file=sys.stderr)
                os._exit(1)
            os._exit(0)
        self.assertEqual(os.waitpid(pid, 0)[1], 0, role)

    def admin_setup(self, config):
        from fake_fortios import FakeFortiOS
        from netops_admin import execute
        from netops_admin.request import parse_request
        device = FakeFortiOS()
        runtime = execute.Runtime(config, lambda _: device, notifier=lambda _: "sent",
                                  sleep=device.advance, require_export=False)
        request = parse_request(json.dumps({"table": "firewall address", "op": "create", "key": "new-host",
                                "changes": {"subnet": "192.0.2.30/32"}, "reason": "add host",
                                "user_request": "create a host address", "request_id": "request-example"}).encode())
        return device, runtime, request

    def admin_cycle(self, config):
        from approved_apply import approved_apply
        from netops_admin import enrollment, execute
        from netops_admin.errors import Rejected
        device, runtime, request = self.admin_setup(config)
        self.assertIsNone(runtime.store.enrollment("edge"))
        with self.assertRaisesRegex(Rejected, "enroll") as refused:
            approved_apply(runtime, "edge", request)
        self.assertEqual(refused.exception.reason_codes, ["enrollment_required"])
        self.assertFalse(device.applied_blocks)
        self.assertEqual(enrollment.run(runtime, "edge", "192.0.2.254/32")["enrollment"], "valid")
        self.assertIsNotNone(runtime.store.enrollment("edge"))
        preview = execute.preview(runtime, "edge", request)
        self.assertEqual(preview["result"], "ready")
        record = execute.apply(runtime, "edge", request, expected_plan_sha256=preview["plan_sha256"])
        self.assertEqual(record["result"], "confirmed")
        self.assertIn("new-host", device.addresses)
        self.assertEqual(execute.undo(runtime, record["change_id"], "restore")["result"], "confirmed")
        self.assertNotIn("new-host", device.addresses)

    def helper_read(self):
        from netops_core.audit import Recorder
        from netops_helper import audit, engine, proxy
        from netops_helper.auth import TargetAuth
        # A prior test may have imported Helper before this fork set the role environment.
        path = Path(os.environ["NETOPS_HELPER_AUDIT_PATH"])
        self.assertEqual(path, self.state / "helper/operations.jsonl")
        with patch.object(audit, "_RECORDER", Recorder(path, "helper")), \
                patch.object(proxy, "INVENTORY", self.state / "helper/inventory.json"):
            bridge = worker.HelperBridge().proxy
            device, section, vault = bridge._target("edge")
            context = bridge._auth_context(device, section, vault.credential(device.credential), None, "ssh_read")
            auth = TargetAuth.decode("edge", context)
            # Derived from the existing Ubuntu scenario in test_linux_real_output.
            with patch.object(engine, "read_from_device", return_value=(0, "Linux host01 6.8.0-147-generic #1 SMP x86_64 GNU/Linux\n")) as ssh:
                result = engine.ssh_read(auth, "linux", "kernel", {}, 0, 16000)
            self.assertTrue(result["ok"])
            self.assertEqual(ssh.call_args.args[-1], "uname -a")
            self.assertIn("6.8.0-147-generic", result["untrusted_device_output"])
            records = [json.loads(line) for line in path.read_bytes().splitlines()]
            self.assertEqual([row["status"] for row in records if row["event"] == "ssh_read"], ["started", "ok"])


class ImportTests(ImportHarness):
    def test_import(self):
        report = import_state.apply_payload(self.payload)
        self.assertIn(("edge", "fortios"), report.pending)
        self.verify_import()
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            import_state.summary({"schema": 1, "product_version": "1.0.22", "created": "2026-01-01T00:00:00Z"},
                                 self.payload, report, "0" * 64, check=False)
        self.assertIn("edge (fortios): netops admin enroll --device edge --probe", output.getvalue())
        self.assertNotIn(self.payload["gateway"]["tokens"]["owner"], output.getvalue())

    def test_check_does_not_prepare_volume(self):
        import_state.apply_payload(self.payload, check=True)
        for directory in (self.keys, self.state, self.runtime):
            self.assertFalse(list(directory.iterdir()))

    def test_final_sync_failure_rolls_back_published_files(self):
        sync = os.fsync
        marker = self.state / "gateway/config.json"
        def fail_after_publish(fd):
            if marker.exists():
                raise OSError("injected final directory sync failure")
            return sync(fd)
        with patch.object(os, "fsync", fail_after_publish):
            self.refused("Import failed while writing")

    def test_empty_stdin(self):
        with patch.object(sys, "stdin", io.TextIOWrapper(io.BytesIO())):
            with self.assertRaisesRegex(import_state.ImportRefused, "no export on standard input"):
                import_state.main(None)

    def test_baseline_excludes_source_run(self):
        self.payload["auditor"]["baseline"] = [dict(ACCEPTANCE, run_id=99)]
        with self.assertRaisesRegex(export_format.ExportFormatError, "Auditor baseline"):
            export_format.seal(self.payload, self.original)

    def test_delegation_and_suppressions(self):
        from test_export_format import example
        auditor = self.payload["auditor"]
        auditor["baseline"] = [ACCEPTANCE]
        profile = copy.deepcopy({name: auditor[name] for name in ("inventory", "vault", "suppressions", "baseline")})
        public = ed25519.Ed25519PrivateKey.generate().public_key().public_bytes(
            serialization.Encoding.OpenSSH, serialization.PublicFormat.OpenSSH).decode()
        profile["inventory"]["devices"][0].update(host_key=public, host_key_fingerprint=host_pin(public.split()[1]))
        row = dict(example()["auditor"]["suppressions"][0], device="edge", rule_id="example",
                   object_key="item", fingerprint=ACCEPTANCE["fingerprint"])
        profile["suppressions"] = [row]
        auditor["delegated"]["profile"] = profile
        digest = auditor_delegation.digest(secrets.token_bytes(48))
        self.payload["gateway"]["auditor_delegation"][digest] = {"caller": "example", "profile": "profile", "collect": True}
        import_state.apply_payload(self.payload)
        self.assertTrue(auditor_delegation.lookup(digest).collect)

        def verify_scope():
            from netops_auditor import mcp_server
            store = self.state / "auditor/store.sqlite"
            mcp_server.configure({"NETOPS_AUDITOR_STORE": str(store), "NETOPS_AUDITOR_TENANT": "default",
                                  "NETOPS_AUDITOR_CATALOG": "fortios"})
            delegated = mcp_server.Delegation(store.parent / "delegated/profile/store.sqlite", frozenset({"edge"}), None)
            self.assertFalse(mcp_server.suppressions())
            with mcp_server.delegation_scope(delegated):
                suppression, = mcp_server.suppressions()
                self.assertEqual(suppression.fingerprint, row["fingerprint"])
                self.assertFalse(suppression.is_active(suppression.expires))
            self.assertFalse(mcp_server.suppressions())

        self.as_role("auditor", verify_scope)
        _, again = export_format.open_export(command(self.env, "export"), state_key.master())
        self.assertTrue(again["auditor"] == auditor)
        for directory in ("auditor", "auditor/delegated/profile"):
            path = self.state / directory / "store.sqlite"
            with Store(path) as store:
                self.assertEqual(store.baseline_fingerprints("default", "edge"), {ACCEPTANCE["fingerprint"]})
                self.assertIsNone(store.last_run("default", "edge"))
            with contextlib.closing(sqlite3.connect(path)) as db:
                self.assertFalse(db.execute("PRAGMA foreign_key_check").fetchall())
                self.assertEqual(db.execute("SELECT COUNT(*) FROM findings").fetchone()[0], 0)

    def test_reexport_before_start(self):
        import_state.apply_payload(self.payload)
        command(self.env, "export", "--check")

    def test_dirty(self):
        for name in ("helper/old", "gateway/config.json", "gateway/ca.pem"):
            path = self.state / name
            path.parent.mkdir(exist_ok=True)
            path.touch()
            with self.assertRaisesRegex(import_state.ImportRefused, "not empty"):
                import_state.apply_payload(self.payload)
            self.assertTrue(path.exists())
            path.unlink()
            path.parent.rmdir()
        self.assertFalse(list(self.keys.iterdir()))

    def refused(self, message):
        with self.assertRaisesRegex(import_state.ImportRefused, message):
            import_state.apply_payload(self.payload)
        self.assertFalse(list(self.state.iterdir()))
        self.assertFalse(list(self.keys.iterdir()))

    def test_vault_validation_value_error_is_private(self):
        from netops_core import vault

        marker = "SYNTHETIC_VALIDATION_MARKER"
        validate = vault._credential

        def reject_marker(path, name, entry):
            if entry["value"] == marker:
                raise ValueError("invalid input: " + entry["value"])
            return validate(path, name, entry)

        with patch.object(vault, "_credential", reject_marker):
            for role in ("helper", "auditor", "admin"):
                with self.subTest(role=role):
                    self.payload = copy.deepcopy(self.template)
                    self.payload[role]["vault"]["credentials"]["ro"]["value"] = marker
                    with self.assertRaises(import_state.ImportRefused) as refused:
                        import_state.apply_payload(self.payload)
                    self.assertFalse(list(self.state.iterdir()))
                    self.assertFalse(list(self.keys.iterdir()))
                    self.assertFalse(any(path.is_file() for path in self.runtime.rglob("*")))
                    self.assertNotIn(marker, str(refused.exception))
                    self.assertEqual(str(refused.exception),
                                     f"Import refused: {role}: Invalid role configuration. Nothing was written.")

    def test_public_staging_diagnostics(self):
        auditor = self.payload["auditor"]
        auditor["baseline"] = [dict(ACCEPTANCE, fingerprint="invalid")]
        self.refused(r"auditor: Invalid baseline\[0\]")
        auditor["baseline"] = []

        profile = copy.deepcopy({name: auditor[name] for name in ("inventory", "vault", "suppressions")})
        profile["inventory"]["devices"] = []
        auditor["delegated"]["profile"] = profile
        self.refused("auditor: Invalid Auditor delegation profile, inventory or vault")
        auditor["delegated"].clear()

        self.payload["admin"]["notification"] = "invalid"
        self.refused("admin: Invalid Admin notification")

    def test_rollback_last_role(self):
        self.payload["admin"]["vault"]["credentials"]["rw"]["kind"] = "invalid"
        self.refused("admin: .*vault")
        files.write_private(state_key.key_path(), base64.b64encode(secrets.token_bytes(32)))
        original = state_key.master()
        with self.assertRaisesRegex(import_state.ImportRefused, "admin: .*vault"):
            import_state.apply_payload(self.payload)
        self.assertTrue(original == state_key.master())
        self.assertFalse(list(self.state.iterdir()))

    def test_auditor_bad_reference(self):
        self.payload["auditor"]["inventory"]["devices"][0]["credential"] = "missing"
        self.refused(r"auditor: .*inventory.devices\[0\].credential")

    def test_missing_role_cannot_publish(self):
        del self.payload["helper"]
        self.refused("top-level fields")

    def test_delegation_token_collision(self):
        digest = auditor_delegation.digest(self.payload["gateway"]["tokens"]["owner"].encode())
        self.payload["gateway"]["auditor_delegation"][digest] = {"caller": "example", "profile": "profile", "collect": True}
        self.payload["auditor"]["delegated"]["profile"] = {key: self.payload["auditor"][key]
                                                              for key in ("inventory", "vault", "suppressions")}
        self.refused("gateway: .*token")

    def test_invalid_syslog_ca_is_refused_before_staging(self):
        gateway = self.payload["gateway"]
        gateway["settings"]["audit"].update(mode="syslog", host="logs.example.invalid", port=6514,
                                             ca_file="/old/syslog-ca.pem")
        gateway["syslog_ca_pem"] = "invalid certificate"
        self.refused("gateway: Invalid server name, port, Admin or audit settings")
        self.assertFalse(list(self.runtime.iterdir()))

    def test_existing_key_and_syslog(self):
        files.write_private(state_key.key_path(), base64.b64encode(secrets.token_bytes(32)))
        original = state_key.master()
        g = self.payload["gateway"]
        g["settings"]["audit"].update(mode="syslog", host="logs.example.invalid", port=6514, ca_file="/old/syslog-ca.pem")
        g["syslog_ca_pem"] = g["ca"]["certificate_pem"]
        import_state.apply_payload(self.payload)
        self.assertTrue(original == state_key.require(self.state))
        settings = json.loads((self.state / "gateway/config.json").read_bytes())
        self.assertEqual(settings["audit"]["ca_file"], str(self.state / "gateway/syslog-ca.pem"))
        self.assertEqual((self.state / "gateway/syslog-ca.pem").read_text(), g["syslog_ca_pem"])
        self.assertEqual(settings["server_name"], g["settings"]["server_name"])
        self.assertEqual(settings["external_port"], g["settings"]["external_port"])
        root = Path(self.source["NETOPS_STATE_DIR"]) / "helper" / init.PSEUDONYM_ROOT_FILE
        self.assertTrue(root.read_bytes() != (self.state / "helper" / init.PSEUDONYM_ROOT_FILE).read_bytes())

    def test_invalid_suppression(self):
        from test_export_format import example
        row = example()["auditor"]["suppressions"][0]
        self.payload["auditor"]["suppressions"] = [dict(row, expires=row["created"])]
        self.refused("auditor: .*suppression")

    def test_gateway_rejections(self):
        gateway = self.payload["gateway"]
        gateway["tokens"]["read"] = gateway["tokens"]["owner"]
        self.refused("gateway: .*token")
        gateway["tokens"]["read"] = None
        gateway["ca"]["key_pem"] = ""
        self.refused("gateway: .*CA")

    def test_initial_defaults_and_retired_ca(self):
        g = self.payload["gateway"]
        g["retired_cas"] = {"retired-ca-123": g["ca"]}
        g["tokens"]["read"] = None
        self.payload["admin"] = {"config": {"version": 1, "devices": {}},
                                 "vault": {"version": 2, "credentials": {}}, "notification": None}
        self.payload["auditor"].update(inventory=None, vault=None, suppressions=[])
        self.assertFalse(import_state.apply_payload(self.payload).pending)
        self.assertFalse((self.state / "gateway/token-read").exists())
        self.assertTrue(state_seal.is_sealed((self.state / "gateway/retired-ca-123/ca.key").read_bytes()))

    def test_disabled_admin(self):
        self.payload.pop("admin")
        self.payload["roles"].remove("admin")
        self.payload["gateway"]["settings"]["admin_enabled"] = False
        self.assertFalse(import_state.apply_payload(self.payload).pending)
        self.assertFalse(list((self.state / "admin").iterdir()))

    def test_source_file(self):
        self.assertTrue(import_state.read_source_key(self.source_key) == self.original)
        path = self.keys / "source"
        path.write_bytes(b"x" * 257)
        with self.assertRaisesRegex(import_state.ImportRefused, "regular file"):
            import_state.read_source_key(path)
        path.write_bytes(self.source_key.read_bytes())
        path.chmod(0o644)
        with contextlib.redirect_stderr(io.StringIO()) as errors:
            self.assertTrue(import_state.read_source_key(path) == self.original)
        self.assertIn("readable by group", errors.getvalue())
        path.unlink()
        path.symlink_to(self.source_key)
        with self.assertRaisesRegex(import_state.ImportRefused, "regular file"):
            import_state.read_source_key(path)
        with self.assertRaisesRegex(import_state.ImportRefused, "outside"):
            import_state.read_source_key(self.state / "source")
