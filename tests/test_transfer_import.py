"""Exercise the shared import with the schema 1 fixture and real Auditor store."""
from contextlib import redirect_stdout
from functools import partial
import hashlib
import io
import json
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest

import test_import as harness
from test_export_format import example
from netops import auditor_delegation, files, import_state, init
from netops.audit import audit_limits
from netops.state import validate_syslog_host
from netops_admin.import_state import enrollment_option
from netops_auditor import store, suppressions
from netops_core import __version__, transfer_export, transfer_import as transfer


class DirectoryTarget:
    """A single file per role lets the test exercise actual rename and rollback."""
    def __init__(self, state):
        self.state = state
        self.order = []

    def prepare(self, rollback):
        self.state.mkdir()
        rollback.callback(self.state.rmdir)

    def stage(self, role, data, rollback):
        self.order.append(role)
        path = self.state / (role + ".stage")
        path.touch()
        rollback.callback(path.unlink, missing_ok=True)
        return path, [["edge", "fortios"]] if role == "admin" else None

    def publish(self, stage, rollback):
        path = stage.rename(stage.with_suffix(""))
        rollback.callback(path.unlink)
        self.order.append("publish " + path.name)

    def publish_grants(self, data, rollback):
        path = self.state / auditor_delegation.CONFIG_NAME
        files.write_private(path, data)
        rollback.callback(path.unlink)

    def commit(self, settings, rollback):
        path = self.state / "config.json"
        files.write_private(path, json.dumps(settings).encode())
        rollback.callback(path.unlink)


class TransferTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.target = DirectoryTarget(self.root / "state")
        self.payload = example()

    def apply(self, check=False):
        validate = partial(transfer.check_gateway, validate_name=init.validate_name, audit_limits=audit_limits,
                           validate_limits=init.validate_limits, validate_syslog_host=validate_syslog_host,
                           check_syslog_ca=self.fail, check_ca=import_state._check_ca, delegation=auditor_delegation)
        return transfer.apply_payload(self.payload, check_payload=transfer_export.check_payload,
                                      validate_gateway=validate, target=self.target, check=check)

    def test_invalid_field_refused_before_writing(self):
        self.payload["helper"]["files"] = {"unexpected": True}
        with self.assertRaises(transfer.ImportRefused) as refused:
            self.apply(check=True)
        self.assertEqual(str(refused.exception),
                         "Import refused: Invalid NetOps export payload: check helper.files against schema 1. "
                         "Nothing was written.")
        self.assertFalse(self.target.state.exists())

    def test_preflight_and_token_collision(self):
        self.assertEqual(self.apply(check=True).pending, [])
        tokens = self.payload["gateway"]["tokens"]
        tokens["read"] = tokens["owner"]
        with self.assertRaisesRegex(transfer.ImportRefused, "distinct"):
            self.apply(check=True)
        self.assertFalse(self.target.state.exists())

    def test_publish_after_staging_and_summary_parity(self):
        report = self.apply()
        roles = list(files.UIDS)
        self.assertEqual(self.target.order, roles + ["publish " + role for role in roles])
        self.assertEqual(report.pending, [("edge", "fortios")])
        settings = json.loads((self.target.state / "config.json").read_text())
        self.assertEqual(settings["product_version"], __version__)
        self.assertTrue(json.loads((self.target.state / auditor_delegation.CONFIG_NAME).read_text())
                        == self.payload["gateway"]["auditor_delegation"])
        args = (dict(schema=1, product_version="1.0.22", created="2026-01-01T00:00:00Z"),
                self.payload, report, "0" * 64)
        # Exact stdout of the two 1.0.23 reports with a fixed key path.
        for check, expected in (
                (True, "14b22087abdfd2307b56f3ba4b07c0651b61012ade5ea96d70b0d97856609181"),
                (False, "b533e07e3cad274d7fedc3224a1c362b91ac510fad5c12e7426bc78da61654f9")):
            with redirect_stdout(io.StringIO()) as actual:
                transfer.summary(*args, check=check, enrollment_option=enrollment_option, key_path=lambda: "/state.key")
            self.assertEqual(hashlib.sha256(actual.getvalue().encode()).hexdigest(), expected)

    def test_failure_after_commit_removes_published_files(self):
        class FailingTarget(DirectoryTarget):
            def commit(self, settings, rollback):
                super().commit(settings, rollback)
                raise OSError("sync failed")

        self.target = FailingTarget(self.target.state)
        with self.assertRaisesRegex(OSError, "sync failed"):
            self.apply()
        self.assertEqual(list(self.root.iterdir()), [])

    def test_disabled_admin(self):
        del self.payload["admin"]
        self.payload["roles"].remove("admin")
        self.payload["gateway"]["settings"]["admin_enabled"] = False
        self.assertEqual(self.apply().pending, [])
        self.assertNotIn("admin", self.target.order)

    def test_admin_document_and_order(self):
        documents = []

        def save(document):
            documents.append(document)
            return SimpleNamespace(devices={name: SimpleNamespace(platform=name) for name in ("linux", "exos")})

        admin = self.payload["admin"]
        admin["notification"] = "NTFY_TOPIC=example\n"
        self.assertEqual(transfer.restore_admin(admin, save_empty=self.fail, save_role=save),
                         [("exos", "exos"), ("linux", "linux")])
        self.assertEqual(documents[0]["notification_topic"], "example")
        admin["notification"] = "invalid"
        with self.assertRaisesRegex(ValueError, "Invalid Admin notification"):
            transfer.restore_admin(admin, save_empty=self.fail, save_role=save)

    def test_helper(self):
        saved = []
        transfer.restore_helper(self.payload["helper"], save_role=saved.append,
                                write_pseudonym_root=lambda: saved.append("root"))
        self.assertEqual(list(saved[0]), ["inventory", "vault"])
        self.assertEqual(saved[1], "root")
        with self.assertRaisesRegex(ValueError, "Unexpected Helper files"):
            transfer.restore_helper({"files": ["extra"]}, save_role=self.fail, write_pseudonym_root=self.fail)

    def test_auditor_profiles_and_baseline(self):
        def restore(path, rows):
            with store.Store(path) as database:
                transfer.restore_baseline(database, rows, check_text=store._checked_text,
                                          check_moment=store._checked_moment, store_error=store.StoreError)

        def prepare(directory, profiles):
            for name in profiles:
                (directory / name).mkdir(parents=True)

        auditor = self.payload["auditor"]
        auditor.update(inventory=None, vault=None)
        auditor["baseline"] = [harness.ACCEPTANCE]
        profile = partial(transfer.restore_profile, restore=restore, write_private=files.write_private,
                          suppressions=suppressions)
        transfer.restore_auditor(self.root, auditor, save_auditor=harness.operator.save_auditor,
                                 profile_dir="delegated", prepare_profiles=prepare, restore_profile=profile)
        with store.Store(self.root / "store.sqlite") as database:
            self.assertEqual(database.baseline_fingerprints("default", "edge"), {harness.ACCEPTANCE["fingerprint"]})
            self.assertIsNone(database.last_run("default", "edge"))
        self.assertTrue(suppressions.load(self.root / suppressions.IMPORTED_FILE, auditor["tenant"]))
        for name in auditor["delegated"]:
            self.assertTrue((self.root / "delegated" / name / "store.sqlite").exists())
        with self.assertRaisesRegex(ValueError, r"Invalid baseline\[0\]"):
            restore(self.root / "store.sqlite", [dict(harness.ACCEPTANCE, fingerprint="invalid")])
