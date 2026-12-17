import asyncio
import contextlib
import copy
import fcntl
import io
import stat
import sys
import tempfile
from datetime import datetime, timedelta, timezone
from contextlib import ExitStack
import json
import os
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from starlette.applications import Starlette

from netops import access_tokens, audit, certificates, cli, files, gateway, init, operator, state, state_seal
from netops_core import files as core_files
from netops.files import MAX_MESSAGE, UIDS, write_private
from start_support import StartFixture
import state_key_support

setUpModule, tearDownModule = state_key_support.module_fixture()


class AdmissionBoundaryReached(Exception):
    pass


class SemanticAdmission(StartFixture):
    def setUp(self):
        super().setUp()
        write_private(self.root / "helper/pseudonym.key", os.urandom(32))
        self.audit_directory = self.path.parent / "audit"
        self.audit_directory.mkdir(mode=0o700)
        self.rejections = self.audit_directory / "rejections.json"
        write_private(self.path.parent / "instance.lock", b"", UIDS["gateway"])

    def settings_for(self, mode, **audit_changes):
        result = copy.deepcopy(self.settings)
        result["audit"]["mode"] = mode
        if mode == "syslog":
            result["audit"].update(host="collector.example.invalid", port=6514)
        result["audit"].update(audit_changes)
        return result

    def snapshot_counts(self, **changes):
        counts = {"authentication_required": 0, "https_required": 0}
        counts.update(changes)
        return {"counts": counts, "first": None, "last": None, "extra_preserved": True}

    def put_rejections(self, value):
        data = value if isinstance(value, bytes) else json.dumps(value).encode()
        write_private(self.rejections, data, UIDS["gateway"], replace=self.rejections.exists())

    def readonly(self, action):
        before = self.snapshot()
        with patch.object(files, "write_private", wraps=files.write_private) as writing, \
             patch.object(Path, "mkdir", autospec=True) as creating, \
             patch.object(audit, "Audit") as constructor:
            try:
                return action()
            finally:
                writing.assert_not_called()
                creating.assert_not_called()
                constructor.assert_not_called()
                self.assertEqual(self.snapshot(), before, "readonly admission changed existing state")

    def admits(self, description, action):
        try:
            return action()
        except (ValueError, OSError) as exc:
            self.fail(description + " was refused: " + type(exc).__name__ + ": " + str(exc))

    def test_check_start_refuses_invalid_audit_limits_in_both_modes(self):
        cases = [("budget_bytes", MAX_MESSAGE * 4 - 1, "Invalid audit disk budget or retention"),
                 ("segment_bytes", MAX_MESSAGE - 1, "Invalid audit disk budget or retention"),
                 ("segment_bytes", MAX_MESSAGE * 4 + 1, "Invalid audit disk budget or retention"),
                 ("retention_seconds", 0, "Invalid audit disk budget or retention"),
                 ("budget_bytes", "not-a-number", "invalid literal")]
        for mode in ("local", "syslog"):
            self.readonly(lambda: self.admits("Valid " + mode + " audit limits",
                                              lambda: init.check_start(self.settings_for(mode), self.root)))
            for name, value, message in cases:
                with self.subTest(mode=mode, setting=name, value=value):
                    settings = self.settings_for(mode, **{name: value})
                    with self.assertRaisesRegex(ValueError, message):
                        self.readonly(lambda: init.check_start(settings, self.root))

    def test_check_start_preserves_audit_defaults_and_int_conversions(self):
        cases = [{}, {"budget_bytes": str(MAX_MESSAGE * 4), "segment_bytes": str(MAX_MESSAGE),
                      "retention_seconds": "1"},
                 {"budget_bytes": MAX_MESSAGE * 4, "segment_bytes": MAX_MESSAGE, "retention_seconds": True}]
        for mode in ("local", "syslog"):
            for values in cases:
                with self.subTest(mode=mode, values=values):
                    settings = self.settings_for(mode)
                    settings["audit"] = {"mode": mode, **({"host": "collector.example.invalid", "port": 6514} if mode == "syslog" else {}), **values}
                    self.readonly(lambda: self.admits("Default or converted audit settings",
                                                      lambda: init.check_start(settings, self.root)))

    def test_check_start_refuses_invalid_rejection_snapshot_in_both_modes(self):
        cases = [(self.snapshot_counts(authentication_required=True), "Invalid rejection summary"),
                 (self.snapshot_counts(https_required=-1), "Invalid rejection summary"),
                 (self.snapshot_counts(authentication_required=9223372036854775808), "Invalid rejection summary"),
                 (b'{"counts":', None)]
        for mode in ("local", "syslog"):
            self.put_rejections(self.snapshot_counts())
            self.readonly(lambda: self.admits("Valid " + mode + " rejection snapshot",
                                              lambda: init.check_start(self.settings_for(mode), self.root)))
            for data, message in cases:
                with self.subTest(mode=mode, data=data):
                    self.put_rejections(data)
                    with self.assertRaises(ValueError) as caught:
                        self.readonly(lambda: init.check_start(self.settings_for(mode), self.root))
                    if message is not None:
                        self.assertEqual(str(caught.exception), message)

    def test_check_start_admits_valid_or_absent_rejection_snapshots_readonly(self):
        for mode in ("local", "syslog"):
            for value in (None, self.snapshot_counts(), self.snapshot_counts(https_required=9223372036854775807)):
                with self.subTest(mode=mode, value=value):
                    if self.rejections.exists():
                        self.rejections.unlink()
                    if value is not None:
                        self.put_rejections(value)
                    self.readonly(lambda: self.admits("Valid or absent rejection snapshot",
                                                      lambda: init.check_start(self.settings_for(mode), self.root)))

    def test_rejection_snapshot_read_uses_gateway_owner_not_caller_uid(self):
        snapshot = self.snapshot_counts()
        self.put_rejections(snapshot)
        gateway_owner = UIDS["gateway"]
        caller_uid = 0 if gateway_owner != 0 else 1
        self.assertEqual(self.rejections.stat().st_uid, gateway_owner)
        self.assertNotEqual(caller_uid, gateway_owner)
        self.assertEqual(json.loads(self.rejections.read_bytes()), snapshot)
        identity = self.rejections.stat()
        original = core_files.check_regular
        for mode in ("local", "syslog"):
            with self.subTest(mode=mode):
                observed = []
                def checking(descriptor, owner=None, *, reader_group=None):
                    info = os.fstat(descriptor)
                    if (info.st_dev, info.st_ino) == (identity.st_dev, identity.st_ino):
                        observed.append(owner)
                        self.assertEqual(owner, gateway_owner,
                                         "rejection snapshot fd check did not use explicit gateway owner")
                    return original(descriptor, owner, reader_group=reader_group)
                with patch.object(audit.os, "geteuid", return_value=caller_uid), \
                     patch.object(core_files, "check_regular", side_effect=checking):
                    self.readonly(lambda: self.admits("Valid snapshot read with explicit gateway owner",
                                                      lambda: init.check_start(self.settings_for(mode), self.root)))
                self.assertTrue(observed, "rejection snapshot was not read by admission")

    def test_snapshot_read_errors_are_not_absence(self):
        self.put_rejections(self.snapshot_counts())
        original = audit.read_private
        for mode in ("local", "syslog"):
            for error in (PermissionError("snapshot-denied"), OSError(5, "snapshot-io")):
                with self.subTest(mode=mode, error=type(error).__name__):
                    def reading(path, *args, **kwargs):
                        if Path(path) == self.rejections:
                            raise error
                        return original(path, *args, **kwargs)
                    with patch.object(audit, "read_private", side_effect=reading), self.assertRaises(OSError) as caught:
                        self.readonly(lambda: init.check_start(self.settings_for(mode), self.root))
                    self.assertIs(caught.exception, error)

    def test_existing_dangling_snapshot_symlink_is_not_absence(self):
        self.rejections.symlink_to(self.audit_directory / "missing-snapshot-target")
        for mode in ("local", "syslog"):
            with self.subTest(mode=mode), self.assertRaises(OSError):
                self.readonly(lambda: init.check_start(self.settings_for(mode), self.root))
            self.assertTrue(self.rejections.is_symlink())
            self.assertEqual(os.readlink(self.rejections), str(self.audit_directory / "missing-snapshot-target"))

    def test_gateway_refuses_invalid_audit_settings_before_renewal(self):
        for mode in ("local", "syslog"):
            for fault in ("budget", "rejections"):
                with self.subTest(mode=mode, fault=fault):
                    settings = self.settings_for(mode)
                    if fault == "budget":
                        settings["audit"]["budget_bytes"] = 1
                    self.put_rejections(self.snapshot_counts(authentication_required=True) if fault == "rejections" else self.snapshot_counts())
                    self.store(settings)
                    error, renew, application = self.current_gateway(settings)
                    self.assertIsInstance(error, ValueError)
                    self.assertEqual(str(error), "Invalid audit disk budget or retention" if fault == "budget"
                                     else "Invalid rejection summary")
                    renew.assert_not_called()
                    application.assert_not_awaited()

    def test_unrenewable_leaf_refusal_uses_inert_gateway_and_named_assertion(self):
        before = self.snapshot()
        view, now = self.renewal_views(2, 7)
        with patch.object(certificates, "datetime") as clock, \
             patch.object(certificates.x509, "load_pem_x509_certificate", side_effect=view), \
             patch.object(certificates, "verify_pairs"):
            clock.now.return_value = now
            with self.assertRaisesRegex(ValueError, "expires within 7 days"):
                self.serve_gateway(self.settings, ["helper", "auditor"], [])
        self.assertEqual(self.snapshot(), before)
        self.children.assert_not_called()
        self.gateway_start.assert_not_called()

    def assert_unchanged_start(self, before):
        self.start()
        self.assertEqual(self.snapshot(), before)
        self.gateway_start.assert_called_once()
        self.assertEqual(self.gateway_start.call_args.args[:2], (self.settings, ["helper", "auditor"]))
        self.assertEqual(self.gateway_start.call_args.kwargs, {})

    def test_renewal_needed_and_possible_with_real_short_leaf_is_admitted(self):
        leaf = x509.load_pem_x509_certificate((self.path.parent / "server.pem").read_bytes())
        ca = x509.load_pem_x509_certificate((self.path.parent / "ca.pem").read_bytes())
        ca_key = certificates.ca_key()
        now = datetime.now(timezone.utc)
        builder = (x509.CertificateBuilder().subject_name(leaf.subject).issuer_name(ca.subject)
                   .public_key(leaf.public_key()).serial_number(leaf.serial_number)
                   .not_valid_before(now - timedelta(hours=1)).not_valid_after(now + timedelta(days=1)))
        for extension in leaf.extensions:
            builder = builder.add_extension(extension.value, extension.critical)
        short = builder.sign(ca_key, hashes.SHA256())
        write_private(self.path.parent / "server.pem", short.public_bytes(serialization.Encoding.PEM), UIDS["gateway"], replace=True)
        before = self.snapshot()
        self.admits("Real short leaf pair", certificates.verify_pairs)
        self.assertIsNotNone(self.admits("Real short leaf renewal inputs",
                                         lambda: certificates.renewal_inputs(self.settings["server_name"])))
        self.assertEqual(self.snapshot(), before)
        with patch.object(certificates, "renew", wraps=certificates.renew) as renew:
            self.assert_unchanged_start(before)
            renew.assert_not_called()

    def test_leaf_two_days_ca_seven_and_half_days_is_admitted(self):
        view, now = self.renewal_views(2, 7.5)
        before = self.snapshot()
        with patch.object(certificates, "datetime") as clock, \
             patch.object(certificates.x509, "load_pem_x509_certificate", side_effect=view), \
             patch.object(certificates, "verify_pairs"), \
             patch.object(certificates, "renew", side_effect=AssertionError("readonly admission must not invoke certificates.renew")):
            clock.now.return_value = now
            try:
                self.assertIsNotNone(certificates.renewal_inputs(self.settings["server_name"]))
                self.assert_unchanged_start(before)
            except ValueError as exc:
                self.fail("Valid leaf2d/CA7.5d readonly renewal admission was refused: " + str(exc))

    def current_gateway(self, settings):
        with patch.object(certificates, "renew", return_value=False) as renew, \
             patch.object(gateway, "application", new_callable=AsyncMock, side_effect=AdmissionBoundaryReached) as application, \
             patch.object(gateway.uvicorn, "Config") as config:
            error = None
            try:
                self.readonly(lambda: self.serve_gateway(settings, ["helper", "auditor"], []))
            except (ValueError, OSError, AdmissionBoundaryReached) as caught:
                error = caught
            config.assert_not_called()
            return error, renew, application

    def test_current_gateway_refuses_before_renewal_for_tail_identity_or_pair(self):
        original_key = (self.path.parent / "server.key").read_bytes()
        for fault, message in (("tail", "Incomplete final audit record"),
                               ("identity", "NETOPS_SERVER_NAME is"),
                               ("pair", "certificate files are missing or do not match")):
            with self.subTest(fault=fault), ExitStack() as stack:
                write_private(self.path.parent / "server.key", original_key, UIDS["gateway"], replace=True)
                tail = self.audit_directory / "current.jsonl"
                if tail.exists():
                    tail.unlink()
                if fault == "tail":
                    write_private(tail, b'{"synthetic":', UIDS["gateway"])
                elif fault == "identity":
                    stack.enter_context(patch.dict(os.environ, {"NETOPS_SERVER_NAME": "other.example.invalid"}))
                else:
                    write_private(self.path.parent / "server.key", b"synthetic-invalid-key", UIDS["gateway"], replace=True)
                error, renew, application = self.current_gateway(self.settings)
                self.assertIsInstance(error, ValueError, "common gateway admission did not refuse before application boundary")
                self.assertIn(message, str(error))
                renew.assert_not_called()
                application.assert_not_awaited()
                self.children.assert_not_called()

    def test_current_start_refuses_missing_unreadable_and_malformed_leaf(self):
        leaf = self.path.parent / "server.pem"
        original = leaf.read_bytes()
        for fault in ("missing", "unreadable", "malformed"):
            with self.subTest(fault=fault):
                if fault == "missing":
                    leaf.unlink()
                elif fault == "unreadable":
                    leaf.chmod(0)
                else:
                    write_private(leaf, b"invalid certificate", UIDS["gateway"], replace=True)
                try:
                    before = self.path.read_bytes()
                    with self.assertRaisesRegex(ValueError, "certificate files are missing or do not match"):
                        self.serve_gateway(self.settings, ["helper", "auditor"], [])
                    self.assertEqual(self.path.read_bytes(), before)
                    self.children.assert_not_called()
                finally:
                    if fault == "unreadable":
                        leaf.chmod(0o600)
                    write_private(leaf, original, UIDS["gateway"], replace=leaf.exists())

    def test_valid_current_gateway_reaches_only_the_inert_application_boundary(self):
        with patch.object(init, "check_start", wraps=init.check_start) as check:
            error, renew, application = self.current_gateway(self.settings)
        self.assertIsInstance(error, AdmissionBoundaryReached,
                              "valid current gateway admission was refused before the inert application boundary")
        check.assert_called_once_with(self.settings, self.root)
        renew.assert_called_once_with(self.settings["server_name"])
        application.assert_awaited_once_with(self.settings, ["helper", "auditor"], [])
        self.children.assert_not_called()

    def test_current_config_reader_policy_after_successful_privileged_open(self):
        (self.root / "helper/pseudonym.key").unlink()
        original_open = os.open
        for mode in (0o200, 0o400, 0o600):
            with self.subTest(mode=oct(mode)):
                self.path.chmod(0o600)
                descriptor = original_open(self.path, os.O_RDONLY)
                before = os.pread(descriptor, self.path.stat().st_size, 0)
                self.path.chmod(mode)
                self.prepare.reset_mock()
                self.children.reset_mock()
                self.gateway_start.reset_mock()
                root = self.root / "helper" / "pseudonym.key"
                root_existed = os.path.lexists(root)
                def opened(path, flags, *args, **kwargs):
                    if Path(path) == self.path and not flags & (os.O_WRONLY | os.O_RDWR):
                        duplicate = os.dup(descriptor)
                        os.lseek(duplicate, 0, os.SEEK_SET)
                        return duplicate
                    return original_open(path, flags, *args, **kwargs)
                try:
                    with patch.object(files.os, "open", side_effect=opened), \
                         patch.object(files, "write_private", wraps=files.write_private) as writing:
                        if mode == 0o200:
                            with self.assertRaisesRegex(state.StateCompatibilityError, "cannot be read safely"):
                                self.start()
                            self.prepare.assert_not_called()
                            self.children.assert_not_called()
                            self.gateway_start.assert_not_called()
                        else:
                            self.admits("Readable current config mode " + oct(mode), self.start)
                            self.gateway_start.assert_called_once()
                        # Since 1.0.19 the start creates the pseudonym root before demote, only when the state lacks it.
                        written = [Path(call.args[0]) for call in writing.call_args_list]
                        allowed = [] if mode == 0o200 or root_existed else [root]
                        self.assertEqual(written, allowed,
                                         "start with a readable current config wrote something besides a missing pseudonym root")
                    self.assertEqual(os.pread(descriptor, len(before) + 1, 0), before)
                    self.assertEqual(self.path.stat().st_mode & 0o777, mode)
                finally:
                    self.path.chmod(0o600)
                    os.close(descriptor)


class StateAdmission(StartFixture):
    def admission_cases(self):
        product = "State belongs to another product version. Use the matching release."
        schema = "Unsupported state schema; use the matching NetOps release and its verified recovery procedure"
        unreadable = "Initialized private state cannot be read safely; initialize a new instance or use the matching release to inspect existing state"
        cases = [(name, dict(self.settings, product_version=value), product) for name, value in (
            ("newer-patch-version", "99.0.1"), ("newer-version-with-canary-suffix", "99.0.1-SYNTHETIC_ADMISSION_CANARY"),
            ("newer-minor-version", "1.1.0"), ("older-0x-version", "0.3.12"), ("two-part-version", "1.0"),
            ("version-with-trailing-space", "0.3.12 "), ("version-with-v-prefix", "v0.3.12"), ("null-version", None), ("numeric-version", 100))]
        cases.append(("missing-product-version", {key: value for key, value in self.settings.items()
                              if key != "product_version"}, product))
        cases.extend((name, dict(self.settings, version=value), schema) for name, value in (
            ("schema-version-true", True), ("schema-version-float", 1.0), ("schema-version-string", "1"), ("schema-version-2", 2)))
        cases.append(("missing-schema-version", {key: value for key, value in self.settings.items()
                              if key != "version"}, schema))
        cases.extend((
            ("duplicate-product-version-key", b'{"version":1,"product_version":"0.3.13","product_version":"0.3.12"}', unreadable),
            ("nan-value", b'{"version":1,"product_version":"0.3.12","value":NaN}', unreadable),
            ("truncated-json", b"{", unreadable), ("mode-0644", "mode0644", unreadable),
            ("symlink", "symlink", unreadable)))
        return cases

    def test_serve_rejects_full_admission_matrix_before_prepare(self):
        for name, value, expected in self.admission_cases():
            with self.subTest(state=name):
                self.put_admission_case(value)
                before = self.snapshot()
                self.prepare.reset_mock()
                with contextlib.redirect_stdout(io.StringIO()) as out, \
                     contextlib.redirect_stderr(io.StringIO()) as err, \
                     self.assertRaises(state.StateCompatibilityError) as caught:
                    self.start()
                self.assertEqual(str(caught.exception), expected)
                self.assertEqual((out.getvalue(), err.getvalue()), ("", ""))
                self.prepare.assert_not_called()
                self.assertEqual(self.snapshot(), before)
        self.children.assert_not_called()
        self.gateway_start.assert_not_called()

    def test_operator_rejects_full_admission_matrix_before_lock(self):
        for name, value, expected in self.admission_cases():
            with self.subTest(state=name):
                self.put_admission_case(value)
                before = self.snapshot()
                descriptor = None
                try:
                    with self.assertRaises(state.StateCompatibilityError) as caught:
                        descriptor = operator.acquire_state()
                    self.assertEqual(str(caught.exception), expected)
                    self.assertEqual(self.snapshot(), before)
                    self.assertFalse((self.path.parent / "instance.lock").exists())
                finally:
                    if descriptor is not None:
                        os.close(descriptor)

    def test_init_rejects_full_admission_matrix_as_root_without_writes(self):
        args = SimpleNamespace(audit_budget=16777216, syslog_port=6514)
        for name, value, expected in self.admission_cases():
            with self.subTest(state=name):
                self.put_admission_case(value)
                before = self.snapshot()
                with patch.dict(os.environ, {"NETOPS_BIND_IP": "127.0.0.1",
                                             "NETOPS_SERVER_NAME": self.settings["server_name"],
                                             "NETOPS_PORT": "8443"}), \
                     patch.object(init.os, "geteuid", return_value=0), \
                     patch.object(init, "prepare") as prepare, \
                     patch.object(init, "connection") as connection, \
                     contextlib.redirect_stdout(io.StringIO()) as out, \
                     self.assertRaises(state.StateCompatibilityError) as caught:
                    init.initialize(args)
                self.assertEqual(str(caught.exception), expected)
                self.assertEqual(out.getvalue(), "")
                prepare.assert_not_called()
                connection.assert_not_called()
                self.assertEqual(self.snapshot(), before)

    def test_token_rotation_rejects_full_admission_matrix(self):
        for name, value, expected in self.admission_cases():
            with self.subTest(state=name):
                self.put_admission_case(value)
                before = self.snapshot()
                out, err = io.StringIO(), io.StringIO()
                with patch.object(sys, "argv", ["netops", "token", "rotate"]), \
                     patch.object(cli.os, "geteuid", return_value=0), \
                     contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                    result = cli.main()
                self.assertEqual(result, 2)
                self.assertIn(expected, err.getvalue())
                self.assertEqual(out.getvalue(), "")
                self.assertNotIn("SYNTHETIC_ADMISSION_CANARY", err.getvalue())
                self.assertEqual(self.snapshot(), before)

    def test_postlock_current_symlink_is_refused_before_dispatch(self):
        target = self.root / "outside-current.json"
        write_private(target, json.dumps(self.settings).encode(), UIDS["gateway"])

        def snapshot_target():
            info = target.lstat()
            return (target.read_bytes(), info.st_uid, info.st_gid,
                    stat.S_IMODE(info.st_mode), info.st_ino, info.st_nlink)

        before = snapshot_target()
        links = []

        def change():
            self.path.unlink()
            self.path.symlink_to(target)
            links.append(self.path.lstat().st_ino)

        hook, touched = self.after_exclusive_lock(change)
        with hook, self.assertRaises(state.StateCompatibilityError) as caught:
            self.start()
        self.assertEqual(str(caught.exception),
                         "Initialized private state cannot be read safely; initialize a new instance or use the matching release to inspect existing state")
        self.assertEqual(touched, [True])
        self.assertTrue(self.path.is_symlink())
        self.assertEqual(self.path.lstat().st_ino, links[0])
        self.assertEqual(os.readlink(self.path), str(target))
        self.assertEqual(snapshot_target(), before)
        self.children.assert_not_called()
        self.gateway_start.assert_not_called()

    def test_busy_instance_refuses_start_and_operator_without_writes(self):
        path = self.path.parent / "instance.lock"
        write_private(path, b"", UIDS["gateway"])
        before = self.snapshot()
        with path.open("r+b") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            with self.assertRaisesRegex(ValueError, "existing instance"):
                self.start()
            with self.assertRaisesRegex(state.OperatorAccessError, "Stop the running instance"):
                operator.acquire_state()
        self.assertEqual(self.snapshot(), before)
        self.children.assert_not_called()
        self.gateway_start.assert_not_called()

    def test_start_and_operator_recheck_state_under_lock(self):
        for action in (self.start, operator.acquire_state):
            for value in (dict(self.settings, product_version="99.0.1"), b"{", "symlink"):
                with self.subTest(action=action.__name__, value=value):
                    self.put_admission_case(self.settings)
                    changed = []

                    def change():
                        self.put_admission_case(value)
                        changed.append(self.snapshot())

                    hook, touched = self.after_exclusive_lock(change)
                    with hook, self.assertRaises(state.StateCompatibilityError):
                        action()
                    self.assertEqual(touched, [True])
                    self.assertEqual(self.snapshot(), changed[0])
        self.children.assert_not_called()
        self.gateway_start.assert_not_called()

    def test_two_current_starts_keep_identity_access_and_role_data_under_lock(self):
        write_private(self.root / "helper/pseudonym.key", os.urandom(32))
        lock = self.path.parent / "instance.lock"
        write_private(lock, b"", UIDS["gateway"])
        before = self.snapshot()

        def dispatch(settings, roles, children):
            with lock.open("r+b") as other, self.assertRaises(BlockingIOError):
                fcntl.flock(other, fcntl.LOCK_EX | fcntl.LOCK_NB)
            self.assertEqual(settings, self.settings)
            self.assertEqual(roles, ["helper", "auditor"])
            self.assertEqual(len(children), len(roles))

        self.gateway_start.side_effect = dispatch
        with patch.object(files.os, "replace", wraps=os.replace) as replacing:
            for _ in range(2):
                self.start()
                self.assertEqual(self.snapshot(), before)
                certificates.verify_pairs()
                for path in ("gateway/ca.key", "helper/vault.json"):
                    self.assertTrue(state_seal.is_sealed((self.root / path).read_bytes()), path)
                record = access_tokens.owner_record(self.root)
                self.assertTrue(access_tokens.matches(record, self.token))
                self.assertFalse(access_tokens.matches(record, self.token + "x"))
            replacing.assert_not_called()
        self.assertEqual(self.gateway_start.call_count, 2)
        for call in self.gateway_start.call_args_list:
            self.assertNotIn("upgraded_from", call.kwargs)
            self.assertEqual(call.args[3:], ())


class CurrentStart(StartFixture):
    def test_failed_audit_start_never_enters_lifespan(self):
        entered = []

        @contextlib.asynccontextmanager
        async def lifespan(app):
            entered.append(True)
            yield

        async def scenario():
            inner = Starlette(lifespan=lifespan)
            with patch.object(gateway.FastMCP, "http_app", return_value=inner):
                boundary = await gateway.application(self.settings, [], [])
            # Simulate an interrupted append after admission, before instance_start.
            files.write_private(boundary.audit.current, b'{"partial":')
            with self.assertRaises(audit.AuditUnavailable):
                async with inner.router.lifespan_context(inner):
                    self.fail("gateway accepted requests without a durable start record")
            self.assertTrue(boundary.audit.write_failed)
            self.assertEqual(boundary.audit.current.read_bytes(), b'{"partial":')

        asyncio.run(scenario())
        self.assertEqual(entered, [])

    def test_fresh_leaf_does_not_require_renewal_from_near_expiry_ca(self):
        name = self.settings["server_name"]
        with patch.object(certificates, "CA_LIFETIME", timedelta(days=10.5)):
            certificates.create_ca(name, replace=True)
        certificates.renew(name, force=True)
        before = self.snapshot()
        # The real leaf has 2.5 days left, the CA 6. Only a forced renewal would fail.
        now = datetime.now(timezone.utc) + timedelta(days=4.5)
        with patch.object(certificates, "datetime") as clock, \
                patch.object(gateway, "stop_requested", return_value=True) as stop, \
                contextlib.redirect_stderr(io.StringIO()) as warnings:
            clock.now.return_value = now
            with self.assertRaisesRegex(ValueError, "expires within 7 days"):
                certificates.renewal_inputs(name, force=True)
            self.serve_gateway(self.settings, [], [])
            stop.assert_called_once()
        self.assertIn("Rotate it now", warnings.getvalue())
        self.assertTrue(self.snapshot() == before)

    def test_init_nonroot_refuses_current_without_prepare(self):
        args = SimpleNamespace(audit_budget=16777216, syslog_port=6514)
        before = self.snapshot()
        for uid in (1000, 51000, 51001, 51002, 51003):
            with self.subTest(uid=uid), patch.dict(os.environ, {"NETOPS_BIND_IP": "127.0.0.1"}), \
                    patch.object(os, "geteuid", return_value=uid), \
                    patch.object(init, "prepare") as prepare, patch.object(init, "connection") as connection, \
                    contextlib.redirect_stdout(io.StringIO()) as out:
                with self.assertRaisesRegex(ValueError, "require the declared container user and capabilities"):
                    init.initialize(args)
                prepare.assert_not_called()
                connection.assert_not_called()
                self.assertFalse(out.getvalue())
                self.assertTrue(self.snapshot() == before)

    def test_read_only_commands_preserve_current_state(self):
        log = audit.Audit(self.path.parent / "audit", self.settings["audit"])
        asyncio.run(log.record("synthetic_control", {"marker": "read-only-control"}, "control"))
        record = json.loads(log.current.read_text())
        self.assertEqual(record["payload"], {"marker": "read-only-control"})
        before = self.snapshot()
        for args, expected in ((["ca"], (self.path.parent / "ca.pem").read_text()),
                               (["token", "show"], self.token + "\n"),
                               (["audit", "export"], json.dumps(record, sort_keys=True) + "\n")):
            with self.subTest(args=args), patch.object(sys, "argv", ["netops", *args]), \
                    patch.object(os, "geteuid", return_value=0), \
                    contextlib.redirect_stdout(io.StringIO()) as out:
                self.assertEqual(cli.main(), 0)
                self.assertTrue(expected and out.getvalue() == expected)
                self.assertTrue(self.snapshot() == before)

    def test_interrupted_write_private_preserves_orphans_across_start_and_retry(self):
        original = self.path.read_bytes()
        updated = json.dumps(dict(self.settings, extra="pending")).encode()
        for point, expected in (("created", b""), ("partial", updated[:8]), ("synced", updated)):
            with self.subTest(point=point):
                child = os.fork()
                if child == 0:
                    try:
                        self.interrupt_write(point, updated)
                    finally:
                        os._exit(1)
                _, status = os.waitpid(child, 0)
                self.assertEqual(os.waitstatus_to_exitcode(status), 73)
                self.assertEqual(self.path.read_bytes(), original)
                orphan, = self.path.parent.glob(".netops-*")
                info = orphan.lstat()
                self.assertTrue(stat.S_ISREG(info.st_mode))
                self.assertEqual((info.st_uid, info.st_gid, stat.S_IMODE(info.st_mode), info.st_nlink),
                                 (os.geteuid(), os.getegid(), 0o600, 1))
                self.assertEqual(orphan.read_bytes(), expected)
                self.start()
                self.assertEqual(self.path.read_bytes(), original)
                files.write_private(self.path, updated, replace=True)
                self.assertEqual(self.path.read_bytes(), updated)
                self.assertEqual(list(self.path.parent.glob(".netops-*")), [orphan])
                after = orphan.lstat()
                self.assertEqual((after.st_ino, after.st_uid, after.st_gid, after.st_mode, after.st_nlink),
                                 (info.st_ino, info.st_uid, info.st_gid, info.st_mode, info.st_nlink))
                self.assertEqual(orphan.read_bytes(), expected)
                orphan.unlink()
                self.store(self.settings)

    def interrupt_write(self, point, updated):
        # Terminate the writer before its finally block can remove the temporary file.
        create, write, sync = tempfile.mkstemp, os.write, os.fsync

        def created(*args, **kwargs):
            create(*args, **kwargs)
            os._exit(73)

        def partial(fd, data):
            write(fd, data[:8])
            os._exit(73)

        def synced(fd):
            sync(fd)
            os._exit(73)

        hook = {"created": (tempfile, "mkstemp", created),
                "partial": (os, "write", partial), "synced": (os, "fsync", synced)}
        with patch.object(*hook[point]):
            files.write_private(self.path, updated, replace=True)
