import contextlib
import io
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
from netops import auditor_inputs
from netops.files import UIDS

CANARY = "SYNTHETIC_SECRET_MUST_NOT_BE_PRINTED"
MINIMAL_SNAPSHOT = (b'config system global\n set hostname "fw-example"\nend\n'
                    b'config system admin\n edit "admin-example"\n set accprofile "super_admin"\n'
                    b' set trusthost1 192.0.2.0 255.255.255.0\n'
                    b' set ip6-trusthost1 2001:db8::/32\n next\nend\n'
                    b'config firewall address\n edit "host-example"\n set subnet 192.0.2.20 255.255.255.255\n next\nend\n')
COMPLETE_SNAPSHOT = MINIMAL_SNAPSHOT + (b'config system interface\n edit "port1"\n set ip 192.0.2.1 255.255.255.0\n'
                                        b' set allowaccess ping https ssh\n set role lan\n next\nend\n'
                                        b'config firewall policy\nend\n')
MINIMAL_MISSING = {
    **{"fortios." + rule: "section-missing: firewall policy" for rule in (
        "appctrl.default-port-not-enforced", "dnsfilter.log-all-domain-disabled", "policy.logging-disabled",
        "policy.service-all", "policy.utm-without-ssl", "policy.wan-missing-profile", "ref.dangling")},
    **{"fortios.mgmt." + rule: "section-missing: system interface" for rule in (
        "plaintext-admin-access", "wan-admin-access")},
}


class AuditorImports(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name)
        self.identities = patch.dict(UIDS, {"auditor": os.geteuid()})
        self.identities.start()
        self.addCleanup(self.identities.stop)
        self.addCleanup(self.temporary.cleanup)

    def invoke(self, kind, data=b"", name="example", options=()):
        output, errors = io.StringIO(), io.StringIO()
        args = [kind, "--name", name, *options]
        with contextlib.redirect_stdout(output), contextlib.redirect_stderr(errors):
            code = auditor_inputs.main(self.root, args, io.BytesIO(data))
        self.assertNotIn(CANARY, output.getvalue() + errors.getvalue())
        return code, output.getvalue(), errors.getvalue()

    def policy(self, platform="fortios"):
        return json.dumps({"version": 1, "platform": platform,
                           "required_rules": ["address-policy"], "address_networks": ["192.0.2.0/24"]}).encode()

    def assert_clean_staging(self):
        self.assertEqual(list(self.root.rglob(".import-*")), [])

    def test_fortios_bom_preserves_fingerprint_and_first_section(self):
        from codecs import BOM_UTF8
        from hashlib import sha256
        from netops_auditor.collect import collect_file
        from netops_core.plugins.ft.identity import fortios
        from test_config_fortios_bom import captured_global

        raw = captured_global()
        for name, data in (("plain", raw), ("marked", BOM_UTF8 + raw)):
            code, output, errors = self.invoke("import-snapshot", data, name=name)
            self.assertEqual((code, errors), (0, ""))
            snapshot, event = collect_file("example", "fortios", output.strip(), "default")
            self.assertEqual(snapshot.sha256, sha256(data).hexdigest())
            self.assertEqual(event.response_sha256, snapshot.sha256)
            self.assertTrue(fortios.parse(snapshot.text) == fortios.parse(raw.decode()))

    def test_snapshot_is_byte_exact_private_and_persistent(self):
        data = b"# synthetic snapshot\n" + CANARY.encode() + b"\n"
        code, output, errors = self.invoke("import-snapshot", data)
        self.assertEqual((code, errors), (0, ""))
        path = self.root / "inputs/example.conf"
        self.assertEqual(output, str(path) + "\n")
        self.assertEqual(path.read_bytes(), data)
        self.assertEqual(path.stat().st_mode & 0o777, 0o600)
        self.assertEqual(path.stat().st_uid, os.geteuid())
        self.assertEqual(path.stat().st_nlink, 1)
        self.assertEqual(path.parent.stat().st_mode & 0o777, 0o700)
        metadata = path.with_suffix(".conf.disclosure.json")
        self.assertEqual(json.loads(metadata.read_bytes()), {"disclosure_at_capture": "standard"})
        self.assertEqual(metadata.stat().st_mode & 0o777, 0o600)
        self.assertEqual(self.invoke("import-snapshot", b"changed")[0], 2)
        self.assertEqual(path.read_bytes(), data)
        self.assert_clean_staging()

    def test_linux_snapshot_is_stored_redacted_and_invalid_one_is_refused(self):
        from netops_auditor.plugin_host import lx_layer
        l1_linux = lx_layer("audit.l1_linux")
        blocks = [l1_linux.block("os-release", 0, "none", 'ID=debian\nVERSION_ID="13"\n'),
                  l1_linux.block("sshd", 0, "none", "permitrootlogin no\n"),
                  l1_linux.block("passwd", 0, "none", "root:x:0:0::/root:/bin/sh\nop:$6$%s:1000:1000::/home/op:/bin/sh" % CANARY)]
        stored = l1_linux.compose(blocks).encode()
        self.assertNotIn(CANARY.encode(), stored)
        data = stored.replace(b"NETOPS_REDACTED", b"$6$" + CANARY.encode())
        code, output, errors = self.invoke("import-snapshot", data, options=("--platform", "linux"))
        self.assertEqual((code, errors), (0, ""))
        self.assertEqual(Path(output.strip()).read_bytes(), stored)
        code, output, errors = self.invoke("import-snapshot", data, name="plain")
        self.assertEqual((code, errors), (0, ""))
        self.assertEqual(Path(output.strip()).read_bytes(), stored)
        for name, invalid, options in (("bad1", COMPLETE_SNAPSHOT, ("--platform", "linux")),
                                       ("bad2", data.replace(b"sshd rc=0", b"sshd rc=1"), ())):
            code, output, errors = self.invoke("import-snapshot", invalid, name=name, options=options)
            self.assertEqual((code, output), (2, ""))
            self.assertIn("Invalid Linux audit snapshot", errors)
            self.assertFalse((self.root / "inputs" / (name + ".conf")).exists())
        self.assert_clean_staging()

    def test_only_implicit_linux_uses_bom_stripped_first_line(self):
        from codecs import BOM_UTF8
        from netops_auditor.plugin_host import lx_layer

        linux = lx_layer("audit.l1_linux")
        expected = linux.compose([linux.block("os-release", 0, "none", "ID=debian\n"),
                                  linux.block("sshd", 0, "none", "permitrootlogin no\n")]).encode()
        marked = BOM_UTF8 + expected.replace(b"\n", b"\r\n")
        for name, raw, stored in (("implicit", marked, expected), ("later", b"other\n" + expected, b"other\n" + expected),
                                  ("other", BOM_UTF8 + COMPLETE_SNAPSHOT, BOM_UTF8 + COMPLETE_SNAPSHOT)):
            with self.subTest(name=name):
                code, output, errors = self.invoke("import-snapshot", raw, name=name)
                self.assertEqual((code, errors), (0, ""))
                path = Path(output.strip())
                self.assertEqual(path.read_bytes(), stored)
                self.assertEqual(path.stat().st_mode & 0o777, 0o600)
        for platform in ("linux", "ruckus"):
            code, output, errors = self.invoke("import-snapshot", marked, name=platform, options=("--platform", platform))
            self.assertEqual((code, output), (2, ""))
            self.assertIn("Invalid " + platform.title() + " audit snapshot", errors)
        self.assert_clean_staging()

    def test_empty_catalog_is_distinct_from_invalid_policy(self):
        from netops_auditor import management

        for platform, available, error in (
            ("fortios", False, "Auditor catalog fortios is unavailable"),
            ("fortios", True, "Invalid Auditor management policy"),
            ("exos", False, "Invalid Auditor management policy"),
        ):
            with self.subTest(platform=platform, available=available), patch.object(
                management, "RULES", {"fortios": ("example",) if available else ()}
            ):
                code, output, errors = self.invoke("import-policy", b"{", options=("--platform", platform))
                self.assertEqual((code, output), (2, ""))
                self.assertIn(error, errors)
                self.assertEqual(list((self.root / "inputs").iterdir()), [])

    def test_validated_policy_is_private_and_create_only(self):
        from netops_auditor.management import load_policy
        code, output, errors = self.invoke("import-policy", self.policy(), options=("--platform", "fortios"))
        self.assertEqual((code, errors), (0, ""))
        path = Path(output.strip())
        self.assertEqual(load_policy(path, "fortios")["required_rules"], ["address-policy"])
        self.assertEqual(path.stat().st_mode & 0o777, 0o600)
        self.assertEqual(self.invoke("import-policy", b"changed", options=("--platform", "fortios"))[0], 2)
        self.assertEqual(path.read_bytes(), self.policy())
        self.assert_clean_staging()

    def test_file_collect_and_policy_run_use_actual_imported_inputs(self):
        from netops_auditor import cli
        snapshot_data = COMPLETE_SNAPSHOT
        policy_data = json.dumps({"version": 1, "platform": "fortios",
                                  "address_networks": ["198.51.100.0/24"]}).encode()
        self.assertEqual(self.invoke("import-snapshot", snapshot_data)[0], 0)
        self.assertEqual(self.invoke("import-policy", policy_data, options=("--platform", "fortios"))[0], 0)
        snapshot = self.root / "inputs/example.conf"
        policy = self.root / "inputs/example.policy.json"
        entry = {"name": "example-device", "platform": "fortios", "address": None, "port": None,
                 "role": "perimeter", "credential": None, "host_key_fingerprint": None, "legacy_ssh": None,
                 "auditor": {"channel": "file", "source": str(snapshot),
                             "required_sections": ["firewall address"], "tls_fingerprint": None}, "helper": None}
        inventory = self.root / "inventory.json"
        inventory.write_text(json.dumps({"version": 2, "devices": [entry]}))
        for command in (
            ["run", "--platform", "fortios", "--config", str(snapshot)],
            ["collect", "--inventory", str(inventory)],
        ):
            if command[0] == "collect":
                # Prior releases wrote just the configuration file.
                snapshot.with_suffix(".conf.disclosure.json").unlink()
            output = io.StringIO()
            with contextlib.redirect_stdout(output):
                code = cli.main([*command, "--tenant", "example-tenant", "--device", "example-device",
                                 "--policy", str(policy), "--json"])
            self.assertEqual(code, 0)
            report = json.loads(output.getvalue())
            self.assertEqual(report["rule_coverage"]["address-policy"], "evaluated")
            self.assertTrue(any(item["rule_id"] == "fortios.management.address-policy" for item in report["findings"]))
            if command[0] == "collect":
                self.assertEqual(report["collection"]["channel"], "file")
                self.assertFalse(any(item["rule_id"].endswith(".snapshot.incomplete") for item in report["findings"]))
        entry["auditor"]["required_sections"].append("router static")
        inventory.write_text(json.dumps({"version": 2, "devices": [entry]}))
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            code = cli.main(["collect", "--inventory", str(inventory), "--tenant", "example-tenant",
                             "--device", "example-device", "--json"])
        self.assertEqual(code, 3)
        self.assertTrue(any(item["rule_id"] == "fortios.snapshot.incomplete"
                            for item in json.loads(output.getvalue())["findings"]))

    def test_a_snapshot_without_policy_and_interface_sections_is_not_complete(self):
        from netops_auditor import cli
        snapshot = self.root / "minimal.conf"
        snapshot.write_bytes(MINIMAL_SNAPSHOT)
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            code = cli.main(["run", "--platform", "fortios", "--config", str(snapshot),
                             "--tenant", "example-tenant", "--device", "example-device", "--json"])
        report = json.loads(output.getvalue())
        self.assertEqual(code, 3)
        self.assertFalse(report["evaluation_complete"])
        self.assertEqual({rule: item["reason"] for rule, item in report["rule_status"].items()
                          if item["required"] and item["status"] != "evaluated"}, MINIMAL_MISSING)

    def test_unsafe_names_and_unknown_arguments_do_not_escape_or_echo(self):
        for name in ("", ".", "..", "../config", "/absolute", "a/b", "a\\b", "a.b",
                     "a\n" + CANARY, "\x00", "\x1b[31m", "é", "a" * 65):
            with self.subTest(name=repr(name)):
                self.assertEqual(self.invoke("import-snapshot", CANARY.encode(), name=name)[0], 2)
        self.assertFalse((self.root / "inputs").exists())
        self.assertEqual(self.invoke("import-snapshot", options=("--replace", CANARY))[0], 2)
        self.assertEqual(self.invoke("import-policy", self.policy(), options=("--platform", CANARY))[0], 2)

    def test_bad_policies_never_publish_and_do_not_echo_payload(self):
        for data, platform in (
            (b'{"version":1,"platform":"fortios","platform":"fortios"}', "fortios"),
            (json.dumps({"version": 1, "platform": "fortios", "unknown": CANARY}).encode(), "fortios"),
            (self.policy(), "exos"), (b'{"' + CANARY.encode() + b'":', "fortios"),
            (b"\xff" + CANARY.encode(), "fortios"),
        ):
            with self.subTest(data=data[:12], platform=platform):
                self.assertEqual(self.invoke("import-policy", data, options=("--platform", platform))[0], 2)
                self.assertFalse((self.root / "inputs/example.policy.json").exists())
                self.assert_clean_staging()

    def test_audit_intent_alone_or_with_a_policy_is_imported(self):
        from netops_auditor.management import load_audit_policy
        intent = {"ntp_auth_required": True, "ports": {"1": {"role": "edge", "discovery_allowed": False}}}
        exos_policy = {"version": 1, "platform": "exos", "required_rules": ["vlan-policy"], "vlan_tags": [[1, 100]]}
        adc_policy = {"version": 1, "platform": "fortiadc", "certificate_expiry_warning_days": 14}
        for name, platform, document, policy in (
            ("intent-only", "exos", {"audit_intent": intent}, None),
            ("intent-versioned", "juniper-junos", {"version": 1, "platform": "juniper-junos",
                                                   "audit_intent": intent}, None),
            ("intent-ios", "cisco-ios", {"audit_intent": intent}, None),
            ("intent-linux", "linux", {"audit_intent": intent}, None),
            ("intent-adc", "fortiadc", {"audit_intent": intent}, None),
            ("combined", "exos", {**exos_policy, "audit_intent": intent}, exos_policy),
            ("adc-expiry", "fortiadc", {**adc_policy, "audit_intent": intent}, adc_policy),
        ):
            with self.subTest(name=name):
                data = json.dumps(document).encode()
                code, output, errors = self.invoke("import-policy", data, name=name, options=("--platform", platform))
                self.assertEqual((code, errors), (0, ""))
                path = Path(output.strip())
                self.assertEqual(path, self.root / "inputs" / (name + ".policy.json"))
                self.assertEqual(path.read_bytes(), data)
                self.assertEqual(path.stat().st_mode & 0o777, 0o600)
                self.assertEqual(load_audit_policy(path, platform), (policy, intent))
        self.assert_clean_staging()

    def test_invalid_audit_intent_is_refused_without_publishing(self):
        for platform, document in (
            ("exos", {"audit_intent": {"unknown": CANARY}}),
            ("exos", {"audit_intent": {"ntp_auth_required": CANARY}}),
            ("exos", {"audit_intent": {"ports": {"1": {"role": CANARY}}}}),
            ("fortios", {"audit_intent": {"account_lockout_required": ["admin"]}}),
            ("exos", {"version": 1, "platform": "fortios", "audit_intent": {}}),
            ("cisco-ios", {"version": 1, "platform": "cisco-ios", "vlan_tags": [[1, 2]], "audit_intent": {}}),
            ("exos", {"audit_intent": []}),
            ("fortiadc", {"version": 1, "platform": "fortiadc", "certificate_expiry_warning_days": True}),
            ("fortiadc", {"audit_intent": {"ntp_auth_required": CANARY}}),
        ):
            with self.subTest(platform=platform, document=sorted(document)):
                data = json.dumps(document).encode()
                code, _, errors = self.invoke("import-policy", data, options=("--platform", platform))
                self.assertEqual(code, 2)
                self.assertTrue(errors.startswith("netops: Invalid Auditor"))
                self.assertFalse((self.root / "inputs/example.policy.json").exists())
                self.assert_clean_staging()

    def test_exact_byte_limits_and_limit_plus_one(self):
        from netops_auditor import collect, management
        for kind, owner, constant, options, data in (
            ("import-snapshot", collect, "MAX_SNAPSHOT_BYTES", (), b"x" * 1024),
            ("import-policy", management, "MAX_POLICY_BYTES", ("--platform", "fortios"),
             self.policy() + b" " * (1024 - len(self.policy()))),
        ):
            with self.subTest(kind=kind), patch.object(owner, constant, 1024):
                self.assertEqual(self.invoke(kind, data[:-1], name="under", options=options)[0], 0)
                self.assertEqual(self.invoke(kind, data, name="exact", options=options)[0], 0)
                self.assertEqual(self.invoke(kind, data + b"x", name="over", options=options)[0], 2)
        self.assert_clean_staging()

    def test_ruckus_limit_applies_to_encoded_snapshot_before_publication(self):
        from netops_auditor import collect
        from netops_auditor.plugin_host import ru_layer

        snapshot = ru_layer("audit.l1_ruckus").Snapshot({"snmp": {"location": "Žilina"}}, {})
        expected = snapshot.text().encode()
        raw = json.dumps(json.loads(expected), ensure_ascii=False, separators=(",", ":")).encode()
        self.assertLess(len(raw), len(expected) - 1)
        options = ("--platform", "ruckus")
        for difference, name in ((-1, "under"), (0, "exact"), (1, "over")):
            with self.subTest(difference=difference), patch.object(
                collect, "MAX_SNAPSHOT_BYTES", len(expected) - difference
            ):
                code, output, errors = self.invoke("import-snapshot", raw, name=name, options=options)
                path = self.root / "inputs" / (name + ".conf")
                if difference > 0:
                    self.assertEqual((code, output), (2, ""))
                    self.assertIn("Auditor input exceeds its supported byte limit", errors)
                    self.assertFalse(path.exists())
                    self.assertFalse(path.with_suffix(".conf.disclosure.json").exists())
                else:
                    self.assertEqual((code, errors), (0, ""))
                    self.assertEqual(path.read_bytes(), expected)
                    self.assertEqual(path.stat().st_mode & 0o777, 0o600)
        self.assertEqual((self.root / "inputs/exact.conf").read_bytes(), expected)
        self.assert_clean_staging()

    def test_oversize_reads_are_bounded(self):
        from netops_auditor import collect
        class Source:
            def read(self, count):
                if count != 1025:
                    raise AssertionError("unbounded stdin read")
                return b"x" * count
        with patch.object(collect, "MAX_SNAPSHOT_BYTES", 1024), contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(auditor_inputs.main(self.root, ["import-snapshot", "--name", "oversize"], Source()), 2)
        self.assertEqual(list((self.root / "inputs").iterdir()), [])

    def test_symlink_parent_wrong_permissions_and_existing_special_files_are_refused(self):
        outside = self.root / "outside"
        outside.mkdir(mode=0o700)
        inputs = self.root / "inputs"
        inputs.symlink_to(outside, target_is_directory=True)
        self.assertEqual(self.invoke("import-snapshot", b"changed")[0], 2)
        self.assertEqual(list(outside.iterdir()), [])
        inputs.unlink()
        inputs.mkdir(mode=0o755)
        inputs.chmod(0o755)
        self.assertEqual(inputs.stat().st_mode & 0o777, 0o755)
        self.assertEqual(self.invoke("import-snapshot", b"changed")[0], 2)
        inputs.chmod(0o700)
        target = inputs / "example.conf"
        victim = outside / "victim"
        victim.write_bytes(b"preserved")
        for kind in ("symlink", "dangling", "fifo", "directory", "hardlink", "regular"):
            with self.subTest(kind=kind):
                if kind == "symlink":
                    target.symlink_to(victim)
                elif kind == "dangling":
                    target.symlink_to(outside / "absent")
                elif kind == "fifo":
                    os.mkfifo(target, 0o600)
                elif kind == "directory":
                    target.mkdir()
                elif kind == "hardlink":
                    os.link(victim, target)
                else:
                    target.write_bytes(b"original")
                self.assertEqual(self.invoke("import-snapshot", b"changed")[0], 2)
                self.assertEqual(victim.read_bytes(), b"preserved")
                if target.is_dir():
                    target.rmdir()
                else:
                    target.unlink()
        self.assert_clean_staging()

    def test_pinned_directory_never_follows_exchanged_parent(self):
        for replacement in ("symlink", "directory"):
            with self.subTest(replacement=replacement):
                inputs = self.root / "inputs"
                inputs.mkdir(mode=0o700)
                outside = self.root / ("outside-" + replacement)
                outside.mkdir(mode=0o700)
                pinned = self.root / ("pinned-" + replacement)
                original = os.write
                exchanged = False
                def exchange(fd, data):
                    nonlocal exchanged
                    if not exchanged:
                        exchanged = True
                        inputs.rename(pinned)
                        if replacement == "symlink":
                            inputs.symlink_to(outside, target_is_directory=True)
                        else:
                            inputs.mkdir(mode=0o700)
                    return original(fd, data)
                with patch("netops.auditor_inputs.os.write", exchange):
                    code, output, errors = self.invoke("import-snapshot", b"pinned")
                self.assertEqual((code, output), (2, ""))
                self.assertIn("uncertain", errors)
                self.assertEqual(list(outside.iterdir()), [])
                self.assertEqual((pinned / "example.conf").read_bytes(), b"pinned")
                if inputs.is_symlink():
                    inputs.unlink()
                else:
                    self.assertEqual(list(inputs.iterdir()), [])
                    inputs.rmdir()

    def test_write_and_fsync_failures_do_not_publish(self):
        for function in ("write", "fsync"):
            with self.subTest(function=function):
                (self.root / "inputs").mkdir(mode=0o700, exist_ok=True)
                with patch("netops.auditor_inputs.os." + function, side_effect=OSError(CANARY)):
                    self.assertEqual(self.invoke("import-snapshot", CANARY.encode())[0], 2)
                self.assertFalse((self.root / "inputs/example.conf").exists())
                self.assert_clean_staging()

    def test_post_publish_sync_failure_reports_uncertain_complete_file(self):
        (self.root / "inputs").mkdir(mode=0o700)
        original = os.fsync
        snapshot = self.root / "inputs/example.conf"

        def fail_directory(fd):
            if snapshot.is_file():
                raise OSError(CANARY)
            return original(fd)
        with patch("netops.auditor_inputs.os.fsync", fail_directory):
            code, output, errors = self.invoke("import-snapshot", b"complete")
        self.assertEqual((code, output), (2, ""))
        self.assertIn("uncertain", errors)
        self.assertEqual(snapshot.read_bytes(), b"complete")
        self.assertEqual(snapshot.stat().st_nlink, 1)
        self.assert_clean_staging()

    def test_import_retry_reuses_metadata_after_interrupted_publication(self):
        snapshot = self.root / "inputs/example.conf"
        original = os.link

        def fail_snapshot(source, destination, **kwargs):
            if destination == snapshot.name:
                raise OSError(CANARY)
            return original(source, destination, **kwargs)

        with patch("netops.auditor_inputs.os.link", fail_snapshot):
            self.assertEqual(self.invoke("import-snapshot", b"first")[0], 2)
        self.assertFalse(snapshot.exists())
        metadata = snapshot.with_suffix(".conf.disclosure.json")
        self.assertEqual(json.loads(metadata.read_bytes()), {"disclosure_at_capture": "standard"})
        self.assertEqual(self.invoke("import-snapshot", b"second")[0], 0)
        self.assertEqual(snapshot.read_bytes(), b"second")
        self.assert_clean_staging()

    def test_preexisting_staging_collision_is_never_removed(self):
        from types import SimpleNamespace
        inputs = self.root / "inputs"
        inputs.mkdir(mode=0o700)
        collision = inputs / ".import-existing"
        collision.write_bytes(b"preserved")
        with patch("netops.auditor_inputs.uuid.uuid4", return_value=SimpleNamespace(hex="existing")):
            self.assertEqual(self.invoke("import-snapshot", b"changed")[0], 2)
        self.assertEqual(collision.read_bytes(), b"preserved")
        self.assertFalse((inputs / "example.conf").exists())

    def test_foreign_uid_is_refused_before_stdin(self):
        class NoRead:
            def read(self, count):
                raise AssertionError("must not consume stdin")
        with patch.dict(UIDS, {"auditor": os.geteuid() + 1}), contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(auditor_inputs.main(self.root, ["import-snapshot", "--name", "example"], NoRead()), 2)

    def test_operator_dispatch_holds_lock_and_demotes_before_import(self):
        from netops import operator
        order = []
        with patch("netops.operator.os.geteuid", return_value=0), \
                patch("netops.operator.acquire_state", side_effect=lambda: order.append("lock") or 99), \
                patch("netops.operator._operator_audit_preflight", side_effect=lambda *_: order.append("audit")), \
                patch("netops.operator.demote", side_effect=lambda _: order.append("demote")), \
                patch("netops.operator.role_environment"), patch("netops.operator.os.close"), \
                patch("netops.auditor_inputs.main", side_effect=lambda *_: order.append("import") or 0):
            self.assertEqual(operator.role_cli("auditor", ["import-snapshot", "--name", "example"]), 0)
        self.assertEqual(order, ["lock", "audit", "demote", "import"])

    def test_auditor_help_discovers_imports(self):
        from netops import operator
        output = io.StringIO()
        with patch("netops.operator.os.geteuid", return_value=0), \
                patch("netops.operator.acquire_state", return_value=99), patch("netops.operator.demote"), \
                patch("netops.operator.role_environment"), patch("netops.operator.os.close"), \
                contextlib.redirect_stdout(output), self.assertRaises(SystemExit) as exit_value:
            operator.role_cli("auditor", ["--help"])
        self.assertEqual(exit_value.exception.code, 0)
        self.assertIn("import-snapshot --name", output.getvalue())
        self.assertIn("import-policy --name", output.getvalue())
