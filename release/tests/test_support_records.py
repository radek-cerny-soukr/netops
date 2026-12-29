"""Release evidence contracts. All new measurements below are synthetic test inputs."""
from hashlib import sha256
from pathlib import Path
import json
import os
import re
import runpy
import shutil
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
if __name__ == "__main__":
    # Tooling runs this file directly from an unpacked source tree.
    sys.path.insert(0, str(ROOT))
from release import support_matrix as matrix  # noqa: E402

DEVICE = dict(os="fortios", model="FortiGate-80F", version="8.0.3", build="0253")
SCOPE = dict(permissions="read-only", vdom="root", ha="standalone", access="direct")
LOCAL = dict(digest="sha256:" + "a" * 64, digest_kind="config", architecture="amd64", os="linux", index_digest=None)
PUBLISHED = dict(LOCAL, digest="sha256:" + "b" * 64, digest_kind="manifest",
                 architecture="arm64", index_digest="sha256:" + "c" * 64)


def sample(kind="read", *, origin="device", release=None, **changes):
    admin = kind in ("preview", "write", "readback", "return")
    row = dict(id="sample-" + kind, origin=origin, date="2026-12-14", release=release or matrix.current_release(ROOT),
               commit="abcdef1", digest=None, run="example-1", kind=kind, result="success",
               limits=None, cause=None, device=DEVICE.copy(), controller=None,
               role="Admin" if admin else "Helper",
               function="vpn ipsec phase2-interface" if admin else "ssh_read",
               operation="update" if admin else "physical_interfaces",
               scope=dict(SCOPE, permissions="admin" if admin else "read-only"))
    if origin == "device" and matrix._release_key(row["release"]) >= (1, 0, 29):
        row.update(LOCAL, commit="d" * 40)
    row.update(changes)
    return row


class SupportRecordsTest(unittest.TestCase):
    def test_switch_engine_fixture_directories_exist(self):
        for parent in ("components/netops-core/tests/fixtures", "components/netops-helper/tests/fixtures/real/exos"):
            directory = ROOT / parent / "switch-engine_33.7.1.6-patch1-32"
            self.assertTrue(directory.is_dir(), directory)

    def test_support_source_paths_exist(self):
        pattern = re.compile(r"(?<![\w/.-])(?:[\w.-]+/)*[\w.-]+(?:\.(?:py|json|md)\b|/(?![\w/.-]))")
        parents = {
            "test_port_errors.py": "components/netops-helper/tests",
            "switch-engine_33.7.1.6-patch1-32/": "components/netops-core/tests/fixtures",
        }
        for name in ("support-records.json", "support-evidence.json", "support-details.md"):
            document = ROOT / "release" / name
            paths = set(pattern.findall(document.read_text(encoding="utf-8")))
            self.assertTrue(paths, name)
            for path in sorted(paths):
                with self.subTest(document=name, path=path):
                    if "/" not in path.rstrip("/") and (path.startswith("test_") or path.endswith("/")):
                        self.assertIn(path, parents)
                        target = ROOT / parents[path] / path
                    elif path.startswith(("../", "evidence/")) or "/" not in path:
                        target = document.parent / path
                    else:
                        target = ROOT / path
                    if path.endswith("/"):
                        self.assertTrue(target.is_dir(), path)
                    else:
                        self.assertTrue(target.is_file(), path)

    def test_auditor_catalogs_include_native_and_adapted_rules(self):
        for name in ("fortios", "fortiadc", "fortiswitch", "exos", "arista-eos", "juniper-junos",
                     "cisco-ios", "cisco-nxos"):
            with self.subTest(catalog=name):
                self.assertTrue(self.s.audit_rules(name))

    def test_cisco_catalogs_without_auditor_files(self):
        directory = Path("components/netops-core/src/netops_core/plugins/cs/audit/catalog")
        (self.root / directory).mkdir(parents=True)
        self.s.audit_rules.cache_clear()
        self.addCleanup(self.s.audit_rules.cache_clear)
        with patch.object(self.s, "ROOT", self.root):
            for name in ("cisco-ios", "cisco-nxos"):
                with self.subTest(catalog=name):
                    path = directory / (name + ".json")
                    shutil.copyfile(ROOT / path, self.root / path)
                    expected = {(row["id"], row["check"]) for row in self.s.load(ROOT / path)["rules"]}
                    self.assertEqual(self.s.audit_rules(name), expected)

    def setUp(self):
        from release import support_records
        self.s = support_records
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)

    def publish(self, row):
        path = self.root / "evidence" / row["release"] / (row["id"] + ".json")
        path.parent.mkdir(parents=True, exist_ok=True)
        data = self.s.receipt(row)
        path.write_bytes(data)
        return dict(row, link=path.relative_to(self.root).as_posix(), sha256=sha256(data).hexdigest())

    def evaluate(self, *rows, decisions=()):
        return self.s.evaluate([self.publish(r) for r in rows], decisions, self.root)

    def test_image_identity_required_from_29(self):
        old = sample(release="1.0.28", commit="d" * 40)
        self.assertEqual(json.loads(self.s.receipt(old)), old)
        with patch.object(self.s, "CURRENT", "1.0.28"):
            self.assertEqual(self.evaluate(dict(old, commit=None))[0][old["id"]], self.s.UNKNOWN)
        for version in ("1.0.29", "1.0.100"):
            with self.subTest(version=version), self.assertRaises(ValueError):
                self.evaluate(dict(old, release=version))
        with self.assertRaises(ValueError):
            self.s.receipt(dict(old, **LOCAL))

    def test_image_identity_canonical_receipts(self):
        for image in (LOCAL, PUBLISHED):
            with self.subTest(image=image), patch.object(self.s, "CURRENT", "1.0.29"):
                row = sample(release="1.0.29", **image)
                published = self.publish(row)
                expected = (json.dumps(row, sort_keys=True, indent=2) + "\n").encode()
                self.assertEqual((self.root / published["link"]).read_bytes(), expected)
                self.assertEqual(published["sha256"], sha256(expected).hexdigest())
                states, _ = self.s.evaluate([published], [], self.root)
                self.assertEqual(states[row["id"]], self.s.SUPPORTED)
                swapped = dict(published, **(PUBLISHED if image == LOCAL else LOCAL))
                with self.assertRaisesRegex(ValueError, "fingerprint mismatch"):
                    self.s.verify_receipt(swapped, self.root)

    def test_image_identity_rejects_ambiguous_measurements(self):
        row = sample(release="1.0.29", **PUBLISHED)
        for field in (*PUBLISHED, "commit", "run"):
            with self.subTest(missing=field), self.assertRaises(ValueError):
                self.s.receipt({k: v for k, v in row.items() if k != field})
        for change in (dict(digest=None), dict(digest="latest"), dict(digest="sha256:" + "A" * 64),
                       dict(digest=row["index_digest"]), dict(digest_kind="index"), dict(digest_kind="config"),
                       dict(index_digest=None), dict(index_digest="sha256:abcd"), dict(index_digest=12),
                       dict(os="windows"), dict(architecture="x86_64"), dict(architecture=None),
                       dict(commit=None), dict(commit="abcdef1"), dict(run=None), dict(run="  "),
                       dict(extra="unexpected")):
            with self.subTest(change=change), self.assertRaises(ValueError):
                self.s.receipt(dict(row, **change))
        with self.assertRaises(ValueError):
            self.s.receipt(sample(release="1.0.29", digest=None))

    def test_image_identity_must_agree_across_a_run(self):
        write = sample("write", release="1.0.29", **PUBLISHED)
        back = sample("readback", release="1.0.29", **PUBLISHED)
        with patch.object(self.s, "CURRENT", "1.0.29"):
            self.assertEqual(self.evaluate(write, back)[0][write["id"]], self.s.SUPPORTED)
            for change in (dict(digest="sha256:" + "e" * 64), dict(index_digest="sha256:" + "f" * 64),
                           dict(digest=back["index_digest"], index_digest=back["digest"]),
                           dict(architecture="amd64"), dict(commit="a" * 40), LOCAL):
                other = dict(back, **change)
                with self.subTest(change=change), self.assertRaisesRegex(ValueError, "inconsistent image"):
                    self.evaluate(write, other)
            separate = sample("readback", release="1.0.29", run="other", **LOCAL)
            self.assertEqual(self.evaluate(write, separate)[0][write["id"]], self.s.UNKNOWN)
            with self.assertRaisesRegex(ValueError, "inconsistent image"):
                self.evaluate(write, sample(release="1.0.29", **LOCAL))

    def test_image_digest_binds_platform_and_commit_across_runs(self):
        for image in (LOCAL, PUBLISHED):
            first = sample(release="1.0.29", **image)
            other = dict(first, id="other", run="other")
            self.evaluate(first, other)
            arch = "arm64" if first["architecture"] == "amd64" else "amd64"
            for change in (dict(architecture=arch), dict(commit="a" * 40)):
                with self.subTest(kind=image["digest_kind"], change=change), self.assertRaisesRegex(
                        ValueError, "inconsistent image identity"):
                    self.evaluate(first, dict(other, **change))
            with self.assertRaisesRegex(ValueError, "unsupported image platform"):
                self.evaluate(first, dict(other, os="windows"))

    def test_image_identity_cannot_relabel_a_digest(self):
        first = sample(release="1.0.29", **PUBLISHED)
        other = dict(first, id="other", run="other", architecture="amd64", digest="sha256:" + "e" * 64)
        self.evaluate(first, other)  # Two platform manifests can share an index.
        for change in (dict(digest=first["index_digest"], index_digest=first["digest"]),
                       dict(LOCAL, digest=first["digest"]), dict(LOCAL, digest=first["index_digest"])):
            swapped = dict(other, **change)
            for rows in ((first, swapped), (swapped, first)):
                with self.subTest(change=change, first=rows[0]["id"]), self.assertRaisesRegex(ValueError, "digest kind"):
                    self.evaluate(*rows)

    def test_image_identity_excludes_non_device_receipts(self):
        for kind in ("archive", "synthetic"):
            row = sample(kind, origin=kind, release="1.0.29")
            with self.subTest(kind=kind), patch.object(self.s, "CURRENT", "1.0.29"):
                self.assertEqual(self.evaluate(row)[0][row["id"]], self.s.UNKNOWN)
                with self.assertRaises(ValueError):
                    self.s.receipt(dict(row, **LOCAL))

    def test_image_identity_preserves_pre_29_receipts(self):
        rows = [r for r in self.s.load()["measurements"] if matrix._release_key(r["release"]) < (1, 0, 29)]
        self.assertEqual(len(rows), 887)
        snapshot = sha256()
        for row in sorted(rows, key=lambda r: r["link"]):
            self.s.verify_receipt(row, self.s.HERE)
            snapshot.update((self.s.HERE / row["link"]).read_bytes())
        self.assertEqual(snapshot.hexdigest(), "29e838555d41b11f974470f33db0aa527bc99de779b6efa42b067c5fa3e071ac")

    def test_import_and_schema_two_round_trip(self):
        public = matrix.load_evidence()
        source = self.s.load()
        history = dict(source, measurements=[], admin_decisions=[])
        self.assertEqual(self.s.import_history(public), history)
        self.assertEqual(len(source["platforms"]), 34)
        self.assertEqual(len(source["evidence"]), 511)
        row = source["evidence"][1]
        self.assertEqual(row["id"], "fabric_engine.admin.preflight")
        self.assertEqual(row["release"], "1.0.16")
        for field in ("sha256", "result", "operation", "scope"):
            self.assertEqual(row["record"][field], "not recorded")
        self.assertIsNone(source["evidence"][0]["commit"])
        output = self.root / "support-evidence.json"
        self.s.generate(history, self.root)
        self.assertEqual(matrix.load_evidence(output), public)
        self.assertEqual(output.read_bytes(), matrix.DEFAULT_EVIDENCE.read_bytes())

    def test_default_generation_twice_leaves_input_untouched(self):
        for name in ("components", "src", "scripts", "README.md"):
            (self.root / name).symlink_to(ROOT / name)
        (self.root / "docs").mkdir()
        shutil.copyfile(ROOT / matrix.VERIFIED, self.root / matrix.VERIFIED)
        release = self.root / "release"
        release.mkdir()
        # Generation verifies the public receipt of every measurement next to the records.
        shutil.copytree(ROOT / "release/evidence", release / "evidence")
        script = release / "support_records.py"
        shutil.copyfile(self.s.__file__, script)
        records = release / "support-records.json"
        original = (ROOT / "release" / records.name).read_bytes()
        records.write_bytes(original)
        os.utime(records, (1, 1))
        before = records.stat().st_mtime_ns
        for run in (1, 2):
            with self.subTest(run=run), patch.object(sys, "argv", [str(script)]):
                runpy.run_path(str(script), run_name="__main__")
                self.assertEqual(records.stat().st_mtime_ns, before)
                self.assertEqual(records.read_bytes(), original)
                for name in ("release/support-details.md", "release/support-evidence.json", matrix.VERIFIED):
                    self.assertEqual((self.root / name).read_bytes(), (ROOT / name).read_bytes(), name)

    def test_new_live_verification_stays_current(self):
        source = self.s.load()
        version = "33.7.1.6-patch1-32"
        models = ("4220-12P-4X", "5320-48T-8XE")
        # A new verification updates the roll-up explicitly. A scoped receipt alone
        # cannot promote a build in the role matrix.
        for row in source["devices"]["rows"]:
            for item in row.get("firmware") or ():
                if item["label"] in models and item["version"] == version:
                    del item["previously_verified"]
        source["measurements"] = [
            self.publish(sample(id=f"live-{model[:4]}", operation="switch",
                                device=dict(os="exos", model=model, version=version, build=None),
                                scope=dict(SCOPE, vdom="none", ha="none")))
            for model in models
        ]
        self.s.generate(source, self.root)
        roles = matrix.render_role_section(matrix.load_evidence(self.root / "support-evidence.json"))
        details = (self.root / "support-details.md").read_text(encoding="utf-8")
        for model in models:
            with self.subTest(model=model):
                build = f"{model} {version}"
                rows = [line for line in roles.splitlines() if f"| {build} |" in line]
                self.assertEqual(len(rows), 3)
                for line in rows:
                    self.assertTrue(line.endswith("| current |"), line)
                self.assertNotIn(build + " was previously verified", details)
                receipt, = [line for line in details.splitlines() if line.startswith(f"| [live-{model[:4]}]")]
                self.assertIn(self.s.SUPPORTED, receipt)
                self.assertIn(f"| {matrix.current_release(ROOT)} |", receipt)

    def test_import_history_writes_the_same_matrix_as_generation(self):
        # Reconstruct the five schema 2 identifiers before their migration.
        legacy = matrix.DEFAULT_EVIDENCE.read_text(encoding="utf-8")
        for model in ("4220", "5320", "vm"):
            legacy = legacy.replace(f'"fabric_engine.{model}"', f'"fabric-engine-{model}"')
            if model != "vm":
                legacy = legacy.replace(f'"exos.{model}"', f'"{model}"')
        # Import translates keys and preserves the supplied verification status.
        path = self.root / "legacy.json"
        path.write_text(legacy, encoding="utf-8")
        with patch.object(sys, "argv", ["support_records", "--import-history", str(path), "--output", str(self.root)]):
            self.s.main()
        imported = self.s.load(self.root / "support-records.json")
        public = matrix.load_evidence(self.root / "support-evidence.json")
        self.assertEqual(self.s.schema_two(imported), public)
        self.assertEqual(public, matrix.load_evidence())

    def test_core_firmware_matches_the_full_handwritten_scope(self):
        source = self.s.load()
        tested = runpy.run_path(str(ROOT / "components/netops-core/src/netops_core/tested.py"))
        expected = json.loads(json.dumps(tested["VERIFIED_FIRMWARE"]))
        self.assertEqual(source["current_core_firmware"], {"release": matrix.current_release(ROOT), "systems": expected})
        detail = self.s.details(source, {})
        self.assertIn("| exos | 5320-48T-8XE-SwitchEngine | 33.7.1.6-patch1-32 |", detail)
        self.assertIn("| fortios | — | 8.0.2 build0251 |", detail)

    def test_generation_rejects_wrong_model_and_cross_os_build(self):
        for os, entry in (("fabric_engine", ["5320-48T-8XE-typo", "9.3.3.0.GA"]),
                          ("fortiadc", "8.0.3 build0253")):
            with self.subTest(os=os):
                source = self.s.load()
                source["current_core_firmware"]["systems"][os].append(entry)
                with self.assertRaisesRegex(ValueError, "Core firmware"):
                    self.s.generate(source, self.root)

    def test_new_firmware_does_not_rewrite_the_frozen_snapshot(self):
        release = self.root / "release"
        release.mkdir()
        for name in ("support_records.py", "support-records.json"):
            shutil.copyfile(ROOT / "release" / name, release / name)
        package = self.root / "src/netops"
        package.mkdir(parents=True)
        version = matrix.current_release(ROOT)
        (package / "__init__.py").write_text(f'__version__ = "{version}"\n', encoding="utf-8")
        path = Path("components/netops-core/src/netops_core/tested.py")
        (self.root / path).parent.mkdir(parents=True)
        (self.root / path).write_text((ROOT / path).read_text(encoding="utf-8")
                                      + '\nVERIFIED_FIRMWARE["fortios"] += ("new build",)\n', encoding="utf-8")
        # Core reads the connection evidence of the native plugins from their declarations (podpora-api).
        for declared in (ROOT / path.parent).glob("plugins/*/identity/*.py"):
            if declared.name not in ("tested_builds.py", "ksys.py"):
                continue
            copy = self.root / declared.relative_to(ROOT)
            copy.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(declared, copy)
        records = runpy.run_path(str(release / "support_records.py"))
        frozen = self.s.load()["core_firmware"]
        self.assertEqual(frozen["release"], "1.0.23")
        source = records["import_history"](matrix.load_evidence())
        self.assertEqual(source["core_firmware"], frozen)
        current = source["current_core_firmware"]
        self.assertEqual(current["release"], version)
        self.assertIn("new build", current["systems"]["fortios"])
        records["generate"](source, release)
        detail = (release / "support-details.md").read_text(encoding="utf-8")
        historical, current_text = detail.split(f"NetOps {version} compares")
        self.assertIn("NetOps 1.0.23 compared", historical)
        self.assertNotIn("new build", historical)
        self.assertIn("new build", current_text)
        self.assertEqual((release / "support-evidence.json").read_bytes(), matrix.DEFAULT_EVIDENCE.read_bytes())
        current["systems"]["fortios"].pop()
        with self.assertRaisesRegex(ValueError, "tested.py"):
            records["generate"](source, release)

    def test_historical_firmware_cannot_be_edited(self):
        source = self.s.load()
        source["core_firmware"]["systems"]["fortios"].append("new build")
        with self.assertRaisesRegex(ValueError, "historical"):
            self.s.generate(source, self.root)

    def test_history_has_no_current_claims(self):
        source = self.s.load()
        states, _ = self.s.evaluate(source["measurements"], source["admin_decisions"])
        detail = self.s.details(source, states)
        self.assertEqual(detail.encode(), (ROOT / "release/support-details.md").read_bytes())
        self.assertIn(f"Only new live evidence can verify NetOps {matrix.current_release(ROOT)}.", detail)
        rows = [line for line in detail.splitlines() if line.endswith("| Not yet verified |")]
        self.assertEqual(len(rows), 511)
        for line, row in zip(rows, matrix.load_evidence()["evidence"], strict=True):
            self.assertIn(row["id"], line)
            self.assertIn(row["release"], line)
            self.assertIn(", ".join(row["kind"]), line)
        self.assertIn("admin_doctor", rows[1])
        self.assertIn("virtual switch", rows[1])
        # Admin preflight is a tool-only record, outside the table columns.
        self.assertIn('id="fabric_engine.admin.preflight"', rows[1])
        for platform in matrix.load_evidence()["matrix"]["rows"]:
            for entry in platform["cells"]:
                for rid in entry.get("evidence", ()):
                    self.assertTrue(f"](#{rid})" in detail and f'id="{rid}"' in detail, rid)

    def test_live_and_catalog(self):
        for row, expected in (
            (sample(), self.s.SUPPORTED),
            (sample(operation="absent"), self.s.UNKNOWN),
            (sample(function="switch_read", operation="physical_interfaces"), self.s.UNKNOWN),
            (sample(result="unavailable", cause="syntax"), self.s.UNAVAILABLE),
            (sample(result="limited", limits="IPv4 only"), self.s.LIMITED),
            (sample(result="limited"), self.s.UNKNOWN),
            (sample(result="unavailable", cause="account"), self.s.UNKNOWN),
            (sample(result="unavailable", cause="environment"), self.s.UNKNOWN),
            (sample(result="unavailable", cause="syntax", scope=dict(SCOPE, permissions="insufficient")),
             self.s.UNKNOWN),
            (sample("synthetic", origin="synthetic"), self.s.UNKNOWN),
            (sample("archive", origin="archive"), self.s.UNKNOWN),
            (sample(release="1.0.21"), self.s.UNKNOWN),
            (sample(device=dict(DEVICE, build=None)), self.s.UNKNOWN),
            (sample(device=dict(DEVICE, model=None)), self.s.UNKNOWN),
            (sample(scope=dict(SCOPE, vdom=None)), self.s.UNKNOWN),
        ):
            with self.subTest(row=row):
                states, additions = self.evaluate(row)
                self.assertEqual(states[row["id"]], expected)
                self.assertFalse(additions)

    def test_new_records_cannot_promote_historical_cells(self):
        source = self.s.load()
        source["measurements"] = [
            self.publish(sample(result="unavailable", cause="syntax")),
            self.publish(sample(id="other", result="limited", limits="IPv4 only",
                                device=dict(DEVICE, build="0254")))]
        self.s.generate(source, self.root)
        self.assertEqual(matrix.load_evidence(self.root / "support-evidence.json"), matrix.load_evidence())
        text = (self.root / "support-details.md").read_text(encoding="utf-8")
        for row in source["measurements"]:
            self.assertIn(row["link"], text)
            self.assertIn(row["sha256"], text)
        self.assertIn(self.s.UNAVAILABLE, text)
        self.assertIn(self.s.LIMITED, text)

    def test_exos_live_read_with_patch_and_no_separate_build(self):
        image = dict(os="exos", model="X435-8P-4S", version="33.7.1.6-patch1-11", build=None)
        row = sample(device=image, operation="switch", scope=dict(SCOPE, vdom="none", ha="none"))
        states, _ = self.evaluate(row)
        self.assertEqual(states[row["id"]], self.s.SUPPORTED)
        self.assertNotEqual(self.s.support_key(row), self.s.support_key(
            dict(row, device=dict(image, version="33.7.1.6"))))

    def test_dotted_measurement_id(self):
        row = sample(id="fortios.helper.read")
        self.assertEqual(self.evaluate(row)[0], {row["id"]: self.s.SUPPORTED})

    def test_admin_subtable_receipts(self):
        for table in ("system ntp/ntpserver", "webfilter urlfilter/entries"):
            with self.subTest(table=table):
                write, back = (sample(kind, function=table, operation="create") for kind in ("write", "readback"))
                states, _ = self.evaluate(write, back)
                expected = self.s.SUPPORTED if table == "webfilter urlfilter/entries" else self.s.UNKNOWN
                self.assertEqual(states[write["id"]], expected)
        for table in ("/private/data", "system ../data", "system ntp//server"):
            with self.subTest(table=table), self.assertRaises(ValueError):
                self.s.receipt(sample("write", function=table))

    def test_version_follows_the_unpacked_product(self):
        release = self.root / "release"
        release.mkdir()
        script = release / "support_records.py"
        shutil.copyfile(self.s.__file__, script)
        package = self.root / "src/netops"
        package.mkdir(parents=True)
        series, patch = matrix.current_release(ROOT).rsplit(".", 1)
        version = f"{series}.{int(patch) + 1}"
        (package / "__init__.py").write_text(f'__version__ = "{version}"\n', encoding="utf-8")
        records = runpy.run_path(str(script))
        self.assertEqual(records["CURRENT"], version)
        self.assertIn(f"Only new live evidence can verify NetOps {version}.", records["details"](self.s.load(), {}))

    def test_main_reads_receipts_from_release_for_both_outputs(self):
        source = self.s.load()
        for name in ("scripts", "components", "src"):
            (self.root / name).symlink_to(ROOT / name, target_is_directory=True)
        release = self.root / "release"
        release.mkdir()
        script = release / "support_records.py"
        shutil.copyfile(self.s.__file__, script)
        source["measurements"] = [self.publish(sample())]
        (self.root / "evidence").rename(release / "evidence")
        (release / "support-records.json").write_text(self.s.format_json(source), encoding="utf-8")
        outputs = []
        for name in ("first", "second"):
            output = self.root / name
            output.mkdir()
            with patch.object(sys, "argv", [str(script), "--output", str(output)]):
                runpy.run_path(str(script), run_name="__main__")
            outputs.append({p.name: p.read_bytes() for p in output.iterdir()})
        self.assertEqual(outputs[0], outputs[1])
        self.assertIn(self.s.SUPPORTED.encode(), outputs[0]["support-details.md"])

    def test_limited_write_with_matching_readback_stays_limited(self):
        write, back = (sample(kind, result="limited", limits="IPv4 only") for kind in ("write", "readback"))
        for change, expected in (({}, self.s.LIMITED), (dict(run="other"), self.s.UNKNOWN),
                                 (dict(limits="IPv6 only"), self.s.UNKNOWN)):
            states, additions = self.evaluate(write, dict(back, **change))
            self.assertEqual(states[write["id"]], expected)
            self.assertFalse(additions)
        self.assertEqual(self.evaluate(write, sample("readback"))[0][write["id"]], self.s.LIMITED)
        self.assertEqual(self.evaluate(sample("write"), back)[0][write["id"]], self.s.UNKNOWN)

    def test_historical_provenance_preserves_public_schema(self):
        source = self.s.load()
        source["evidence"][0]["record"].update(origin="archived report", sha256="a" * 64)
        self.s.generate(source, self.root, receipts=self.s.HERE)
        self.assertEqual((self.root / "support-evidence.json").read_bytes(), matrix.DEFAULT_EVIDENCE.read_bytes())
        source["evidence"][0]["record"]["sha256"] = "invalid"
        with self.assertRaises(ValueError):
            self.s.schema_two(source)

    def test_fortiadc_reads_outside_the_query_catalog(self):
        device = dict(os="fortiadc", model="FortiADC-KVM", version="7.6.8", build="0711")
        for function, operation, expected in (
                ("config_read", "full export", self.s.SUPPORTED), ("config_read", "load-balance pool", self.s.SUPPORTED),
                ("config_read", "load-balance absent", self.s.UNKNOWN), ("triage_slb", "virtual server", self.s.SUPPORTED),
                ("fortios_diagnostics", "ping", self.s.SUPPORTED),
                ("fortios_diagnostics", "system_event_logs", self.s.UNKNOWN), ("absent", "ping", self.s.UNKNOWN)):
            with self.subTest(function=function, operation=operation):
                row = sample(function=function, operation=operation, device=device)
                self.assertEqual(self.evaluate(row)[0][row["id"]], expected)

    def test_every_declared_fortiadc_read_of_build_0711_has_a_measurement(self):
        declared = runpy.run_path(str(
            ROOT / "components/netops-core/src/netops_core/plugins/ft/identity/tested_builds.py"))["FUNCTIONS"]
        build = ("FortiADC-KVM", "7.6.8 build0711")
        measured = {(row["function"], row["operation"]) for row in self.s.load()["measurements"]
                    if row["role"] == "Helper" and row["result"] == "success" and not row.get("invalidated")
                    and (row["device"]["model"], f"{row['device']['version']} build{row['device']['build']}") == build}
        excluded = {key[1].partition(":")[2] for key, builds in declared.items()
                    if key[0] == "fortiadc" and key[1].startswith("config_read:") and build not in builds}
        needed = {("ssh_read", "certificate_inventory")} | {
            read for read in self.s.fortiadc_reads() if read[0] == "config_read" and read[1] not in excluded}
        for (os, function), builds in declared.items():
            if os == "fortiadc" and build in builds and function != "config_read":
                recipe = re.fullmatch(r"fortios_diagnostics (\w+) for FortiADC", function)
                needed.add(("fortios_diagnostics", recipe[1]) if recipe else (function, "virtual server"))
        self.assertLessEqual(needed, measured)
        self.assertFalse(excluded & {operation for function, operation in measured if function == "config_read"})

    def test_unknown_helper_manifest_entry_is_not_implemented(self):
        key = self.s.support_key(sample())
        device = (key[1][0], "absent", *key[1][2:])
        self.assertFalse(self.s.implemented((None, device, *key[2:])))

    def test_identity_conflicts_and_expiry(self):
        positive = sample()
        changes = dict(id="negative", result="unavailable", cause="syntax", device=dict(DEVICE, model="FGT80F"))
        negative = sample(**changes)
        for order in ((positive, negative), (negative, positive)):
            with self.assertRaisesRegex(ValueError, "conflict"):
                self.evaluate(*order)
        for change in (dict(device=dict(DEVICE, build="00253")), dict(device=dict(DEVICE, model="FGT60F")),
                       dict(scope=dict(SCOPE, ha="primary")), dict(scope=dict(SCOPE, permissions="admin")),
                       dict(scope=dict(SCOPE, vdom="global")), dict(release="1.0.20"),
                       dict(invalidated="parser changed")):
            states, _ = self.evaluate(positive, sample(**(changes | change)))
            self.assertEqual(states["sample-read"], self.s.SUPPORTED)
            if "invalidated" in change:
                self.assertEqual(states["negative"], self.s.UNKNOWN)
        with self.assertRaisesRegex(ValueError, "duplicate"):
            self.evaluate(positive, positive)

    def test_controller_is_part_of_the_key(self):
        for device, role, function, operation in (
            (dict(os="fortiextender", version="8.0.1", build="058", model="101F"),
             "Helper", "ssh_read", "extender_firmware"),
            (dict(os="fortiswitch", version="8.0.2", build="0107", model="224E-POE"),
             "Auditor", "fortiswitch.scope.custom-command", "fsw_custom_command"),
        ):
            row = sample(device=device, scope=dict(SCOPE, access="managed"), controller=DEVICE,
                         role=role, function=function, operation=operation)
            for field, value in (("model", "FGT60F"), ("version", "8.0.2"), ("build", "0251")):
                negative = dict(row, id="negative", result="unavailable", cause="syntax",
                                controller=dict(DEVICE, **{field: value}))
                states, _ = self.evaluate(row, negative)
                self.assertEqual(states, {"sample-read": self.s.SUPPORTED, "negative": self.s.UNAVAILABLE})
            for controller in (None, dict(DEVICE, build=None), dict(DEVICE, os="fortiadc")):
                self.assertEqual(self.evaluate(dict(row, controller=controller))[0]["sample-read"], self.s.UNKNOWN)

    def test_write_needs_readback_and_separate_approved_return(self):
        write, back, undo = (sample(kind) for kind in ("write", "readback", "return"))
        decision = dict(write=write["id"], readback=back["id"], undo=undo["id"], approval="review-1")
        for row in (sample(), sample("preview"), write, back, undo):
            states, additions = self.evaluate(row)
            self.assertFalse(additions)
            if row["kind"] in ("write", "preview"):
                self.assertEqual(states[row["id"]], self.s.UNKNOWN)
        states, additions = self.evaluate(write, back)
        self.assertEqual(states[write["id"]], self.s.SUPPORTED)
        self.assertFalse(additions)
        self.assertFalse(self.evaluate(write, back, undo)[1])
        states, additions = self.evaluate(write, back, undo, decisions=[decision])
        self.assertEqual(additions, [self.s.support_key(write)])
        for change in (dict(operation="create"), dict(device=dict(DEVICE, model="FGT60F")),
                       dict(scope=dict(SCOPE, permissions="admin", ha="primary")), dict(commit="1234567"),
                       dict(run="different"), dict(release="1.0.21"), dict(result="failed"),
                       dict(kind="preview"), dict(invalidated="command changed")):
            with self.subTest(change=change):
                altered = sample(**(dict(kind="readback", id=back["id"]) | change))
                returned = sample(**(dict(kind="return", id=undo["id"]) | change))
                if "commit" in change and "digest_kind" in write:
                    with self.assertRaises(ValueError):
                        self.evaluate(write, altered)
                else:
                    self.assertEqual(self.evaluate(write, altered)[0][write["id"]], self.s.UNKNOWN)
                for rows in ((write, altered, undo), (write, back, returned)):
                    with self.assertRaises(ValueError):
                        self.evaluate(*rows, decisions=[decision])
        with self.assertRaises(ValueError):
            self.evaluate(write, back, undo, decisions=[dict(decision, approval="")])

    def test_public_proof_is_bound_to_the_anonymized_measurement(self):
        row = self.publish(sample())
        for change in (dict(sha256="0" * 64), dict(operation="other"), dict(link="../private.json"),
                       dict(link="https://example.invalid/receipt"), dict(origin="archive")):
            with self.assertRaises(ValueError):
                self.s.evaluate([dict(row, **change)], [], self.root)
        path = self.root / row["link"]
        path.unlink()
        with self.assertRaises(ValueError):
            self.s.evaluate([row], [], self.root)
        path.symlink_to(self.root / "outside")
        with self.assertRaises(ValueError):
            self.s.evaluate([row], [], self.root)

    def test_no_private_inputs_in_public_receipts(self):
        for change in (dict(raw="capture"), dict(limits="user@example.invalid"),
                       dict(limits="/private/data"), dict(limits="password " + "example"),
                       dict(limits="serial number 123456"), dict(limits="host.example.invalid"),
                       dict(device=dict(DEVICE, model="VM" + "123")), dict(id="../file"),
                       dict(scope=dict(SCOPE, account="operator"))):
            with self.subTest(change=change), self.assertRaises(ValueError):
                self.s.receipt(sample(**change))

    def test_incomplete_scope_and_indirect_queries(self):
        for change in (dict(operation="extender_firmware"), dict(operation="switch_module_dom"),
                       dict(scope=dict(SCOPE, ha="unknown")), dict(device=dict(DEVICE, model="unknown")),
                       dict(result="limited", cause="account", limits="denied")):
            with self.subTest(change=change):
                self.assertEqual(self.evaluate(sample(**change))[0]["sample-read"], self.s.UNKNOWN)
        switch = dict(os="fortiswitch", version="8.0.2", build="0107", model="224E-POE")
        managed = sample(device=switch, controller=DEVICE, operation="switch_module_dom",
                         scope=dict(SCOPE, access="managed"))
        self.assertEqual(self.evaluate(managed)[0]["sample-read"], self.s.SUPPORTED)

    def test_current_claim_cannot_bypass_receipts_via_history(self):
        source = self.s.load()
        source["evidence"][1]["release"] = matrix.current_release(ROOT)
        with self.assertRaises(ValueError):
            self.s.generate(source, self.root)
        self.assertFalse((self.root / "support-evidence.json").exists())

    def test_free_text_cannot_publish_network_or_account_identifiers(self):
        for change in (dict(limits="target " + ".".join(("172", "16", "1", "1"))),
                       dict(scope=dict(SCOPE, vdom="customer-name")),
                       dict(device=dict(DEVICE, model="operator.example.invalid"))):
            with self.subTest(change=change), self.assertRaises(ValueError):
                self.s.receipt(sample(**change))


if __name__ == "__main__":
    unittest.main()
