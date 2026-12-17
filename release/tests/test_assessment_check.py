import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import assessment_check

OK = {"id": "CVE-1", "package": "libx", "version": "1.0", "type": "apk", "exploitable": False, "reasoning": "unreachable", "evidence": "reviewed unreachable source path"}
REQ = {"id": "CVE-1", "package": "libx", "version": "1.0", "type": "apk"}


class AssessmentCheck(unittest.TestCase):
    def test_apk_exception_requires_https_and_sha256(self):
        approval = dict(OK, fix_unavailable_for=["linux/arm64"])
        gate = {"status": "pass", "image": {"architecture": "arm64"},
                "fix_unavailable_assessed": [dict(REQ, severity="High")]}
        index = {"source": "https", "sha256": "a" * 64}
        self.assertEqual(assessment_check.check(dict(gate, apk_index=index), [approval])[0], 0)
        self.assertEqual(assessment_check.check(gate, [approval])[0], 1)
        for invalid in (None, {}, {"sha256": index["sha256"]}, dict(index, source="local"),
                        {"source": "https"}, dict(index, sha256=""), dict(index, sha256="invalid")):
            with self.subTest(index=invalid):
                result = dict(gate, status="needs-assessment", apk_index=invalid)
                self.assertEqual(assessment_check.check(result, [approval])[0], 1)

    def test_critical_apk_exception_is_rejected(self):
        gate = {"status": "pass", "image": {"architecture": "arm64"},
                "fix_unavailable_assessed": [dict(REQ, severity="Critical")],
                "apk_index": {"source": "https", "sha256": "a" * 64}}
        self.assertEqual(assessment_check.check(gate, [dict(OK, fix_unavailable_for=["linux/arm64"])])[0], 1)

    def test_pass_needs_nothing(self):
        self.assertEqual(assessment_check.check({"status": "pass"}, [])[0], 0)

    def test_covered_findings_pass(self):
        gate = {"status": "needs-assessment", "assessment_required": [REQ]}
        self.assertEqual(assessment_check.check(gate, [OK])[0], 0)

    def test_new_finding_fails(self):
        gate = {"status": "needs-assessment", "assessment_required": [REQ, {"id": "CVE-2", "package": "liby", "version": "2", "type": "apk"}]}
        rc, message = assessment_check.check(gate, [OK])
        self.assertEqual(rc, 1)
        self.assertIn("CVE-2|liby|2|apk", message)

    def test_exploitable_or_unreasoned_assessment_does_not_cover(self):
        gate = {"status": "needs-assessment", "assessment_required": [REQ]}
        self.assertEqual(assessment_check.check(gate, [dict(OK, exploitable=True)])[0], 1)
        self.assertEqual(assessment_check.check(gate, [dict(OK, exploitable=0)])[0], 1)
        self.assertEqual(assessment_check.check(gate, [dict(OK, reasoning="")])[0], 1)

    def test_missing_or_invalid_evidence_does_not_cover(self):
        gate = {"status": "needs-assessment", "assessment_required": [REQ]}
        missing = dict(OK)
        del missing["evidence"]
        self.assertEqual(assessment_check.check(gate, [missing])[0], 1)
        for value in (None, "", " \t\n", 0, False, [], {}, ["source"], {"source": "reviewed"}):
            with self.subTest(value=value):
                self.assertEqual(assessment_check.check(gate, [dict(OK, evidence=value)])[0], 1)

    def test_nonstring_or_blank_reasoning_does_not_cover(self):
        gate = {"status": "needs-assessment", "assessment_required": [REQ]}
        for value in (None, "", " \t\n", 0, True, [], {}, ["unreachable"], {"reason": "unreachable"}):
            with self.subTest(value=value):
                self.assertEqual(assessment_check.check(gate, [dict(OK, reasoning=value)])[0], 1)

    def test_same_cve_other_package_does_not_cover(self):
        gate = {"status": "needs-assessment", "assessment_required": [dict(REQ, package="libz")]}
        self.assertEqual(assessment_check.check(gate, [OK])[0], 1)

    def test_other_version_or_type_does_not_cover(self):
        for change in ({"version": "1.1"}, {"type": "binary"}):
            gate = {"status": "needs-assessment", "assessment_required": [dict(REQ, **change)]}
            self.assertEqual(assessment_check.check(gate, [OK])[0], 1, change)

    def test_scanner_fix_contradicts_historical_cookiejar_reasoning(self):
        record = next(item for item in assessment_check.load_assessments()
                      if item["id"] == "CVE-2026-124249" and item["version"] == "3.15.2")
        # Derived from the 1.0.21 amd64 gate finding in the release audit.
        finding = {field: record[field] for field in ("id", "package", "version", "type")}
        finding.update(fix_state="fixed", fix_versions=["3.15.3"])
        gate = {"status": "needs-assessment", "assessment_required": [finding]}
        rc, message = assessment_check.check(gate, [record])
        self.assertEqual(rc, 1)
        self.assertIn("3.15.3", message)
        finding["fix_versions"] = ["3.16.0a2"]
        self.assertEqual(assessment_check.check(gate, [record])[0], 0)

    def test_scanner_fix_contradicts_unavailable_package_fix(self):
        finding = dict(REQ, fix_state="fixed", fix_versions=["1.1-r0"])
        gate = {"status": "needs-assessment", "assessment_required": [finding]}
        for wording in ("No fix is available.", "There is no patched version."):
            with self.subTest(wording=wording):
                assessment = dict(OK, reasoning=wording)
                self.assertEqual(assessment_check.check(gate, [assessment])[0], 1)
        self.assertEqual(assessment_check.check(gate, [OK])[0], 0)
        finding.update(fix_state="not-fixed", fix_versions=[])
        self.assertEqual(assessment_check.check(gate, [dict(OK, reasoning="No fix is available.")])[0], 0)

    def test_unreleased_fix_must_match_scanner_versions(self):
        gate = {"status": "needs-assessment",
                "assessment_required": [dict(REQ, fix_state="fixed", fix_versions=["1.1-r0"])]}
        assessment = dict(OK, fixed_version_not_released=True, fix_unavailable_versions=["1.2-r0"])
        self.assertEqual(assessment_check.check(gate, [assessment])[0], 1)
        assessment["fix_unavailable_versions"] = ["1.1-r0"]
        self.assertEqual(assessment_check.check(gate, [assessment])[0], 0)

    def test_unreleased_fix_matches_scanner_versions_in_any_order(self):
        finding = dict(REQ, fix_state="fixed", fix_versions=["1.1-r0", "1.2-r0"])
        gate = {"status": "needs-assessment", "assessment_required": [finding]}
        assessment = dict(OK, fixed_version_not_released=True, fix_unavailable_versions=["1.2-r0", "1.1-r0"])
        rc, message = assessment_check.check(gate, [assessment])
        self.assertEqual(rc, 0, message)

    def test_scanned_python_version_governs_unreleased_fix_claim(self):
        for version, expected in (("3.15.2", 0), ("3.15.4", 1), ("3.15.10", 1)):
            with self.subTest(version=version):
                finding = dict(REQ, package="python", type="binary", version=version,
                               fix_state="fixed", fix_versions=["3.15.3"])
                record = dict(OK, package="python", type="binary", version=version,
                              fixed_version_not_released=True, fix_unavailable_versions=["3.15.3"])
                gate = {"status": "needs-assessment", "assessment_required": [finding]}
                rc, message = assessment_check.check(gate, [record])
                self.assertEqual(rc, expected, message)
                if rc:
                    self.assertIn("the scan found Python " + version, message)

    def test_fail_and_unknown_fail(self):
        for status in ("fail", "unknown", None):
            self.assertEqual(assessment_check.check({"status": status}, [OK])[0], 1)


class DigestBoundAssessment(unittest.TestCase):
    """DK10: an assessment made on specific images applies only to the same digest of the same architecture.

    The record is the real OpenSSL assessment of release/vulnerability-assessments.json; its binding is the digest
    and architecture its own evidence names (the image probe of the scanned amd64 image)."""

    def setUp(self):
        path = Path(assessment_check.__file__).resolve().with_name("vulnerability-assessments.json")
        records = json.loads(path.read_text(encoding="utf-8"))
        record = next(r for r in records if (r["id"], r["package"]) == ("CVE-2026-107493", "libcrypto3"))
        # The record has no image_digests (as in 1.0.13); its evidence names the probed 1.0.13 amd64 image.
        self.probed = "sha256:3af9095ec06347995c8b0b28df4339e2472ce0519e00fb8559fca49affa0a2f7"
        self.assertIn("linux/amd64 " + self.probed, record["evidence"])
        self.assertNotIn("image_digests", record)
        self.record = dict(record)
        self.bound = dict(self.record, image_bindings=[{"architecture": "amd64", "digest": self.probed}])
        self.gate = {"status": "needs-assessment", "name": "linux/amd64",
                     "assessment_required": [{k: self.record[k] for k in ("id", "package", "version", "type")}]}

    def image(self, digest, architecture="amd64"):
        return {"digest": digest, "architecture": architecture}

    def test_unbound_record_keeps_its_meaning(self):
        self.assertNotIn("image_bindings", self.record)
        self.assertEqual(assessment_check.check(self.gate, [self.record])[0], 0)

    def test_same_digest_and_architecture_is_covered(self):
        rc, message = assessment_check.check(self.gate, [self.bound], self.image(self.probed))
        self.assertEqual(rc, 0, message)

    def test_platform_assessments_with_the_same_key_cover_both_images(self):
        arm_digest = "sha256:" + "2" * 64
        arm = dict(self.record, image_bindings=[self.image(arm_digest, "arm64")])
        for records in ([self.bound, arm], [arm, self.bound]):
            for image in (self.image(self.probed), self.image(arm_digest, "arm64")):
                with self.subTest(first=records[0]["image_bindings"][0]["architecture"], image=image):
                    rc, message = assessment_check.check(self.gate, records, image)
                    self.assertEqual(rc, 0, message)

        with tempfile.TemporaryDirectory() as directory:
            tool = Path(directory, "assessment_check.py")
            tool.write_bytes(Path(assessment_check.__file__).read_bytes())
            Path(directory, "vulnerability-assessments.json").write_text(json.dumps([self.bound, arm]))
            gate = Path(directory, "gate.json")
            gate.write_text(json.dumps(dict(self.gate, image=self.image(self.probed))))
            proc = subprocess.run([sys.executable, "-B", str(tool), str(gate)],
                                  capture_output=True, text=True, timeout=60)
            self.assertEqual(proc.returncode, 0, proc.stdout)

    def test_fix_conflict_requires_all_matching_assessments_to_conflict(self):
        image = self.image(self.probed)
        matching = dict(OK, image_bindings=[image])
        other = dict(OK, image_bindings=[self.image("sha256:" + "2" * 64, "arm64")])
        conflict = dict(matching, reasoning="No fix is available.")
        finding = dict(REQ, fix_state="fixed", fix_versions=["1.1-r0"])
        gate = {"status": "needs-assessment", "assessment_required": [finding]}
        rc, message = assessment_check.check(gate, [conflict, other], image)
        self.assertEqual(rc, 1, message)
        self.assertIn("assessment contradicts known fixes", message)
        self.assertEqual(assessment_check.check(gate, [matching, conflict], image)[0], 0)
        self.assertEqual(assessment_check.check(gate, [matching, dict(other, reasoning=conflict["reasoning"])], image)[0], 0)

    def test_other_architecture_fails_with_an_explanation(self):
        rc, message = assessment_check.check(self.gate, [self.bound], self.image(self.probed, "arm64"))
        self.assertEqual(rc, 1)
        self.assertIn("CVE-2026-107493|libcrypto3|3.5.9-r1|apk (the assessment is bound to linux/amd64 " + self.probed, message)
        self.assertIn("not to the scanned linux/arm64", message)

    def test_rebuilt_image_fails(self):
        # The 1.0.13 image index digest (README after release) is not the probed 1.0.12 image.
        rebuilt = "sha256:d604f31c6d40df77ee6bc546209113f841cc75c1ed4466ec2e73721f2f546a20"
        rc, message = assessment_check.check(self.gate, [self.bound], self.image(rebuilt))
        self.assertEqual(rc, 1)
        self.assertIn("repeat the evidence on this image", message)
        both = dict(self.bound, image_bindings=self.bound["image_bindings"] + [{"architecture": "amd64", "digest": rebuilt}])
        self.assertEqual(assessment_check.check(self.gate, [both], self.image(rebuilt))[0], 0)

    def test_scan_without_image_identity_fails(self):
        gate = dict(self.gate, name="t")
        rc, message = assessment_check.check(gate, [self.bound])
        self.assertEqual(rc, 1)
        self.assertIn("names no image digest and architecture", message)

    def test_malformed_bindings_do_not_cover(self):
        for bindings in ([], None, "amd64", [{"architecture": "amd64"}], [{"architecture": "amd64", "digest": "2a6b"}],
                         [{"architecture": "AMD64", "digest": self.probed}]):
            with self.subTest(bindings=bindings):
                rc, message = assessment_check.check(self.gate, [dict(self.record, image_bindings=bindings)],
                                                     self.image(self.probed))
                self.assertEqual(rc, 1)
                self.assertIn("image_bindings must be", message)

    def test_gate_image_sources(self):
        # The identity comes from the image record of the scan; the gate name is not an identity.
        self.assertEqual(assessment_check.gate_image({"name": "v1.0.13 linux/arm64"}),
                         {"digest": None, "architecture": None})
        gate = {"name": "linux/amd64", "image": {"digest": self.probed, "architecture": "amd64"}}
        self.assertEqual(assessment_check.gate_image(gate), self.image(self.probed))
        self.assertEqual(assessment_check.gate_image(gate, self.probed, "amd64"), self.image(self.probed))
        self.assertIsNone(assessment_check.gate_image({"image": {"digest": "sha256:short"}})["digest"])

    def test_arguments_only_fill_a_missing_identity(self):
        self.assertEqual(assessment_check.gate_image({"image": {"digest": None, "architecture": "amd64"}}, self.probed),
                         self.image(self.probed))
        self.assertEqual(assessment_check.gate_image({}, self.probed, "amd64"), self.image(self.probed))

    def test_arguments_cannot_override_the_scanned_image(self):
        # Review O4 finding 1: a different --image-digest or --architecture turned rc 1 into rc 0.
        gate = {"image": {"digest": self.probed, "architecture": "amd64"}}
        other = "sha256:" + "0" * 64
        for digest, architecture, field in ((other, None, "digest"), (None, "arm64", "architecture")):
            with self.subTest(field=field):
                with self.assertRaisesRegex(ValueError, "the scanned image has %s .* cannot override" % field):
                    assessment_check.gate_image(gate, digest, architecture)
        with self.assertRaisesRegex(ValueError, "conflicting image identity"):
            assessment_check.gate_image({"image": {"digest": self.probed, "architecture": None, "conflict": "x"}})
        with self.assertRaisesRegex(ValueError, "is not valid"):
            assessment_check.gate_image({}, "sha256:short")

    def test_command_reads_the_image_of_the_gate(self):
        with tempfile.TemporaryDirectory() as directory:
            tool = Path(directory, "assessment_check.py")
            tool.write_bytes(Path(assessment_check.__file__).read_bytes())
            Path(directory, "vulnerability-assessments.json").write_text(json.dumps([self.bound]))
            gate = Path(directory, "gate.json")
            gate.write_text(json.dumps(dict(self.gate, image={"digest": self.probed, "architecture": "arm64"})))
            args = [sys.executable, "-B", str(tool), str(gate)]
            proc = subprocess.run(args, capture_output=True, text=True, timeout=60)
            self.assertEqual(proc.returncode, 1, proc.stdout)
            self.assertIn("assessment_check=failed assessment does not apply to this image", proc.stdout)
            proc = subprocess.run(args + ["--architecture", "amd64"], capture_output=True, text=True, timeout=60)
            self.assertEqual(proc.returncode, 2, proc.stdout)
            self.assertIn("the scanned image has architecture arm64, not amd64", proc.stdout)
            gate.write_text(json.dumps(dict(self.gate, image={"digest": None, "architecture": "amd64"})))
            proc = subprocess.run(args + ["--image-digest", self.probed], capture_output=True, text=True, timeout=60)
            self.assertEqual(proc.returncode, 0, proc.stdout)
            gate.write_text("[]")
            self.assertEqual(subprocess.run(args, capture_output=True, text=True, timeout=60).returncode, 2)

    def test_command_refuses_a_digest_argument_that_differs_from_the_scan(self):
        # Review O4 finding 1, reproduction: the scan of another digest fails; passing the bound digest as
        # --image-digest must not turn it into a pass.
        other = "sha256:d604f31c6d40df77ee6bc546209113f841cc75c1ed4466ec2e73721f2f546a20"
        with tempfile.TemporaryDirectory() as directory:
            tool = Path(directory, "assessment_check.py")
            tool.write_bytes(Path(assessment_check.__file__).read_bytes())
            Path(directory, "vulnerability-assessments.json").write_text(json.dumps([self.bound]))
            gate = Path(directory, "gate.json")
            gate.write_text(json.dumps(dict(self.gate, image={"digest": other, "architecture": "amd64"})))
            args = [sys.executable, "-B", str(tool), str(gate)]
            proc = subprocess.run(args, capture_output=True, text=True, timeout=60)
            self.assertEqual(proc.returncode, 1, proc.stdout)
            proc = subprocess.run(args + ["--image-digest", self.probed], capture_output=True, text=True, timeout=60)
            self.assertEqual(proc.returncode, 2, proc.stdout)
            self.assertIn("assessment_check=failed ValueError: the scanned image has digest " + other, proc.stdout)


class LoadAssessments(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.directory = Path(temporary.name)
        self.repository = self.directory / "vulnerability-assessments.json"
        self.asset = self.directory / "released.json"
        self.repository.write_text(json.dumps([OK]), encoding="utf-8")
        override = patch.object(assessment_check, "__file__", str(self.directory / "assessment_check.py"))
        override.start()
        self.addCleanup(override.stop)

    def test_repository_only_and_missing_optional_asset(self):
        self.assertEqual(assessment_check.load_assessments(), [OK])
        self.assertEqual(assessment_check.load_assessments(self.asset), [OK])

    def test_merge_preserves_asset_only_records_and_repository_wins(self):
        other = dict(OK, id="CVE-2")
        other_package = dict(OK, package="liby")
        self.asset.write_text(json.dumps([dict(OK, evidence="old"), other, other_package]), encoding="utf-8")
        records = assessment_check.load_assessments(self.asset)
        self.assertEqual(records, [OK, other, other_package])

    def test_other_version_or_type_is_preserved_alongside_current_record(self):
        for changes in ({"version": "0.9"}, {"type": "binary"}):
            with self.subTest(changes=changes):
                old = dict(OK, **changes)
                self.asset.write_text(json.dumps([old]), encoding="utf-8")
                records = assessment_check.load_assessments(self.asset)
                self.assertEqual(records, [old, OK])
                gate = {"status": "needs-assessment", "assessment_required": [REQ, dict(REQ, **changes)]}
                self.assertEqual(assessment_check.check(gate, records)[0], 0)

    def test_repository_can_revoke_released_assessment(self):
        other_version = dict(OK, version="0.9")
        self.asset.write_text(json.dumps([OK, other_version]), encoding="utf-8")
        self.repository.write_text(json.dumps([dict(OK, exploitable=True)]), encoding="utf-8")
        records = assessment_check.load_assessments(self.asset)
        gate = {"status": "needs-assessment", "assessment_required": [REQ]}
        self.assertEqual(assessment_check.check(gate, records)[0], 1)
        gate = {"status": "needs-assessment", "assessment_required": [dict(REQ, version="0.9")]}
        self.assertEqual(assessment_check.check(gate, records)[0], 0)

    def test_replacement_does_not_fall_back_to_an_earlier_approval(self):
        digest = "sha256:" + "1" * 64
        image = {"platform": "linux/amd64", "digest": digest}
        scoped = dict(OK, image_digests={"linux/amd64": [digest]})
        revoked = dict(OK, exploitable=True)
        gate = {"status": "needs-assessment", "assessment_required": [REQ]}
        for records in ([OK, revoked], [scoped, revoked],
                        [OK, dict(OK, image_digests={"linux/arm64": [digest]})]):
            with self.subTest(records=records):
                self.repository.write_text(json.dumps(records))
                loaded = assessment_check.load_assessments(image=image)
                self.assertEqual(assessment_check.check(gate, loaded, image)[0], 1)

    def test_scoped_repository_record_supersedes_unscoped_release_record(self):
        digest = "sha256:" + "1" * 64
        scoped = dict(OK, image_digests={"linux/amd64": [digest]})
        released = dict(OK, evidence="released evidence")
        self.asset.write_text(json.dumps([released]), encoding="utf-8")
        self.repository.write_text(json.dumps([scoped]), encoding="utf-8")
        self.assertEqual(assessment_check.load_assessments(
            self.asset, image={"platform": "linux/amd64", "digest": digest}), [scoped])
        for image in (None, {"platform": "linux/arm64", "digest": digest},
                      {"platform": "linux/amd64", "digest": "sha256:" + "2" * 64}):
            with self.subTest(image=image):
                self.assertEqual(assessment_check.load_assessments(self.asset, image=image), [])

    def test_required_nul_rejection_needs_a_verified_image(self):
        digest = "sha256:" + "1" * 64
        image = {"platform": "linux/amd64", "digest": digest}
        self.asset.write_text(json.dumps([OK]), encoding="utf-8")
        record = dict(OK, requires="nul-rejection")
        self.repository.write_text(json.dumps([record]), encoding="utf-8")
        self.assertEqual(assessment_check.load_assessments(self.asset, image=image), [])
        record["image_digests"] = {"linux/amd64": [digest]}
        self.repository.write_text(json.dumps([record]), encoding="utf-8")
        self.assertEqual(assessment_check.load_assessments(self.asset, image=image), [record])
        self.assertEqual(assessment_check.load_assessments(self.asset), [])
        record["requires"] = "unrecognized-condition"
        self.repository.write_text(json.dumps([record]), encoding="utf-8")
        self.assertEqual(assessment_check.load_assessments(self.asset, image=image), [])

    def test_historical_record_cannot_override_a_matching_repository_record(self):
        digest = "sha256:" + "1" * 64
        image = {"platform": "linux/amd64", "digest": digest}
        historical = self.directory / "historical-vulnerability-assessments.json"
        old = dict(OK, image_digests={"linux/amd64": [digest]})
        historical.write_text(json.dumps([old]), encoding="utf-8")
        current = dict(old, exploitable=True)
        self.repository.write_text(json.dumps([current]), encoding="utf-8")
        self.assertEqual(assessment_check.load_assessments(image=image), [current])

    def test_unscoped_historical_record_fails_closed(self):
        historical = self.directory / "historical-vulnerability-assessments.json"
        historical.write_text(json.dumps([OK]), encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "image_digests"):
            assessment_check.load_assessments()

    def test_malformed_image_scope_fails_closed(self):
        for scope in (None, {}, [], {"linux/amd64": []}, {"linux/amd64": ["sha256:short"]},
                      {"amd64": ["sha256:" + "1" * 64]}):
            with self.subTest(scope=scope):
                self.repository.write_text(json.dumps([dict(OK, image_digests=scope)]), encoding="utf-8")
                with self.assertRaisesRegex(ValueError, "image_digests"):
                    assessment_check.load_assessments()

    def test_malformed_asset_or_repository_fails_closed(self):
        for path in (self.asset, self.repository):
            for content in ("{broken", "{}", '["bad"]', '[{"id": "CVE-1"}]'):
                with self.subTest(path=path.name, content=content):
                    path.write_text(content, encoding="utf-8")
                    with self.assertRaises(ValueError):
                        assessment_check.load_assessments(self.asset)
            path.write_text("[]", encoding="utf-8")

    def test_duplicate_json_keys_fail_closed_in_every_assessment_source(self):
        historical = self.directory / "historical-vulnerability-assessments.json"
        record = dict(OK, image_digests={"linux/amd64": ["sha256:" + "1" * 64]})
        duplicate = '[{"id": "ignored", ' + json.dumps(record)[1:] + ']'
        for path in (self.asset, self.repository, historical):
            with self.subTest(path=path.name):
                path.write_text(duplicate, encoding="utf-8")
                with self.assertRaisesRegex(ValueError, "duplicate JSON key"):
                    assessment_check.load_assessments(self.asset)
                path.write_text("[]", encoding="utf-8")

    def test_missing_repository_fails_closed(self):
        self.repository.unlink()
        with self.assertRaises(FileNotFoundError):
            assessment_check.load_assessments()


if __name__ == "__main__":
    unittest.main()
