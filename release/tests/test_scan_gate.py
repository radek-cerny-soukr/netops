import hashlib
import io
import tarfile
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from unittest.mock import patch

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import scan_gate

NOW = datetime(2026, 10, 15, 0, 0, tzinfo=timezone.utc)


def report(matches, built="2026-10-14T20:00:00Z", nested=True):
    db = {"status": {"built": built}} if nested else {"built": built}
    return {"descriptor": {"db": db}, "matches": matches}


def match(severity, state, vid="CVE-2026-0001", name="libx"):
    return {"vulnerability": {"id": vid, "severity": severity, "fix": {"state": state, "versions": ["2"] if state == "fixed" else []}},
            "artifact": {"name": name, "version": "1", "type": "deb"}}


class Evaluate(unittest.TestCase):
    def test_clean_report_passes(self):
        self.assertEqual(scan_gate.evaluate(report([]), NOW)["status"], "pass")

    def test_low_and_negligible_need_assessment(self):
        r = scan_gate.evaluate(report([match("Low", "fixed"), match("Negligible", "not-fixed", "CVE-2")]), NOW)
        self.assertEqual(r["status"], "needs-assessment")
        self.assertEqual(r["counts"], {"Low": 1, "Negligible": 1})
        self.assertEqual(len(r["assessment_required"]), 2)

    def test_unknown_severity_or_incomplete_finding_is_unknown(self):
        self.assertEqual(scan_gate.evaluate(report([match("UNKNOWN", "fixed")]), NOW)["status"], "unknown")
        broken = match("Medium", "fixed")
        del broken["artifact"]["version"]
        self.assertEqual(scan_gate.evaluate(report([broken]), NOW)["status"], "unknown")

    def test_medium_is_never_automatic_pass(self):
        for state in ("fixed", "not-fixed", "wont-fix", None):
            r = scan_gate.evaluate(report([match("Medium", state)]), NOW)
            self.assertEqual(r["status"], "needs-assessment", state)
            self.assertEqual(r["assessment_required"][0]["severity"], "Medium")

    def test_fixable_high_fails(self):
        r = scan_gate.evaluate(report([match("High", "fixed")]), NOW)
        self.assertEqual(r["status"], "fail")
        self.assertEqual(r["fixable_blocking"][0]["fix_versions"], ["2"])

    def test_fixed_unavailable_requires_explicit_evidence_and_assessment(self):
        assessment = {"id": "CVE-2026-0001", "package": "libx", "version": "1", "type": "deb",
                      "exploitable": False, "reasoning": "No exposure", "evidence": "Code review"}
        finding = report([match("High", "fixed")])
        self.assertEqual(scan_gate.evaluate(finding, NOW, [assessment])["status"], "fail")
        assessment.update(fixed_version_not_released=True, fix_unavailable_evidence="https://example.org/fix",
                          fix_unavailable_versions=["2"], fix_unavailable_checked=NOW.date().isoformat())
        result = scan_gate.evaluate(finding, NOW, [assessment])
        self.assertEqual(result["status"], "needs-assessment")
        self.assertEqual(len(result["assessment_required"]), 1)
        self.assertEqual(scan_gate.evaluate(report([match("High", "not-fixed")]), NOW, [assessment])["status"], "needs-assessment")
        assessment["fix_unavailable_evidence"] = ""
        self.assertEqual(scan_gate.evaluate(finding, NOW, [assessment])["status"], "fail")

    def unavailable_assessment(self):
        return {"id": "CVE-2026-0001", "package": "libx", "version": "1", "type": "deb",
                "exploitable": False, "reasoning": "No exposure", "evidence": "Code review",
                "fixed_version_not_released": True, "fix_unavailable_versions": ["2"],
                "fix_unavailable_checked": NOW.date().isoformat(),
                "fix_unavailable_evidence": "https://example.org/fix"}

    def test_invalid_unavailable_fix_metadata_blocks(self):
        changes = {
            "fix_unavailable_evidence": (None, "", "https://", "https:// ", "https:///fix", "http://example.org/fix", "https://["),
            "fix_unavailable_checked": (None, "", "invalid", "2026-02-30", "20261015", "2026-10-15T00:00:00Z",
                                        (NOW.date() - timedelta(days=15)).isoformat(),
                                        (NOW.date() + timedelta(days=1)).isoformat()),
            "fix_unavailable_versions": (None, [], ["3"], ["2", "3"], "2"),
            "id": ("CVE-OTHER",), "package": ("other",), "version": ("0",), "type": ("apk",),
            "exploitable": (True, None, "false", 0),
            "fixed_version_not_released": (False, "true", 1),
        }
        for field, values in changes.items():
            for value in values:
                with self.subTest(field=field, value=value):
                    assessment = self.unavailable_assessment()
                    assessment[field] = value
                    self.assertEqual(scan_gate.evaluate(report([match("High", "fixed")]), NOW,
                                                        [assessment])["status"], "fail")
            with self.subTest(missing=field):
                assessment = self.unavailable_assessment()
                del assessment[field]
                self.assertEqual(scan_gate.evaluate(report([match("High", "fixed")]), NOW,
                                                    [assessment])["status"], "fail")

    def test_unavailable_fix_date_boundary(self):
        for days in (0, 14, 15):
            with self.subTest(days=days):
                assessment = self.unavailable_assessment()
                assessment["fix_unavailable_checked"] = (NOW.date() - timedelta(days=days)).isoformat()
                self.assertEqual(scan_gate.evaluate(report([match("High", "fixed")]), NOW,
                                                    [assessment])["status"],
                                 "needs-assessment" if days <= 14 else "fail")

    def test_new_scan_fix_version_invalidates_assessment(self):
        finding = match("High", "fixed")
        finding["vulnerability"]["fix"]["versions"] = ["3"]
        self.assertEqual(scan_gate.evaluate(report([finding]), NOW,
                                            [self.unavailable_assessment()])["status"], "fail")

    def test_scan_fix_versions_match_unavailable_versions_in_any_order(self):
        finding = match("High", "fixed")
        finding["vulnerability"]["fix"]["versions"] = ["2", "3"]
        assessment = dict(self.unavailable_assessment(), fix_unavailable_versions=["3", "2"])
        self.assertEqual(scan_gate.evaluate(report([finding]), NOW, [assessment])["status"], "needs-assessment")

    def test_fixed_finding_without_versions_still_blocks(self):
        for versions in (None, [], "2"):
            with self.subTest(versions=versions):
                finding = match("High", "fixed")
                finding["vulnerability"]["fix"]["versions"] = versions
                for assessments in ([], [self.unavailable_assessment()]):
                    self.assertEqual(scan_gate.evaluate(report([finding]), NOW, assessments)["status"], "fail")

    def test_fixable_critical_fails_even_with_unfixed(self):
        r = scan_gate.evaluate(report([match("Critical", "fixed"), match("High", "not-fixed", "CVE-2")]), NOW)
        self.assertEqual(r["status"], "fail")

    def test_critical_cannot_use_dated_unavailable_fix(self):
        result = scan_gate.evaluate(report([match("Critical", "fixed")]), NOW, [self.unavailable_assessment()])
        self.assertEqual(result["status"], "fail")

    def test_unfixed_high_is_never_pass(self):
        for state in ("not-fixed", "wont-fix", "unknown", None):
            r = scan_gate.evaluate(report([match("High", state)]), NOW)
            self.assertEqual(r["status"], "needs-assessment", state)

    def test_missing_database_time_is_unknown(self):
        self.assertEqual(scan_gate.evaluate({"descriptor": {}, "matches": []}, NOW)["status"], "unknown")

    def test_flat_database_layout_is_read(self):
        self.assertEqual(scan_gate.evaluate(report([], nested=False), NOW)["status"], "pass")

    def test_stale_database_is_unknown(self):
        old = (NOW - timedelta(hours=49)).isoformat()
        self.assertEqual(scan_gate.evaluate(report([], built=old), NOW)["status"], "unknown")

    def test_future_database_is_unknown(self):
        future = (NOW + timedelta(hours=3)).isoformat()
        self.assertEqual(scan_gate.evaluate(report([], built=future), NOW)["status"], "unknown")

    def test_missing_matches_is_unknown(self):
        self.assertEqual(scan_gate.evaluate({"descriptor": {"db": {"built": "2026-10-14T20:00:00Z"}}}, NOW)["status"], "unknown")


class Command(unittest.TestCase):
    def run_gate(self, content):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "r.json")
            with open(path, "w") as stream:
                stream.write(content)
            out = os.path.join(tmp, "o.json")
            summary = os.path.join(tmp, "s.md")
            proc = subprocess.run([sys.executable, scan_gate.__file__, path, "--name", "t", "--output", out, "--summary", summary],
                                  capture_output=True, text=True)
            with open(out) as stream, open(summary) as text:
                return proc.returncode, json.load(stream), text.read()

    def fresh(self, matches):
        return json.dumps(report(matches, built=datetime.now(timezone.utc).isoformat()))

    def test_rc_pass(self):
        self.assertEqual(self.run_gate(self.fresh([]))[0], 0)

    def test_rc_fail(self):
        rc, result, summary = self.run_gate(self.fresh([match("High", "fixed")]))
        self.assertEqual((rc, result["status"]), (1, "fail"))
        self.assertIn("CVE-2026-0001", summary)

    def test_rc_needs_assessment_is_zero_but_recorded(self):
        rc, result, summary = self.run_gate(self.fresh([match("Critical", "not-fixed")]))
        self.assertEqual((rc, result["status"]), (0, "needs-assessment"))
        self.assertIn("written assessment required", summary)

    def test_rc_malformed_json_is_unknown(self):
        rc, result, _ = self.run_gate("{not json")
        self.assertEqual((rc, result["status"]), (2, "unknown"))

    def test_rc_empty_file_is_unknown(self):
        self.assertEqual(self.run_gate("")[0], 2)


class AlpineRelease(unittest.TestCase):
    """A release directory with a reduced Alpine main APKINDEX and isolated repository assessments."""

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.release = self.root / "release"
        self.release.mkdir()
        source = Path(scan_gate.__file__).resolve().parent
        for name in ("scan_gate.py", "assessment_check.py", "apk_index.py"):
            shutil.copy(source / name, self.release)
        shutil.copy(source.parent / "Dockerfile", self.root)
        self.index = self.root / "APKINDEX.tar.gz"
        self.record = dict(id="CVE-2026-38753", package="busybox", version="1.37.0-r32", type="apk",
                           exploitable=False, reasoning="No local AWK execution", evidence="Reviewed startup",
                           fix_unavailable_for=["linux/arm64"])
        self.finding = match("High", "fixed", self.record["id"], "busybox")
        self.finding["artifact"].update(version="1.37.0-r32", type="apk")
        self.finding["vulnerability"]["fix"]["versions"] = ["1.37.0-r34"]
        self.write_index("1.37.0-r32")

    def write_index(self, *versions, arch="aarch64", package="busybox"):
        content = "".join(f"P:{package}\nV:{v}\nA:{arch}\n\n" for v in versions).encode()
        with tarfile.open(self.index, "w:gz") as archive:
            item = tarfile.TarInfo("APKINDEX")
            item.size = len(content)
            archive.addfile(item, io.BytesIO(content))

    def scan(self, arch, version="3.24.1"):
        ref = "example/app@sha256:" + "a" * 64
        data = report([self.finding], datetime.now(timezone.utc).isoformat())
        data["source"] = {"type": "image", "target": {"userInput": ref, "repoDigests": [ref],
                                                      "os": "linux", "architecture": arch}}
        data["distro"] = {"name": "alpine", "version": version}
        return data


class AlpineFix(AlpineRelease):
    """CLI with a local index."""

    def gate(self, expected, *, arch="arm64", records=None, asset=False, data=None):
        repo = self.release / "vulnerability-assessments.json"
        repo.write_text(json.dumps([self.record] if records is None else records))
        (self.root / "asset.json").write_text(json.dumps([self.record]))
        (self.root / "report.json").write_text(json.dumps(data or self.scan(arch)))
        proc = subprocess.run([sys.executable, "-B", "release/scan_gate.py", "report.json", "--name", "linux/" + arch,
                               "--apk-index", self.index.name, "--summary", "summary", "--output", "gate.json",
                               *(["--assessments", "asset.json"] if asset else [])],
                              cwd=self.root, capture_output=True, text=True)
        self.assertEqual(proc.returncode, expected, proc.stdout + proc.stderr)
        result = json.loads((self.root / "gate.json").read_text())
        if expected == 2:
            self.assertEqual(result["status"], "unknown")
            return result
        self.assertEqual(len(result["fixable_blocking"]), expected)
        self.assertEqual(len(result["fix_unavailable_assessed"]), 1 - expected)
        return result

    def test_assessed_unpublished_fix_visible_in_both_outputs(self):
        result = self.gate(0)
        self.assertEqual(result["status"], "pass")
        self.assertEqual(result["fix_unavailable_assessed"][0]["id"], self.record["id"])
        info = result["apk_index"]
        self.assertEqual(info["repository"], "v3.24/main/aarch64")
        self.assertEqual(info["sha256"], hashlib.sha256(self.index.read_bytes()).hexdigest())
        summary = (self.root / "summary").read_text()
        for value in ("Fix not published for this architecture (assessed)", info["sha256"], info["downloaded_at"]):
            self.assertIn(value, summary)

    def test_any_published_fix_blocks(self):
        for version in ("1.37.0-r34", "1.37.0-r100", "1.38.0-r0"):
            with self.subTest(version=version):
                self.write_index(version, "1.37.0-r32")
                self.gate(1)
        self.finding["vulnerability"]["fix"]["versions"].append("1.37.0-r33")
        self.write_index("1.37.0-r33")
        self.gate(1)

    def test_requires_matching_repository_assessment(self):
        self.gate(1, records=[])
        self.gate(1, records=[], asset=True)
        for change in (dict(exploitable=True), dict(reasoning=" "), dict(evidence=""), dict(version="1.37.0-r31"),
                       dict(fix_unavailable_for="linux/arm64"), dict(fix_unavailable_for=["linux/amd64"])):
            with self.subTest(change=change):
                self.gate(1, records=[dict(self.record, **change)])
        self.gate(1, arch="amd64")

    def test_conflicting_decision_blocks(self):
        self.gate(1, records=[self.record, dict(self.record, exploitable=True)])

    def test_local_index_cannot_authorize_release(self):
        self.assertEqual(self.gate(0)["apk_index"]["source"], "local")
        proc = subprocess.run([sys.executable, "-B", "release/assessment_check.py", "gate.json"],
                              cwd=self.root, capture_output=True, text=True)
        self.assertEqual(proc.returncode, 1, proc.stdout + proc.stderr)
        self.assertIn("APKINDEX", proc.stdout)

    def https_gate(self, second):
        data = self.scan("arm64")
        with patch("apk_index.urlopen", side_effect=[io.BytesIO(self.index.read_bytes()), io.BytesIO(second)]) as fetch:
            gate = scan_gate.evaluate(data, datetime.now(timezone.utc), [self.record], platform="linux/arm64")
        self.assertEqual(fetch.call_count, 2)
        self.assertEqual(fetch.call_args.args[0].full_url,
                         "https://dl-cdn.alpinelinux.org/alpine/v3.24/main/aarch64/APKINDEX.tar.gz")
        return gate

    def test_different_https_downloads_block(self):
        second = self.index.read_bytes()
        self.write_index("1.37.0-r31")
        result = self.https_gate(second)
        self.assertEqual(result["status"], "fail")
        self.assertEqual(result["apk_index"]["error"], "ValueError")
        self.assertEqual(result["fix_unavailable_assessed"], [])

    def test_recheck_scoped_assessment_and_reject_asset_fallback(self):
        gate = self.https_gate(self.index.read_bytes())
        self.assertEqual(gate["status"], "pass")
        self.assertEqual(gate["apk_index"]["source"], "https")
        gate["image"] = scan_gate.scan_image(self.scan("arm64"))
        (self.root / "gate.json").write_text(json.dumps(gate))
        (self.root / "asset.json").write_text(json.dumps([self.record]))
        for records, expected in (([self.record], 0), ([], 1), ([dict(self.record, exploitable=True)], 1)):
            (self.release / "vulnerability-assessments.json").write_text(json.dumps(records))
            proc = subprocess.run([sys.executable, "-B", "release/assessment_check.py", "gate.json",
                                   "--assessments", "asset.json"], cwd=self.root, capture_output=True, text=True)
            self.assertEqual(proc.returncode, expected, proc.stdout + proc.stderr)

    def test_amd64_uses_its_own_index_and_pin(self):
        self.record["fix_unavailable_for"] = ["linux/amd64"]
        self.write_index("1.37.0-r32", arch="x86_64")
        base = self.root / "Dockerfile"
        base.write_text(base.read_text().replace("alpine3.24", "alpine3.25"))
        data = self.scan("amd64", "3.25")
        self.assertEqual(self.gate(0, arch="amd64", data=data)["apk_index"]["repository"], "v3.25/main/x86_64")
        base.write_text("")
        self.gate(1, arch="amd64", data=data)

    def test_unavailable_corrupt_or_unrelated_index_blocks(self):
        self.index.unlink()
        self.gate(1)
        self.write_index("1.37.0-r32")
        self.index.write_bytes(self.index.read_bytes()[:-4])
        self.gate(1)
        self.write_index("1.37.0-r32", arch="x86_64")
        self.gate(1)
        self.write_index("invalid")
        self.gate(1)

    def test_critical_blocks_even_with_assessment_and_unpublished_fix(self):
        self.finding["vulnerability"]["severity"] = "Critical"
        self.assertEqual(self.gate(1)["fixable_blocking"][0]["severity"], "Critical")

    def test_numeric_revision(self):
        self.write_index("1.37.0-r9")
        self.gate(0)
        self.write_index("1.37.0-r100")
        self.gate(1)

    def test_missing_package_blocks(self):
        self.write_index("1.37.0-r32", package="busybox-binsh")
        self.gate(1)

    def test_installed_at_or_above_fix_blocks(self):
        for version in ("1.37.0-r34", "1.37.0-r35"):
            with self.subTest(version=version):
                self.finding["artifact"]["version"] = self.record["version"] = version
                self.gate(1)

    def test_noarch_package_in_platform_index(self):
        self.write_index("1.37.0-r32", arch="noarch")
        self.gate(0)

    def test_name_must_match_image(self):
        data = self.scan("amd64")
        self.assertIn("architecture amd64", self.gate(2, data=data)["reason"])
        self.assertEqual(scan_gate.evaluate(data, datetime.now(timezone.utc), [self.record],
                                            platform="linux/arm64", apk_index=self.index)["status"], "fail")

    def test_name_alone_cannot_establish_image_platform(self):
        data = self.scan("arm64")
        del data["source"]["target"]["architecture"]
        self.gate(1, data=data)

    def test_requires_matching_alpine_branch(self):
        for version in ("3.23.9", "3.240.0", None):
            with self.subTest(version=version):
                self.gate(1, data=self.scan("arm64", version))
        data = self.scan("arm64")
        del data["distro"]
        self.gate(1, data=data)


class WorkflowCalls(AlpineRelease):
    """The gate commands of cve-daily.yml and candidate.yml, run as written, with a recorded APKINDEX download."""

    WORKFLOWS = Path(scan_gate.__file__).resolve().parents[1] / ".github/workflows"
    # sitecustomize replaces only the network: apk_index reads the reduced index as its HTTPS answer.
    OFFLINE = ("import io, os, urllib.request\n"
               "from pathlib import Path\n"
               "urllib.request.urlopen = lambda request, timeout=None: "
               "io.BytesIO(Path(os.environ['APKINDEX_ANSWER']).read_bytes())\n")

    def commands(self, workflow):
        lines = [line.strip() for line in (self.WORKFLOWS / workflow).read_text(encoding="utf-8").splitlines()]
        first, = (n for n, line in enumerate(lines) if line.startswith("python3 -B release/scan_gate.py "))
        last, = (n for n, line in enumerate(lines) if line.startswith("python3 -B release/assessment_check.py "))
        block = lines[first:last + 1]
        if workflow == "cve-daily.yml":
            self.assertEqual((lines[first - 1], lines[last + 1]), ("rc=0", 'exit "$rc"'))
            block = lines[first - 1:last + 2]
        return "\n".join(["set -euo pipefail", *block])

    def workflow(self, workflow, expected, *, arch="arm64", data=None, tag="v1.0.25"):
        out = self.root / "out"
        shutil.rmtree(out, ignore_errors=True)
        out.mkdir()
        (self.release / "vulnerability-assessments.json").write_text(json.dumps([self.record]))
        (out / f"grype-{arch}.json").write_text(json.dumps(data or self.scan(arch)))
        site = self.root / "site"
        site.mkdir(exist_ok=True)
        (site / "sitecustomize.py").write_text(self.OFFLINE)
        programs = self.root / "bin"
        programs.mkdir(exist_ok=True)
        if not (programs / "python3").exists():
            (programs / "python3").symlink_to(sys.executable)
        environment = dict(os.environ, ARCH=arch, tag=tag, version=tag[1:], PYTHONPATH=str(site),
                           PATH=f"{programs}:{os.environ['PATH']}", APKINDEX_ANSWER=str(self.index),
                           GITHUB_STEP_SUMMARY=str(self.root / "summary"))
        proc = subprocess.run(["bash", "-c", self.commands(workflow)], cwd=self.root, env=environment,
                              capture_output=True, text=True, timeout=60)
        self.assertEqual(proc.returncode, expected, proc.stdout + proc.stderr)
        return json.loads((out / f"gate-{arch}.json").read_text())

    def test_both_workflows_apply_the_exception_of_the_scanned_platform(self):
        for arch, index in (("arm64", "aarch64"), ("amd64", "x86_64")):
            self.record["fix_unavailable_for"] = ["linux/" + arch]
            self.write_index("1.37.0-r32", arch=index)
            for workflow, name in (("candidate.yml", "linux/" + arch), ("cve-daily.yml", "v1.0.25 linux/" + arch)):
                with self.subTest(workflow=workflow, arch=arch):
                    result = self.workflow(workflow, 0, arch=arch)
                    self.assertEqual((result["name"], result["status"]), (name, "pass"))
                    self.assertEqual(len(result["fix_unavailable_assessed"]), 1)

    def test_both_workflows_block_without_an_exception_for_the_platform(self):
        self.record["fix_unavailable_for"] = ["linux/amd64"]
        for workflow in ("candidate.yml", "cve-daily.yml"):
            with self.subTest(workflow=workflow):
                self.assertEqual(self.workflow(workflow, 1)["fix_unavailable_assessed"], [])

    def test_both_workflows_block_when_the_scan_does_not_confirm_the_platform(self):
        for field in ("os", "architecture", "repoDigests"):
            data = self.scan("arm64")
            del data["source"]["target"][field]
            for workflow in ("candidate.yml", "cve-daily.yml"):
                with self.subTest(workflow=workflow, field=field):
                    self.assertEqual(self.workflow(workflow, 1, data=data)["fix_unavailable_assessed"], [])

    def test_unknown_or_ambiguous_name_applies_no_exception(self):
        (self.release / "vulnerability-assessments.json").write_text(json.dumps([self.record]))
        (self.root / "report.json").write_text(json.dumps(self.scan("arm64")))
        for name in ("v1.0.25", "v1.0.25 arm64", "v1.0.25 linux/arm64/v8", "v1.0.25 xlinux/arm64",
                     "linux/amd64 linux/arm64", "linux/arm64 linux/arm64", "windows/amd64 linux/arm64",
                     "linux/arm64 windows/amd64", "windows/arm64"):
            with self.subTest(name=name):
                proc = subprocess.run([sys.executable, "-B", "release/scan_gate.py", "report.json", "--name", name,
                                       "--apk-index", self.index.name, "--output", "gate.json"],
                                      cwd=self.root, capture_output=True, text=True)
                self.assertEqual(proc.returncode, 1, proc.stdout + proc.stderr)
                self.assertEqual(json.loads((self.root / "gate.json").read_text())["fix_unavailable_assessed"], [])


class ImageIdentity(unittest.TestCase):
    """The gate result names the scanned image for digest-bound assessments (DK10)."""

    DIGEST = "sha256:" + "ab" * 32

    def test_candidate_scan_of_a_pushed_digest(self):
        # candidate.yml: grype "docker:$IMAGE@<digest>" --name "linux/$ARCH"
        ref = "ghcr.io/example/netops@" + self.DIGEST
        found = {"source": {"type": "image", "target": {"userInput": ref, "repoDigests": [ref], "architecture": "arm64"}}}
        self.assertEqual(scan_gate.image_identity(found, "linux/arm64"), {"digest": self.DIGEST, "architecture": "arm64"})
        # Without architecture metadata the name fills it; cve-daily.yml: --name "v1.0.13 linux/amd64"
        del found["source"]["target"]["architecture"]
        self.assertEqual(scan_gate.image_identity(found, "v1.0.13 linux/amd64")["architecture"], "amd64")

    def test_name_cannot_override_the_scanned_architecture(self):
        # Review O4 finding 1: --name linux/<arch> replaced the architecture of the Grype metadata.
        ref = "ghcr.io/example/netops@" + self.DIGEST
        found = {"source": {"type": "image", "target": {"userInput": ref, "architecture": "amd64"}}}
        identity = scan_gate.image_identity(found, "linux/arm64")
        self.assertIsNone(identity["architecture"])
        self.assertEqual(identity["conflict"], "the scan metadata names architecture amd64, --name says linux/arm64")
        self.assertEqual(scan_gate.image_identity(found, "t"), {"digest": self.DIGEST, "architecture": "amd64"})

    def test_unknown_or_ambiguous_image(self):
        other = "ghcr.io/example/netops@sha256:" + "cd" * 32
        cases = ({}, {"source": "x"}, {"source": {"target": {"userInput": "netops:latest", "repoDigests": "x"}}},
                 {"source": {"target": {"userInput": "a@" + self.DIGEST, "repoDigests": [other]}}})
        for value in cases:
            with self.subTest(value=value):
                self.assertIsNone(scan_gate.image_identity(value, "t")["digest"])
                self.assertIsNone(scan_gate.image_identity(value, "t")["architecture"])

    def test_command_records_the_image(self):
        with tempfile.TemporaryDirectory() as tmp:
            path, out = os.path.join(tmp, "r.json"), os.path.join(tmp, "o.json")
            value = report([], built=datetime.now(timezone.utc).isoformat())
            value["source"] = {"type": "image", "target": {"userInput": "netops@" + self.DIGEST}}
            with open(path, "w") as stream:
                json.dump(value, stream)
            proc = subprocess.run([sys.executable, scan_gate.__file__, path, "--name", "linux/amd64", "--output", out],
                                  capture_output=True, text=True)
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            with open(out) as stream:
                self.assertEqual(json.load(stream)["image"], {"digest": self.DIGEST, "architecture": "amd64"})
            value["source"]["target"]["architecture"] = "arm64"
            with open(path, "w") as stream:
                json.dump(value, stream)
            proc = subprocess.run([sys.executable, scan_gate.__file__, path, "--name", "linux/amd64", "--output", out],
                                  capture_output=True, text=True)
            self.assertEqual(proc.returncode, 2, proc.stdout + proc.stderr)
            with open(out) as stream:
                gate = json.load(stream)
            self.assertEqual(gate["status"], "unknown")
            self.assertIn("image identity: the scan metadata names architecture arm64", gate["reason"])


class DailyScan(unittest.TestCase):
    """Run both workflow commands against the supplied 2026-11-12 findings."""

    SCAN_TIME = "2026-11-24T22:00:00+00:00"
    DIGESTS = {
        "1.0.13": {
            "amd64": "sha256:3af9095ec06347995c8b0b28df4339e2472ce0519e00fb8559fca49affa0a2f7",
            "arm64": "sha256:120cd8915780e3ca2f060fd33da2a63fc50b47491d10c24d71bab940b2815ac8",
        },
        "1.0.7": {
            "amd64": "sha256:2e872ad1fa248cf8bdd1ffc23ce450ad1ddda490f732251a77374a195a7cd3e2",
            "arm64": "sha256:f57b5161174ac06d31df22535655f1511bd075da9f6d483f20d24fb0615166fd",
        },
        "1.0.12": {
            "amd64": "sha256:16b0652b5b73f9c3ba6f3c63f6c551893722bcc77ee16fa3013ce966e0a3dd52",
            "arm64": "sha256:bca02cebda61ad93cbee1167ff9654bfeeb4dbe4631fa0e22e006c41f4382af7",
        },
    }

    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.directory = Path(temporary.name)
        release = Path(scan_gate.__file__).resolve().parent
        for name in ("scan_gate.py", "assessment_check.py", "vulnerability-assessments.json",
                     "historical-vulnerability-assessments.json"):
            shutil.copyfile(release / name, self.directory / name)
        # Frozen 17-entry assessment list from the 1.0.7 release.
        self.asset = self.directory / "netops-1.0.7-vulnerability-assessments.json"
        shutil.copyfile(release / "tests/fixtures/assessments-1.0.7.json", self.asset)
        self.repository = self.directory / "vulnerability-assessments.json"
        self.records = json.loads(self.repository.read_text(encoding="utf-8"))
        identities = [("CVE-2025-15367", "python", "3.14.10", "binary"),
                      ("CVE-2026-103995", "python", "3.14.10", "binary"),
                      ("CVE-2026-116566", "python", "3.14.10", "binary"),
                      ("CVE-2026-119170", "python", "3.14.10", "binary")]
        identities += [("CVE-2025-60876", package, "1.37.0-r31", "apk")
                       for package in ("busybox", "busybox-binsh", "ssl_client")]
        identities += [("CVE-2026-%s" % number, "sqlite-libs", "3.53.4-r0", "apk")
                       for number in (*range(119371, 119380), 119586, 119591)]
        findings = []
        for vid, package, version, kind in identities:
            finding = match("High", "fixed" if vid == "CVE-2026-119170" else "not-fixed", vid, package)
            finding["artifact"].update(version=version, type=kind)
            finding["vulnerability"]["fix"]["versions"] = ["3.14.11"] if vid == "CVE-2026-119170" else []
            findings.append(finding)
        self.scan_report = report(findings, built=self.SCAN_TIME)

    def run_daily(self, arch, scan_asset=False, check_asset=True, *, version="1.0.7", digest=None, pinned=True):
        digest = digest if digest is not None else self.DIGESTS[version][arch]
        ref = "ghcr.io/radek-cerny-soukr/netops@" + digest
        source = {"type": "image", "target": {"userInput": ref, "repoDigests": [ref] if pinned else [],
                                               "os": "linux", "architecture": arch}}
        report_path = self.directory / "grype.json"
        report_path.write_text(json.dumps(dict(self.scan_report, source=source)), encoding="utf-8")
        gate_path = self.directory / ("gate-%s.json" % arch)
        # The daily workflow passes the asset only to assessment_check.
        # Exercise optional scan_gate --assessments as well.
        asset_args = ["--assessments", str(self.asset)]
        # Keep the frozen report and fix-availability check on the same clock after the evidence expires.
        run_at_scan_time = """\
import sys
from datetime import datetime
from unittest.mock import patch
import scan_gate
now = datetime.fromisoformat(sys.argv.pop(1))
with patch.object(scan_gate, "datetime", wraps=datetime) as clock:
    clock.now.return_value = now
    sys.exit(scan_gate.main())
"""
        scan = subprocess.run([sys.executable, "-B", "-c", run_at_scan_time, self.SCAN_TIME, str(report_path),
                               "--name", f"v{version} linux/{arch}", "--output", str(gate_path),
                               *(asset_args if scan_asset else [])], cwd=self.directory,
                              text=True, capture_output=True)
        check = subprocess.run([sys.executable, "-B", str(self.directory / "assessment_check.py"), str(gate_path),
                                *(asset_args if check_asset else [])], cwd=self.directory.parent,
                               text=True, capture_output=True)
        return scan, check, json.loads(gate_path.read_text(encoding="utf-8"))

    def scope_repository(self, selected, *versions, requires=None):
        """Scope the selected repository records to the images of the given releases in the test copy.

        The 1.0.14 repository records carry no image_digests or requires (as in 1.0.13), so the tests of the
        scoping mechanism add the scope to the copied repository file themselves."""
        for record in self.records:
            if selected(record):
                if versions:
                    record["image_digests"] = {"linux/" + arch: [self.DIGESTS[version][arch] for version in versions]
                                               for arch in ("amd64", "arm64")}
                if requires:
                    record["requires"] = requires
        self.repository.write_text(json.dumps(self.records), encoding="utf-8")

    def test_both_architectures_pass_with_old_asset_and_repository_overlay(self):
        old = json.loads(self.asset.read_text(encoding="utf-8"))
        self.assertEqual(len(old), 17)
        self.assertNotIn("CVE-2026-119170", {a["id"] for a in old})
        for arch in ("amd64", "arm64"):
            for scan_asset in (False, True):
                with self.subTest(arch=arch, scan_asset=scan_asset):
                    scan, check, gate = self.run_daily(arch, scan_asset=scan_asset)
                    self.assertEqual(scan.returncode, 0, scan.stdout + scan.stderr)
                    self.assertEqual(check.returncode, 0, check.stdout + check.stderr)
                    self.assertEqual(gate["status"], "needs-assessment")
                    self.assertEqual(len(gate["assessment_required"]), 18)
                    self.assertEqual(gate["fixable_blocking"], [])
                    self.assertEqual(gate["name"], "v1.0.7 linux/" + arch)
                    self.assertEqual(gate["image"], {"platform": "linux/" + arch, "architecture": arch,
                                                     "digest": self.DIGESTS["1.0.7"][arch]})

    def test_later_historical_release_passes_without_released_asset(self):
        for arch in ("amd64", "arm64"):
            with self.subTest(arch=arch):
                scan, check, gate = self.run_daily(arch, check_asset=False, version="1.0.12")
                self.assertEqual(scan.returncode, 0, scan.stdout + scan.stderr)
                self.assertEqual(check.returncode, 0, check.stdout + check.stderr)
                self.assertEqual(len(gate["assessment_required"]), 18)

    def test_historical_fixed_exception_requires_the_exact_platform_digest(self):
        self.scope_repository(lambda a: a["id"] == "CVE-2026-119170", "1.0.7")
        for options in ({"digest": "sha256:" + "0" * 64},
                        {"digest": self.DIGESTS["1.0.7"]["arm64"]}, {"pinned": False}):
            with self.subTest(options=options):
                scan, check, gate = self.run_daily("amd64", check_asset=False, **options)
                self.assertEqual(scan.returncode, 1, scan.stdout + scan.stderr)
                self.assertEqual(check.returncode, 1, check.stdout + check.stderr)
                self.assertEqual(gate["fixable_blocking"][0]["id"], "CVE-2026-119170")

    def test_historical_assessment_cannot_cover_another_image(self):
        self.scan_report["matches"] = self.scan_report["matches"][:3]
        scoped = {(f["vulnerability"]["id"], f["artifact"]["version"]) for f in self.scan_report["matches"]}
        self.scope_repository(lambda a: (a["id"], a["version"]) in scoped, "1.0.7")
        for options in ({"digest": "sha256:" + "0" * 64},
                        {"digest": self.DIGESTS["1.0.7"]["arm64"]}, {"pinned": False}):
            with self.subTest(options=options):
                scan, check, gate = self.run_daily("amd64", scan_asset=True, **options)
                self.assertEqual(scan.returncode, 0, scan.stdout + scan.stderr)
                self.assertEqual(gate["status"], "needs-assessment")
                self.assertEqual(check.returncode, 1, check.stdout + check.stderr)
                for finding in self.scan_report["matches"]:
                    self.assertIn(f"{finding['vulnerability']['id']}|python|3.14.10|binary", check.stdout)

    def test_fixed_exception_cannot_fall_back_to_an_unscoped_asset(self):
        finding = self.scan_report["matches"][3]
        self.scan_report["matches"] = [finding]
        stale_record = next(a.copy() for a in self.records if a["id"] == finding["vulnerability"]["id"]
                            and a["version"] == "3.14.10")
        self.assertNotIn("image_digests", stale_record)
        self.scope_repository(lambda a: (a["id"], a["version"]) == (stale_record["id"], "3.14.10"), "1.0.7")
        self.asset.write_text(json.dumps([stale_record]), encoding="utf-8")
        for options in ({}, {"digest": "sha256:" + "0" * 64},
                        {"digest": self.DIGESTS["1.0.7"]["arm64"]}, {"pinned": False}):
            with self.subTest(options=options):
                scan, check, gate = self.run_daily("amd64", scan_asset=True, **options)
                expected = 1 if options else 0
                self.assertEqual(scan.returncode, expected, scan.stdout + scan.stderr)
                self.assertEqual(check.returncode, expected, check.stdout + check.stderr)
                self.assertEqual(bool(gate["fixable_blocking"]), bool(options))

    def test_openssl_assessments_require_a_probed_platform_digest(self):
        def historical_openssl(record):
            return record["package"] in ("libcrypto3", "libssl3") and record["version"] == "3.5.9-r1"

        openssl = [a for a in self.records if historical_openssl(a)]
        self.assertEqual(len(openssl), 14)
        self.assertFalse(any("image_digests" in a for a in openssl))
        self.scope_repository(historical_openssl, "1.0.13")
        self.scan_report["matches"] = []
        for record in openssl:
            finding = match("High", "not-fixed", record["id"], record["package"])
            finding["artifact"].update(version=record["version"], type=record["type"])
            self.scan_report["matches"].append(finding)
        # Simulate an older release asset whose OpenSSL entries had no image scope.
        self.asset.write_text(json.dumps([{k: v for k, v in a.items() if k != "image_digests"}
                                          for a in openssl]), encoding="utf-8")
        for arch, options in (("amd64", {}), ("arm64", {}), ("amd64", {"pinned": False}),
                              ("amd64", {"digest": "sha256:" + "0" * 64}),
                              ("amd64", {"digest": self.DIGESTS["1.0.13"]["arm64"]})):
            with self.subTest(arch=arch, options=options):
                scan, check, gate = self.run_daily(arch, scan_asset=True, version="1.0.13", **options)
                self.assertEqual(scan.returncode, 0, scan.stdout + scan.stderr)
                self.assertEqual(len(gate["assessment_required"]), len(openssl))
                self.assertEqual(check.returncode, 1 if options else 0, check.stdout + check.stderr)

    def test_current_python_assessment_cannot_cover_an_unverified_image(self):
        record = next(a for a in self.records if a["id"] == "CVE-2026-116566" and a["version"] == "3.15.2")
        self.assertNotIn("requires", record)
        self.scope_repository(lambda a: a is record, requires="nul-rejection")
        finding = match("High", "not-fixed", record["id"], record["package"])
        finding["artifact"].update(version=record["version"], type=record["type"])
        self.scan_report["matches"] = [finding]
        for state, expected_scan in (("not-fixed", 0), ("fixed", 1)):
            with self.subTest(state=state):
                finding["vulnerability"]["fix"] = {"state": state, "versions": ["3.16.0"]}
                scan, check, gate = self.run_daily("amd64", digest="sha256:" + "0" * 64)
                self.assertEqual(scan.returncode, expected_scan, scan.stdout + scan.stderr)
                self.assertEqual(check.returncode, 1, check.stdout + check.stderr)
                findings = gate["assessment_required"] if state == "not-fixed" else gate["fixable_blocking"]
                self.assertEqual([entry["id"] for entry in findings], [record["id"]])

    def test_both_gates_require_confirmed_identity_for_nul_rejection(self):
        digest = "sha256:" + "1" * 64
        record = next(a for a in self.records if a["id"] == "CVE-2026-116566" and a["version"] == "3.15.2")
        record.update(exploitable=False, requires="nul-rejection", image_digests={"linux/amd64": [digest]},
                      fix_unavailable_checked=self.SCAN_TIME[:10])
        self.repository.write_text(json.dumps(self.records), encoding="utf-8")
        finding = match("High", "fixed", record["id"], record["package"])
        finding["artifact"].update(version=record["version"], type=record["type"])
        finding["vulnerability"]["fix"]["versions"] = record["fix_unavailable_versions"]
        self.scan_report["matches"] = [finding]
        for arch, pinned, expected in (("amd64", True, 0), ("amd64", False, 1), ("arm64", True, 1)):
            with self.subTest(arch=arch, pinned=pinned):
                scan, check, gate = self.run_daily(arch, digest=digest, pinned=pinned)
                self.assertEqual(scan.returncode, expected, scan.stdout + scan.stderr)
                self.assertEqual(check.returncode, expected, check.stdout + check.stderr)
                self.assertEqual(gate["status"], "needs-assessment" if expected == 0 else "fail")

    def test_released_python_daily_scan_requires_the_exact_platform_digest(self):
        historical = self.directory / "historical-vulnerability-assessments.json"
        released = next(record for record in json.loads(historical.read_text(encoding="utf-8"))
                        if record["id"] == "CVE-2026-116566" and record["version"] == "3.15.2")
        del released["image_digests"]  # The published 1.0.13 assessment had no scope.
        # A pending repository record for the same identity does not apply and still prevents the asset fallback.
        self.scope_repository(lambda a: (a["id"], a["version"]) == (released["id"], released["version"]),
                              requires="nul-rejection")
        self.asset.write_text(json.dumps([released]), encoding="utf-8")
        finding = match("Medium", "not-fixed", released["id"], released["package"])
        finding["artifact"].update(version=released["version"], type=released["type"])
        self.scan_report = report([finding], built=self.SCAN_TIME)
        for arch, options in (("amd64", {}), ("arm64", {}),
                              ("amd64", {"digest": "sha256:" + "0" * 64}),
                              ("amd64", {"digest": self.DIGESTS["1.0.13"]["arm64"]}),
                              ("amd64", {"pinned": False})):
            with self.subTest(arch=arch, options=options):
                scan, check, gate = self.run_daily(arch, version="1.0.13", **options)
                self.assertEqual(scan.returncode, 0, scan.stdout + scan.stderr)
                self.assertEqual(gate["status"], "needs-assessment")
                self.assertEqual([entry["id"] for entry in gate["assessment_required"]], [released["id"]])
                self.assertEqual(check.returncode, 1 if options else 0, check.stdout + check.stderr)
                if options:
                    self.assertIn("CVE-2026-116566|python|3.15.2|binary", check.stdout)

    def test_without_repository_119170_daily_scan_fails(self):
        self.repository.write_text(json.dumps([a for a in self.records if a["id"] != "CVE-2026-119170"]), encoding="utf-8")
        for arch in ("amd64", "arm64"):
            with self.subTest(arch=arch):
                scan, check, gate = self.run_daily(arch)
                self.assertEqual(scan.returncode, 1)
                self.assertEqual(check.returncode, 1)
                self.assertEqual(gate["status"], "fail")
                self.assertEqual(len(gate["assessment_required"]), 17)
                self.assertEqual(gate["fixable_blocking"][0]["id"], "CVE-2026-119170")

    def test_released_fix_still_blocks_even_with_nonexploitable_assessment(self):
        for assessment in self.records:
            if assessment["id"] == "CVE-2026-119170":
                assessment["fixed_version_not_released"] = False
        self.repository.write_text(json.dumps(self.records), encoding="utf-8")
        for arch in ("amd64", "arm64"):
            with self.subTest(arch=arch):
                scan, check, gate = self.run_daily(arch, scan_asset=True)
                self.assertEqual(scan.returncode, 1)
                self.assertEqual(check.returncode, 1)
                self.assertEqual(gate["fixable_blocking"][0]["fix_versions"], ["3.14.11"])

    def test_no_release_asset_needed(self):
        self.asset.unlink()
        for scan_asset, check_asset in ((False, False), (True, True)):
            with self.subTest(scan_asset=scan_asset, check_asset=check_asset):
                scan, check, gate = self.run_daily("amd64", scan_asset=scan_asset, check_asset=check_asset)
                self.assertEqual(scan.returncode, 0, scan.stdout + scan.stderr)
                self.assertEqual(check.returncode, 0, check.stdout + check.stderr)
                self.assertEqual(len(gate["assessment_required"]), 18)

    def test_asset_only_record_survives_merge_and_repository_overrides_stale_record(self):
        # Remove a repository assessment so that this finding must use the asset.
        self.records = [a for a in self.records if a["id"] != "CVE-2026-119591"]
        self.repository.write_text(json.dumps(self.records), encoding="utf-8")
        old = json.loads(self.asset.read_text(encoding="utf-8"))
        for assessment in old:
            if assessment["id"] == "CVE-2026-103995":
                assessment["exploitable"] = True
        self.asset.write_text(json.dumps(old), encoding="utf-8")
        scan, check, _ = self.run_daily("amd64", scan_asset=True)
        self.assertEqual(scan.returncode, 0, scan.stdout + scan.stderr)
        self.assertEqual(check.returncode, 0, check.stdout + check.stderr)


if __name__ == "__main__":
    unittest.main()
