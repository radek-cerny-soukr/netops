"""Release addendum (DK2): the acceptance results of the GitHub release come from the signed reports.

The tool runs the full report gate and verifies the Sigstore bundle with cosign. The tests give it a stand-in cosign
that records its arguments and exits with the code the test chooses; the real signature of the 1.0.13 fixtures is
verified with cosign outside the tests.
"""
import json
import os
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from acceptance_fixture import (BUNDLE, DELETE, INDEX, SUMS, AcceptanceDir, blind_install,  # noqa: E402
                                COMMIT, LOCAL_ENGINE_ROWS, PLATFORMS, probe, scoped_sample)
from test_acceptance_set import CURRENT, PREVIOUS, set_candidate_version  # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))
TOOL = os.path.join(HERE, "..", "release_addendum.py")
GOLDEN = os.path.join(HERE, "fixtures", "addendum-1.0.13.md")
QUICKSTART = os.path.join(HERE, "..", "..", "docs", "quickstart-1.0.md")
MANIFEST = "netops-1.0.13-acceptance-manifest.json"
COSIGN = None


def setUpModule():
    global COSIGN, _COSIGN_DIR
    _COSIGN_DIR = tempfile.TemporaryDirectory()
    COSIGN = os.path.join(_COSIGN_DIR.name, "cosign")
    with open(COSIGN, "w", encoding="utf-8") as stream:
        stream.write("#!%s\nimport json, os, sys\n"
                     "log = os.environ.get('STUB_COSIGN_LOG')\n"
                     "if log:\n    open(log, 'w').write(json.dumps(sys.argv[1:]))\n"
                     "source_bundle = os.environ.get('STUB_COSIGN_REMOVE_SOURCE_BUNDLE')\n"
                     "if source_bundle:\n    os.remove(source_bundle)\n"
                     "sys.exit(int(os.environ.get('STUB_COSIGN_RC', '0')))\n" % sys.executable)
    os.chmod(COSIGN, 0o755)


def tearDownModule():
    _COSIGN_DIR.cleanup()


def run(directory, *options, cosign_rc=0, log=None, cosign=None, remove_source_bundle=False):
    env = dict(os.environ, STUB_COSIGN_RC=str(cosign_rc))
    if log:
        env["STUB_COSIGN_LOG"] = log
    if remove_source_bundle:
        env["STUB_COSIGN_REMOVE_SOURCE_BUNDLE"] = os.path.join(directory, BUNDLE)
    proc = subprocess.run([sys.executable, "-B", TOOL, directory, "--cosign", cosign or COSIGN, *options],
                          capture_output=True, text=True, env=env)
    return proc.returncode, proc.stdout, proc.stderr


def golden():
    with open(GOLDEN, encoding="utf-8") as stream:
        return stream.read()


class Case(unittest.TestCase):
    complete = True

    def setUp(self):
        self.set = AcceptanceDir()
        if self.complete:
            self.set.complete()
        self.addCleanup(self.set.close)

    def refuse(self, expected, *options):
        rc, out, err = run(self.set.path, *options)
        self.assertEqual(rc, 1, out + err)
        self.assertEqual(out, "")
        self.assertIn(expected, err)
        return err

    def gate_refuses(self, expected, *options):
        err = self.refuse("release_addendum=FAIL: the report gate refused the acceptance set", *options)
        self.assertIn(expected, err)
        return err


class PublishedRelease(Case):
    """The published 1.0.13 set: historical contract, pinned by the SHA-256 of its acceptance manifest."""
    complete = False

    def test_real_1013_reports_give_the_published_acceptance_result(self):
        with tempfile.TemporaryDirectory() as directory:
            log = os.path.join(directory, "cosign.json")
            rc, out, err = run(self.set.path, "--historical", log=log)
            with open(log, encoding="utf-8") as stream:
                arguments = json.load(stream)
        self.assertEqual(rc, 0, err)
        self.assertEqual(out, golden())
        # The facts of the post-release correction of 1.0.13, now taken from the signed reports.
        self.assertIn("| Codex CLI | 0.172.0 | Debian GNU/Linux 13 (trixie) amd64 | PASS | 99/99 |", out)
        self.assertIn("| Claude Code | 2.1.331 | Debian GNU/Linux 13 (trixie) amd64 | PASS | 99/99 |", out)
        self.assertIn("signed the release checksum list on 2026-11-24 (UTC)", out)
        self.assertIn("image index digest `%s`" % INDEX, out)
        self.assertIn("| `acceptance-blind-upgrade-amd64.json` | PASS | 6/6 | from 1.0.12 |", out)
        self.assertIn("Overall result: PASS. All 26 reports passed.", out)
        self.assertIn("Offline TEST signature only", out)
        # cosign verified the bundle of the checksum list with the maintainer's identity that quickstart step 5 names
        # for the releases before 1.0.22.
        self.assertEqual(arguments[:2], ["verify-blob", "--bundle"])
        bundle, sums = Path(arguments[2]), Path(arguments[-1])
        self.assertEqual((bundle.name, sums.name), (BUNDLE, SUMS))
        self.assertEqual(bundle.parent, sums.parent)
        self.assertNotEqual(bundle.parent, Path(self.set.path))
        self.assertFalse(bundle.parent.exists())
        identity = arguments[arguments.index("--certificate-identity") + 1]
        issuer = arguments[arguments.index("--certificate-oidc-issuer") + 1]
        self.assertEqual((identity, issuer), ("325383355+radek-cerny-soukr@users.noreply.github.com", "https://github.com/login/oauth"))
        with open(QUICKSTART, encoding="utf-8") as stream:
            quickstart = stream.read()
        self.assertIn("Releases before 1.0.22 were signed by the maintainer's GitHub account; verify their checksum list with "
                      "`--certificate-identity %s --certificate-oidc-issuer %s` instead." % (identity, issuer), quickstart)

    def test_1013_reports_are_refused_without_the_historical_contract(self):
        err = self.gate_refuses("FAIL acceptance-blind-install-debian-amd64.json: blind installation report without schema netops-acceptance-blind-install/2")
        self.assertIn("FAIL %s: image probe report missing for platform arm64" % MANIFEST, err)

    def test_historical_contract_applies_only_to_the_pinned_set(self):
        report = self.set.load("acceptance-code-review.json")
        report["checks"][0]["detail"] = "changed after the release"
        self.set.set_report("code-review", report)
        self.refuse("release_addendum=FAIL: --historical applies only to a pinned published acceptance set", "--historical")

    def test_check_accepts_only_the_exact_addendum(self):
        rc, out, err = run(self.set.path, "--historical", "--check", GOLDEN)
        self.assertEqual(rc, 0, err)
        self.assertIn("release_addendum=PASS", out)
        text = golden()
        with tempfile.TemporaryDirectory() as directory:
            for changed in (text.replace("| PASS | 99/99 |", "| PASS | 98/99 |", 1), text.replace("2.1.331", "2.1.330"), text + "\nExtra line.\n"):
                path = os.path.join(directory, "body.md")
                with open(path, "w", encoding="utf-8") as stream:
                    stream.write(changed)
                rc, out, err = run(self.set.path, "--historical", "--check", path)
                self.assertEqual(rc, 1, out)
                self.assertIn("release_addendum=FAIL: body.md is not the addendum of the signed reports", err)

    def test_check_uses_the_verified_copy_after_source_bundle_is_removed(self):
        rc, out, err = run(self.set.path, "--historical", "--check", GOLDEN, remove_source_bundle=True)
        self.assertFalse(os.path.exists(self.set.file(BUNDLE)))
        self.assertEqual(rc, 0, err)
        self.assertIn("release_addendum=PASS", out)

    def test_output_file(self):
        with tempfile.TemporaryDirectory() as directory:
            path = os.path.join(directory, "addendum.md")
            rc, out, err = run(self.set.path, "--historical", "--output", path)
            self.assertEqual(rc, 0, err)
            with open(path, encoding="utf-8") as written:
                self.assertEqual(written.read(), golden())


class CompleteSet(Case):
    def test_complete_set_gives_the_addendum(self):
        rc, out, err = run(self.set.path)
        self.assertEqual(rc, 0, err)
        self.assertIn("Overall result: PASS. All 28 reports passed.", out)
        self.assertIn("| `acceptance-probe-arm64.json` | PASS | 2/3 | Python 3.15.2, OpenSSL 3.5.4 |", out)
        self.assertIn("| `acceptance-blind-install-fedora-amd64.json` | PASS | 8/8 | Fedora Linux 44 amd64, rootful Docker |", out)
        self.assertNotIn("precede", out)

    def test_failed_installation_is_published_as_failed(self):
        # Finding 4: a recorded failure with every check PASS is FAIL in the addendum, and the tool fails.
        self.set.set_report("blind-install-debian-amd64", blind_install(
            "Debian GNU/Linux", "amd64", overall="FAIL", step6__rc=1, healthz__http_code=503, healthz__body__status="failed"))
        rc, out, err = run(self.set.path)
        self.assertEqual(rc, 1, err)
        self.assertIn("| `acceptance-blind-install-debian-amd64.json` | FAIL | 8/8 | Debian GNU/Linux 13 amd64, rootful Docker |", out)
        self.assertIn("Overall result: FAIL. 1 of 28 reports did not pass.", out)
        self.assertIn("release_addendum=FAIL: acceptance result FAIL: acceptance-blind-install-debian-amd64.json", err)
        with tempfile.TemporaryDirectory() as directory:
            path = os.path.join(directory, "body.md")
            with open(path, "w", encoding="utf-8") as stream:
                stream.write(out)
            rc, check_out, err = run(self.set.path, "--check", path)
        self.assertEqual(rc, 1, check_out)
        self.assertNotIn("release_addendum=PASS", check_out)
        self.assertIn("acceptance result FAIL", err)

    def test_client_counts_come_from_the_checks(self):
        report = self.set.load("acceptance-claude-code-e2e.json")
        report["checks"][5]["status"] = "FAIL"
        self.set.set_report("claude-code-e2e", report)
        self.gate_refuses("FAIL acceptance-claude-code-e2e.json: client report: overall contradicts the checks")
        report["overall"] = "FAIL"
        self.set.set_report("claude-code-e2e", report)
        rc, out, err = run(self.set.path)
        self.assertEqual(rc, 1, err)
        self.assertIn("| Claude Code | 2.1.331 | Debian GNU/Linux 13 (trixie) amd64 | FAIL | 98/99 |", out)
        self.assertIn("| `acceptance-claude-code-e2e.json` | FAIL | 98/99 |  |", out)

    def test_every_gate_finding_refuses_the_set(self):
        # Finding 5: probes, blind installation fields and privacy of reports that the addendum does not quote.
        self.set.drop_report("probe-arm64")
        self.gate_refuses("FAIL %s: image probe report missing for platform arm64" % MANIFEST)
        self.setUp()
        self.set.set_report("blind-install-fedora-amd64", blind_install("Fedora Linux", "amd64", compose__state=DELETE))
        self.gate_refuses("FAIL acceptance-blind-install-fedora-amd64.json: blind installation field missing or malformed: compose.state")
        self.setUp()
        self.set.set_report("probe-amd64", probe("amd64", python__site_packages="/" + "home/tester/site-packages"))
        err = self.gate_refuses("FAIL acceptance-probe-amd64.json: private marker x1, private path x")
        self.assertNotIn("tester", err)

    def test_signature_is_required_and_verified(self):
        for row in ("codex-cli-e2e", "claude-code-e2e"):
            report = self.set.load("acceptance-%s.json" % row)
            report["date"] = "2026-11-23"
            self.set.set_report(row, report)
        rc, out, err = run(self.set.path, cosign_rc=1)
        self.assertEqual((rc, out), (1, ""), err)
        self.assertIn("release_addendum=FAIL: the signature of netops-1.0.13-SHA256SUMS is not verified (cosign exit 1)", err)
        self.refuse("release_addendum=FAIL: cosign not found", "--cosign", os.path.join(self.set.path, "no-cosign"))
        self.set.remove(BUNDLE)
        self.refuse("release_addendum=FAIL: missing Sigstore bundle " + BUNDLE)
        self.refuse("release_addendum=FAIL: missing Sigstore bundle " + BUNDLE, "--check", GOLDEN)

    def test_report_changed_after_signing_is_refused(self):
        report = self.set.load("acceptance-codex-cli-e2e.json")
        report["client"] = "Codex CLI 0.173.0"
        self.set.write("acceptance-codex-cli-e2e.json", report)
        self.gate_refuses("FAIL acceptance-codex-cli-e2e.json: report differs from its acceptance manifest entry")
        self.set.sign("codex-cli-e2e", manifest_only=True)
        # The acceptance manifest that now declares the changed report is no longer the signed one either.
        self.gate_refuses("FAIL %s: not covered by the signed checksum list" % MANIFEST)

    def test_report_run_dates_replace_the_signing_date(self):
        for row in ("codex-cli-e2e", "claude-code-e2e"):
            report = self.set.load("acceptance-%s.json" % row)
            report["date"] = "2026-11-23"
            self.set.set_report(row, report)
        rc, out, err = run(self.set.path)
        self.assertEqual(rc, 0, err)
        self.assertIn("| Client | Version | Platform | Date (UTC) | Result | Checks passed |", out)
        self.assertIn("| Codex CLI | 0.172.0 | Debian GNU/Linux 13 (trixie) amd64 | 2026-11-23 | PASS | 99/99 |", out)
        self.assertIn("before the maintainer signed the release checksum list. ", out)

    def test_candidate_requires_both_run_dates(self):
        sys.path.insert(0, os.path.dirname(TOOL))
        import release_addendum

        version = "1.0.15"
        check_sets = release_addendum.report_gate.approved_check_sets()
        check_sets["netops-client-acceptance/1"]["versions"].append(version)
        bundle = self.set.load(BUNDLE)
        del bundle["verificationMaterial"]["tlogEntries"]
        self.set.write(BUNDLE, bundle)
        for row, date in (("codex-cli-e2e", "2024-02-29"), ("claude-code-e2e", "2024-03-01")):
            report = self.set.load("acceptance-%s.json" % row)
            report["date"] = date
            self.set.set_report(row, report)
        set_candidate_version(self.set, version)

        with mock.patch.object(release_addendum.report_gate, "approved_check_sets", return_value=check_sets):
            out, not_passed = release_addendum.build(self.set.path, COSIGN)
        self.assertEqual(not_passed, [])
        self.assertIn("| Client | Version | Platform | Date (UTC) | Result | Checks passed |", out)
        self.assertIn("| Codex CLI | 0.172.0 | Debian GNU/Linux 13 (trixie) amd64 | 2024-02-29 | PASS | 99/99 |", out)
        self.assertIn("| Claude Code | 2.1.331 | Debian GNU/Linux 13 (trixie) amd64 | 2024-03-01 | PASS | 99/99 |", out)
        self.assertIn("before the maintainer signed the release checksum list. ", out)

    def test_from_1022_the_release_workflow_identity_of_the_tag_is_verified(self):
        sys.path.insert(0, os.path.dirname(TOOL))
        import release_addendum

        version = "1.0.22"
        check_sets = release_addendum.report_gate.approved_check_sets()
        check_sets["netops-client-acceptance/1"]["versions"].append(version)
        for row, date in (("codex-cli-e2e", "2026-12-12"), ("claude-code-e2e", "2026-12-12")):
            report = self.set.load("acceptance-%s.json" % row)
            report["date"] = date
            self.set.set_report(row, report)
        # the engine rows of a set from 1.0.18: one local engine-amd64-<role> report per role
        self.set.use_local_engine_rows()
        set_candidate_version(self.set, version)
        with tempfile.TemporaryDirectory() as directory:
            log = os.path.join(directory, "cosign.json")
            with mock.patch.object(release_addendum.report_gate, "approved_check_sets", return_value=check_sets), \
                    mock.patch.dict(os.environ, {"STUB_COSIGN_LOG": log, "STUB_COSIGN_RC": "0"}):
                out, not_passed = release_addendum.build(self.set.path, COSIGN)
            with open(log, encoding="utf-8") as stream:
                arguments = json.load(stream)
        self.assertEqual(not_passed, [])
        identity = arguments[arguments.index("--certificate-identity") + 1]
        issuer = arguments[arguments.index("--certificate-oidc-issuer") + 1]
        self.assertEqual(identity, "https://github.com/radek-cerny-soukr/netops/.github/workflows/release.yml@refs/tags/v1.0.22")
        self.assertEqual(issuer, "https://token.actions.githubusercontent.com")
        self.assertEqual(Path(arguments[-1]).name, "netops-1.0.22-SHA256SUMS")
        self.assertIn("before the release workflow signed the release checksum list. ", out)
        self.assertNotIn("maintainer", out)
        # quickstart step 5 prints the same identity and issuer with the version of the guide
        with open(QUICKSTART, encoding="utf-8") as stream:
            quickstart = stream.read()
        documented = re.search(r"--certificate-identity (\S+)@refs/tags/v([0-9.]+) \\\n  --certificate-oidc-issuer (\S+) netops-\2-", quickstart)
        self.assertEqual((documented[1] + "@refs/tags/v" + version, documented[3]), (identity, issuer))

    def minor_set(self):
        with mock.patch.object(sys, "path", [os.path.dirname(TOOL), *sys.path]):
            import report_gate
        pair = report_gate.transfer_pair()
        self.set.use_local_engine_rows()
        clients = ("codex-cli-e2e", "claude-code-e2e")
        for row in ("blind-upgrade-amd64", "probe-amd64", "probe-arm64", "blind-install-fedora-amd64",
                    *LOCAL_ENGINE_ROWS, *clients):
            self.set.drop_report(row)
        fields, reports = scoped_sample(COMMIT, INDEX, PLATFORMS, [], pair.target, source=pair.source)
        for row, report in reports.items():
            if row not in clients:
                self.set.set_report(row, report)
        self.set.write(MANIFEST, dict(self.set.load(MANIFEST), **fields))
        release = "netops-1.0.13-manifest.json"
        self.set.write(release, dict(self.set.load(release), release_type="minor"))
        return pair.target

    def test_minor_release_without_client_reports(self):
        target = self.minor_set()
        set_candidate_version(self.set, target, update_installs=False)
        rc, out, err = run(self.set.path)
        self.assertEqual(rc, 0, err)
        self.assertIn("Overall result: PASS. All 15 reports passed.", out)
        self.assertIn(f"`netops-{CURRENT}-acceptance-manifest.json`", out)
        transfer_row = next(line for line in out.splitlines() if line.startswith("| `acceptance-transfer-amd64.json`"))
        self.assertIn(f"from {PREVIOUS}", transfer_row)
        self.assertNotIn("MCP clients", out)
        self.assertIn("### Acceptance reports", out)
        self.assertEqual(out.count("| `acceptance-actions-"), 12)
        for row in ("code-review", "transfer-amd64", "blind-install-debian-amd64"):
            self.assertIn("| `acceptance-%s.json` | PASS |" % row, out)
        rc, out, err = run(self.set.path, cosign_rc=1)
        self.assertEqual((rc, out), (1, ""), err)
        self.assertIn("is not verified", err)

    def test_minor_release_still_requires_transfer(self):
        target = self.minor_set()
        self.set.drop_report("transfer-amd64")
        set_candidate_version(self.set, target, update_installs=False)
        self.gate_refuses("required scope report missing: transfer-amd64")

    def test_minor_release_refuses_foreign_transfer(self):
        target = self.minor_set()
        report = self.set.load("acceptance-transfer-amd64.json")
        report["from_commit"] = "f" * 40
        self.set.set_report("transfer-amd64", report)
        set_candidate_version(self.set, target, update_installs=False)
        self.gate_refuses("invalid transfer origin, schema, version or result")

    def test_invalid_release_type_is_refused(self):
        target = self.minor_set()
        release = "netops-1.0.13-manifest.json"
        self.set.write(release, dict(self.set.load(release), release_type="patch"))
        set_candidate_version(self.set, target, update_installs=False)
        self.gate_refuses("invalid release_type")

    def test_signer_follows_the_version(self):
        sys.path.insert(0, os.path.dirname(TOOL))
        import release_addendum

        maintainer = ("325383355+radek-cerny-soukr@users.noreply.github.com", "https://github.com/login/oauth")
        for version in ("1.0.13", "1.0.21", None, "1.0", "x"):
            with self.subTest(version=version):
                self.assertEqual(release_addendum.signer(version), maintainer)
        for version in ("1.0.22", "1.0.100", "1.1.0", "2.0.0"):
            with self.subTest(version=version):
                self.assertEqual(release_addendum.signer(version),
                                 ("https://github.com/radek-cerny-soukr/netops/.github/workflows/release.yml@refs/tags/v" + version,
                                  "https://token.actions.githubusercontent.com"))

    def test_1014_without_run_dates_uses_signing_date(self):
        set_candidate_version(self.set, "1.0.14")
        rc, out, err = run(self.set.path)
        self.assertEqual(rc, 0, err)
        self.assertIn("signed the release checksum list on 2026-11-24 (UTC)", out)
        self.assertIn("| Client | Version | Platform | Result | Checks passed |", out)

    def test_a_date_is_required(self):
        bundle = self.set.load(BUNDLE)
        del bundle["verificationMaterial"]["tlogEntries"]
        self.set.write(BUNDLE, bundle)
        self.refuse("release_addendum=FAIL: no run date in the client reports and no readable transparency log time in " + BUNDLE)
        report = self.set.load("acceptance-codex-cli-e2e.json")
        report["date"] = "2026-11-23"
        self.set.set_report("codex-cli-e2e", report)
        self.gate_refuses("FAIL %s: only some client reports carry a run date" % MANIFEST)

    def test_release_manifest_and_checksum_list_are_required(self):
        self.set.remove("netops-1.0.13-SHA256SUMS")
        self.gate_refuses("FAIL netops-1.0.13-SHA256SUMS: checksum list is missing")
        self.set.remove("netops-1.0.13-manifest.json")
        self.gate_refuses("FAIL netops-1.0.13-manifest.json: release manifest is missing")
        self.set.remove(MANIFEST)
        self.refuse("release_addendum=FAIL: no acceptance manifest in the directory")

    def test_private_or_laboratory_details_are_not_published(self):
        for platform, kind in (("Debian VM amd64", "laboratory wording"), ("Debian on host build" + "." + "lan amd64", "host name")):
            with self.subTest(platform=platform):
                report = self.set.load("acceptance-codex-cli-e2e.json")
                report["platform"] = platform
                self.set.set_report("codex-cli-e2e", report)
                self.gate_refuses("FAIL acceptance-codex-cli-e2e.json: " + kind)

    def test_markdown_cannot_be_injected(self):
        report = self.set.load("acceptance-codex-cli-e2e.json")
        report["platform"] = "Debian `13` amd64"
        self.set.set_report("codex-cli-e2e", report)
        self.refuse("release_addendum=FAIL: a report value cannot be quoted in the addendum")

    def test_manifest_values_are_not_echoed(self):
        # Finding 7: an entry of the acceptance manifest is named by its position, never by its value.
        value = "build-host-lan"
        manifest = self.set.load(MANIFEST)
        manifest["reports"].append({"row": value, "file": "acceptance-%s.json" % value, "sha256": "0" * 64})
        self.set.write(MANIFEST, manifest)
        self.set.resum()
        err = self.gate_refuses("FAIL %s: reports[%d]: declared report is missing" % (MANIFEST, len(manifest["reports"]) - 1))
        self.assertNotIn(value, err)


if __name__ == "__main__":
    unittest.main()
