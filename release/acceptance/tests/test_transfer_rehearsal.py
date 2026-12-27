"""Offline transcript checks. Only the installed-image fixture needs Docker."""
import ast
import base64
import hashlib
import json
import os
import re
from pathlib import Path
import secrets
import shutil
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

HERE = Path(__file__).resolve().parents[1]
ROOT = HERE.parents[1]
with patch.object(sys, "path", [str(HERE.parent), str(HERE), str(HERE.parent / "tests"), *sys.path]):
    from acceptance_fixture import NEXT_SOURCE, NEXT_VERSION, SCOPED_SOURCE, SCOPED_VERSION, transfer_tree, transfer_metrics, transfer, RUN
    import report_gate as gate
    import transfer_rehearsal as rehearsal
    import api_changes
    import enrollment_diff


# A failed or interrupted Docker client can leave a container attached to the volume.
FAKE_DOCKER = r"""#!/usr/bin/env python3
import json
import os
from pathlib import Path
import sys
import time

args = sys.argv[1:]
mode = os.environ["SCENARIO"]
volume, container = Path("volume"), Path("container")
if args[:2] == ["image", "inspect"]:
    labels = {"org.opencontainers.image.revision": "a" * 40, "org.opencontainers.image.version": os.environ["TARGET_VERSION"]}
    if mode == "wrong-label":
        labels["org.opencontainers.image.version"] = os.environ["SOURCE_VERSION"]
    image = "sha256:" + "b" * 64
    print(json.dumps([dict(Architecture="amd64", Os="linux", Config=dict(Labels=labels), Id=image,
                           RepoDigests=[args[-1]] if mode == "acceptance" else [])]))
elif args[:2] == ["volume", "create"]:
    volume.write_text(args[-1])
    print(args[-1])
elif args[0] == "run":
    step, run = args[-2:]
    name = args[args.index("--name") + 1]
    assert name == volume.read_text() + "-" + step and not container.exists()
    container.write_text(name)
    with open("steps", "a") as log:
        print(step, file=log)
    if step == "start1" and mode in ("error", "timeout"):
        if mode == "timeout":
            time.sleep(3)
        sys.exit(7)
    assert "PYTHONPATH=/tests:/admin-tests" in args
    old = step in ("source", "export")
    assert args[-5] == (os.environ["BRIDGE"] if old else "sha256:" + "b" * 64)
    for key in ("SOURCE_VERSION", "TARGET_VERSION"):
        assert "NETOPS_" + key + "=" + os.environ[key] in args
    log = json.loads(os.environ["METRICS"])[step]
    if mode == "bad-start" and step == "start2":
        log["instance_starts"] = 1
    if step == "export":
        log["secret"] = os.environ["SYNTHETIC_KEY"]
    if mode == "privacy" and step == "roles":
        log["vm"] = "[REDACTED]"  # Laboratory wording forbidden by the real report gate.
    if mode == "empty" and step == "start1":
        log.clear()
    print(step, run, "d" * 64, json.dumps(log))
    container.unlink()
elif args[0] == "rm":
    assert "-f" in args and args[-1] == container.read_text()
    container.unlink()
elif args[:2] == ["volume", "rm"]:
    assert not container.exists() and volume.read_text() == args[-1]
    volume.unlink()
    print("unexpected" if mode == "bad-cleanup" else args[-1])
else:
    sys.exit(8)
"""


class FixtureRun(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.output = self.root / "output"
        self.key = base64.b64encode(secrets.token_bytes(32)).decode()
        docker = self.root / "docker"
        docker.write_text(FAKE_DOCKER)
        docker.chmod(0o700)

    def launch(self, mode, *options, image="fixture", here=HERE):
        root = here.parents[1]
        version = (root / "src/netops/__init__.py").read_text().split('"')[1]
        fixtures = here.parent / "tests/fixtures"
        versions = [item["version"] for item in json.loads((fixtures / "transfer-order.json").read_text())]
        previous = versions[versions.index(version) - 1]
        manifest = fixtures / f"release-{previous}/netops-{previous}-manifest.json"
        bridge = json.loads(manifest.read_text())["image"]
        env = dict(os.environ, PATH=str(self.root) + os.pathsep + os.environ["PATH"], SCENARIO=mode,
                   SOURCE_VERSION=previous, TARGET_VERSION=version,
                   METRICS=json.dumps(transfer_metrics(previous, version, RUN)),
                   SYNTHETIC_KEY=self.key, BRIDGE=bridge["name"] + "@" + bridge["platforms"]["amd64"]["digest"])
        command = [sys.executable, "-B", str(here / "transfer_rehearsal.py")]
        if mode == "timeout":
            # Shorten only the clock for this real subprocess timeout.
            env["PYTHONPATH"] = os.pathsep.join(map(str, (HERE, HERE.parent)))
            command = [sys.executable, "-B", "-c",
                       "import transfer_rehearsal as t; t.DOCKER_TIMEOUT = 1; t.main()"]
        return subprocess.run([*command, *options, "--image", image, "--commit", "a" * 40,
                               "--output", str(self.output)], cwd=self.root, env=env,
                              text=True, capture_output=True, timeout=15)

    def check_cleanup(self, steps):
        self.assertEqual((self.root / "steps").read_text().splitlines(), list(steps))
        for resource in ("container", "volume"):
            self.assertFalse((self.root / resource).exists(), resource)

    def check_failure(self, mode, reason, steps):
        result = self.launch(mode)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn(reason, result.stderr)
        self.assertEqual(list(self.output.iterdir()), [])
        self.check_cleanup(steps)

    def test_invalid_start_is_named_without_publishing_a_report(self):
        self.check_failure("bad-start", "start2.instance_starts", gate.TRANSFER_STEPS[:-1])

    def test_step_error(self):
        self.check_failure("error", "CalledProcessError", gate.TRANSFER_STEPS[:4])

    def test_step_timeout(self):
        self.check_failure("timeout", "TimeoutExpired", gate.TRANSFER_STEPS[:4])

    def test_privacy_failure(self):
        self.check_failure("privacy", "ValueError", gate.TRANSFER_STEPS[:-1])

    def test_empty_container_log(self):
        self.check_failure("empty", "ValueError", gate.TRANSFER_STEPS[:4])

    def test_cleanup_must_confirm_this_volume(self):
        self.check_failure("bad-cleanup", "ValueError", gate.TRANSFER_STEPS[:-1])

    def check_report(self, result, acceptance):
        self.assertEqual(result.returncode, 0)
        self.check_cleanup(gate.TRANSFER_STEPS[:-1])
        path, = self.output.iterdir()
        self.assertEqual(path.name, "acceptance-transfer-amd64.json")
        raw = path.read_text()
        self.assertFalse(self.key in raw + result.stdout + result.stderr)
        report = json.loads(raw)
        self.assertIs(report["rehearsal"], not acceptance)
        self.assertEqual([row["check"] for row in report["checks"]], list(gate.TRANSFER_STEPS))
        for row in report["checks"] + report["protocols"]:
            self.assertEqual(row["log_sha256"], hashlib.sha256(row["log"].encode()).hexdigest())
        for row in report["checks"][:-1]:
            log = json.loads(row["log"].split("\n", 1)[1])
            self.assertEqual(log["elapsed_ms"], 1000 + len(row["check"]))
            if row["check"] == "export":
                self.assertEqual(log["secret"], "[REDACTED]")
        self.assertIn("[REDACTED]", report["protocols"][0]["log"])
        self.assertIn(report["run_id"], report["checks"][-1]["log"].split("\n", 1)[1])
        pins = {"transfer_" + k: report[k] for k in ("targets_sha256", "protocol_sha256", "run_id")}
        expected = "sha256:" + ("e" if acceptance else "b") * 64
        self.assertEqual(report["candidate_image"], expected)
        accepted = SimpleNamespace(manifest=pins, commit="a" * 40, image=expected)
        self.assertEqual(bool(gate.transfer_findings(accepted, report)), not acceptance)
        self.assertEqual(gate.gate(str(self.output)), [])

    def test_rehearsal_logs(self):
        self.check_report(self.launch("rehearsal"), False)

    def check_release_pair(self, version, source):
        root = self.root / "tree"
        here = transfer_tree(root, version) / "acceptance"
        here.mkdir()
        shutil.copyfile(HERE / "transfer_rehearsal.py", here / "transfer_rehearsal.py")
        for name in ("redaction.py", "redaction_spans.py"):
            shutil.copyfile(HERE.parents[1] / "src/netops" / name, root / "src/netops" / name)
        (root / "components").symlink_to(HERE.parents[1] / "components")
        pinned = source[2].split("@")[0] + "@sha256:" + "e" * 64
        result = self.launch("acceptance", "--acceptance", image=pinned, here=here)
        self.assertEqual(result.returncode, 0, result.stderr)
        report = json.loads((self.output / "acceptance-transfer-amd64.json").read_text())
        self.assertEqual(report["version"], version)
        self.assertEqual((report["from_version"], report["from_commit"], report["from_image"]), source)

    def test_scoped_pair(self):
        self.check_release_pair(SCOPED_VERSION, SCOPED_SOURCE)

    def test_next_pair(self):
        self.check_release_pair(NEXT_VERSION, NEXT_SOURCE)

    def test_acceptance_logs(self):
        pinned = gate.transfer_pair().source[2].split("@")[0] + "@sha256:" + "e" * 64
        self.check_report(self.launch("acceptance", "--acceptance", image=pinned), True)

    def test_wrong_image_version_fails_before_creating_the_instance(self):
        result = self.launch("wrong-label")
        self.assertNotEqual(result.returncode, 0)
        self.assertFalse((self.root / "steps").exists())
        self.assertFalse((self.root / "volume").exists())

    def test_acceptance_requires_pinned_image(self):
        result = self.launch("acceptance", "--acceptance")
        self.assertNotEqual(result.returncode, 0)
        self.assertFalse((self.root / "steps").exists())

    def test_acceptance_requires_repo_digest_match(self):
        pinned = gate.transfer_pair().source[2].split("@")[0] + "@sha256:" + "e" * 64
        result = self.launch("unverified", "--acceptance", image=pinned)
        self.assertNotEqual(result.returncode, 0)
        self.assertFalse((self.root / "steps").exists())


# The Extreme state rehearsal (--xt-source): fixed measurements of each step, mounted trees and images recorded.
XT_DOCKER = r"""#!/usr/bin/env python3
import json
import os
from pathlib import Path
import sys

args = sys.argv[1:]
mode = os.environ["SCENARIO"]
volume = Path("volume")
if args[:2] == ["image", "inspect"]:
    revision = os.environ["SOURCE_COMMIT"] if args[-1] == "source-image" else "a" * 40
    print(json.dumps([dict(Architecture="amd64", Os="linux", Id="sha256:" + ("e" if args[-1] == "source-image" else "b") * 64,
                           Config=dict(Labels={"org.opencontainers.image.revision": revision}))]))
elif args[:2] == ["volume", "create"]:
    volume.write_text(args[-1])
    print(args[-1])
elif args[0] == "run":
    step, run = args[-2:]
    tests = next(item for item in args if item.endswith(":/tests:ro"))
    with open("steps", "a") as log:
        print(step, args[-5], tests.split(":")[0], file=log)
    values = json.loads(os.environ["XT_VALUES"])[step]
    if mode == "extra" and step == "xt-import":
        values["changed_profiles"] = sorted(values["changed_profiles"] + ["exos-extra.json"])
    if mode == "written" and step == "xt-import-unknown":
        values["written_files"] = 1
    print(step, run, json.dumps(values))
elif args[:2] == ["volume", "rm"]:
    volume.unlink()
    print(args[-1])
else:
    sys.exit(8)
"""


PROFILE_NAMES = sorted(enrollment_diff.snapshot(enrollment_diff.Tree(ROOT))["profiles"])
PROFILES = len(PROFILE_NAMES)
TREES = (PROFILES, PROFILES)
COUNT_FINDING = "number of measured profiles differs from the trees"
CHANGED_FINDING = "changed fingerprints differ from the declaration"
ONE_SIDE_FINDING = "profiles added or removed, which the declaration cannot record"
PENDING_FINDING = "pending enrollments after one import are not exactly edge, exos-pending, switch-engine"


def fixture_function(name, scope):
    """One function of the fixture. Its module imports need the role UIDs and the engine of an installed image."""
    path = HERE / "transfer_fixture.py"
    tree = ast.parse(path.read_text())
    tree.body = [node for node in tree.body if isinstance(node, ast.FunctionDef) and node.name == name]
    exec(compile(tree, str(path), "exec"), scope)
    return scope[name]


def xt_values(declared):
    imported = {"import_rc": 0, "changed_profiles": declared, "added_profiles": [], "removed_profiles": [],
                "source_profiles": PROFILES, "target_profiles": PROFILES,
                "pending_enrollments": ["edge", "switch-engine", "exos-pending"],
                "helper_platforms": {"edge": "linux", "switch-engine": "exos"},
                "auditor_platforms": {"edge": "fortios", "fabric-engine": "fabric_engine"},
                "auditor_catalog": "fabric_engine", "summary": ["Imported NetOps export: schema 1, SHA-256 <sha256>"]}
    admin = {"identity_platform": "exos", "identity_firmware": True, "support_platforms": ["Switch Engine"],
             "supported_tables": 40,
             "enrollment_check": ["missing"], "write_refused": ["enrollment_required"], "writes_before_enrollment": 0,
             "enrollment": "valid", "write_after_enrollment": "confirmed", "vlan": "3999"}
    return {"xt-source": {"admin_devices": 3, "enrolled": 2}, "xt-export": {"export_bytes": 9000}, "xt-import": imported,
            "xt-start": {"instance_starts": 1, "helper_events": 2}, "xt-admin": admin,
            "xt-export-unknown": {"export_bytes": 9000},
            "xt-import-unknown": {"import_rc": 2, "written_files": 0, "refusal": ["Import refused: helper: ..."]}}


class ExtremeRehearsal(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        docker = self.root / "docker"
        docker.write_text(XT_DOCKER)
        docker.chmod(0o700)
        # A git worktree of the preceding release stands for --xt-tree; its HEAD is the source image revision.
        self.tree = self.root / "tree"
        (self.tree / "tests").mkdir(parents=True)
        (self.tree / "pyproject.toml").write_text('[project]\nname = "netops"\nversion = "1.0.24"\n')
        (self.tree / enrollment_diff.PROFILES).mkdir(parents=True)
        for name in PROFILE_NAMES:
            (self.tree / enrollment_diff.PROFILES / name).touch()
        env = dict(os.environ, GIT_AUTHOR_NAME="t", GIT_AUTHOR_EMAIL="t@example.invalid", GIT_COMMITTER_NAME="t",
                   GIT_COMMITTER_EMAIL="t@example.invalid", GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_NOSYSTEM="1")
        for command in (["init", "-q"], ["commit", "-q", "--allow-empty", "-m", "release"]):
            subprocess.run(["git", "-C", str(self.tree), *command], check=True, capture_output=True, env=env)
        self.source = subprocess.run(["git", "-C", str(self.tree), "rev-parse", "HEAD"], check=True,
                                     capture_output=True, text=True).stdout.strip()
        self.declared = rehearsal.declared_profiles(rehearsal.tree_version(self.tree))

    def launch(self, mode, *options, output="output", profiles=None):
        values = xt_values(self.declared)
        if profiles is not None:
            values["xt-import"].update(profiles)
        env = dict(os.environ, PATH=str(self.root) + os.pathsep + os.environ["PATH"], SCENARIO=mode,
                   SOURCE_COMMIT=self.source, XT_VALUES=json.dumps(values))
        return subprocess.run([sys.executable, "-B", str(HERE / "transfer_rehearsal.py"), "--xt-source", "source-image",
                               "--xt-tree", str(self.tree), *options, "--image", "fixture", "--commit", "a" * 40,
                               "--output", str(self.root / output)], cwd=self.root, env=env, text=True,
                              capture_output=True, timeout=30)

    def steps(self):
        return [line.split() for line in (self.root / "steps").read_text().splitlines()]

    def test_the_29_declared_fingerprints_and_the_manual_enrollment_pass(self):
        self.assertEqual(len(self.declared), 29)
        result = self.launch("pass")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("PASS xt rehearsal unknown_platform_id=false", result.stdout)
        self.assertIn("declared_fingerprints=29", result.stdout)
        self.assertIn("import summary: Imported NetOps export: schema 1, SHA-256 <sha256>", result.stdout)
        # The source and export steps run the preceding image (by its immutable ID) with the tests of its worktree.
        root, tree = str(HERE.parents[1]) + "/tests", str(self.tree.resolve()) + "/tests"
        source, candidate = "sha256:" + "e" * 64, "sha256:" + "b" * 64
        self.assertEqual(self.steps(), [["xt-source", source, tree], ["xt-export", source, tree],
                                        ["xt-import", candidate, root], ["xt-start", candidate, root],
                                        ["xt-admin", candidate, root]])
        self.assertFalse((self.root / "volume").exists())
        report = json.loads((self.root / "output/xt-transfer-rehearsal.json").read_text())
        self.assertEqual((report["overall"], report["from_commit"], report["rehearsal"]), ("PASS", self.source, True))
        self.assertEqual(report["steps"]["xt-import"]["changed_profiles"],
                         [name.removesuffix(".json") for name in self.declared])
        self.assertNotIn("summary", report["steps"]["xt-import"])
        self.assertEqual(gate.check_file(str(self.root / "output/xt-transfer-rehearsal.json"), gate.privacy_rules(),
                                         set()), {})

    def measure_profiles(self, after, reported, source="1.0.24", added=()):
        # Run the fixture function itself with only its manifest inputs supplied by this temporary installation.
        measure = fixture_function("xt_changed_profiles", {"WORK": self.root, "json": json, "re": re})
        before = dict.fromkeys(self.declared + ["fabric-engine-vlan.json"], "a" * 64)
        # Every other profile of the trees is installed in both images and unchanged.
        others = dict.fromkeys(set(PROFILE_NAMES) - before.keys(), "c" * 64)
        before, after = {**others, **before}, {**others, **after}
        before = {name: value for name, value in before.items() if name not in added}
        (self.root / "source-profiles.json").write_text(json.dumps(before))
        (self.root / "source-version").write_text(source)
        admin = SimpleNamespace(enrollment=SimpleNamespace(profile_manifest=lambda: after))
        table = SimpleNamespace(PREDECESSOR_PROFILES={"1.0.24": dict.fromkeys(self.declared)})
        lines = ["Admin: 1 devices wait for enrollment; changes are refused until a device is enrolled:",
                 "  exos-pending (exos): netops admin enroll --device exos-pending --probe"]
        if reported:
            lines.append(f"Admin: {len(reported)} profiles changed their fingerprint since NetOps {source}.")
            lines.extend(f"  {name} (exos, Switch Engine): 1 device" for name in reported)
        lines.append("State key: example")
        with patch.dict(sys.modules, {"netops_admin": admin, "netops_admin.import_state": table}):
            return measure(lines)

    def test_installed_fingerprints_and_import_summary(self):
        after = dict.fromkeys(self.declared, "b" * 64)
        extra = "fabric-engine-vlan.json"
        after[extra] = "a" * 64
        self.assertEqual(self.measure_profiles(after, self.declared),
                         {"changed_profiles": self.declared, "added_profiles": [], "removed_profiles": [],
                          "source_profiles": PROFILES, "target_profiles": PROFILES})
        missing = self.declared[0]
        for field, manifest, reported, name in (
            ("extra_profiles", {**after, extra: "b" * 64}, self.declared, extra),
            ("missing_profiles", {**after, missing: "a" * 64}, self.declared[1:], missing),
            ("unreported_profiles", after, [], missing),
            ("unexpected_profiles", after, self.declared + [extra], extra),
        ):
            with self.subTest(field=field):
                profiles = self.measure_profiles(manifest, reported)
                result = self.launch("pass", output=field, profiles=profiles)
                self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
                path = self.root / field / "xt-transfer-rehearsal.json"
                report = json.loads(path.read_text())
                self.assertEqual(report["overall"], "FAIL")
                self.assertIn(name.removesuffix(".json"), report["steps"]["xt-import"][field])
                self.assertNotIn("exos-pending", json.dumps(profiles))

    def test_an_unreported_change_does_not_pass_for_an_empty_declaration(self):
        values = xt_values([])
        self.assertEqual(rehearsal.xt_verdict(values, False, [], TREES), [])
        after = {**dict.fromkeys(self.declared, "b" * 64), "fabric-engine-vlan.json": "a" * 64}
        values["xt-import"].update(self.measure_profiles(after, []))
        self.assertEqual(rehearsal.xt_verdict(values, False, [], TREES),
                         ["changed fingerprints differ from the declaration"])

    def test_a_declaration_without_a_fingerprint_record_requires_no_measured_change(self):
        # No profile changed from 1.0.28 to 1.0.29, so its declaration has no fingerprint record.
        source = "1.0.28"
        (self.tree / "pyproject.toml").write_text(f'[project]\nname = "netops"\nversion = "{source}"\n')
        profiles, self.declared = self.declared, rehearsal.declared_profiles(source)
        self.assertEqual(self.declared, [])
        result = self.launch("pass", output="unchanged")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("declared_fingerprints=0", result.stdout)
        for name, imported, finding in (
            ("changed", {"changed_profiles": profiles[:1]}, "changed fingerprints differ from the declaration"),
            ("unmatched", {"summary_matches": False}, "changed fingerprints differ from the declaration"),
            ("no-summary", {"summary": []}, "import summary not found"),
        ):
            with self.subTest(name=name):
                result = self.launch("pass", output=name, profiles=imported)
                self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
                report = json.loads((self.root / name / "xt-transfer-rehearsal.json").read_text())
                self.assertEqual(report["findings"], [finding])

    def test_an_empty_measurement_does_not_pass_for_no_difference(self):
        # Two empty manifests do not differ and the ordinary summary has no section of changed profiles.
        measure = fixture_function("xt_changed_profiles", {"WORK": self.root, "json": json, "re": re})
        (self.root / "source-profiles.json").write_text("{}")
        (self.root / "source-version").write_text("1.0.28")
        admin = SimpleNamespace(enrollment=SimpleNamespace(profile_manifest=dict))
        table = SimpleNamespace(PREDECESSOR_PROFILES={})
        with patch.dict(sys.modules, {"netops_admin": admin, "netops_admin.import_state": table}):
            empty = measure(["Imported NetOps export: schema 1"])
        self.assertEqual(empty, {"changed_profiles": [], "added_profiles": [], "removed_profiles": [],
                                 "source_profiles": 0, "target_profiles": 0})
        self.declared = []
        (self.tree / "pyproject.toml").write_text('[project]\nname = "netops"\nversion = "1.0.28"\n')
        self.assertEqual(self.launch("pass", output="measured").returncode, 0)
        result = self.launch("pass", output="empty", profiles=empty)
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        report = json.loads((self.root / "empty/xt-transfer-rehearsal.json").read_text())
        self.assertEqual(report["findings"], [COUNT_FINDING])
        for field, value in (("source_profiles", PROFILES - 1), ("target_profiles", PROFILES + 1),
                             ("source_profiles", None), ("target_profiles", 0)):
            with self.subTest(field=field, value=value):
                values = xt_values([])
                values["xt-import"][field] = value
                self.assertEqual(rehearsal.xt_verdict(values, False, [], TREES), [COUNT_FINDING])
        values = xt_values([])
        values["xt-import"].update(empty)
        self.assertEqual(rehearsal.xt_verdict(values, False, [], (0, 0)), [COUNT_FINDING])

    def test_an_empty_source_or_export_step_fails(self):
        source, export = "source state not measured", "export not measured"
        for unknown in (False, True):
            exported = "xt-export-unknown" if unknown else "xt-export"
            for step, value, finding in (
                ("xt-source", {}, source), ("xt-source", {"admin_devices": 3}, source),
                ("xt-source", {"admin_devices": 0, "enrolled": 0}, source),
                (exported, {}, export), (exported, {"export_bytes": 0}, export), (exported, {"export_bytes": True}, export),
            ):
                with self.subTest(unknown=unknown, step=step, value=value):
                    values = xt_values(self.declared)
                    self.assertEqual(rehearsal.xt_verdict(values, unknown, self.declared, TREES), [])
                    values[step] = value
                    self.assertEqual(rehearsal.xt_verdict(values, unknown, self.declared, TREES), [finding])

    def test_a_malformed_declared_fingerprint_stops_the_rehearsal(self):
        # The names of the declared profiles stay the same, only one value is not a SHA-256.
        document = json.loads((ROOT / api_changes.declaration_path("1.0.27", "1.0.28")).read_text())
        record, = (item for item in document["behavior"] if item.get("point") == "fingerprint")
        record["before"]["fabric-engine-smlt.json"] = {}
        path = self.root / api_changes.declaration_path("1.0.27", "1.0.28")
        path.parent.mkdir(parents=True)
        path.write_text(json.dumps(document))
        self.assertIn("fabric-engine-smlt.json", rehearsal.declared_profiles("1.0.27"))
        with patch.object(rehearsal, "ROOT", self.root), self.assertRaisesRegex(ValueError, "fingerprint record"):
            rehearsal.declared_profiles("1.0.27")

    def test_pending_devices_are_read_by_name(self):
        pending = fixture_function("xt_pending", {"re": re})
        row = "  {0} (exos): netops admin enroll --device {0} --probe".format
        lines = ["Admin: 3 devices wait for enrollment; changes are refused until a device is enrolled:"]
        for names, findings in ((["edge", "switch-engine", "exos-pending"], []),
                                (["edge", "edge", "switch-engine"], [PENDING_FINDING])):
            with self.subTest(names=names):
                values = xt_values(self.declared)
                values["xt-import"]["pending_enrollments"] = pending(lines + [row(name) for name in names])
                self.assertEqual(values["xt-import"]["pending_enrollments"], names)
                self.assertEqual(rehearsal.xt_verdict(values, False, self.declared, TREES), findings)

    def test_exactly_three_pending_enrollments_and_vlan_3999_are_required(self):
        pending, names = PENDING_FINDING, ["edge", "exos-pending", "switch-engine"]
        refused = "Admin write not refused until the manual enrollment"
        for step, field, value, finding in (
            ("xt-import", "pending_enrollments", names[:2], pending),
            ("xt-import", "pending_enrollments", names + ["edge"], pending),
            ("xt-import", "import_rc", 1, pending), ("xt-admin", "vlan", "3998", "VLAN 3999 not written after the enrollment"),
            ("xt-admin", "vlan", None, "VLAN 3999 not written after the enrollment"),
            ("xt-admin", "enrollment_check", ["valid"], refused),
        ):
            with self.subTest(field=field, value=value):
                values = xt_values(self.declared)
                self.assertEqual(rehearsal.xt_verdict(values, False, self.declared, TREES), [])
                values[step][field] = value
                self.assertEqual(rehearsal.xt_verdict(values, False, self.declared, TREES), [finding])

    def test_a_source_release_whose_changes_the_import_does_not_list(self):
        # The import lists changed profiles only for a source release in its table, which 1.0.27 is not. The measured
        # change must still equal the declaration, which enrollment_diff compares with the released profiles.
        source = "1.0.27"
        (self.tree / "pyproject.toml").write_text(f'[project]\nname = "netops"\nversion = "{source}"\n')
        self.declared = rehearsal.declared_profiles(source)
        self.assertTrue(self.declared)
        after = {**dict.fromkeys(self.declared, "b" * 64), "fabric-engine-vlan.json": "a" * 64}
        self.assertEqual(sorted(enrollment_diff.declared(ROOT / api_changes.declaration_path(source, "1.0.28"))),
                         self.declared)
        missing = self.declared[0]
        for name, manifest, reported, passed in (
            ("declared", after, [], True),
            ("undeclared", {**after, "fabric-engine-vlan.json": "b" * 64}, [], False),
            ("unchanged", {**after, missing: "a" * 64}, [], False),
            ("removed", {**after, "fabric-engine-vlan.json": None}, [], False),
            ("listed", after, self.declared, False),
            ("partly-listed", after, self.declared[:1], False),
        ):
            with self.subTest(name=name):
                manifest = {profile: value for profile, value in manifest.items() if value is not None}
                profiles = self.measure_profiles(manifest, reported, source)
                result = self.launch("pass", output=name, profiles=profiles)
                self.assertEqual(result.returncode, 0 if passed else 1, result.stdout + result.stderr)
                report = json.loads((self.root / name / "xt-transfer-rehearsal.json").read_text())
                # The declared fingerprints still match here; the removed profile is also missing from the target count.
                self.assertEqual(report["findings"], [] if passed else [ONE_SIDE_FINDING, COUNT_FINDING]
                                 if name == "removed" else [CHANGED_FINDING])

    def test_a_declared_profile_of_one_side_does_not_pass_for_a_changed_fingerprint(self):
        # The 25 other declared changes, both counts and the empty summary list of 1.0.27 are right.
        source, name = "1.0.27", "fabric-engine-smlt.json"
        (self.tree / "pyproject.toml").write_text(f'[project]\nname = "netops"\nversion = "{source}"\n')
        self.declared = rehearsal.declared_profiles(source)
        self.assertIn(name, self.declared)
        after = {**dict.fromkeys(self.declared, "b" * 64), "fabric-engine-vlan.json": "a" * 64}
        without = {profile: value for profile, value in after.items() if profile != name}
        added = self.measure_profiles(after, [], source, added=[name])
        removed = self.measure_profiles(without, [], source)
        for field, measured, trees in (("added_profiles", added, (PROFILES - 1, PROFILES)),
                                       ("removed_profiles", removed, (PROFILES, PROFILES - 1))):
            with self.subTest(field=field):
                self.assertEqual((measured["source_profiles"], measured["target_profiles"]), trees)
                values = xt_values(self.declared)
                values["xt-import"].update(measured)
                self.assertEqual(rehearsal.xt_verdict(values, False, self.declared, trees),
                                 [CHANGED_FINDING, ONE_SIDE_FINDING])
                self.assertEqual(measured[field], [name.removesuffix(".json")])
                self.assertEqual(measured["changed_profiles"], [item for item in self.declared if item != name])
        (self.tree / enrollment_diff.PROFILES / name).unlink()
        result = self.launch("pass", output="added", profiles=added)
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        report = json.loads((self.root / "added/xt-transfer-rehearsal.json").read_text())
        self.assertEqual(report["findings"], [CHANGED_FINDING, ONE_SIDE_FINDING])
        self.assertEqual(report["steps"]["xt-import"]["added_profiles"], ["fabric-engine-smlt"])

    def test_added_and_removed_profiles_must_be_measured(self):
        for field in ("added_profiles", "removed_profiles"):
            for value, finding in ((None, "added and removed profiles not measured"), (["exos-extra"], ONE_SIDE_FINDING)):
                with self.subTest(field=field, value=value):
                    values = xt_values(self.declared)
                    values["xt-import"][field] = value
                    self.assertEqual(rehearsal.xt_verdict(values, False, self.declared, TREES), [finding])
                    if value is None:
                        del values["xt-import"][field]
                        self.assertEqual(rehearsal.xt_verdict(values, False, self.declared, TREES), [finding])

    def test_a_fingerprint_change_outside_the_declaration_fails(self):
        result = self.launch("extra")
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn("FAIL xt rehearsal", result.stdout)
        self.assertIn("changed fingerprints differ from the declaration", result.stdout)

    def test_an_unknown_platform_id_is_refused_with_an_empty_directory(self):
        result = self.launch("pass", "--xt-unknown")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("PASS xt rehearsal unknown_platform_id=true", result.stdout)
        self.assertEqual([step[0] for step in self.steps()], list(rehearsal.XT_UNKNOWN_STEPS))
        self.assertTrue((self.root / "output/xt-unknown-transfer-rehearsal.json").exists())
        failed = self.launch("written", "--xt-unknown", output="written")
        self.assertEqual(failed.returncode, 1, failed.stdout + failed.stderr)
        self.assertIn("unknown platform ID not refused", failed.stdout)

    def test_source_image_must_be_the_worktree_release(self):
        env_commit, self.source = self.source, "f" * 40
        result = self.launch("pass")
        self.source = env_commit
        self.assertNotEqual(result.returncode, 0)
        self.assertFalse((self.root / "steps").exists())

    def test_options_go_together(self):
        base = [sys.executable, "-B", str(HERE / "transfer_rehearsal.py"), "--image", "fixture", "--commit", "a" * 40,
                "--output", str(self.root / "output")]
        for options in (["--xt-source", "source-image"], ["--xt-tree", str(self.tree)], ["--xt-unknown"],
                        ["--xt-source", "source-image", "--xt-tree", str(self.tree), "--acceptance"]):
            result = subprocess.run(base + options, capture_output=True, text=True, timeout=30, cwd=self.root)
            self.assertNotEqual(result.returncode, 0, options)
            self.assertFalse((self.root / "output").exists())


class Rehearsal(unittest.TestCase):
    def setUp(self):
        self.commit = "a" * 40
        self.image = "sha256:" + "b" * 64
        self.run = "c" * 32
        self.targets = "d" * 64

    def test_backup_size_matches_the_sealed_fixture(self):
        # The installed-image fixture cannot be imported in the offline test environment.
        tree = ast.parse((HERE / "transfer_fixture.py").read_text())
        backup = next(ast.literal_eval(node.value) for node in tree.body if isinstance(node, ast.Assign)
                      and isinstance(node.targets[0], ast.Name) and node.targets[0].id == "BACKUP")
        self.assertEqual(len(backup), gate.TRANSFER_BACKUP_BYTES)

    def test_only_complete_transcripts_can_be_closed(self):
        steps = list(gate.TRANSFER_STEPS)
        for names in (steps[:-1], steps + ["cleanup"], steps[::-1]):
            with self.assertRaises(ValueError):
                rehearsal.receipt(self.commit, self.image, self.run, self.targets, [(name, "ok") for name in names])

    def test_contradictions_even_with_matching_digests(self):
        pair = gate.transfer_pair()
        for step, field, value in (
            ("start2", "instance_starts", 0), ("start2", "instance_starts", 1),
            ("roles", "enrolled", False), ("restore", "restored_bytes", 0),
            ("restore", "restored_bytes", 302), ("artifacts", "sealed_instances", 1),
            ("import", "export_bytes", 8191), ("start1", "instance_starts", True),
            ("enroll", "enrolled", 1), ("export", "blocked_export_rc", 0),
            ("import", "pending_enrollments", 0), ("roles", "helper_events", 0), ("roles", "helper_events", 1),
            ("source", "roles", 3), ("artifacts", "devices", 2),
            ("import", "export_schema", 2), ("artifacts", "instance_starts", 1),
            ("cleanup", "removed_volume", "wrong"), ("source", "version", pair.target),
            ("start1", "elapsed_ms", -1),
        ):
            metrics = transfer_metrics(pair.source[0], pair.target, RUN)
            metrics[step][field] = value
            expected = f"{step}.{field}"
            with self.subTest(path="receipt", step=step, field=field, value=value):
                with self.assertRaisesRegex(ValueError, expected):
                    rehearsal.receipt(self.commit, self.image, RUN, self.targets,
                                      [(k, json.dumps(v)) for k, v in metrics.items()])
            with self.subTest(path="gate", step=step, field=field, value=value):
                report = transfer(self.commit, self.image, source=pair.source, version=pair.target, metrics=metrics)
                pins = {"transfer_" + k: report[k] for k in ("targets_sha256", "protocol_sha256", "run_id")}
                accepted = SimpleNamespace(manifest=pins, commit=self.commit, image=self.image)
                self.assertIn(expected, " ".join(gate.transfer_findings(accepted, report)))

    def test_protocol_must_repeat_the_verified_step(self):
        pair = gate.transfer_pair()
        report = transfer(self.commit, self.image, source=pair.source, version=pair.target)
        copy = next(c for c in report["protocols"] if c["check"] == "start2")
        copy["log"] = copy["log"].replace('"instance_starts": 2', '"instance_starts": 1')
        copy["log_sha256"] = rehearsal.digest(copy["log"])
        fields = [*pair.source, pair.target, self.commit, self.image, RUN, report["targets_sha256"]]
        report["protocol_sha256"] = rehearsal.digest("\n".join(
            fields + [c["log_sha256"] for c in report["checks"] + report["protocols"]]))
        pins = {"transfer_" + k: report[k] for k in ("targets_sha256", "protocol_sha256", "run_id")}
        accepted = SimpleNamespace(manifest=pins, commit=self.commit, image=self.image)
        self.assertIn("start2", " ".join(gate.transfer_findings(accepted, report)))

    def test_rehearsal_passes_privacy_but_fails_transfer_validation(self):
        pair = gate.transfer_pair()
        metrics = transfer_metrics(pair.source[0], pair.target, self.run)
        report = rehearsal.receipt(self.commit, self.image, self.run, self.targets,
                                   [(k, json.dumps(v)) for k, v in metrics.items()])
        pins = {"transfer_" + k: report[k] for k in ("targets_sha256", "protocol_sha256", "run_id")}
        accepted = SimpleNamespace(manifest=pins, commit=self.commit, image=self.image)
        self.assertIs(report["rehearsal"], True)
        self.assertTrue(gate.transfer_findings(accepted, report))
        # Isolate all the other checks in memory, never publish this synthetic report.
        self.assertEqual(gate.transfer_findings(accepted, dict(report, rehearsal=False)), [])
        with tempfile.TemporaryDirectory() as root:
            path = Path(root) / "acceptance-transfer-amd64.json"
            path.write_text(json.dumps(report))
            self.assertEqual(gate.gate(root), [])

    def test_old_output_is_never_reused(self):
        with tempfile.TemporaryDirectory() as root:
            output = Path(root) / "run"
            output.mkdir()
            old = output / "acceptance-transfer-amd64.json"
            old.write_text("stale")
            run = subprocess.run([sys.executable, "-B", str(HERE / "transfer_rehearsal.py"),
                                  "--image", "fixture", "--commit", self.commit, "--output", str(output)],
                                 capture_output=True, text=True)
            self.assertNotEqual(run.returncode, 0)
            self.assertIn("new output directory", run.stderr)
            self.assertEqual(old.read_text(), "stale")


if __name__ == "__main__":
    unittest.main()
