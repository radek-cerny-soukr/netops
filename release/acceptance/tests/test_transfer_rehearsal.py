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
    side = "source" if args[-1] == "source-image" else "target"
    version = os.environ[side.upper() + "_VERSION"]
    if mode == "wrong-" + side:
        version = os.environ["TARGET_VERSION" if side == "source" else "SOURCE_VERSION"]
    print(json.dumps([dict(Architecture="amd64", Os="linux", Id="sha256:" + ("e" if args[-1] == "source-image" else "b") * 64,
                           Config=dict(Labels={"org.opencontainers.image.revision": revision,
                                               "org.opencontainers.image.version": version}))]))
elif args[:2] == ["volume", "create"]:
    volume.write_text(args[-1])
    print(args[-1])
elif args[0] == "run":
    step, run = args[-2:]
    tests = next(item for item in args if item.endswith(":/tests:ro"))
    with open("steps", "a") as log:
        print(step, args[-5], tests.split(":")[0], file=log)
    values = json.loads(os.environ["XT_VALUES"])[step]
    source = step == "xt-source" or step.startswith("xt-export")
    values["version"] = os.environ["SOURCE_VERSION" if source else "TARGET_VERSION"]
    if mode == step:
        values["version"] = os.environ["TARGET_VERSION" if source else "SOURCE_VERSION"]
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
ONE_SIDE_FINDING = "added or removed fingerprints differ from the declaration"
CISCO_INVENTORY = {"cisco": "cisco_ios", "cisco-xe": "cisco_xe", "cisco-nxos": "cisco_nxos"}
CISCO_ADMIN = {"cisco": "ios", "cisco-xe": "iosxe", "cisco-nxos": "nxos"}
PENDING = [[name, platform] for name, platform in CISCO_ADMIN.items()] + [
    ["edge", "fortios"], ["switch-engine", "exos"], ["exos-pending", "fabric_engine"]]
TRANSFER_ORDER = json.loads((HERE.parent / "tests/fixtures/transfer-order.json").read_text())
VERSIONS = [item["version"] for item in TRANSFER_ORDER]
XT_TARGET = VERSIONS[VERSIONS.index(SCOPED_VERSION) + 1]
SMLT = "fabric-engine-smlt.json"
# Frozen at publication: SMLT changed, Fabric Engine VLAN did not, and no profiles were added or removed.
HISTORICAL_PAIR = ("1.0.27", "1.0.28")
PENDING_FINDING = ("pending enrollments after one import are not exactly cisco, cisco-nxos, cisco-xe, "
                   "edge, exos-pending, switch-engine")


def fixture_function(name, scope):
    """One function of the fixture. Its module imports need the role UIDs and the engine of an installed image."""
    path = HERE / "transfer_fixture.py"
    tree = ast.parse(path.read_text())
    tree.body = [node for node in tree.body if isinstance(node, ast.FunctionDef) and node.name == name]
    exec(compile(tree, str(path), "exec"), scope)
    return scope[name]


def xt_values(declared):
    imported = {"import_rc": 0,
                "changed_profiles": [name for name, pair in declared.items() if None not in pair],
                "added_profiles": [[name, new] for name, (old, new) in declared.items() if old is None],
                "removed_profiles": [[name, old] for name, (old, new) in declared.items() if new is None],
                "source_profiles": PROFILES, "target_profiles": PROFILES,
                "pending_enrollments": PENDING,
                "helper_platforms": {"edge": "linux", "switch-engine": "exos", **CISCO_INVENTORY},
                "auditor_platforms": {"edge": "fortios", "fabric-engine": "fabric_engine", **CISCO_INVENTORY},
                "auditor_catalog": "fabric_engine", "summary": ["Imported NetOps export: schema 1, SHA-256 <sha256>"]}
    admin = {"identity_platform": "exos", "identity_firmware": True, "support_platforms": ["Switch Engine"],
             "supported_tables": 40,
             "enrollment_check": ["missing"], "write_refused": ["enrollment_required"], "writes_before_enrollment": 0,
             "enrollment": "valid", "write_after_enrollment": "confirmed", "vlan": "3999"}
    return {"xt-source": {"admin_devices": len(PENDING), "enrolled": 2}, "xt-export": {"export_bytes": 9000}, "xt-import": imported,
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
        (self.tree / enrollment_diff.PROFILES).mkdir(parents=True)
        for name in PROFILE_NAMES:
            (self.tree / enrollment_diff.PROFILES / name).touch()
        env = dict(os.environ, GIT_AUTHOR_NAME="t", GIT_AUTHOR_EMAIL="t@example.invalid", GIT_COMMITTER_NAME="t",
                   GIT_COMMITTER_EMAIL="t@example.invalid", GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_NOSYSTEM="1")
        for command in (["init", "-q"], ["commit", "-q", "--allow-empty", "-m", "release"]):
            subprocess.run(["git", "-C", str(self.tree), *command], check=True, capture_output=True, env=env)
        self.source = subprocess.run(["git", "-C", str(self.tree), "rev-parse", "HEAD"], check=True,
                                     capture_output=True, text=True).stdout.strip()
        # Run the actual CLI against the target tree of each historical pair.
        self.target = self.root / "candidate"
        self.script = self.target / "release/acceptance/transfer_rehearsal.py"
        self.script.parent.mkdir(parents=True)
        shutil.copyfile(HERE / self.script.name, self.script)
        for directory in ("src", "components", "tests"):
            (self.target / directory).symlink_to(ROOT / directory)
        self.use_pair(SCOPED_VERSION, XT_TARGET)

    def use_pair(self, source, target, document=None):
        for tree, version in ((self.tree, source), (self.target, target)):
            (tree / "pyproject.toml").write_text(f'[project]\nname = "netops"\nversion = "{version}"\n')
        path = api_changes.declaration_path(source, target)
        if document is None:
            shutil.copyfile(ROOT / path, self.target / path)
        else:
            (self.target / path).write_text(json.dumps(document))
        self.declared = enrollment_diff.declared(self.target / path)
        self.names = list(self.declared)

    def launch(self, mode, *options, output="output", profiles=None):
        values = xt_values(self.declared)
        if profiles is not None:
            values["xt-import"].update(profiles)
        env = dict(os.environ, PATH=str(self.root) + os.pathsep + os.environ["PATH"], SCENARIO=mode,
                   SOURCE_COMMIT=self.source, XT_VALUES=json.dumps(values),
                   PYTHONPATH=str(HERE.parent), SOURCE_VERSION=rehearsal.tree_version(self.tree),
                   TARGET_VERSION=rehearsal.tree_version(self.target))
        return subprocess.run([sys.executable, "-B", str(self.script), "--xt-source", "source-image",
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
        root, tree = str(self.target / "tests"), str(self.tree.resolve() / "tests")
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

    def measure_profiles(self, after, reported, source=SCOPED_VERSION, added=()):
        # Run the fixture function itself with only its manifest inputs supplied by this temporary installation.
        measure = fixture_function("xt_changed_profiles", {"WORK": self.root, "json": json, "re": re})
        before = dict.fromkeys(self.names + ["fabric-engine-vlan.json"], "a" * 64)
        # Every other profile of the trees is installed in both images and unchanged.
        others = dict.fromkeys(set(PROFILE_NAMES) - before.keys(), "c" * 64)
        before, after = {**others, **before}, {**others, **after}
        before = {name: value for name, value in before.items() if name not in added}
        (self.root / "source-profiles.json").write_text(json.dumps(before))
        (self.root / "source-version").write_text(source)
        admin = SimpleNamespace(enrollment=SimpleNamespace(profile_manifest=lambda: after))
        previous = dict.fromkeys(self.declared.keys() & before.keys())
        table = SimpleNamespace(PREDECESSOR_PROFILES={SCOPED_VERSION: previous})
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
        self.assertEqual(self.measure_profiles(after, self.names),
                         {"changed_profiles": self.names, "added_profiles": [], "removed_profiles": [],
                          "source_profiles": PROFILES, "target_profiles": PROFILES})
        missing = self.names[0]
        for field, manifest, reported, name in (
            ("extra_profiles", {**after, extra: "b" * 64}, self.names, extra),
            ("missing_profiles", {**after, missing: "a" * 64}, self.names[1:], missing),
            ("unreported_profiles", after, [], missing),
            ("unexpected_profiles", after, self.names + [extra], extra),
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
        values = xt_values({})
        self.assertEqual(rehearsal.xt_verdict(values, False, {}, TREES), [])
        after = {**dict.fromkeys(self.declared, "b" * 64), "fabric-engine-vlan.json": "a" * 64}
        values["xt-import"].update(self.measure_profiles(after, []))
        self.assertEqual(rehearsal.xt_verdict(values, False, {}, TREES),
                         ["changed fingerprints differ from the declaration"])

    def test_import_summary_must_match_the_latest_declaration(self):
        source, target = NEXT_SOURCE[0], NEXT_VERSION
        self.use_pair(source, target)
        self.check_import_summary("latest")
        if self.declared:
            # Keep the no-record case covered even when this release changes profiles.
            self.use_pair(source, target, {"from": source, "to": target, "changes": []})
            self.assertEqual(self.declared, {})
            self.check_import_summary("unchanged")

    def check_import_summary(self, case):
        result = self.launch("pass", output=case)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn(f"declared_fingerprints={len(self.declared)}", result.stdout)
        changed = [name for name, pair in self.declared.items() if None not in pair]
        for name, imported, finding in (
            ("changed", {"changed_profiles": changed[1:] if changed else [SMLT]}, CHANGED_FINDING),
            ("unmatched", {"summary_matches": False}, CHANGED_FINDING),
            ("no-summary", {"summary": []}, "import summary not found"),
        ):
            with self.subTest(case=case, name=name):
                output = f"{case}-{name}"
                result = self.launch("pass", output=output, profiles=imported)
                self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
                report = json.loads((self.root / output / "xt-transfer-rehearsal.json").read_text())
                self.assertEqual(report["findings"], [finding])

    def test_an_empty_measurement_fails_for_the_latest_declaration(self):
        # Two empty manifests do not differ and the ordinary summary has no section of changed profiles.
        measure = fixture_function("xt_changed_profiles", {"WORK": self.root, "json": json, "re": re})
        (self.root / "source-profiles.json").write_text("{}")
        (self.root / "source-version").write_text(NEXT_SOURCE[0])
        admin = SimpleNamespace(enrollment=SimpleNamespace(profile_manifest=dict))
        table = SimpleNamespace(PREDECESSOR_PROFILES={})
        with patch.dict(sys.modules, {"netops_admin": admin, "netops_admin.import_state": table}):
            empty = measure(["Imported NetOps export: schema 1"])
        self.assertEqual(empty, {"changed_profiles": [], "added_profiles": [], "removed_profiles": [],
                                 "source_profiles": 0, "target_profiles": 0})
        self.use_pair(NEXT_SOURCE[0], NEXT_VERSION)
        measured = self.launch("pass", output="measured")
        self.assertEqual(measured.returncode, 0, measured.stdout + measured.stderr)
        document = api_changes.read(None, ROOT / api_changes.declaration_path(NEXT_SOURCE[0], NEXT_VERSION))
        record = next((item for item in document.get("behavior", [])
                       if item["operation"] == "admin_enroll" and item.get("point") == "fingerprint"), {})
        before, after = set(record.get("before", {})), set(record.get("after", {}))
        report = json.loads((self.root / "measured/xt-transfer-rehearsal.json").read_text())
        self.assertEqual(report["declared_fingerprints"], len(before | after))
        for field, names in (("changed_profiles", before & after), ("added_profiles", after - before),
                             ("removed_profiles", before - after)):
            self.assertEqual(report["steps"]["xt-import"][field], [name.removesuffix(".json") for name in sorted(names)])
        expected = []
        if before & after:
            expected.append(CHANGED_FINDING)
        if before != after:
            expected.append(ONE_SIDE_FINDING)
        result = self.launch("pass", output="empty", profiles=empty)
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        report = json.loads((self.root / "empty/xt-transfer-rehearsal.json").read_text())
        self.assertEqual(report["findings"], [*expected, COUNT_FINDING])
        for field, value in (("source_profiles", PROFILES - 1), ("target_profiles", PROFILES + 1),
                             ("source_profiles", None), ("target_profiles", 0)):
            with self.subTest(field=field, value=value):
                values = xt_values({})
                values["xt-import"][field] = value
                self.assertEqual(rehearsal.xt_verdict(values, False, {}, TREES), [COUNT_FINDING])
        values = xt_values({})
        values["xt-import"].update(empty)
        self.assertEqual(rehearsal.xt_verdict(values, False, {}, (0, 0)), [COUNT_FINDING])

    def test_an_empty_source_or_export_step_fails(self):
        source, export = "source state not measured", "export not measured"
        for unknown in (False, True):
            exported = "xt-export-unknown" if unknown else "xt-export"
            for step, value, finding in (
                ("xt-source", {}, source), ("xt-source", {"admin_devices": len(PENDING)}, source),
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
        path = api_changes.declaration_path(*HISTORICAL_PAIR)
        document = api_changes.read(None, ROOT / path)
        record, = (item for item in document["behavior"]
                   if item["operation"] == "admin_enroll" and item.get("point") == "fingerprint")
        record["before"][SMLT] = {}
        (self.target / path).write_text(json.dumps(document))
        self.assertIn(SMLT, rehearsal.declared_profiles(*HISTORICAL_PAIR))
        with patch.object(rehearsal, "ROOT", self.target), self.assertRaisesRegex(ValueError, "fingerprint record"):
            rehearsal.declared_profiles(*HISTORICAL_PAIR)

    def test_each_cisco_device_must_keep_its_platform_after_import(self):
        for role in ("Helper", "Auditor", "Admin"):
            for name in CISCO_INVENTORY:
                for replacement in (None, "linux"):
                    with self.subTest(role=role, device=name, replacement=replacement):
                        values = xt_values(self.declared)
                        imported = values["xt-import"]
                        if role == "Admin":
                            devices = dict(imported["pending_enrollments"])
                            finding = PENDING_FINDING
                        else:
                            devices = imported[role.lower() + "_platforms"]
                            finding = f"{role} device {name} missing or wrong platform after import"
                        if replacement is None:
                            del devices[name]
                        else:
                            devices[name] = replacement
                        if role == "Admin":
                            imported["pending_enrollments"] = [list(row) for row in devices.items()]
                        self.assertEqual(rehearsal.xt_verdict(values, False, self.declared, TREES), [finding])

    def test_pending_devices_are_read_by_name_and_platform(self):
        pending = fixture_function("xt_pending", {"re": re})
        lines = ["Admin: 6 devices wait for enrollment; changes are refused until a device is enrolled:"]
        for rows, findings in ((PENDING, []), ([PENDING[0], *PENDING[:-1]], [PENDING_FINDING])):
            with self.subTest(rows=rows):
                values = xt_values(self.declared)
                commands = [f"  {name} ({platform}): netops admin enroll --device {name} --probe"
                            for name, platform in rows]
                values["xt-import"]["pending_enrollments"] = pending(lines + commands)
                self.assertEqual(values["xt-import"]["pending_enrollments"], rows)
                self.assertEqual(rehearsal.xt_verdict(values, False, self.declared, TREES), findings)
        with self.assertRaises(ValueError):
            pending(["  edge (fortios): netops admin enroll --device switch-engine --probe"])

    def test_exactly_six_pending_enrollments_and_vlan_3999_are_required(self):
        pending, names = PENDING_FINDING, PENDING
        refused = "Admin write not refused until the manual enrollment"
        for step, field, value, finding in (
            ("xt-import", "pending_enrollments", names[:2], pending),
            ("xt-import", "pending_enrollments", names + [names[0]], pending),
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
        source, target = HISTORICAL_PAIR
        self.use_pair(source, target)
        self.assertTrue(self.declared)
        after = {**dict.fromkeys(self.declared, "b" * 64), "fabric-engine-vlan.json": "a" * 64}
        self.assertEqual(enrollment_diff.declared(ROOT / api_changes.declaration_path(source, target)),
                         self.declared)
        missing = self.names[0]
        for name, manifest, reported, passed in (
            ("declared", after, [], True),
            ("undeclared", {**after, "fabric-engine-vlan.json": "b" * 64}, [], False),
            ("unchanged", {**after, missing: "a" * 64}, [], False),
            ("removed", {**after, "fabric-engine-vlan.json": None}, [], False),
            ("listed", after, self.names, False),
            ("partly-listed", after, self.names[:1], False),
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
        source, target = HISTORICAL_PAIR
        self.use_pair(source, target)
        name = SMLT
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
                self.assertEqual(measured[field], [[name, ("b" if field == "added_profiles" else "a") * 64]])
                self.assertEqual(measured["changed_profiles"], [item for item in self.declared if item != name])
        (self.tree / enrollment_diff.PROFILES / name).unlink()
        result = self.launch("pass", output="added", profiles=added)
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        report = json.loads((self.root / "added/xt-transfer-rehearsal.json").read_text())
        self.assertEqual(report["findings"], [CHANGED_FINDING, ONE_SIDE_FINDING])
        self.assertEqual(report["steps"]["xt-import"]["added_profiles"], ["fabric-engine-smlt"])

    def test_added_and_removed_profiles_must_be_measured(self):
        for field in ("added_profiles", "removed_profiles"):
            for value, finding in ((None, "added and removed profiles not measured"),
                                   ([["exos-extra.json", "a" * 64]], ONE_SIDE_FINDING)):
                with self.subTest(field=field, value=value):
                    values = xt_values(self.declared)
                    values["xt-import"][field] = value
                    self.assertEqual(rehearsal.xt_verdict(values, False, self.declared, TREES), [finding])
                    if value is None:
                        del values["xt-import"][field]
                        self.assertEqual(rehearsal.xt_verdict(values, False, self.declared, TREES), [finding])

    def test_exact_one_sided_fingerprints_across_nonconsecutive_releases(self):
        added, changed, removed = "fabric-engine-smlt.json", "fabric-engine-vlan.json", "retired.json"
        before, after = dict.fromkeys([removed, changed], "a" * 64), dict.fromkeys([added, changed], "b" * 64)
        record = dict(operation="admin_enroll", aspect="state", point="fingerprint", reason="test",
                      before=before, after=after)
        document = {"from": SCOPED_VERSION, "to": NEXT_VERSION, "changes": [], "behavior": [record]}
        self.use_pair(SCOPED_VERSION, NEXT_VERSION, document)
        measured = self.measure_profiles(after, sorted(before), added=[added])
        self.assertEqual(measured["changed_profiles"], [changed])
        self.assertEqual(measured["added_profiles"], [[added, after[added]]])
        self.assertEqual(measured["removed_profiles"], [[removed, before[removed]]])
        result = self.launch("pass", profiles=measured)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        report = json.loads((self.root / "output/xt-transfer-rehearsal.json").read_text())
        self.assertEqual(report["declared_fingerprints"], 3)
        imported = report["steps"]["xt-import"]
        self.assertEqual(imported["pending_enrollments"], [name for name, _ in PENDING])
        for digest in (after[added], before[removed]):
            self.assertNotIn(digest, result.stdout)
            self.assertNotIn(digest, json.dumps(imported))
        for field, name in (("added_profiles", added), ("removed_profiles", removed)):
            self.assertEqual(imported[field], [name.removesuffix(".json")])
            for bad in ([], [[name, "f" * 64]], [["other.json", measured[field][0][1]]], measured[field] * 2):
                with self.subTest(field=field, bad=bad):
                    values = xt_values(self.declared)
                    values["xt-import"].update(measured, **{field: bad})
                    self.assertEqual(rehearsal.xt_verdict(values, False, self.declared, TREES), [ONE_SIDE_FINDING])

    def test_declaration_must_identify_the_pair_of_trees(self):
        path = self.target / api_changes.declaration_path(SCOPED_VERSION, XT_TARGET)
        document = api_changes.read(None, path)
        path.write_text(json.dumps(dict(document, to=NEXT_VERSION)))
        result = self.launch("pass")
        self.assertIn("release pair mismatch", result.stderr)
        self.assertFalse((self.root / "steps").exists())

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

    def test_xt_image_labels_must_match_both_trees(self):
        for side in ("source", "target"):
            with self.subTest(side=side):
                result = self.launch("wrong-" + side, output=side)
                self.assertIn("image identity mismatch", result.stderr)
                self.assertFalse((self.root / "steps").exists())
                self.assertFalse((self.root / "volume").exists())

    def test_xt_step_versions_must_match_their_tree(self):
        for step in dict.fromkeys(rehearsal.XT_STEPS + rehearsal.XT_UNKNOWN_STEPS):
            with self.subTest(step=step):
                options = ["--xt-unknown"] if step.endswith("-unknown") else []
                result = self.launch(step, *options, output=step)
                self.assertIn("fixture version mismatch", result.stderr)
                self.assertFalse((self.root / "volume").exists())
                self.assertFalse(list((self.root / step).glob("*.json")))

    def test_duplicate_import_heading_fails(self):
        values = xt_values(self.declared)
        values["xt-import"]["summary"] *= 2
        self.assertEqual(rehearsal.xt_verdict(values, False, self.declared, TREES), ["duplicate import summary"])

    def test_wrong_pending_platform_fails_even_with_all_six_names(self):
        pending = fixture_function("xt_pending", {"re": re})
        rows = [f"  {name} ({platform}): netops admin enroll --device {name} --probe"
                for name, platform in CISCO_ADMIN.items()]
        rows += ["  edge (fortios): netops admin enroll --device edge --probe",
                 "  exos-pending (exos): netops admin enroll --device exos-pending --probe",
                 "  switch-engine (exos): netops admin enroll --device switch-engine --probe"]
        values = xt_values(self.declared)
        values["xt-import"]["pending_enrollments"] = pending(rows)
        self.assertEqual(rehearsal.xt_verdict(values, False, self.declared, TREES), [PENDING_FINDING])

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
