"""Offline transcript checks. Only the installed-image fixture needs Docker."""
import base64
import hashlib
import json
import os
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
with patch.object(sys, "path", [str(HERE.parent), str(HERE), str(HERE.parent / "tests"), *sys.path]):
    from acceptance_fixture import NEXT_SOURCE, NEXT_VERSION, SCOPED_SOURCE, SCOPED_VERSION, transfer_tree
    import report_gate as gate
    import transfer_rehearsal as rehearsal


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
    log = dict(version=os.environ["SOURCE_VERSION" if old else "TARGET_VERSION"], elapsed_ms=1000 + len(step))
    if step == "export":
        log["secret"] = os.environ["SYNTHETIC_KEY"]
    if mode == "privacy" and step == "roles":
        log["vm"] = 1  # Laboratory wording forbidden by the real report gate.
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


class Rehearsal(unittest.TestCase):
    def setUp(self):
        self.commit = "a" * 40
        self.image = "sha256:" + "b" * 64
        self.run = "c" * 32
        self.targets = "d" * 64

    def test_only_complete_transcripts_can_be_closed(self):
        steps = list(gate.TRANSFER_STEPS)
        for names in (steps[:-1], steps + ["cleanup"], steps[::-1]):
            with self.assertRaises(ValueError):
                rehearsal.receipt(self.commit, self.image, self.run, self.targets, [(name, "ok") for name in names])

    def test_rehearsal_passes_privacy_but_fails_transfer_validation(self):
        report = rehearsal.receipt(self.commit, self.image, self.run, self.targets,
                                   [(name, "ok") for name in gate.TRANSFER_STEPS])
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
