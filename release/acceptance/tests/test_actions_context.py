"""Exercise the actual six report writers and the runtime image check offline."""
from contextlib import ExitStack, redirect_stderr, redirect_stdout
import hashlib
import io
import json
import os
from pathlib import Path
import platform
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

HERE = Path(__file__).resolve().parents[1]
with patch.object(sys, "path", [str(HERE), *sys.path]):
    import blackbox
    import device_read
    import failclosed
    import redteam
    import syslog_delivery
    import token_output

IMAGE = "registry.example.org/netops"
COMMIT = "a" * 40
CID = "b" * 64
CONFIG = "sha256:" + "c" * 64
VARIABLE = "NETOPS_ACTIONS_PLATFORM_DIGEST"
MACHINES = {"amd64": "x86_64", "arm64": "aarch64"}
WRITERS = (blackbox, device_read, failclosed, redteam, syslog_delivery, token_output)


def digest(raw):
    return "sha256:" + hashlib.sha256(raw).hexdigest()


def environment(arch, index):
    return dict(ARCH=arch, IMAGE=IMAGE, INDEX_DIGEST=index, GITHUB_SHA=COMMIT,
                GITHUB_RUN_ID="12345", GITHUB_RUN_ATTEMPT="3", GITHUB_JOB="runtime")


class Writers(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        root = Path(directory.name)
        self.output = root / "report.json"
        compose = root / "compose.yaml"
        compose.touch()
        self.index = digest(b"index")
        self.pinned = IMAGE + "@" + self.index
        connection = ["--url", "https://localhost/mcp", "--ca", "ca"]
        instance = ["--compose-dir", str(root), "--project", "netops"]
        separate = ["--compose-file", str(compose), "--image", self.pinned]
        self.options = {
            blackbox: connection + ["--token-file", "unused", "--expect-name", "localhost"],
            device_read: connection + instance + ["--token-file", "unused"],
            redteam: connection + instance + ["--token-out", str(root / "unused")],
            token_output: ["--token-file", "unused", "--files", "capture"],
            failclosed: separate, syslog_delivery: separate,
        }
        stack = ExitStack()
        self.addCleanup(stack.close)
        stack.enter_context(patch.object(sys, "path", [str(HERE), *sys.path]))
        stack.enter_context(patch.object(sys, "platform", "linux"))
        stack.enter_context(patch.object(blackbox, "run", return_value=blackbox.Result()))
        stack.enter_context(patch.object(device_read, "execute", return_value=blackbox.Result()))
        stack.enter_context(patch.object(token_output, "check_output_files", return_value=(True, "ok")))
        # An early Compose failure still has to produce a report with provenance.
        stack.enter_context(patch.object(syslog_delivery, "pki"))
        stack.enter_context(patch.object(subprocess, "run", return_value=subprocess.CompletedProcess([], 1, "", "")))
        stack.enter_context(patch.object(redteam.Ctx, "token", return_value=""))
        for check in ("check_container_config", "check_processes", "check_setuid", "check_token_leaks",
                      "check_role_isolation", "check_redaction_and_escapes", "check_rotation_and_idempotence",
                      "check_startup_stop"):
            stack.enter_context(patch.object(redteam, check, return_value=""))

    def write(self, module, env, arch):
        self.output.unlink(missing_ok=True)
        args = [module.__name__, *self.options[module], "--output", str(self.output),
                "--commit", COMMIT, "--image-digest", self.index]
        with (patch.dict(os.environ, env, clear=True), patch.object(sys, "argv", args),
              patch.object(platform, "machine", return_value=MACHINES[arch]), redirect_stdout(io.StringIO())):
            rc = module.main()
        self.assertEqual(rc, int(module in (failclosed, syslog_delivery)))
        return json.loads(self.output.read_text())

    def test_native_reports_and_standalone_format(self):
        for module in WRITERS:
            with patch.dict(sys.modules, {"actions_context": None}):
                local = self.write(module, {}, "amd64")
            self.assertEqual((local["candidate_commit"], local["candidate_image"]), (COMMIT, self.index))
            for arch in MACHINES:
                with self.subTest(writer=module.__name__, arch=arch):
                    env = environment(arch, self.index)
                    env[VARIABLE] = digest(arch.encode())
                    fields = dict(architecture=arch, platform_digest=env[VARIABLE],
                                  workflow_run_id="12345", workflow_run_attempt="3", job="runtime")
                    self.assertTrue(fields.keys().isdisjoint(local))
                    self.assertEqual(self.write(module, env, arch), local | fields)

    def test_every_writer_rechecks_context_before_opening_output(self):
        for module in WRITERS:
            for field, value in (("ARCH", "arm64"), (VARIABLE, ""), (VARIABLE, self.index),
                                 ("GITHUB_RUN_ID", ""), ("GITHUB_RUN_ATTEMPT", "0"), ("GITHUB_JOB", "index"),
                                 ("INDEX_DIGEST", CONFIG), ("GITHUB_SHA", "d" * 40)):
                with self.subTest(writer=module.__name__, field=field, value=value):
                    env = environment("amd64", self.index)
                    env[VARIABLE] = digest(b"amd64")
                    env[field] = value
                    with self.assertRaises(ValueError):
                        self.write(module, env, "amd64")
                    self.assertFalse(self.output.exists())


def encode(document):
    # Re-encoding JSON or stripping the final whitespace must break the hash.
    return json.dumps(document, indent=1).encode() + b" \r\n"


class ImageIdentity(unittest.TestCase):
    def setUp(self):
        with patch.object(sys, "path", [str(HERE), *sys.path]):
            import actions_context
        self.context = actions_context
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.path = Path(directory.name) / "manifest.json"
        self.manifests = {
            arch: encode({"schemaVersion": 2, "mediaType": "application/vnd.oci.image.manifest.v1+json",
                          "config": {"digest": digest(arch.encode())}})
            for arch in MACHINES
        }
        self.digests = {arch: digest(raw) for arch, raw in self.manifests.items()}
        self.entries = [{"digest": value, "platform": {"os": "linux", "architecture": arch}}
                        for arch, value in self.digests.items()]

    def invoke(self, *, arch="amd64", entries=None, candidate_change=None, container_change=None,
               env_change=None, machine=None, system="linux", cid=CID, fault=None, success=False):
        index_raw = encode({"schemaVersion": 2, "mediaType": "application/vnd.oci.image.index.v1+json",
                            "manifests": self.entries if entries is None else entries})
        index = digest(index_raw)
        env = environment(arch, index)
        env.update(env_change or {})
        platforms = {key: {"platform": "linux/" + key, "digest": value} for key, value in self.digests.items()}
        candidate = {"schema": "netops-release-candidate/1", "product": "netops",
                     "source": {"commit": COMMIT}, "image": {"name": IMAGE, "index_digest": index, "platforms": platforms},
                     "build": {"workflow_run_id": "12345", "workflow_run_attempt": "2"}}
        if candidate_change:
            section, key, value = candidate_change
            candidate[section][key] = value
        self.path.write_bytes(encode(candidate))
        descriptor = {"digest": self.digests[arch], "platform": {"architecture": arch, "os": "linux"}}
        container = dict(id=CID, status="running", service="netops", project="netops", image=IMAGE + "@" + index,
                         descriptor=descriptor, config=digest(arch.encode()))
        container.update(container_change or {})
        calls = []

        def docker(cmd, **kwargs):
            calls.append(cmd)
            self.assertTrue(kwargs["capture_output"])
            self.assertFalse(kwargs.get("text"))
            if fault == "timeout":
                raise subprocess.TimeoutExpired(cmd, 60)
            if cmd[:2] == ["docker", "buildx"]:
                self.assertEqual(cmd[2:5], ["imagetools", "inspect", "--raw"])
                if cmd[5] == IMAGE + "@" + index:
                    raw = index_raw.rstrip() if fault == "index bytes" else index_raw
                else:
                    self.assertEqual(cmd[5], IMAGE + "@" + self.digests[arch])
                    raw = self.manifests[arch]
                    if fault == "manifest bytes":
                        raw = raw.rstrip()
            else:
                self.assertEqual(cmd[:4], ["docker", "container", "inspect", "--format"])
                self.assertEqual(cmd[-1], cid)
                raw = encode(container)
            return subprocess.CompletedProcess(cmd, 1 if fault == "docker" else 0, raw, b"private diagnostic")

        argv = ["--manifest", str(self.path), "--container", cid, "--arch", arch, "--image", IMAGE,
                "--index", index, "--commit", COMMIT]
        with (patch.dict(os.environ, env, clear=True), patch.object(sys, "platform", system),
              patch.object(platform, "machine", return_value=machine or MACHINES[arch]),
              patch.object(subprocess, "run", docker), redirect_stdout(io.StringIO()) as out,
              redirect_stderr(io.StringIO()) as err):
            rc = self.context.main(argv)
        if success:
            self.assertEqual((rc, out.getvalue(), err.getvalue()), (0, self.digests[arch] + "\n", ""))
            self.assertEqual(len(calls), 3)
        else:
            self.assertEqual((rc, out.getvalue()), (1, ""))
            self.assertTrue(err.getvalue())
            self.assertNotIn("private diagnostic", err.getvalue())

    def test_native_descriptor_and_classic_config_on_build_and_rerun(self):
        for arch in MACHINES:
            for attempt in ("2", "3"):
                with self.subTest(arch=arch, attempt=attempt):
                    self.invoke(arch=arch, env_change={"GITHUB_RUN_ATTEMPT": attempt}, success=True)
                    self.invoke(arch=arch, env_change={"GITHUB_RUN_ATTEMPT": attempt}, cid=CID[:12],
                                container_change={"descriptor": None}, success=True)

    def test_rejects_mismatched_runtime_or_build(self):
        for change in ({"machine": "aarch64"}, {"machine": "other"}, {"system": "darwin"},
                       {"cid": ""}, {"cid": CID + "\n" + CID}, {"env_change": {"ARCH": "arm64"}},
                       {"env_change": {"GITHUB_RUN_ATTEMPT": "1"}}, {"env_change": {"GITHUB_JOB": ""}},
                       {"env_change": {"GITHUB_RUN_ID": "012345"}}):
            with self.subTest(change=change):
                self.invoke(**change)
        for change in (("source", "commit", "d" * 40), ("image", "name", "other"), ("image", "index_digest", CONFIG),
                       ("image", "platforms", {}), ("build", "workflow_run_id", "12346"),
                       ("build", "workflow_run_attempt", 2), ("build", "workflow_run_attempt", "0")):
            with self.subTest(change=change):
                self.invoke(candidate_change=change)

    def test_rejects_missing_duplicate_swapped_or_changed_manifests(self):
        first, second = self.entries
        for entries in ([second], [first, second, first], [first, dict(second, digest=first["digest"])],
                        [dict(first, digest=second["digest"]), dict(second, digest=first["digest"])],
                        [dict(first, platform={"os": "other", "architecture": "amd64"}), second]):
            with self.subTest(entries=entries):
                self.invoke(entries=entries)
        for fault in ("index bytes", "manifest bytes", "docker", "timeout"):
            with self.subTest(fault=fault):
                self.invoke(fault=fault)

    def test_wrong_descriptor_never_falls_back_to_matching_config(self):
        for change in ({"status": "exited"}, {"service": "other"}, {"project": "other"}, {"image": IMAGE},
                       {"id": "d" * 64}, {"descriptor": None, "config": CONFIG}, {"descriptor": {}},
                       {"descriptor": self.entries[1]}, {"descriptor": dict(self.entries[0], digest=CONFIG)},
                       {"descriptor": dict(self.entries[1], digest=self.digests["amd64"])}):
            with self.subTest(change=change):
                self.invoke(container_change=change)


if __name__ == "__main__":
    unittest.main()
