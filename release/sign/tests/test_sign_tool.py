import argparse
import concurrent.futures
import contextlib
from datetime import datetime, timedelta, timezone
import importlib
import io
import multiprocessing
import sys
import time
import traceback
import hashlib
import json
from pathlib import Path
import os
import platform
import re
import shlex
import shutil
import subprocess
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

HERE = os.path.dirname(os.path.abspath(__file__))
TOOL = os.path.join(HERE, "..", "netops-release-sign.ps1")
PWSH = os.environ.get("NETOPS_PWSH_IMAGE",
                      "mcr.microsoft.com/powershell@sha256:2c21f3fda52e3562910aab93def4c8d039ee2f78d8d6033cc6678991e0fb7759"
                      if platform.machine().lower() in ("aarch64", "arm64") else
                      "mcr.microsoft.com/powershell@sha256:810c4f1e0c9d23022c3ec18c50a6205ee4b60766f1739d329b2948df1fd7d5b0")
COMMIT = "a" * 40
IMAGE = "ghcr.io/radek-cerny-soukr/netops"
A = "sha256:" + "1" * 64
B = "sha256:" + "2" * 64
V = "1.0.22"
ARCHES = ("amd64", "arm64")
SUITES = ("blackbox", "redteam", "failclosed", "syslog", "device", "token-output")
BLIND_INSTALL_ROWS = ("blind-install-fedora-amd64", "blind-install-debian-amd64")
BLIND_ROWS = BLIND_INSTALL_ROWS + ("blind-upgrade-amd64",)
ENGINE_ROLES = ("core", "helper", "auditor", "admin")
# From 1.0.18 the set signs the engine regression of the exact candidate image index on amd64 outside GitHub Actions;
# the sets of 1.0.13 to 1.0.17 signed one GitHub Actions engine report per role and architecture.
LOCAL_ENGINE_ROWS = ["engine-amd64-%s" % r for r in ENGINE_ROLES]
ACTIONS_ENGINE_ROWS = ["actions-%s-engine-%s" % (a, r) for a in ARCHES for r in ENGINE_ROLES]
BASE_ROWS = ["actions-%s-%s" % (a, s) for a in ARCHES for s in SUITES] + list(BLIND_ROWS) + ["code-review"]


def local_engine(version):
    return tuple(int(part) for part in version.split(".")) >= (1, 0, 18)


def rows_for(version):
    return BASE_ROWS + (LOCAL_ENGINE_ROWS if local_engine(version) else ACTIONS_ENGINE_ROWS)


ROWS = rows_for(V)
OPTIONAL_ROWS = ("codex-cli-e2e",)
OLD_ROWS = (["%s-%s-%s" % (o, a, d) for o in ("ubuntu", "debian", "fedora") for a in ARCHES for d in ("rootful", "rootless")]
            + ["rpios-arm64-%s" % d for d in ("rootful", "rootless")]
            + ["upgrade-amd64", "upgrade-arm64", "upgrade-fedora-amd64", "claude-code-e2e", "syslog-load"])
INSTALL_CHECKS = ("cosign-verify-blob", "sha256sum-check", "container-healthy", "health-ready", "version-is-candidate",
                  "unauthenticated-401", "mcp-tools-list", "audit-without-token")
UPGRADE_CHECKS = ("upgrade-steps-from-docs", "health-ready", "version-is-candidate", "data-preserved", "token-preserved", "ca-preserved")
UPGRADE_ROW = "blind-upgrade-amd64"
FROM_VERSION = "1.0.21"
FROM_IMAGE = IMAGE + "@sha256:8126b4e40d9ca59705b6781f990812f1b824ab4d113df0e49fdebc35d3d8fc21"


def release_docs():
    return {"CHANGELOG.md": "# NetOps changelog\n\n## %s - 2026-10-26\n" % V, "README.md": "Acceptance of %s: blind runs.\n" % V,
            "release/notes-%s.md" % V: "## Acceptance\n\nBlind runs.\n", "docs/archive/0.x/old.md": "TODO(historical): kept.\n"}


def assessment_name():
    return "netops-%s-vulnerability-assessments.json" % V


def blind_checks(row):
    return INSTALL_CHECKS if row in BLIND_INSTALL_ROWS else UPGRADE_CHECKS


def default_report(row):
    if row in BLIND_ROWS:
        report = {"version": V, "rehearsal": False, "checks": [{"check": c, "status": "PASS"} for c in blind_checks(row)]}
        if row == UPGRADE_ROW:
            report.update(from_version=FROM_VERSION, from_image=FROM_IMAGE)
    elif row in LOCAL_ENGINE_ROWS:
        report = engine_report(row)
    else:
        report = {"checks": [{"check": "x", "status": "PASS"}]}
    if row in BLIND_ROWS or row == "code-review":
        report["protocol_sha256"] = "3" * 64
    return report


def engine_report(row, passed=None, shards=True):
    """The report of release/engine_regression.py for a local engine row; the Admin row as merge_admin_reports.py
    writes it, with admin_shards (shards=False: the direct run of the whole role, engine_regression.py --role admin).
    build() gives the report and its shard entries the candidate commit and image index unless they name others."""
    arch, role = row.split("-")[1:]
    passed = (6165 if role == "admin" else 1618) if passed is None else passed
    report = {"architecture": arch, "role": role, "counts": {"passed": passed}, "conditional_skips": [],
              "checks": [{"check": role + "-functional-regression", "status": "PASS",
                          "detail": '{"passed": %d}; installed source and runtime data bytes verified; '
                                    'skipped or deselected tests block acceptance' % passed}]}
    if role == "admin" and shards:
        report["admin_shards"] = admin_shards(passed, arch)
    return report


def admin_shards(total, arch="amd64"):
    """admin_shards of the merged Admin report: shards 1 to 6 with their own modules, adding up to total."""
    return [{"shard": n, "architecture": arch, "module_count": 10 + n, "modules_sha256": sha(b"admin-shard-%d" % n),
             "counts": {"passed": total // 6 + (1 if n <= total % 6 else 0)}, "status": "PASS"} for n in range(1, 7)]


def release_module(name):
    """A module of release/ (engine_regression, merge_admin_reports), imported from this checkout."""
    release = str(Path(HERE).resolve().parents[1])
    if release not in sys.path:
        sys.path.insert(0, release)
    return importlib.import_module(name)


def direct_admin_run():
    """The report of engine_regression.py --role admin; build() adds the candidate commit and image index."""
    engine = release_module("engine_regression")
    report = engine.engine_report(argparse.Namespace(candidate_commit=None, candidate_image=None), "admin",
                                  {"passed": 6165}, [], True, "amd64")
    del report["candidate_commit"], report["candidate_image"]
    return report


def merged_admin_report(commit, index):
    """acceptance-engine-amd64-admin.json as merge_admin_reports.py writes it from six shard reports of the candidate."""
    engine = release_module("engine_regression")
    merge = release_module("merge_admin_reports")
    args = argparse.Namespace(candidate_commit=commit, candidate_image=index)
    with tempfile.TemporaryDirectory() as directory:
        for number, modules in enumerate(engine.admin_partitions(Path(HERE).resolve().parents[2] / "components/netops-admin"), 1):
            report = engine.engine_report(args, "admin", {"passed": 1000 + number}, [], True, "amd64")
            report.update(shard=number, modules=modules)
            Path(directory, "admin-%d.json" % number).write_text(json.dumps(report), encoding="utf-8")
        return merge.merge(directory, commit, index, "amd64")


FINDING = {"id": "CVE-1", "package": "libx", "version": "1.0", "type": "apk"}
SUMS = "netops-%s-SHA256SUMS" % V
BUNDLE = SUMS + ".sigstore.json"


class Missing:
    def __repr__(self):
        return "MISSING"


MISSING = Missing()


def sha(data):
    return hashlib.sha256(data).hexdigest()


class Registry:
    def __init__(self):
        self.index = b""
        self.manifest_status = 200
        self.snapdir = None
        self.seen = []
        registry = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_GET(self):
                if self.path.startswith("/token"):
                    registry.observe()
                    body, status = json.dumps({"token": "anon"}).encode(), 200
                elif self.path.startswith("/v2/") and self.headers.get("Authorization") == "Bearer anon":
                    body, status = registry.index, registry.manifest_status
                else:
                    body, status = b"", 401
                self.send_response(status)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.port = self.server.server_address[1]
        threading.Thread(target=self.server.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True).start()

    def observe(self):
        if self.snapdir is None:
            return
        for name in sorted(os.listdir(self.snapdir)):
            path = os.path.join(self.snapdir, name)
            if name.startswith("netops-sign-"):
                files = sorted(os.listdir(path))
                sums = sha(__import__('pathlib').Path(os.path.join(path, SUMS)).read_bytes()) if SUMS in files else None
                self.seen.append((name, os.lstat(path).st_mode & 0o7777, files, sums))

    def close(self):
        self.server.shutdown()
        self.server.server_close()


class SignTool(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        root = Path(cls.enterClassContext(tempfile.TemporaryDirectory(prefix="sign-suite-")))
        cls.data = root / "data"
        cls.tools = root / "tools"
        cls.data.mkdir()
        cls.tools.mkdir()
        cls.container = None

    @classmethod
    def signing_container(cls):
        if cls.container is None:
            # Only per-suite fixtures are shared. The script and mock cosign
            # are on a separate read-only mount, with no writable alias.
            cls.container = subprocess.check_output(
                ["docker", "run", "--rm", "-d", "--network", "host",
                 "--user", "%d:%d" % (os.getuid(), os.getgid()), "-e", "HOME=/tmp",
                 "-v", f"{cls.data}:{cls.data}:Z", "-v", f"{cls.tools}:{cls.tools}:ro,Z",
                 "--entrypoint", "/bin/sleep", PWSH, "infinity"],
                text=True, timeout=240).strip()
            cls.addClassCleanup(subprocess.run, ["docker", "rm", "-f", cls.container],
                                check=True, capture_output=True, timeout=30)
        return cls.container

    def setUp(self):
        self.dir = self.enterContext(tempfile.TemporaryDirectory(prefix="sign-", dir=self.data))
        os.chmod(self.dir, 0o755)
        self.registry = Registry()
        self.addCleanup(self.registry.close)
        self.digests = {"amd64": A, "arm64": B}
        self.set_index([(A, "amd64"), (B, "arm64")])
        self.findings = {a: [dict(FINDING, severity="Medium", state="not-fixed")] for a in ARCHES}
        self.assessments = [dict(FINDING, exploitable=False, reasoning="unreachable", evidence="not imported")]
        self.reports = {row: default_report(row) for row in rows_for(V) + list(OPTIONAL_ROWS)}
        self.gate_status = "needs-assessment"
        self.db_built = "2026-10-15T00:00:00Z"
        self.db_age = 1.0
        self.db_descriptor = {"status": {"built": self.db_built}}
        self.matches_override = None
        self.extra_lines = []
        self.skip_from_sums = set()
        self.image = IMAGE
        self.commit = COMMIT
        self.patches = {}
        self.cosign_sign_rc = 0
        self.cosign_verify_rc = 0
        self.cosign_tamper = False
        self.cosign_race_bundle = False
        self.source = None
        self.signing_date = None

    def patch(self, kind, content, arch=None):
        if kind in self.patches:
            self.patches[kind](content, arch)
        return content

    def set_index(self, entries):
        self.registry.index = json.dumps({"schemaVersion": 2, "mediaType": "application/vnd.oci.image.index.v1+json",
                                          "manifests": [{"digest": d, "platform": {"os": "linux", "architecture": a}} for d, a in entries]}).encode()
        self.index_digest = "sha256:" + sha(self.registry.index)

    def write(self, name, content):
        path = os.path.join(self.dir, name)
        with open(path, "w") as stream:
            stream.write(content if isinstance(content, str) else json.dumps(content, indent=1))
        os.chmod(path, 0o644)
        return sha(__import__('pathlib').Path(path).read_bytes())

    def build(self):
        for name in os.listdir(self.dir):
            os.remove(os.path.join(self.dir, name))
        self.write("compose.yaml", "services: {}\n")
        self.write("env.example", "NETOPS_IMAGE=%s@%s\nNETOPS_PORT=8443\n" % (self.image, self.index_digest))
        platforms = {}
        for arch in ARCHES:
            matches = [{"vulnerability": {"id": f["id"], "severity": f["severity"], "fix": {"state": f["state"], "versions": f.get("fix_versions", [])}},
                        "artifact": {"name": f["package"], "version": f["version"], "type": f["type"]}} for f in self.findings[arch]]
            ref = "%s@%s" % (self.image, self.digests[arch])
            scan = self.patch("scan", {"descriptor": {"db": self.db_descriptor},
                                       "source": {"type": "image", "target": {"userInput": ref, "repoDigests": [ref],
                                                                            "os": "linux", "architecture": arch}},
                                       "matches": matches if self.matches_override is None else self.matches_override}, arch)
            files = {}
            for kind, name, content in (("sbom", "netops-%s-linux-%s.cdx.json" % (V, arch), {"bomFormat": "CycloneDX"}),
                                        ("scan", "netops-%s-linux-%s-grype.json" % (V, arch), scan),
                                        ("gate", "netops-%s-linux-%s-gate.json" % (V, arch), self.patch("gate", {"status": self.gate_status, "database_built": self.db_built, "database_age_hours": self.db_age}, arch))):
                files[kind] = {"file": name, "sha256": self.write(name, content)}
            platforms[arch] = {"digest": self.digests[arch], "files": files}
        self.write(assessment_name(), self.assessments)
        manifest = {"schema": "netops-release-candidate/1", "product": "netops", "version": V,
                    "source": {"repository": "radek-cerny-soukr/netops", "commit": self.commit},
                    "image": {"name": self.image, "index_digest": self.index_digest, "platforms": platforms},
                    "release_files": {n: sha(__import__('pathlib').Path(os.path.join(self.dir, n)).read_bytes()) for n in ("compose.yaml", "env.example")}}
        self.write("netops-%s-manifest.json" % V, self.patch("manifest", manifest))
        entries = []
        for row, report in self.reports.items():
            body = {"candidate_commit": self.commit, "candidate_image": self.index_digest}
            body.update(report)
            body = {key: value for key, value in body.items() if value is not MISSING}
            if isinstance(body.get("admin_shards"), list):
                body["admin_shards"] = [
                    {key: value for key, value in dict({"candidate_commit": self.commit, "candidate_image": self.index_digest},
                                                       **entry).items() if value is not MISSING}
                    if isinstance(entry, dict) else entry for entry in body["admin_shards"]]
            name = "acceptance-%s.json" % row
            entries.append({"row": row, "file": name, "sha256": self.write(name, body)})
        self.write("netops-%s-acceptance-manifest.json" % V, self.patch("acceptance", {"schema": "netops-acceptance-manifest/1", "candidate_commit": self.commit,
                                                                                    "candidate_image": self.index_digest, "reports": entries}))
        lines = ["%s  %s" % (sha(__import__('pathlib').Path(os.path.join(self.dir, n)).read_bytes()), n) for n in sorted(os.listdir(self.dir)) if n not in self.skip_from_sums]
        self.write("netops-%s-SHA256SUMS" % V, "\n".join(lines + self.extra_lines) + "\n")

    def run_tool(self, check_only=True, stdin="", extra=(), build=True, culture=None):
        if build:
            self.build()
        with (tempfile.TemporaryDirectory(dir=self.data) as data,
              tempfile.TemporaryDirectory(dir=self.tools) as tools):
            return self.invoke_tool(Path(data), Path(tools), check_only, stdin, extra, culture)

    def invoke_tool(self, data, tools, check_only, stdin, extra, culture):
        cosign = tools / "cosign"
        cosign_log = data / "cosign.log"
        cosign_sha = data / "cosign.sha"
        script = ["#!/bin/sh", f'echo "cosign $*" >> {shlex.quote(str(cosign_log))}']
        if self.cosign_tamper:
            script.append("[ \"$1\" = sign-blob ] && printf 'tampered\\n' > " + shlex.quote(os.path.join(self.dir, SUMS)))
        if self.cosign_race_bundle:
            script.append("[ \"$1\" = sign-blob ] && printf 'foreign\\n' > " + shlex.quote(os.path.join(self.dir, BUNDLE)))
        script += ["for a in \"$@\"; do last=\"$a\"; done",
                   "echo \"$1 $(sha256sum < \"$last\" | cut -d' ' -f1) $last\" >> " + shlex.quote(str(cosign_sha)),
                   "for a in \"$@\"; do case \"$prev\" in --bundle) echo bundle > \"$a\";; esac; prev=\"$a\"; done",
                   "case \"$1\" in sign-blob) exit %d;; verify-blob) exit %d;; esac" % (self.cosign_sign_rc, self.cosign_verify_rc),
                   "exit 0"]
        with open(cosign, "w") as stream:
            stream.write("\n".join(script) + "\n")
        os.chmod(cosign, 0o755)
        snapdir = data / "snapshots"
        snapdir.mkdir()
        self.snapdir = str(snapdir)
        self.registry.snapdir = self.snapdir
        self.registry.seen = []
        toolcopy = tools / "tool.ps1"
        if self.signing_date is None:
            shutil.copyfile(TOOL, toolcopy)
        else:
            source = Path(TOOL).read_text()
            # One date source for fixtures and PowerShell, even across UTC midnight.
            # Keep the production CLI free of a caller-controlled freshness override.
            clock = "[datetime]::UtcNow.Date"
            self.assertEqual(source.count(clock), 1)
            source = source.replace(clock, "[datetime]::new(%d, %d, %d)" % (
                self.signing_date.year, self.signing_date.month, self.signing_date.day))
            toolcopy.write_text(source)
        os.chmod(toolcopy, 0o644)
        sourcedir = tools / "source"
        for name, content in (release_docs() if self.source is None else self.source).items():
            path = os.path.join(sourcedir, name)
            os.makedirs(os.path.dirname(path), exist_ok=True)
            with open(path, "w", encoding="utf-8") as stream:
                stream.write(content)
        args = ["-CandidateDir", self.dir, "-SourceDir", str(sourcedir), "-Cosign", str(cosign),
                "-Registry", "http://127.0.0.1:%d" % self.registry.port, *extra]
        if check_only:
            args.append("-CheckOnly")
        command = ["pwsh", "-NoProfile", "-File", str(toolcopy), *args]
        if culture is not None:
            paths = {"-CandidateDir", "-SourceDir", "-Cosign"}
            quoted = ["'" + arg.replace("'", "''") + "'" if prior in paths else arg
                      for prior, arg in zip(("", *args), args)]
            tool_path = str(toolcopy).replace("'", "''")
            command = ["pwsh", "-NoProfile", "-Command",
                       "[Threading.Thread]::CurrentThread.CurrentCulture = [Globalization.CultureInfo]::GetCultureInfo('%s'); "
                       "$probe = [DateTimeOffset]::MinValue; "
                       "'CULTURE ' + [Threading.Thread]::CurrentThread.CurrentCulture.Name; "
                       "'AMBIENT_TRYPARSE ' + [DateTimeOffset]::TryParse('10/15/2026 00:00:00', [ref]$probe); "
                       "& '%s' %s; exit $LASTEXITCODE" % (culture, tool_path, " ".join(quoted))]
        # A new pwsh per invocation keeps culture, input and exit status
        # independent while Docker reuses the container and its mounts.
        try:
            proc = subprocess.run(["docker", "exec", "-i", "-e", f"TMPDIR={snapdir}",
                                   self.signing_container(), *command],
                                  input=stdin, capture_output=True, text=True, timeout=240)
        finally:
            self.registry.snapdir = None
        self.cosign_log = cosign_log.read_text().splitlines() if cosign_log.exists() else []
        self.cosign_sha = [line.split(" ", 2) for line in cosign_sha.read_text().splitlines()] if cosign_sha.exists() else []
        self.assertEqual(list(snapdir.iterdir()), [], "the private snapshot must be removed after every run")
        return proc.returncode, proc.stdout + proc.stderr

    def run_function(self, body, user=None):
        snapdir = tempfile.mkdtemp(prefix="signfn-")
        script = ("$ErrorActionPreference = 'Stop'\n"
                  "$ast = [System.Management.Automation.Language.Parser]::ParseFile('/tool.ps1', [ref]$null, [ref]$null)\n"
                  "foreach ($f in $ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] }, $true)) { . ([scriptblock]::Create($f.Extent.Text)) }\n"
                  + body)
        # Same owned, exact-byte tool copy as run_tool(): never relabel the real TOOL file.
        tooldir = tempfile.mkdtemp(prefix="signtoolfn-")
        toolcopy = os.path.join(tooldir, "tool.ps1")
        shutil.copyfile(TOOL, toolcopy)
        os.chmod(toolcopy, 0o644)
        try:
            proc = subprocess.run(["docker", "run", "--rm", "--network", "none", "--user", user or "%d:%d" % (os.getuid(), os.getgid()), "-e", "HOME=/tmp",
                                   "-v", snapdir + ":/snap:Z", "-v", toolcopy + ":/tool.ps1:ro,Z",
                                   PWSH, "pwsh", "-NoProfile", "-Command", script], capture_output=True, text=True, timeout=240)
        finally:
            shutil.rmtree(tooldir)
        return proc.returncode, proc.stdout + proc.stderr, snapdir

    def assert_refused(self, text, extra=()):
        rc, out = self.run_tool(extra=extra)
        self.assertEqual(rc, 1, out)
        self.assertIn(text, out)
        return out

    def test_open_release_documentation_refuses_signing(self):
        cases = (("README.md", "- **Acceptance:** TODO(acceptance-%s): describe it.\n" % V, "README.md:1: open placeholder TODO(acceptance-%s)" % V),
                 ("CHANGELOG.md", "# NetOps changelog\n\n## %s - TODO(release-date)\n" % V, "CHANGELOG.md:3: open placeholder TODO(release-date)"),
                 ("CHANGELOG.md", "# NetOps changelog\n\n## %s - TODO(release-date)\n" % V, "CHANGELOG.md has no dated section ## %s" % V),
                 ("release/notes-%s.md" % V, None, "release/notes-%s.md is missing" % V),
                 ("components/x/docs/tools.md", "Text.\nTODO(\n", "components/x/docs/tools.md:2: open placeholder TODO("))
        clean = release_docs()
        for name, content, expected in cases:
            with self.subTest(name=name, expected=expected):
                self.source = dict(clean)
                if content is None:
                    del self.source[name]
                else:
                    self.source[name] = content
                rc, out = self.run_tool(check_only=False, stdin="SIGN\n")
                self.assertEqual(rc, 1, out)
                self.assertRegex(out, r"release documentation\s+FAIL")
                self.assertIn(expected, out)
                self.assertIn("Signing refused: every row must be PASS.", out)
                self.assertEqual(self.cosign_log, [])

    def test_complete_candidate_passes(self):
        self.reports = {r: v for r, v in self.reports.items()}
        rc, out = self.run_tool()
        self.assertEqual(rc, 0, out)
        self.assertIn("OVERALL: PASS", out)

    def test_acceptance_rows_are_the_1_0_2_rows(self):
        rc, out = self.run_tool()
        self.assertEqual(rc, 0, out)
        self.assertEqual(sorted(set(re.findall(r"(?m)^acceptance (\S+)", out))), sorted(ROWS + list(OPTIONAL_ROWS)))
        self.assertEqual(len(ROWS), 20 if local_engine(V) else 24)
        for old in OLD_ROWS:
            self.assertNotRegex(out, r"(?m)^acceptance %s\s" % re.escape(old))

    def test_missing_rows_are_not_run(self):
        self.reports = {r: v for r, v in self.reports.items() if not r.startswith("blind-install-fedora")}
        out = self.assert_refused("OVERALL: NOT RUN")
        self.assertRegex(out, r"(?m)^acceptance blind-install-fedora-amd64\s+NOT RUN\s+no report")

    def use_version(self, version):
        """Run the rest of the test with a candidate of this version and the complete reports of its set."""
        global V
        saved = V

        def restore():
            global V
            V = saved
        self.addCleanup(restore)
        V = version
        self.reports = {row: default_report(row) for row in rows_for(V) + list(OPTIONAL_ROWS)}

    def test_engine_rows_are_required(self):
        self.use_version("1.0.18")
        for row in LOCAL_ENGINE_ROWS:
            with self.subTest(row=row):
                reports = self.reports
                self.reports = {r: v for r, v in reports.items() if r != row}
                rc, out = self.run_tool()
                self.reports = reports
                self.assertEqual(rc, 1, out)
                self.assertRegex(out, r"(?m)^acceptance %s\s+NOT RUN\s+no report" % re.escape(row))
                self.assertIn("OVERALL: NOT RUN", out)

    def test_new_set_signs_the_local_amd64_engine_rows_only(self):
        self.use_version("1.0.18")
        rc, out = self.run_tool()
        self.assertEqual(rc, 0, out)
        for row in LOCAL_ENGINE_ROWS:
            self.assertRegex(out, r"(?m)^acceptance %s\s+PASS\s+1 checks" % re.escape(row))
        for row in ACTIONS_ENGINE_ROWS:
            self.assertNotRegex(out, r"(?m)^acceptance %s\s" % re.escape(row))
        # GitHub Actions engine reports neither replace the local rows nor may join the 1.0.18 set.
        self.reports = {r: v for r, v in self.reports.items() if r not in LOCAL_ENGINE_ROWS}
        for row in ACTIONS_ENGINE_ROWS:
            self.reports[row] = {"checks": [{"check": "x", "status": "PASS"}]}
        out = self.assert_refused("OVERALL: FAIL")
        for row in LOCAL_ENGINE_ROWS:
            self.assertRegex(out, r"(?m)^acceptance %s\s+NOT RUN\s+no report" % re.escape(row))
        for row in ACTIONS_ENGINE_ROWS:
            self.assertRegex(out, r"(?m)^acceptance %s\s+FAIL\s+engine row of another release scheme than netops %s"
                             % (re.escape(row), re.escape(V)))

    def test_local_engine_report_of_another_candidate_refuses(self):
        cases = (("candidate_image", "sha256:" + "9" * 64, "report is not for this image index"),
                 ("candidate_image", MISSING, "report is not for this image index"),
                 ("candidate_image", None, "report is not for this image index"),
                 ("candidate_commit", "b" * 40, "report is not for this commit"),
                 ("candidate_commit", MISSING, "report is not for this commit"))
        self.use_version("1.0.18")
        for row in LOCAL_ENGINE_ROWS:
            for field, value, text in cases:
                with self.subTest(row=row, field=field, value=value):
                    self.reports[row] = dict(engine_report(row), **{field: value})
                    rc, out = self.run_tool()
                    self.reports[row] = engine_report(row)
                    self.assertEqual(rc, 1, out)
                    self.assertRegex(out, r"(?m)^acceptance %s\s+FAIL\s+%s" % (re.escape(row), re.escape(text)))
                    self.assertIn("OVERALL: FAIL", out)

    def test_local_engine_report_must_pass_the_whole_role_on_amd64(self):
        self.use_version("1.0.18")
        row = "engine-amd64-admin"

        def changed(**changes):
            return dict(engine_report(row), **changes)

        def check(name="admin-functional-regression", status="PASS"):
            return {"check": name, "status": status}
        cases = ((changed(architecture="arm64"), "engine report did not run on amd64"),
                 (changed(architecture=MISSING), "engine report did not run on amd64"),
                 (changed(role="helper"), "engine report is not the report of role admin"),
                 (changed(shard=1), "engine report of a single shard, not of the whole role"),
                 (changed(modules=["tests/test_x.py"]), "engine report of a single shard, not of the whole role"),
                 (changed(checks=[check("core-functional-regression")]), "engine report must have exactly the check admin-functional-regression"),
                 (changed(checks=[check(), check("extra")]), "engine report must have exactly the check admin-functional-regression"),
                 (changed(counts=MISSING), "engine report has no test counts"),
                 (changed(counts={"passed": 0}), "engine report has no passed test"),
                 (changed(counts={"passed": "6165"}), "engine report has no passed test"),
                 (changed(counts={"passed": 6165, "skipped": 1}), "engine report counts skipped tests"),
                 (changed(counts={"passed": 6165, "deselected": 2}), "engine report counts deselected tests"),
                 (changed(counts={"passed": 6165, "error": "0"}), "engine report counts error tests"),
                 (changed(conditional_skips=[{"nodeid": "tests/test_x.py::t", "reason": "r"}]), "engine report has conditional skips"),
                 (changed(conditional_skips=MISSING), "engine report has conditional skips"),
                 (changed(checks=[check(status="FAIL")], counts={"passed": 6164, "failed": 1}), "1 of 1 checks failed: admin-functional-regression"))
        for report, text in cases:
            with self.subTest(text=text, report=report):
                self.reports[row] = report
                rc, out = self.run_tool()
                self.reports[row] = engine_report(row)
                self.assertEqual(rc, 1, out)
                self.assertRegex(out, r"(?m)^acceptance %s\s+FAIL\s+%s" % (re.escape(row), re.escape(text)))
                self.assertIn("OVERALL: FAIL", out)
        self.reports[row] = changed(counts={"passed": 6165, "failed": 0, "error": 0, "skipped": 0, "deselected": 0})
        rc, out = self.run_tool()
        self.assertEqual(rc, 0, out)
        self.assertRegex(out, r"(?m)^acceptance %s\s+PASS" % re.escape(row))

    def test_admin_row_is_not_the_direct_run_of_the_whole_role(self):
        # engine_regression.py --role admin passes the whole role at once: without admin_shards it is not the merge
        # of the six shards that the row engine-amd64-admin signs.
        self.use_version("1.0.18")
        row = "engine-amd64-admin"
        self.reports[row] = direct_admin_run()
        rc, out = self.run_tool()
        self.assertEqual(rc, 1, out)
        self.assertRegex(out, r"(?m)^acceptance %s\s+FAIL\s+engine report has no admin_shards, not the merge of the six "
                              r"Admin shards" % re.escape(row))
        self.assertIn("OVERALL: FAIL", out)

    def test_admin_row_requires_the_coverage_of_the_six_shards(self):
        self.use_version("1.0.18")
        row = "engine-amd64-admin"
        shards = admin_shards(6165)

        def entry(number, **changes):
            return dict(engine_report(row), admin_shards=[dict(item, **changes) if item["shard"] == number else item
                                                          for item in shards])
        order = "engine report admin_shards does not list the shards 1 to 6 once each in order"
        cases = ((dict(engine_report(row), admin_shards=[]), "engine report has no admin_shards, not the merge of the six Admin shards"),
                 (dict(engine_report(row), admin_shards={"1": shards[0]}), "engine report has no admin_shards, not the merge of the six Admin shards"),
                 (dict(engine_report(row), admin_shards=shards[:5]), "engine report admin_shards does not list the 6 Admin shards"),
                 (dict(engine_report(row), admin_shards=shards + [dict(shards[0], shard=7)]), "engine report admin_shards does not list the 6 Admin shards"),
                 (dict(engine_report(row), admin_shards=shards[:5] + ["admin-6"]), "engine report admin_shards entry 6 is not an object"),
                 (entry(1, shard=True), order),
                 (entry(6, shard=7), order),
                 (entry(2, shard="2"), order),
                 (entry(2, shard=1), order),
                 (dict(engine_report(row), admin_shards=list(reversed(shards))), order),
                 (entry(3, candidate_commit="b" * 40), "engine report Admin shard 3 is of another candidate commit, image index or architecture"),
                 (entry(4, candidate_image="sha256:" + "9" * 64), "engine report Admin shard 4 is of another candidate commit, image index or architecture"),
                 (entry(4, candidate_image=MISSING), "engine report admin_shards entry 4 does not have exactly the fields"),
                 (entry(5, architecture="arm64"), "engine report Admin shard 5 is of another candidate commit, image index or architecture"),
                 (entry(1, modules=["tests/test_x.py"]), "engine report admin_shards entry 1 does not have exactly the fields"),
                 (entry(2, modules_sha256=shards[0]["modules_sha256"]), "engine report Admin shard 2 has no test modules of its own"),
                 (entry(2, module_count=0), "engine report Admin shard 2 has no test modules of its own"),
                 (entry(2, module_count=True), "engine report Admin shard 2 has no test modules of its own"),
                 (entry(3, status="FAIL"), "engine report Admin shard 3 did not pass every selected test"),
                 (entry(3, counts={"passed": 1027, "failed": 1}), "engine report Admin shard 3 did not pass every selected test"),
                 (entry(3, counts={"passed": 0}), "engine report Admin shard 3 did not pass every selected test"),
                 (entry(3, counts={"passed": 1028, "skipped": True}), "engine report Admin shard 3 did not pass every selected test"),
                 (entry(3, counts={"passed": 1}), "engine report passed tests differ from the sum of the Admin shards"))
        for report, text in cases:
            with self.subTest(text=text, report=report):
                self.reports[row] = report
                rc, out = self.run_tool()
                self.reports[row] = engine_report(row)
                self.assertEqual(rc, 1, out)
                self.assertRegex(out, r"(?m)^acceptance %s\s+FAIL\s+%s" % (re.escape(row), re.escape(text)))
                self.assertIn("OVERALL: FAIL", out)
        core = "engine-amd64-core"
        self.reports[core] = dict(engine_report(core), admin_shards=admin_shards(1618))
        out = self.assert_refused("OVERALL: FAIL")
        self.assertRegex(out, r"(?m)^acceptance %s\s+FAIL\s+engine report of role core has admin_shards" % re.escape(core))

    def test_admin_row_signs_the_report_of_merge_admin_reports(self):
        # The report that release/merge_admin_reports.py writes from six shard reports of this candidate.
        self.use_version("1.0.18")
        row = "engine-amd64-admin"
        merged = merged_admin_report(self.commit, self.index_digest)
        self.assertEqual([entry["shard"] for entry in merged["admin_shards"]], [1, 2, 3, 4, 5, 6])
        self.reports[row] = merged
        rc, out = self.run_tool()
        self.assertEqual(rc, 0, out)
        self.assertRegex(out, r"(?m)^acceptance %s\s+PASS\s+1 checks" % re.escape(row))

    def test_historical_sets_keep_the_actions_engine_rows(self):
        global V
        saved = V
        try:
            for version in ("1.0.13", "1.0.16", "1.0.17"):
                with self.subTest(version=version):
                    V = version
                    self.reports = {row: default_report(row) for row in rows_for(V) + list(OPTIONAL_ROWS)}
                    rc, out = self.run_tool()
                    self.assertEqual(rc, 0, out)
                    self.assertIn("OVERALL: PASS", out)
                    for row in ACTIONS_ENGINE_ROWS:
                        self.assertRegex(out, r"(?m)^acceptance %s\s+PASS" % re.escape(row))
                    for row in LOCAL_ENGINE_ROWS:
                        self.assertNotRegex(out, r"(?m)^acceptance %s\s" % re.escape(row))
                    # The local rows of 1.0.18 do not replace the Actions rows of an earlier release.
                    self.reports = {r: v for r, v in self.reports.items() if r not in ACTIONS_ENGINE_ROWS}
                    self.reports.update((row, engine_report(row)) for row in LOCAL_ENGINE_ROWS)
                    out = self.assert_refused("OVERALL: FAIL")
                    for row in ACTIONS_ENGINE_ROWS:
                        self.assertRegex(out, r"(?m)^acceptance %s\s+NOT RUN\s+no report" % re.escape(row))
                    for row in LOCAL_ENGINE_ROWS:
                        self.assertRegex(out, r"(?m)^acceptance %s\s+FAIL\s+engine row of another release scheme" % re.escape(row))
        finally:
            V = saved

    def test_device_row_is_required(self):
        del self.reports["actions-amd64-device"]
        rc, out = self.run_tool()
        self.assertEqual(rc, 1, out)
        self.assertIn("actions-amd64-device", out)
        self.assertIn("OVERALL: NOT RUN", out)

    def test_each_blind_row_and_code_review_is_required(self):
        for row in BLIND_ROWS + ("code-review",):
            with self.subTest(row=row):
                reports = self.reports
                self.reports = {r: v for r, v in reports.items() if r != row}
                rc, out = self.run_tool()
                self.reports = reports
                self.assertEqual(rc, 1, out)
                self.assertRegex(out, r"(?m)^acceptance %s\s+NOT RUN\s+no report" % re.escape(row))
                self.assertIn("OVERALL: NOT RUN", out)

    def test_1_0_1_layer_reports_do_not_replace_blind_rows(self):
        self.reports = {r: v for r, v in self.reports.items() if r not in BLIND_ROWS}
        for row in OLD_ROWS:
            self.reports[row] = {"checks": [{"check": "x", "status": "PASS"}], "protocol_sha256": "3" * 64}
        out = self.assert_refused("OVERALL: NOT RUN")
        for row in BLIND_ROWS:
            self.assertRegex(out, r"(?m)^acceptance %s\s+NOT RUN\s+no report" % re.escape(row))

    def test_codex_row_is_optional_and_states_why(self):
        del self.reports["codex-cli-e2e"]
        rc, out = self.run_tool()
        self.assertEqual(rc, 0, out)
        self.assertIn("OVERALL: PASS", out)
        self.assertRegex(out, r"(?m)^acceptance codex-cli-e2e\s+NOT RUN\s+optional, does not block: no report")
        self.reports["codex-cli-e2e"] = {"checks": [{"check": "helper_status", "status": "NOT RUN", "detail": "no Codex tokens available"}]}
        rc, out = self.run_tool()
        self.assertEqual(rc, 0, out)
        self.assertIn("OVERALL: PASS", out)
        self.assertRegex(out, r"(?m)^acceptance codex-cli-e2e\s+NOT RUN\s+optional, does not block: 1 of 1 checks not run: no Codex tokens available")

    def test_failed_codex_row_still_refuses(self):
        self.reports["codex-cli-e2e"] = {"checks": [{"check": "helper_status", "status": "FAIL"}]}
        out = self.assert_refused("OVERALL: FAIL")
        self.assertRegex(out, r"(?m)^acceptance codex-cli-e2e\s+FAIL")

    def test_blind_rows_need_exactly_their_checks_passed(self):
        def checks(row, drop=(), fail=(), notrun=(), extra=()):
            return dict(default_report(row), checks=[{"check": c, "status": "FAIL" if c in fail else "NOT RUN" if c in notrun else "PASS"}
                                                     for c in blind_checks(row) if c not in drop]
                        + [{"check": c, "status": "PASS"} for c in extra])
        for row in BLIND_ROWS:
            first, last = blind_checks(row)[0], blind_checks(row)[-1]
            cases = ((checks(row, fail=(last,)), "FAIL", "checks failed: " + last),
                     (checks(row, notrun=(first,)), "NOT RUN", "checks not run"),
                     (checks(row, drop=(last,)), "FAIL", "required check missing or repeated: " + last),
                     (checks(row, extra=(first,)), "FAIL", "required check missing or repeated: " + first),
                     (checks(row, extra=("extra-check",)), "FAIL", "blind report must have exactly %d checks" % len(blind_checks(row))),
                     (dict(default_report(row), checks=[dict(c, check=c["check"].upper()) for c in checks(row)["checks"]]), "FAIL", "required check missing or repeated: " + first))
            for report, status, text in cases:
                with self.subTest(row=row, text=text):
                    self.reports[row] = report
                    rc, out = self.run_tool()
                    self.reports[row] = default_report(row)
                    self.assertEqual(rc, 1, out)
                    self.assertNotIn("OVERALL: PASS", out)
                    self.assertRegex(out, r"(?m)^acceptance %s\s+%s" % (re.escape(row), status))
                    self.assertIn(text, out)

    def test_blind_rows_and_code_review_need_a_protocol_sha256(self):
        for row in BLIND_ROWS + ("code-review",):
            for value in (None, "", "3" * 63, "A" * 64, 7, "3" * 64 + "\n"):
                with self.subTest(row=row, value=value):
                    report = default_report(row)
                    if value is None:
                        del report["protocol_sha256"]
                    else:
                        report["protocol_sha256"] = value
                    self.reports[row] = report
                    rc, out = self.run_tool()
                    self.reports[row] = default_report(row)
                    self.assertEqual(rc, 1, out)
                    self.assertRegex(out, r"(?m)^acceptance %s\s+FAIL" % re.escape(row))
                    self.assertIn("no protocol SHA-256", out)

    def test_blind_report_must_not_be_a_rehearsal(self):
        for row in BLIND_ROWS:
            for value in (True, "false", 0, None, MISSING):
                with self.subTest(row=row, value=value):
                    report = default_report(row)
                    if value is MISSING:
                        del report["rehearsal"]
                    else:
                        report["rehearsal"] = value
                    self.reports[row] = report
                    rc, out = self.run_tool()
                    self.reports[row] = default_report(row)
                    self.assertEqual(rc, 1, out)
                    self.assertRegex(out, r"(?m)^acceptance %s\s+FAIL\s+rehearsal report: rehearsal must be JSON false" % re.escape(row))

    def test_blind_report_must_name_the_candidate_version(self):
        for row in BLIND_ROWS:
            for value in ("1.0.11", V + " ", "v" + V, 103, None, MISSING):
                with self.subTest(row=row, value=value):
                    report = default_report(row)
                    if value is MISSING:
                        del report["version"]
                    else:
                        report["version"] = value
                    self.reports[row] = report
                    rc, out = self.run_tool()
                    self.reports[row] = default_report(row)
                    self.assertEqual(rc, 1, out)
                    self.assertRegex(out, r"(?m)^acceptance %s\s+FAIL\s+report does not name version %s" % (re.escape(row), re.escape(V)))

    def test_blind_upgrade_must_start_from_the_previous_release_image(self):
        cases = [("from_version", v) for v in (V, "1.0.4", FROM_VERSION + " ", "v" + FROM_VERSION, 102, None, MISSING)]
        cases += [("from_image", v) for v in (IMAGE + "@" + A, IMAGE + ":" + FROM_VERSION, IMAGE + "@sha256:" + "0" * 64, FROM_IMAGE.split("@")[1],
                                              FROM_IMAGE.upper(), FROM_IMAGE + " ", None, MISSING)]
        for field, value in cases:
            with self.subTest(field=field, value=value):
                report = default_report(UPGRADE_ROW)
                if value is MISSING:
                    del report[field]
                else:
                    report[field] = value
                self.reports[UPGRADE_ROW] = report
                rc, out = self.run_tool()
                self.reports[UPGRADE_ROW] = default_report(UPGRADE_ROW)
                self.assertEqual(rc, 1, out)
                self.assertRegex(out, r"(?m)^acceptance %s\s+FAIL\s+upgrade report does not start from NetOps %s \(%s\)"
                                 % (re.escape(UPGRADE_ROW), re.escape(FROM_VERSION), re.escape(FROM_IMAGE)))

    def test_install_rows_do_not_need_an_upgrade_origin(self):
        for row in BLIND_INSTALL_ROWS:
            self.assertNotIn("from_version", default_report(row))
        rc, out = self.run_tool()
        self.assertEqual(rc, 0, out)
        self.assertRegex(out, r"(?m)^acceptance %s\s+PASS" % re.escape(UPGRADE_ROW))

    def test_blind_report_of_another_candidate_fails(self):
        for row in BLIND_ROWS:
            for field, value, text in (("candidate_commit", "b" * 40, "report is not for this commit"),
                                       ("candidate_image", "sha256:" + "9" * 64, "report is not for this image index")):
                with self.subTest(row=row, field=field):
                    self.reports[row] = dict(default_report(row), **{field: value})
                    rc, out = self.run_tool()
                    self.reports[row] = default_report(row)
                    self.assertEqual(rc, 1, out)
                    self.assertRegex(out, r"(?m)^acceptance %s\s+FAIL\s+%s" % (re.escape(row), re.escape(text)))

    def test_tool_signs_only_the_1_0_x_series_from_1_0_13(self):
        global V
        saved = V
        try:
            for version, expected in (("1.0.12", 1), ("1.0.4", 1), ("0.9.9", 1), ("0.2.12", 1), ("1.1.0", 1), ("2.0.0", 1),
                                      ("1.0.13", 0), ("1.0.14", 0), ("1.0.15", 0), ("1.0.16", 0), ("1.0.17", 0), ("1.0.18", 0), ("1.0.19", 0), ("1.0.20", 0), ("1.0.21", 0), (V, 0)):
                with self.subTest(version=version):
                    V = version
                    self.reports = {row: default_report(row) for row in rows_for(V) + list(OPTIONAL_ROWS)}
                    rc, out = self.run_tool()
                    self.assertEqual(rc, expected, out)
                    if expected:
                        self.assertRegex(out, r"(?m)^manifest\s+FAIL\s+this signing tool signs the netops 1\.0\.x series from 1\.0\.13 on, not %s" % re.escape(version))
                        self.assert_complete_failed_table(out, sums=False)
                    else:
                        self.assertIn("OVERALL: PASS", out)
        finally:
            V = saved

    TABLE_AREAS = ("candidate directory", "snapshot", "checksums", "manifest", "pinned image", "registry",
                   "vulnerabilities amd64", "vulnerabilities arm64", "acceptance", "release documentation")

    def assert_complete_failed_table(self, out, sums=True):
        # The table is printed with every area, one OVERALL FAIL and no PowerShell error outside the table.
        for area in self.TABLE_AREAS:
            # Acceptance has one row per report ("acceptance <row>") or one "acceptance" row when it cannot run.
            self.assertRegex(out, r"(?m)^%s%s\s+(PASS|FAIL|NOT RUN)\s" % (re.escape(area), r"( \S+)?" if area == "acceptance" else ""))
        self.assertEqual(len(re.findall(r"(?m)^OVERALL:", out)), 1, out)
        self.assertRegex(out, r"(?m)^OVERALL: FAIL   checksum list SHA-256 [0-9a-f]{64}$" if sums else r"(?m)^OVERALL: FAIL$")
        self.assertIn("Signing refused: every row must be PASS.", out)
        for error in ("check stopped", "cannot be found on this object", "PropertyNotFound", "Exception", "At /tool.ps1"):
            self.assertNotIn(error, out)

    def test_missing_arm64_platform_fails_in_the_table(self):
        def no_arm64(manifest, arch):
            del manifest["image"]["platforms"]["arm64"]

        def amd64_gate_ok(gate, arch):
            if arch == "amd64":
                gate["status"] = "ok"
        for label in ("arm64 only", "arm64, amd64 gate and documentation"):
            with self.subTest(case=label):
                self.patches = {"manifest": no_arm64}
                self.source = None
                if label != "arm64 only":
                    self.patches["gate"] = amd64_gate_ok
                    self.source = {n: c for n, c in release_docs().items() if n != "release/notes-%s.md" % V}
                rc, out = self.run_tool()
                self.assertEqual(rc, 1, out)
                self.assert_complete_failed_table(out)
                self.assertRegex(out, r"(?m)^checksums\s+PASS")
                self.assertRegex(out, r"(?m)^manifest\s+FAIL\s+platform arm64 missing or malformed")
                self.assertRegex(out, r"(?m)^vulnerabilities arm64\s+FAIL\s+platform arm64 missing or malformed")
                self.assertRegex(out, r"(?m)^pinned image\s+PASS")
                self.assertRegex(out, r"(?m)^registry\s+FAIL\s+index platforms differ from the candidate manifest: no image\.platforms\.arm64\.digest")
                for row in ROWS:
                    self.assertRegex(out, r"(?m)^acceptance %s\s+PASS" % re.escape(row))
                if label == "arm64 only":
                    self.assertRegex(out, r"(?m)^vulnerabilities amd64\s+PASS")
                    self.assertRegex(out, r"(?m)^release documentation\s+PASS")
                else:
                    self.assertRegex(out, r"(?m)^vulnerabilities amd64\s+FAIL\s+gate status ok")
                    self.assertRegex(out, r"(?m)^release documentation\s+FAIL\s+release/notes-%s\.md is missing" % re.escape(V))

    def test_missing_manifest_key_fails_its_checks_and_the_others_still_run(self):
        index = "index platforms differ from the candidate manifest"
        not_repo = "image  is not ghcr.io/radek-cerny-soukr/netops"
        identity = "the release manifest has no valid version, source.commit and image.index_digest"
        cases = (
            (("schema",), {"manifest": "unknown schema, product or version"}),
            (("product",), {"manifest": "unknown schema, product or version"}),
            (("source",), {"manifest": "repository or commit invalid", "acceptance": identity}),
            (("source", "commit"), {"manifest": "repository or commit invalid", "acceptance": identity}),
            (("image",), {"manifest": "index digest invalid", "pinned image": "the release manifest has no valid image.name",
                          "registry": not_repo, "vulnerabilities amd64": "platform amd64 missing or malformed",
                          "vulnerabilities arm64": "platform arm64 missing or malformed", "acceptance": identity}),
            (("image", "name"), {"pinned image": "the release manifest has no valid image.name", "registry": not_repo,
                                 "vulnerabilities amd64": "the release manifest has no valid image.name",
                                 "vulnerabilities arm64": "the release manifest has no valid image.name"}),
            (("image", "index_digest"), {"manifest": "index digest invalid", "pinned image": "the release manifest has no valid image.name",
                                         "registry": "index digest invalid", "acceptance": identity}),
            (("image", "platforms"), {"manifest": "platform amd64 missing or malformed; platform arm64 missing or malformed",
                                      "registry": index + ": no image.platforms.amd64.digest, image.platforms.arm64.digest",
                                      "vulnerabilities amd64": "platform amd64 missing or malformed",
                                      "vulnerabilities arm64": "platform arm64 missing or malformed"}),
            (("image", "platforms", "amd64"), {"manifest": "platform amd64 missing or malformed", "registry": index,
                                               "vulnerabilities amd64": "platform amd64 missing or malformed"}),
            (("image", "platforms", "arm64", "digest"), {"manifest": "platform arm64 missing or malformed", "registry": index,
                                                         "vulnerabilities arm64": "platform arm64 missing or malformed"}),
            (("image", "platforms", "arm64", "files"), {"manifest": "platform arm64 files.sbom file or sha256 missing or malformed",
                                                        "vulnerabilities arm64": "platform arm64 files.sbom file or sha256 missing or malformed"}),
            (("image", "platforms", "arm64", "files", "gate"), {"manifest": "platform arm64 files.gate file or sha256 missing or malformed",
                                                                "vulnerabilities arm64": "platform arm64 files.gate file or sha256 missing or malformed"}),
            (("image", "platforms", "arm64", "files", "scan", "file"), {"manifest": "platform arm64 files.scan file or sha256 missing or malformed",
                                                                        "vulnerabilities arm64": "platform arm64 files.scan file or sha256 missing or malformed"}),
            (("image", "platforms", "amd64", "files", "gate", "sha256"), {"manifest": "platform amd64 files.gate file or sha256 missing or malformed",
                                                                          "vulnerabilities amd64": "platform amd64 files.gate file or sha256 missing or malformed"}),
            (("release_files",), {"manifest": "release_files.compose.yaml differs from the checksum list"}),
            (("release_files", "env.example"), {"manifest": "release_files.env.example differs from the checksum list"}),
        )
        for path, failed in cases:
            with self.subTest(missing=".".join(path)):
                def remove(manifest, arch, path=path):
                    target = manifest
                    for key in path[:-1]:
                        target = target[key]
                    del target[path[-1]]
                self.patches = {"manifest": remove}
                rc, out = self.run_tool()
                self.assertEqual(rc, 1, out)
                self.assert_complete_failed_table(out)
                for area in ("candidate directory", "snapshot", "checksums", "manifest", "pinned image", "registry",
                             "vulnerabilities amd64", "vulnerabilities arm64", "release documentation"):
                    if area in failed:
                        self.assertRegex(out, r"(?m)^%s\s+FAIL\s+%s" % (re.escape(area), re.escape(failed[area])))
                    else:
                        self.assertRegex(out, r"(?m)^%s\s+PASS" % re.escape(area))
                if "acceptance" in failed:
                    self.assertRegex(out, r"(?m)^acceptance\s+FAIL\s+%s" % re.escape(failed["acceptance"]))
                else:
                    for row in ROWS:
                        self.assertRegex(out, r"(?m)^acceptance %s\s+PASS" % re.escape(row))

    def test_missing_manifest_version_prints_the_failed_table(self):
        self.patches = {"manifest": lambda manifest, arch: manifest.pop("version")}
        rc, out = self.run_tool()
        self.assertEqual(rc, 1, out)
        self.assert_complete_failed_table(out, sums=False)
        self.assertRegex(out, r"(?m)^manifest\s+FAIL\s+the release manifest has no valid version")
        self.assertRegex(out, r"(?m)^checksums\s+FAIL\s+not checked: the release manifest has no valid supported version")
        for area in ("pinned image", "registry", "vulnerabilities amd64", "vulnerabilities arm64", "acceptance"):
            self.assertRegex(out, r"(?m)^%s\s+FAIL\s+not checked: no verified checksum list" % re.escape(area))
        self.assertRegex(out, r"(?m)^release documentation\s+FAIL\s+not checked: the release manifest has no valid supported version")

    def test_descriptor_outside_the_checksum_list_fails_before_reading(self):
        gate = "netops-%s-linux-arm64-gate.json" % V
        for label, change, text in (
                ("unlisted path", {"file": "../outside/gate.json"}, "../outside/gate.json differs from the checksum list"),
                ("unlisted name", {"file": "netops-%s-linux-arm64-other.json" % V}, "netops-%s-linux-arm64-other.json differs from the checksum list" % V),
                ("other SHA-256", {"sha256": "0" * 64}, gate + " differs from the checksum list")):
            with self.subTest(case=label):
                self.patches = {"manifest": lambda manifest, arch, change=change: manifest["image"]["platforms"]["arm64"]["files"]["gate"].update(change)}
                rc, out = self.run_tool()
                self.assertEqual(rc, 1, out)
                self.assert_complete_failed_table(out)
                self.assertRegex(out, r"(?m)^manifest\s+FAIL\s+%s" % re.escape(text))
                self.assertRegex(out, r"(?m)^vulnerabilities arm64\s+FAIL\s+%s" % re.escape(text))
                self.assertRegex(out, r"(?m)^vulnerabilities amd64\s+PASS")

    def test_missing_platform_is_never_signed_even_with_confirmation(self):
        self.patches = {"manifest": lambda manifest, arch: manifest["image"]["platforms"].pop("arm64")}
        rc, out = self.run_tool(check_only=False, stdin="SIGN\n")
        self.assertEqual(rc, 1, out)
        self.assert_complete_failed_table(out)
        self.assertEqual(self.cosign_log, [])
        self.assertFalse(os.path.lexists(os.path.join(self.dir, BUNDLE)))
        self.assertNotIn("Sign %s with your GitHub identity" % SUMS, out)

    def test_read_json_decodes_utf8_whatever_the_default_encoding(self):
        rc, out, snapdir = self.run_function(
            "[IO.File]::WriteAllBytes('/snap/x.json', [Text.Encoding]::UTF8.GetBytes('{\"d\":\"' + [char]0x10D + '\"}'))\n"
            "$PSDefaultParameterValues['Get-Content:Encoding'] = 'ascii'\n"
            "$o = Read-Json '/snap/x.json'; 'DECODED ' + $o.d.Length + ' ' + [int]$o.d[0]\n")
        try:
            self.assertIn("DECODED 1 269", out)
        finally:
            shutil.rmtree(snapdir)

    def test_single_platform_is_not_enough(self):
        self.reports = {"actions-amd64-blackbox": self.reports["actions-amd64-blackbox"]}
        self.assert_refused("OVERALL: NOT RUN")

    def test_not_run_rows_cannot_be_waived(self):
        self.reports = {r: v for r, v in self.reports.items() if not r.startswith("blind-")}
        rc, out = self.run_tool(extra=("-AcceptNotRun", "blind-install-fedora-amd64"))
        self.assertNotEqual(rc, 0, out)
        self.assertNotIn("OVERALL: PASS", out)

    def test_stale_database_fails(self):
        self.db_built = "2000-01-01T00:00:00Z"
        self.db_descriptor = {"status": {"built": self.db_built}}
        self.db_age = positive = 233000.0
        self.assert_refused("does not match a fresh gate result")

    def test_database_without_build_time_fails(self):
        self.db_descriptor = {}
        self.assert_refused("parseable database build time")

    def test_matches_must_be_an_array(self):
        self.matches_override = "none"
        self.assert_refused("matches is not a JSON array")

    def test_null_matches_fail(self):
        self.build()
        for arch in ARCHES:
            name = "netops-1.0.22-linux-%s-grype.json" % arch
            scan = json.loads(Path(self.dir, name).read_text())
            scan["matches"] = None
            self.write(name, scan)
        manifest = json.loads(Path(self.dir, "netops-1.0.22-manifest.json").read_text())
        for arch in ARCHES:
            name = "netops-1.0.22-linux-%s-grype.json" % arch
            manifest["image"]["platforms"][arch]["files"]["scan"]["sha256"] = sha(__import__('pathlib').Path(os.path.join(self.dir, name)).read_bytes())
        self.write("netops-1.0.22-manifest.json", manifest)
        lines = ["%s  %s" % (sha(__import__('pathlib').Path(os.path.join(self.dir, n)).read_bytes()), n) for n in sorted(os.listdir(self.dir)) if n != "netops-1.0.22-SHA256SUMS"]
        self.write("netops-1.0.22-SHA256SUMS", "\n".join(lines) + "\n")
        rc, out = self.run_tool(build=False)
        self.assertEqual(rc, 1, out)
        self.assertIn("matches is not a JSON array", out)

    def test_unknown_severity_fails(self):
        self.findings["amd64"] = [dict(FINDING, severity="UNKNOWN", state="not-fixed")]
        self.assert_refused("unknown severity")

    def test_low_finding_needs_assessment_too(self):
        self.findings["arm64"] = [dict(FINDING, id="CVE-9", severity="Low", state="not-fixed")]
        self.assert_refused("not assessed for this exact package version")

    def test_empty_checks_fail(self):
        self.reports["code-review"] = {"checks": [], "protocol_sha256": "3" * 64}
        self.assert_refused("report has no checks")

    def test_unknown_status_fails(self):
        self.reports["codex-cli-e2e"] = {"checks": [{"check": "x", "status": "UNKNOWN"}]}
        self.assert_refused("unknown status UNKNOWN")

    def test_report_without_commit_or_image_fails(self):
        self.reports["blind-upgrade-amd64"] = dict(default_report("blind-upgrade-amd64"), candidate_commit=None)
        self.assert_refused("report is not for this commit")
        self.reports["blind-upgrade-amd64"] = dict(default_report("blind-upgrade-amd64"), candidate_image="sha256:" + "9" * 64)
        self.assert_refused("report is not for this image index")

    def test_unsigned_report_in_directory_fails(self):
        self.skip_from_sums = {"acceptance-blind-upgrade-amd64.json"}
        self.assert_refused("not in the signed checksum list")

    def test_traversal_absolute_and_duplicate_lines_fail(self):
        for line in ("%s  ../outside.json" % ("0" * 64), "%s  /etc/passwd" % ("0" * 64), "%s  netops-1.0.22-manifest.json" % ("0" * 64)):
            self.extra_lines = [line]
            self.assert_refused("checksums")

    def test_symlinked_file_fails(self):
        self.build()
        target = os.path.join(self.dir, "compose.yaml")
        content = __import__('pathlib').Path(target).read_text()
        outside = self.dir + "-outside"
        with open(outside, "w") as stream:
            stream.write(content)
        os.remove(target)
        os.symlink(outside, target)
        rc, out = self.run_tool(build=False)
        os.remove(outside)
        self.assertEqual(rc, 1, out)

    def test_bundle_name_link_fails(self):
        for target in ("compose.yaml", "missing-target"):
            self.build()
            os.symlink(target, os.path.join(self.dir, "netops-1.0.22-SHA256SUMS.sigstore.json"))
            rc, out = self.run_tool(build=False)
            self.assertEqual(rc, 1, out)
            self.assertIn("is a link or reparse point", out)

    def test_linked_sums_and_manifest_fail_before_reading(self):
        for name in ("netops-1.0.22-SHA256SUMS", "netops-1.0.22-manifest.json"):
            self.build()
            path = os.path.join(self.dir, name)
            os.rename(path, path + ".real")
            os.symlink(name + ".real", path)
            rc, out = self.run_tool(build=False)
            self.assertEqual(rc, 1, out)
            self.assertIn(name + " is a link or reparse point", out)

    def test_directory_in_candidate_fails(self):
        self.build()
        os.mkdir(os.path.join(self.dir, "netops-1.0.22-SHA256SUMS.sigstore.json"))
        rc, out = self.run_tool(build=False)
        self.assertEqual(rc, 1, out)
        self.assertIn("is a directory", out)

    def test_other_unlisted_bundle_fails(self):
        self.build()
        self.write("other.sigstore.json", "{}")
        rc, out = self.run_tool(build=False)
        self.assertEqual(rc, 1, out)
        self.assertIn("other.sigstore.json is in the candidate directory but not in the signed checksum list", out)

    def test_existing_bundle_passes_check_but_is_never_overwritten(self):
        self.build()
        self.write("netops-1.0.22-SHA256SUMS.sigstore.json", "{}")
        rc, out = self.run_tool(build=False)
        self.assertEqual(rc, 0, out)
        rc, out = self.run_tool(check_only=False, stdin="SIGN\n", build=False)
        self.assertEqual(rc, 1, out)
        self.assertIn("already exists", out)
        self.assertEqual(self.cosign_log, [])

    def test_manifest_version_with_path_fails(self):
        self.build()
        path = os.path.join(self.dir, "netops-1.0.22-manifest.json")
        manifest = json.loads(Path(path).read_text())
        manifest["version"] = "../" + V
        with open(path, "w") as stream:
            json.dump(manifest, stream)
        rc, out = self.run_tool(build=False)
        self.assertEqual(rc, 1, out)
        self.assertIn("no valid version", out)

    def test_tampered_file_fails(self):
        self.build()
        self.write("netops-1.0.22-linux-arm64.cdx.json", '{"x":1}')
        rc, out = self.run_tool(build=False)
        self.assertEqual(rc, 1, out)
        self.assertIn("SHA-256 differs", out)

    def test_unknown_gate_status_fails(self):
        self.gate_status = "ok"
        self.assert_refused("gate status ok")

    def test_scan_of_other_digest_fails(self):
        self.digests = {"amd64": A, "arm64": B}
        self.build()
        scan_name = "netops-1.0.22-linux-amd64-grype.json"
        scan = json.loads(Path(self.dir, scan_name).read_text())
        scan["source"]["target"]["userInput"] = IMAGE + "@" + B
        self.write(scan_name, scan)
        manifest = json.loads(Path(self.dir, "netops-1.0.22-manifest.json").read_text())
        manifest["image"]["platforms"]["amd64"]["files"]["scan"]["sha256"] = sha(__import__('pathlib').Path(os.path.join(self.dir, scan_name)).read_bytes())
        self.write("netops-1.0.22-manifest.json", manifest)
        lines = ["%s  %s" % (sha(__import__('pathlib').Path(os.path.join(self.dir, n)).read_bytes()), n) for n in sorted(os.listdir(self.dir)) if n != "netops-1.0.22-SHA256SUMS"]
        self.write("netops-1.0.22-SHA256SUMS", "\n".join(lines) + "\n")
        rc, out = self.run_tool(build=False)
        self.assertEqual(rc, 1, out)
        self.assertIn("raw scan is not of", out)

    def test_fixable_high_in_raw_scan_fails_even_if_gate_says_pass(self):
        self.gate_status = "pass"
        self.findings["arm64"] = [dict(FINDING, severity="High", state="fixed")]
        self.assert_refused("fixable High/Critical")

    def unavailable_fix(self, age_days=0):
        self.signing_date = datetime(2026, 11, 13, tzinfo=timezone.utc).date()
        self.findings = {a: [dict(FINDING, severity="High" if a == "amd64" else "Critical", state="fixed", fix_versions=["2.0"])] for a in ARCHES}
        self.assessments = [dict(FINDING, exploitable=False, reasoning="unreachable", evidence="not imported",
                                 fixed_version_not_released=True, fix_unavailable_versions=["2.0"],
                                 fix_unavailable_checked=(self.signing_date - timedelta(days=age_days)).isoformat(),
                                 fix_unavailable_evidence="https://example.net/releases/2.0")]

    def test_fixed_unavailable_valid_exception_passes(self):
        self.unavailable_fix()
        rc, out = self.run_tool()
        self.assertEqual(rc, 0, out)
        self.assertIn("OVERALL: PASS", out)
        for arch in ARCHES:
            self.assertRegex(out, r"(?m)^vulnerabilities %s\s+PASS" % arch)
        detail = re.sub(r"\s+", " ", out)
        self.assertEqual(detail.count("fix not yet released exceptions: 1"), 2)
        self.assertEqual(detail.count("CVE-1 libx@1.0 fix_unavailable_checked=2026-11-13 https://example.net/releases/2.0"), 2)

    def test_fixed_unavailable_duplicate_valid_first_expired_last_fails(self):
        self.unavailable_fix()
        self.assessments.append(dict(self.assessments[0], fix_unavailable_checked="2026-10-29"))
        self.assert_refused("fixable High/Critical")

    def test_fixed_unavailable_duplicate_expired_first_valid_last_passes(self):
        self.unavailable_fix()
        self.assessments.insert(0, dict(self.assessments[0], fix_unavailable_checked="2026-10-29"))
        rc, out = self.run_tool()
        self.assertEqual(rc, 0, out)
        self.assertEqual(out.count("fix_unavailable_checked=2026-11-13"), 2)

    def test_fixed_unavailable_blank_fix_version_fails(self):
        self.unavailable_fix()
        self.assessments[0]["fix_unavailable_versions"] = ["\x1f"]
        for findings in self.findings.values():
            findings[0]["fix_versions"] = ["\x1f"]
        self.assert_refused("fixable High/Critical")

    def test_fixed_medium_with_exception_uses_ordinary_assessment(self):
        self.unavailable_fix(age_days=15)
        for findings in self.findings.values():
            findings[0]["severity"] = "Medium"
        rc, out = self.run_tool()
        self.assertEqual(rc, 0, out)
        self.assertEqual(out.count("fix not yet released exceptions: 0"), 2)
        self.assertNotIn("fix_unavailable_checked=", out)

    def test_fixed_unavailable_uppercase_https_passes_like_scan_gate(self):
        self.unavailable_fix()
        self.assessments[0]["fix_unavailable_evidence"] = "HTTPS://example.net/releases/2.0"
        rc, out = self.run_tool()
        self.assertEqual(rc, 0, out)
        self.assertIn("HTTPS://example.net/releases/2.0", out)

    def test_fixed_unavailable_14_days_passes(self):
        self.unavailable_fix(age_days=14)
        rc, out = self.run_tool()
        self.assertEqual(rc, 0, out)

    def test_fixed_unavailable_15_days_fails(self):
        self.unavailable_fix(age_days=15)
        self.assert_refused("fixable High/Critical")

    def test_fixed_unavailable_other_fix_version_fails(self):
        self.unavailable_fix()
        self.assessments[0]["fix_unavailable_versions"] = ["2.1"]
        self.assert_refused("fixable High/Critical")

    def test_fixed_unavailable_released_fix_fails(self):
        self.unavailable_fix()
        self.assessments[0]["fixed_version_not_released"] = False
        self.assert_refused("fixable High/Critical")

    def test_fixed_unavailable_other_identity_fails(self):
        for field in ("id", "package", "version", "type"):
            with self.subTest(field=field):
                self.unavailable_fix()
                self.assessments[0][field] += "-other"
                self.assert_refused("fixable High/Critical")

    def test_fixed_unavailable_malformed_exception_fails(self):
        cases = {"fixed_version_not_released": ("true", 1, None, MISSING),
                 "exploitable": (0, "false", True, None, MISSING),
                 "reasoning": ("", "   ", 5, None, MISSING),
                 "evidence": ("", "   ", 5, None, MISSING),
                 "fix_unavailable_checked": ("2026-02-30", "20261113", "2026-11-13T00:00:00Z", None, MISSING),
                 "fix_unavailable_evidence": ("http://example.net/fix", "https://", "https:// example.net/fix", None, MISSING),
                 "fix_unavailable_versions": ([], "2.0", ["2.0", "2.1"], None, MISSING)}
        for field, values in cases.items():
            for value in values:
                with self.subTest(field=field, value=value):
                    self.unavailable_fix()
                    if value is MISSING:
                        del self.assessments[0][field]
                    else:
                        self.assessments[0][field] = value
                    self.assert_refused("fixable High/Critical")

    def test_fixed_unavailable_future_check_fails(self):
        self.unavailable_fix(age_days=-1)
        self.assert_refused("fixable High/Critical")

    def test_assessment_for_other_version_does_not_cover(self):
        self.assessments = [dict(FINDING, version="0.9", exploitable=False, reasoning="r", evidence="e")]
        self.assert_refused("not assessed for this exact package version")

    def test_exploitable_assessment_does_not_cover(self):
        self.assessments = [dict(FINDING, exploitable=True, reasoning="r", evidence="e")]
        self.assert_refused("not assessed")

    def refuse_assessment_values(self, field, values):
        base = self.assessments[0]
        for value in values:
            with self.subTest(field=field, value=value):
                item = {k: v for k, v in base.items() if k != field}
                if value is not MISSING:
                    item[field] = value
                self.assessments = [item]
                self.assert_refused("not assessed for this exact package version")
        self.assessments = [base]

    def test_exploitable_must_be_boolean_false(self):
        self.refuse_assessment_values("exploitable", (0, "false", "False", "0", True, None, MISSING))

    def test_reasoning_must_be_non_blank_string(self):
        self.refuse_assessment_values("reasoning", ("", "   ", None, 5, ["x"], MISSING))

    def test_evidence_must_be_non_blank_string(self):
        self.refuse_assessment_values("evidence", (MISSING, "", "   ", None, 5, ["x"]))

    def test_valid_assessment_covers(self):
        rc, out = self.run_tool()
        self.assertEqual(rc, 0, out)
        for arch in ARCHES:
            self.assertRegex(out, r"(?m)^vulnerabilities %s\s+PASS" % arch)
        self.assertNotIn("not assessed", out)

    def test_scoped_assessment_covers_exact_platform_digests(self):
        self.assessments[0]["image_digests"] = {"linux/amd64": [B, A], "linux/arm64": [B]}
        rc, out = self.run_tool()
        self.assertEqual(rc, 0, out)

    def assert_digest_scope_refused(self, arch, digest):
        out = self.assert_refused("image_digests does not include")
        self.assertIn("image_digests does not include linux/%s %s" % (arch, digest), " ".join(out.split()))
        return out

    def test_scoped_assessment_rejects_wrong_platform_or_digest(self):
        for scope in ({"linux/arm64": [A, B]}, {"linux/amd64": [B], "linux/arm64": [B]}):
            with self.subTest(scope=scope):
                self.assessments[0]["image_digests"] = scope
                out = self.assert_digest_scope_refused("amd64", A)
                self.assertRegex(out, r"(?m)^vulnerabilities amd64\s+FAIL")
                self.assertRegex(out, r"(?m)^vulnerabilities arm64\s+PASS")

    def test_scoped_assessment_needs_platform_from_image_scan(self):
        self.assessments[0]["image_digests"] = {"linux/amd64": [A], "linux/arm64": [B]}
        for path, value in (("architecture", "arm64"), ("os", None), ("repoDigests", IMAGE + "@" + A)):
            with self.subTest(path=path):
                self.patches["scan"] = lambda scan, arch: (
                    scan["source"]["target"].update({path: value}) if arch == "amd64" else None)
                self.assert_refused("raw scan does not identify a verified linux/amd64 image")
        self.patches["scan"] = lambda scan, arch: scan["source"].update(type="file")
        self.assert_refused("raw scan does not identify a verified linux/amd64 image")

    def test_scoped_assessment_rejects_malformed_scope(self):
        for scope in (None, {}, [], {"linux/amd64": []}, {"linux/amd64": A},
                      {"linux/amd64": ["sha256:short"]}, {"amd64": [A]}):
            with self.subTest(scope=scope):
                self.assessments[0]["image_digests"] = scope
                self.assert_refused("image_digests must map platforms to nonempty lists of SHA-256 digests")

    def test_nul_rejection_requires_a_verified_image_digest(self):
        self.assessments[0]["requires"] = "nul-rejection"
        self.assert_refused("requires nul-rejection needs a verified digest in image_digests")
        self.assessments[0]["image_digests"] = {"linux/amd64": [A], "linux/arm64": [B]}
        rc, out = self.run_tool()
        self.assertEqual(rc, 0, out)
        self.assessments[0]["image_digests"]["linux/amd64"] = [B]
        self.assert_digest_scope_refused("amd64", A)

    def test_both_image_binding_formats_must_match(self):
        assessment = self.assessments[0]
        assessment["image_digests"] = {"linux/amd64": [A], "linux/arm64": [B]}
        assessment["image_bindings"] = [{"architecture": "amd64", "digest": A},
                                        {"architecture": "arm64", "digest": B}]
        rc, out = self.run_tool()
        self.assertEqual(rc, 0, out)
        assessment["image_bindings"][0]["digest"] = B
        self.assert_refused("image_bindings does not include linux/amd64")
        assessment["image_bindings"][0]["digest"] = "invalid"
        self.assert_refused("image_bindings must be a nonempty list")

    def test_unrecognized_requirement_does_not_cover_even_matching_digest(self):
        for condition in ("unrecognized-condition", "NUL-REJECTION", None, True):
            with self.subTest(condition=condition):
                self.assessments[0].update(requires=condition, image_digests={"linux/amd64": [A], "linux/arm64": [B]})
                self.assert_refused("unsupported assessment requires value")

    def test_newer_scoped_assessment_supersedes_unscoped_assessment(self):
        self.assessments.append(dict(self.assessments[0], image_digests={"linux/amd64": [B], "linux/arm64": [B]}))
        self.assert_digest_scope_refused("amd64", A)

    def assert_assessment_parity(self, expected_python_rc, signing_detail, *, finding=FINDING):
        self.patches["gate"] = lambda gate, arch: gate.update(
            image={"platform": "linux/" + arch, "digest": self.digests[arch]},
            assessment_required=[finding])
        rc, out = self.run_tool()
        python_gate = Path(HERE).parents[1] / "assessment_check.py"
        results = [rc]
        messages = [out]
        for arch in ARCHES:
            gate = Path(self.dir, "netops-%s-linux-%s-gate.json" % (V, arch))
            proc = subprocess.run([sys.executable, "-B", str(python_gate), str(gate),
                                   "--assessments", str(Path(self.dir, assessment_name()))],
                                  capture_output=True, text=True, timeout=30)
            results.append(proc.returncode)
            messages.append(proc.stdout + proc.stderr)
        self.assertEqual(results, [int(expected_python_rc != 0), expected_python_rc, expected_python_rc], "\n".join(messages))
        self.assertIn(signing_detail, " ".join(out.split()))
        self.assertEqual(self.cosign_log, [])

    def test_newer_unscoped_assessment_supersedes_scoped_assessment(self):
        original = self.assessments[0]
        self.assessments.insert(0, dict(original, image_digests={"linux/amd64": [B], "linux/arm64": [A]}))
        self.assert_assessment_parity(0, "OVERALL: PASS")
        self.assessments[0]["image_digests"] = {"linux/amd64": [A], "linux/arm64": [B]}
        self.assessments[1] = dict(original, exploitable=True)
        self.assert_assessment_parity(1, "not assessed for this exact package version")

    def test_last_unscoped_assessment_decides_coverage(self):
        valid = self.assessments[0]
        revoked = dict(valid, exploitable=True)
        self.assessments = [valid, revoked]
        self.assert_assessment_parity(1, "not assessed for this exact package version")
        self.assessments = [revoked, valid]
        self.assert_assessment_parity(0, "OVERALL: PASS")

    def test_assessment_blank_strings_match_python_strip(self):
        original = self.assessments[0]
        blank = "\x1c\x1d\x1e\x1f\u00a0\u2028 \t"
        for field in (*FINDING, "reasoning", "evidence"):
            with self.subTest(field=field):
                identity_field = field in FINDING
                record = dict(original, **{field: blank})
                self.assessments = [original, record] if identity_field else [record]
                self.assert_assessment_parity(
                    2 if identity_field else 1,
                    "assessments must be a list of records" if identity_field else "not assessed for this exact package version")
        self.assessments = [dict(original, reasoning=blank + "reason", evidence="source" + blank)]
        self.assert_assessment_parity(0, "OVERALL: PASS")

    def test_assessment_identity_delimiters_do_not_collide(self):
        finding = dict(FINDING, package="lib|x", version="1.0")
        self.findings = {arch: [dict(finding, severity="Medium", state="not-fixed")] for arch in ARCHES}
        unrelated = dict(self.assessments[0], package="lib", version="x|1.0")
        self.assessments = [unrelated]
        self.assert_assessment_parity(1, "not assessed for this exact package version", finding=finding)
        self.assessments = [dict(unrelated, **finding), dict(unrelated, exploitable=True)]
        self.assert_assessment_parity(0, "OVERALL: PASS", finding=finding)

    def test_assessment_field_names_are_case_sensitive(self):
        original = self.assessments[0]
        for field in ("id", "package", "version", "type", "exploitable", "reasoning", "evidence"):
            with self.subTest(field=field):
                record = dict(original)
                record[field.upper()] = record.pop(field)
                self.assessments = [record]
                identity_field = field in FINDING
                self.assert_assessment_parity(
                    2 if identity_field else 1,
                    "assessments must be a list of records" if identity_field else "not assessed for this exact package version")

    def test_assessment_root_must_be_an_array(self):
        self.assessments = self.assessments[0]
        self.assert_assessment_parity(2, "assessments must be a list")

    def test_assessment_array_contents_are_validated_even_without_findings(self):
        self.gate_status = "pass"
        self.findings = {arch: [] for arch in ARCHES}
        original = self.assessments[0]
        self.assessments = []
        self.assert_assessment_parity(0, "OVERALL: PASS")
        for record in (None, [original], dict(original, id=" \t"), dict(original, id=1)):
            with self.subTest(record=record):
                self.assessments = [record]
                self.assert_assessment_parity(2, "assessments must be a list of records")

    def test_case_distinct_assessment_keys_remain_distinct(self):
        self.assessments[0].update(ID="unrelated", EVIDENCE=None,
                                   details={"id": ["brackets [{}] and a quote \""]})
        self.assert_assessment_parity(0, "OVERALL: PASS")

    def test_assessments_reject_duplicate_json_keys(self):
        original = self.assessments[0]
        for record in ('{"exploitable": true, ' + json.dumps(original)[1:],
                       r'{"\u0069d": "CVE-other", ' + json.dumps(original)[1:],
                       json.dumps(original)[:-1] + ', "details": {"entry": 1, "entry": 2}}'):
            with self.subTest(record=record):
                self.assessments = "[" + record + "]"
                self.assert_assessment_parity(2, "duplicate JSON key")

    def test_scoped_fixed_exception_needs_matching_platform_digest(self):
        self.unavailable_fix()
        self.assessments[0]["image_digests"] = {"linux/amd64": [A], "linux/arm64": [B]}
        rc, out = self.run_tool()
        self.assertEqual(rc, 0, out)
        self.assertEqual(out.count("fix not yet released exceptions: 1"), 2)
        self.assessments[0]["image_digests"]["linux/arm64"] = [A]
        out = self.assert_refused("fixable High/Critical")
        self.assertIn("image_digests does not include linux/arm64 " + B, re.sub(r"\s+", " ", out))

    def test_swapped_index_fails(self):
        self.set_index([(B, "amd64"), (A, "arm64")])
        self.assert_refused("index platforms differ")

    def test_index_bytes_must_match_digest(self):
        self.build()
        self.registry.index = self.registry.index + b" "
        rc, out = self.run_tool(build=False)
        self.assertEqual(rc, 1, out)
        self.assertIn("index bytes hash to", out)

    def test_private_registry_fails(self):
        self.registry.manifest_status = 401
        self.assert_refused("is the package public")

    def test_unpinned_env_fails(self):
        self.build()
        self.write("env.example", "NETOPS_IMAGE=%s:latest\n" % IMAGE)
        manifest = json.loads(Path(self.dir, "netops-1.0.22-manifest.json").read_text())
        manifest["release_files"]["env.example"] = sha(__import__('pathlib').Path(os.path.join(self.dir, "env.example")).read_bytes())
        self.write("netops-1.0.22-manifest.json", manifest)
        lines = ["%s  %s" % (sha(__import__('pathlib').Path(os.path.join(self.dir, n)).read_bytes()), n) for n in sorted(os.listdir(self.dir)) if n != "netops-1.0.22-SHA256SUMS"]
        self.write("netops-1.0.22-SHA256SUMS", "\n".join(lines) + "\n")
        rc, out = self.run_tool(build=False)
        self.assertEqual(rc, 1, out)
        self.assertIn("does not pin", out)

    def test_sign_requires_exact_confirmation(self):
        rc, out = self.run_tool(check_only=False, stdin="sign\n")
        self.assertEqual(rc, 1, out)
        self.assertEqual(self.cosign_log, [])

    def test_sign_then_verify(self):
        rc, out = self.run_tool(check_only=False, stdin="SIGN\n")
        self.assertEqual(rc, 0, out)
        snap = re.escape(self.snapdir) + r"/netops-sign-[0-9a-f-]{36}/"
        self.assertRegex(self.cosign_log[0], r"^cosign sign-blob --yes --fulcio-auth-flow=normal --bundle %s%s %s%s$" % (snap, re.escape(BUNDLE), snap, re.escape(SUMS)))
        self.assertRegex(self.cosign_log[1], r"^cosign verify-blob --bundle %s%s --certificate-identity 325383355\+radek-cerny-soukr@users\.noreply\.github\.com --certificate-oidc-issuer https://github\.com/login/oauth %s%s$" % (snap, re.escape(BUNDLE), snap, re.escape(SUMS)))
        self.assertEqual(__import__('pathlib').Path(os.path.join(self.dir, BUNDLE)).read_bytes(), b"bundle\n")

    def test_no_signing_after_failure(self):
        self.registry.manifest_status = 404
        rc, out = self.run_tool(check_only=False, stdin="SIGN\n")
        self.assertEqual(rc, 1, out)
        self.assertEqual(self.cosign_log, [])

    def validated_sums(self):
        return sha(__import__('pathlib').Path(os.path.join(self.dir, SUMS)).read_bytes())

    def test_cosign_signs_the_snapshot_copy_of_the_validated_sums(self):
        self.build()
        validated = self.validated_sums()
        rc, out = self.run_tool(check_only=False, stdin="SIGN\n", build=False)
        self.assertEqual(rc, 0, out)
        self.assertEqual([entry[0] for entry in self.cosign_sha], ["sign-blob", "verify-blob"], self.cosign_sha)
        for verb, digest, path in self.cosign_sha:
            self.assertFalse(path.startswith(self.dir + "/"), (verb, path))
            self.assertTrue(path.startswith(self.snapdir + "/netops-sign-"), (verb, path))
            self.assertEqual(digest, validated, verb)
        self.assertIn("Signed and verified the validated snapshot of %s (SHA-256 %s). Bundle: %s"
                      % (SUMS, validated, os.path.join(self.dir, BUNDLE)), out)

    def test_change_of_the_original_after_sign_is_not_signed(self):
        self.build()
        validated = self.validated_sums()
        self.cosign_tamper = True
        rc, out = self.run_tool(check_only=False, stdin="SIGN\n", build=False)
        self.assertNotEqual(self.validated_sums(), validated)
        self.assertEqual([(entry[0], entry[1]) for entry in self.cosign_sha], [("sign-blob", validated), ("verify-blob", validated)], self.cosign_sha)
        self.assertEqual(rc, 1, out)
        self.assertIn("Signed the validated snapshot of %s (SHA-256 %s), but %s no longer matches it."
                      % (SUMS, validated, os.path.join(self.dir, SUMS)), out)
        self.assertNotIn("Signed and verified", out)
        self.assertFalse(os.path.lexists(os.path.join(self.dir, BUNDLE)))

    def test_symlink_in_candidate_fails_without_signing(self):
        self.build()
        os.symlink("compose.yaml", os.path.join(self.dir, "extra.json"))
        rc, out = self.run_tool(check_only=False, stdin="SIGN\n", build=False)
        self.assertEqual(rc, 1, out)
        self.assertIn("extra.json is a link or reparse point", out)
        self.assertEqual(self.cosign_log, [])

    def test_subdirectory_in_candidate_fails(self):
        self.build()
        os.mkdir(os.path.join(self.dir, "sub"))
        with open(os.path.join(self.dir, "sub", "inner.json"), "w") as stream:
            stream.write("{}")
        rc, out = self.run_tool(check_only=False, stdin="SIGN\n", build=False)
        self.assertEqual(rc, 1, out)
        self.assertIn("sub is a directory", out)
        self.assertEqual(self.cosign_log, [])

    def test_non_regular_file_in_candidate_fails_before_reading(self):
        self.build()
        os.mkfifo(os.path.join(self.dir, "pipe"))
        rc, out = self.run_tool(build=False)
        self.assertEqual(rc, 1, out)
        self.assertIn("pipe is empty or not a regular file", out)

    def test_failed_sign_blob_refuses_and_leaves_no_bundle(self):
        self.cosign_sign_rc = 1
        rc, out = self.run_tool(check_only=False, stdin="SIGN\n")
        self.assertEqual(rc, 1, out)
        self.assertIn("cosign sign-blob failed", out)
        self.assertEqual(len(self.cosign_log), 1, self.cosign_log)
        self.assertFalse(os.path.lexists(os.path.join(self.dir, BUNDLE)))

    def test_failed_verify_blob_refuses_and_leaves_no_bundle(self):
        self.cosign_verify_rc = 1
        rc, out = self.run_tool(check_only=False, stdin="SIGN\n")
        self.assertEqual(rc, 1, out)
        self.assertIn("Verification of the new signature failed", out)
        self.assertEqual(len(self.cosign_log), 2, self.cosign_log)
        self.assertFalse(os.path.lexists(os.path.join(self.dir, BUNDLE)))

    def test_image_name_must_be_the_repository(self):
        for image in ("ghcr.io/evil/netops", "ghcr.io/radek-cerny-soukr/netops-evil", "ghcr.io/Radek-Cerny-Soukr/netops", "ghcr.io/radek-cerny-soukr/netops/x"):
            with self.subTest(image=image):
                self.image = image
                out = self.assert_refused("is not ghcr.io/radek-cerny-soukr/netops")
                self.assertRegex(out, r"(?m)^registry\s+FAIL")

    def test_acceptance_row_differing_in_case_is_not_the_required_row(self):
        row = "actions-amd64-blackbox"

        def upper(acceptance, arch):
            for entry in acceptance["reports"]:
                if entry["row"] == row:
                    entry["row"] = row.upper()
        self.patches = {"acceptance": upper}
        out = self.assert_refused("OVERALL: NOT RUN")
        self.assertRegex(out, r"(?m)^acceptance %s\s+NOT RUN\s+no report" % row)

    def test_assessment_differing_in_case_does_not_cover(self):
        for field, value in (("id", "cve-1"), ("package", "LIBX"), ("type", "APK")):
            with self.subTest(field=field):
                self.assessments = [dict(FINDING, exploitable=False, reasoning="unreachable", evidence="not imported", **{field: value})]
                self.assert_refused("not assessed for this exact package version")

    def test_trailing_newline_fails(self):
        cases = (("commit", None, "repository or commit invalid"),
                 ("version", lambda m, a: m.update(version=V + "\n"), "no valid version"),
                 ("index digest", lambda m, a: m["image"].update(index_digest=m["image"]["index_digest"] + "\n"), "index digest invalid"),
                 ("platform digest", lambda m, a: m["image"]["platforms"]["amd64"].update(digest=A + "\n"), "platform amd64 missing or malformed"))
        for label, patch, text in cases:
            with self.subTest(field=label):
                self.commit = COMMIT + "\n" if patch is None else COMMIT
                self.patches = {} if patch is None else {"manifest": patch}
                self.assert_refused(text)

    def test_bundle_appearing_in_the_original_is_never_overwritten(self):
        self.cosign_race_bundle = True
        rc, out = self.run_tool(check_only=False, stdin="SIGN\n")
        self.assertEqual(rc, 1, out)
        self.assertIn("already exists", out)
        self.assertEqual(__import__('pathlib').Path(os.path.join(self.dir, BUNDLE)).read_bytes(), b"foreign\n")

    def test_check_only_uses_a_private_snapshot_that_is_removed(self):
        self.build()
        validated = self.validated_sums()
        files = sorted(os.listdir(self.dir))
        rc, out = self.run_tool(build=False)
        self.assertEqual(rc, 0, out)
        self.assertEqual(self.cosign_log, [])
        self.assertEqual(len(self.registry.seen), 1, self.registry.seen)
        name, mode, copied, sums = self.registry.seen[0]
        self.assertRegex(name, r"^netops-sign-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
        self.assertEqual(mode, 0o700)
        self.assertEqual(copied, files)
        self.assertEqual(sums, validated)

    def test_snapshot_directory_must_be_new(self):
        rc, out, snapdir = self.run_function(
            "$fresh = '/snap/netops-sign-fresh'; New-SnapshotDir $fresh; 'CREATED ' + (Get-Item -LiteralPath $fresh).UnixMode\n"
            "$taken = '/snap/netops-sign-taken'; [void][IO.Directory]::CreateDirectory($taken); [IO.File]::WriteAllText($taken + '/sentinel', 'x')\n"
            "try { New-SnapshotDir $taken; 'REUSED' } catch { 'REFUSED ' + $_.Exception.Message }\n")
        try:
            self.assertIn("CREATED drwx------", out)
            self.assertEqual(os.lstat(os.path.join(snapdir, "netops-sign-fresh")).st_mode & 0o7777, 0o700)
            self.assertEqual(os.listdir(os.path.join(snapdir, "netops-sign-fresh")), [])
            self.assertIn("REFUSED snapshot directory already exists: /snap/netops-sign-taken", out)
            self.assertNotIn("REUSED", out)
            self.assertEqual(os.listdir(os.path.join(snapdir, "netops-sign-taken")), ["sentinel"])
        finally:
            shutil.rmtree(snapdir)

    def test_private_dir_guard_rejects_wrong_mode_or_owner(self):
        rc, out, snapdir = self.run_function(
            "$good = '/snap/good'; [void][IO.Directory]::CreateDirectory($good, [IO.UnixFileMode]'UserRead, UserWrite, UserExecute'); 'GOOD ' + (Test-PrivateDir $good)\n"
            "$wide = '/snap/wide'; [void][IO.Directory]::CreateDirectory($wide, [IO.UnixFileMode]'UserRead, UserWrite, UserExecute, GroupRead, GroupExecute'); 'WIDE ' + (Test-PrivateDir $wide)\n"
            "$foreign = '/snap/foreign'; [void][IO.Directory]::CreateDirectory($foreign, [IO.UnixFileMode]'UserRead, UserWrite, UserExecute'); chown 4321:4321 $foreign; 'FOREIGN ' + (Test-PrivateDir $foreign)\n",
            user="0:0")
        try:
            self.assertIn("GOOD True", out)
            self.assertIn("WIDE False", out)
            self.assertIn("FOREIGN False", out)
            self.assertEqual(os.lstat(os.path.join(snapdir, "foreign")).st_uid, 4321)
        finally:
            # Must reach the files chown'd to a foreign uid above; cleanup rc is checked below
            # so a stuck/denied cleanup fails the test instead of looking green.
            cleanup = subprocess.run(["docker", "run", "--rm", "--network", "none", "-v", snapdir + ":/snap:Z", PWSH,
                                      "rm", "-rf", "/snap/good", "/snap/wide", "/snap/foreign"],
                                      capture_output=True, text=True, timeout=240)
            shutil.rmtree(snapdir)
            self.assertEqual(cleanup.returncode, 0, cleanup.stdout + cleanup.stderr)

    def test_iso_build_time_with_day_over_12_passes_under_cs_and_en_culture(self):
        self.assertEqual(self.db_built, "2026-10-15T00:00:00Z")
        for culture, ambient in (("cs-CZ", "False"), ("en-US", "True")):
            with self.subTest(culture=culture):
                rc, out = self.run_tool(culture=culture)
                self.assertIn("CULTURE " + culture, out)
                self.assertIn("AMBIENT_TRYPARSE " + ambient, out)
                self.assertEqual(rc, 0, out)
                for arch in ARCHES:
                    self.assertRegex(out, r"(?m)^vulnerabilities %s\s+PASS.*database 2026-10-15T00:00:00Z" % arch)

    def test_build_time_must_be_a_json_string(self):
        values = (("boolean", True), ("number", 15), ("array", [self.db_built]), ("object", {"built": self.db_built}), ("null", None))
        for field, text in (("raw", "parseable database build time"), ("gate", "does not match a fresh gate result")):
            for label, value in values:
                with self.subTest(field=field, type=label):
                    self.db_descriptor = {"status": {"built": self.db_built}}
                    self.patches = {}
                    if field == "raw":
                        self.db_descriptor = {"status": {"built": value}}
                    else:
                        self.patches = {"gate": lambda gate, arch, v=value: gate.update(database_built=v)}
                    rc, out = self.run_tool(culture="cs-CZ")
                    self.assertIn("CULTURE cs-CZ", out)
                    self.assertEqual(rc, 1, out)
                    self.assertIn(text, out)

    def test_build_time_comparison_with_gate_is_lexical(self):
        self.patches = {"gate": lambda gate, arch: gate.update(database_built="2026-10-15T00:00:00+00:00")}
        rc, out = self.run_tool(culture="cs-CZ")
        self.assertEqual(rc, 1, out)
        self.assertIn("does not match a fresh gate result", out)

    def test_build_time_without_zone_fails(self):
        self.db_built = "2026-10-15T00:00:00"
        self.db_descriptor = {"status": {"built": self.db_built}}
        rc, out = self.run_tool(culture="en-US")
        self.assertEqual(rc, 1, out)
        self.assertIn("parseable database build time", out)

    def test_build_time_keeps_status_then_db_precedence(self):
        cases = (("status first", {"status": {"built": self.db_built}, "built": "1999-01-01T00:00:00Z"}, 0),
                 ("fallback to db", {"status": {"built": None}, "built": self.db_built}, 0),
                 ("db only", {"built": self.db_built}, 0),
                 ("status wins even if the gate names db", {"status": {"built": "2026-10-14T00:00:00Z"}, "built": self.db_built}, 1))
        for label, descriptor, expected in cases:
            with self.subTest(case=label):
                self.db_descriptor = descriptor
                rc, out = self.run_tool(culture="cs-CZ")
                self.assertEqual(rc, expected, out)

    def test_non_string_identity_fields_fail(self):
        for label, kind, change, text in NON_STRING_CASES:
            with self.subTest(field=label):
                self.apply_case(kind, change)
                rc, out = self.run_tool()
                self.assertEqual(rc, 1, out)
                self.assertNotIn("OVERALL: PASS", out)
                if text:
                    self.assertIn(text, out)

    def apply_case(self, kind, change):
        self.patches = {}
        self.reports = {row: default_report(row) for row in ROWS + list(OPTIONAL_ROWS)}
        if kind == "report":
            self.reports["blind-install-debian-amd64"].update(change)
        else:
            self.patches = {kind: lambda content, arch: change(content) if arch in (None, "amd64") else None}


def setter(*path):
    def outer(value):
        def inner(content):
            target = content
            for key in path[:-1]:
                target = target[key]
            target[path[-1]] = value
        return inner
    return outer


def scan_target_true(scan):
    scan["source"]["target"]["userInput"] = True
    scan["source"]["target"]["repoDigests"] = [True]


NON_STRING_CASES = (
    ("manifest.schema true", "manifest", setter("schema")(True), "unknown schema, product or version"),
    ("manifest.product true", "manifest", setter("product")(True), "unknown schema, product or version"),
    ("manifest.version list", "manifest", setter("version")([V]), "no valid version"),
    ("manifest.source.repository true", "manifest", setter("source", "repository")(True), "repository or commit invalid"),
    ("manifest.source.commit list", "manifest", setter("source", "commit")([COMMIT]), "repository or commit invalid"),
    ("manifest.image.name true", "manifest", setter("image", "name")(True), None),
    ("manifest.image.index_digest list", "manifest", lambda m: m["image"].update(index_digest=[m["image"]["index_digest"]]), "index digest invalid"),
    ("manifest platform digest list", "manifest", setter("image", "platforms", "amd64", "digest")([A]), "platform amd64 missing or malformed"),
    ("manifest.release_files compose.yaml true", "manifest", setter("release_files", "compose.yaml")(True), "release_files.compose.yaml differs from the checksum list"),
    ("acceptance.schema true", "acceptance", setter("schema")(True), "acceptance manifest is for another candidate"),
    ("acceptance.candidate_commit true", "acceptance", setter("candidate_commit")(True), "acceptance manifest is for another candidate"),
    ("acceptance.candidate_image true", "acceptance", setter("candidate_image")(True), "acceptance manifest is for another candidate"),
    ("report.candidate_commit true", "report", {"candidate_commit": True}, "report is not for this commit"),
    ("report.candidate_image true", "report", {"candidate_image": True}, "report is not for this image index"),
    ("gate.database_built true", "gate", setter("database_built")(True), "does not match a fresh gate result"),
    ("scan target true", "scan", scan_target_true, "raw scan is not of"),
)


class _ParallelResult(unittest.TextTestResult):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.seen = []

    def startTest(self, test):
        self.seen.append(test._testMethodName)
        super().startTest(test)


def _run_parallel_tests(names):
    log = io.StringIO()
    with contextlib.redirect_stdout(log), contextlib.redirect_stderr(log):
        result = unittest.TextTestRunner(stream=log, verbosity=2, resultclass=_ParallelResult).run(
            unittest.TestSuite(SignTool(name) for name in names))
    counts = (result.testsRun, len(result.failures), len(result.errors), len(result.skipped),
              len(result.expectedFailures), len(result.unexpectedSuccesses))
    return result.seen, counts, log.getvalue()


def _suite_tests(suite):
    for test in suite:
        if isinstance(test, unittest.TestSuite):
            yield from _suite_tests(test)
        else:
            yield test


def _parallel_main(workers):
    started = time.monotonic()
    discovered = list(_suite_tests(unittest.defaultTestLoader.loadTestsFromModule(sys.modules[__name__])))
    if any(type(test) is not SignTool for test in discovered):
        raise SystemExit("Parallel signing tests support only SignTool; use NETOPS_SIGN_TEST_WORKERS=1")
    names = [test._testMethodName for test in discovered]
    if len(names) != len(set(names)):
        raise SystemExit("Parallel signing test discovery contains duplicate test IDs")
    seen, counts = [], [0] * 6
    with concurrent.futures.ProcessPoolExecutor(
            max_workers=workers, mp_context=multiprocessing.get_context("spawn")) as pool:
        pending = {pool.submit(_run_parallel_tests, names[index::workers]): index + 1
                   for index in range(min(workers, len(names)))}
        for future in concurrent.futures.as_completed(pending):
            worker = pending[future]
            try:
                actual, measured, log = future.result()
            except Exception:
                counts[2] += 1
                for line in traceback.format_exc().splitlines():
                    print("[worker %s] %s" % (worker, line), flush=True)
                continue
            seen.extend(actual)
            counts = [a + b for a, b in zip(counts, measured)]
            for line in log.splitlines():
                print("[worker %s] %s" % (worker, line), flush=True)
    complete = bool(names) and sorted(seen) == sorted(names) and counts[0] == len(names)
    failed = not complete or any(counts[i] for i in (1, 2, 3, 5))
    if not complete:
        print("Incomplete test coverage: expected %r; observed %r" % (names, seen))
    print("\nRan %d tests in %.3fs\n" % (counts[0], time.monotonic() - started))
    labels = ("failures", "errors", "skipped", "expected failures", "unexpected successes")
    details = ", ".join("%s=%d" % (label, n) for label, n in zip(labels, counts[1:]) if n)
    print("FAILED (%s)" % (details or "incomplete coverage") if failed else
          ("OK (%s)" % details if details else "OK"), flush=True)
    return int(failed)


if __name__ == "__main__":
    requested = os.environ.get("NETOPS_SIGN_TEST_WORKERS", "1")
    if requested not in ("1", "2", "3", "4"):
        raise SystemExit("NETOPS_SIGN_TEST_WORKERS must be 1, 2, 3 or 4")
    if len(sys.argv) > 1 or requested == "1":
        unittest.main()
    else:
        raise SystemExit(_parallel_main(int(requested)))
