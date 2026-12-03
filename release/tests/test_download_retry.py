import hashlib
import os
import re
import subprocess
import tarfile
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
INSTALLER = ROOT / "release" / "install_anchore_tool.sh"
WORKFLOWS = ROOT / ".github" / "workflows"


class WorkflowDownloadRetry(unittest.TestCase):
    def test_release_downloads_have_retry_and_timeouts(self):
        checked = set()
        for path in [*WORKFLOWS.glob("*.yml"), INSTALLER]:
            content = path.read_text().replace('\\\n', ' ')
            lines = content.splitlines()
            for index, line in enumerate(lines):
                if 'curl ' in line and 'github.com/' in line and '/releases/download/' in line:
                    checked.add(path.name)
                    with self.subTest(file=path.name):
                        for option in ('--retry 5', '--retry-all-errors', '--retry-delay 10', '--retry-max-time 300', '--connect-timeout 20', '--max-time 120'):
                            self.assertIn(option, line)
                        next_line = next((later for later in lines[index + 1:] if later.strip()), "")
                        self.assertIn("sha256sum -c", next_line)
        self.assertIn(INSTALLER.name, checked)

    def test_installer_jobs_check_out_source_before_installing(self):
        callers = set()
        for path in WORKFLOWS.glob("*.yml"):
            _, _, jobs = path.read_text().partition("\njobs:\n")
            for name, body in re.findall(r"(?m)^  ([\w-]+):[^\n]*\n((?:    .*\n|\n)*)", jobs):
                checked_out = False
                for step in re.split(r"(?m)^      - ", body):
                    if re.search(r"(?m)^(?: {8})?uses: actions/checkout@", step):
                        checked_out = not re.search(r"(?m)^          path:|^        if:", step)
                    if "bash release/install_anchore_tool.sh " in step:
                        callers.add((path.name, name))
                        with self.subTest(workflow=path.name, job=name):
                            self.assertTrue(checked_out, "source must be checked out before installation")
        self.assertTrue({("candidate.yml", "build"), ("cve-daily.yml", "scan")} <= callers)

    def test_workflows_use_matching_pinned_images_and_matrix_checksums(self):
        grype_images = []
        workflows = {"candidate.yml": ("syft", "grype"), "cve-daily.yml": ("grype",)}
        for workflow, tools in workflows.items():
            content = (WORKFLOWS / workflow).read_text()
            for tool in tools:
                with self.subTest(workflow=workflow, tool=tool):
                    key = tool.upper()
                    version = re.search(rf"(?m)^  {key}_VERSION: ([0-9.]+)$", content)
                    image = re.search(
                        rf"(?m)^  {key}_IMAGE: (docker\.io/anchore/{tool}@sha256:[0-9a-f]{{64}}) # v([0-9.]+)$",
                        content,
                    )
                    self.assertIsNotNone(version)
                    self.assertIsNotNone(image)
                    self.assertEqual(image[2], version[1])
                    self.assertIn(f"${{{{ matrix.{tool}_sha256 }}}}", content)
                    self.assertIn(
                        f'bash release/install_anchore_tool.sh {tool} '
                        f'"${key}_VERSION" "${key}_SHA256" "${key}_IMAGE"',
                        content,
                    )
                    if tool == "grype":
                        grype_images.append(image[1])
        self.assertEqual(grype_images[0], grype_images[1])


class AnchoreInstallation(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.asset = self.root / "release.tar.gz"
        binary = self.write_executable("fixture-tool", '#!/bin/sh\nprintf "Version: %s\\n" "$IMAGE_VERSION"\n')
        with tarfile.open(self.asset, "w:gz") as archive:
            archive.add(binary, arcname="syft")
        self.checksum = hashlib.sha256(self.asset.read_bytes()).hexdigest()
        self.image = "docker.io/anchore/syft@sha256:" + "a" * 64
        self.write_executable("curl", """#!/bin/bash
echo curl >> "$CALLS"
printf '%s\\n' "${!#}" > "$RELEASE_URL"
[[ "$DOWNLOAD_STATUS" == 0 ]] || exit "$DOWNLOAD_STATUS"
while [[ "$1" != -o ]]; do shift; done
cp "$ASSET" "$2"
""")
        self.write_executable("docker", """#!/bin/bash
printf 'docker %s\\n' "$*" >> "$CALLS"
case "$1" in
    pull) (( $(grep -c '^docker pull ' "$CALLS") > PULL_FAILURES )) ;;
    create)
        (( CREATE_STATUS == 0 )) || exit "$CREATE_STATUS"
        echo test-container ;;
    cp) cp "$FIXTURE" "$3" ;;
esac
""")
        self.write_executable("sleep", '#!/bin/sh\necho "sleep $*" >> "$CALLS"\n')
        self.calls = self.root / "calls"
        self.summary = self.root / "summary"
        self.github_path = self.root / "path"
        self.github_path.touch()
        self.release_url = self.root / "release-url"
        self.installed = self.root / "tools" / "syft"
        self.env = {
            **os.environ,
            "PATH": f"{self.root}:{os.environ['PATH']}",
            "ARCH": "arm64",
            "RUNNER_TEMP": str(self.root),
            "GITHUB_PATH": str(self.github_path),
            "GITHUB_STEP_SUMMARY": str(self.summary),
            "CALLS": str(self.calls),
            "RELEASE_URL": str(self.release_url),
            "ASSET": str(self.asset),
            "FIXTURE": str(binary),
            "DOWNLOAD_STATUS": "0",
            "PULL_FAILURES": "0",
            "CREATE_STATUS": "0",
            "IMAGE_VERSION": "1.54.1",
        }

    def write_executable(self, name, content):
        path = self.root / name
        path.write_text(content)
        path.chmod(0o755)
        return path

    def install(self, checksum=None, image=None, **env):
        return subprocess.run(
            ["bash", INSTALLER, "syft", "1.54.1", checksum or self.checksum, image or self.image],
            env={**self.env, **env}, capture_output=True, text=True, timeout=10,
        )

    def test_release_asset_is_used_first(self):
        result = self.install(ANCHORE_RELEASE_BASE_URL="https://invalid.example")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.calls.read_text().splitlines(), ["curl"])
        self.assertTrue(self.installed.is_file())
        self.assertEqual(self.github_path.read_text().splitlines(), [str(self.installed.parent)])
        self.assertEqual(
            self.release_url.read_text().strip(),
            "https://github.com/anchore/syft/releases/download/v1.54.1/syft_1.54.1_linux_arm64.tar.gz",
        )
        self.assertIn("installed from GitHub releases", self.summary.read_text())

    def test_failed_download_uses_pinned_image_for_requested_platform(self):
        result = self.install(DOWNLOAD_STATUS="22")
        self.assertEqual(result.returncode, 0, result.stderr)
        download, pull, create, copy, remove = self.calls.read_text().splitlines()
        self.assertEqual([download, pull, create, remove], [
            "curl",
            f"docker pull --platform linux/arm64 {self.image}",
            f"docker create --pull never --platform linux/arm64 {self.image}",
            "docker rm test-container",
        ])
        self.assertRegex(copy, rf"^docker cp test-container:/syft {re.escape(str(self.root))}/syft\.[^/]+/syft$")
        self.assertTrue(self.installed.is_file())
        self.assertIn("::warning::syft 1.54.1 download failed (curl exit 22)", result.stderr)
        self.assertIn(f"installed from Docker Hub ({self.image})", self.summary.read_text())

    def test_amd64_timeout_uses_pinned_image_and_retries_pull(self):
        result = self.install(ARCH="amd64", DOWNLOAD_STATUS="28", PULL_FAILURES="1")
        self.assertEqual(result.returncode, 0, result.stderr)
        pull = f"docker pull --platform linux/amd64 {self.image}"
        self.assertEqual(self.calls.read_text().splitlines()[1:5], [
            pull, "sleep 5", pull, f"docker create --pull never --platform linux/amd64 {self.image}",
        ])
        self.assertIn("::warning::syft 1.54.1 download failed (curl exit 28)", result.stderr)
        self.assertTrue(self.installed.is_file())
        self.assertEqual(self.github_path.read_text().splitlines(), [str(self.installed.parent)])

    def test_pull_failure_stops_after_three_attempts(self):
        result = self.install(DOWNLOAD_STATUS="22", PULL_FAILURES="3")
        self.assertNotEqual(result.returncode, 0)
        pull = f"docker pull --platform linux/arm64 {self.image}"
        self.assertEqual(self.calls.read_text().splitlines(), ["curl", pull, "sleep 5", pull, "sleep 5", pull])
        self.assert_no_installation()

    def test_create_failure_does_not_install(self):
        result = self.install(DOWNLOAD_STATUS="22", CREATE_STATUS="125")
        self.assertEqual(result.returncode, 125)
        self.assertEqual(self.calls.read_text().splitlines(), [
            "curl",
            f"docker pull --platform linux/arm64 {self.image}",
            f"docker create --pull never --platform linux/arm64 {self.image}",
        ])
        self.assert_no_installation()

    def test_image_for_another_tool_is_rejected_before_docker(self):
        image = self.image.replace("/syft@", "/grype@")
        result = self.install(DOWNLOAD_STATUS="22", image=image)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("digest-pinned official Docker Hub image for syft", result.stderr)
        self.assertEqual(self.calls.read_text().splitlines(), ["curl"])
        self.assert_no_installation()

    def test_unsupported_architecture_stops_before_download(self):
        result = self.install(ARCH="s390x")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("Unsupported Anchore tool architecture: s390x", result.stderr)
        self.assertFalse(self.calls.exists())
        self.assert_no_installation()

    def assert_no_installation(self):
        self.assertFalse(self.installed.exists())
        self.assertFalse(self.summary.exists())
        self.assertEqual(self.github_path.read_text(), "")

    def test_wrong_image_version_is_rejected(self):
        result = self.install(DOWNLOAD_STATUS="22", IMAGE_VERSION="1.54.10")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("expected version 1.54.1, got 1.54.10", result.stderr)
        self.assertFalse(self.installed.exists())
        self.assertFalse(self.summary.exists())

    def test_unpinned_image_is_rejected_before_docker(self):
        result = self.install(DOWNLOAD_STATUS="22", image="docker.io/anchore/syft:v1.54.1")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("digest-pinned official Docker Hub image", result.stderr)
        self.assertEqual(self.calls.read_text().splitlines(), ["curl"])
        self.assertFalse(self.installed.exists())

    def test_bad_release_checksum_does_not_trigger_fallback(self):
        result = self.install(checksum="0" * 64)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("FAILED", result.stdout)
        self.assertEqual(self.calls.read_text().splitlines(), ["curl"])
        self.assertFalse(self.installed.exists())
        self.assertFalse(self.summary.exists())


if __name__ == "__main__":
    unittest.main()
