"""release/apk_pins.py against APKINDEX fixtures (no network): a present pin passes, a missing pin fails."""
import gzip
import io
import subprocess
import sys
import tarfile
import tempfile
import unittest
from pathlib import Path

RELEASE = Path(__file__).resolve().parents[1]
FIXTURES = Path(__file__).resolve().parent / "fixtures" / "apk-pins"
TOOL = RELEASE / "apk_pins.py"
sys.path.insert(0, str(RELEASE))

import apk_pins  # noqa: E402


def index_archive(text):
    """APKINDEX.tar.gz as Alpine publishes it: a gzip member with the signature, then one with the index."""
    signature = b"fixture"
    info = tarfile.TarInfo(".SIGN.RSA.fixture.rsa.pub")
    info.size = len(signature)
    # The signature member is a tar header and data without the end-of-archive blocks.
    head = info.tobuf(format=tarfile.USTAR_FORMAT) + signature + bytes(-len(signature) % 512)
    body = io.BytesIO()
    with tarfile.open(fileobj=body, mode="w", format=tarfile.USTAR_FORMAT) as archive:
        data = text.encode()
        info = tarfile.TarInfo("APKINDEX")
        info.size = len(data)
        archive.addfile(info, io.BytesIO(data))
    return gzip.compress(head) + gzip.compress(body.getvalue())


class ApkPinsTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = Path(tmp.name)

    def run_tool(self, replace=None, dockerfile=FIXTURES / "Dockerfile"):
        args = [sys.executable, "-B", str(TOOL), "--dockerfile", str(dockerfile)]
        for arch in apk_pins.ARCHES:
            text = (FIXTURES / f"APKINDEX-{arch}").read_text(encoding="utf-8")
            if replace and replace[0] == arch:
                self.assertIn(replace[1], text)
                text = text.replace(replace[1], replace[2])
            path = self.tmp / f"APKINDEX-{arch}.tar.gz"
            path.write_bytes(index_archive(text))
            args += ["--index", f"{arch}={path}"]
        return subprocess.run(args, capture_output=True, text=True, timeout=60)

    def test_present_pins_pass_for_every_architecture(self):
        proc = self.run_tool()
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn("OK x86_64 busybox~1.37.0 -> 1.37.0-r35", proc.stdout)
        self.assertIn("OK aarch64 busybox~1.37.0 -> 1.37.0-r32", proc.stdout)
        self.assertIn("OK aarch64 sqlite-libs~3.54.1 -> 3.54.1-r0", proc.stdout)
        self.assertIn("OK x86_64 musl-dev=1.2.6-r3 -> 1.2.6-r3", proc.stdout)
        self.assertIn("OK 5 pins x 2 architectures", proc.stdout)  # the comment with apk add is no pin

    def test_missing_version_on_one_architecture_fails(self):
        # arm64 only: the branch moved to a new upstream version, the pinned 1.37.0 has no revision left.
        proc = self.run_tool(replace=("aarch64", "V:1.37.0-r32", "V:1.38.0-r0"))
        self.assertEqual(proc.returncode, 1, proc.stdout + proc.stderr)
        self.assertIn("MISSING aarch64 busybox~1.37.0 (index: 1.38.0-r0)", proc.stdout)
        self.assertIn("OK x86_64 busybox~1.37.0 -> 1.37.0-r35", proc.stdout)
        self.assertIn("FAIL 1 pin(s) without a matching version", proc.stdout)

    def test_fuzzy_pin_matches_whole_version_components_only(self):
        proc = self.run_tool(replace=("x86_64", "V:1.37.0-r35", "V:1.37.01-r1"))
        self.assertEqual(proc.returncode, 1, proc.stdout + proc.stderr)
        self.assertIn("MISSING x86_64 busybox~1.37.0 (index: 1.37.01-r1)", proc.stdout)

    def test_missing_exact_revision_fails(self):
        proc = self.run_tool(replace=("x86_64", "V:1.2.6-r3", "V:1.2.6-r4"))
        self.assertEqual(proc.returncode, 1, proc.stdout + proc.stderr)
        self.assertIn("MISSING x86_64 musl-dev=1.2.6-r3 (index: 1.2.6-r4)", proc.stdout)

    def test_unpinned_package_fails(self):
        dockerfile = self.tmp / "Dockerfile"
        dockerfile.write_text((FIXTURES / "Dockerfile").read_text(encoding="utf-8").replace("gcc~15.2.0", "gcc"))
        proc = self.run_tool(dockerfile=dockerfile)
        self.assertEqual(proc.returncode, 1, proc.stdout + proc.stderr)
        self.assertIn("UNPINNED x86_64 gcc", proc.stdout)

    def test_product_dockerfile_pins_every_apk_package(self):
        branch, pins = apk_pins.read_dockerfile(apk_pins.DOCKERFILE.read_text(encoding="utf-8"))
        self.assertRegex(branch, r"^\d+\.\d+$")
        self.assertEqual([pin for pin in pins if not pin[1]], [])
        self.assertIn(("busybox", "~", "1.37.0"), pins)


if __name__ == "__main__":
    unittest.main()
