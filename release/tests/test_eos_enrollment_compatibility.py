import hashlib
import os
import runpy
import subprocess
import tomllib
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
ADMIN = Path("components/netops-admin/src/netops_admin")
PROFILES = ADMIN / "profiles"
RELEASE = "09a3e08651ab30d48859097eef7ecde95a3f32dc"
COMPATIBILITY = ROOT / ADMIN / "eos_enrollment_1_0_15.py"


def git(*args, check=True):
    return subprocess.run(["git", "-C", str(ROOT), *args], capture_output=True, check=check)


class EosEnrollmentCompatibility(unittest.TestCase):
    def test_remove_transition_after_compatibility_release(self):
        legacy = runpy.run_path(str(COMPATIBILITY))
        version = tomllib.loads((ROOT / "pyproject.toml").read_text())["project"]["version"]
        self.assertIn(version, (legacy["LEGACY_RELEASE"], legacy["COMPATIBILITY_RELEASE"]),
                      "remove the EOS 1.0.15 compatibility path before the next release")

    def test_frozen_hashes_match_the_released_eos_binding(self):
        legacy = runpy.run_path(str(COMPATIBILITY))
        export = os.environ.get("NETOPS_1_0_15_EXPORT")
        if git("cat-file", "-e", f"{RELEASE}:pyproject.toml", check=False).returncode == 0:
            tree = git("ls-tree", "--name-only", f"{RELEASE}:{PROFILES}").stdout.decode().splitlines()
            payloads = {name: git("show", f"{RELEASE}:{PROFILES / name}").stdout
                        for name in tree if name.endswith(".json") and name != "fortios-admin-trusthost.json"}
        elif export:
            root = Path(export)
            self.assertEqual(tomllib.loads((root / "pyproject.toml").read_text())["project"]["version"],
                             legacy["LEGACY_RELEASE"])
            payloads = {path.name: path.read_bytes() for path in (root / PROFILES).glob("*.json")
                        if path.name != "fortios-admin-trusthost.json"}
        else:
            self.skipTest("requires full Git history or NETOPS_1_0_15_EXPORT from tag v1.0.15")
        self.assertEqual({name: hashlib.sha256(data).hexdigest() for name, data in payloads.items()},
                         legacy["PROFILE_HASHES"])


if __name__ == "__main__":
    unittest.main()
