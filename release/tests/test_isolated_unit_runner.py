"""release/run_isolated_unit.sh starts the installed test module as PID 1, root, with a serve argument."""
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

SCRIPT = Path(__file__).resolve().parents[1] / "run_isolated_unit.sh"


class IsolatedUnitRunner(unittest.TestCase):
    def command(self, *arguments):
        with tempfile.TemporaryDirectory() as directory:
            docker = Path(directory) / "docker"
            docker.write_text("#!/bin/bash\nprintf '%s\\0' \"$@\"\n", encoding="utf-8")
            docker.chmod(0o700)
            result = subprocess.run(["bash", str(SCRIPT), *arguments], capture_output=True, text=True, timeout=30,
                                    env=dict(os.environ, PATH=directory + os.pathsep + os.environ["PATH"]))
        return result

    def test_the_default_module_runs_as_root_with_the_capabilities_of_the_start_and_a_serve_argument(self):
        result = self.command("image-id")
        self.assertEqual(result.returncode, 0, result.stderr)
        words = result.stdout.split("\0")[:-1]
        self.assertEqual(words[:2], ["run", "--rm"])
        self.assertEqual(words[words.index("--user") + 1], "0:0")
        self.assertEqual(words[words.index("--network") + 1], "none")
        self.assertIn("--read-only", words)
        self.assertIn("no-new-privileges", words)
        self.assertEqual(words[words.index("--cap-drop") + 1], "ALL")
        self.assertEqual(sorted(words[index + 1] for index, word in enumerate(words) if word == "--cap-add"),
                         ["CHOWN", "DAC_OVERRIDE", "FOWNER", "SETGID", "SETPCAP", "SETUID"])
        self.assertEqual(words[words.index("--entrypoint") + 1], "python")
        # python is the entrypoint (PID 1); the program is followed by "serve" and the module names
        program = words.index("-c") + 1
        self.assertEqual(words[program + 1:], ["serve", "test_admin_running_enrollment"])
        self.assertIn("result.skipped", words[program])
        self.assertIn("image-id", words[:words.index("-B")])

    def test_modules_are_passed_and_a_missing_image_is_refused(self):
        result = self.command("image-id", "test_a", "test_b")
        self.assertEqual(result.stdout.split("\0")[-3:-1], ["test_a", "test_b"])
        self.assertEqual(self.command().returncode, 2)

    def test_exact_methods_keep_the_same_isolation_and_use_the_sibling_runner(self):
        names = ["test_one.First.test_a", "test_two.Second.test_b"]
        normal = self.command("image-id").stdout.split("\0")[:-1]
        result = self.command("image-id", "--exact", *names)
        self.assertEqual(result.returncode, 0, result.stderr)
        words = result.stdout.split("\0")[:-1]
        self.assertEqual(words[:3], ["run", "--rm", "-i"])
        self.assertEqual(words[3:words.index("-B")], normal[2:normal.index("-B")])
        self.assertEqual(words[words.index("-B"):], ["-B", "-", "serve", "image-id", *names])
        self.assertEqual(self.command("image-id", "--exact").returncode, 2)


if __name__ == "__main__":
    unittest.main()
