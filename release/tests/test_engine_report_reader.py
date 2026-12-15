"""The retained engine reports are read by the account that wrote them (docs/testing-1.0.md)."""
from pathlib import Path
import re
import unittest

ROOT = Path(__file__).resolve().parents[2]


class RetainedReportReader(unittest.TestCase):
    def setUp(self):
        text = (ROOT / "docs" / "testing-1.0.md").read_text(encoding="utf-8")
        blocks = [block for block in re.findall(r"```sh\n(.*?)```", text, re.S) if "$role-pytmp" in block]
        self.assertEqual(len(blocks), 1)
        self.block = blocks[0]
        self.lines = self.block.splitlines()
        self.writer = next(line for line in self.lines if "--role \"$role\"" in line)
        self.reader = next(line for line in self.lines if "--entrypoint sh" in line)
        dockerfile = (ROOT / "release" / "engine-regression.Dockerfile").read_text(encoding="utf-8")
        self.image_user = re.findall(r"(?m)^USER (\d+):(\d+)$", dockerfile)[-1]

    def test_the_writer_runs_as_the_user_of_the_image_and_the_reader_as_the_same_account(self):
        self.assertNotIn("--user", self.writer)
        self.assertEqual(self.image_user, ("51999", "51999"))
        self.assertIn("engine_user=\"$(docker image inspect -f '{{.Config.User}}' netops-engine-tests)\"", self.lines)
        self.assertIn('--user "$engine_user"', self.reader)
        self.assertNotIn("51000", self.block)

    def test_the_reader_opens_every_report_below_the_private_directories(self):
        self.assertIn('find /pytmp -name "*.xml" -exec head -c 1 {} +', self.reader)
        self.assertIn('test -n "$list"', self.reader)
        self.assertIn("set -e", self.reader)


if __name__ == "__main__":
    unittest.main()
