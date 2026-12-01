"""Exercise the handed-file commands as printed in the quickstart, offline."""
import os
from pathlib import Path
import re
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
TEXT = (ROOT / 'docs/quickstart-1.0.md').read_text().split('## 5. ', 1)[1].split('## 6. ', 1)[0]
HANDED = TEXT.split('**Files handed to you.**', 1)[1].split('**Installation subset', 1)[0]
BLOCKS = re.findall(r'```sh\n(.*?)\n```', HANDED, re.S)
COMMON = ['compose.yaml', 'env.example', 'netops-1.0.15-manifest.json', 'netops-1.0.15-SHA256SUMS']
RELEASE = COMMON + ['netops-1.0.15-SHA256SUMS.sigstore.json']
KIT = COMMON + ['TESTING-KIT.md', 'netops-1.0.15-SHA256SUMS.test-sigstore.json', 'netops-test-signing.pub']


class HandedFilesTest(unittest.TestCase):
    def run_branch(self, branch, files, existing=False, missing=None):
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            source = home / 'netops-files'
            source.mkdir()
            for name in files:
                if name != missing:
                    (source / name).write_text(name)
            target = home / 'netops'
            target.mkdir(mode=0o755)
            target.chmod(0o755)
            if existing:
                (target / '.env').write_text('existing')
            commands = home / 'bin'
            commands.mkdir()
            # Stubs validate the chosen verification arguments and required inputs.
            (commands / 'cosign').write_text('''#!/bin/sh
case "$*" in
  *--certificate-identity*--bundle*) exit 9 ;;
  *--bundle*--certificate-identity*) test -f netops-1.0.15-SHA256SUMS.sigstore.json ;;
  *--key*--bundle*) test -f netops-test-signing.pub && test -f netops-1.0.15-SHA256SUMS.test-sigstore.json ;;
  *) exit 9 ;;
esac
''')
            (commands / 'sha256sum').write_text('''#!/bin/sh
[ "$*" = "-c --ignore-missing netops-1.0.15-SHA256SUMS" ] || exit 1
for f in compose.yaml env.example netops-1.0.15-manifest.json; do
  test -f "$f" || exit 1
  echo "$f: OK"
done
''')
            for f in commands.iterdir():
                f.chmod(0o755)
            env = dict(os.environ, HOME=tmp, PATH=str(commands) + ':/usr/bin:/bin')
            result = subprocess.run(['sh', '-c', BLOCKS[0] + '\n' + BLOCKS[branch]], env=env, cwd=home, capture_output=True, text=True)
            return result, {p.name for p in target.iterdir()}, target.stat().st_mode & 0o777

    def test_empty_directory(self):
        self.assertEqual(len(BLOCKS), 3)
        for branch, files in ((1, RELEASE), (2, KIT)):
            with self.subTest(branch=branch):
                result, copied, mode = self.run_branch(branch, files)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(copied, set(files))
                self.assertEqual(mode, 0o700)
                self.assertEqual(result.stdout.count(': OK'), 3)

    def test_existing_instance_is_untouched(self):
        for branch, files in ((1, RELEASE), (2, KIT)):
            with self.subTest(branch=branch):
                result, copied, mode = self.run_branch(branch, files, existing=True)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn('nothing copied', result.stderr)
                self.assertEqual(copied, {'.env'})
                self.assertEqual(mode, 0o755)

    def test_each_required_file_missing(self):
        for branch, files in ((1, RELEASE), (2, KIT)):
            for missing in files:
                with self.subTest(branch=branch, missing=missing):
                    result, copied, _ = self.run_branch(branch, files, missing=missing)
                    self.assertNotEqual(result.returncode, 0)
                    self.assertEqual(copied, set())

    def test_swapped_branches(self):
        for branch, files in ((1, KIT), (2, RELEASE)):
            with self.subTest(branch=branch):
                result, copied, _ = self.run_branch(branch, files)
                self.assertNotEqual(result.returncode, 0)
                self.assertEqual(copied, set())


if __name__ == '__main__':
    unittest.main()
