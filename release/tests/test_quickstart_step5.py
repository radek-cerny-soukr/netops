"""Exercise the handed-file commands as printed in the quickstart, offline."""
import hashlib
import os
from pathlib import Path
import re
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
QUICKSTART = (ROOT / 'docs/quickstart-1.0.md').read_text()
TEXT = QUICKSTART.split('## 5. ', 1)[1].split('## 6. ', 1)[0]
HANDED = TEXT.split('**Files handed to you.**', 1)[1].split('**Installation subset', 1)[0]
BLOCKS = re.findall(r'```sh\n(.*?)\n```', HANDED, re.S)
COMMON = ['compose.yaml', 'env.example', 'netops-1.0.17-manifest.json', 'netops-1.0.17-SHA256SUMS']
RELEASE = COMMON + ['netops-1.0.17-SHA256SUMS.sigstore.json']
KIT = COMMON + ['TESTING-KIT.md', 'netops-1.0.17-SHA256SUMS.test-sigstore.json', 'netops-test-signing.pub']


class HandedFilesTest(unittest.TestCase):
    def run_branch(self, branch, files, existing=False, missing=None, source_dir='netops-files', legacy_kit=False):
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            source = home / source_dir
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
            # The signature stub validates the chosen verification arguments and required inputs.
            (commands / 'cosign').write_text('''#!/bin/sh
case "$*" in
  *--certificate-identity*--bundle*) exit 9 ;;
  *--bundle*--certificate-identity*) test -f netops-1.0.17-SHA256SUMS.sigstore.json ;;
  *--key*--bundle*) test -f netops-test-signing.pub && test -f netops-1.0.17-SHA256SUMS.test-sigstore.json ;;
  *) exit 9 ;;
esac
''')
            sums = source / COMMON[-1]
            if sums.is_file():
                checked = COMMON[:-1] + (['TESTING-KIT.md'] if branch == 2 and not legacy_kit else [])
                sums.write_text(''.join(f'{hashlib.sha256(name.encode()).hexdigest()}  {name}\n' for name in checked))
            for f in commands.iterdir():
                f.chmod(0o755)
            env = dict(os.environ, HOME=tmp, PATH=str(commands) + ':/usr/bin:/bin')
            preparation = BLOCKS[0].replace('SOURCE="$HOME/netops-files"', f'SOURCE="$HOME/{source_dir}"')
            result = subprocess.run(['sh', '-c', preparation + '\n' + BLOCKS[branch]], env=env, cwd=home, capture_output=True, text=True)
            return result, {p.name for p in target.iterdir()}, target.stat().st_mode & 0o777

    def test_empty_directory(self):
        self.assertEqual(len(BLOCKS), 3)
        for branch, files in ((1, RELEASE), (2, KIT)):
            with self.subTest(branch=branch):
                result, copied, mode = self.run_branch(branch, files)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(copied, set(files))
                self.assertEqual(mode, 0o700)
                self.assertEqual(result.stdout.count(': OK'), 3 if branch == 1 else 4)
                if branch == 2:
                    self.assertIn('TESTING-KIT.md: OK', result.stdout)

    def test_original_kit_checks_its_three_listed_installation_files(self):
        result, copied, _ = self.run_branch(2, KIT, legacy_kit=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(copied, set(KIT))
        self.assertEqual(result.stdout.splitlines(), [f'{name}: OK' for name in COMMON[:-1]])

    def test_existing_instance_is_untouched(self):
        for branch, files in ((1, RELEASE), (2, KIT)):
            with self.subTest(branch=branch):
                result, copied, mode = self.run_branch(branch, files, existing=True)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn('nothing copied', result.stderr)
                self.assertEqual(copied, {'.env'})
                self.assertEqual(mode, 0o755)

    def test_source_can_be_set_to_the_directory_of_the_handed_files(self):
        intro = QUICKSTART.split('## Resource limits', 1)[0]
        self.assertIn('set `SOURCE` to the absolute path', intro)
        self.assertIn('SOURCE="$HOME/netops-files"', BLOCKS[0])
        for branch, files in ((1, RELEASE), (2, KIT)):
            with self.subTest(branch=branch):
                result, copied, _ = self.run_branch(branch, files, source_dir='handed files')
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(copied, set(files))

    def test_each_required_file_missing(self):
        for branch, files in ((1, RELEASE), (2, KIT)):
            for missing in files:
                with self.subTest(branch=branch, missing=missing):
                    result, copied, _ = self.run_branch(branch, files, missing=missing)
                    self.assertEqual(result.returncode, 1)
                    self.assertEqual(result.stdout, "")
                    self.assertEqual(copied, set())

    def test_swapped_branches(self):
        for branch, files in ((1, KIT), (2, RELEASE)):
            with self.subTest(branch=branch):
                result, copied, _ = self.run_branch(branch, files)
                self.assertNotEqual(result.returncode, 0)
                self.assertEqual(copied, set())


if __name__ == '__main__':
    unittest.main()
