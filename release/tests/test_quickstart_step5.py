"""Exercise the handed-file commands as printed in the quickstart and in the kit instructions, offline."""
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
KIT_TEXT = (ROOT / 'release/TESTING-KIT.md').read_text().replace('<VERSION>', '1.0.19')
KIT_STEP = KIT_TEXT.split('## Step 5 of the quickstart with the kit', 1)[1].split('\n## ', 1)[0]
KIT_BLOCKS = re.findall(r'```sh\n(.*?)\n```', KIT_STEP, re.S)
COMMON = ['compose.yaml', 'env.example', 'netops-1.0.19-manifest.json', 'netops-1.0.19-SHA256SUMS']
RELEASE = COMMON + ['netops-1.0.19-SHA256SUMS.sigstore.json']
KIT = COMMON + ['TESTING-KIT.md', 'netops-1.0.19-SHA256SUMS.test-sigstore.json', 'netops-test-signing.pub']


class HandedFilesTest(unittest.TestCase):
    def run_branch(self, branch, files, existing=False, missing=None, source_dir='netops-files', source=True, legacy_kit=False):
        """Run the release path of the quickstart (branch 1) or the kit path of TESTING-KIT.md (branch 2)."""
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            directory = home / source_dir
            directory.mkdir()
            for name in files:
                if name != missing:
                    (directory / name).write_text(name)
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
  *--bundle*--certificate-identity*) test -f netops-1.0.19-SHA256SUMS.sigstore.json ;;
  *--key*--bundle*) test -f netops-test-signing.pub && test -f netops-1.0.19-SHA256SUMS.test-sigstore.json ;;
  *) exit 9 ;;
esac
''')
            sums = directory / COMMON[-1]
            if sums.is_file():
                checked = COMMON[:-1] + (['TESTING-KIT.md'] if branch == 2 and not legacy_kit else [])
                sums.write_text(''.join(f'{hashlib.sha256(name.encode()).hexdigest()}  {name}\n' for name in checked))
            for f in commands.iterdir():
                f.chmod(0o755)
            env = dict(os.environ, HOME=tmp, PATH=str(commands) + ':/usr/bin:/bin')
            env.pop('SOURCE', None)
            if source:
                env['SOURCE'] = str(directory)
            if branch == 1:
                script = BLOCKS[0] + '\n' + BLOCKS[1]
            else:
                script = KIT_BLOCKS[0] + ' &&\n' + KIT_BLOCKS[1]
            result = subprocess.run(['sh', '-c', script], env=env, cwd=home, capture_output=True, text=True)
            return result, {p.name for p in target.iterdir()}, target.stat().st_mode & 0o777

    def test_one_path_for_each_kind_of_handed_files(self):
        # The quickstart has the preparation and release block; a kit follows only its TESTING-KIT.md.
        self.assertEqual(len(BLOCKS), 2)
        self.assertNotIn('netops-test-signing.pub', HANDED.split('**Pre-publication test kits.**', 1)[0])
        kit = HANDED.split('**Pre-publication test kits.**', 1)[1]
        self.assertNotIn('```', kit)
        self.assertIn('**Step 5 of the quickstart with the kit**', kit)
        self.assertIn('verification 2', kit)
        # TESTING-KIT: the key fingerprint precedes the step; the step holds the copy and both verifications.
        self.assertEqual(len(KIT_BLOCKS), 3)
        self.assertTrue(KIT_BLOCKS[0].startswith(': "${SOURCE:?'), KIT_BLOCKS[0])
        self.assertIn('--key netops-test-signing.pub', KIT_BLOCKS[1])
        self.assertIn('--certificate-identity', KIT_BLOCKS[2])
        self.assertNotIn('prepare_netops', KIT_STEP)

    def test_empty_directory(self):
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
        # The original 1.0.15 kit lists no checksum of TESTING-KIT.md; verification 1 names that exception.
        verification = KIT_STEP.split('**1. Test signature (must pass).**', 1)[1].split('**2. Release signature', 1)[0]
        self.assertIn('The original 1.0.15 kit predates the checksum for `TESTING-KIT.md`.', verification)
        self.assertIn('require `OK` for `compose.yaml`, `env.example` and `netops-1.0.15-manifest.json`', verification)
        self.assertIn('For the original 1.0.15 kit, see the exception in verification 1 there.',
                      HANDED.split('**Pre-publication test kits.**', 1)[1])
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

    def test_source_set_by_the_user_is_kept(self):
        intro = QUICKSTART.split('## Resource limits', 1)[0]
        self.assertIn('set `SOURCE` to the absolute path', intro)
        for block in BLOCKS + KIT_BLOCKS:
            self.assertNotRegex(block, r'(?m)^\s*SOURCE=')
        for branch, files in ((1, RELEASE), (2, KIT)):
            with self.subTest(branch=branch):
                result, copied, _ = self.run_branch(branch, files, source_dir='handed files')
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(copied, set(files))

    def test_unset_source_stops_with_a_message(self):
        for branch, files, message in ((1, RELEASE, 'Set SOURCE to the directory of the handed files'),
                                       (2, KIT, 'Set SOURCE to the kit directory')):
            with self.subTest(branch=branch):
                result, copied, mode = self.run_branch(branch, files, source=False)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(message, result.stderr)
                self.assertEqual(copied, set())
                self.assertEqual(mode, 0o755)

    def test_each_required_file_missing(self):
        for branch, files in ((1, RELEASE), (2, KIT)):
            for missing in files:
                with self.subTest(branch=branch, missing=missing):
                    result, copied, _ = self.run_branch(branch, files, missing=missing)
                    self.assertEqual(result.returncode, 1)
                    self.assertEqual(result.stdout, "")
                    self.assertIn(f'/netops-files/{missing} is missing; nothing copied', result.stderr)
                    self.assertEqual(copied, set())

    def test_swapped_branches(self):
        for branch, files in ((1, KIT), (2, RELEASE)):
            with self.subTest(branch=branch):
                result, copied, _ = self.run_branch(branch, files)
                self.assertNotEqual(result.returncode, 0)
                self.assertEqual(copied, set())


if __name__ == '__main__':
    unittest.main()
