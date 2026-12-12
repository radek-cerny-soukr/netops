import importlib.util
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
SPEC = importlib.util.spec_from_file_location('cumulative_regression', ROOT / 'release/cumulative_regression.py')
cumulative = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(cumulative)
SOCKET = Path('/var/run/docker.sock')
REAL_STAT = Path.stat


def run_suites(suites, extra=(), test_layers='base product tests'):
    """Capture Docker commands and read the timings written by main()."""
    seen = []

    def fake_run(command, **_):
        if command[:3] == ['docker', 'image', 'inspect']:
            layers = {'p': 'base product', 'tests-on-p': test_layers}
            image = command[-1]
            return mock.Mock(returncode=0, stdout=f'{image}-id {layers[image]}\n')
        seen.append(command)
        return mock.Mock(returncode=0)

    def fake_stat(path, *a, **k):
        return os.stat('/') if path == SOCKET else REAL_STAT(path, *a, **k)

    with tempfile.TemporaryDirectory() as directory:
        argv = ['x', '--image', 'p', '--engine-image', 'e', '--tooling-image', 't', '--commit', 'c',
                '--output-dir', str(Path(directory) / 'out'), *extra]
        for suite in suites:
            argv += ['--suite', suite]
        with (mock.patch('sys.argv', argv), mock.patch.object(cumulative.subprocess, 'run', fake_run),
              mock.patch.object(Path, 'stat', fake_stat), mock.patch('builtins.print')):
            cumulative.main()
        return seen, json.loads((Path(directory) / 'out' / 'timings.json').read_text())


class EngineTemporaryStorage(unittest.TestCase):
    def test_every_engine_role_and_replay_gets_two_gibibytes_of_pytmp(self):
        seen, _ = run_suites(['engine-core', 'engine-helper', 'engine-auditor', 'engine-admin', 'replay'])
        self.assertEqual(len(seen), 5)
        for command in seen:
            with self.subTest(command=command[-3:]):
                mounts = [command[i + 1] for i, word in enumerate(command) if word == '--tmpfs']
                pytmp = [m for m in mounts if m.startswith('/pytmp:')]
                self.assertEqual(len(pytmp), 1, mounts)
                self.assertIn('size=2g', pytmp[0].split(','))
                self.assertEqual(command[command.index('--memory') + 1], '2g')

    def test_no_pytmp_tmpfs_is_smaller_than_two_gibibytes(self):
        text = (ROOT / 'release/cumulative_regression.py').read_text()
        self.assertNotIn('/pytmp:rw,nosuid,nodev,exec,size=512m', text)


class InstalledUnitTests(unittest.TestCase):
    def test_unit_runs_in_the_test_image_and_selftest_in_the_product_image(self):
        seen, timings = run_suites(['selftest', 'unit'], ['--test-image', 'tests-on-p'])
        self.assertEqual(seen[0][-2:], ['p', 'selftest'])
        self.assertIn('tests-on-p-id', seen[1])
        self.assertEqual(timings['test_image'], 'tests-on-p-id')
        self.assertNotIn('p', seen[1])
        self.assertEqual(seen[1][-6:], ['-m', 'unittest', 'discover', '-s', '/opt/netops/tests', '-v'])

    def test_unused_test_image_is_not_recorded_as_verified(self):
        _, timings = run_suites(['selftest'], ['--test-image', 'tests-on-p'])
        self.assertIsNone(timings['test_image'])

    def test_unit_without_a_test_image_is_refused(self):
        with mock.patch('sys.stderr'), self.assertRaises(SystemExit):
            run_suites(['unit'])

    def test_unit_requires_every_product_layer_in_order_and_an_extra_layer(self):
        for layers in ('base other tests', 'product base tests', 'base product', 'base'):
            with self.subTest(layers=layers):
                with mock.patch('sys.stderr'), self.assertRaises(SystemExit) as exc:
                    run_suites(['unit'], ['--test-image', 'tests-on-p'], layers)
                self.assertEqual(exc.exception.code, 2)

    def test_default_suites_also_refuse_an_unrelated_test_image(self):
        with mock.patch('sys.stderr'), self.assertRaises(SystemExit):
            run_suites([], ['--test-image', 'tests-on-p'], 'base other tests')


if __name__ == '__main__':
    unittest.main()
