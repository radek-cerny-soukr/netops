import importlib.util
import io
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


def run_suites(suites, extra=(), test_layers='base product tests', socket=True):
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
        if path == SOCKET:
            if not socket:
                raise FileNotFoundError(str(SOCKET))
            return os.stat('/')
        return REAL_STAT(path, *a, **k)

    with tempfile.TemporaryDirectory() as directory:
        argv = ['x', '--image', 'p', '--engine-image', 'e', '--tooling-image', 't', '--commit', 'c',
                '--output-dir', str(Path(directory) / 'out'), *extra]
        for suite in suites:
            argv += ['--suite', suite]
        with (mock.patch('sys.argv', argv), mock.patch.object(cumulative.subprocess, 'run', fake_run),
              mock.patch.object(Path, 'stat', fake_stat), mock.patch('builtins.print')):
            cumulative.main()
        timings = json.loads((Path(directory) / 'out' / 'timings.json').read_text())
        run_suites.prepared = sorted(path.name for path in (Path(directory) / 'out').iterdir()
                                     if path.is_dir())
        return seen, timings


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


class RemoteDockerContext(unittest.TestCase):
    """A Docker context without the local socket serves every suite that does not need the tooling container."""

    def test_unit_selftest_and_engine_run_without_a_local_socket(self):
        for suites, extra in ((['unit'], ['--test-image', 'tests-on-p']), (['selftest'], []),
                              (['engine-core', 'replay'], [])):
            with self.subTest(suites=suites):
                seen, timings = run_suites(suites, extra, socket=False)
                self.assertEqual([row['suite'] for row in timings['suites']], suites)
                self.assertEqual(len(seen), len(suites))
                self.assertNotIn('tooling-tmp', run_suites.prepared)
                for command in seen:
                    self.assertNotIn('--group-add', command)

    def test_only_the_selected_engine_role_gets_a_report_directory(self):
        run_suites(['engine-helper'], socket=False)
        self.assertEqual(run_suites.prepared, ['helper'])

    def test_the_root_suite_runs_without_a_local_socket(self):
        seen, timings = run_suites(['root'], socket=False)
        self.assertEqual([row['suite'] for row in timings['suites']], ['root'])
        self.assertEqual(len(seen), 1)
        self.assertIn('--network', seen[0])
        self.assertEqual(seen[0][seen[0].index('--network') + 1], 'none')
        for word in ('--group-add', '/var/run/docker.sock'):
            self.assertFalse(any(word in item for item in seen[0]), word)
        self.assertEqual(run_suites.prepared, ['tooling-tmp'])

    def test_a_suite_that_mounts_the_socket_fails_clearly_without_it(self):
        for suite in ('release', 'acceptance', 'sign'):
            with self.subTest(suite=suite), mock.patch('sys.stderr', new_callable=io.StringIO) as stderr:
                with self.assertRaises(SystemExit) as raised:
                    run_suites([suite], socket=False)
                self.assertEqual(raised.exception.code, 2)
                self.assertIn('need the local Docker socket /var/run/docker.sock', stderr.getvalue())

    def test_the_suites_with_the_socket_get_its_group(self):
        seen, _ = run_suites(['root', 'release', 'sign'])
        self.assertEqual([command.count('--group-add') for command in seen], [0, 1, 1])
        self.assertEqual(seen[1][seen[1].index('--group-add') + 1], str(os.stat('/').st_gid))

    def test_the_default_selection_keeps_every_suite(self):
        seen, timings = run_suites([], ['--test-image', 'tests-on-p'])
        self.assertEqual([row['suite'] for row in timings['suites']],
                         ['selftest', 'unit', 'engine-core', 'engine-helper', 'engine-auditor', 'engine-admin',
                          'root', 'release', 'acceptance', 'sign', 'replay'])
        self.assertEqual(len(seen), 11)
        self.assertEqual(run_suites.prepared, ['admin', 'auditor', 'core', 'helper', 'tooling-tmp'])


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
