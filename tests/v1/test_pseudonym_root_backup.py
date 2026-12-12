"""The pseudonym root survives the documented backup and restore into a clean instance.

The backup and restore run the commands of the quickstart blocks B2 and R2 on a state directory
(manifest program, ``tar -C <state> -cpf - .`` and ``tar -C <target> -xpf -`` into an empty target,
manifest comparison); only the container path ``/var/lib/netops`` is replaced by the test directory.
The state is created by the real ``init``; pseudonyms are computed by fresh interpreters, as a restarted
Helper would. A state of the previous release has no root: the real start bootstrap (``bootstrap.serve``)
creates it before any role process starts and before the bootstrap drops its privileges.
"""
import argparse
import contextlib
import io
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import MagicMock, patch

from netops import bootstrap, certificates, gateway, init, state as state_module
from netops.files import UIDS, write_private
from netops_core import pseudonym
import state_key_support

setUpModule, tearDownModule = state_key_support.module_fixture()

QUICKSTART = Path(__file__).resolve().parents[2] / "docs" / "quickstart-1.0.md"
CONTAINER_STATE = "/var/lib/netops"
# The manifest program of the quickstart blocks B2 and R2 (compared with the guide when it is present).
STATE_MANIFEST = '''import hashlib
import json
import stat
from pathlib import Path

base = Path("/var/lib/netops")
rows = []
for path in [base, *sorted(base.rglob("*"))]:
    info = path.lstat()
    regular = stat.S_ISREG(info.st_mode)
    assert regular or stat.S_ISDIR(info.st_mode)
    assert not regular or info.st_nlink == 1
    digest = None
    if regular:
        with path.open("rb") as stream:
            digest = hashlib.file_digest(stream, "sha256").hexdigest()
    rows.append([path.relative_to(base).as_posix(), info.st_uid, info.st_gid,
                 stat.S_IMODE(info.st_mode), info.st_size if regular else None, digest])
print(json.dumps(rows, separators=(",", ":")))'''
BACKUP_TAR = "--entrypoint tar netops -C /var/lib/netops -cpf - . < /dev/null > \"$BACKUP_FILE\""
RESTORE_TAR = "--entrypoint tar netops -C /var/lib/netops -xpf - < \"$BACKUP_FILE\""
NAME = "SYNTHETIC-FAILED-LOGIN-NAME"


def run(arguments, **options):
    return subprocess.run(arguments, check=True, timeout=120, **options)


def child_pseudonym(root):
    program = "import sys; from netops_core import pseudonym; print(pseudonym.user_pseudonym(sys.argv[1], sys.argv[2]))"
    environment = dict(os.environ, PYTHONPATH=os.pathsep.join(path for path in sys.path if path))
    result = run([sys.executable, "-B", "-c", program, NAME, str(root)], capture_output=True, text=True, env=environment)
    return result.stdout.strip()


def manifest(state):
    program = STATE_MANIFEST.replace('Path("' + CONTAINER_STATE + '")', "Path(" + repr(str(state)) + ")")
    return run([sys.executable, "-B", "-c", program], capture_output=True).stdout


class PseudonymRootBackup(unittest.TestCase):
    def setUp(self):
        self.stack = contextlib.ExitStack()
        self.addCleanup(self.stack.close)
        self.directory = Path(self.stack.enter_context(tempfile.TemporaryDirectory()))
        self.stack.enter_context(patch.dict(UIDS, {role: os.geteuid() for role in UIDS}))
        self.stack.enter_context(patch.dict(os.environ, {"NETOPS_BIND_IP": "127.0.0.1", "NETOPS_PORT": "8443",
                                                         "NETOPS_SERVER_NAME": "pseudonym.example.invalid"}))

    def initialize(self, name):
        state = self.directory / name
        state.mkdir(mode=0o700)

        def prepare():
            for role in UIDS:
                (state / role).mkdir(mode=0o700)

        arguments = argparse.Namespace(audit="local", accept_local_audit=True, syslog_host=None, syslog_port=6514,
                                       disable_admin=False, audit_budget=268435456)
        with contextlib.ExitStack() as stack:
            stack.enter_context(patch.object(init, "STATE", state))
            stack.enter_context(patch.object(init, "prepare", prepare))
            stack.enter_context(patch.object(init, "demote", lambda uid: None))
            stack.enter_context(patch.object(certificates, "DIRECTORY", state / "gateway"))
            stack.enter_context(contextlib.redirect_stdout(io.StringIO()))
            stack.enter_context(patch.object(init.os, "geteuid", return_value=0))
            self.assertEqual(init.initialize(arguments), 0)
        return state

    def backup_and_restore(self, source):
        backup = self.directory / "netops-state.tar"
        source_manifest = manifest(source)
        with open(backup, "xb") as stream:
            run(["tar", "-C", str(source), "-cpf", "-", "."], stdout=stream, stdin=subprocess.DEVNULL)
        target = self.directory / "restored"
        target.mkdir(mode=0o700)
        self.assertFalse(any(target.iterdir()))
        with open(backup, "rb") as stream:
            run(["tar", "-C", str(target), "-xpf", "-"], stdin=stream)
        self.assertEqual(manifest(target), source_manifest)
        return target

    def test_quickstart_blocks_are_the_ones_exercised(self):
        if not QUICKSTART.exists():
            self.skipTest("the guide is not part of the installed tests")
        guide = QUICKSTART.read_text(encoding="utf-8")
        self.assertEqual(guide.count("STATE_MANIFEST='" + STATE_MANIFEST + "'"), 2)
        self.assertIn(BACKUP_TAR, guide)
        self.assertIn(RESTORE_TAR, guide)

    def test_init_creates_a_private_root_and_restore_keeps_pseudonyms(self):
        source = self.initialize("source")
        root = source / "helper" / pseudonym.ROOT_FILE
        info = root.lstat()
        self.assertTrue(stat.S_ISREG(info.st_mode))
        self.assertEqual((stat.S_IMODE(info.st_mode), info.st_size, info.st_uid), (0o600, 32, UIDS["helper"]))
        before = child_pseudonym(root)
        self.assertRegex(before, r"^user#[0-9a-f]{8}$")
        self.assertEqual(pseudonym.load_key(root).source, pseudonym.ROOT_FILE_SOURCE)
        restored = self.backup_and_restore(source)
        self.assertEqual(child_pseudonym(restored / "helper" / pseudonym.ROOT_FILE), before)
        # A new instance gets its own root: the pseudonyms above come from the restored state.
        other = self.initialize("other")
        self.assertNotEqual(child_pseudonym(other / "helper" / pseudonym.ROOT_FILE), before)

    def test_state_without_root_creates_it_on_first_use_and_restore_keeps_it(self):
        source = self.initialize("source")
        root = source / "helper" / pseudonym.ROOT_FILE
        root.unlink()  # state of a release without the root
        first = child_pseudonym(root)
        self.assertEqual(stat.S_IMODE(root.lstat().st_mode), 0o600)
        self.assertEqual(child_pseudonym(root), first)
        restored = self.backup_and_restore(source)
        self.assertEqual(child_pseudonym(restored / "helper" / pseudonym.ROOT_FILE), first)

    def start(self, state):
        """The start bootstrap up to the role processes; records whether the root exists at each step."""
        root = state / "helper" / pseudonym.ROOT_FILE
        events = []
        runtime = self.directory / ("runtime-" + state.name)
        runtime.mkdir(exist_ok=True)

        def spawn(arguments, **options):
            events.append(("spawn " + arguments[-1], root.exists()))
            child = MagicMock()
            child.pid = 2 ** 22 + len(events)
            return child

        opened = []
        original_open = os.open

        def tracked_open(path, *args, **kwargs):
            descriptor = original_open(path, *args, **kwargs)
            if Path(path) == state / "gateway" / "instance.lock":
                opened.append(descriptor)
            return descriptor

        with contextlib.ExitStack() as stack:
            # The instance lock is released when the started process exits; here the test closes it.
            stack.callback(lambda: [os.close(descriptor) for descriptor in opened])
            stack.enter_context(patch.object(bootstrap.os, "open", side_effect=tracked_open))
            for module in (bootstrap, init):
                stack.enter_context(patch.object(module, "STATE", state))
            stack.enter_context(patch.object(bootstrap, "RUNTIME", runtime))
            stack.enter_context(patch.object(certificates, "DIRECTORY", state / "gateway"))
            # Root-only steps: directory ownership, dropping privileges and the role processes.
            stack.enter_context(patch.object(bootstrap, "prepare"))
            stack.enter_context(patch.object(bootstrap, "demote", side_effect=lambda uid, *rest: events.append(("demote", root.exists()))))
            stack.enter_context(patch.object(bootstrap, "role_environment"))
            stack.enter_context(patch.object(bootstrap.subprocess, "Popen", side_effect=spawn))
            stack.enter_context(patch.object(bootstrap.os, "kill"))
            stack.enter_context(patch.object(bootstrap, "stop_requested", return_value=False))
            serving = stack.enter_context(patch.object(gateway, "serve"))
            bootstrap.serve()
        return events, serving

    def test_start_of_a_previous_release_state_without_root_creates_it_before_the_roles(self):
        source = self.initialize("source")
        root_name = Path("helper") / pseudonym.ROOT_FILE
        (source / root_name).unlink()  # the previous release has no root
        config = source / "gateway" / "config.json"
        previous = state_module.STATE_PREDECESSORS[state_module.__version__]
        settings = json.loads(config.read_bytes())
        write_private(config, json.dumps(dict(settings, product_version=previous)).encode(), UIDS["gateway"], replace=True)
        restored = self.backup_and_restore(source)
        root = restored / root_name
        self.assertFalse(os.path.lexists(root))
        events, serving = self.start(restored)
        self.assertEqual(serving.call_args.kwargs, {"upgraded_from": previous})
        # Created by the bootstrap before the Helper and the other roles start and before demote.
        self.assertEqual(events, [("spawn helper", True), ("spawn auditor", True), ("spawn admin", True), ("demote", True)])
        info = root.lstat()
        self.assertTrue(stat.S_ISREG(info.st_mode))
        self.assertEqual((stat.S_IMODE(info.st_mode), info.st_size, info.st_uid, info.st_nlink), (0o600, 32, UIDS["helper"], 1))
        self.assertEqual([item.name for item in root.parent.iterdir() if item.name.startswith(".netops-")], [])
        created = root.read_bytes()
        first = child_pseudonym(root)
        self.assertRegex(first, r"^user#[0-9a-f]{8}$")
        self.assertEqual(pseudonym.load_key(root).source, pseudonym.ROOT_FILE_SOURCE)
        # A restart keeps the root and the pseudonyms; the backup of the started state carries it.
        self.start(restored)
        self.assertEqual(root.read_bytes(), created)
        self.assertEqual(child_pseudonym(root), first)
        self.assertEqual(manifest(restored).count(b'"helper/' + pseudonym.ROOT_FILE.encode() + b'"'), 1)

    def test_start_keeps_an_existing_root(self):
        source = self.initialize("source")
        root = source / "helper" / pseudonym.ROOT_FILE
        created = root.read_bytes()
        before = child_pseudonym(root)
        events, serving = self.start(source)
        self.assertEqual(serving.call_args.kwargs, {})
        self.assertEqual(root.read_bytes(), created)
        self.assertEqual(child_pseudonym(root), before)


if __name__ == "__main__":
    unittest.main()
