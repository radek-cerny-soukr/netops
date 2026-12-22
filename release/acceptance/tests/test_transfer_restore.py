"""Run in the installed image with the same mounts and privileges as the transfer fixture."""
from importlib.util import find_spec
import os
from pathlib import Path
import secrets
import tempfile
import unittest
from unittest.mock import patch


class TransferRestore(unittest.TestCase):
    @unittest.skipUnless(find_spec("transfer_fixture") and find_spec("test_import") and os.geteuid() == 0,
                         "requires the installed transfer container")
    def test_operator_restores_archive(self):
        import transfer_fixture as fixture

        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp)
            work.chmod(0o711)
            env = fixture.harness.volume(work)
            fixture.harness.command(env, "init", "--audit", "local", "--accept-local-audit")
            archive = work / "archive"
            archive.mkdir(mode=0o700)
            key = secrets.token_bytes(32)
            fixture.files.write_private(work / "backup-key", key)
            binding = dict(fixture.backup.header_identity(fixture.BACKUP), serial="FGTEXAMPLE0000001")
            fixture.backup.seal_new(archive, "old", fixture.BACKUP, key, binding)
            with patch.dict(os.environ, env), patch.object(fixture, "WORK", work):
                self.assertEqual(fixture.restore(), len(fixture.BACKUP))
            restored = work / "restored/restored"
            self.assertEqual(restored.stat().st_uid, fixture.files.UIDS["admin"])
            self.assertEqual(restored.read_bytes(), fixture.BACKUP)


if __name__ == "__main__":
    unittest.main()
