"""B1 in the Helper role (1.0.23 original): the password of an encrypted FortiOS backup after a TFTP server was not masked.

`execute backup config tftp <file> <server> [<password>]` has no login, but `_cli_secret_positions` took the password
at protocol + 4 for every protocol, so the password stayed readable in an embedded script. The same cases run against
the Core plugin in `test_configuration1_k.py`; this file goes away with the role units when the integrator removes them.
"""
from __future__ import annotations

import pytest

from netops_helper import plugin_host
from support import configuration1_cases as cases

STREAM = plugin_host.family_layer("fortinet", "disclosure.stream_redactor")


@pytest.mark.parametrize("command,expected", cases.B1_CASES)
def test_role_masks_backup_and_restore_passwords_by_protocol(command, expected):
    words = command.split()
    found = STREAM._cli_secret_positions(words, set())
    assert sorted(found) == expected
    masked = ["<M>" if index in found else word for index, word in enumerate(words)]
    assert not [word for word in masked if word.startswith("Demo")]
    for word in words:
        if word.endswith((".conf", ".txt", ".out")) or word.startswith("192.0.2."):
            assert word in masked, word


def test_tftp_backup_password_is_masked_after_the_server():
    words = ["execute", "backup", "config", "tftp", "fg.conf", "192.0.2.1", "DemoBackupPass"]
    assert STREAM._cli_secret_positions(words, set()) == {6}
    assert STREAM._cli_secret_positions(words[:-1], set()) == set()
