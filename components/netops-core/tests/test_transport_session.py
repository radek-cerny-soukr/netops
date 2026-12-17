import os
import re
import tempfile
from pathlib import Path

import pytest

from netops_core import session, transport_session as transport
from netops_core.target_lock import target_lock
from test_session import HOST, HOST_KEY_LINE, LOGIN, PORT, PtySpawn, key_credential
from test_target_lock import _pin


def test_session_imports_share_one_transport():
    assert session.Session is transport.Session
    assert session.SessionError is transport.SessionError
    assert session.argv is transport.argv


def test_interactive_session_releases_workspace_and_target_on_cancellation(tmp_path, monkeypatch):
    monkeypatch.delenv("NETOPS_TARGET_LOCK_DIR", raising=False)
    monkeypatch.setattr(tempfile, "tempdir", str(tmp_path))
    spawn = PtySpawn()
    pin = _pin(7)
    with pytest.raises(session.SessionError, match="read cancelled") as failure:
        with target_lock(pin):
            with transport.Session(HOST, PORT, LOGIN, key_credential(), HOST_KEY_LINE, spawn=spawn) as shell:
                workspace = Path(shell.workspace())
                assert workspace.is_dir()
                assert shell.expect(("login:", "Please"), 5) == (1, b"Please")
                assert shell.expect("login: ", 5) == (0, b" login: ")
                shell.send("user")
                assert shell.expect("password : ", 5)[1].endswith(b"password : ")
                transport.terminal_ready(shell._fd, read=True, timeout=1, cancelled=lambda: True)
    assert failure.value.code == "timeout"
    assert not workspace.exists()
    shell.close()
    with pytest.raises(ChildProcessError):
        os.waitpid(spawn.pid, os.WNOHANG)
    with target_lock(pin):
        pass


def test_terminal_poll_and_cancellation_between_polls():
    reader, writer = os.pipe()
    try:
        assert not transport.terminal_ready(reader, read=True, timeout=0)
        polls = iter((False, True))
        with pytest.raises(transport.SessionError) as failure:
            transport.terminal_ready(reader, read=True, timeout=5, cancelled=lambda: next(polls))
        assert failure.value.code == "timeout"
        assert transport.terminal_ready(writer, read=False, timeout=1)
        os.write(writer, b"x")
        assert transport.terminal_ready(reader, read=True, timeout=1)
    finally:
        os.close(reader)
        os.close(writer)
    with pytest.raises(transport.SessionError) as failure:
        transport.terminal_ready(reader, read=True, timeout=1)
    assert failure.value.code == "terminal"


def test_capture_limit_closes_session_without_echoing_data():
    spawn = PtySpawn("print('unmatched payload', flush=True)")
    with pytest.raises(transport.SessionError) as failure:
        with transport.Session(HOST, PORT, LOGIN, key_credential(), HOST_KEY_LINE, spawn=spawn) as shell:
            shell.expect("ready", 5, capture_max_bytes=4)
    assert failure.value.code == "output_limit"
    assert failure.value.transcript_bytes == 5
    assert "unmatched" not in str(failure.value)
    assert not Path(shell.workspace()).exists()


def test_cleaning_uses_only_the_adapter_pattern_and_trailing_policy():
    pattern = re.compile(r"^(node[12]> *)")
    text = "node1> list\nvalue\nnode2> "
    assert transport.cleaned(text, None) == text
    assert transport.cleaned(text, pattern) == "list\nvalue\nnode2> "
    assert transport.cleaned(text, pattern, match_trailing_prompt=True) == "list\nvalue\n"
    assert transport.cleaned("node1> list\nnode1> \n", pattern) == "list\n"
    assert transport.cleaned("value\nnode1> ", pattern) == "value\nnode1> "
