"""Cancellation of a running device read (`cancelled`), used by the Helper's planned reads.

`cancelled=None` is the default of every Core entry point and keeps the previous behaviour: one wait for the whole
timeout. A callable makes the SSH runner and the interactive Fortinet terminal poll it at most every 0.1 s and stop
the client as soon as it returns true. The Fortinet case runs through the real session and the PTY replay of
test_fortinet_session.
"""

import os
import subprocess
import threading
import time
from types import SimpleNamespace

import pytest

from netops_core import session, ssh as ssh_module
from netops_core.ssh import SshError, run_command
from netops_core.plugins.ft.identity import dialog
from test_capture_limits import (COMMAND, DEAF_BUT_ALIVE, FLOOD_BYTES, HOST, HOST_KEY_LINE, LOGIN, PORT,
                                 QUIET_BUT_SLOW, SMALL, FakeCredential, _call, _gone, _program)
from test_fortinet_session import _device, fake_ssh  # noqa: F401 (pytest fixture)
from test_session import key_credential

# The clients below would run for minutes; a cancelled read ends long before that, even on a loaded runner.
STOPPED_WELL_BEFORE = 30.0


def _cancel_after(seconds):
    flag = threading.Event()
    timer = threading.Timer(seconds, flag.set)
    timer.start()
    return flag, timer


def _client_started(marker):
    # Wait for the fake client to write its PID before cancelling it. Python
    # startup under coverage can outlast a fixed timer on a loaded runner.
    return marker.exists() and marker.stat().st_size > 0


def _run(call, cancelled=None, timeout=60.0):
    return ssh_module._capped_runner(FLOOD_BYTES, cancelled=cancelled)(
        call, capture_output=True, timeout=timeout, env=None, check=False, input=None)


@pytest.mark.parametrize("cancelled", [None, lambda: False])
def test_a_read_that_is_not_cancelled_returns_the_same_answer(tmp_path, cancelled):
    call, _ = _call(tmp_path, SMALL)
    result = _run(call, cancelled)
    assert result.returncode == 0
    assert result.stdout == b"z" * 1000 and result.stderr == b""


@pytest.mark.parametrize("body", [QUIET_BUT_SLOW, DEAF_BUT_ALIVE], ids=["quiet", "streams-closed"])
def test_a_cancelled_read_stops_the_running_client(tmp_path, body):
    call, marker = _call(tmp_path, body)
    start = time.monotonic()
    with pytest.raises(subprocess.TimeoutExpired):
        _run(call, lambda: _client_started(marker))
    assert time.monotonic() - start < STOPPED_WELL_BEFORE
    assert _gone(marker)


def test_a_read_cancelled_before_it_starts_never_waits_for_the_client(tmp_path):
    call, marker = _call(tmp_path, QUIET_BUT_SLOW)
    start = time.monotonic()
    with pytest.raises(subprocess.TimeoutExpired):
        _run(call, lambda: True)
    assert time.monotonic() - start < STOPPED_WELL_BEFORE
    if marker.exists():
        assert _gone(marker)


def test_run_command_passes_cancelled_to_its_runner_and_refuses_the_cancelled_read(tmp_path, monkeypatch):
    marker = tmp_path / "pid"
    binary = tmp_path / "ssh-stub"
    binary.write_text("#!/bin/sh\nexec %s %s %s\n" % (__import__("sys").executable,
                                                        _program(tmp_path, QUIET_BUT_SLOW), marker),
                      encoding="utf-8")
    binary.chmod(0o755)
    monkeypatch.setattr(ssh_module, "SSH_BINARY", str(binary))
    start = time.monotonic()
    with pytest.raises(SshError) as caught:
        run_command(HOST, PORT, LOGIN, FakeCredential(), HOST_KEY_LINE, COMMAND, timeout_seconds=60.0,
                    cancelled=lambda: _client_started(marker))
    assert "did not finish within" in str(caught.value)
    assert time.monotonic() - start < STOPPED_WELL_BEFORE
    assert _gone(marker)


def _terminal(descriptor, cancelled, monkeypatch, clock=None):
    """A session object reduced to what _terminal_ready uses, with every select timeout recorded.

    With ``clock`` (a one-item list) the session reads a controlled monotonic time: no time passes between the
    deadline and the computed wait, and a wait that finds nothing ready advances the clock by its timeout."""
    waits = []
    real = dialog.select.select

    def recording(readers, writers, errors, timeout):
        waits.append(timeout)
        ready = real(readers, writers, errors, timeout)
        if clock is not None and not any(ready):
            clock[0] += timeout
        return ready

    if clock is not None:
        monkeypatch.setattr(dialog, "time", SimpleNamespace(monotonic=lambda: clock[0]))

    monkeypatch.setattr(dialog, "select", SimpleNamespace(select=recording))
    handle = object.__new__(dialog._FortinetSession)
    handle._fd = descriptor
    handle._cancelled = cancelled
    return handle, waits


def test_terminal_ready_without_cancelled_waits_once_for_the_whole_timeout(monkeypatch):
    # A controlled monotonic time: a preempted runner can no longer shorten the wait between the deadline and select.
    clock = [1000.0]
    reader, writer = os.pipe()
    try:
        handle, waits = _terminal(reader, None, monkeypatch, clock)
        assert handle._terminal_ready(read=True, timeout=0.3) is False
        assert waits == [pytest.approx(0.3)]
        os.write(writer, b"x")
        assert handle._terminal_ready(read=True, timeout=5) is True
        writable, _ = _terminal(writer, None, monkeypatch)
        assert writable._terminal_ready(read=False, timeout=5) is True
    finally:
        os.close(reader)
        os.close(writer)


def test_terminal_ready_with_cancelled_polls_and_stops_the_wait(monkeypatch):
    reader, writer = os.pipe()
    try:
        handle, waits = _terminal(reader, lambda: True, monkeypatch)
        with pytest.raises(session.SessionError) as caught:
            handle._terminal_ready(read=True, timeout=30)
        assert caught.value.code == "timeout" and waits == []

        flag, timer = _cancel_after(0.4)
        handle, waits = _terminal(reader, flag.is_set, monkeypatch)
        start = time.monotonic()
        try:
            with pytest.raises(session.SessionError) as caught:
                handle._terminal_ready(read=True, timeout=60)
        finally:
            timer.cancel()
        assert caught.value.code == "timeout"
        assert time.monotonic() - start < STOPPED_WELL_BEFORE
        assert waits and max(waits) <= 0.1

        # Not cancelled: the timeout still ends the wait, and data still wins.
        handle, waits = _terminal(reader, lambda: False, monkeypatch)
        assert handle._terminal_ready(read=True, timeout=0.3) is False
        assert len(waits) >= 2 and max(waits) <= 0.1
        os.write(writer, b"x")
        assert handle._terminal_ready(read=True, timeout=5) is True
    finally:
        os.close(reader)
        os.close(writer)


def test_a_cancelled_fortinet_session_stops_a_running_command(fake_ssh):
    prompt = b"FortiGate-60F # "
    fake_ssh(prompt, [(b"show", [b"partial answer\r\n", "idle"])])
    flag = threading.Event()
    with session.fortinet_session(_device(), key_credential(), cancelled=flag.is_set) as shell:
        timer = threading.Timer(0.5, flag.set)
        timer.start()
        start = time.monotonic()
        try:
            with pytest.raises(session.SessionError) as caught:
                shell.run("show")
        finally:
            timer.cancel()
        # The replayed device stays silent for 10 seconds; only the cancellation ends the command earlier.
        assert caught.value.code == "timeout"
        assert time.monotonic() - start < 8


def test_fortinet_session_passes_cancelled_only_when_given(monkeypatch):
    seen = []

    class Recording:
        def __init__(self, *args):
            seen.append(args)

    monkeypatch.setattr(dialog, "_FortinetSession", Recording)
    marker = lambda: False  # noqa: E731
    session.fortinet_session(_device(), key_credential())
    session.fortinet_session(_device(), key_credential(), cancelled=marker)
    assert seen[0][-1] is None and seen[1][-1] is marker
    assert len(seen[0]) == len(seen[1]) == 10
