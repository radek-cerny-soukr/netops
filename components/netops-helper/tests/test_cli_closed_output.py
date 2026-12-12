import io
import os
import subprocess
import sys
import threading
from pathlib import Path
from types import SimpleNamespace

import pytest

from netops_helper import proxy
from support import child_bytecode
from support.closed_output_cli import cli as _cli


def test_closed_cli_output_quiets_final_flush_and_stops(monkeypatch, tmp_path):
    stopped = _cli(monkeypatch, tmp_path, BrokenPipeError())
    redirected = []
    monkeypatch.setattr(proxy.os, "open", lambda path, flags: redirected.append((path, flags)) or 91)
    monkeypatch.setattr(proxy.os, "dup2", lambda source, target: redirected.append((source, target)))
    monkeypatch.setattr(proxy.os, "close", lambda fd: redirected.append(("close", fd)))
    monkeypatch.setattr(proxy.sys, "stdout", SimpleNamespace(fileno=lambda: 92))
    assert proxy.main() == 0
    assert stopped == [True]
    assert redirected == [(proxy.os.devnull, proxy.os.O_WRONLY), (91, 92), ("close", 91)]


def test_other_output_errors_remain_visible(monkeypatch, tmp_path):
    failure = OSError("owned output error")
    _cli(monkeypatch, tmp_path, failure)
    with pytest.raises(OSError) as refused:
        proxy.main()
    assert refused.value is failure


def test_cli_shutdown_with_closed_owned_pipe_has_no_traceback(tmp_path, tmp_path_factory):
    # The child imports only the proxy and the pytest-free helper (no pytest, no run of this file), and gets
    # the parent's bytecode, so it does not compile the proxy and its imports again inside the deadline.
    script = "\n".join((
        "import io, sys",
        "from pathlib import Path",
        "sys.path.insert(0, sys.argv[1])",
        "from support.closed_output_cli import Patch, cli",
        "from netops_helper import proxy",
        "cli(Patch(), Path(sys.argv[2]), BrokenPipeError())",
        "sys.stdout = io.TextIOWrapper(io.BufferedWriter(io.FileIO(1, 'w', closefd=False)))",
        "sys.stdout.write('buffered output')",
        "raise SystemExit(proxy.main())",
    ))
    child = subprocess.Popen(
        [sys.executable, "-B", *child_bytecode.flags(tmp_path_factory.getbasetemp()), "-c", script,
         str(Path(__file__).resolve().parent), str(tmp_path)],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        env={**os.environ, "PYTHONPATH": os.pathsep.join((
            str(Path(__file__).resolve().parents[1] / "src"),
            str(Path(__file__).resolve().parents[2] / "netops-core" / "src"),
        ))},
    )
    child.stdout.close()
    try:
        code = child.wait(timeout=10)
        error = child.stderr.read()
        assert (code, error) == (0, b"")
    finally:
        if child.poll() is None:
            child.kill()
            child.wait(timeout=5)
        child.stderr.close()


@pytest.mark.parametrize("phase", ["write", "flush"])
def test_background_response_writer_quiets_closed_output(monkeypatch, phase):
    stopped = []
    errors = []
    instance = proxy.Proxy()
    monkeypatch.setattr(instance, "response", lambda line, epoch: b"response\n")
    monkeypatch.setattr(proxy, "_quiet_closed_stdout", lambda: stopped.append(True), raising=False)
    monkeypatch.setattr(threading, "excepthook", lambda args: errors.append(args.exc_value))

    class ClosedOutput:
        def write(self, data):
            if phase == "write":
                raise BrokenPipeError()

        def flush(self):
            if phase == "flush":
                raise BrokenPipeError()

    monkeypatch.setattr(proxy.sys, "stdout", SimpleNamespace(buffer=ClosedOutput()))
    connection = object.__new__(proxy._ServerConnection)
    connection.proxy = instance
    connection.epoch = instance.open_session()
    connection.child = SimpleNamespace(stdout=io.BytesIO(b"response\n"))
    worker = threading.Thread(target=connection._responses)
    worker.start()
    worker.join(timeout=2)
    assert not worker.is_alive()
    assert errors == []
    assert stopped == [True]
    assert not instance.accepting(connection.epoch)
    assert instance.session_reason == "transport_closed"


def test_background_writer_does_not_swallow_other_output_errors(monkeypatch):
    failure = OSError("owned output error")
    instance = proxy.Proxy()
    monkeypatch.setattr(instance, "response", lambda line, epoch: b"response\n")

    class FailedOutput:
        def write(self, data):
            raise failure

    monkeypatch.setattr(proxy.sys, "stdout", SimpleNamespace(buffer=FailedOutput()))
    connection = object.__new__(proxy._ServerConnection)
    connection.proxy = instance
    connection.epoch = instance.open_session()
    connection.child = SimpleNamespace(stdout=io.BytesIO(b"response\n"))
    with pytest.raises(OSError) as refused:
        connection._responses()
    assert refused.value is failure
