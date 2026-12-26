"""The Fortinet session reports a large terminal and does not wait where a second prompt is the proof.

The client is a derived test device: it pages by the rows of its own terminal, as FortiADC does by the
rows the SSH client reports. The production quiet interval stays in force.
"""
import os
import sys
import tempfile
import time

import pytest

from netops_core import session
from netops_core.plugins.ft.identity import dialog, fortinet_cli
from test_fortinet_session import _device
from test_session import key_credential

PROMPT = b"FortiADC-KVM # "
DEVICE = r"""
import json
import os
import sys
import time
import tty

def note(kind, value):
    with open(EVENTS, "a") as log:
        log.write(json.dumps([kind, value]) + "\n")

size = os.get_terminal_size(0)
note("window", [size.lines, size.columns])
rows = size.lines or 24
tty.setraw(0)
os.write(1, b"banner\r\n" + PROMPT)
while True:
    typed = sys.stdin.buffer.readline()
    if not typed:
        break
    command = typed.rstrip(b"\n")
    if not command:
        note("empty", 1)
        os.write(1, b"\r\r\n" + PROMPT)
        continue
    note("command", command.decode())
    os.write(1, command + b"\r\r\n")
    for item in ANSWERS.get(command, []):
        if isinstance(item, float):
            time.sleep(item)
        elif isinstance(item, bytes):
            os.write(1, item)
        elif item == "ask":
            note("answer", sys.stdin.buffer.readline().decode())
        else:
            lines = [b"line %d of the export" % number for number in range(item)]
            while lines:
                page, lines = lines[:rows - 1], lines[rows - 1:]
                data = b"\r\n".join(page) + b"\r\n"
                while data:
                    data = data[os.write(1, data):]
                if lines:
                    os.write(1, b"--More-- ")
                    note("page", os.read(0, 1).decode())
                    os.write(1, b"\r         \r")
    os.write(1, PROMPT)
"""


@pytest.fixture
def device(tmp_path, monkeypatch):
    events = tmp_path / "events"
    monkeypatch.setenv("PATH", str(tmp_path))
    monkeypatch.setattr(tempfile, "tempdir", str(tmp_path))

    def install(answers):
        client = tmp_path / "ssh"
        client.write_text(f"#!{sys.executable}\nEVENTS = {str(events)!r}\nPROMPT = {PROMPT!r}\n"
                          f"ANSWERS = {answers!r}\n" + DEVICE)
        client.chmod(0o700)

        def seen(kind):
            import json
            return [value for name, value in map(json.loads, events.read_text().splitlines()) if name == kind]

        return seen

    return install


def opened(platform="fortiadc", **options):
    return session.fortinet_session(_device(platform=platform), key_credential(), **options)


def export(lines):
    return b"".join(b"line %d of the export\n" % number for number in range(lines))


def test_the_client_reports_a_large_terminal_and_a_long_export_has_few_pages(device):
    seen = device({b"show full-configuration": [7900]})
    with opened(max_pages=400) as shell:
        started = time.monotonic()
        answer = shell.run("show full-configuration")
        elapsed = time.monotonic() - started
    assert answer.rc == 0 and answer.stdout == export(7900)
    assert seen("window") == [[1000, 200]]
    assert seen("page") == [" "] * 7
    # 24 rows make 343 pages with a quiet interval each
    assert elapsed < 100 * dialog.FORTINET_QUIET_SECONDS


def test_other_sessions_report_no_window(device, tmp_path):
    from netops_core import transport_session

    pid, fd = transport_session._spawn([sys.executable, "-I", "-c", "import os; print(tuple(os.get_terminal_size(0)))"],
                                       {"PATH": str(tmp_path)})
    output = b""
    try:
        while b"\n" not in output:
            output += os.read(fd, 100)
    finally:
        os.close(fd)
        os.waitpid(pid, 0)
    assert output.strip() == b"(0, 0)"


@pytest.mark.parametrize("read", ["run", "dialog"])
def test_a_prompt_is_checked_at_once(device, read):
    commands = 40
    seen = device({b"set comment x": []})
    with opened() as shell:
        started = time.monotonic()
        for _ in range(commands):
            answer = (shell.run("set comment x") if read == "run"
                      else fortinet_cli.dialog(shell, "set comment x", 20))
            assert answer.rc == 0 and answer.stdout == b""
        elapsed = time.monotonic() - started
    # every prompt is still proved by an empty line
    assert len(seen("empty")) == commands
    assert elapsed < commands * dialog.FORTINET_QUIET_SECONDS / 2


@pytest.mark.parametrize("pause", [0.0, 0.02, 0.3])
def test_prompt_and_pager_text_inside_the_output_stay_in_it(device, pause):
    seen = device({b"show": [
        b"first\r\n" + PROMPT, pause, b"is only text\r\nset comment \"--More-- ", min(pause, 0.02), b"end\"\r\n",
        PROMPT, pause, b"\r\nlast\r\n",
    ], b"get system status": [b"Version: x\r\n"]})
    with opened() as shell:
        answer = shell.run("show")
        assert answer.stdout == (b"first\n" + PROMPT + b"is only text\nset comment \"--More-- end\"\n"
                                 + PROMPT + b"\nlast\n")
        # no reply of an earlier check is left for the next command
        assert shell.run("get system status").stdout == b"Version: x\n"
    assert seen("command") == ["show", "get system status"] and seen("page") == []


def test_a_command_that_may_ask_a_question_gets_no_early_empty_line(device):
    # The empty line would answer the question: here the quiet interval stays.
    seen = device({b"execute ha failover": [PROMPT, 0.03, b"\r\nDo you want to continue? (y/n)", "ask"]})
    with opened() as shell:
        asked = fortinet_cli.dialog(shell, "execute ha failover", 20, confirmation=True)
        assert asked.confirmation and seen("empty") == []
        fortinet_cli.dialog(shell, "y", 20)
    assert seen("answer") == ["y\n"]
