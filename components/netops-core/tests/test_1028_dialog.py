"""The Fortinet dialog lives in its plugin; netops_core.session keeps only the entry."""

import ast
from pathlib import Path
import subprocess
import sys

import pytest

from netops_core import session, transport_session
from netops_core.plugins.ft.identity import dialog
from test_fortinet_session import _device, fake_ssh  # noqa: F401 (pytest fixture)
from test_session import key_credential

MOVED = (
    "FORTINET_LOGIN_SECONDS", "FORTINET_IDLE_SECONDS", "FORTINET_MAX_PAGES", "FORTINET_QUIET_SECONDS",
    "FORTINET_COMMAND_MAX_BYTES", "_PROMPT_WINDOW", "_LINE_OVERLAP", "_FORTINET_HOST", "_FORTINET_CONTEXT",
    "_FORTINET_NAVIGATION", "_FORTINET_LOGIN_CODES", "_PAGER_TAIL", "_PAGER_ERASE", "_PAGER_ERASE_PREFIX",
    "_FORTINET_REFUSAL", "FortinetResult", "_fortinet_prompt", "_FortinetOutput", "_fortinet_limits",
    "_FortinetSession",
)
PROMPT = b"FortiGate-60F # "


def defined(module):
    names = set()
    for node in ast.parse(Path(module.__file__).read_text(encoding="utf-8")).body:
        if isinstance(node, (ast.FunctionDef, ast.ClassDef)):
            names.add(node.name)
        elif isinstance(node, ast.Assign):
            names.update(target.id for target in node.targets if isinstance(target, ast.Name))
    return names


@pytest.mark.parametrize("name", MOVED)
def test_the_plugin_defines_the_name_and_session_does_not_hand_it_out(name):
    assert name in defined(dialog) and name not in defined(session)
    with pytest.raises(AttributeError, match=f"has no attribute '{name}'"):
        getattr(session, name)


def test_session_keeps_only_the_entry_and_the_transport_names():
    assert "fortinet_session" in defined(dialog) and "fortinet_session" in defined(session)
    assert session.Session is transport_session.Session and session.SessionError is transport_session.SessionError
    # A test that still patches the internals of the dialog here must fail, not pass without an effect.
    for name in ("os", "select", "time", "missing"):
        with pytest.raises(AttributeError, match=f"has no attribute '{name}'"):
            getattr(session, name)


def test_importing_session_loads_no_plugin():
    code = ("import sys\nimport netops_core.session\n"
            "print([m for m in sys.modules if m.startswith('netops_core.plugins')])")
    result = subprocess.run([sys.executable, "-B", "-c", code], capture_output=True, text=True, timeout=120)
    assert (result.returncode, result.stdout.strip()) == (0, "[]"), result.stderr


def test_the_entry_opens_the_session_of_the_plugin(fake_ssh):
    fake_ssh(PROMPT, [(b"get system status", [b"Hostname: FortiGate-60F\r\n", PROMPT])])
    with session.fortinet_session(_device(), key_credential(), max_pages=1) as shell:
        assert type(shell) is dialog._FortinetSession and shell._limits[3] == 1
        result = shell.run("get system status")
    assert type(result) is dialog.FortinetResult
    assert (result.rc, result.stdout, result.prompt) == (0, b"Hostname: FortiGate-60F\n", PROMPT)


def test_run_checks_input_before_the_lock_and_closes_only_after_a_failed_command(fake_ssh):
    fake_ssh(PROMPT, [(b"show", [b"partial", "exit"])])
    with session.fortinet_session(_device(), key_credential()) as shell:
        with shell._command_lock:
            for command, options, code in (("a\nb", {}, "invalid_command"), ("show", {"max_pages": -1}, "invalid_limits"),
                                           ("show", {}, "busy")):
                with pytest.raises(session.SessionError) as error:
                    shell.run(command, **options)
                assert error.value.code == code
        shell._alive()
        with pytest.raises(session.SessionError) as error:
            shell.run("show")
        assert error.value.code == "disconnected"
        assert not shell._command_lock.locked()
        with pytest.raises(session.SessionError, match="already closed"):
            shell.run("show")
