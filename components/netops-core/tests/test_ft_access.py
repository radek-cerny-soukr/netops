"""Synthetic transport replies and expectations captured from Admin DeviceAccess."""

from threading import Lock
from types import SimpleNamespace

import pytest

import ft_redact_service as configuration
from netops_core import api
from netops_core.plugins.ft.adapter import access
from netops_core.plugins.ft.identity.session import _fortinet_prompt
from netops_core.transport_session import SessionError


class Shell:
    context = "root"
    _closed = False
    _last_prompt = b"example (root) # "
    _limits = (0, 0, 1024, 10)

    def __init__(self, result):
        self.result = result
        self._command_lock = Lock()
        self._prompt_pattern = _fortinet_prompt("fortios")

    def close(self):
        self._closed = True

    def run(self, command, *, timeout_seconds, idle_timeout_seconds, capture_max_bytes):
        self.call = (command, timeout_seconds, idle_timeout_seconds, capture_max_bytes)
        return self.result

    def _alive(self):
        assert not self._closed

    def profile_read(self, shell, command, limit, *, keep_refusal):
        assert self is shell
        self.keep_refusal = keep_refusal
        self.call = (command, limit, bool(keep_refusal))
        if self._closed:
            raise SessionError("read timed out", code="timeout")
        return self.result

    def _expected_prompt(self, command, navigate=None):
        return self._last_prompt

    def _write_input(self, data, deadline):
        self.wire = data

    def _read_output(self, output, deadline, seconds, budget, pages):
        self.call = (self.wire, seconds, budget)
        output.feed(self.result.stdout + self._last_prompt)
        return output.prompt()

    def _accept_prompt(self, match):
        assert match["context"] == b"root"


BLOCK = b'config system admin\nedit "example"\nset password "synthetic"\nnext\nend\n'
GUARD = "show system automation-action netops-sg-0123456789ab-a"
FIELD = "show full-configuration wireless-controller global | grep image-download"
CASES = {
    "plain": ("read", "fortiadc", "get system status", b"ok"),
    "typed": ("read", "fortios", "get ?", b"answer\n"),
    "keep": ("read", "fortios", "get status", b"Command fail. Return code -3\n"),
    "context": ("read", "fortios", "get status", b""),
    "more": ("read", "fortiadc", "get status", b""),
    "adc": ("query", "fortiadc", "get system status", b"", 0, b"answer\xff\n"),
    "lost": ("query", "fortiadc", "get system status", b""),
    "guard": ("query", "fortios", GUARD, b"entry is not found in global table\n", 1),
    "failure": ("query", "fortios", "get status", b"failed", 1),
    "any": ("query", "fortiadc", "get status", b"failed", 1),
    "field": ("query", "fortios", FIELD, b"set image-download enable\n"),
    "config": ("query", "fortios", "show", BLOCK, 0, BLOCK),
    "raw": ("query", "fortios", "show", b"sample\n"),
    "invalid": ("query", "fortios", "show", b"\xff"),
    "interactive": ("interactive", "fortios", "show", BLOCK),
    "bad-status": ("interactive", "fortiadc", "get status", b"failed", 1),
    "bad-text": ("interactive", "fortios", "get status", b"failed"),
    "replace": ("interactive", "fortiadc", "get status", b"answer\xff"),
}


def inputs(case, kind, platform, command, stdout, rc=0, stderr=b""):
    shell = Shell(SimpleNamespace(stdout=stdout, stderr=stderr, rc=rc, continuation=case == "more",
                                  context="other" if case == "context" else "root"))
    shell._platform = platform
    if case == "lost":
        shell.close()
    spec = SimpleNamespace(seconds=lambda line: 12, error=lambda text: 0 if text == "\nfailed" else None)
    return kind, platform, command, shell, spec


def outcome(case, invoke):
    kind, platform, command, shell, spec = inputs(case, *CASES[case])
    try:
        answer = invoke(case, kind, platform, command, shell, spec)
        if kind == "read":
            answer = (answer.rc, answer.stdout, answer.context, answer.continuation)
    except api.AuditSessionLost as exc:
        answer = (type(exc).__name__, str(exc), exc.failure)
    except (api.AccessError, api.SnapshotRejected) as exc:
        answer = (type(exc).__name__, str(exc), getattr(exc, "accepted_lines", None), getattr(exc, "category", None))
    return answer, getattr(shell, "call", None), shell._closed


def plugin(case, kind, platform, command, shell, spec):
    if kind == "read":
        return access.fortinet_read(platform, shell, command, 7, keep_refusal=case == "keep", capture_max_bytes=512)
    options = dict(is_show=lambda line: line in ("show", GUARD, FIELD), configuration=configuration,
                   key=None, forbidden=())
    if kind == "query":
        result = access.query_read(platform, shell, command, 5, profile_read=shell.profile_read,
                                   writer=True, any_status=case == "any")
        return access.query_answer(platform, "example", command, result, any_status=case == "any",
                                   raw=case == "raw", **options)
    return access.interactive_read(platform, "example", shell, command, spec, line_seconds=lambda s, c: s.seconds(c),
                                   read_seconds=5, **options)


EXPECTED = {
    'plain': ((0, b'ok', 'root', False), ('get system status', 7, 7, 512), False),
    'typed': ((0, b'answer\n', 'root', False), (b'get \x16?\n', 7, 512), False),
    'keep': ((1, b'Command fail. Return code -3\n', 'root', False), (b'get status\n', 7, 512), False),
    'context': (('AccessError', 'Fortinet query did not return to its original CLI context', 0, None),
                ('get status', 7, 7, 512),
                True),
    'more': (('AccessError', 'Fortinet query did not return to its original CLI context', 0, None),
             ('get status', 7, 7, 512),
             True),
    'adc': (('', 'answer�\n'), ('get system status', 5, False), False),
    'lost': (('AuditSessionLost',
              'the write session of the operation is lost; the FortiADC audit export was not read',
              'timeout'),
             ('get system status', 5, False),
             True),
    'guard': (('entry is not found in global table\n', ''),
              ('show system automation-action netops-sg-0123456789ab-a', 5, True),
              False),
    'failure': (('AccessError', 'query ended with exit status 1', 0, None), ('get status', 5, False), False),
    'any': (('failed', ''), ('get status', 5, True), False),
    'field': (('config wireless-controller global\nset image-download enable\n\nend\n', ''),
              ('show full-configuration wireless-controller global | grep image-download', 5, False),
              False),
    'config': (('config system admin\nedit "example"\nset password ENC <redacted-secret>\nnext\nend\n',
                'config system admin\nedit "example"\nset password ENC <redacted-secret>\nnext\nend\n'),
               ('show', 5, False),
               False),
    'raw': (('sample\n', ''), ('show', 5, False), False),
    'invalid': (('SnapshotRejected', 'snapshot is not UTF-8', None, 'snapshot unreadable'),
                ('show', 5, False),
                False),
    'interactive': ('config system admin\nedit "example"\nset password ENC <redacted-secret>\nnext\nend\n',
                    ('show', 5, 5, None),
                    False),
    'bad-status': (('AccessError', 'interactive query was refused', 0, None), ('get status', 5, 5, None), False),
    'bad-text': (('AccessError', 'interactive query was refused', 0, None), ('get status', 5, 5, None), False),
    'replace': ('answer�', ('get status', 5, 5, None), False),
}


@pytest.mark.parametrize("case", CASES)
def test_access(case):
    assert outcome(case, plugin) == EXPECTED[case]


@pytest.mark.parametrize("platform,writer", [("fortiadc", False), ("fortios", True)])
def test_closed_query_preserves_session_error(platform, writer):
    shell = Shell(None)
    shell.close()
    with pytest.raises(SessionError, match="read timed out"):
        access.query_read(platform, shell, "show", 5, profile_read=shell.profile_read, writer=writer)


def test_guard_match_is_forwarded():
    shell = Shell(None)
    access.query_read("fortios", shell, GUARD, 5, profile_read=shell.profile_read, writer=False)
    assert shell.keep_refusal.group() == GUARD


@pytest.mark.parametrize("rc,stdout,expected", [(0, b"", ["fallback"]), (1, b"body", ["body"]), (255, b"", [])])
def test_identity_observation(monkeypatch, rc, stdout, expected):
    calls = []
    monkeypatch.setattr(access.firmware_warnings, "observe_cli", lambda *args: calls.append(args))
    reply = SimpleNamespace(rc=rc, stdout=stdout, stderr=b"fallback")
    access.query_answer("fortiadc", "example", "get system status", reply, is_show=lambda _: False,
                        configuration=configuration, key=None, forbidden=(), any_status=True)
    assert calls == [("example", "fortiadc", "get system status", rc, text) for text in expected]


def test_interactive_without_read_limit():
    _, platform, command, shell, spec = inputs("replace", *CASES["replace"])
    assert access.interactive_read(platform, "example", shell, command, spec, line_seconds=lambda s, c: s.seconds(c),
                                   read_seconds=None, is_show=lambda _: False, configuration=configuration,
                                   key=None, forbidden=()) == "answer�"
    assert shell.call == (command, 12, 12, None)
