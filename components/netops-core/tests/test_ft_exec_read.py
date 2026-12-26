"""Synthetic terminal traces with expectations from the original reader."""

from contextlib import contextmanager
from types import SimpleNamespace

import pytest

from netops_core import session, ssh, transport_read as terminal
from netops_core.plugins.ft.identity.dialog import FortinetResult
from netops_core.plugins.ft.identity.scope import ProductIdentityRefused
from netops_core.plugins.ft.read import exec as ft


def test_terminal_body():
    assert terminal.erase_backspaces("\bx\b\n\by\bz") == "\nz"
    assert terminal.pty_body(b"\r\n show x\r\n\nax\bb\r\n\xff\n\nbox#", "show x", b"box#") == "ab\n�"
    assert terminal.pty_body(b"other\nvalue", "show x", b"box#") == "other\nvalue"
    with pytest.raises(UnicodeDecodeError):
        terminal.pty_body(b"", "", b"\xff")


def test_budget():
    counter = ft.PlannedCommands(1)
    counter.charge()
    assert (counter.sent, counter.exceeded) == (1, False)
    with pytest.raises(terminal.PlannedCostExceeded) as error:
        counter.charge()
    assert (counter.sent, counter.exceeded, error.value.sent) == (1, True, 1)
    assert str(error.value) == "the step's reserved command budget is spent"


@pytest.mark.parametrize("platform, command, expected", [
    ("fortiadc", "get system interface", True),
    ("fortiadc", "diagnose netlink neighbor6 list", True),
    ("fortinet", "diagnose wireless-controller x", True),
    ("fortinet", "get router info6 bgp neighbors x", True),
    ("fortinet", "diagnose switch-controller switch-info stacking status x", True),
    ("fortinet", "diagnose switch-controller switch-info ip-source-guard violations x", True),
    ("fortinet", "diagnose switch-controller switch-info port-stats x", False),
    ("fortinet", "get system interface", False),
    ("fortiadc", "get extender sys-info x", False),
])
def test_refusal_selection(platform, command, expected):
    assert ft.fortinet_needs_refusal_text(platform, command) is expected


def answer(data=b"", **kwargs):
    return FortinetResult(0, data, "", "", "", **kwargs)


def read(result, platform="fortinet", command="get x", probe=False, consumer=None):
    reader = SimpleNamespace(target=lambda p: ("address", "pin"))
    return ft.exec_read(reader, platform, command, consumer, execute=lambda *a, **k: result,
                        identity_probe=probe, identity_command="get system status",
                        secret_forms=lambda: ("one\r\ntwo", "three\nfour"))


def test_read_text():
    assert read(answer(b"box # one\r\ntwo\r\nthree\r\nfour\r\nbox #\r\n")) == (
        0, "<REDACTED>\n<REDACTED>\n")
    assert read(answer(b"one\r\ntwo\rX\xff"), probe=True) == (0, "one\ntwo\rX�")
    assert read(answer(b"a\r\nb"), "fortiadc") == (0, "a\r\nb")
    assert read(answer(), consumer=bytes) == (0, "")
    with pytest.raises(ValueError, match="unexpected accumulated output"):
        read(answer(b"x"), consumer=bytes)


def test_refusals():
    with pytest.raises(ProductIdentityRefused) as error:
        read(answer(refusal="device_cli_error"), command="get system status", probe=True)
    assert (error.value.rc, error.value.reason) == (0, "identity_refused")
    assert "refused the identity command `get system status` (fortios)" in str(error.value)
    result = answer(b"Command fail. Return code is -284 (CLI parsing error.)\r\n",
                    stderr=b"Parsing error at 'interface'\r\n")
    assert read(result, "fortiadc", "get system interface") == (
        0, "Command fail. Return code is -284 (CLI parsing error.)\nParsing error at 'interface'")


def test_a_denied_command_reads_as_the_fixed_refusal_line_and_nothing_else():
    refused = dict(refusal="device_cli_error")
    assert read(answer(action_denied=True, **refused)) == (0, "Unknown action 0")
    assert read(answer(**refused)) == (0, "")
    assert read(answer()) == (0, "")
    assert read(answer(action_denied=True, **refused), consumer=bytes) == (0, "")
    assert read(answer(action_denied=True, **refused), "fortiadc") == (0, "")


def execute(run, events, consumer=None, command="show full-configuration", shell=None, platform="fortiadc"):
    cli = SimpleNamespace(run=run, _last_prompt=b"start#", close=lambda: events.append("closed"))
    limits = SimpleNamespace(total_seconds=15, idle_seconds=4, all_bytes=123)
    reader = SimpleNamespace(session=lambda p: cli, auth=SimpleNamespace(configuration_limits=limits), shell=shell)
    return ft.fortinet_exec(reader, platform, command, consumer, read_timeout=int, timeout_seconds=9,
                            charge_command=lambda: events.append("charged"), cli_refused=lambda p, t: True)


def test_export():
    events = []

    def run(command, stdout_consumer, **options):
        events.append(options)
        stdout_consumer(b"a")
        stdout_consumer(b"b")
        return answer()

    assert execute(run, events, events.append).rc == 0
    assert events == ["charged", {"timeout_seconds": 15, "idle_timeout_seconds": 4,
                                 "capture_max_bytes": 123, "max_pages": 512}, b"start#a", b"b", b"start#\n"]


def test_errors():
    events = []
    with pytest.raises(session.SessionError) as error:
        execute(lambda *a, **k: answer(continuation=True), events)
    assert (error.value.code, events) == ("terminal", ["charged", "closed"])

    def limit(*args, **kwargs):
        raise session.SessionError("limit", code="output_limit")

    with pytest.raises(ssh.OutputLimitError):
        execute(limit, events, events.append)
    with pytest.raises(session.SessionError):
        execute(limit, events)


def test_final_prompt_failures():
    def run(command, stdout_consumer, **options):
        stdout_consumer(b"a")
        return answer()

    def failing(error):
        def consumer(data):
            if data == b"start#\n":
                raise error
        return consumer

    # a consumer that fails only at the closing prompt is an output consumer error
    assert hasattr(ssh, "OutputConsumerError")
    with pytest.raises(ssh.OutputConsumerError) as caught:
        execute(run, [], failing(ValueError("rejected")))
    assert caught.value.__suppress_context__
    # the output limit of the consumer passes unchanged
    limit = ssh.OutputLimitError()
    with pytest.raises(ssh.OutputLimitError) as caught:
        execute(run, [], failing(limit))
    assert caught.value is limit


@pytest.mark.parametrize("platform,command,rc,data,sent,pages", [
    # FortiADC stream that is not the defaults export: no page limit of its own, the prompt frames the data
    ("fortiadc", "show system global", 0, b"a", [b"start#a", b"start#\n"], None),
    ("fortiadc", "show full-configuration", 0, b"a", [b"start#a", b"start#\n"], 512),
    # no data: neither the start prompt nor the closing one is sent
    ("fortiadc", "show system global", 0, b"", [], None),
    # a failed command is not closed with a prompt
    ("fortiadc", "show full-configuration", 1, b"a", [b"start#a"], 512),
    # FortiOS is not framed at all and has no page limit of its own
    ("fortinet", "show full-configuration", 0, b"a", [b"a"], None),
])
def test_stream_framing(platform, command, rc, data, sent, pages):
    events, seen = [], []

    def run(command, stdout_consumer, **kw):
        seen.append(kw)
        if data:
            stdout_consumer(data)
        return FortinetResult(rc, b"", "", "", "")

    assert execute(run, events, events.append, command=command, platform=platform).rc == rc
    assert [item for item in events if isinstance(item, bytes)] == sent
    assert seen[0].get("max_pages") == pages and seen[0]["capture_max_bytes"] == 123


def test_fortinet_shell_ignores_the_cli_refusal():
    def shell(cli, platform, answer_refusal_raises):
        return SimpleNamespace(exec_text=lambda cmd, timeout: "denied")

    # only FortiADC takes the refusal of its CLI for the return code
    result = execute(None, [], command="diagnose wireless-controller x", shell=shell, platform="fortinet")
    assert (result.rc, result.stdout) == (0, b"denied")


def test_openssh_notices():
    assert terminal.OPENSSH_STDERR_NOTICES == {
        "** WARNING: connection is not using a post-quantum key exchange algorithm.",
        '** This session may be vulnerable to "store now, decrypt later" attacks.',
        "** This session may be vulnerable to store-now decrypt-later attacks.",
        "** The server may need to be upgraded. See https://openssh.com/pq.html"}
    added = terminal.OPENSSH_KNOWN_HOST_ADDED
    assert added.fullmatch("Warning: Permanently added '192.0.2.1' (ED25519) to the list of known hosts.")
    assert added.fullmatch("Warning: Permanently added 'box' (ECDSA-SK) to the list of known hosts.")
    for other in ("Warning: Permanently added '' (ED25519) to the list of known hosts.",
                  "Warning: Permanently added 'a\nb' (ED25519) to the list of known hosts.",
                  "Warning: Permanently added 'box' (ed25519) to the list of known hosts."):
        assert not added.fullmatch(other)
    assert terminal.EMPTY_READ_STDERR_ERROR == "The device read returned unexpected SSH diagnostics without data"


def test_shell():
    def shell(cli, platform, answer_refusal_raises):
        assert (platform, answer_refusal_raises) == ("fortiadc", False)
        return SimpleNamespace(exec_text=lambda cmd, timeout: "denied", command=lambda cmd, t: (cmd, t))

    result = execute(None, [], command="get system interface", shell=shell)
    assert (result.rc, result.stdout) == (1, b"denied")
    reader = SimpleNamespace(session=lambda p: None, shell=shell)
    assert ft.prompt_read(reader, "fortiadc", "get x", read_timeout=int, timeout_seconds=9) == (None, ("get x", 9))


def test_operation():
    events = []
    auth = object()

    def resolve(platform):
        events.append(platform)
        return "addr", "pin"

    @contextmanager
    def open_session(address, platform, limit):
        events.append((address, limit))
        try:
            yield SimpleNamespace(_closed=False, max_transcript_bytes=42)
        finally:
            events.append("exit")

    options = dict(resolve=resolve, open_session=open_session, shell=lambda cli, p, answer_refusal_raises: answer_refusal_raises)
    with ft.fortinet_operation(auth, current=None, **options) as reader:
        cli = reader.session("fortiadc")
        with ft.fortinet_operation(auth, current=reader, **options) as nested:
            assert nested.session("fortiadc") is cli
        with pytest.raises(ValueError, match="still open"), reader.cleanup_shell("fortiadc"):
            pass
        cli._closed = True
        with reader.cleanup_shell("fortiadc") as raises:
            assert raises is False
    assert events == ["fortiadc", ("addr", None), "exit", ("addr", 42), "exit"]


def test_sticky_failure():
    attempts = []

    def fail(platform):
        attempts.append(platform)
        raise ValueError("unavailable")

    with ft.fortinet_operation(object(), current=None, resolve=fail, open_session=None, shell=None) as reader:
        for call in (reader.target, reader.session):
            with pytest.raises(ValueError, match="unavailable"):
                call("fortinet")
    assert attempts == ["fortinet"]
