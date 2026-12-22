"""Derived from the FortiOS and FortiADC replays in test_fortinet_session.

The controller and switch names, truncated inputs and certificate bytes are synthetic.
"""
from hashlib import sha256
from http.client import HTTPMessage
from inspect import getsource

import pytest

from netops_core import session
from netops_core.plugins.ft.identity import fortiadc_https as adc, fortinet_cli as cli, fortios, session as framing
from test_ft_collect_rest import conflicting_reply, tls_replies
from test_fortinet_session import _adc_pool, _device, fake_ssh
from test_session import key_credential


def test_fortinet_framing_matches_core():
    """Guard both copies while Core still owns the interactive session."""
    for name in ("FORTINET_COMMAND_MAX_BYTES", "_PROMPT_WINDOW", "_LINE_OVERLAP", "_FORTINET_HOST",
                 "_FORTINET_CONTEXT", "_PAGER_TAIL", "_PAGER_ERASE", "_PAGER_ERASE_PREFIX", "_FORTINET_REFUSAL"):
        assert getattr(framing, name) == getattr(session, name), name
    for name in ("_fortinet_prompt", "_FortinetOutput"):
        assert getsource(getattr(framing, name)) == getsource(getattr(session, name)), name


def test_controller_prompt_does_not_identify_managed_switch(fake_ssh):
    prompt = b"FortiGate-60F (root) # "
    command = b"get system status"
    events = fake_ssh(prompt, [(command, [b"Hostname: switch\r\n", prompt])])
    with session.fortinet_session(_device(), key_credential()) as shell:
        answer = cli.dialog(shell, command.decode(), 3)
        assert answer == cli.Reply(0, b"Hostname: switch\n", "root", False, False)
        assert cli.has_hostname(shell, b"FortiGate-60F")
        assert not cli.has_hostname(shell, b"switch")
        assert not cli.has_hostname(shell, b"")
    assert events() == ["ssh"]


def test_adc_role_change_keeps_host_and_rejects_missing_identity(fake_ssh):
    initial, _, _ = _adc_pool()
    command = b"get system status"
    fake_ssh(b"(P) " + initial, [(command, [b"(S) " + initial]), (command, [b"partial", "exit"])])
    with session.fortinet_session(_device(platform="fortiadc"), key_credential()) as shell:
        assert cli.dialog(shell, command.decode(), 3, role_change=True).rc == 0
        assert cli.has_hostname(shell, initial.split()[0])
        reply = cli.dialog(shell, command.decode(), 3, capture_interrupted=True)
        assert reply.interrupted == "disconnected"
        assert reply.stdout == b""


def test_fortios_vdom_and_truncation():
    start = 'config vdom\r\nedit "root"\r\nset comments "first\nsecond"\r\n'
    entry = fortios.parse(start + "end\n").section("vdom").entries["root"]
    assert entry.value("comments") == "first\nsecond"
    assert entry.line_of("comments") == 3
    with pytest.raises(fortios.TruncatedError) as error:
        fortios.parse(start)
    assert error.value.line == 2


@pytest.mark.parametrize("pin", [None, "", "invalid"])
def test_adc_requires_identity_pin(pin):
    with pytest.raises(adc.RequestError, match="https_pin_required"):
        adc.Management("adc.example.invalid", 443, pin)


def test_adc_checks_peer_before_sending(monkeypatch):
    certificate = b"synthetic certificate"
    sent = []

    class Peer:
        def getpeercert(self, *, binary_form):
            assert binary_form
            return certificate

    class Response:
        msg = HTTPMessage()
        status = 200
        length = 0

        def __enter__(self):
            return self

        def __exit__(self, *args):
            pass

        def getheaders(self):
            return []

        def read(self, limit):
            return b'{"payload": {}}'

    for der in (b"other", certificate):
        client = adc.Management("adc.example.invalid", 443, sha256(der).hexdigest())
        connection = client.connection
        monkeypatch.setattr(connection, "sock", Peer())
        monkeypatch.setattr(connection, "close", lambda: None)
        monkeypatch.setattr(connection, "request", lambda method, path, *_: sent.append((method, path)))
        monkeypatch.setattr(connection, "getresponse", Response)
        if der != certificate:
            with pytest.raises(adc.RequestError, match="tls_pin_mismatch"):
                client.read("status")
            assert not sent
        else:
            assert client.read("status") == {}
            assert sent == [("GET", "/api/status")]


@pytest.mark.parametrize("reverse", [False, True])
@pytest.mark.parametrize("status", [200, 401])
def test_tls_framing_adc_discards_conflict_and_reconnects(tmp_path, reverse, status):
    bad = conflicting_reply(status, b'{"payload":1}', reverse)
    extra = b'HTTP/1.1 200 OK\r\nContent-Length: 13\r\n\r\n{"payload":2}'
    valid = b'HTTP/1.1 200 OK\r\nContent-Length: 13\r\n\r\n{"payload":3}'
    with tls_replies(tmp_path, bad + extra, valid) as (port, pin, peers):
        client = adc.Management("127.0.0.1", port, pin)
        try:
            with pytest.raises(adc.RequestError, match="transport_error"):
                client.read("first")
            assert client.connection.sock is None
            assert client.cookies == {}
            assert client.read("next") == 3
            assert len(set(peers)) == 2
        finally:
            client.connection.close()


@pytest.mark.parametrize("wire", [
    b'Content-Length: 13\r\n\r\n{"payload":1}',
    b'Content-Length: 13\r\nContent-Length: 13\r\n\r\n{"payload":1}',
    b'Transfer-Encoding: chunked\r\n\r\nd\r\n{"payload":1}\r\n0\r\n\r\n',
    b'Connection: close\r\n\r\n{"payload":1}',
])
def test_tls_framing_adc_valid_responses(tmp_path, wire):
    with tls_replies(tmp_path, b"HTTP/1.1 200 OK\r\n" + wire) as (port, pin, peers):
        client = adc.Management("127.0.0.1", port, pin)
        try:
            assert client.read("status") == 1
        finally:
            client.connection.close()
