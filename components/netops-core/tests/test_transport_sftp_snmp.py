"""Synthetic GETBULK replies at the host adapter boundary."""

import asyncio
from contextlib import asynccontextmanager

import pytest

from netops_core import sftp, transport_sftp, transport_snmp as tables
from netops_helper.sanitize import redact_response

ROOT = (1, 3, 6, 1, 2, 1, 2, 2)
SUBTREE = "1.3.6.1.2.1.2.2"


class Auth:
    alias = "example"
    secrets = ("canary", "xy")
    usm = object()

    def require_snmp_usm(self):
        return self.usm

    def require_udp_port(self, port):
        if port != 161:
            raise PermissionError


class Agent:
    def __init__(self, *responses):
        self.responses = iter(responses)
        self.calls = []
        self.closed = False

    @asynccontextmanager
    async def session(self, address, port, usm, *, timeout, retries):
        self.settings = address, port, usm, timeout, retries
        try:
            yield self
        finally:
            self.closed = True

    async def bulk(self, cursor, batch):
        self.calls.append((cursor, batch))
        response = next(self.responses)
        if isinstance(response, Exception):
            raise response
        return response


def read(agent, rows=50, port=161, resolve=lambda auth: ("192.0.2.1",)):
    return asyncio.run(tables.walk(
        Auth(), "." + SUBTREE, port, rows, resolve, adapter=agent,
        redact_response=redact_response,
    ))


def test_legacy_imports_share_implementation():
    assert sftp.stat is transport_sftp.stat
    assert sftp.Entry is transport_sftp.Entry
    assert sftp.SftpError is transport_sftp.SftpError
    with pytest.raises(ValueError):
        tables.validate_snmp_usm({})


def test_cursor_limits_and_masking():
    agent = Agent([tables.Binding(ROOT + (1,), "xyfoo"),
                   tables.Binding(ROOT + (2,), "0x1234", b"canary")],
                  [tables.Binding(ROOT + (3,), "text canary"), None])
    result = read(agent, rows=11)
    assert agent.settings == ("192.0.2.1", 161, Auth.usm, 2, 1)
    assert agent.calls == [(ROOT, 10), (ROOT + (2,), 9)]
    assert agent.closed
    assert result == {
        "target": Auth.alias, "vantage": "helper_host", "subtree": SUBTREE,
        "ok": True, "complete": True, "stop_reason": "end_of_mib",
        "values": [{"oid": SUBTREE + ".1", "value": "[REDACTED]"},
                   {"oid": SUBTREE + ".2", "value": "[REDACTED]"},
                   {"oid": SUBTREE + ".3", "value": "text <REDACTED>"}],
    }


@pytest.mark.parametrize("reply, reason", [
    ([], "unverified_response"),
    ([None] * 11, "unverified_response"),
    ([tables.Missing()], "unverified_response"),
    ([tables.Binding(ROOT + (1,), "duplicate")], "non_increasing_oid"),
    ([tables.Binding(ROOT[:-1] + (3,), "outside")], "subtree_end"),
    ([tables.Binding(ROOT + (2,), "é" * 2049)], "byte_limit"),
    (TimeoutError(), "timeout"),
    (RuntimeError("canary"), "snmp_error"),
])
def test_stop_keeps_verified_rows(reply, reason):
    agent = Agent([tables.Binding(ROOT + (1,), "first")], reply)
    result = read(agent)
    assert agent.closed
    assert result["values"] == [{"oid": SUBTREE + ".1", "value": "first"}]
    assert result["stop_reason"] == reason
    assert result["complete"] == (reason == "subtree_end")
    assert result["ok"] == (reason in ("subtree_end", "byte_limit"))
    assert ("error" in result) != result["ok"]
    assert "canary" not in repr(result)


@pytest.mark.parametrize("rows, count, reason", [(1, 1, "row_limit"), (8, 7, "byte_limit")])
def test_response_budget(rows, count, reason):
    result = read(Agent([tables.Binding(ROOT + (i,), "a" * 4096) for i in range(rows)]), rows)
    assert result["ok"] and not result["complete"]
    assert result["stop_reason"] == reason
    assert len(result["values"]) == count


@pytest.mark.parametrize("value", ["1.3.6.1.2.1.1", SUBTREE + ".01", SUBTREE + ".4294967296"])
def test_subtree_rejected(value):
    with pytest.raises(ValueError):
        tables.parse_subtree(value)


def test_validation_and_resolution_precede_session():
    agent = Agent()
    for rows in (0, True, 101):
        with pytest.raises(ValueError):
            read(agent, rows)
    with pytest.raises(ValueError):
        read(agent, port=65536)
    with pytest.raises(PermissionError):
        read(agent, port=162)

    def unavailable(auth):
        raise OSError("canary")

    result = read(agent, resolve=unavailable)
    assert result["stop_reason"] == "transport_error"
    assert "canary" not in repr(result)
    assert not hasattr(agent, "settings")
