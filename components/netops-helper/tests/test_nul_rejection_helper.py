"""CVE-2026-116566: the Helper normalizes the enrolled host when it loads the authentication context; a NUL or
another control character is refused there, before _resolve_target_ipv4 or the Wi-Fi REST resolver can see it."""

from __future__ import annotations

from base64 import urlsafe_b64encode
from contextlib import contextmanager
import json
import sys

import pytest
from fastmcp.exceptions import ToolError

from netops_core.hostkey import fingerprint_of
from netops_helper import auth, engine, server

NETWORK_EVENTS = ("socket.getaddrinfo", "socket.gethostbyname", "socket.connect")
_WATCHERS = []


def _record(event, arguments):
    if _WATCHERS and event in NETWORK_EVENTS:
        seen, block = _WATCHERS[-1]
        seen.append((event, arguments[:2]))
        if block:
            raise AssertionError("unexpected network call for a rejected Helper host")


sys.addaudithook(_record)


@contextmanager
def network_watch(*, block=False):
    seen = []
    _WATCHERS.append((seen, block))
    try:
        yield seen
    finally:
        _WATCHERS.pop()


def dns_context(host):
    envelope = {
        "alias": "device-a", "host": host, "port": 22, "login": "reader",
        "credential_kind": "password", "secret": "synthetic-fixture",
        "host_key_fingerprint": fingerprint_of("c3ludGhldGlj"),
        "account_role": "read-only", "ssh_platform": None, "enabled_queries": [],
        "egress": {
            "addresses": ["127.0.0.1"], "tcp_ports": [], "udp_ports": [],
            "tcp_port_ranges": [], "udp_port_ranges": [],
            "allow_dns": True, "allow_icmp": False, "tls_server_names": [],
        },
    }
    return urlsafe_b64encode(json.dumps(envelope).encode()).decode().rstrip("=")


@pytest.mark.parametrize("host", ("localhost\x00.invalid", "127.0.0.1\x00", "127.0.0.1\x00.invalid",
                                  "local\x01host", "local\x7fhost", "local\u200bhost", "local\u00adhost"))
def test_nul_rejection_helper_context_before_dns_probe(monkeypatch, host):
    monkeypatch.setattr(engine, "record", lambda *args, **kwargs: None)
    with network_watch(block=True) as seen, pytest.raises(ToolError, match="invalid ephemeral authentication context") as caught:
        server.dns_probe("device-a", auth_context=dns_context(host))
    assert host not in str(caught.value)
    assert seen == []


def test_a_clean_context_reaches_the_dns_resolver(monkeypatch):
    monkeypatch.setattr(engine, "record", lambda *args, **kwargs: None)
    with network_watch() as seen:
        result = server.dns_probe("device-a", auth_context=dns_context("LOCALHOST"))
    assert result["untrusted_device_addresses"] == ["127.0.0.1"]
    assert ("socket.getaddrinfo", ("localhost", None)) in seen


@pytest.mark.parametrize(("host", "expected"), (("192.0.2.1", "192.0.2.1"), ("FW.Example.Invalid", "fw.example.invalid"),
                                                ("bücher.example.invalid", "xn--bcher-kva.example.invalid")))
def test_a_clean_host_is_normalized(host, expected):
    assert auth._normalize_host(host) == expected
