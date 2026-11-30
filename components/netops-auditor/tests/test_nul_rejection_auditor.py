"""CVE-2026-116566: the Auditor refuses a NUL or another control character in the FortiOS REST source, in the
inventory and in the collector, before the host reaches the resolver or the HTTP client."""

from __future__ import annotations

import json
import sys
from contextlib import contextmanager

import pytest

from netops_auditor.collect import CollectError, collect_fortios_rest
from netops_auditor.inventory import InventoryError, load

NETWORK_EVENTS = ("socket.getaddrinfo", "socket.gethostbyname", "socket.connect")
_WATCHERS = []


def _record(event, arguments):
    if _WATCHERS and event in NETWORK_EVENTS:
        seen, block = _WATCHERS[-1]
        seen.append((event, arguments[:2]))
        if block:
            raise AssertionError("unexpected network call for a rejected REST source")


sys.addaudithook(_record)


@contextmanager
def network_watch(*, block=False):
    seen = []
    _WATCHERS.append((seen, block))
    try:
        yield seen
    finally:
        _WATCHERS.pop()


HOSTILE_SOURCES = ("https://fw\x00.attacker.invalid", "https://192.0.2.10\x00:443", "https://fw.example.invalid:443\x00",
                   "https://fw\x0b.example.invalid", "https://fw\u2028.example.invalid")
TLS_FINGERPRINT = "0123456789abcdef" * 4


class Credential:
    def __init__(self):
        self.uses = 0

    def use(self):
        self.uses += 1
        return "canary-token-not-sent"


def _inventory(tmp_path, source):
    path = tmp_path / "inventory.json"
    path.write_text(json.dumps({"version": 2, "devices": [{
        "name": "fw-b", "platform": "fortios", "address": "192.0.2.20", "port": 443, "role": "perimeter",
        "credential": "fw-b-audit-ro", "host_key_fingerprint": None, "legacy_ssh": None,
        "auditor": {"channel": "fortios-rest", "source": source, "required_sections": ["system global"],
                    "tls_fingerprint": TLS_FINGERPRINT},
        "helper": None,
    }]}), encoding="utf-8")
    return path


@pytest.mark.parametrize("source", HOSTILE_SOURCES)
def test_the_inventory_refuses_a_rest_source_with_a_control_character(tmp_path, source):
    with network_watch() as seen, pytest.raises(InventoryError) as caught:
        load(_inventory(tmp_path, source))
    assert "source must not contain" in str(caught.value)
    assert caught.value.diagnostic == ("inventory.devices[].auditor.source", "control-character")
    assert seen == []


def test_the_inventory_keeps_a_clean_rest_source(tmp_path):
    assert load(_inventory(tmp_path, "https://fw.example.invalid:443"))


@pytest.mark.parametrize("source", (*HOSTILE_SOURCES, "\thttps://127.0.0.1:1", "https://127.0.0.1:1\r\n",
                                   "\u00a0https://127.0.0.1:1", "\n"))
def test_nul_rejection_rest_source_before_opening_a_connection(source):
    credential = Credential()
    with network_watch(block=True) as seen, pytest.raises(CollectError) as caught:
        collect_fortios_rest("fw-b", source, credential, "audit-readonly", tls_fingerprint=TLS_FINGERPRINT,
                             timeout=2)
    assert "host must not contain" in str(caught.value)
    assert repr(source) not in str(caught.value)
    assert caught.value.event is None
    assert seen == [] and credential.uses == 0


@pytest.mark.parametrize(("source", "message"), (
    ({"synthetic-only": "host"}, "host must be a non-empty string"),
    ("", "host must be a non-empty string"),
    ("   ", "host must be a non-empty string"),
    ("http://synthetic-only.invalid", "host must be reached over https"),
    ("https://host.invalid/synthetic-only", "host must be a bare host or host:port"),
    ("host.invalid:synthetic-only", "host port must be a number between 1 and 65535"),
    ("host.invalid:" + "9" * 5000, "host port must be a number between 1 and 65535"),
))
def test_nul_rejection_rest_source_errors_do_not_echo_the_input(source, message):
    credential = Credential()
    with network_watch(block=True) as seen, pytest.raises(CollectError) as caught:
        collect_fortios_rest("fw-b", source, credential, "audit-readonly", tls_fingerprint=TLS_FINGERPRINT)
    assert str(caught.value) == message
    assert caught.value.event is None
    assert seen == [] and credential.uses == 0


def test_the_collector_resolves_a_clean_host():
    # Control: the same watch sees the resolver call on the real opener (nothing listens on port 1).
    credential = Credential()
    with network_watch() as seen, pytest.raises(CollectError) as caught:
        collect_fortios_rest("fw-b", " https://127.0.0.1:00001 ", credential, "audit-readonly",
                             tls_fingerprint=TLS_FINGERPRINT, timeout=2)
    assert "cannot open" in str(caught.value)
    assert ("socket.getaddrinfo", ("127.0.0.1", 1)) in seen and credential.uses == 0
