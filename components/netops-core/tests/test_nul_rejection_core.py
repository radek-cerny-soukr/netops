"""CVE-2026-116566: a host with a NUL or another control character is refused before any resolver call."""

from __future__ import annotations

import json
import sys
from contextlib import contextmanager

import pytest

from netops_core.plugins.ft.identity.fortiadc_https import Management, RequestError
from netops_core.inventory import InventoryError, load
from netops_core.validation import unprintable_character

NETWORK_EVENTS = ("socket.getaddrinfo", "socket.gethostbyname", "socket.connect")
_WATCHERS = []


def _record(event, arguments):
    if _WATCHERS and event in NETWORK_EVENTS:
        _WATCHERS[-1].append((event, arguments[:2]))


sys.addaudithook(_record)


@contextmanager
def network_watch():
    seen = []
    _WATCHERS.append(seen)
    try:
        yield seen
    finally:
        _WATCHERS.remove(seen)


HOSTILE = ("fw\x00.attacker.invalid", "192.0.2.1\x00", "fw\x01.example.invalid", "fw\x7f.example.invalid",
           "fw\u200b.example.invalid", "fw\u0085.example.invalid", "fw\n.example.invalid")
PIN = "a" * 64


@pytest.mark.parametrize("value", ("fw.example.invalid", "192.0.2.1", "https://ntfy.example.invalid/x",
                                   "fw-\u00e4.example.invalid", "host name"))
def test_printable_text_has_no_problem(value):
    assert unprintable_character(value) is None


def test_a_null_byte_is_named_with_its_offset():
    assert unprintable_character("ab\x00cd") == "a null byte at offset 2"


def test_another_control_character_is_named_by_its_code_point():
    assert unprintable_character("a\tb") == "the control character U+0009 at offset 1"


def _inventory(tmp_path, address):
    path = tmp_path / "inventory.json"
    path.write_text(json.dumps({"version": 2, "devices": [{
        "name": "fw-a", "platform": "fortios", "address": address, "port": 22, "role": "perimeter",
        "credential": "fw-a-ro", "host_key_fingerprint": "SHA256:" + "A" * 43, "legacy_ssh": None,
        "auditor": {"channel": "ssh", "source": None, "required_sections": ["system global"],
                    "tls_fingerprint": None},
        "helper": None,
    }]}), encoding="utf-8")
    return path


@pytest.mark.parametrize("address", HOSTILE)
def test_the_inventory_refuses_an_address_with_a_control_character(tmp_path, address):
    with network_watch() as seen, pytest.raises(InventoryError) as caught:
        load(_inventory(tmp_path, address))
    assert "address must not contain" in str(caught.value)
    assert caught.value.diagnostic == ("inventory.devices[].address", "control-character")
    assert seen == []


@pytest.mark.parametrize("address", HOSTILE)
def test_fortiadc_management_refuses_the_address_before_any_connection(address):
    with network_watch() as seen, pytest.raises(RequestError) as caught:
        Management(address, 443, PIN)
    assert caught.value.code == "https_address_invalid"
    assert seen == []


def test_fortiadc_management_with_a_clean_address_reaches_the_resolver_on_connect():
    # Control: the same watch sees the resolver call once the address is clean.
    client = Management("127.0.0.1", 1, PIN)
    with network_watch() as seen:
        with pytest.raises(RequestError):
            client._request("GET", "/api/platform/version")
    assert ("socket.getaddrinfo", ("127.0.0.1", 1)) in seen
