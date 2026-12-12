"""Encrypted vault files: netops_core recognizes the header and opens them only through the registered opener.

The encryption itself (AES-256-GCM with the NetOps state key) lives in the netops package, because netops_core
may import only the standard library; tests/v1/test_state_at_rest.py covers it with the real key.
"""
from __future__ import annotations

import json
import os

import pytest

from netops_core import vault

CANARY = "CANARY-SEALED-VAULT-PASSWORD"
DOCUMENT = {"version": 2, "credentials": {"fw-a-ro": {"kind": "password", "login": "audit-ro", "value": CANARY}}}
PLAIN = json.dumps(DOCUMENT).encode()
# A stand-in ciphertext: the header followed by bytes that are not the document.
SEALED = vault.SEALED_MAGIC + b"\x00" * 12 + bytes(reversed(PLAIN)) + b"\x01" * 16


def private(path, data):
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        os.write(descriptor, data)
    finally:
        os.close(descriptor)
    return path


@pytest.fixture(autouse=True)
def no_opener(monkeypatch):
    monkeypatch.setattr(vault, "_sealed_opener", None)


def test_an_encrypted_vault_is_opened_by_the_registered_opener_for_its_purpose(tmp_path):
    calls = []

    def opener(raw, purpose):
        calls.append(purpose)
        assert raw == SEALED
        return bytes(reversed(raw[len(vault.SEALED_MAGIC) + 12:-16]))

    vault.use_sealed_opener(opener)
    path = private(tmp_path / "vault.json", SEALED)
    assert vault.load(path).credential("fw-a-ro").use() == CANARY
    assert calls == ["vault"]


def test_a_plain_vault_does_not_use_the_opener(tmp_path):
    vault.use_sealed_opener(lambda raw, purpose: pytest.fail("plain vaults are not opened"))
    assert vault.load(private(tmp_path / "vault.json", PLAIN)).credential("fw-a-ro").use() == CANARY


def test_an_encrypted_vault_without_an_opener_is_refused(tmp_path):
    with pytest.raises(vault.VaultError, match="the file is encrypted and this process has no state key"):
        vault.load(private(tmp_path / "vault.json", SEALED))


def test_an_opener_refusal_is_reported_without_any_value(tmp_path):
    def opener(raw, purpose):
        raise ValueError("cannot authenticate the encrypted state file")

    vault.use_sealed_opener(opener)
    with pytest.raises(vault.VaultError) as raised:
        vault.load(private(tmp_path / "vault.json", SEALED))
    assert "cannot authenticate the encrypted state file" in str(raised.value)
    assert CANARY not in str(raised.value)


def test_the_size_limit_applies_to_the_opened_document(tmp_path):
    vault.use_sealed_opener(lambda raw, purpose: b" " * (vault.VAULT_MAX_BYTES + 1))
    with pytest.raises(vault.VaultError, match="too large"):
        vault.load(private(tmp_path / "vault.json", SEALED))
