"""Parity with the original host using synthetic schema 1 sections."""
from contextlib import contextmanager, nullcontext

import pytest

from netops.state import OperatorAccessError
from netops_core import transfer_export as export


@pytest.fixture
def sections():
    inventory = {"version": 2, "devices": []}
    vault = {"version": 2, "credentials": {}}
    profile = {"inventory": inventory, "vault": vault, "suppressions": []}
    return {
        "gateway": {
            "settings": {"server_name": "example", "external_port": 443, "admin_enabled": True,
                         "audit": {"mode": "local", "budget_bytes": 1, "segment_bytes": 1, "retention_seconds": 1}},
            "ca": {"certificate_pem": "", "key_pem": ""},
            "tokens": {"owner": "", "read": None},
            "auditor_delegation": {"a" * 64: {"caller": "example", "profile": "one", "collect": True}},
        },
        "admin": {"config": {"version": 1, "devices": {}}, "vault": vault, "notification": None},
        "helper": {"inventory": inventory, "vault": vault, "files": {}},
        "auditor": {**profile, "tenant": "example", "catalog": "", "delegated": {"one": profile}},
    }


@pytest.mark.parametrize("enabled", [True, False])
def test_collection_and_lock(sections, enabled):
    sections["gateway"]["settings"]["admin_enabled"] = enabled
    events = []

    @contextmanager
    def locked():
        events.append("lock")
        try:
            yield
        finally:
            events.append("unlock")

    def read(role, *, enabled=True):
        events.append((role, enabled))
        return [sections[role], [], 7] if role == "admin" else sections[role]

    roles = ["auditor", "gateway", "helper"]
    if enabled:
        roles.insert(0, "admin")
    expected = {"schema": 1, "roles": roles, **{role: sections[role] for role in roles}}
    assert export.collect_payload(read) == (expected, 7)
    events.clear()
    assert export.build_payload(locked, read) == expected
    assert events == ["lock", ("gateway", True), ("admin", enabled), ("helper", True), ("auditor", True), "unlock"]
    assert export.check_ready(locked, read) == []


def test_disabled_admin_still_blocks(sections):
    sections["gateway"]["settings"]["admin_enabled"] = False
    problems = [dict(kind=kind, device="example", operation="change", reason="pending")
                for kind in ("unfinished", "armed", "blocked")]

    def read(role, *, enabled=True):
        if role == "gateway":
            return sections[role]
        assert role == "admin" and not enabled
        return None, problems, 0

    assert export.check_ready(nullcontext, read) == [
        "Export refused: an Admin change is not finished on example (operation change). Finish it or resolve it "
        "with the Admin recover command, then export again. Nothing was written.",
        "Export refused: a safeguard is armed on example (operation change). Wait until the change is confirmed "
        "or reverted, or resolve it with the Admin recover command, then export again. Nothing was written.",
        "Export refused: Admin device example is blocked (pending). Resolve it with the Admin recover or unblock "
        "command, then export again. A block is not exported, so the new instance would not know about it. "
        "Nothing was written."]


def test_missing_delegation(sections):
    sections["auditor"]["delegated"].clear()
    sections["admin"] = [sections["admin"], [], 0]
    assert export.check_ready(nullcontext, lambda role, **kw: sections[role]) == [
        "Export refused: missing delegated Auditor profile. Nothing was written."]


@pytest.mark.parametrize("section", ["gateway", "helper", "auditor", "admin"])
def test_closed_sections_and_safe_readiness_errors(sections, section):
    sections[section]["private_extra"] = "private_value"
    payload = {"schema": 1, "roles": sorted(sections), **sections}
    with pytest.raises(export.ExportFormatError):
        export.check_payload(payload)
    sections["admin"] = [sections["admin"], [], 0]
    errors = export.check_ready(nullcontext, lambda role, **kw: sections[role])
    assert errors == [f"Invalid NetOps export payload: check {section} against schema 1."]
    assert "private" not in errors[0]


def test_only_safe_host_errors_are_reported():
    def unavailable():
        raise OperatorAccessError("busy\nretry")

    assert export.check_ready(unavailable, None, operator_errors=(OperatorAccessError,)) == ["busy", "retry"]
    with pytest.raises(OperatorAccessError):
        export.check_ready(unavailable, None)
