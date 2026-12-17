"""Synthetic requests and ticket fields pinned from Admin approval and Store.take_preview."""

from copy import deepcopy

import pytest

from netops_core.plugins.ft.plan import state


@pytest.mark.parametrize(("body", "expected"), [
    ({"request_id": "outer", "device": "edge", "optional": None}, {"device": "edge", "optional": None}),
    ({"request_id": "outer", "request": {"request_id": "inner", "action": "status",
                                          "request": {"request_id": "deep"}}},
     {"request": {"action": "status", "request": {"request_id": "deep"}}}),
    ({"request": [{"request_id": "item"}]}, {"request": [{"request_id": "item"}]}),
    ({"request": None}, {"request": None}),
    ({}, {}),
])
def test_without_request_id(body, expected):
    original = deepcopy(body)
    assert state.without_request_id(body) == expected
    assert body == original


@pytest.mark.parametrize(("kind", "expected"), [
    ("fortiadc-enc", ("device", "kind", "subject", "sha256", "encrypted_tag")),
    ("poe-cycle", ("device", "kind", "subject", "sha256", "generation")),
    ("fortios-maintenance", ("device", "kind", "subject", "sha256", "generation")),
    ("fortios-restore", ("device", "kind", "subject", "sha256", "generation")),
])
def test_preview_fields(kind, expected):
    fields = ("device", "kind", "subject", "sha256", "generation")
    assert state.preview_fields(kind, fields) == expected


def test_fortinet_entries():
    assert state.PREVIEW_KINDS == ("fortiadc-enc", "poe-cycle", "fortios-maintenance", "fortios-restore")
    assert state.APPLY_TOOLS == {"admin_fortios_maintenance": "plan_sha256"}
    assert state.STEP_UNSUPPORTED_KINDS == ("fortiadc-certificate-import",)
