"""Synthetic changeset documents and outcomes captured from the pre-extraction model."""
import json
from pathlib import Path

import pytest

from netops_core import changeset as model
from netops_core.api import Rejected
from netops_core.profile_request import Request

ID = "batch-01"
DOC = dict(changeset_id=ID, reason="Příprava", user_request="Set names", steps=[{"device": "a"}, {"device": "b"}])
STEPS = [
    dict(index=1, device="a", pin="first", request_id="batch-01:01", request_sha256="a" * 64,
         platform="fortios", firmware="7.6.8", firmware_support_status="tested", plan_sha256="c" * 64,
         state="confirmed", owner="batch-01/0123456789abcdef/01", change_id="e" * 32),
    dict(index=2, device="b", pin="second", request_id="batch-01:02", request_sha256="b" * 64,
         platform="ios", firmware="15", firmware_support_status="unknown", plan_sha256="d" * 64, state="not-run"),
]
META = {"order": [[1, "a", "a" * 64], [2, "b", "b" * 64]]}
UNDO = [dict(index=1, device="a", pin="first", request_id="undo-" + "e" * 32, undo_of="e" * 32,
             platform="fortios", undo_request_sha256="f" * 64, plan_sha256="1" * 64, state="not-run")]
MANUAL = [dict(index=2, device="b", code="stopped", status="skipped")]
PINS = Path(__file__).with_name("changeset_expected.json")


def outcomes(m, request, rejection):
    result = {}
    for name, patch in [
        ("ok", {}), ("id", dict(changeset_id="bad!")), ("reason", dict(reason=" ")),
        ("request", dict(user_request="x" * 4001)), ("count", dict(steps=[{}])),
        ("bytes", dict(steps=["ž" * 33000, {}])), ("nan", dict(steps=[float("nan"), {}])),
        ("fields", dict(extra=1)),
    ]:
        try:
            result[name] = m.raw_document(DOC | patch)
        except rejection as exc:
            result[name] = [exc.reasons, exc.reason_codes, exc.reason_details]
    requests = [request(device, "vlan", "update", "2", {"name": "new"}, "why", "set", "batch-01:01")
                for device in ("a", "b")]
    result["metadata"] = m.input_metadata(DOC, requests)
    result["legacy"] = m.input_metadata(DOC, requests, legacy=True)
    result["preview"] = m.preview_digest(ID, META, STEPS)
    result["legacy_preview"] = m.preview_digest(ID, result["legacy"], STEPS)
    result["undo"] = m.undo_digest(ID, UNDO, MANUAL)
    result["legacy_undo"] = m.undo_digest(ID, UNDO, MANUAL, legacy_reason="a" * 64)
    old = META | {"plan_sha256": ["c" * 64, "d" * 64]}
    for name, patch in [
        ("same", {}), ("plan", dict(plan_sha256=["c" * 64, "e" * 64])),
        ("short", dict(order=META["order"][:1])), ("changed", dict(order=[[1, "c", "a" * 64]])),
        ("reordered", dict(order=[[1, "b", "b" * 64], [2, "a", "a" * 64]])),
    ]:
        result[name] = m.difference(old, old | patch)
    return result


def state_cases(pins):
    base = dict(version=1, changeset_id=ID)
    ticket = dict(kind="apply", sha256="d" * 64, server_instance="e" * 32, issued_at=1.5,
                  generation={"a": "a" * 64, "b": "b" * 64})
    binding = dict(input=META, steps=STEPS, changeset_sha256=pins["preview"])
    history = META | dict(changeset_sha256=pins["preview"], plan_sha256=["c" * 64, "d" * 64])
    preview = dict(base, current=binding, history=[history])
    undo = dict(base, steps=UNDO, manual_steps=MANUAL, changeset_undo_sha256=pins["undo"])
    record = dict(base, **binding, status="finished", run="0123456789abcdef",
                  undo_runs=[dict(undo, run="fedcba9876543210", status="running")])
    return {
        "tickets": [ticket, dict(ticket, issued_at=True), dict(ticket, sha256="A" * 64)],
        "previews": [preview, dict(preview, history=[history] * 5), dict(preview, current=dict(binding, input={}))],
        "undo-previews": [undo, dict(undo, manual_steps=[]), dict(undo, steps=[dict(UNDO[0], request_id="bad")]),
                          dict(undo, reason_sha256="a" * 64, changeset_undo_sha256=pins["legacy_undo"])],
        "records": [record, dict(record, run="f" * 16), dict(record, steps=[STEPS[0], dict(STEPS[1], pin="first")]),
                    dict(record, steps=[dict(STEPS[0], request_id="other"), STEPS[1]]),
                    dict(record, undo_runs=[dict(record["undo_runs"][0], manual_steps=[{}])])],
    }


def test_document_and_approvals():
    assert outcomes(model, Request, Rejected) == json.loads(PINS.read_text())["model"]


@pytest.mark.parametrize("kind", ["tickets", "previews", "undo-previews", "records"])
def test_state(kind):
    pins = json.loads(PINS.read_text())
    values = state_cases(pins["model"])[kind]
    assert [model.valid_state(kind, value, ID, platforms={"fortios", "ios"})
            for value in values] == pins["states"][kind]
