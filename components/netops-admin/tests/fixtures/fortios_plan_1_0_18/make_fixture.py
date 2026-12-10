"""Writes the stored artefacts of tests/test_fortios_plan_values_upgrade.py with the Admin of 1.0.18.

Run with the Admin, Auditor, Helper, Core and `src` sources of the released 1.0.18 tree (commit 953dee64), in the
engine image of the tree, with this file copied into the tests directory and NETOPS_FIXTURE_OUT pointing to a
writable directory (see PROVENANCE.md). The redaction, the planner and the prediction are those of that release.
"""
import json
import os
from pathlib import Path

from conftest import request_bytes
from netops_admin import __version__, engine, fortios_redact, fortios_write_scope, prediction
from netops_admin.request import parse_request
from test_fortios_plan_values_upgrade import (BEFORE, COMMENT_BEFORE, COMMENT_REQUEST, HEADER, KEY, RECORD_COMMENT,
                                              RECORD_KEY, RECORD_REQUEST, REQUEST, VDOM, VDOM_BEFORE, VDOM_HEADER)

OUT = Path(os.environ.get("NETOPS_FIXTURE_OUT", "/nonexistent"))


def test_plan_of_1_0_18():
    assert __version__ == "1.0.18"
    snapshot = fortios_redact.public_text(HEADER + BEFORE, KEY).encode("utf-8")
    # Admin 1.0.18 publishes the values of the configuration: its public text is the configuration itself
    assert bytes(snapshot).decode() == HEADER + BEFORE
    plan = engine.build_plan("fortios", snapshot, parse_request(request_bytes(**REQUEST)), device="lab")
    after = prediction.snapshot_after(HEADER + BEFORE, plan)
    assert engine.verify(plan, fortios_redact.public_text(after, KEY).encode("utf-8"), "after")["result"] == "match"
    assert engine.verify(plan, snapshot, "before")["result"] == "match"
    OUT.mkdir(parents=True, exist_ok=True)
    (OUT / "plan.json").write_text(json.dumps(plan, indent=1, sort_keys=True) + "\n")
    (OUT / "after.conf").write_text(after)


def test_vdom_plan_of_1_0_18():
    """plan-vdom.json, after-vdom.conf: the plan in the VDOM root over the view Admin composes from the scoped
    configuration (fortios_write_scope.project, as access._vdom_snapshot composes a live read)."""
    assert __version__ == "1.0.18"
    composed = fortios_write_scope.project(VDOM_HEADER + VDOM_BEFORE, VDOM)
    snapshot = fortios_redact.public_text(composed, KEY).encode("utf-8")
    assert bytes(snapshot).decode() == composed
    plan = engine.build_plan("fortios", snapshot, parse_request(request_bytes(**REQUEST)), device="lab", vdom=VDOM)
    after = prediction.snapshot_after(composed, plan)
    assert engine.verify(plan, fortios_redact.public_text(after, KEY).encode("utf-8"), "after")["result"] == "match"
    assert engine.verify(plan, snapshot, "before")["result"] == "match"
    OUT.mkdir(parents=True, exist_ok=True)
    (OUT / "plan-vdom.json").write_text(json.dumps(plan, indent=1, sort_keys=True) + "\n")
    (OUT / "after-vdom.conf").write_text(after)


def test_comment_plan_of_1_0_18():
    """plan-comment.json, after-comment.conf: an update of the comment of an address whose comment holds a webhook
    URL with its token."""
    assert __version__ == "1.0.18"
    snapshot = fortios_redact.public_text(HEADER + COMMENT_BEFORE, KEY).encode("utf-8")
    assert bytes(snapshot).decode() == HEADER + COMMENT_BEFORE
    plan = engine.build_plan("fortios", snapshot, parse_request(request_bytes(**COMMENT_REQUEST)), device="lab")
    after = prediction.snapshot_after(HEADER + COMMENT_BEFORE, plan)
    assert engine.verify(plan, fortios_redact.public_text(after, KEY).encode("utf-8"), "after")["result"] == "match"
    assert engine.verify(plan, snapshot, "before")["result"] == "match"
    OUT.mkdir(parents=True, exist_ok=True)
    (OUT / "plan-comment.json").write_text(json.dumps(plan, indent=1, sort_keys=True) + "\n")
    (OUT / "after-comment.conf").write_text(after)


def _device_state(device):
    """The state of FakeFortiOS that test_admin_plan_output_1_0_18.device_of restores."""
    return {"addresses": device.addresses, "actions": device.actions, "triggers": device.triggers,
            "stitches": device.stitches, "trigger_types": device.trigger_types, "fired": sorted(device.fired),
            "clock": device.clock.isoformat(), "next_uuid": next(device.uuids)}


def _record_of_1_0_18(tmp_path, name, block, finish):
    """Admin 1.0.18 runs RECORD_REQUEST on FakeFortiOS (execute.apply, as test_execute) and ``finish`` ends the run at
    the applied ``block`` (1 the safeguard, 2 the change, 3 the removal of the safeguard); the journal record of the
    operation and the state of the device are written to ``name``."""
    from approved_apply import approved_apply
    from fake_fortios import FakeFortiOS
    from test_execute import make_runtime

    device = FakeFortiOS()
    device.addresses[RECORD_KEY]["comment"] = RECORD_COMMENT
    blocks = []

    def stop(fake, lines):
        blocks.append(lines)
        if len(blocks) == block:
            finish(fake, lines)

    device.on_apply = stop
    runtime = make_runtime(tmp_path, device)
    request = parse_request(request_bytes(**RECORD_REQUEST))
    try:
        approved_apply(runtime, "lab", request)
    except KeyboardInterrupt:
        pass
    device.on_apply = None
    device.unreachable = False
    record, = runtime.store.records()
    assert record["plan"]["admin_version"] == "1.0.18"
    assert record["plan"]["predicted"]["before"]["comment"] == RECORD_COMMENT
    OUT.mkdir(parents=True, exist_ok=True)
    (OUT / name).write_text(json.dumps({"record": record, "blocked": runtime.store.blocked("lab"),
                                        "device": _device_state(device)}, indent=1, sort_keys=True) + "\n")
    return record


def test_record_crash_of_1_0_18(tmp_path):
    """record-crash.json: the run of 1.0.18 ends right after the change (KeyboardInterrupt, as
    test_execute.test_crash_after_the_change_is_settled_by_recover); the operation stays running with its safeguard
    on the device."""
    assert __version__ == "1.0.18"

    def crash(fake, lines):
        fake._run(lines)
        raise KeyboardInterrupt

    record = _record_of_1_0_18(tmp_path, "record-crash.json", 2, crash)
    assert record["status"] == "running"


def test_record_unknown_of_1_0_18(tmp_path):
    """record-unknown.json: the management path is lost right after the safeguard was removed (as
    test_mcp_undo_unblock.unknown_after_confirmation); the result is unknown and the device is blocked."""
    assert __version__ == "1.0.18"

    def lost(fake, lines):
        fake.unreachable_after_apply = lambda _lines: True

    record = _record_of_1_0_18(tmp_path, "record-unknown.json", 3, lost)
    assert (record["status"], record["result"]) == ("finished", "unknown") and record["device_blocked"]
