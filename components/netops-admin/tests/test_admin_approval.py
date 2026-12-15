"""F-04 (1.0.22): host approval of stored MCP previews in enforce mode.

The tests call MCP tools through a fastmcp client and operator commands through netops_admin.cli.
Device scenarios use simulated devices, including FortiOS and a Fabric Engine pair.
The approval mode is the production default (enforce) unless a test sets it with the operator command.
"""
from __future__ import annotations

import json
from pathlib import Path
import re
import time

import pytest

fastmcp = pytest.importorskip("fastmcp")

from fake_fortios import FakeFortiOS  # noqa: E402
from test_fortios_maintenance import bench  # noqa: E402,F401
from test_changeset import apply as changeset_apply, call as changeset_call, document, lab  # noqa: E402,F401
from test_execute import audit_lines, make_runtime  # noqa: E402
from test_mcp_server import arguments, call  # noqa: E402

import netops_admin.config  # noqa: E402
from netops_admin import cli, gate, mcp_server, state  # noqa: E402

try:  # the regression run on 1.0.21 (RED) has no approval module: its tests fail on their assertions
    from netops_admin import approval
except ImportError:
    approval = None

CODE = "admin_approval_required"
PREVIEW_ID = re.compile(r"^[0-9a-f]{32}$")
APPROVE_SECONDS, APPLY_SECONDS = 3600, 900
MODE_FILE = "approval-mode.json"


@pytest.fixture
def enforced(monkeypatch):
    """The production default without an approval mode file, and a budget clock the test can move forward."""
    if approval is not None:
        monkeypatch.setattr(approval, "DEFAULT", approval.ENFORCE)
    offset = [0.0]
    original = state.Store.budget_now
    monkeypatch.setattr(state.Store, "budget_now", lambda self: original(self) + offset[0])
    return offset


@pytest.fixture
def served(tmp_path, monkeypatch, enforced):
    device = FakeFortiOS()
    runtime = make_runtime(tmp_path, device)
    monkeypatch.setattr(mcp_server, "_CONFIGURATION", runtime.config)
    monkeypatch.setattr(mcp_server, "build_runtime", lambda config: runtime)
    monkeypatch.setattr(netops_admin.config, "load_config", lambda path: runtime.config)
    return device, runtime, enforced


def operator(capsys, *argv):
    """netops admin <argv> as the operator command runs it (role_cli adds --config)."""
    code = cli.main([argv[0], "--config", "unused", *argv[1:]])
    return code, json.loads(capsys.readouterr().out)


def ready(body):
    answer = call("admin_preview", body)
    assert answer["result"] == "ready", answer
    return answer


def applied(body, preview):
    return call("admin_apply", dict(body, expected_plan_sha256=preview["plan_sha256"]))


def refused(answer, state_name):
    assert answer["result"] == "rejected", answer
    assert answer["reason_codes"] == [CODE], answer
    assert answer["reason_details"][0]["state"] == state_name, answer
    return answer


def approval_events(tmp_path):
    return [event for event in audit_lines(tmp_path) if event["event"] == "approval"]


def test_preview_is_stored_and_apply_without_the_approval_of_a_person_is_refused(served, tmp_path):
    device, runtime, _ = served
    preview = ready(arguments())
    block = preview["approval"]
    assert block["status"] == "required" and PREVIEW_ID.fullmatch(block["preview_id"])
    assert block["approve_command"] == "docker compose exec netops netops admin approve " + block["preview_id"]
    # the stored preview: written by Admin in its state directory, nothing a tool of the client can change
    stored = json.loads((tmp_path / "state" / "approvals" / (block["preview_id"] + ".json")).read_text())
    assert stored["plan_sha256"] == preview["plan_sha256"] and stored["approved_at"] is None
    assert stored["device"] == "lab" and stored["tool"] == "admin_apply"

    answer = refused(applied(arguments(), preview), "pending")
    assert answer["reason_details"][0]["preview_id"] == block["preview_id"]
    assert block["approve_command"] in answer["reasons"][0]
    assert "new-host" not in device.addresses and device.applied_blocks == []
    assert runtime.store.records() == []
    assert call("admin_status", {"request_id": arguments()["request_id"]})["result"] == "unknown-operation"
    assert [event["action"] for event in approval_events(tmp_path)] == ["refused"]


def test_apply_after_the_operator_approved_runs_once(served, tmp_path, capsys):
    device, runtime, _ = served
    preview = ready(arguments())
    preview_id = preview["approval"]["preview_id"]
    code, listed = operator(capsys, "approve", "--list")
    assert code == 0 and [item["preview_id"] for item in listed["previews"]] == [preview_id]
    assert listed["previews"][0]["state"] == "pending" and listed["mode"] == "enforce"

    code, approved = operator(capsys, "approve", preview_id, "--reason", "reviewed the address object")
    assert code == 0 and approved["result"] == "approved" and approved["state"] == "approved"
    assert approved["summary"]["request"]["key"] == "new-host"
    assert approved["summary"]["commands"] == preview["commands"]
    assert approved["plan_sha256"] == preview["plan_sha256"]

    answer = applied(arguments(), preview)
    assert answer["result"] == "confirmed", answer
    assert "new-host" in device.addresses
    blocks = len(device.applied_blocks)
    # the same request_id returns its operation without a new approval and without running again
    again = applied(arguments(), preview)
    assert again["change_id"] == answer["change_id"] and len(device.applied_blocks) == blocks
    # the approval is used: the same request under another request_id is refused
    refused(applied(arguments(request_id="req-mcp-0002"), preview), "missing")
    # and the operator cannot approve it again
    code, second = operator(capsys, "approve", preview_id)
    assert code == cli.EXIT_REJECTED and second["reason_codes"] == [CODE]
    events = approval_events(tmp_path)
    assert [event["action"] for event in events] == ["approved", "redeemed", "refused"]
    assert events[0]["preview_id"] == preview_id and events[0]["reason_characters"] == 27
    assert events[1]["plan_sha256"] == preview["plan_sha256"]


def test_an_expired_preview_or_approval_is_refused(served, capsys):
    device, runtime, clock = served
    late = ready(arguments())
    clock[0] += APPROVE_SECONDS + 1
    code, answer = operator(capsys, "approve", late["approval"]["preview_id"])
    assert code == cli.EXIT_REJECTED and "older than" in answer["reasons"][0]

    preview = ready(arguments(request_id="req-mcp-0003"))
    assert operator(capsys, "approve", preview["approval"]["preview_id"])[0] == 0
    clock[0] += APPLY_SECONDS + 1
    refused(applied(arguments(request_id="req-mcp-0003"), preview), "missing")
    assert "new-host" not in device.addresses and device.applied_blocks == []


def test_the_approval_binds_its_own_preview_request_and_hash(served, capsys):
    device, runtime, _ = served
    first = arguments(key="host-a", changes={"subnet": "192.0.2.41/32"}, request_id="req-mcp-a001")
    second = arguments(key="host-b", changes={"subnet": "192.0.2.42/32"}, request_id="req-mcp-b001")
    preview_a, preview_b = ready(first), ready(second)
    assert operator(capsys, "approve", preview_a["approval"]["preview_id"])[0] == 0
    # another preview, the hash of another preview, another request under the approved hash
    answer = refused(applied(second, preview_b), "pending")
    assert answer["reason_details"][0]["preview_id"] == preview_b["approval"]["preview_id"]
    refused(applied(first, preview_b), "missing")
    refused(applied(dict(first, changes={"subnet": "192.0.2.43/32"}), preview_a), "missing")
    assert device.applied_blocks == []
    # the approved preview still applies, with any request_id
    answer = applied(dict(first, request_id="req-mcp-a002"), preview_a)
    assert answer["result"] == "confirmed", answer
    assert "host-a" in device.addresses and "host-b" not in device.addresses


def test_the_operator_turns_the_approval_off_and_on_with_an_audit(served, tmp_path, capsys):
    device, runtime, _ = served
    code, current = operator(capsys, "approval-mode")
    assert code == 0 and (current["mode"], current["source"]) == ("enforce", "default")
    code, answer = operator(capsys, "approval-mode", "off")
    assert code == cli.EXIT_REJECTED and "--reason" in answer["reasons"][0]
    code, changed = operator(capsys, "approval-mode", "off", "--reason", "a single operator lab")
    assert code == 0 and changed["mode"] == "off" and changed["source"] == "operator"

    preview = ready(arguments())
    assert preview["approval"] == {"status": "not-required", "mode": "off"}
    answer = applied(arguments(), preview)
    assert answer["result"] == "confirmed", answer
    assert [(event["action"], event.get("mode")) for event in approval_events(tmp_path)] == [
        ("mode-set", "off"), ("not-required", "off")]
    assert approval_events(tmp_path)[0]["reason_characters"] == len("a single operator lab")

    assert operator(capsys, "approval-mode", "enforce", "--reason", "second person available")[0] == 0
    body = arguments(key="host-c", changes={"subnet": "192.0.2.44/32"}, request_id="req-mcp-c001")
    refused(applied(body, ready(body)), "pending")
    assert "host-c" not in device.addresses
    # an unreadable mode file never relaxes the approval
    (tmp_path / "state" / MODE_FILE).write_text("{not json")
    assert operator(capsys, "approval-mode")[1]["mode"] == "enforce"
    refused(applied(body, ready(body)), "pending")


def test_admin_submit_needs_the_approval_too(served):
    device, runtime, _ = served
    preview = ready(arguments())
    started = call("admin_submit", {"request_id": "req-mcp-0001", "tool": "admin_apply",
                                    "arguments": dict(arguments(), expected_plan_sha256=preview["plan_sha256"])})
    assert started["result"] == "accepted", started
    until = time.monotonic() + 10
    while time.monotonic() < until:
        status = call("admin_status", {"request_id": "req-mcp-0001"})
        if status.get("status") == "finished":
            break
        time.sleep(0.02)
    refused(status["response"], "pending")
    assert device.applied_blocks == []


def test_a_changeset_needs_the_approval_of_its_preview(lab, document, enforced, capsys, tmp_path):  # noqa: F811
    runtime, fw, sw, _ = lab
    preview = changeset_call("admin_changeset_preview", **document)
    assert preview["result"] == "ready" and preview["approval"]["status"] == "required", preview
    answer = changeset_apply(document, preview["changeset_sha256"])
    assert answer["result"] == "rejected" and answer["reason_codes"] == [CODE], answer
    assert not fw.applied_blocks and not sw.applied_blocks

    preview = changeset_call("admin_changeset_preview", **document)
    code = cli.main(["approve", "--config", "unused", preview["approval"]["preview_id"]])
    assert code == 0, capsys.readouterr().out
    capsys.readouterr()
    answer = changeset_apply(document, preview["changeset_sha256"])
    assert answer["result"] == "confirmed", answer
    # a repeated apply of the recorded changeset returns its record without a new approval
    assert changeset_apply(document, preview["changeset_sha256"])["run"] == answer["run"]


def test_approval_events_stay_out_of_the_audit_projection(served, tmp_path, capsys):
    from netops_admin.audit_projection import _project_event

    preview = ready(arguments())
    assert operator(capsys, "approve", preview["approval"]["preview_id"])[0] == 0
    lines = (tmp_path / "audit" / "audit.jsonl").read_bytes().splitlines(keepends=True)
    assert [_project_event(line) for line in lines] == [None]


def test_no_mcp_tool_approves_or_relaxes():
    names = mcp_server.published_tool_names()
    assert not any("approv" in name for name in names)
    assert not any("approv" in name for name in gate.MCP_TOOLS)
    assert gate.CLI_COMMANDS["approve"] == gate.CLI_COMMANDS["approval-mode"] == gate.NOT_GATED


# --- 1.0.22 repair round: the apply tools beside admin_apply in the mode enforce (without approval_off_unless_set) ---

def approval_actions(path):
    """The approval events of an Admin audit file (the fixtures of the other tools keep it in other places)."""
    lines = path.read_text(encoding="utf-8").splitlines() if path.exists() else []
    return [event["action"] for event in map(json.loads, lines) if event["event"] == "approval"]


@pytest.fixture
def schema_enforced(tmp_path, monkeypatch, enforced):
    from test_schema_execute import runtime as schema_runtime

    context, device = schema_runtime(tmp_path, monkeypatch)
    monkeypatch.setattr(mcp_server, "_CONFIGURATION", context.config)
    monkeypatch.setattr(mcp_server, "build_runtime", lambda config: context)
    monkeypatch.setattr(netops_admin.config, "load_config", lambda path: context.config)
    return device, context


def test_schema_apply_needs_the_approval_of_its_preview(schema_enforced, tmp_path, capsys):
    from test_mcp_server import schema_arguments

    device, context = schema_enforced
    body = schema_arguments()
    preview = call("admin_schema_preview", body)
    assert preview["result"] == "ready" and preview["approval"]["status"] == "required", preview
    approved = dict(body, expected_plan_sha256=preview["plan_sha256"])
    refused(call("admin_schema_apply", approved), "pending")
    assert not list(context.store.records()) and not device.applied_blocks

    assert operator(capsys, "approve", preview["approval"]["preview_id"])[0] == 0
    answer = call("admin_schema_apply", approved)
    assert answer["result"] == "confirmed", answer
    # the same request_id returns its operation; the approval itself is used
    assert call("admin_schema_apply", approved)["change_id"] == answer["change_id"]
    refused(call("admin_schema_apply", dict(approved, request_id="req-schema-mcp-0002")), "missing")
    assert len(list(context.store.records())) == 1
    assert approval_actions(tmp_path / "audit.jsonl") == ["refused", "approved", "redeemed", "refused"]


def test_schema_apply_for_a_device_that_cannot_be_determined_is_refused(schema_enforced, tmp_path):
    """Fail closed: no device, no approval to check, no apply."""
    from test_mcp_server import schema_arguments

    device, context = schema_enforced
    body = dict(schema_arguments(), device="unknown-device")
    answer = call("admin_schema_apply", dict(body, expected_plan_sha256="a" * 64))
    refused(answer, "missing")
    assert "cannot be determined" in answer["reasons"][0]
    assert not list(context.store.records()) and not device.applied_blocks
    assert approval_actions(tmp_path / "audit.jsonl") == ["refused"]


@pytest.fixture
def pair_enforced(tmp_path, monkeypatch, enforced):
    from test_fabric_engine_pair import mcp_pair_lab

    lab, runtime, body, names = mcp_pair_lab(tmp_path, monkeypatch)
    monkeypatch.setattr(netops_admin.config, "load_config", lambda path: runtime.config)
    return lab, runtime, body, names


def test_fabric_engine_pair_apply_needs_the_approval_of_its_preview(pair_enforced, tmp_path, capsys):
    lab, runtime, body, names = pair_enforced
    preview = call("admin_fabric_engine_pair_preview", body)
    assert preview["result"] == "ready" and preview["approval"]["status"] == "required", preview
    stored = json.loads((tmp_path / "state" / "approvals" / (preview["approval"]["preview_id"] + ".json")).read_text())
    assert (stored["tool"], stored["device"]) == ("admin_fabric_engine_pair_apply", names[0])
    approved = dict(body, expected_plan_sha256=preview["plan_sha256"])
    refused(call("admin_fabric_engine_pair_apply", approved), "pending")
    assert lab.events == [] and runtime.store.operation_for_request(body["request_id"]) is None

    assert operator(capsys, "approve", preview["approval"]["preview_id"])[0] == 0
    answer = call("admin_fabric_engine_pair_apply", approved)
    assert answer["result"] == "confirmed", answer
    assert lab.writes == [1, 1]
    assert call("admin_fabric_engine_pair_apply", approved)["change_id"] == answer["change_id"]
    assert lab.writes == [1, 1]
    assert approval_actions(tmp_path / "audit.jsonl") == ["refused", "approved", "redeemed"]


def test_fabric_engine_pair_apply_with_an_undetermined_device_is_refused(pair_enforced, tmp_path):
    """Fail closed: the pair binds the approval to its first peer; a peer that is not configured cannot be checked
    and is refused before any device is contacted."""
    lab, runtime, body, names = pair_enforced
    ghost = dict(body, peers=[dict(body["peers"][0], device="example-ghost"), body["peers"][1]])
    answer = call("admin_fabric_engine_pair_apply", dict(ghost, expected_plan_sha256="a" * 64))
    refused(answer, "missing")
    assert "cannot be determined" in answer["reasons"][0]
    assert lab.events == [] and runtime.store.operation_for_request(body["request_id"]) is None
    assert approval_actions(tmp_path / "audit.jsonl") == ["refused"]


@pytest.fixture
def maintenance_enforced(bench, monkeypatch, enforced):  # noqa: F811
    monkeypatch.setattr(mcp_server, "configured_runtime", lambda: bench.runtime)
    monkeypatch.setattr(netops_admin.config, "load_config", lambda path: bench.runtime.config)
    return bench


def maintenance(action, body=None, **options):
    arguments = {"device": "gate", "action": action, **options}
    if body is not None:
        arguments["request"] = body
    return call("admin_fortios_maintenance", arguments)


def test_fortios_maintenance_write_needs_the_approval_of_its_preview(maintenance_enforced, capsys):
    from test_fortios_maintenance import UPTIME, request

    bench = maintenance_enforced
    audit = Path(bench.runtime.config.audit_file)
    preview = maintenance("restart", request())
    assert preview["result"] == "ready" and preview["approval"]["status"] == "required", preview
    stored = bench.runtime.store.root / "approvals" / (preview["approval"]["preview_id"] + ".json")
    assert json.loads(stored.read_text())["tool"] == "admin_fortios_maintenance"
    bench.advance(20)
    refused(maintenance("restart", request(), expected_plan_sha256=preview["plan_sha256"]), "pending")
    assert bench.device.writes == []

    assert operator(capsys, "approve", preview["approval"]["preview_id"])[0] == 0
    bench.device.transcript[UPTIME] = "Uptime: 1 days, 16 hours, 5 minutes\n"
    sent = maintenance("restart", request(), expected_plan_sha256=preview["plan_sha256"])
    assert sent["result"] == "restarting", sent
    assert bench.device.writes == ["execute reboot"]
    # the repeated request_id of the started operation returns it without a new approval and without a write
    again = maintenance("restart", request(), expected_plan_sha256=preview["plan_sha256"])
    assert again.get("reason_codes") != [CODE] and again["change_id"] == sent["change_id"], again
    assert bench.device.writes == ["execute reboot"]
    assert approval_actions(audit) == ["refused", "approved", "redeemed"]
    # status and verify read only and need no approval
    assert maintenance("status")["result"] != "rejected"


def test_fortios_maintenance_approval_ignores_the_nested_request_id(maintenance_enforced, capsys):
    """Like admin_apply, the approval binds the request without its request_id, also inside request. The preview
    ticket of the maintenance action still binds its request_id (plan_changed), but the approval is not refused."""
    from test_fortios_maintenance import request

    bench = maintenance_enforced
    audit = Path(bench.runtime.config.audit_file)
    preview = maintenance("restart", request())
    stored = json.loads((bench.runtime.store.root / "approvals" / (preview["approval"]["preview_id"] + ".json"))
                        .read_text())
    assert "request_id" not in stored["summary"]["request"]["request"]
    assert stored["subject"] == approval.subject("admin_fortios_maintenance", {
        "device": "gate", "action": "restart", "request": request(request_id="restart-002")})
    assert operator(capsys, "approve", preview["approval"]["preview_id"])[0] == 0
    bench.advance(20)
    answer = maintenance("restart", request(request_id="restart-002"), expected_plan_sha256=preview["plan_sha256"])
    assert answer["result"] == "rejected" and answer["reason_codes"] == ["plan_changed"], answer
    assert bench.device.writes == []
    assert approval_actions(audit) == ["approved", "redeemed"]


def test_fortios_maintenance_repeat_of_the_same_request_id_needs_no_new_approval_and_writes_nothing(
        maintenance_enforced, capsys):
    """g8-r2: only the repeat of the same request_id (the same operation) skips the approval, any number of times."""
    from test_fortios_maintenance import UPTIME, request

    bench = maintenance_enforced
    audit = Path(bench.runtime.config.audit_file)
    preview = maintenance("restart", request())
    assert operator(capsys, "approve", preview["approval"]["preview_id"])[0] == 0
    bench.advance(20)
    bench.device.transcript[UPTIME] = "Uptime: 1 days, 16 hours, 5 minutes\n"
    sent = maintenance("restart", request(), expected_plan_sha256=preview["plan_sha256"])
    assert sent["result"] == "restarting", sent
    writes, actions = list(bench.device.writes), approval_actions(audit)
    assert writes == ["execute reboot"] and actions == ["approved", "redeemed"]
    for _ in range(2):
        again = maintenance("restart", request(), expected_plan_sha256=preview["plan_sha256"])
        assert again["change_id"] == sent["change_id"] and again["result"] == sent["result"], again
        assert again["plan_sha256"] == preview["plan_sha256"], again
        assert bench.device.writes == writes and approval_actions(audit) == actions
    # the stored operation answers only under the plan it was approved with
    stale = maintenance("restart", request(), expected_plan_sha256="0" * 64)
    assert stale["result"] == "rejected" and stale["reason_codes"] == ["plan_changed"], stale
    assert bench.device.writes == writes


def test_fortios_maintenance_another_request_id_spends_the_approval_but_is_refused(maintenance_enforced, capsys):
    """g8-r2: another request_id under the approved plan is not a repeat. Its attempt consumes the approval and the
    action is refused without a write; the original request_id then needs a new approval."""
    from test_fortios_maintenance import request

    bench = maintenance_enforced
    audit = Path(bench.runtime.config.audit_file)
    preview = maintenance("restart", request())
    assert operator(capsys, "approve", preview["approval"]["preview_id"])[0] == 0
    bench.advance(20)
    other = maintenance("restart", request(request_id="restart-002"), expected_plan_sha256=preview["plan_sha256"])
    assert other["result"] == "rejected" and other["reason_codes"] == ["plan_changed"], other
    assert approval_actions(audit) == ["approved", "redeemed"] and bench.device.writes == []
    assert bench.runtime.store.operation_for_request("restart-002") is None
    original = maintenance("restart", request(), expected_plan_sha256=preview["plan_sha256"])
    assert original["result"] == "rejected" and original["reason_codes"] == [CODE], original
    assert original["reason_details"][0]["state"] == "missing", original
    assert bench.device.writes == [] and approval_actions(audit)[-1] == "refused"
    assert bench.runtime.store.operation_for_request(request()["request_id"]) is None


# --- a new run of a recorded changeset ID ---

def test_only_the_repeat_of_the_recorded_changeset_run_skips_the_approval(lab, document, enforced, capsys):  # noqa: F811
    runtime, fw, sw, _ = lab
    preview = changeset_call("admin_changeset_preview", **document)
    assert cli.main(["approve", "--config", "unused", preview["approval"]["preview_id"]]) == 0
    capsys.readouterr()
    answer = changeset_apply(document, preview["changeset_sha256"])
    assert answer["result"] == "confirmed", answer
    writes = (len(fw.applied_blocks), len(sw.applied_blocks))
    # the same run (same hash) returns its record
    assert changeset_apply(document, preview["changeset_sha256"])["run"] == answer["run"]
    # another hash under the recorded ID is not a repeat of its run: it needs an approval of its own (another input
    # under the recorded hash is refused by the changeset itself with changeset_id_reused, without a run)
    for other, sha in ((document, "f" * 64), (dict(document, steps=document["steps"][:1]), "e" * 64)):
        refused_answer = changeset_apply(other, sha)
        assert refused_answer["result"] == "rejected" and refused_answer["reason_codes"] == [CODE], refused_answer
    assert (len(fw.applied_blocks), len(sw.applied_blocks)) == writes


# --- the reason of the person and a damaged stored preview ---

@pytest.mark.parametrize("reason", ["Reviewed, add café address", "Résumé checked – maintenance window", "检查完毕",
                                    "café\u00a0window", "café downtime 10\u202fmin"])
def test_the_reason_accepts_ordinary_utf8_text(served, tmp_path, capsys, reason):
    preview = ready(arguments())
    code, approved = operator(capsys, "approve", preview["approval"]["preview_id"], "--reason", reason)
    assert code == 0 and approved["result"] == "approved", approved
    code, changed = operator(capsys, "approval-mode", "off", "--reason", reason)
    assert code == 0 and changed["mode"] == "off", changed
    assert operator(capsys, "approval-mode")[1]["reason"] == reason
    events = approval_events(tmp_path)
    assert [event["reason_characters"] for event in events] == [len(reason), len(reason)]
    assert reason not in (tmp_path / "audit" / "audit.jsonl").read_text(encoding="utf-8")


@pytest.mark.parametrize("reason", ["line\nbreak", "tab\there", "bell\x07", "escape\x1b[31m", "", " " * 3, "x" * 501,
                                    "nul\x00", "del\x7f", "c1\x9b", "lone\udcff", "line\u2028break", "zero\u200bwidth",
                                    "end\n", "\tstart", "end\u2029"])
def test_the_reason_refuses_control_characters(served, capsys, reason):
    preview = ready(arguments())
    code, answer = operator(capsys, "approve", preview["approval"]["preview_id"], "--reason", reason)
    assert code == cli.EXIT_REJECTED and "control characters" in answer["reasons"][0], answer
    code, answer = operator(capsys, "approval-mode", "off", "--reason", reason)
    assert code == cli.EXIT_REJECTED and "control characters" in answer["reasons"][0], answer
    assert operator(capsys, "approval-mode")[1]["mode"] == "enforce"


def test_a_damaged_stored_preview_is_named_and_the_others_stay_usable(served, tmp_path, capsys):
    device, runtime, _ = served
    damaged = ready(arguments(key="host-x", changes={"subnet": "192.0.2.45/32"}, request_id="req-mcp-x001"))
    path = tmp_path / "state" / "approvals" / (damaged["approval"]["preview_id"] + ".json")
    path.write_text("{damaged")
    preview = ready(arguments())
    code, listed = operator(capsys, "approve", "--list")
    assert code == 0 and [item["preview_id"] for item in listed["previews"]] == [preview["approval"]["preview_id"]]
    assert listed["unreadable"] == ["approvals/" + path.name]
    assert "Remove this file" in listed["next_action"]
    code, answer = operator(capsys, "approve", damaged["approval"]["preview_id"])
    assert code == cli.EXIT_REJECTED and answer["reason_codes"] == ["state_unreadable"], answer
    assert "approvals/" + path.name in answer["reasons"][0] and "Remove this file" in answer["reasons"][0]
    # the damaged preview approves nothing; the other one is approved and applied
    refused(applied(arguments(key="host-x", changes={"subnet": "192.0.2.45/32"}, request_id="req-mcp-x001"), damaged),
            "missing")
    assert operator(capsys, "approve", preview["approval"]["preview_id"])[0] == 0
    assert applied(arguments(), preview)["result"] == "confirmed"
    assert path.read_text() == "{damaged" and "host-x" not in device.addresses
