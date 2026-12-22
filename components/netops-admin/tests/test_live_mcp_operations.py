from __future__ import annotations

import asyncio
import hashlib
import json
import os
import threading
from concurrent.futures import Future, ThreadPoolExecutor
from unittest.mock import Mock, patch

import pytest

from test_mcp_server import arguments, call, fastmcp, mcp_server
from test_config import write
from fake_fortios import FakeFortiOS
from netops_admin import cli, execute, readiness
from netops_admin.errors import Rejected
from netops_core.plugins.ft.plan.schema_request import parse as parse_schema_request
from netops_admin.state import Store


@pytest.fixture
def server(tmp_path, monkeypatch):
    device = FakeFortiOS()
    document_path = write(tmp_path)
    document = json.loads(document_path.read_text())
    document.update(state_dir=str(tmp_path / "state"), audit_file=str(tmp_path / "audit" / "audit.jsonl"),
                    notify={"server": "https://notify.example.invalid", "topic_file": str(tmp_path / "notify")})
    document["devices"]["lab"] = document["devices"].pop("fw-lab")
    opened = []

    def config(*tables):
        document["devices"]["lab"]["opt_in"] = list(tables)
        temporary = tmp_path / "admin-next.json"
        temporary.write_text(json.dumps(document))
        temporary.replace(document_path)

    def access(target):
        opened.append(target.opt_in)
        return device

    def runtime(config, **_):
        return execute.Runtime(config, access, notifier=lambda record: "sent", sleep=device.advance,
                               require_export=False)

    monkeypatch.setattr(mcp_server, "_CONFIGURATION", None)
    monkeypatch.setattr(mcp_server, "_RUNTIME_FACTORY", None)
    monkeypatch.setattr(cli, "build_runtime", runtime)
    config()
    mcp_server.configure({mcp_server.CONFIG_VARIABLE: str(document_path)}, runtime_factory=runtime)
    return device, config, opened, document_path


def enroll_command(path):
    return ["enroll", "--config", str(path), "--device", "lab", "--probe", "192.0.2.254/32"]


def enroll(path, capsys):
    assert cli.main(enroll_command(path), require_export=False) == 0
    assert json.loads(capsys.readouterr().out)["enrollment"] == "valid"


def status(request_id):
    return call("admin_status", {"request_id": request_id})


@pytest.fixture
def submission_finished(monkeypatch):
    finished = Future()
    original = mcp_server._run_submission

    def run_submission(*args):
        try:
            original(*args)
        finally:
            finished.set_result(None)

    monkeypatch.setattr(mcp_server, "_run_submission", run_submission)
    return finished


def finished_status(request_id, submission_finished):
    submission_finished.result()
    value = status(request_id)
    assert value["status"] == "finished", value
    return value


def test_status_and_recover_leave_pre_submission_store_unchanged(server, tmp_path):
    _device, _config, opened, _path = server
    root = tmp_path / "state"
    for name in ("operations", "requests", "locks", "blocked", "baselines", "enrollments"):
        (root / name).mkdir(parents=True)
    submissions = root / "submissions"

    runtime = mcp_server.configured_runtime()
    assert not submissions.exists()
    assert runtime.store.submission("missing-request") is None
    assert status("missing-request")["result"] == "unknown-operation"
    assert execute.recover(runtime, "lab") == []
    assert not submissions.exists()
    assert not opened


def test_first_submit_creates_the_receipt_directory(server, submission_finished):
    runtime = mcp_server.configured_runtime()
    submissions = runtime.store.root / "submissions"
    assert not submissions.exists()

    request_id = "first-submission"
    request = {"tool": "admin_doctor", "request_id": request_id, "arguments": {"device": "lab", "local": True}}
    assert call("admin_submit", request)["result"] == "accepted"
    assert submissions.is_dir()
    assert submissions.stat().st_mode & 0o777 == 0o700
    finished = finished_status(request_id, submission_finished)
    assert Store(runtime.store.root).submission(request_id)["response"] == finished["response"]
    assert call("admin_submit", request)["response"] == finished["response"]


def pause_first_snapshot(device, monkeypatch):
    reached, release = Future(), threading.Event()
    original = device.snapshot

    def snapshot():
        if not reached.done():
            reached.set_result(True)
            release.wait()
        return original()

    monkeypatch.setattr(device, "snapshot", snapshot)
    return reached, release


def finish_snapshot_wait(operation, reached):
    # Wake the test if the operation returned before it reached the snapshot.
    def operation_finished(_):
        if not reached.done():
            reached.set_result(False)

    operation.add_done_callback(operation_finished)


def test_running_mcp_uses_a_snapshot_and_observes_operator_enrollment(server, capsys, monkeypatch):
    device, config, opened, path = server
    table = "firewall service custom"
    new = arguments(table=table, key="worker-test-service", changes={"tcp-portrange": "8443"})
    assert not call("admin_doctor", {"device": "lab"})["ready"]
    config(table)
    enroll(path, capsys)
    report = call("admin_doctor", {"device": "lab"})
    assert report["ready"] is True and report["opt_in"] == [table]
    preview = call("admin_preview", new)
    assert preview["result"] == "ready", preview
    approved = dict(new, expected_plan_sha256=preview["plan_sha256"])
    reached, release = pause_first_snapshot(device, monkeypatch)
    with ThreadPoolExecutor(max_workers=1) as pool:
        original = pool.submit(call, "admin_apply", approved)
        finish_snapshot_wait(original, reached)
        try:
            assert reached.result(), original.result()
            config()
            assert cli.main(enroll_command(path), require_export=False) == cli.EXIT_REJECTED
            refusal = json.loads(capsys.readouterr().out)
            assert refusal["reasons"] == ["another operation holds the device lock"]
        finally:
            release.set()
        assert original.result()["result"] == "confirmed"
    assert device.services[new["key"]]["tcp-portrange"] == "8443"
    opened_before = len(opened)
    after = dict(approved, request_id="request-after-revocation")
    for tool, body in (("admin_apply", after), ("admin_preview", new)):
        refused = call(tool, body)
        assert refused["reason_codes"] == ["opt_in_required"]
    assert len(opened) == opened_before
    report = call("admin_doctor", {"device": "lab"})
    assert report["opt_in"] == [] and report["ready"] is False
    enroll(path, capsys)
    report = call("admin_doctor", {"device": "lab"})
    assert report["opt_in"] == [] and report["ready"] is True


def test_submit_survives_client_disconnect_and_replays_while_running_and_finished(
    server, capsys, monkeypatch, submission_finished,
):
    device, _config, _opened, path = server
    enroll(path, capsys)
    request = arguments()
    approved = dict(request, expected_plan_sha256=call("admin_preview", request)["plan_sha256"])
    request_id = request["request_id"]
    submission = {"tool": "admin_apply", "request_id": request_id, "arguments": approved}
    reached, release = pause_first_snapshot(device, monkeypatch)
    finish_snapshot_wait(submission_finished, reached)

    async def accept_then_disconnect():
        async with fastmcp.Client(mcp_server.mcp) as client:
            result = await client.call_tool("admin_submit", submission)
            assert result.structured_content == {
                "tool": "admin_apply", "request_id": request_id, "status": "running", "result": "accepted",
                "strict_layer": None,
            }

    try:
        asyncio.run(accept_then_disconnect())
        assert reached.result(), status(request_id)
        running = status(request_id)
        assert running["status"] == "running" and running["request_id"] == request_id
        assert call("admin_submit", submission)["status"] == "running"
        conflict = dict(submission, arguments=dict(approved, key="another-host"))
        assert call("admin_submit", conflict)["reason_codes"] == ["request_id_reused"]
        assert cli.main(["status", "--config", str(path), "--request-id", request_id]) == 0
        assert json.loads(capsys.readouterr().out)["status"] == "running"
    finally:
        release.set()
    finished = finished_status(request_id, submission_finished)
    assert finished["response"]["result"] == "confirmed"
    assert finished["response"]["request_id"] == request_id
    assert request["key"] in device.addresses and "another-host" not in device.addresses
    writes = len(device.applied_blocks)
    assert call("admin_submit", submission)["response"] == finished["response"]
    assert call("admin_apply", approved)["change_id"] == finished["response"]["change_id"]
    assert len(device.applied_blocks) == writes


def test_prejournal_refusal_remains_available_by_request_id(server, submission_finished):
    _device, _config, opened, path = server
    request = arguments()
    request_id = request["request_id"]
    submission = {"tool": "admin_apply", "request_id": request_id, "arguments": request}
    assert call("admin_submit", submission)["result"] == "accepted"
    finished = finished_status(request_id, submission_finished)
    assert finished["response"]["result"] == "rejected"
    assert not opened
    path.write_text("{")
    assert status(request_id)["response"] == finished["response"]
    assert call("admin_submit", submission)["response"] == finished["response"]


def test_client_timeout_before_acceptance_reply_preserves_the_result(server, monkeypatch, submission_finished):
    from fastmcp.server.middleware import Middleware

    device, _config, _opened, _path = server
    reached, release = pause_first_snapshot(device, monkeypatch)
    finish_snapshot_wait(submission_finished, reached)
    request_id = "request-timeout-before-ack"

    async def lose_reply():
        reply_ready = asyncio.get_running_loop().create_future()
        release_reply = asyncio.Event()

        class HoldReply(Middleware):
            async def on_call_tool(self, context, call_next):
                response = await call_next(context)
                reply_ready.set_result(None)
                await release_reply.wait()
                return response

        slow = fastmcp.FastMCP("delayed-admin-reply")
        slow.add_middleware(HoldReply())
        slow.tool()(mcp_server.admin_submit)
        async with fastmcp.Client(slow) as client:
            pending = asyncio.create_task(client.call_tool("admin_submit", {
                "request_id": request_id, "tool": "admin_doctor", "arguments": {"device": "lab"},
            }))
            try:
                await asyncio.wait((reply_ready, pending), return_when=asyncio.FIRST_COMPLETED)
                assert reply_ready.done() and not pending.done()
                # Expire the client deadline only after the server has prepared the held reply.
                with pytest.raises(TimeoutError):
                    async with asyncio.timeout_at(asyncio.get_running_loop().time()):
                        await pending
            finally:
                release_reply.set()
                pending.cancel()
                await asyncio.gather(pending, return_exceptions=True)

    try:
        asyncio.run(lose_reply())
        assert reached.result(), status(request_id)
        assert status(request_id)["status"] == "running"
    finally:
        release.set()
    assert finished_status(request_id, submission_finished)["response"]["device"] == "lab"


def test_legacy_journal_status_recovers_the_request_id_without_an_index(server, capsys, caplog):
    _device, _config, _opened, path = server
    enroll(path, capsys)
    request = arguments()
    approved = dict(request, expected_plan_sha256=call("admin_preview", request)["plan_sha256"])
    result = call("admin_apply", approved)
    assert result["result"] == "confirmed"
    request_id = request["request_id"]
    store = mcp_server.configured_runtime().store
    (store.requests / (request_id + ".json")).unlink()
    (store.operations / ("0" * 32 + ".json")).write_text("{")
    assert status(request_id)["change_id"] == result["change_id"]
    assert cli.main(["status", "--config", str(path), "--request-id", request_id]) == 0
    assert json.loads(capsys.readouterr().out)["change_id"] == result["change_id"]
    assert "Skipped an unreadable operation journal" in caplog.text


def test_direct_apply_refuses_an_unreadable_journal_without_index(server, capsys, monkeypatch):
    device, _config, opened, path = server
    enroll(path, capsys)
    request = arguments()
    plan = call("admin_preview", request)["plan_sha256"]
    approved = dict(request, expected_plan_sha256=plan)
    original = call("admin_apply", approved)
    assert original["result"] == "confirmed"
    store = mcp_server.configured_runtime().store
    (store.requests / (request["request_id"] + ".json")).unlink()
    (store.operations / (original["change_id"] + ".json")).write_text("{")
    opened.clear()
    commands = Mock()
    for name in ("query", "check_query", "own_query", "apply", "snapshot"):
        recorder = getattr(commands, name)
        recorder.side_effect = getattr(device, name)
        monkeypatch.setattr(device, name, recorder)

    refused = call("admin_apply", approved)
    assert refused["result"] == "rejected" and refused["reason_codes"] == ["state_unreadable"]
    request_path = path.with_name("apply.json")
    request_path.write_text(json.dumps(request))
    assert cli.main(["apply", "--config", str(path), "--device", "lab", "--request", str(request_path),
                     "--expect-plan-sha256", plan], require_export=False) == cli.EXIT_REJECTED
    refused = json.loads(capsys.readouterr().out)
    assert refused["result"] == "rejected" and refused["reason_codes"] == ["state_unreadable"]
    assert not opened
    assert commands.mock_calls == []


def test_abandoned_receipt_is_never_restarted(server):
    _device, _config, opened, _path = server
    arguments = {"device": "lab"}
    runtime = mcp_server.configured_runtime()
    request_id = "abandoned-request"
    encoded = mcp_server._submission_arguments(mcp_server.admin_doctor, arguments)
    fingerprint = mcp_server._submission_fingerprint(runtime, request_id, encoded)
    receipt = {"request_id": request_id, "tool": "admin_doctor", "fingerprint": fingerprint}
    descriptor = runtime.store.try_submission_lock(request_id)
    assert descriptor is not None
    try:
        runtime.store.save_submission(receipt)
    finally:
        os.close(descriptor)
    assert status(receipt["request_id"])["status"] == "interrupted"
    replay = call("admin_submit", {"request_id": receipt["request_id"], "tool": receipt["tool"], "arguments": arguments})
    assert replay["status"] == "interrupted" and replay["result"] == "unknown"
    assert not opened


def test_receipt_without_keyed_fingerprint_is_unreadable(server):
    _device, _config, opened, _path = server
    request_id = "unkeyed-receipt"
    request = {"device": "lab"}
    tool = "admin_doctor"
    encoded = mcp_server._submission_arguments(mcp_server.admin_doctor, request)
    store = mcp_server.configured_runtime().store
    store.save_submission({"request_id": request_id, "tool": tool, "fingerprint": hashlib.sha256(encoded).hexdigest()})
    results = (status(request_id), call("admin_submit", {"tool": tool, "request_id": request_id, "arguments": request}))
    for refused in results:
        assert refused["result"] == "rejected" and refused["reason_codes"] == ["state_unreadable"]
        assert "lacks an hmac-sha256 fingerprint" in refused["reasons"][0]
    assert not opened


@pytest.mark.parametrize("remove_directory", [False, True])
def test_status_handles_a_receipt_disappearing_before_locking(tmp_path, monkeypatch, remove_directory):
    store = Store(tmp_path)
    request_id = "disappearing-receipt"
    store.save_submission({"request_id": request_id, "tool": "admin_doctor", "fingerprint": "hmac-sha256:" + "0" * 64})
    original = store.try_submission_lock

    def remove_receipt(request_id, *, create):
        (store.submissions / (request_id + ".json")).unlink()
        if remove_directory:
            store.submissions.rmdir()
        return original(request_id, create=create)

    monkeypatch.setattr(store, "try_submission_lock", remove_receipt)
    assert store.submission_result(request_id, Mock()) is None
    if remove_directory:
        assert not store.submissions.exists()
    else:
        assert not list(store.submissions.iterdir())


def test_status_and_submit_replay_a_running_direct_apply_without_delivery(server, capsys, monkeypatch):
    device, _config, _opened, path = server
    enroll(path, capsys)
    request = arguments()
    approved = dict(request, expected_plan_sha256=call("admin_preview", request)["plan_sha256"])
    request_id = request["request_id"]
    submission = {"tool": "admin_apply", "request_id": request_id, "arguments": approved}
    # Synchronised by events alone, not by wall-clock timeouts, so a slow or loaded machine cannot fail it:
    # `reached` is set once the apply indexed its request_id or, failing that, once the apply returned; the
    # apply stays inside remember_request until the checks below set `release` (always, in finally).
    reached, release = threading.Event(), threading.Event()
    indexed = []
    original = Store.remember_request

    def wait_after_index(store, recorded_id, *args):
        original(store, recorded_id, *args)
        if recorded_id == request_id:
            indexed.append(recorded_id)
            reached.set()
            release.wait()

    def apply():
        try:
            return call("admin_apply", approved)
        finally:
            reached.set()

    monkeypatch.setattr(Store, "remember_request", wait_after_index)
    refresh = Mock(wraps=execute.refresh_delivery)
    notify = Mock(wraps=execute._deliver_notification)
    monkeypatch.setattr(execute, "refresh_delivery", refresh)
    monkeypatch.setattr(execute, "_deliver_notification", notify)
    store = mcp_server.configured_runtime().store
    with ThreadPoolExecutor(max_workers=1) as pool:
        running = pool.submit(apply)
        try:
            reached.wait()
            assert indexed, running.result()
            change_id = store.request(request_id)["change_id"]
            journal = store.operations / (change_id + ".json")
            before = journal.read_bytes()
            assert store.try_submission_lock(request_id) is None
            assert status(request_id)["status"] == "running"
            assert call("admin_status", {"change_id": change_id})["status"] == "running"
            assert cli.main(["status", "--config", str(path), "--request-id", request_id]) == 0
            assert json.loads(capsys.readouterr().out)["status"] == "running"
            assert call("admin_submit", submission)["change_id"] == change_id
            conflict = dict(submission, arguments=dict(approved, key="another-host"))
            assert call("admin_submit", conflict)["reason_codes"] == ["request_id_reused"]
            unapproved = dict(submission, arguments=dict(approved, expected_plan_sha256="0" * 64))
            assert call("admin_submit", unapproved)["reason_codes"] == ["request_id_reused"]
            assert journal.read_bytes() == before
            refresh.assert_not_called()
            notify.assert_not_called()
        finally:
            release.set()
        result = running.result()
    assert result["result"] == "confirmed"
    writes = len(device.applied_blocks)
    assert not list(store.submissions.iterdir())
    for remove_index in (False, True):
        if remove_index:
            (store.requests / (request_id + ".json")).unlink()
        replay = call("admin_submit", submission)
        assert replay["status"] == "finished" and replay["response"]["change_id"] == change_id
        assert call("admin_submit", conflict)["reason_codes"] == ["request_id_reused"]
    assert len(device.applied_blocks) == writes
    assert not list(store.submissions.iterdir())


def test_replay_reports_interrupted_direct_apply_without_a_device_lock(server, capsys, monkeypatch):
    _device, _config, opened, path = server
    enroll(path, capsys)
    request = arguments()
    approved = dict(request, expected_plan_sha256=call("admin_preview", request)["plan_sha256"])
    request_id = request["request_id"]
    submission = {"tool": "admin_apply", "request_id": request_id, "arguments": approved}
    store = mcp_server.configured_runtime().store

    def interrupt(*args, **kwargs):
        raise RuntimeError("simulated stop after journal admission")

    monkeypatch.setattr(execute, "_audit_start", interrupt)
    with pytest.raises(RuntimeError, match="simulated stop"):
        mcp_server.admin_apply(**approved)
    record = store.operation_for_request(request_id)
    assert record["status"] == "running"
    opened.clear()
    for remove_index in (False, True):
        if remove_index:
            (store.requests / (request_id + ".json")).unlink()
        replay = call("admin_submit", submission)
        assert replay["status"] == "interrupted" and replay["result"] == "unknown"
        assert replay["reason_codes"] == ["operation_interrupted"] and replay["change_id"] == record["change_id"]
        assert store.operation(record["change_id"]) == record
        assert not list(store.submissions.iterdir())
    assert not opened


def test_schema_apply_replays_a_journal_entry(server, monkeypatch):
    _device, _config, opened, _path = server
    body = {"device": "lab", "operations": [{"path": "firewall address", "scope": "root", "owners": [],
                                             "op": "update", "changes": {"comment": "reviewed"}}],
            "reason": "adjust comment", "user_request": "adjust comment", "request_id": "schema-apply-replay"}
    request = parse_schema_request(json.dumps(body).encode())
    change_id, plan = "1" * 32, "2" * 64
    store = mcp_server.configured_runtime().store
    store.save({"change_id": change_id, "request_id": request.request_id, "device": request.device,
                "status": "finished", "result": "confirmed", "plan": {"plan_sha256": plan},
                "request_sha256": request.fingerprint()})
    store.remember_request(request.request_id, change_id, request.fingerprint(), request.device)
    submission = {"tool": "admin_schema_apply", "request_id": request.request_id,
                  "arguments": dict(body, expected_plan_sha256=plan)}
    profile_parser = Mock(side_effect=AssertionError("schema replay called the profile parser"))
    monkeypatch.setattr(mcp_server, "parse_request", profile_parser)
    replay = call("admin_submit", submission)
    assert replay["status"] == "finished" and replay["result"] == "confirmed"
    assert replay["response"]["change_id"] == change_id
    profile_parser.assert_not_called()

    monkeypatch.setattr(mcp_server, "parse_schema_request", Mock(side_effect=RuntimeError("private parser diagnostic")))
    refused = call("admin_submit", submission)
    assert refused["result"] == "rejected" and refused["reason_codes"] == ["submission_input_invalid"]
    assert "private parser diagnostic" not in json.dumps(refused)
    monkeypatch.setattr(mcp_server, "parse_schema_request", parse_schema_request)
    record = store.operation(change_id)
    record["plan"]["commands"] = 1
    store.save(record)
    refused = call("admin_submit", submission)
    assert refused["result"] == "rejected" and refused["reason_codes"] == ["state_unreadable"]
    assert not opened


def test_status_skips_delivery_for_finished_entry_while_device_lock_is_held(server, capsys, monkeypatch):
    _device, _config, _opened, path = server
    enroll(path, capsys)
    request = arguments()
    result = call("admin_apply", dict(request, expected_plan_sha256=call("admin_preview", request)["plan_sha256"]))
    store = mcp_server.configured_runtime().store
    change_id = result["change_id"]
    store.save(dict(store.operation(change_id), audit_delivery="pending"))
    journal = store.operations / (change_id + ".json")
    before = journal.read_bytes()
    refresh = Mock(wraps=execute.refresh_delivery)
    monkeypatch.setattr(execute, "refresh_delivery", refresh)
    with store.lock("lab"):
        assert call("admin_status", {"change_id": change_id})["audit_delivery"] == "pending"
        assert cli.main(["status", "--config", str(path), "--change-id", change_id]) == 0
        assert json.loads(capsys.readouterr().out)["audit_delivery"] == "pending"
    refresh.assert_not_called()
    assert journal.read_bytes() == before


def test_status_propagates_a_rejection_from_refresh_delivery(server, capsys, monkeypatch):
    _device, _config, _opened, path = server
    store = mcp_server.configured_runtime().store
    change_id = "1" * 32
    store.save({"change_id": change_id, "device": "lab", "request_id": "pending-delivery", "status": "finished",
                "result": "confirmed", "audit_delivery": "pending"})
    refusal = Rejected(["could not refresh delivery"], reason_codes=["operation_failed"])
    monkeypatch.setattr(execute, "refresh_delivery", Mock(side_effect=refusal))
    assert call("admin_status", {"change_id": change_id})["reasons"] == refusal.reasons
    assert cli.main(["status", "--config", str(path), "--change-id", change_id]) == cli.EXIT_REJECTED
    assert json.loads(capsys.readouterr().out)["reasons"] == refusal.reasons
    with store.lock("lab"):
        assert store.operation(change_id)["audit_delivery"] == "pending"


def test_submission_receipt_uses_keyed_fingerprint(server, submission_finished):
    _device, _config, _opened, _path = server
    canary = "synthetic-slot-value"
    request = arguments(changes={"subnet": "192.0.2.30/32", "secret-slot": canary})
    request_id = request.pop("request_id")
    submission = {"tool": "admin_apply", "request_id": request_id, "arguments": request}
    assert call("admin_submit", submission)["result"] == "accepted"
    finished_status(request_id, submission_finished)
    store = mcp_server.configured_runtime().store
    receipt = store.submission(request_id)
    encoded = mcp_server._submission_arguments(mcp_server.admin_apply, dict(request, request_id=request_id))
    assert json.loads(encoded) == ["admin_apply", dict(request, request_id=request_id, expected_plan_sha256=None,
                                                      endpoint_impact=None)]
    prefix, _, stored_digest = receipt["fingerprint"].partition(":")
    assert prefix == "hmac-sha256" and stored_digest != hashlib.sha256(encoded).hexdigest()
    assert call("admin_submit", submission)["response"] == receipt["response"]
    assert canary not in (store.submissions / (request_id + ".json")).read_text()
    key_path = store.root / "secret-tag.key"
    key_path.unlink()
    assert call("admin_submit", submission)["reason_codes"] == ["state_unreadable"]
    assert not key_path.exists()


@pytest.mark.parametrize("failure", ["handler", "filter"])
def test_submission_persists_safe_error_if_execution_or_result_filter_fails(
    server, monkeypatch, failure, submission_finished,
):
    _device, _config, _opened, _path = server

    def fail(*args, **kwargs):
        raise RuntimeError("synthetic-exception-detail")

    if failure == "handler":
        monkeypatch.setattr(readiness, "doctor", fail)
    else:
        monkeypatch.setattr(mcp_server._CONFIGURATION, "result_filter", fail)
    request_id = "request-with-error"
    submission = {"tool": "admin_doctor", "request_id": request_id, "arguments": {"device": "lab", "local": True}}
    assert call("admin_submit", submission)["result"] == "accepted"
    response = finished_status(request_id, submission_finished)["response"]
    assert response["reason_codes"] == ["operation_failed"]
    assert "synthetic-exception-detail" not in json.dumps(response)
    assert call("admin_submit", submission)["response"] == response


@pytest.mark.parametrize(("tool", "body"), [
    ("admin_preview", arguments()),
    ("admin_schema_preview", {"device": "lab", "operations": [], "reason": "preview",
                              "user_request": "preview", "request_id": "schema-preview"}),
])
def test_submission_preview_requires_separate_outer_id(server, tool, body):
    _device, _config, opened, _path = server
    refused = call("admin_submit", {"tool": tool, "request_id": body["request_id"], "arguments": body})
    assert refused["reason_codes"] == ["submission_input_invalid"]
    assert not mcp_server.configured_runtime().store.submissions.exists()
    assert not opened


def test_reload_disables_undo_and_unblock_before_checking_if_busy(server):
    _device, _config, _opened, path = server
    document = json.loads(path.read_text())
    path.write_text(json.dumps(dict(document, mcp_undo=True)))
    assert mcp_server.configuration(reload=True).mcp_undo is True
    with mcp_server._ACTIVE:
        path.write_text(json.dumps(dict(document, mcp_undo=False)))
        for tool, kwargs in (
            ("admin_undo", {"change_id": "0" * 32, "reason": "undo", "expected_plan_sha256": "0" * 64}),
            ("admin_unblock_preview", {"device": "lab"}),
            ("admin_unblock", {"device": "lab", "reason": "unblock", "expected_unblock_sha256": "0" * 64}),
            ("admin_changeset_undo", {"changeset_id": "example", "reason": "undo",
                                      "expected_changeset_undo_sha256": "0" * 64}),
        ):
            refused = call(tool, kwargs)
            assert refused["reason_codes"] == ["mcp_undo_disabled"]
            assert "(instance stopped)" in refused["reasons"][0]


def test_invalid_reloaded_configuration_is_not_quoted_to_mcp_client(server):
    _device, _config, _opened, path = server
    canary = "synthetic-private-config-canary"
    document = json.loads(path.read_text())
    document["devices"][canary] = dict(document["devices"]["lab"], platform="unknown")
    path.write_text(json.dumps(document))

    async def calls():
        async with fastmcp.Client(mcp_server.mcp) as client:
            for name, kwargs in (
                ("admin_doctor", {"device": "lab"}),
                ("admin_submit", {"request_id": "invalid-config", "tool": "admin_doctor",
                                  "arguments": {"device": "lab"}}),
            ):
                result = await client.call_tool(name, kwargs, raise_on_error=False)
                assert result.is_error
                assert mcp_server.CONFIGURATION_UNAVAILABLE in result.content[0].text
                assert canary not in result.content[0].text

    asyncio.run(calls())


def test_worker_filters_submitted_response_before_saving_and_gateway_returns_it(server, tmp_path, monkeypatch):
    from netops import gateway, ipc, worker

    _device, _config, _opened, path = server
    role_directory = tmp_path / "admin"
    role_directory.mkdir()
    config_path = role_directory / "config.json"
    config_path.write_bytes(path.read_bytes())
    config_path.chmod(0o600)
    canary = "synthetic-vault-canary-for-submission"
    vault_path = role_directory / "vault.json"
    vault_path.write_text(json.dumps({"version": 2, "credentials": {
        "example": {"kind": "password", "login": "tester", "value": canary},
    }}))
    vault_path.chmod(0o600)
    monkeypatch.setattr(worker, "role_environment", lambda role: role_directory)
    monkeypatch.setattr(worker, "RUNTIME", tmp_path)
    monkeypatch.setattr(worker, "TARGET_LOCK_DIR", tmp_path / "target-locks")
    monkeypatch.setattr(ipc, "RUNTIME", tmp_path)
    monkeypatch.setitem(worker.UIDS, "admin", os.getuid())
    monkeypatch.setitem(worker.UIDS, "gateway", os.getuid())
    monkeypatch.setattr(worker.os, "getgroups", lambda: [worker.TARGET_LOCK_GID])
    monkeypatch.setattr(readiness, "doctor", lambda *args, **kwargs: {"ready": True, "detail": canary})
    request_id = "request-filter-through-ipc"

    async def case():
        task = asyncio.create_task(worker.run("admin"))
        try:
            socket = role_directory / "worker.sock"
            async with asyncio.timeout(8):
                while not socket.exists():
                    if task.done():
                        task.result()
                    await asyncio.sleep(0.01)
                descriptors = (await ipc.rpc("admin", {"action": "list"}))["tools"]
                tools = {item["name"]: gateway.RemoteTool(name=item["name"], parameters=item["inputSchema"],
                                                        role="admin") for item in descriptors}
                accepted = await tools["admin_submit"].run({
                    "request_id": request_id, "tool": "admin_doctor", "arguments": {"device": "lab"},
                })
                assert accepted.structured_content["result"] == "accepted"
                assert accepted.structured_content["strict_layer"] is None
                store = mcp_server.configured_runtime().store
                while True:
                    receipt = store.submission(request_id)
                    if "response" in receipt:
                        break
                    await asyncio.sleep(0.01)
                assert receipt["response"] == {"ready": True, "detail": "[REDACTED]"}
                assert canary not in (store.submissions / (request_id + ".json")).read_text()
                result = await tools["admin_status"].run({"request_id": request_id})
                assert result.structured_content["response"] == receipt["response"]
                assert result.structured_content["strict_layer"] is None
                assert canary not in json.dumps(result.model_dump())
        finally:
            task.cancel()
            await asyncio.gather(task, return_exceptions=True)

    # A real worker owns its process environment. Restore it after this in-process worker exits.
    with patch.dict(os.environ):
        asyncio.run(case())


@pytest.mark.parametrize("tool", ["admin_poe_status", "admin_fortios_maintenance", "admin_status", "admin_submit"])
def test_submit_description_names_the_supported_tools_and_refuses_direct_tools(server, tool):
    _device, _config, opened, _path = server

    async def described():
        async with fastmcp.Client(mcp_server.mcp) as client:
            return {item.name: item.description for item in await client.list_tools()}["admin_submit"]

    description = asyncio.run(described())
    assert "except status and submit" not in description
    assert "call admin_poe_status and admin_fortios_maintenance directly" in description
    assert tool not in mcp_server._SUBMIT_HANDLERS
    refused = call("admin_submit", {"tool": tool, "request_id": "submit-direct-tool", "arguments": {}})
    assert refused["result"] == "rejected" and refused["reason_codes"] == ["submission_input_invalid"]
    assert not opened
