from __future__ import annotations

from copy import deepcopy
import dataclasses
import json
import multiprocessing
import os
from pathlib import Path
import signal

import pytest

from enrollment_helpers import certify
from fake_exos import FakeExos
from fake_fortios import FakeFortiOS
from test_areg_mcp import outcome, tools
from test_execute import make_runtime as fortios_runtime
from test_execute_exos import make_runtime as exos_runtime
from test_fortios_tables_registry import runtime_for  # noqa: F401

from netops_core.tools import tool_failed
from netops_admin import audit, cli, config, engine, execute, mcp_server
from netops_admin.audit_projection import _project_event
from netops_admin.changeset import model, run
from netops_admin.changeset.journal import Journal
from netops_admin.errors import Rejected
from netops_admin.jsontext import parse
from netops_admin.state import write_atomic

CANARY = "free-text-canary-X24-B91"
BACK = "restore the lab objects"


@pytest.fixture
def lab(tmp_path, monkeypatch):
    fw, sw = FakeFortiOS(), FakeExos()
    planned = fortios_runtime(tmp_path / "fw", fw)
    exos = exos_runtime(tmp_path / "sw", sw)
    devices = {"lab": planned.config.devices["lab"],
               "sw": dataclasses.replace(exos.config.devices["sw"], host_key_fingerprint="SHA256:" + "B" * 43),
               "lab3": dataclasses.replace(planned.config.devices["lab"], name="lab3",
                                           host_key_fingerprint="SHA256:" + "C" * 43)}
    cfg = dataclasses.replace(planned.config, devices=devices, mcp_undo=True,
                              notify=config.Notify("https://example.test", "/unused", 1, True))
    third = FakeFortiOS("lab3")
    fakes = {"lab": fw, "sw": sw, "lab3": third}

    def sleep(seconds):
        for fake in fakes.values():
            fake.advance(seconds)

    runtime = execute.Runtime(cfg, lambda device: fakes[device.name], sleep=sleep, monotonic=lambda: sw.uptime,
                              require_export=False)
    for name, fake in fakes.items():
        certify(runtime, fake, name)
    monkeypatch.setattr(mcp_server, "_CONFIGURATION", cfg)
    monkeypatch.setattr(mcp_server, "build_runtime", lambda config: runtime)
    monkeypatch.setattr(cli, "build_runtime", lambda config, **kwargs: runtime)
    monkeypatch.setattr(config, "load_config", lambda path: cfg)
    return runtime, fw, sw, third


@pytest.fixture
def document():
    return {"changeset_id": "m0-live-shape", "reason": "measure " + CANARY, "user_request": "fixture " + CANARY,
            "steps": [
                {"device": "lab", "table": "firewall address", "op": "create", "key": "m0-host",
                 "changes": {"subnet": "192.0.2.92/32"}},
                {"device": "sw", "table": "vlan", "op": "create", "key": "m0-vlan", "changes": {"tag": 3915}},
            ]}


def call(name, **arguments):
    answer = outcome(mcp_server.mcp, name, arguments)
    assert "error" not in answer, answer
    return answer


def preview(document):
    answer = call("admin_changeset_preview", **document)
    assert answer["result"] == "ready", answer
    return answer


def apply(document, sha):
    return call("admin_changeset_apply", **document, expected_changeset_sha256=sha)


def undo_preview(document):
    return call("admin_changeset_undo_preview", changeset_id=document["changeset_id"], reason=BACK)


def undo(document, sha, reason=BACK):
    return call("admin_changeset_undo", changeset_id=document["changeset_id"], reason=reason,
                expected_changeset_undo_sha256=sha)


def cli_call(tmp_path, capsys, *arguments):
    rc = cli.main(["changeset", *map(str, arguments), "--config", str(tmp_path / "conf.json")], require_export=False)
    return rc, parse(capsys.readouterr().out.encode())


def assert_refusal(answer, code):
    assert answer["result"] in ("rejected", "unknown-operation", "unknown", "revert-failed"), answer
    assert code in answer["reason_codes"], answer
    assert "changeset_sha256" not in answer or answer.get("record_persisted") is True


def test_mcp_cycle_through_real_execute_simulators_and_gateway(lab, document):
    runtime, fw, sw, _ = lab
    names = tools(mcp_server.mcp)
    assert len(names) == 19
    assert {"admin_submit", "admin_poe_status", "admin_fortios_maintenance"} <= set(names)
    assert set(names["admin_status"]["properties"]) == {"change_id", "request_id", "changeset_id"}
    approved = preview(document)
    assert [(s["index"], s["result"]) for s in approved["steps"]] == [(1, "ready"), (2, "ready")]
    assert not fw.applied_blocks and not sw.applied_blocks
    assert not runtime.store.records()
    applied = apply(document, approved["changeset_sha256"])
    assert applied["result"] == "confirmed", applied
    assert not tool_failed("admin", "admin_changeset_apply", {"structuredContent": applied})
    assert fw.addresses["m0-host"]["subnet"] == "192.0.2.92 255.255.255.255"
    assert sw.vlans["m0-vlan"]["tag"] == "3915"
    assert sw.saves == 1 and not sw.unsaved
    operations = runtime.store.records()
    assert len(operations) == 2 and all(op["changeset_owner"].startswith(document["changeset_id"] + "/") for op in operations)
    assert apply(document, approved["changeset_sha256"])["run"] == applied["run"]
    status = call("admin_status", changeset_id=document["changeset_id"])
    assert status["derived_state"] == "confirmed"
    returning = undo_preview(document)
    assert returning["result"] == "ready", returning
    assert [s["index"] for s in returning["steps"]] == [2, 1]
    returned = undo(document, returning["changeset_undo_sha256"])
    assert returned["result"] == "reverted", returned
    assert not tool_failed("admin", "admin_changeset_undo", {"structuredContent": returned})
    assert "m0-host" not in fw.addresses and "m0-vlan" not in sw.vlans
    assert sw.saves == 2 and not sw.unsaved
    assert call("admin_status", changeset_id=document["changeset_id"])["derived_state"] == "reverted"
    assert len(runtime.store.records()) == 4
    events = [_project_event(line) for line in runtime.audit.path.read_bytes().splitlines()
              if json.loads(line)["event"] == "changeset-step"]
    assert [(event["phase"], event["device"]) for event in events] == [
        ("apply", "lab"), ("apply", "sw"), ("undo", "sw"), ("undo", "lab")]
    for file in [*Path(runtime.config.state_dir).rglob("*.json"), Path(runtime.config.audit_file)]:
        assert CANARY not in file.read_text(), file.name


@pytest.mark.parametrize("device", [{}, {"device": None}, {"device": ".oneshot.lab"}])
def test_changeset_audit_rejects_a_step_without_a_valid_device(tmp_path, device):
    log = audit.AuditLog(tmp_path / "operations.jsonl")
    with pytest.raises(ValueError, match="requires a valid device alias"):
        log.event("changeset-step", **device)
    assert not log.path.exists()


def test_cli_uses_approved_hash_without_mcp_ticket(lab, document, capsys, tmp_path):
    runtime = lab[0]
    cfg = runtime.config
    cfg.lab_measurement["lab"] = cfg.devices["lab"].host_key_fingerprint

    def transitions():
        return [event["action"] for line in runtime.audit.path.read_text().splitlines()
                if (event := json.loads(line))["event"] == "administrative"
                and event["action"].startswith("lab-measurement:")]

    doc = tmp_path / "requests.json"
    doc.write_text(json.dumps(document))
    rc, p = cli_call(tmp_path, capsys, "preview", doc)
    assert rc == 0, p
    assert transitions() == []
    rc, a = cli_call(tmp_path, capsys, "apply", doc, "--expect-changeset-sha256", p["changeset_sha256"])
    assert rc == 0 and a["result"] == "confirmed", a
    assert transitions() == ["lab-measurement: enabled"]
    cfg.lab_measurement.clear()
    _, status = cli_call(tmp_path, capsys, "status", document["changeset_id"], "--steps")
    assert len(status["steps"]) == 2
    _, items = cli_call(tmp_path, capsys, "list")
    assert [row["changeset_id"] for row in items["changesets"]] == [document["changeset_id"]]
    rc, p = cli_call(tmp_path, capsys, "undo", document["changeset_id"], "--preview", "--reason", BACK)
    assert rc == 0 and p["result"] == "ready", p
    assert transitions() == ["lab-measurement: enabled"]
    rc, returned = cli_call(tmp_path, capsys, "undo", document["changeset_id"], "--reason", BACK,
                            "--expect-changeset-undo-sha256", p["changeset_undo_sha256"])
    assert rc == 0 and returned["result"] == "reverted", returned
    assert transitions() == ["lab-measurement: enabled", "lab-measurement: disabled"]
    rc, refused = cli_call(tmp_path, capsys, "status", "nonexistent")
    assert rc == 3
    assert_refusal(refused, "changeset_not_found")


def test_cli_changeset_preview_and_apply_with_connection_warnings(lab, document, runtime_for, tmp_path, capsys):
    runtime, fw, _, _ = lab
    status = Path(__file__).parent / "fixtures/fortios_oneshot/fg60-version.txt"
    # Derive an untested identity from the captured FortiGate version line.
    fw.system_status_banner = status.read_text().strip().replace("v7.6.8,build3744", "v8.0.0,build0167")
    wired = runtime_for(tmp_path / "wired", fw)
    runtime.config = dataclasses.replace(
        runtime.config, devices={**runtime.config.devices, "lab": wired.config.devices["lab"]},
    )
    certify(runtime, fw, "lab")
    existing_factory = runtime.access_factory
    runtime.access_factory = lambda device: (
        wired.access_factory(device) if device.name == "lab" else existing_factory(device)
    )
    path = tmp_path / "requests.json"
    path.write_text(json.dumps(document))

    code, result = cli_call(tmp_path, capsys, "preview", path)
    assert (code, result["result"]) == (0, "ready"), json.dumps(result)
    [warning] = result["warnings"]
    assert (warning["target"], warning["code"], warning["device_version"]) == (
        "lab", "firmware_untested", "8.0.0 build0167",
    )
    assert all("warnings" not in step for step in result["steps"])
    journal = Journal(runtime, document["changeset_id"])
    approved = journal.read("previews")["current"]
    digest = result["changeset_sha256"]
    assert digest == approved["changeset_sha256"]
    assert digest == model.preview_digest(journal.id, approved["input"], approved["steps"])
    assert "warnings" not in approved

    code, applied = cli_call(tmp_path, capsys, "apply", path, "--expect-changeset-sha256", digest)
    assert (code, applied["result"]) == (0, "confirmed"), applied
    record = journal.read("records")
    assert record["changeset_sha256"] == digest
    assert model.preview_digest(journal.id, record["input"], record["steps"]) == digest
    assert "warnings" not in record
    assert "m0-host" in wired.lab.device.addresses


@pytest.mark.parametrize("edit,expected,index", [
    ({"request_id": "injected"}, "changeset_input_invalid", 1),
    ({"device": "unconfigured"}, "changeset_target_changed", 1),
    ({"op": "clear"}, "changeset_step_unsupported", 1),
    ({"op": "execute"}, "changeset_step_unsupported", 1),
    ({"op": "failover"}, "changeset_step_unsupported", 1),
    ({"op": "save"}, "changeset_step_unsupported", 1),
    ({"op": "not-an-operation"}, "changeset_input_invalid", 1),
    ({"op": "checkpoint"}, "changeset_step_unsupported", 1),
    ({"op": "upgrade"}, "changeset_step_unsupported", 1),
    ({"table": "batch", "op": "update", "key": "batch", "changes": [
        {"table": "firewall address", "op": "create", "key": "m0-a", "changes": {}},
        {"table": "firewall address", "op": "save", "key": "m0-b", "changes": {}},
    ]}, "changeset_step_unsupported", "1.2"),
])
def test_indexed_refusals_before_transport(lab, document, edit, expected, index):
    runtime, _, _, _ = lab
    runtime.access_factory = lambda device: pytest.fail("contacted the device during an input refusal")
    document["steps"][0].update(edit)
    answer = call("admin_changeset_preview", **document)
    assert_refusal(answer, expected)
    assert answer["steps"][0]["index"] == index


def test_registry_exclusion_before_transport(lab, document, monkeypatch):
    runtime, _, _, _ = lab
    from netops_admin import plugin_host
    fortios_tables = plugin_host.native("admin.fortios_tables")
    real = fortios_tables.hooks

    def hooks(table):
        selected = real(table)
        return dataclasses.replace(selected, changeset_step=False) if table == "firewall address6" else selected

    monkeypatch.setattr(fortios_tables, "hooks", hooks)
    document["steps"][0].update(table="firewall address6", changes={"ip6": "2001:db8::/64"})
    runtime.access_factory = lambda device: pytest.fail("opened a session for a disallowed table")
    assert_refusal(call("admin_changeset_preview", **document), "changeset_step_not_returnable")


def test_ticket_consumption_and_hash_diagnostics(lab, document):
    assert_refusal(apply(document, "a" * 64), "changeset_preview_required")
    first = preview(document)
    assert_refusal(call("admin_changeset_apply", **document), "changeset_plan_changed")
    assert_refusal(apply(document, first["changeset_sha256"]), "changeset_preview_not_issued")
    reordered = deepcopy(document)
    reordered["steps"].reverse()
    second = preview(reordered)
    mismatch = apply(reordered, first["changeset_sha256"])
    assert_refusal(mismatch, "changeset_plan_changed")
    assert mismatch["reason_details"][0]["first_different_step"] == "order"
    assert_refusal(apply(reordered, second["changeset_sha256"]), "changeset_preview_not_issued")
    applied = apply(reordered, preview(reordered)["changeset_sha256"])
    assert applied["result"] == "confirmed", applied
    assert_refusal(apply(document, first["changeset_sha256"]), "changeset_id_reused")
    assert_refusal(call("admin_status", changeset_id="not-there"), "changeset_not_found")


def test_foreign_operation_that_wins_after_cli_preview_is_never_adopted(lab, document):
    runtime, fw, sw, _ = lab
    approved = run.preview(runtime, document, issue=False)
    request = model.step_input(document, 1, document["steps"][0])
    other = execute.apply(runtime, "lab", request, expected_plan_sha256=approved["steps"][0]["plan_sha256"])
    assert other["result"] == "confirmed"
    answer = run.apply(runtime, document, approved["changeset_sha256"], ticket=False)
    assert_refusal(answer, "changeset_step_foreign")
    assert answer["steps"][0]["foreign_change_id"] == other["change_id"]
    assert "change_id" not in answer["steps"][0]
    assert answer["steps"][1]["state"] == "not-run" and not sw.applied_blocks
    assert "m0-host" in fw.addresses


@pytest.mark.parametrize("fault", ["readback", "remapped", "notification", "step-audit", "result-audit"])
def test_stop_preserves_confirmed_steps_and_never_runs_step_three(lab, document, monkeypatch, fault):
    runtime, fw, sw, third = lab
    if fault != "result-audit":
        document["steps"].append(dict(document["steps"][0], device="lab3"))
    document["steps"][1]["changes"]["description"] = "verify me"
    approved = run.preview(runtime, document, issue=False)
    assert approved["result"] == "ready", approved
    if fault == "readback":
        sw.drop_description = True
    elif fault == "remapped":
        runtime.config.devices["sw"] = dataclasses.replace(runtime.config.devices["sw"],
                                                            host_key_fingerprint="SHA256:" + "D" * 43)
    elif fault == "notification":
        runtime.notifier = lambda item: "failed" if item["device"] == "sw" else "sent"
    else:
        event = audit.AuditLog.event

        def faulty(self, kind, **fields):
            if (fault == "step-audit" and kind == "changeset-step" and fields["index"] == 2
                    or fault == "result-audit" and kind == "changeset-result"):
                raise OSError("audit unavailable")
            return event(self, kind, **fields)

        monkeypatch.setattr(audit.AuditLog, "event", faulty)
    answer = run.apply(runtime, document, approved["changeset_sha256"], ticket=False)
    assert answer["result"] == "unknown", answer
    assert answer["stopped_at"] == 2 and "m0-host" in fw.addresses and not third.applied_blocks
    assert tool_failed("admin", "admin_changeset_apply", {"structuredContent": answer})
    if fault == "remapped":
        assert_refusal(answer, "changeset_target_changed")
    if fault == "result-audit":
        assert run.apply(runtime, document, approved["changeset_sha256"], ticket=False)["result"] == "unknown"
    if fault == "notification":
        returning = undo_preview(document)
        assert returning["incomplete"]
        returned = undo(document, returning["changeset_undo_sha256"])
        assert returned["result"] == "unknown" and returned["manual_steps"]
        assert "m0-host" not in fw.addresses and "m0-vlan" in sw.vlans


def test_flock_and_interrupted_marker_are_real_across_processes(lab, document):
    runtime, _, _, _ = lab
    approved = run.preview(runtime, document, issue=False)
    ctx = multiprocessing.get_context("fork")
    creating, observed = ctx.Pipe(duplex=False)

    def interrupt():
        def hold(_device):
            observed.send(True)
            signal.pause()

        runtime.access_factory = hold
        run.apply(runtime, document, approved["changeset_sha256"], ticket=False)

    process = ctx.Process(target=interrupt)
    process.start()
    try:
        assert creating.poll(10) and creating.recv()
        with pytest.raises(Rejected) as busy:
            run.undo_preview(runtime, document["changeset_id"], BACK, issue=False, interrupted=True)
        assert busy.value.reason_codes == ["changeset_running"]
        assert run.status(runtime, document["changeset_id"], steps=True)["status"] == "running"
        with pytest.raises(Rejected) as busy:
            run.preview(runtime, document, issue=False)
        assert busy.value.reason_codes == ["changeset_running"]
    finally:
        process.kill()
        process.join(10)
    assert process.exitcode == -signal.SIGKILL
    answer = run.undo_preview(runtime, document["changeset_id"], BACK, issue=False, interrupted=True)
    assert answer["manual_steps"][0]["status"] == "unverified"
    assert run.status(runtime, document["changeset_id"], steps=True)["status"] == "interrupted"


@pytest.mark.parametrize("window", ["prepared", "written", "confirmed"])
def test_recover_changes_selection_after_interruption(lab, document, monkeypatch, window):
    runtime, fw, sw, _ = lab
    approved = run.preview(runtime, document, issue=False)

    class Interrupted(BaseException):
        pass

    def interrupted(fake, commands):
        if window == "written" and not any(line.strip() == 'edit "m0-host"' for line in commands):
            return
        if window == "written":
            fake._run(commands)
        raise Interrupted

    with monkeypatch.context() as fault:
        if window == "confirmed":
            read_records = runtime.store.records

            def after_confirmation():
                records = read_records()
                if any(record.get("changeset_owner") and record["result"] == "confirmed" for record in records):
                    raise Interrupted
                return records

            fault.setattr(runtime.store, "records", after_confirmation)
        else:
            fault.setattr(fw, "on_apply", interrupted)
        with pytest.raises(Interrupted):
            run.apply(runtime, document, approved["changeset_sha256"], ticket=False)
    assert ("m0-host" in fw.addresses) is (window != "prepared")
    assert not sw.applied_blocks
    record, = runtime.store.records()
    assert record["status"] == ("finished" if window == "confirmed" else "running")
    assert run.status(runtime, document["changeset_id"], steps=True)["status"] == "running"
    stopped = run.undo_preview(runtime, document["changeset_id"], BACK, issue=False, interrupted=True)
    assert stopped["result"] == ("ready" if window == "confirmed" else "rejected"), stopped
    if window == "confirmed":
        assert not stopped["manual_steps"] and [item["index"] for item in stopped["steps"]] == [1]
        answer = run.undo(runtime, document["changeset_id"], BACK, stopped["changeset_undo_sha256"], ticket=False)
        assert answer["result"] == "reverted" and "m0-host" not in fw.addresses
        return
    assert stopped["manual_steps"][0]["code"] == "operation_unfinished"
    recovered = execute.recover(runtime, "lab")
    assert recovered and recovered[0]["status"] == "finished" and recovered[0]["result"] == "reverted"
    assert "m0-host" not in fw.addresses and runtime.store.blocked("lab") is None
    assert run.status(runtime, document["changeset_id"], steps=True)["steps"][0]["operation_status"] == "finished"
    settled = run.undo_preview(runtime, document["changeset_id"], BACK, issue=False)
    assert settled["reason_codes"] == ["undo_not_applicable"] and not settled["manual_steps"], settled


@pytest.mark.parametrize("completed", [False, True])
def test_undo_summary_reflects_confirmed_steps_after_interruption(lab, document, monkeypatch, completed):
    runtime, fw, sw, _ = lab
    identifier = document["changeset_id"]
    approved = preview(document)
    applied = apply(document, approved["changeset_sha256"])
    assert applied["result"] == "confirmed", applied
    returning = undo_preview(document)
    assert returning["result"] == "ready", returning
    emit = runtime.audit.event

    class Interrupted(BaseException):
        pass

    def interrupt(event, **fields):
        if fields.get("phase") == "undo" and (
                (completed and event == "changeset-result") or (not completed and event == "changeset-step")):
            raise Interrupted
        return emit(event, **fields)

    with monkeypatch.context() as fault:
        fault.setattr(runtime.audit, "event", interrupt)
        with pytest.raises(Interrupted):
            run.undo(runtime, identifier, BACK, returning["changeset_undo_sha256"], ticket=False)
    assert "m0-vlan" not in sw.vlans and ("m0-host" not in fw.addresses) == completed
    assert run.status(runtime, identifier, steps=True)["derived_state"] == ("reverted" if completed else "running")
    followup = run.undo_preview(runtime, identifier, BACK, issue=False, interrupted=True)
    if completed:
        assert followup["reason_codes"] == ["undo_not_applicable"] and not followup["manual_steps"], followup
    else:
        assert followup["result"] == "ready" and [step["index"] for step in followup["steps"]] == [1], followup
    detailed = call("admin_status", changeset_id=identifier)
    summary, = run.listing(runtime)["changesets"]
    assert detailed["undo_runs"][-1]["status"] == "interrupted"
    assert detailed["derived_state"] == summary["derived_state"] == ("reverted" if completed else "interrupted")


def test_partial_plan_changed_is_detected_before_second_device_writes(lab, document):
    runtime, fw, sw, third = lab
    late = dict(document["steps"][0], op="update", key="spare-host", changes={"comment": "new value"})
    document["steps"] = [document["steps"][1], late, dict(document["steps"][0], device="lab3")]
    approved = preview(document)
    fw.addresses["spare-host"]["comment"] = "out-of-band update"
    answer = apply(document, approved["changeset_sha256"])
    assert answer["result"] == "unknown" and answer["stopped_at"] == 2, answer
    assert answer["reason_codes"] == ["plan_changed"] and answer["steps"][1]["no_operation"]
    assert answer["steps"][2]["state"] == "not-run" and not fw.applied_blocks and not third.applied_blocks
    assert fw.addresses["spare-host"]["comment"] == "out-of-band update" and "m0-vlan" in sw.vlans
    assert not runtime.store.request(document["changeset_id"] + ":02")
    reverse = undo_preview(document)
    assert [step["index"] for step in reverse["steps"]] == [1]
    assert undo(document, reverse["changeset_undo_sha256"])["result"] == "reverted"
    assert "m0-vlan" not in sw.vlans


def test_foreign_undo_selection_still_invalidates_approval(lab, document):
    runtime, _, _, _ = lab
    applied = apply(document, preview(document)["changeset_sha256"])
    approved = undo_preview(document)
    other = execute.undo(runtime, applied["steps"][1]["change_id"], BACK)
    assert other["result"] == "confirmed"
    answer = undo(document, approved["changeset_undo_sha256"])
    assert_refusal(answer, "changeset_plan_changed")
    assert answer["reason_details"][0]["first_different_step"] == "selection"
    assert undo_preview(document)["manual_steps"][0]["code"] == "changeset_step_foreign"


def test_batch_is_proved_returnable_against_the_fortios_prediction(lab, document):
    body = document["steps"][0]
    item = {name: body[name] for name in ("table", "op", "key", "changes")}
    body.update(table="batch", op="update", key="batch", changes=[item, dict(item, key="m0-host-two")])
    approved = preview(document)
    assert len(approved["steps"][0]["operations"]) == 2
    applied = apply(document, approved["changeset_sha256"])
    assert applied["result"] == "confirmed", applied
    back = undo_preview(document)
    assert back["result"] == "ready", back
    answer = undo(document, back["changeset_undo_sha256"])
    assert answer["result"] == "reverted", answer


def test_local_doctor_refuses_without_contact(lab, document):
    runtime, _, _, _ = lab
    for name in ("lab", "sw"):
        runtime.store.block(name, None, "administrator table")
    runtime.access_factory = lambda device: pytest.fail("local readiness failure opened a session")
    answer = run.preview(runtime, document, issue=False)
    assert answer["result"] == "rejected"
    assert [step["index"] for step in answer["steps"]] == [1, 2]
    assert all(not check["local_ready"] for check in answer["doctor_local"])


def test_budget_accounts_for_the_complete_reverse_pass(lab, document):
    runtime, _, _, _ = lab
    runtime.config.limits["changes_per_day"] = 3
    answer = run.preview(runtime, document, issue=False)
    assert_refusal(answer, "undo_capacity_low")
    assert answer["budget"]["budget_changes"] == answer["budget"]["undo_budget_changes"] == 2


def test_ticket_age_instance_and_journal_generation(lab, document, monkeypatch):
    from netops_admin.changeset import journal

    runtime, _, _, _ = lab
    stored = Journal(runtime, document["changeset_id"])
    first = preview(document)
    ticket = stored.read("tickets")
    ticket["issued_at"] -= execute.PREVIEW_TICKET_SECONDS + 1
    write_atomic(stored.path("tickets"), ticket)
    assert_refusal(apply(document, first["changeset_sha256"]), "changeset_preview_not_issued")
    first = preview(document)
    monkeypatch.setattr(journal, "SERVER_INSTANCE", "a" * 32)
    assert_refusal(apply(document, first["changeset_sha256"]), "changeset_preview_not_issued")
    first = preview(document)
    # Make another legitimate change on one of the participating devices.
    changes = dict(document["steps"][0], key="other-host")
    extra = model.step_input(dict(document, changeset_id="different-owner"), 1, changes)
    read = execute.preview(runtime, "lab", extra)
    assert read["result"] == "ready", read
    assert execute.apply(runtime, "lab", extra, expected_plan_sha256=read["plan_sha256"])["result"] == "confirmed"
    assert_refusal(apply(document, first["changeset_sha256"]), "changeset_preview_not_issued")


def test_schema_and_exos_action_alias_are_excluded_before_transport(lab, document):
    runtime, _, _, _ = lab
    runtime.access_factory = lambda device: pytest.fail("opened a session for a schema or action request")
    original = document["steps"][0]
    document["steps"][0] = {"device": "lab", "operations": [
        {"path": "firewall address", "scope": None, "owners": [], "op": "create",
         "changes": {"name": "m0-ineligible", "subnet": "192.0.2.90/32"}}]}
    assert_refusal(call("admin_changeset_preview", **document), "changeset_step_unsupported")
    document["steps"][0] = original
    document["steps"][1].update(table="poe-cycle", op="update", key="2", changes={})
    assert_refusal(call("admin_changeset_preview", **document), "changeset_step_unsupported")


def test_maximum_preview_audit_with_32_real_batch_items_on_each_of_8_devices(tmp_path, document):
    from test_junos import NAME, make_runtime
    from test_junos_junos_interface_recovery import BatchJunos

    fakes = {"edge%d" % index: BatchJunos() for index in range(8)}
    base = make_runtime(tmp_path, fakes["edge0"])
    devices = {name: dataclasses.replace(base.config.devices[NAME], name=name,
                                         host_key_fingerprint="SHA256:" + chr(ord("A") + index) * 43)
               for index, name in enumerate(fakes)}
    limits = dict(base.config.limits, changes_per_device_per_hour=100, changes_per_day=1000, plan_commands=256)
    cfg = dataclasses.replace(base.config, devices=devices, limits=limits,
                              notify=config.Notify("https://example.test", "/unused", 1, True))
    runtime = execute.Runtime(cfg, lambda device: fakes[device.name], require_export=False)
    for name, fake in fakes.items():
        certify(runtime, fake, name)
    items = [{"table": "vlan", "op": "create", "key": str(tag), "changes": {"name": "return-%d" % tag}}
             for tag in range(3700, 3732)]
    document.update(changeset_id="x" * 60, reason=CANARY.rjust(500, "r"), user_request=CANARY.rjust(4000, "u"),
                    steps=[{"device": name, "table": "batch", "op": "update", "key": "batch", "changes": items}
                           for name in devices])
    answer = run.preview(runtime, document, issue=False)
    assert answer["result"] == "ready", answer
    assert [len(step["operations"]) for step in answer["steps"]] == [32] * 8
    line = Path(cfg.audit_file).read_bytes().splitlines()[-1]
    assert parse(line)["event"] == "changeset-preview"
    assert len(line) < audit.MAX_EVENT_BYTES and CANARY.encode() not in line


def test_corrupt_aggregate_is_a_closed_refusal(lab, document):
    runtime, _, _, _ = lab
    digest = preview(document)["changeset_sha256"]
    journal = Journal(runtime, document["changeset_id"])
    path = journal.path("previews")
    state = journal.read("previews")
    state["current"]["steps"][0]["pin"] = "SHA256:" + "Z" * 43
    write_atomic(path, state)
    assert_refusal(apply(document, digest), "state_unreadable")
    assert not runtime.store.records()


def test_notification_retry_cannot_clear_the_stop_of_the_running_changeset(lab, document, monkeypatch):
    runtime, fw, sw, _ = lab
    approved = run.preview(runtime, document, issue=False)
    assert approved["result"] == "ready", approved
    runtime.notifier = lambda _record: "failed"
    read_records = runtime.store.records
    repaired = []

    def read_with_concurrent_retry():
        records = read_records()
        candidate = next((op for op in records if op.get("changeset_owner")
                          and op.get("notification") == "failed"), None)
        if candidate is not None and not repaired:
            runtime.notifier = lambda _record: "sent"
            result = execute.notify_retry(runtime, candidate["change_id"])
            assert result["notification"] == "sent"
            repaired.append(result["change_id"])
            return read_records()
        return records

    monkeypatch.setattr(runtime.store, "records", read_with_concurrent_retry)
    answer = run.apply(runtime, document, approved["changeset_sha256"], ticket=False)
    assert repaired == [answer["steps"][0]["change_id"]]
    assert answer["result"] == "unknown" and answer["stop_reason"] == "notification_pending", answer
    assert answer["steps"][0]["operation_result"] == "confirmed"
    assert answer["steps"][1]["state"] == "not-run" and not sw.applied_blocks
    assert "m0-host" in fw.addresses


@pytest.mark.parametrize("alteration", [{"change_id": "0" * 32}, {"status": None, "notification": None}])
def test_inconsistent_step_receipt_stops_with_state_unreadable(lab, document, monkeypatch, alteration):
    runtime, fw, sw, _ = lab
    approved = run.preview(runtime, document, issue=False)
    original = execute.apply

    def inconsistent_receipt(*args, **kwargs):
        receipt = original(*args, **kwargs)
        return {key: value for key, value in (receipt | alteration).items() if value is not None}

    monkeypatch.setattr(execute, "apply", inconsistent_receipt)
    answer = run.apply(runtime, document, approved["changeset_sha256"], ticket=False)
    assert answer["result"] == "unknown" and answer["reason_codes"] == ["state_unreadable"], answer
    assert answer["steps"][0]["operation_result"] == "confirmed" and answer["steps"][1]["state"] == "not-run"
    assert "m0-host" in fw.addresses and not sw.applied_blocks


def test_free_text_cannot_be_verified_from_changeset_status_or_child_hashes(lab, document):
    runtime, _, _, _ = lab
    approved = preview(document)
    revised = document | {"reason": "short", "user_request": "different wording"}
    assert preview(revised)["changeset_sha256"] == approved["changeset_sha256"]
    applied = apply(revised, approved["changeset_sha256"])
    assert applied["result"] == "confirmed", applied
    reverse = undo_preview(document)
    assert undo(document, reverse["changeset_undo_sha256"], reason="different return wording")["result"] == "reverted"
    identifier = document["changeset_id"]
    status = run.status(runtime, identifier, steps=True)
    persisted = repr([status, runtime.store.records(),
                      Journal(runtime, identifier).read("previews"), Journal(runtime, identifier).read("undo-previews")])
    for message in (document["reason"], document["user_request"], revised["user_request"], BACK):
        assert message not in persisted and engine._digest(message) not in persisted
    for item in document["steps"]:
        candidate = engine._digest(dict(item, reason=document["reason"], user_request=document["user_request"]))
        assert candidate not in persisted


@pytest.mark.parametrize("entrypoint", ["cli", "mcp"])
def test_unapplied_v1_approval_requires_a_fresh_preview_after_upgrade(lab, document, entrypoint, tmp_path, capsys):
    runtime, fw, sw, _ = lab
    identifier = document["changeset_id"]
    requests = [model.step_input(document, index, item, legacy=True)
                for index, item in enumerate(document["steps"], 1)]
    bindings = []
    for index, request in enumerate(requests, 1):
        answer = execute.preview(runtime, request.device, request)
        assert answer["result"] == "ready", answer
        device = runtime.config.devices[request.device]
        bindings.append(dict(index=index, request_id=request.request_id, device=request.device,
                             pin=device.host_key_fingerprint, platform=answer["platform"], firmware=answer["firmware"],
                             firmware_support_status=answer["firmware_support"]["status"],
                             request_sha256=request.fingerprint(), plan_sha256=answer["plan_sha256"]))
    prose = {field + "_sha256": engine._digest(document[field]) for field in ("reason", "user_request")}
    digest = engine._digest(dict(version=1, changeset_id=identifier, **prose, steps=[
        [step[field] for field in ("index", "device", "pin", "platform", "firmware", "firmware_support_status",
                                   "request_sha256", "plan_sha256")] for step in bindings]))
    metadata = dict(prose, reason_characters=len(document["reason"]),
                    user_request_characters=len(document["user_request"]),
                    order=[[step["index"], step["device"], step["request_sha256"]] for step in bindings])
    journal = Journal(runtime, identifier)
    current = dict(input=metadata, changeset_sha256=digest, steps=bindings)
    history = dict(metadata, changeset_sha256=digest, plan_sha256=[step["plan_sha256"] for step in bindings])
    journal.write("previews", dict(version=1, changeset_id=identifier, current=current, history=[history]))
    if entrypoint == "mcp":
        journal.issue("apply", digest, bindings)
        refused = apply(document, digest)
    else:
        path = tmp_path / "requests.json"
        path.write_text(json.dumps(document))
        rc, refused = cli_call(tmp_path, capsys, "apply", path, "--expect-changeset-sha256", digest)
        assert rc == 3
    assert_refusal(refused, "changeset_plan_changed")
    assert refused["reasons"] == ["Approve a fresh preview of this changeset"]
    assert journal.read("records") is None and not runtime.store.records()
    assert not fw.applied_blocks and not sw.applied_blocks and sw.saves == 0


def test_undo_does_not_report_reverted_if_an_approved_manual_step_clears_during_undo(lab, document):
    runtime, fw, sw, _ = lab
    document["steps"][1]["changes"]["description"] = "require independent readback"
    approved = run.preview(runtime, document, issue=False)
    assert approved["result"] == "ready", approved
    sw.drop_description = True
    runtime.notifier = lambda op: "failed" if op["device"] == "sw" else "sent"

    applied = run.apply(runtime, document, approved["changeset_sha256"], ticket=False)
    assert applied["result"] == "unknown" and applied["steps"][1]["operation_result"] == "reverted", applied
    later = applied["steps"][1]["change_id"]
    returning = run.undo_preview(runtime, document["changeset_id"], BACK, issue=False)
    assert returning["result"] == "ready" and returning["manual_steps"][0]["change_id"] == later, returning
    repaired = []

    def retry_during_undo(op):
        if op["device"] == "lab" and not repaired:
            repaired.append(execute.notify_retry(runtime, later)["notification"])
        return "sent"

    runtime.notifier = retry_during_undo
    answer = run.undo(runtime, document["changeset_id"], BACK, returning["changeset_undo_sha256"], ticket=False)
    assert repaired == ["sent"] and "m0-host" not in fw.addresses and "m0-vlan" not in sw.vlans
    assert answer["result"] == "unknown" and answer["manual_steps"][0]["change_id"] == later, answer


def test_recovery_during_undo_cannot_certify_a_manual_step(lab, document):
    runtime, fw, sw, _ = lab
    document["steps"].reverse()
    approved = run.preview(runtime, document, issue=False)
    identifier = document["changeset_id"]

    class Interrupted(BaseException):
        pass

    def crash_after_write(fake, commands):
        if any(line.strip() == 'edit "m0-host"' for line in commands):
            fake._run(commands)
            raise Interrupted

    fw.on_apply = crash_after_write
    with pytest.raises(Interrupted):
        run.apply(runtime, document, approved["changeset_sha256"], ticket=False)
    fw.on_apply = None
    assert "m0-host" in fw.addresses and "m0-vlan" in sw.vlans
    pending = run.undo_preview(runtime, identifier, BACK, issue=False, interrupted=True)
    assert pending["result"] == "ready" and [step["index"] for step in pending["steps"]] == [1]
    manual, = pending["manual_steps"]
    assert manual["index"] == 2 and manual["code"] == "operation_unfinished"
    recovered = []

    def recover_during_notification(record):
        if record["device"] == "sw":
            recovered.extend(execute.recover(runtime, "lab"))
        return "sent"

    runtime.notifier = recover_during_notification
    answer = run.undo(runtime, identifier, BACK, pending["changeset_undo_sha256"], ticket=False)
    restored, = recovered
    assert restored["change_id"] == manual["change_id"] and restored["result"] == "reverted"
    assert answer["result"] == "unknown" and answer["manual_steps"] == [manual], answer
    assert "m0-host" not in fw.addresses and "m0-vlan" not in sw.vlans
    assert runtime.store.blocked("lab") is None
