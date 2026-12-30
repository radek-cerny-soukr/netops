"""Ruckus ZoneFlex standalone Admin: compensating return and the device-name family.

Every scenario runs the product path: execute (journal, locks, budgets) -> zoneflex_execution -> the Admin
DeviceAccess -> the Core ZoneFlex SSH PTY -> a fake ssh client that answers with the captured frames of a ZoneFlex
7055 (fixtures/ruckus_zoneflex, PROVENANCE.md) and keeps the device name in a state file. Faults are injected per
command and occurrence: a lost answer, an incomplete answer, a refused write, a stale or foreign value.
"""

from __future__ import annotations

import json
import sys
import tempfile
from base64 import b64encode
from pathlib import Path

import pytest

from netops_admin import config, execute, gate, plugin_host, readiness
from netops_admin.access import DeviceAccess
from netops_admin.errors import DeviceBusy, Rejected
from netops_admin.profiles import load_profiles
from netops_admin.request import parse_request
from netops_core import hostkey, session

compensation = plugin_host.ru_layer("adapter.zoneflex_compensation")
zoneflex_admin = plugin_host.ru_layer("plan.zoneflex_admin")
zoneflex_execution = plugin_host.ru_layer("adapter.zoneflex_execution")

FIXTURE = json.loads((Path(__file__).parent / "fixtures" / "ruckus_zoneflex" / "pty.json").read_text())
CANARY = "fixture-only-zoneflex-password"
BEFORE = "host01"
AFTER = "example-ap-2"
KEY = b64encode(b"\x00\x00\x00\x0bssh-ed25519\x00\x00\x00 " + b"z" * 32).decode()
# the host key of a replacement AP configured under the same inventory name
OTHER_KEY = b64encode(b"\x00\x00\x00\x0bssh-ed25519\x00\x00\x00 " + b"y" * 32).decode()
SERIAL = "000000000001"
OTHER_SERIAL = "000000000002"

FAKE_AP = r'''
import json
import re
import os
import sys
import tty
from pathlib import Path

state_path = Path(STATE)
login = sys.argv[-1].split("@", 1)[0]
assert "-tt" in sys.argv and sys.argv[-1] == login + "@192.0.2.10"
assert all(CANARY not in value for value in [*sys.argv, *os.environ.values()])
tty.setraw(0)


def load():
    return json.loads(state_path.read_text())


def save(state):
    state_path.write_text(json.dumps(state))


def out(text):
    os.write(1, text.replace("\n", "\r\n").encode())


def line():
    data = sys.stdin.buffer.readline()
    return data.decode().rstrip("\n") if data else None


state = load()
state["sessions"] += 1
session = state["sessions"]
save(state)
out(CAPTURED["login"])
assert line() == login
out(CAPTURED["password"].replace("super", login))
assert line() == CANARY
# the serial number of the captured banner; a test replaces the AP (all sessions) or one session
serial = state.get("serials", {}).get(str(session), state.get("serial", "000000000001"))
out(CAPTURED["banner"].replace("000000000001", serial))
while True:
    command = line()
    if command is None:
        sys.exit(0)
    state = load()
    state["log"].append([session, command])
    count = state["counts"].get(command, 0) + 1
    state["counts"][command] = count
    fault = next((item for item in state["faults"] if item["command"] == command and item["nth"] == count), None)
    save(state)
    action = fault["action"] if fault else None
    if action == "drop_before":
        sys.exit(0)
    if command == "exit":
        out(CAPTURED["logout"])
        sys.exit(0)
    if command == "get device-name":
        value = fault["value"] if action == "stale" else state["name"]
        reply = DERIVED["get device-name {value}"].replace("{value}", value)
        if action == "incomplete":
            reply = reply.replace("OK\n", "")
    elif command.startswith("set device-name "):
        value = command[len("set device-name "):]
        if action == "error":
            reply = DERIVED["set device-name {value} (refused)"].replace("{value}", value)
        else:
            if action not in ("ignore", "unconfirmed_ignored"):
                state = load()
                state["name"] = fault["value"] if action == "foreign" else value
                save(state)
            reply = DERIVED["set device-name {value}"].replace("{value}", value)
            if action in ("unconfirmed", "unconfirmed_ignored"):
                # the answer of the set lacks OK (the AP may or may not have applied it)
                reply = reply.replace("OK\n", "")
    elif command in state.get("replies", {}):
        reply = state["replies"][command]
        if action == "stale":
            reply = fault["value"]
        if action == "incomplete":
            reply = reply.replace("OK\n", "")
    elif command in state.get("writes", {}):
        reply, updates = state["writes"][command]
        if action == "error":
            reply = fault["value"]
        else:
            if action != "unconfirmed_ignored":
                state["replies"].update(updates)
                save(state)
            if action in ("unconfirmed", "unconfirmed_ignored"):
                # the answer of the set lacks OK (the AP may or may not have applied it)
                reply = reply.replace("OK\n", "")
    elif command in COMMANDS:
        reply = COMMANDS[command]
    else:
        reply = "%s\nCommand is not recognized: %s\n\n\r\x1b[Jrkscli: " % (command, command)
    if action == "drop":
        sys.exit(0)
    out(reply)
'''


class AP:
    def __init__(self, path):
        self.path = path

    @property
    def state(self):
        return json.loads(self.path.read_text())

    def update(self, **values):
        state = self.state
        state.update(values)
        self.path.write_text(json.dumps(state))

    def fault(self, command, nth, action, value=None):
        """nth counts the occurrences of the command from now on."""
        state = self.state
        state["faults"].append({"command": command, "nth": state["counts"].get(command, 0) + nth,
                                "action": action, "value": value})
        self.path.write_text(json.dumps(state))

    @property
    def name(self):
        return self.state["name"]

    def commands(self, since=0):
        return [command for _session, command in self.state["log"][since:]]

    def writes(self, since=0):
        return [command for command in self.commands(since) if command.startswith("set ")]


class Clock:
    def __init__(self):
        self.now = 1000.0
        self.step = 0.0
        self.waits = []

    def sleep(self, seconds):
        self.waits.append(seconds)
        self.now += seconds

    def __call__(self):
        self.now += self.step
        return self.now


@pytest.fixture
def zoneflex(tmp_path, monkeypatch):
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    monkeypatch.setenv("PATH", str(bin_dir))
    monkeypatch.setattr(tempfile, "tempdir", str(tmp_path))
    state = tmp_path / "ap.json"
    state.write_text(json.dumps({"name": BEFORE, "log": [], "counts": {}, "faults": [],
                                 "sessions": 0}))
    values = {"STATE": str(state), "CANARY": CANARY, "CAPTURED": FIXTURE["captured"],
              "COMMANDS": FIXTURE["captured_commands"], "DERIVED": FIXTURE["derived_commands"]}
    client = bin_dir / "ssh"
    client.write_text(f"#!{sys.executable}\n" + "".join(f"{key} = {value!r}\n" for key, value in values.items())
                      + FAKE_AP)
    client.chmod(0o700)

    def build(*, login="super", alias=False, key=KEY):
        vault_path = tmp_path / "vault.json"
        vault_path.write_text(json.dumps({"version": 2, "credentials": {
            "cli": {"kind": "password", "login": login, "value": CANARY}}}))
        vault_path.chmod(0o600)
        entry = {"platform": "ruckus_zoneflex", "address": "192.0.2.10", "port": 2222,
                 "host_key_fingerprint": hostkey.fingerprint_of(key), "host_key": "ssh-ed25519 " + key,
                 "vault": str(vault_path), "credential": "cli", "check_credential": "cli",
                 "safeguard_seconds": 120, "confirm_margin_seconds": 30}
        devices = {"ap": entry, **({"ap-alias": dict(entry)} if alias else {})}
        source = tmp_path / "admin.json"
        source.write_text(json.dumps({"version": 1, "state_dir": str(tmp_path / "changes"),
                                      "audit_file": str(tmp_path / "audit.jsonl"), "mcp_undo": True,
                                      "devices": devices}))
        clock = Clock()
        runtime = execute.Runtime(config.load_config(source), DeviceAccess, require_export=False, monotonic=clock,
                                  sleep=clock.sleep)
        return runtime, clock

    runtime, clock = build()
    return runtime, AP(state), clock, build


def request(name=AFTER, *, request_id="zf-name-0001", table="device-name", op="update", key="device-name",
            changes=None, device="ap", endpoint_impact=None):
    body = {"device": device, "table": table, "op": op, "key": key,
            "changes": {"device-name": name} if changes is None else changes,
            "reason": "rename the AP", "user_request": "rename the AP", "request_id": request_id}
    if endpoint_impact is not None:
        body["endpoint_impact"] = endpoint_impact
    return parse_request(json.dumps(body).encode())


def enrolled(zoneflex):
    runtime, ap, clock, build = zoneflex
    from netops_admin import enrollment

    result = enrollment.run(runtime, "ap", None)
    assert result["enrollment"] == "valid"
    return runtime, ap, clock


def approved(runtime, ap, **kwargs):
    preview = execute.preview(runtime, "ap", request(**kwargs))
    assert preview["result"] == "ready", preview
    return preview


def test_enrollment_records_the_super_account_and_identity_as_evidence(zoneflex, tmp_path):
    runtime, ap, _clock = enrolled(zoneflex)
    certificate = runtime.store.enrollment("ap")
    assert certificate["protocol"] == zoneflex_admin.ENROLLMENT_PROTOCOL
    assert certificate["account"] == "super" and certificate["model"] == "7055"
    assert certificate["serial"] == "000000000001"
    assert "accounts" not in certificate
    assert ap.writes() == [] and ap.commands() == ["get version", "exit"]


def test_cli_enrollment_zoneflex_records_identity(zoneflex, tmp_path, monkeypatch, capsys):
    from netops_admin import cli

    runtime, ap, _, _ = zoneflex
    monkeypatch.setattr(cli, "build_runtime", lambda *_args, **_kwargs: runtime)
    assert cli.main(["enroll", "--config", str(tmp_path / "admin.json"), "--device", "ap", "--zoneflex"],
                    require_export=False) == 0
    assert json.loads(capsys.readouterr().out)["enrollment"] == "valid"
    assert runtime.store.enrollment("ap")["account"] == "super"
    assert ap.writes() == [] and ap.commands() == ["get version", "exit"]


@pytest.mark.parametrize("scope", [["--linux"], ["--oneshot"], ["--fabric-engine"], ["--probe", "3998"]])
def test_cli_enrollment_zoneflex_rejects_other_scopes(zoneflex, tmp_path, monkeypatch, capsys, scope):
    from netops_admin import cli

    runtime, ap, _, _ = zoneflex
    monkeypatch.setattr(cli, "build_runtime", lambda *_args, **_kwargs: runtime)
    assert cli.main(["enroll", "--config", str(tmp_path / "admin.json"), "--device", "ap", *scope],
                    require_export=False) == cli.EXIT_REJECTED
    assert "ZoneFlex enrollment requires --zoneflex" in json.loads(capsys.readouterr().out)["reasons"]
    assert runtime.store.enrollment("ap") is None and ap.commands() == []


def test_cli_enrollment_zoneflex_scope_is_mutually_exclusive(capsys):
    from netops_admin import cli

    with pytest.raises(SystemExit) as exc:
        cli.main(["enroll", "--config", "admin.json", "--device", "ap", "--zoneflex", "--linux"])
    assert exc.value.code == 2
    assert "not allowed with argument" in capsys.readouterr().err


def test_enrollment_and_writes_need_the_super_account(zoneflex):
    _runtime, ap, _clock, build = zoneflex
    from netops_admin import enrollment

    runtime, _ = build(login="operator")
    with pytest.raises(Rejected) as caught:
        enrollment.run(runtime, "ap", None)
    assert caught.value.reason_codes == [zoneflex_admin.REASON_ACCOUNT]
    assert ap.writes() == []


def test_preview_requires_enrollment(zoneflex):
    runtime, ap, _clock, _build = zoneflex
    with pytest.raises(Rejected) as caught:
        execute.preview(runtime, "ap", request())
    assert caught.value.reason_codes == ["enrollment_required"]
    assert ap.writes() == []


def test_preview_shows_identity_targets_values_and_exact_inverse(zoneflex):
    runtime, ap, _clock = enrolled(zoneflex)
    start = len(ap.commands())
    preview = approved(runtime, ap)
    assert preview["identity"] == {"model": "7055", "version": "104.0.0.0.1347", "serial": "000000000001"}
    assert preview["firmware_support"]["status"] == "tested"
    assert preview["firmware_support"]["platform"] == "Ruckus ZoneFlex standalone"
    assert preview["targets"] == [{"family": "device-name", "target": "device-name"}]
    assert preview["predicted"] == {"before": {"device-name": BEFORE}, "after": {"device-name": AFTER}}
    assert preview["commands"] == ["set device-name " + AFTER]
    assert preview["inverse"] == ["set device-name " + BEFORE]
    assert preview["return_mechanism"] == zoneflex_admin.RETURN_MECHANISM
    assert preview["host_key_fingerprint"] == hostkey.fingerprint_of(KEY)
    assert "serial " + SERIAL in preview["prechecks"][0]
    # the preview describes the compensation it runs; limits and the measurement state are in the documentation
    texts = json.dumps([preview["return_mechanism"], preview["rollback_evidence"], preview["prechecks"]]).lower()
    assert not any(word in texts for word in ("timer", "measure", "qualif"))
    assert len(preview["plan_sha256"]) == 64
    assert ap.commands(start) == ["get version", "get device-name", "exit"]
    # a fresh preview of the unchanged AP approves the same plan
    assert approved(runtime, ap)["plan_sha256"] == preview["plan_sha256"]


def test_the_preview_of_the_name_and_of_its_undo_names_the_way_back_of_the_profile(zoneflex):
    runtime, ap, _clock = enrolled(zoneflex)
    text = load_profiles()[("ruckus_zoneflex", "device-name")].rollback_evidence
    preview = approved(runtime, ap)
    assert preview["rollback_evidence"] == text != zoneflex_admin.RETURN_MECHANISM
    record = execute.apply(runtime, "ap", request(), expected_plan_sha256=preview["plan_sha256"])
    assert record["result"] == "confirmed" and record["plan"]["rollback_evidence"] == text
    undo = execute.preview_undo(runtime, record["change_id"], "restore", issue=True)
    assert undo["result"] == "ready" and undo["rollback_evidence"] == text
    assert undo["return_mechanism"] == zoneflex_admin.RETURN_MECHANISM


def test_apply_journals_before_the_first_set_and_confirms_after_both_readbacks(zoneflex):
    runtime, ap, _clock = enrolled(zoneflex)
    preview = approved(runtime, ap)
    saved = []
    original_save = runtime.store.save

    def watched(record):
        if record.get("kind") == zoneflex_admin.KIND:
            transaction = record["zoneflex_transaction"]
            saved.append((transaction["phase"], [step["state"] for step in transaction["steps"]], len(ap.writes())))
        original_save(record)

    runtime.store.save = watched
    start = len(ap.commands())
    result = execute.apply(runtime, "ap", request(), expected_plan_sha256=preview["plan_sha256"])
    assert result["status"] == "finished" and result["result"] == "confirmed"
    assert ap.name == AFTER
    # snapshot (phase prepared with the value before) and the step journal are stored before the set
    assert saved[0] == ("prepared", ["pending"], 0)
    assert ("writing", ["sending"], 0) in saved
    assert saved[-1][0] == "confirmed"
    assert result["zoneflex_transaction"]["steps"][0]["before"] == BEFORE
    sessions = {}
    for number, command in ap.state["log"][start:]:
        sessions.setdefault(number, []).append(command)
    # plan read, write session, and the confirmation read in a new session
    assert list(sessions.values()) == [
        ["get version", "get device-name", "exit"],
        ["get device-name", "set device-name " + AFTER, "get device-name", "exit"],
        ["get device-name", "exit"],
    ]
    status = runtime.store.operation(result["change_id"])
    assert status["result"] == "confirmed" and not runtime.store.blocked("ap")


def test_apply_requires_the_approved_plan_hash(zoneflex):
    runtime, ap, _clock = enrolled(zoneflex)
    approved(runtime, ap)
    with pytest.raises(Rejected) as caught:
        execute.apply(runtime, "ap", request())
    assert caught.value.reason_codes == ["plan_changed"]
    with pytest.raises(Rejected) as caught:
        execute.apply(runtime, "ap", request(), expected_plan_sha256="0" * 64)
    assert caught.value.reason_codes == ["plan_changed"]
    assert ap.writes() == [] and ap.name == BEFORE


def test_enrollment_keeps_the_identity_when_logout_is_unacknowledged(zoneflex):
    _, ap, _, _ = zoneflex
    ap.fault("exit", 1, "drop_before")
    runtime, _, _ = enrolled(zoneflex)

    assert approved(runtime, ap)["result"] == "ready"
    assert ap.commands().count("exit") == 2
    assert ap.writes() == []


@pytest.mark.parametrize(("fault", "reason"), [
    ("stale", compensation.VERIFY_FAILED),
    ("drop_before", compensation.VERIFY_UNAVAILABLE),
])
def test_failed_verification_in_a_new_session_writes_the_inverse(zoneflex, fault, reason):
    runtime, ap, _clock = enrolled(zoneflex)
    preview = approved(runtime, ap)
    # occurrences from apply: plan read, baseline read, same-session readback, new-session readback
    ap.fault("get device-name", 4, fault, BEFORE)
    result = execute.apply(runtime, "ap", request(), expected_plan_sha256=preview["plan_sha256"])
    assert result["result"] == "reverted"
    assert result["reason_codes"] == [reason]
    assert ap.writes() == ["set device-name " + AFTER, "set device-name " + BEFORE]
    assert ap.name == BEFORE
    assert [step["state"] for step in result["zoneflex_transaction"]["steps"]] == ["returned"]


def test_incomplete_readback_is_not_a_confirmation(zoneflex):
    runtime, ap, _clock = enrolled(zoneflex)
    preview = approved(runtime, ap)
    ap.fault("get device-name", 3, "incomplete")
    result = execute.apply(runtime, "ap", request(), expected_plan_sha256=preview["plan_sha256"])
    assert result["result"] == "reverted"
    assert result["reason_codes"] == [compensation.VERIFY_UNAVAILABLE]
    assert ap.writes() == ["set device-name " + AFTER, "set device-name " + BEFORE]
    assert ap.name == BEFORE


@pytest.mark.parametrize(("action", "writes"), [
    ("drop", ["set device-name " + AFTER, "set device-name " + BEFORE]),
    ("drop_before", ["set device-name " + AFTER]),
])
def test_lost_answer_after_set_reads_the_state_and_returns_it(zoneflex, action, writes):
    runtime, ap, _clock = enrolled(zoneflex)
    preview = approved(runtime, ap)
    ap.fault("set device-name " + AFTER, 1, action)
    result = execute.apply(runtime, "ap", request(), expected_plan_sha256=preview["plan_sha256"])
    assert result["result"] == "reverted"
    assert result["reason_codes"] == [compensation.WRITE_UNANSWERED]
    # drop applied the set before the connection ended: Admin writes the inverse; drop_before did not apply it
    assert ap.writes() == writes and ap.name == BEFORE
    assert not runtime.store.blocked("ap")


def answers(record):
    return [step["detail"] for step in record["steps"] if step["step"] == "zoneflex_write_answer"]


def test_refused_set_is_returned_without_a_blind_inverse(zoneflex):
    runtime, ap, _clock = enrolled(zoneflex)
    preview = approved(runtime, ap)
    ap.fault("set device-name " + AFTER, 1, "error")
    result = execute.apply(runtime, "ap", request(), expected_plan_sha256=preview["plan_sha256"])
    assert result["result"] == "reverted"
    assert result["reason_codes"] == [compensation.WRITE_REFUSED]
    assert ap.writes() == ["set device-name " + AFTER] and ap.name == BEFORE
    assert answers(result) == ["step 1 of 1 (device-name) refused: Error: invalid device name"]
    assert "invalid device name" in Path(runtime.config.audit_file).read_text()


def test_missed_confirmation_deadline_returns_the_change(zoneflex):
    runtime, ap, clock = enrolled(zoneflex)
    preview = approved(runtime, ap)
    clock.step = 200.0  # every clock read advances: the 120 s window passes before the confirmation
    result = execute.apply(runtime, "ap", request(), expected_plan_sha256=preview["plan_sha256"])
    assert result["result"] == "reverted"
    assert result["reason_codes"] == [compensation.CONFIRMATION_TIMEOUT]
    assert ap.writes() == ["set device-name " + AFTER, "set device-name " + BEFORE]
    assert ap.name == BEFORE


class Crash(BaseException):
    pass


def crash_at(runtime, state):
    original_save = runtime.store.save

    def save(record):
        steps = record.get("zoneflex_transaction", {}).get("steps", [])
        if steps and steps[0]["state"] == state:
            raise Crash()
        original_save(record)

    runtime.store.save = save


def test_worker_crash_between_steps_is_recovered_from_the_journal(zoneflex):
    runtime, ap, _clock = enrolled(zoneflex)
    _r, _ap, _c, build = zoneflex
    preview = approved(runtime, ap)
    crash_at(runtime, "sent")
    with pytest.raises(Crash):
        execute.apply(runtime, "ap", request(), expected_plan_sha256=preview["plan_sha256"])
    assert ap.name == AFTER
    restarted, _ = build()
    (record,) = restarted.store.running("ap")
    assert record["zoneflex_transaction"]["phase"] == "writing"
    assert record["zoneflex_transaction"]["steps"][0]["state"] == "sending"
    # a new change waits for recover
    with pytest.raises(Rejected) as caught:
        execute.apply(restarted, "ap", request("other-name", request_id="zf-name-0002"),
                      expected_plan_sha256=preview["plan_sha256"])
    assert caught.value.reason_codes == ["operation_unfinished"]
    (settled,) = execute.recover(restarted, "ap")
    assert settled["result"] == "reverted"
    assert settled["reason_codes"] == [compensation.INTERRUPTED]
    assert ap.writes() == ["set device-name " + AFTER, "set device-name " + BEFORE]
    assert ap.name == BEFORE


def test_recover_reports_a_foreign_state_and_writes_nothing(zoneflex):
    runtime, ap, _clock = enrolled(zoneflex)
    _r, _ap, _c, build = zoneflex
    preview = approved(runtime, ap)
    crash_at(runtime, "sent")
    with pytest.raises(Crash):
        execute.apply(runtime, "ap", request(), expected_plan_sha256=preview["plan_sha256"])
    ap.update(name="someone-else")
    restarted, _ = build()
    (settled,) = execute.recover(restarted, "ap")
    assert settled["result"] == "unknown" and settled["device_blocked"] is True
    assert settled["reason_codes"] == [compensation.FOREIGN_STATE]
    assert restarted.store.blocked("ap") is not None
    assert ap.writes() == ["set device-name " + AFTER] and ap.name == "someone-else"


def test_recover_before_the_first_write_sends_nothing(zoneflex):
    runtime, ap, _clock = enrolled(zoneflex)
    _r, _ap, _c, build = zoneflex
    preview = approved(runtime, ap)
    crash_at(runtime, "sending")
    with pytest.raises(Crash):
        execute.apply(runtime, "ap", request(), expected_plan_sha256=preview["plan_sha256"])
    restarted, _ = build()
    (settled,) = execute.recover(restarted, "ap")
    assert settled["result"] == "rejected"
    assert settled["reason_codes"] == [compensation.INTERRUPTED_BEFORE_WRITE]
    assert ap.writes() == [] and ap.name == BEFORE


def test_refused_inverse_is_an_incident(zoneflex):
    runtime, ap, _clock = enrolled(zoneflex)
    preview = approved(runtime, ap)
    ap.fault("get device-name", 4, "stale", BEFORE)
    ap.fault("set device-name " + BEFORE, 1, "error")
    result = execute.apply(runtime, "ap", request(), expected_plan_sha256=preview["plan_sha256"])
    assert result["result"] == "unknown" and result["device_blocked"] is True
    assert result["reason_codes"] == [compensation.INVERSE_REFUSED]
    # the text names what happened: the AP keeps the value Admin wrote, not a foreign value
    assert result["reason"] == zoneflex_execution.RESULT_TEXT[compensation.INVERSE_REFUSED]
    assert "refused the inverse" in result["reason"] and "foreign" not in result["reason"]
    assert ap.name == AFTER
    assert answers(result) == ["return of step 1 of 1 (device-name) refused: Error: invalid device name"]


def test_lost_session_during_the_return_waits_for_recover(zoneflex):
    runtime, ap, _clock = enrolled(zoneflex)
    preview = approved(runtime, ap)
    ap.fault("get device-name", 4, "stale", BEFORE)
    ap.fault("set device-name " + BEFORE, 1, "drop_before")
    result = execute.apply(runtime, "ap", request(), expected_plan_sha256=preview["plan_sha256"])
    assert result["status"] == "running" and result["result"] == "unknown"
    assert result["reason_codes"] == [compensation.RECOVERY_REQUIRED]
    assert ap.name == AFTER
    (settled,) = execute.recover(runtime, "ap")
    assert settled["result"] == "reverted" and ap.name == BEFORE


def test_foreign_change_between_preview_and_apply_is_refused(zoneflex):
    runtime, ap, _clock = enrolled(zoneflex)
    preview = approved(runtime, ap)
    ap.update(name="someone-else")
    with pytest.raises(Rejected) as caught:
        execute.apply(runtime, "ap", request(), expected_plan_sha256=preview["plan_sha256"])
    assert caught.value.reason_codes == ["plan_changed"]
    assert ap.writes() == [] and ap.name == "someone-else"
    assert runtime.store.records() == []


def test_foreign_change_right_before_the_write_is_refused_without_writing(zoneflex):
    runtime, ap, _clock = enrolled(zoneflex)
    preview = approved(runtime, ap)
    # the plan read sees the approved value, the baseline read of the write session a foreign one
    ap.fault("get device-name", 2, "stale", "someone-else")
    result = execute.apply(runtime, "ap", request(), expected_plan_sha256=preview["plan_sha256"])
    assert result["result"] == "rejected"
    assert result["reason_codes"] == [compensation.FOREIGN_BEFORE_WRITE]
    assert ap.writes() == []


def confirmed_change(runtime, ap):
    preview = approved(runtime, ap)
    result = execute.apply(runtime, "ap", request(), expected_plan_sha256=preview["plan_sha256"])
    assert result["result"] == "confirmed"
    return result


def test_undo_writes_the_approved_inverse_with_the_same_control(zoneflex):
    runtime, ap, _clock = enrolled(zoneflex)
    change = confirmed_change(runtime, ap)
    preview = execute.preview_undo(runtime, change["change_id"], "return the name", issue=True)
    assert preview["result"] == "ready" and preview["undo_of"] == change["change_id"]
    assert preview["commands"] == ["set device-name " + BEFORE]
    assert preview["inverse"] == ["set device-name " + AFTER]
    result = execute.undo(runtime, change["change_id"], "return the name", preview["plan_sha256"])
    assert result["result"] == "confirmed" and result["undo_of"] == change["change_id"]
    assert ap.name == BEFORE
    with pytest.raises(Rejected) as caught:
        execute.preview_undo(runtime, change["change_id"], "again")
    assert caught.value.reason_codes == ["undo_already_done"]


def test_undo_refuses_a_foreign_change(zoneflex):
    runtime, ap, _clock = enrolled(zoneflex)
    change = confirmed_change(runtime, ap)
    preview = execute.preview_undo(runtime, change["change_id"], "return the name", issue=True)
    ap.update(name="someone-else")
    with pytest.raises(Rejected) as caught:
        execute.preview_undo(runtime, change["change_id"], "return the name")
    assert caught.value.reason_codes == [compensation.FOREIGN_BEFORE_WRITE]
    with pytest.raises(Rejected) as caught:
        execute.undo(runtime, change["change_id"], "return the name", preview["plan_sha256"])
    assert caught.value.reason_codes == [compensation.FOREIGN_BEFORE_WRITE]
    assert ap.writes() == ["set device-name " + AFTER] and ap.name == "someone-else"


FORBIDDEN = [
    dict(table="ipaddr", key="wan", changes={"ipaddr": "192.0.2.20"}),
    dict(table="management-vlan", key="mgmt", changes={"vlan": "10"}),
    dict(table="ssh", key="ssh", changes={"ssh": "disable"}),
    dict(table="remote-mgmt", key="remote-mgmt", changes={"remote-mgmt": "off"}),
    dict(table="login", key="super", changes={"login": "admin2"}),
    dict(table="countrycode", key="countrycode", changes={"countrycode": "US"}),
    dict(table="factory", key="factory", changes={}),
    dict(table="firmware", key="image", changes={}),
    dict(table="device-name", op="reboot", key="device-name", changes={}),
    dict(table="device-name", key="device-name", changes={"device-name": AFTER, "login": "admin2"}),
]


@pytest.mark.parametrize("fields", FORBIDDEN, ids=lambda fields: fields["table"] + "-" + fields.get("op", "update"))
def test_forbidden_changes_are_refused_in_the_preview_without_device_access(zoneflex, fields):
    runtime, ap, _clock = enrolled(zoneflex)
    start = len(ap.commands())
    with pytest.raises(Rejected) as caught:
        execute.preview(runtime, "ap", request(**fields))
    assert caught.value.reason_codes == [zoneflex_admin.REASON_FORBIDDEN]
    assert ap.commands(start) == []


def test_generic_interface_table_is_refused(zoneflex):
    runtime, ap, _clock = enrolled(zoneflex)
    start = len(ap.commands())
    with pytest.raises(Rejected) as caught:
        execute.preview(runtime, "ap", request(table="interface", key="wlan0", changes={"ssid": "x"}))
    assert caught.value.reason_codes == [zoneflex_admin.REASON_FAMILY_UNSUPPORTED] == ["zoneflex_family_unsupported"]
    # a factual refusal of an unsupported family; the measurement plan belongs to the documentation
    assert "measure" not in " ".join(caught.value.reasons).lower()
    assert ap.commands(start) == []


@pytest.mark.parametrize(("value", "code"), [
    ("two words", zoneflex_admin.REASON_VALUE), ("x" * 33, zoneflex_admin.REASON_VALUE),
    ('quo"te', zoneflex_admin.REASON_VALUE), ("-leading", zoneflex_admin.REASON_VALUE),
    (BEFORE, zoneflex_admin.REASON_NO_CHANGE),
])
def test_device_name_values_are_validated(zoneflex, value, code):
    runtime, ap, _clock = enrolled(zoneflex)
    with pytest.raises(Rejected) as caught:
        execute.preview(runtime, "ap", request(value))
    assert caught.value.reason_codes == [code]
    assert ap.writes() == []


def test_a_name_without_an_exact_inverse_is_not_changed(zoneflex):
    runtime, ap, _clock = enrolled(zoneflex)
    ap.update(name="Ruckus AP")
    with pytest.raises(Rejected) as caught:
        execute.preview(runtime, "ap", request())
    assert caught.value.reason_codes == [zoneflex_admin.REASON_INVERSE]
    assert ap.writes() == []


def test_the_access_sends_only_registered_family_writes(zoneflex):
    runtime, ap, _clock = enrolled(zoneflex)
    start = len(ap.commands())
    with runtime.access_factory(runtime.config.devices["ap"]).zoneflex_shell() as shell:
        for command in ("set ipaddr wan 192.0.2.20", "set login admin2", "reboot", "set device-name a b",
                        "set device-name ok\nreboot", "set countrycode US"):
            with pytest.raises(session.SessionError) as caught:
                shell.write(command)
            assert caught.value.code == "invalid_command"
    assert ap.commands(start) == ["exit"]


def test_two_plans_on_one_ap_are_serialized_by_the_lock(zoneflex):
    _runtime, ap, _clock, build = zoneflex
    runtime, _ = build(alias=True)
    from netops_admin import enrollment

    enrollment.run(runtime, "ap", None)
    enrollment.run(runtime, "ap-alias", None)
    preview = approved(runtime, ap)
    with runtime.store.lock("ap"):
        with pytest.raises(DeviceBusy):
            execute.apply(runtime, "ap", request(), expected_plan_sha256=preview["plan_sha256"])
    with execute._target_lock(runtime.config.devices["ap"]):
        with pytest.raises(Rejected):
            execute.apply(runtime, "ap-alias", request(device="ap-alias"), expected_plan_sha256=preview["plan_sha256"])
    assert ap.writes() == []
    # an unresolved change of the same AP under another alias blocks the second plan until recover
    crash_at(runtime, "sent")
    with pytest.raises(Crash):
        execute.apply(runtime, "ap", request(), expected_plan_sha256=preview["plan_sha256"])
    restarted, _ = build(alias=True)
    second = execute.preview(restarted, "ap-alias", request("third-name", request_id="zf-name-0003",
                                                            device="ap-alias"))
    with pytest.raises(Rejected) as caught:
        execute.apply(restarted, "ap-alias", request("third-name", request_id="zf-name-0003", device="ap-alias"),
                      expected_plan_sha256=second["plan_sha256"])
    assert caught.value.reason_codes == ["operation_unfinished"]
    assert ap.writes() == ["set device-name " + AFTER]


def test_repeated_request_id_returns_the_first_operation(zoneflex):
    runtime, ap, _clock = enrolled(zoneflex)
    change = confirmed_change(runtime, ap)
    again = execute.apply(runtime, "ap", request(), expected_plan_sha256="1" * 64)
    assert again["change_id"] == change["change_id"]
    assert ap.writes() == ["set device-name " + AFTER]


def test_journal_and_audit_hold_no_secret(zoneflex, tmp_path):
    runtime, ap, _clock = enrolled(zoneflex)
    confirmed_change(runtime, ap)
    texts = [path.read_text() for path in (tmp_path / "changes").rglob("*.json")]
    texts.append((tmp_path / "audit.jsonl").read_text())
    assert texts and all(CANARY not in text for text in texts)


def test_doctor_reports_identity_account_and_enrollment(zoneflex):
    runtime, ap, _clock, _build = zoneflex
    report = readiness.doctor(runtime, "ap")
    assert report["firmware"] == "104.0.0.0.1347"
    checks = {item["check"]: item["status"] for item in report["checks"]}
    assert checks["ZoneFlex identity, super account and check session"] == "ok"
    assert checks["enrollment"] != "ok"
    assert report["operations"] == {table: "update" for table in zoneflex_admin.FAMILIES}
    assert report["firmware_support"]["device-name"]["status"] == "tested"
    enrolled(zoneflex)
    checks = {item["check"]: item["status"] for item in readiness.doctor(runtime, "ap")["checks"]}
    assert checks["enrollment"] == "ok"
    assert ap.writes() == []


@pytest.mark.parametrize(("override", "header", "disclosure", "source"), [
    ({}, {}, "strict", "default"),
    ({"disclosure": "standard"}, {}, "standard", "device"),
    ({"disclosure": "standard"}, {"disclosure": "strict"}, "strict", "header"),
])
def test_doctor_reports_zoneflex_disclosure(zoneflex, override, header, disclosure, source):
    runtime, ap, _clock, _build = zoneflex
    with gate.use(gate.Input(document={"devices": {"ap": override}}, header=header)):
        report = readiness.doctor(runtime, "ap")
    assert (report["disclosure"], report["disclosure_source"], report["strict_coverage"]) == (
        disclosure, source, "none")
    assert report.get("strict_coverage_remediation") == (
        'netops mode set --device ap --disclosure standard --reason "No strict allowlist for this device"' if disclosure == "strict" else None)
    assert ap.writes() == []


def test_doctor_reports_a_dropped_zoneflex_identity_read(zoneflex):
    runtime, ap, _clock = enrolled(zoneflex)
    ap.fault("get version", 1, "drop_before")

    report = readiness.doctor(runtime, "ap")

    checks = {item["check"]: item for item in report["checks"]}
    identity = checks["ZoneFlex identity, super account and check session"]
    assert identity["status"] == readiness.REFUSED
    assert identity["reason_codes"] == [zoneflex_execution.READ_UNAVAILABLE]
    assert checks["enrollment"]["status"] == readiness.SKIPPED
    assert ap.writes() == []


@pytest.mark.parametrize("operation", ["enroll", "preview"])
def test_zoneflex_rejects_an_unavailable_pinned_session(zoneflex, monkeypatch, operation):
    from netops_admin import enrollment

    runtime, ap, _clock = enrolled(zoneflex)
    start = len(ap.commands())

    def fail_pin(*args):
        raise hostkey.HostKeyError("fixture host key failure")

    monkeypatch.setattr(hostkey, "pinned_line", fail_pin)
    with pytest.raises(Rejected) as caught:
        if operation == "enroll":
            enrollment.run(runtime, "ap", None)
        else:
            execute.preview(runtime, "ap", request())

    assert caught.value.reason_codes == [zoneflex_execution.READ_UNAVAILABLE]
    assert ap.commands(start) == []
    assert ap.writes() == []


@pytest.mark.parametrize("operation", ["enroll", "preview", "doctor"])
def test_zoneflex_reports_unreadable_credentials_as_an_unreadable_ap(zoneflex, tmp_path, operation):
    """The access itself raises the Admin AccessError; the execution in the plugin must recognize it as its own."""
    from netops_admin import enrollment

    runtime, ap, _clock = enrolled(zoneflex)
    start = len(ap.commands())
    (tmp_path / "vault.json").unlink()
    if operation == "doctor":
        report = readiness.doctor(runtime, "ap")
        checks = {item["check"]: item for item in report["checks"]}
        codes = checks["ZoneFlex identity, super account and check session"]["reason_codes"]
    else:
        with pytest.raises(Rejected) as caught:
            if operation == "enroll":
                enrollment.run(runtime, "ap", None)
            else:
                execute.preview(runtime, "ap", request())
        codes = caught.value.reason_codes

    assert codes == [zoneflex_execution.READ_UNAVAILABLE]
    assert ap.commands(start) == []


def test_stored_plan_is_bound_to_its_hash_and_registered_commands(zoneflex):
    runtime, ap, _clock = enrolled(zoneflex)
    change = confirmed_change(runtime, ap)
    plan = dict(change["plan"])
    assert zoneflex_admin.check_plan(plan)
    forged = json.loads(json.dumps(plan))
    forged["steps"][0]["inverse"] = "set ipaddr wan 192.0.2.20"
    forged["plan_sha256"] = zoneflex_admin.digest({k: v for k, v in forged.items() if k != "plan_sha256"})
    with pytest.raises(Rejected):
        zoneflex_admin.check_plan(forged)
    plan["commands"] = ["set device-name other"]
    with pytest.raises(Rejected):
        zoneflex_admin.check_plan(plan)


def test_stored_plan_with_a_missing_step_field_is_refused(zoneflex):
    runtime, ap, _clock = enrolled(zoneflex)
    plan = confirmed_change(runtime, ap)["plan"]
    start = len(ap.commands())
    del plan["steps"][0]["inverse"]
    plan.pop("plan_sha256")
    plan["plan_sha256"] = zoneflex_admin.digest(plan)

    with pytest.raises(Rejected, match="the stored ZoneFlex plan is unreadable") as caught:
        zoneflex_admin.check_plan(plan)
    assert caught.value.reason_codes == ["state_unreadable"]
    assert ap.commands(start) == []


def test_execute_and_profile_share_the_operation_kind():
    recovery = plugin_host.ru_layer("adapter.recover_ruckus")
    checks = plugin_host.ru_layer("adapter.readiness_ruckus")
    assert recovery.owns({"kind": zoneflex_admin.KIND}) and zoneflex_admin.KIND == zoneflex_execution.KIND
    assert checks.ZONEFLEX == zoneflex_admin.PLATFORM
    assert checks.own_doctor == checks.own_enrollment == {zoneflex_admin.PLATFORM}


def test_device_name_parser_reads_only_the_captured_line_shape():
    family = zoneflex_admin.FAMILIES["device-name"]
    assert family.parse(b"device name : host01\n") == "host01"
    # the AP quotes the name: the quotes delimit the value exactly
    assert family.parse(b"device name : 'host01'\n") == "host01"
    assert family.parse(b"device name : 'host01 '\n") == "host01 "
    assert family.parse(b"device name : 'host'01'\n") is None
    assert family.parse(b"device name : 'host01\n") is None
    assert family.parse(b"device name : host01'\n") is None
    # whitespace or a CR at the end of an unquoted value cannot be told apart from the layout of the answer: ambiguous
    assert family.parse(b"device name : host01  \n") is None
    assert family.parse(b"device name : host01\t\n") is None
    assert family.parse(b"device name : host01\r\n") is None
    assert family.parse(b"device name :  host01\n") is None
    assert family.parse(b"device name : host01") == "host01"
    assert family.parse(b"") is None
    assert family.parse(b"device name : a\ndevice name : b\n") is None
    assert family.parse(b"Command is not recognized: get device-name\n") is None
    assert family.parse(b"device name : \xff\n") is None


def test_wlan_inventory_rejects_non_ascii_output():
    assert zoneflex_admin.client_wlans(b"\xff\n") is None


def test_each_zoneflex_change_counts_in_the_hourly_device_budget(zoneflex, tmp_path):
    from netops_admin.errors import BudgetExhausted

    runtime, ap, _clock = enrolled(zoneflex)
    runtime.config.limits["changes_per_device_per_hour"] = 1
    confirmed_change(runtime, ap)
    with pytest.raises(BudgetExhausted):
        execute.preview(runtime, "ap", request("next-name", request_id="zf-name-0009"))
    assert ap.writes() == ["set device-name " + AFTER]


def test_zoneflex_undo_preview_and_apply_respect_the_device_budget(zoneflex):
    from netops_admin.errors import BudgetExhausted

    runtime, ap, _clock = enrolled(zoneflex)
    change_id = confirmed_change(runtime, ap)["change_id"]
    preview = execute.preview_undo(runtime, change_id, "return the name", issue=True)
    runtime.config.limits["changes_per_device_per_hour"] = 1
    start = len(ap.commands())

    with pytest.raises(BudgetExhausted):
        execute.preview_undo(runtime, change_id, "return the name")
    with pytest.raises(BudgetExhausted):
        execute.undo(runtime, change_id, "return the name", expected_plan_sha256=preview["plan_sha256"])

    assert ap.commands(start) == []
    assert ap.writes() == ["set device-name " + AFTER]


@pytest.mark.parametrize(("protected", "code"), [(True, "protected_device"),
                                                 ({"device-name": ["device-name"]}, "protected_object")])
def test_protected_ap_or_object_is_refused_before_device_access(zoneflex, tmp_path, protected, code):
    _runtime, ap, _clock, build = zoneflex
    source = tmp_path / "admin.json"
    document = json.loads(source.read_text())
    document["devices"]["ap"]["protected"] = protected
    source.write_text(json.dumps(document))
    runtime = execute.Runtime(config.load_config(source), DeviceAccess, require_export=False)
    with pytest.raises(Rejected) as caught:
        execute.preview(runtime, "ap", request())
    assert caught.value.reason_codes == [code]
    assert ap.commands() == []


# -- identity of every session, the plan over the journal, ambiguous inverse, returned steps, ambiguous read,
# -- the deadline before every further set ----------------------------------------------------------------------
def next_session(ap, offset):
    """The number of the offset-th SSH session from now on (the fake AP counts its logins)."""
    return str(ap.state["sessions"] + offset)


def test_recover_on_a_replaced_ap_with_a_new_pin_writes_nothing(zoneflex):
    runtime, ap, _clock = enrolled(zoneflex)
    _r, _ap, _c, build = zoneflex
    preview = approved(runtime, ap)
    crash_at(runtime, "sent")
    with pytest.raises(Crash):
        execute.apply(runtime, "ap", request(), expected_plan_sha256=preview["plan_sha256"])
    # the AP is replaced under the same inventory name: new host key and serial number, its name equals the value after
    ap.update(serial=OTHER_SERIAL, name=AFTER)
    restarted, _ = build(key=OTHER_KEY)
    start = len(ap.commands())
    (settled,) = execute.recover(restarted, "ap")
    assert settled["result"] == "unknown" and settled["device_blocked"] is True
    assert settled["reason_codes"] == [compensation.IDENTITY_MISMATCH]
    assert ap.commands(start) == [] and ap.name == AFTER


def test_recover_checks_the_serial_number_of_the_session_before_any_write(zoneflex):
    runtime, ap, _clock = enrolled(zoneflex)
    _r, _ap, _c, build = zoneflex
    preview = approved(runtime, ap)
    crash_at(runtime, "sent")
    with pytest.raises(Crash):
        execute.apply(runtime, "ap", request(), expected_plan_sha256=preview["plan_sha256"])
    # same pin in the inventory, but the AP that answers announces another serial number
    ap.update(serial=OTHER_SERIAL)
    restarted, _ = build()
    start = len(ap.commands())
    (settled,) = execute.recover(restarted, "ap")
    assert settled["result"] == "unknown" and settled["device_blocked"] is True
    assert settled["reason_codes"] == [compensation.IDENTITY_MISMATCH]
    # the session proved nothing: no read and no write
    assert ap.commands(start) == ["exit"] and ap.writes() == ["set device-name " + AFTER]


def test_apply_refuses_a_write_session_on_another_ap(zoneflex):
    runtime, ap, _clock = enrolled(zoneflex)
    preview = approved(runtime, ap)
    # sessions of apply: the plan read, the write session, the check session
    ap.update(serials={next_session(ap, 2): OTHER_SERIAL})
    result = execute.apply(runtime, "ap", request(), expected_plan_sha256=preview["plan_sha256"])
    assert result["result"] == "rejected"
    assert result["reason_codes"] == [compensation.IDENTITY_MISMATCH]
    assert ap.writes() == [] and ap.name == BEFORE


def test_a_check_session_on_another_ap_is_no_confirmation(zoneflex):
    runtime, ap, _clock = enrolled(zoneflex)
    preview = approved(runtime, ap)
    ap.update(serials={next_session(ap, 3): OTHER_SERIAL})
    result = execute.apply(runtime, "ap", request(), expected_plan_sha256=preview["plan_sha256"])
    assert result["result"] == "reverted"
    assert result["reason_codes"] == [compensation.IDENTITY_MISMATCH]
    assert ap.writes() == ["set device-name " + AFTER, "set device-name " + BEFORE] and ap.name == BEFORE


def test_return_cannot_be_confirmed_by_a_different_ap(zoneflex):
    runtime, ap, _ = enrolled(zoneflex)
    preview = approved(runtime, ap)
    ap.fault("get device-name", 4, "stale", BEFORE)
    # Apply reads the plan, writes, checks, returns, then verifies the return.
    ap.update(serials={next_session(ap, 5): OTHER_SERIAL})

    result = execute.apply(runtime, "ap", request(), expected_plan_sha256=preview["plan_sha256"])

    assert result["result"] == "unknown" and result["device_blocked"] is True
    assert result["reason_codes"] == [compensation.IDENTITY_MISMATCH]
    assert ap.writes() == ["set device-name " + AFTER, "set device-name " + BEFORE]
    assert ap.name == BEFORE


def test_undo_on_a_replaced_ap_is_refused(zoneflex):
    runtime, ap, _clock = enrolled(zoneflex)
    _r, _ap, _c, build = zoneflex
    change = confirmed_change(runtime, ap)
    replaced, _ = build(key=OTHER_KEY)
    from netops_admin import enrollment

    enrollment.run(replaced, "ap", None)
    with pytest.raises(Rejected) as caught:
        execute.preview_undo(replaced, change["change_id"], "return the name")
    assert caught.value.reason_codes == ["plan_changed"]
    assert ap.writes() == ["set device-name " + AFTER] and ap.name == AFTER


def test_recover_takes_the_commands_from_the_approved_plan_not_the_journal(zoneflex):
    runtime, ap, _clock = enrolled(zoneflex)
    _r, _ap, _c, build = zoneflex
    preview = approved(runtime, ap)
    crash_at(runtime, "sent")
    with pytest.raises(Crash):
        execute.apply(runtime, "ap", request(), expected_plan_sha256=preview["plan_sha256"])
    restarted, _ = build()
    (record,) = restarted.store.running("ap")
    # an inconsistent journal: a syntactically valid but unapproved inverse in the transaction
    record["zoneflex_transaction"]["steps"][0]["inverse"] = "set device-name unapproved-name"
    restarted.store.save(record)
    start = len(ap.commands())
    (settled,) = execute.recover(restarted, "ap")
    # nothing is sent on the journal: not the unapproved inverse and not a read
    assert ap.commands(start) == [] and ap.writes() == ["set device-name " + AFTER]
    assert settled["result"] == "unknown" and settled["device_blocked"] is True
    assert settled["reason_codes"] == [compensation.JOURNAL_MISMATCH]


def test_recover_uses_only_the_step_states_of_the_journal(zoneflex):
    runtime, ap, _clock = enrolled(zoneflex)
    _r, _ap, _c, build = zoneflex
    preview = approved(runtime, ap)
    crash_at(runtime, "sent")
    with pytest.raises(Crash):
        execute.apply(runtime, "ap", request(), expected_plan_sha256=preview["plan_sha256"])
    restarted, _ = build()
    (record,) = restarted.store.running("ap")
    record["zoneflex_transaction"]["plan_sha256"] = "0" * 64
    restarted.store.save(record)
    (settled,) = execute.recover(restarted, "ap")
    assert ap.writes() == ["set device-name " + AFTER]
    assert settled["reason_codes"] == [compensation.JOURNAL_MISMATCH]


def test_an_inverse_answered_without_ok_is_read_in_a_new_session(zoneflex):
    runtime, ap, _clock = enrolled(zoneflex)
    preview = approved(runtime, ap)
    ap.fault("get device-name", 4, "stale", BEFORE)
    # the AP applies the inverse, but its answer lacks OK
    ap.fault("set device-name " + BEFORE, 1, "unconfirmed")
    result = execute.apply(runtime, "ap", request(), expected_plan_sha256=preview["plan_sha256"])
    assert result["result"] == "reverted" and not result.get("device_blocked")
    assert result["reason_codes"] == [compensation.VERIFY_FAILED]
    # the next session read the value before: no second inverse
    assert ap.writes() == ["set device-name " + AFTER, "set device-name " + BEFORE] and ap.name == BEFORE
    assert not runtime.store.blocked("ap")


def test_an_inverse_that_stays_unconfirmed_leaves_the_change_to_recover(zoneflex):
    runtime, ap, _clock = enrolled(zoneflex)
    preview = approved(runtime, ap)
    ap.fault("get device-name", 4, "stale", BEFORE)
    ap.fault("set device-name " + BEFORE, 1, "unconfirmed_ignored")
    ap.fault("set device-name " + BEFORE, 2, "unconfirmed_ignored")
    result = execute.apply(runtime, "ap", request(), expected_plan_sha256=preview["plan_sha256"])
    assert result["status"] == "running" and result["result"] == "unknown"
    assert result["reason_codes"] == [compensation.RECOVERY_REQUIRED]
    assert ap.name == AFTER and not runtime.store.blocked("ap")
    (settled,) = execute.recover(runtime, "ap")
    assert settled["result"] == "reverted" and ap.name == BEFORE


def test_recover_does_not_repeat_a_verified_return(zoneflex):
    runtime, ap, _clock = enrolled(zoneflex)
    _r, _ap, _c, build = zoneflex
    preview = approved(runtime, ap)
    # occurrences: plan, baseline, readback, check (stale: return), return read, return readback, return check (lost)
    ap.fault("get device-name", 4, "stale", BEFORE)
    ap.fault("get device-name", 7, "drop")
    result = execute.apply(runtime, "ap", request(), expected_plan_sha256=preview["plan_sha256"])
    assert result["status"] == "running"
    assert [step["state"] for step in result["zoneflex_transaction"]["steps"]] == ["returned"]
    assert ap.name == BEFORE
    # the administrator sets the name of the plan by hand before recover
    ap.update(name=AFTER)
    restarted, _ = build()
    (settled,) = execute.recover(restarted, "ap")
    assert settled["result"] == "unknown" and settled["device_blocked"] is True
    assert settled["reason_codes"] == [compensation.FOREIGN_STATE]
    assert ap.writes() == ["set device-name " + AFTER, "set device-name " + BEFORE] and ap.name == AFTER


def test_an_ambiguous_read_is_refused_before_any_write(zoneflex):
    runtime, ap, _clock = enrolled(zoneflex)
    # trailing whitespace may be part of the name or the layout of the answer
    ap.update(name=BEFORE + " ")
    start = len(ap.commands())
    with pytest.raises(Rejected) as caught:
        execute.preview(runtime, "ap", request())
    assert caught.value.reason_codes == [zoneflex_execution.READ_UNAVAILABLE]
    assert ap.commands(start) == ["get version", "get device-name", "exit"] and ap.writes() == []


# -- result texts follow the reason code; an incident blocks every inventory name of the AP ----------------------
def test_an_unverified_return_reports_the_value_admin_wrote(zoneflex):
    runtime, ap, _clock = enrolled(zoneflex)
    preview = approved(runtime, ap)
    # the new-session readback fails (return), then the same-session readback of the inverse still shows the value after
    ap.fault("get device-name", 4, "stale", BEFORE)
    ap.fault("set device-name " + BEFORE, 1, "ignore")
    result = execute.apply(runtime, "ap", request(), expected_plan_sha256=preview["plan_sha256"])
    assert result["result"] == "unknown" and result["device_blocked"] is True
    assert result["reason_codes"] == [compensation.RETURN_UNVERIFIED]
    assert result["reason"] == zoneflex_execution.RESULT_TEXT[compensation.RETURN_UNVERIFIED]
    assert "could not be verified" in result["reason"] and "foreign" not in result["reason"]
    assert ap.name == AFTER


def test_recover_on_an_unusable_stored_plan_names_the_plan_not_a_foreign_change(zoneflex):
    runtime, ap, _clock = enrolled(zoneflex)
    _r, _ap, _c, build = zoneflex
    preview = approved(runtime, ap)
    crash_at(runtime, "sent")
    with pytest.raises(Crash):
        execute.apply(runtime, "ap", request(), expected_plan_sha256=preview["plan_sha256"])
    restarted, _ = build()
    (record,) = restarted.store.running("ap")
    record["plan"]["steps"][0]["inverse"] = "set device-name unapproved-name"
    restarted.store.save(record)
    start = len(ap.commands())
    (settled,) = execute.recover(restarted, "ap")
    assert ap.commands(start) == [] and ap.writes() == ["set device-name " + AFTER]
    assert settled["result"] == "unknown" and settled["device_blocked"] is True
    assert settled["reason_codes"] == [compensation.RECOVERY_REQUIRED]
    assert settled["reason"] == zoneflex_execution.RESULT_TEXT[compensation.RECOVERY_REQUIRED]
    assert "stored plan" in settled["reason"] and "foreign" not in settled["reason"]


def test_foreign_state_keeps_its_own_text(zoneflex):
    assert "did not write" in zoneflex_execution.RESULT_TEXT[compensation.FOREIGN_STATE]
    assert all(text != "foreign change" for text in zoneflex_execution.RESULT_TEXT.values())


def test_an_incident_blocks_another_inventory_name_with_the_same_pin(zoneflex):
    _runtime, ap, _clock, build = zoneflex
    runtime, _ = build(alias=True)
    from netops_admin import enrollment

    enrollment.run(runtime, "ap", None)
    enrollment.run(runtime, "ap-alias", None)
    preview = approved(runtime, ap)
    ap.fault("get device-name", 4, "stale", BEFORE)
    ap.fault("set device-name " + BEFORE, 1, "error")
    result = execute.apply(runtime, "ap", request(), expected_plan_sha256=preview["plan_sha256"])
    assert result["result"] == "unknown" and result["device_blocked"] is True
    assert runtime.store.blocked("ap") is not None and runtime.store.blocked("ap-alias") is None
    writes = ap.writes()
    second = request("third-name", request_id="zf-name-0003", device="ap-alias")
    alias_preview = execute.preview(runtime, "ap-alias", second)
    with pytest.raises(Rejected) as caught:
        execute.apply(runtime, "ap-alias", second, expected_plan_sha256=alias_preview["plan_sha256"])
    assert caught.value.reason_codes == ["device_blocked"]
    assert "ap" in caught.value.reasons[0]
    assert ap.writes() == writes and ap.name == AFTER
