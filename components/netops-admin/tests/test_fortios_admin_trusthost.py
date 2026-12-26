from __future__ import annotations

import datetime
import json
import time
from contextlib import ExitStack, contextmanager
from dataclasses import replace
from pathlib import Path
import shlex
import types

import pytest

from fake_fortios import FakeFortiOS
from netops_admin import admin_accounts, audit_gate, engine, enrollment, execute
from netops_admin import plugin_host
from netops_core.plugins.ft.disclosure import fortios_redact
from netops_core.plugins.ft.plan import fortios, fortios_tab_admin as trust
from netops_admin.fortinet_execution import exec_fortios
from netops_admin.config import _require, family_rule
from netops_admin.errors import Rejected, StateUnreadable
from test_execute import audit_lines, make_runtime, request

FIXTURES = Path(__file__).with_name("fixtures") / "fortios_admin_trusthost"
WRITER, CHECKER, RESCUE = "netops-rw", "netops-check", "rescue-admin"
SECRET = "af6-synthetic-password-canary"
RESCUE_ENTRY = {"name": RESCUE, "address": "198.51.100.250", "credential": "rescue"}
SOURCES = {"ipv4": ("192.0.2.12/31",), "ipv6": ("2001:db8:1::/64",)}


def fixture(name, build="7.6.8"):
    return (FIXTURES / build / (name + ".txt")).read_text()


class TrustLab(FakeFortiOS):
    firmware = ("7.6.8", "3744")

    def __init__(self, multi_admin=False):
        super().__init__()
        captured = fortios._admin_table(fixture("compact")).entries["fixture-reader"]
        self.admins = [WRITER, CHECKER, RESCUE]
        self.slots = {WRITER: trust.state(captured), CHECKER: {},
                      RESCUE: {"trusthost1": "198.51.100.10 255.255.255.255"}}
        self.roles = {name: "super_admin" for name in self.admins}
        self.access_profiles = ""
        if multi_admin:
            entries = fortios._admin_table(fixture("multi-administrators")).entries
            self.admins = list(entries)
            self.slots = {name: trust.state(entry) for name, entry in entries.items()}
            self.roles = {name: entry.value("accprofile") for name, entry in entries.items()}
            self.access_profiles = fixture("access-profiles")
        self.initial = dict(self.slots[WRITER])
        self.secret = SECRET
        self.duplicate = False
        self.missing_session = None
        self.bad_time = False
        self.primary_ingress = "management"
        self.rescue_same_path = False
        self.rescue_same_source = False
        self.rescue_session_profile = "super_admin"
        self.rescue_local_address = RESCUE_ENTRY["address"]
        self.rescue_openings = 0
        self.check_status_failure = None
        self.session_list_failure = None
        self.session_list_reads = 0
        self.bad_session_header = False
        self.backup_sources = dict.fromkeys((WRITER, CHECKER), "192.0.2.12")
        self.backup_login = None
        self.backup_problems = {}
        self.fresh = []
        self.fail_after_write = False
        self.automatic_admin_changes = 0

    def admin(self, key=None):
        lines = ["config system admin"]
        for name in self.admins if key is None else [key]:
            lines += [f'    edit "{name}"', f'        set accprofile "{self.roles[name]}"',
                      f'        set password ENC {self.secret}']
            lines += [f"        set {slot} {value}" for slot, value in self.slots[name].items()]
            lines += ["    next"]
        return "\n".join([*lines, "end", ""])

    def snapshot(self):
        return super().snapshot() + self.admin() + self.query("show system accprofile")

    def query(self, command):
        if command == "show system admin":
            return self.admin()
        if command == "show system accprofile":
            return self.access_profiles
        if command == "get system admin list":
            self.session_list_reads += 1
            if self.session_list_failure is not None:
                raise self.session_list_failure
            header, row = fixture("sessions").splitlines()
            if self.bad_session_header:
                header = header.replace("username", "user")
            started = self.clock - datetime.timedelta(minutes=1 if self.bad_time else 0)
            writer = row.replace("fixture-reader", WRITER).replace("fixture-profile", "super_admin")
            writer = writer.replace("2026-01-01 12:00:00", str(started)).replace("management:", self.primary_ingress + ":")
            check = writer.replace(WRITER, CHECKER).replace("192.0.2.13:", "192.0.2.12:")
            rescue = writer.replace(WRITER, RESCUE).replace("192.0.2.13:", "198.51.100.10:")
            rescue = rescue.replace("192.0.2.250:", self.rescue_local_address + ":")
            rescue = rescue.replace("super_admin", self.rescue_session_profile)
            if not self.rescue_same_path:
                rescue = rescue.replace(self.primary_ingress + ":", "rescue:")
            if self.rescue_same_source:
                rescue = rescue.replace("198.51.100.10:", "192.0.2.13:")
            backup_rows = []
            if self.backup_login:
                backup = rescue.replace(RESCUE, self.backup_login).replace(
                    "198.51.100.10:", self.backup_sources[self.backup_login] + ":")
                problem = self.backup_problems.get(self.backup_login)
                if problem == "other-ingress":
                    backup = backup.replace("rescue:", "other:")
                if problem != "missing":
                    backup_rows.append(backup)
                if problem == "duplicate":
                    backup_rows.append(backup)
            rows = [row for row in (writer, check, rescue, writer if self.duplicate else None, *backup_rows)
                    if row is not None and row.split()[0] != self.missing_session]
            return "\n".join([header, *rows, ""])
        return super().query(command)

    def _run(self, commands, automatic=False):
        if commands[0] != "config system admin":
            return super()._run(commands, automatic)
        self.automatic_admin_changes += int(automatic)
        key = shlex.split(commands[1])[1]
        for line in commands[2:-2]:
            op, field, *values = line.split()
            assert field in trust.NAMES and key != RESCUE
            if op == "set":
                self.slots[key][field] = " ".join(values)
            else:
                assert op == "unset"
                self.slots[key].pop(field, None)
        return len(commands)

    def check_query(self, command):
        if command == "get system status":
            if self.check_status_failure is not None:
                raise self.check_status_failure
            return self.query(command)
        if command.startswith("show system admin"):
            return self.admin(shlex.split(command)[-1])
        return super().check_query(command)

    def fresh_fortios_query(self, command, *, check=False):
        self.fresh.append(check)
        if self.fail_after_write and self.slots[WRITER] != self.initial and check:
            raise RuntimeError("simulated new check login failure")
        return self.admin(shlex.split(command)[-1])

    def fortios_login_times(self):
        now = time.monotonic()
        return dict.fromkeys((WRITER, CHECKER), (now, now))

    @contextmanager
    def fortios_rescue(self, rescue):
        assert rescue == RESCUE_ENTRY
        self.rescue_openings += 1
        now = time.monotonic()
        yield (now, now)

    @contextmanager
    def fortios_managed_path(self, address, *, check=False):
        assert address == RESCUE_ENTRY["address"]
        login = CHECKER if check else WRITER
        if self.backup_problems.get(login) == "open-fails":
            raise RuntimeError(SECRET)
        self.backup_login = login
        now = time.monotonic()
        try:
            yield (now, now)
        finally:
            self.backup_login = None


def setup(tmp_path, writer_slots=None, *, multi_admin=False, **kwargs):
    lab = TrustLab(multi_admin)
    if writer_slots is not None:
        lab.slots[WRITER] = dict(writer_slots)
        lab.initial = dict(writer_slots)
    options = dict(simulate_unmeasured_profiles=True, opt_in=(trust.TABLE,), accounts=(WRITER, CHECKER),
                   management_sources=SOURCES, rescue_admin=RESCUE_ENTRY)
    return lab, make_runtime(tmp_path, lab, **(options | kwargs))


def change(**kwargs):
    return request(**(dict(table=trust.TABLE, op="update", key=WRITER, request_id="trust-demo-01",
                           changes={"trusted": ["192.0.2.12/31"], "ip6-trusted": ["2001:db8:1::/64"]}) | kwargs))


def apply(runtime, req=None):
    req = req or change()
    preview = execute.preview(runtime, "lab", req)
    assert preview["result"] == "ready", preview
    return execute.apply(runtime, "lab", req, expected_plan_sha256=preview["plan_sha256"])


@pytest.mark.parametrize("missing", [None, WRITER, CHECKER])
def test_each_managed_account_must_cover_its_own_rescue_source(tmp_path, missing):
    lab, runtime = setup(tmp_path)
    lab.backup_sources = {WRITER: "198.51.100.21", CHECKER: "198.51.100.22"}
    lab.slots[CHECKER] = {"trusthost1": "192.0.2.12 255.255.255.254"}
    if missing != CHECKER:
        lab.slots[CHECKER]["trusthost2"] = "198.51.100.22 255.255.255.255"
    trusted = ["192.0.2.12/31"]
    if missing != WRITER:
        trusted.append("198.51.100.21/32")
    req = change(changes={"trusted": trusted})

    if missing is None:
        assert apply(runtime, req)["result"] == "confirmed"
    else:
        result = execute.preview(runtime, "lab", req)
        assert result["result"] == "rejected" and trust.CUTS_MANAGEMENT in result["reason_codes"], result
        assert not lab.applied_blocks


@pytest.mark.parametrize("build", ["7.6.8", "8.0.2"])
def test_readonly_capture_omits_defaults_and_parses_source(build):
    compact = fortios._admin_table(fixture("compact", build))
    full = fortios._admin_table(fixture("full", build))
    assert trust.trust_digest(compact) == trust.trust_digest(full)
    assert len(trust.state(full.entries["fixture-reader"])) == 20
    (_, row), = trust.session_rows(fixture("sessions", build), {"fixture-reader"})["fixture-reader"]
    assert row[2].version == 4
    assert str(row[2]) + " 255.255.255.255" in trust.state(compact.entries["fixture-reader"]).values()


def test_apply_undo_follow_up_and_secrets(tmp_path):
    lab, runtime = setup(tmp_path, simulate_unmeasured_profiles=False)
    record = apply(runtime)
    assert record["result"] == "confirmed", record
    assert lab.fresh == [False, True]
    assert lab.slots[WRITER] == {"trusthost1": "192.0.2.12 255.255.255.254", "ip6-trusthost1": "2001:db8:1::/64"}
    assert any(line.strip() == "unset trusthost4" for line in record["plan"]["commands"])
    assert "trust_baseline_finalized" in {step["step"] for step in record["steps"]}
    assert runtime.store.baseline_document("lab")["trust"] == record["plan"]["trust_after"]
    assert apply(runtime, request(request_id="trust-followup"))["result"] == "confirmed"
    undo = execute.preview_undo(runtime, record["change_id"], "restore first trusthost state", issue=True)
    assert undo["result"] == "ready", undo
    restored = execute.undo(runtime, record["change_id"], "restore first trusthost state", undo["plan_sha256"])
    assert restored["result"] == "confirmed", restored
    assert lab.slots[WRITER] == lab.initial
    assert SECRET not in json.dumps(record) and SECRET not in json.dumps(audit_lines(tmp_path))


def test_confirmed_apply_and_undo_keep_the_verified_session_paths_in_journal_and_audit(tmp_path):
    lab, runtime = setup(tmp_path)
    lab.primary_ingress = "PVE-MGMT(fortilink)"
    record = apply(runtime, change(changes={"ip6-trusted": ["2001:db8:1::/64"]}))
    assert record["result"] == "confirmed"
    reason = "restore the original trusted hosts"
    preview = execute.preview_undo(runtime, record["change_id"], reason, issue=True)
    undone = execute.undo(runtime, record["change_id"], reason, preview["plan_sha256"])
    assert undone["result"] == "confirmed" and lab.slots[WRITER] == lab.initial

    expected = [
        ("write", WRITER, "primary", "PVE-MGMT(fortilink)", "192.0.2.13"),
        ("check", CHECKER, "primary", "PVE-MGMT(fortilink)", "192.0.2.12"),
        ("rescue", RESCUE, "independent", "rescue", "198.51.100.10"),
        ("write", WRITER, "independent", "rescue", "192.0.2.12"),
        ("check", CHECKER, "independent", "rescue", "192.0.2.12"),
    ]
    events = audit_lines(tmp_path)
    for confirmed in (record, undone):
        saved = runtime.store.operation(confirmed["change_id"])
        details, = [step["detail"] for step in saved["steps"] if step["step"] == "trust_fresh_logins"]
        assert isinstance(details, list)
        for detail, (role, account, path, ingress, source) in zip(details, expected, strict=True):
            assert (detail["role"], detail["account"], detail["path"]) == (role, account, path)
            assert detail["result"] == "proved" and detail["row_count"] == 1
            assert detail["rows"] == [{"ingress": ingress, "source": source}]
        assert details[2]["primary_comparisons"] == [
            {"role": role, "account": account, "ingress_differs": True, "source_differs": True,
             "local_address_differs": True} for role, account in (("write", WRITER), ("check", CHECKER))]
        event, = [event for event in events if event.get("change_id") == confirmed["change_id"]
                  and event.get("step") == "trust_fresh_logins"]
        assert event["event"] == "step" and event["detail"] == details
        assert SECRET not in json.dumps(saved)
    assert SECRET not in json.dumps(events)


@pytest.mark.parametrize(("changes", "code"), [
    ({"trusted": ["192.0.2.12/32"]}, trust.CUTS_MANAGEMENT),
    ({"trusted": ["0.0.0.0/0"]}, trust.SCOPE),
    ({"ip6-trusted": ["::/0"]}, trust.SCOPE),
    ({"trusted": ["192.0.2.12"]}, trust.SCOPE),
    ({"ip6-trusted": ["2001:DB8:1::/64"]}, trust.SCOPE),
    ({"ip6-trusted": ["2001:db8:1::1/64"]}, trust.SCOPE),
    ({"ip6-trusted": ["2001:db8:2::/64"]}, trust.CUTS_MANAGEMENT),
    ({"trusthost1": "192.0.2.12/31"}, trust.SCOPE),
])
def test_refuse_inputs_without_mutation(tmp_path, changes, code):
    lab, runtime = setup(tmp_path)
    result = execute.preview(runtime, "lab", change(changes=changes))
    assert code in result["reason_codes"], result
    assert lab.applied_blocks == []


@pytest.mark.parametrize(("flag", "value", "account", "row_count", "reason"), [
    ("missing_session", CHECKER, CHECKER, 0, "no matching row"),
    ("duplicate", True, WRITER, 2, "multiple matching rows"),
    ("bad_time", True, WRITER, 1, "does not match the held login time"),
    ("rescue_same_path", True, RESCUE, 1, "same ingress as the write session"),
    ("rescue_same_source", True, RESCUE, 1, "same source as the write session"),
    (None, None, None, None, None),
])
def test_preview_reports_session_proof(tmp_path, flag, value, account, row_count, reason):
    lab, runtime = setup(tmp_path)
    if flag:
        setattr(lab, flag, value)
    result = execute.preview(runtime, "lab", change())
    assert lab.applied_blocks == []
    if flag is None:
        assert result["result"] == "ready", result
        return

    code = trust.SCOPE if account == RESCUE else trust.SOURCE
    assert result["result"] == "rejected" and result["reason_codes"] == [code], result
    details = {detail["account"]: detail for detail in result["reason_details"]}
    rows = {
        WRITER: ("write", "management", "192.0.2.13"),
        CHECKER: ("check", "management", "192.0.2.12"),
        RESCUE: ("rescue", "management" if lab.rescue_same_path else "rescue",
                 "192.0.2.13" if lab.rescue_same_source else "198.51.100.10"),
    }
    assert set(details) == set(rows)
    for name, (role, ingress, source) in rows.items():
        count = row_count if name == account else 1
        assert details[name]["role"] == role
        assert details[name]["code"] == (code if name == account else trust.SOURCE)
        assert details[name]["row_count"] == count
        assert details[name]["rows"] == [{"ingress": ingress, "source": source}] * count
    assert details[account]["result"] == "unproved"
    assert reason in details[account]["reason"]
    if code == trust.SCOPE:
        assert result["reasons"] == ["the rescue administrator did not use a distinct management path"]
    else:
        assert any(reason in message and account in message for message in result["reasons"])
    comparisons = details[RESCUE]["primary_comparisons"]
    assert [item["account"] for item in comparisons] == [WRITER, CHECKER]
    for comparison in comparisons:
        can_compare = flag != "bad_time" and comparison["account"] != account
        assert comparison["ingress_differs"] is (not lab.rescue_same_path if can_compare else None)
        shares_source = lab.rescue_same_source and comparison["account"] == WRITER
        assert comparison["source_differs"] is (not shares_source if can_compare else None)
        assert comparison["local_address_differs"] is (True if can_compare else None)
    assert "40000" not in json.dumps(result) and SECRET not in json.dumps(result)


@pytest.mark.parametrize(("field", "value", "reason", "local_differs"), [
    ("rescue_session_profile", "read_only", "the listed rescue profile is not super_admin", True),
    ("rescue_local_address", "198.51.100.251", "did not use the configured local address", True),
    ("rescue_local_address", "192.0.2.250", "same local address as the write session", False),
])
def test_preview_reports_the_rescue_session_scope(tmp_path, field, value, reason, local_differs):
    lab, runtime = setup(tmp_path)
    setattr(lab, field, value)
    result = execute.preview(runtime, "lab", change())

    assert result["result"] == "rejected" and result["reason_codes"] == [trust.SCOPE], result
    assert result["reasons"] == ["the rescue administrator did not use a distinct management path"]
    writer, check, rescue = result["reason_details"]
    assert writer["result"] == check["result"] == "proved"
    assert (rescue["code"], rescue["role"], rescue["path"], rescue["account"]) == (
        trust.SCOPE, "rescue", "independent", RESCUE)
    assert rescue["result"] == "unproved" and rescue["row_count"] == 1
    assert reason in rescue["reason"]
    assert rescue["primary_comparisons"] == [
        {"role": role, "account": account, "ingress_differs": True, "source_differs": True,
         "local_address_differs": local_differs} for role, account in (("write", WRITER), ("check", CHECKER))]
    assert all(comparison["local_address_differs"] is local_differs for comparison in rescue["primary_comparisons"])
    assert lab.applied_blocks == [] and lab.slots[WRITER] == lab.initial


@pytest.mark.parametrize(("role", "account"), [("write", WRITER), ("check", CHECKER)])
@pytest.mark.parametrize(("problem", "count", "ingress", "reason"), [
    ("missing", 0, "rescue", "no matching row"),
    ("duplicate", 2, "rescue", "multiple matching rows"),
    ("other-ingress", 1, "other", "did not use the verified rescue ingress"),
    ("open-fails", 0, "rescue", "managed SSH login at the rescue address could not be opened"),
])
def test_preview_reports_an_unproved_managed_login_at_the_rescue_address(
        tmp_path, role, account, problem, count, ingress, reason):
    lab, runtime = setup(tmp_path)
    lab.backup_problems[account] = problem
    result = execute.preview(runtime, "lab", change())

    assert result["result"] == "rejected" and result["reason_codes"] == [trust.SOURCE], result
    *proved, backup = result["reason_details"]
    assert [detail["account"] for detail in proved] == [WRITER, CHECKER, RESCUE] + ([WRITER] if account == CHECKER else [])
    assert all(detail["result"] == "proved" for detail in proved)
    assert (backup["role"], backup["account"], backup["path"]) == (role, account, "independent")
    assert backup["result"] == "unproved" and backup["code"] == trust.SOURCE
    assert backup["row_count"] == count
    assert backup["rows"] == [{"ingress": ingress, "source": lab.backup_sources[account]}] * count
    assert reason in backup["reason"] and reason in result["reasons"][0]
    assert SECRET not in json.dumps(result)
    assert lab.applied_blocks == [] and lab.slots[WRITER] == lab.initial


@pytest.mark.parametrize(("failure", "reason"), [
    ("bad_session_header", "the administrator session list header could not be verified"),
    ("session_list_failure", "the administrator session list could not be read through the write session"),
])
def test_preview_reports_an_unreadable_session_list(tmp_path, failure, reason):
    lab, runtime = setup(tmp_path)
    setattr(lab, failure, True if failure == "bad_session_header" else RuntimeError(SECRET))
    result = execute.preview(runtime, "lab", change())

    assert result["result"] == "rejected" and result["reason_codes"] == [trust.SOURCE], result
    details = result["reason_details"]
    assert [detail["account"] for detail in details] == [WRITER, CHECKER, RESCUE]
    for detail in details:
        assert detail["row_count"] is None and detail["rows"] == []
        assert detail["result"] == "unproved" and detail["reason"] == reason
    assert SECRET not in json.dumps(result)
    assert lab.applied_blocks == [] and lab.slots[WRITER] == lab.initial


@pytest.mark.parametrize("read", ["check_status_failure", "session_list_failure"], ids=["check-status", "admin-list"])
def test_preview_preserves_the_coded_session_refusal(tmp_path, read):
    lab, runtime = setup(tmp_path)
    refusal = StateUnreadable(["the requested session evidence could not be read"],
                              reason_details=[{"code": "state_unreadable", "read": read}])
    setattr(lab, read, refusal)
    result = execute.preview(runtime, "lab", change())

    assert result["result"] == "rejected" and result["reason_codes"] == refusal.reason_codes, result
    assert result["reasons"] == refusal.reasons and result["reason_details"] == refusal.reason_details
    expected_reads = int(read == "session_list_failure")
    assert lab.rescue_openings == lab.session_list_reads == expected_reads
    assert lab.applied_blocks == [] and lab.slots[WRITER] == lab.initial


def test_preview_stops_before_rescue_when_the_check_status_read_fails(tmp_path):
    lab, runtime = setup(tmp_path)
    lab.check_status_failure = RuntimeError(SECRET)
    result = execute.preview(runtime, "lab", change())

    assert result["result"] == "rejected" and result["reason_codes"] == [trust.SOURCE], result
    assert lab.rescue_openings == lab.session_list_reads == 0
    writer, check, rescue = result["reason_details"]
    assert [detail["account"] for detail in (writer, check, rescue)] == [WRITER, CHECKER, RESCUE]
    for detail in (writer, check, rescue):
        assert detail["result"] == "unproved" and detail["row_count"] is None and detail["rows"] == []
    assert check["reason"] == "the check SSH session could not be opened or its status could not be read"
    assert check["reason"] in result["reasons"][0]
    assert SECRET not in json.dumps(result)
    assert lab.applied_blocks == [] and lab.slots[WRITER] == lab.initial


def fail_login_times():
    raise RuntimeError(SECRET)


def assert_failed_login_times(details):
    writer, check, rescue = details
    assert [detail["account"] for detail in details] == [WRITER, CHECKER, RESCUE]
    assert [detail["row_count"] for detail in details] == [1, 1, 1]
    for detail in (writer, check):
        assert detail["result"] == "unproved"
        assert "login interval" in detail["reason"]
        assert detail["rows"][0]["ingress"] == "management"
    assert rescue["result"] == "proved"


def test_preview_preserves_session_source_code_when_login_times_fail(tmp_path, monkeypatch):
    lab, runtime = setup(tmp_path)
    monkeypatch.setattr(lab, "fortios_login_times", fail_login_times)
    result = execute.preview(runtime, "lab", change())
    assert result["result"] == "rejected" and result["reason_codes"] == [trust.SOURCE], result
    assert_failed_login_times(result["reason_details"])
    assert SECRET not in json.dumps(result)
    assert lab.applied_blocks == []


@pytest.mark.parametrize("before_write", [False, True], ids=["preview", "before-write"])
def test_missing_fortios_clock_line_keeps_the_original_refusal(tmp_path, monkeypatch, before_write):
    lab, runtime = setup(tmp_path)
    req = change()
    if before_write:
        preview = execute.preview(runtime, "lab", req)
        assert preview["result"] == "ready", preview

    original_query, original_execute = lab.query, execute._execute
    commands = []
    missing_clock = "get system status without System time"
    entered_execute = False

    def enter_execute(*args, **kwargs):
        nonlocal entered_execute
        entered_execute = True
        commands.append("_execute")
        return original_execute(*args, **kwargs)

    def query(command):
        answer = original_query(command)
        if (command == fortios.QUERY_CLOCK and commands[-1:] == ["get system admin list"]
                and (not before_write or entered_execute)):
            commands.append(missing_clock)
            return "\n".join(line for line in answer.splitlines() if not line.startswith("System time:")) + "\n"
        commands.append(command)
        return answer

    lab.query = query
    if before_write:
        monkeypatch.setattr(execute, "_execute", enter_execute)
        result = execute.apply(runtime, "lab", req, expected_plan_sha256=preview["plan_sha256"])
        assert result["reason_codes"] == ["plan_changed"], result
        assert result["reason"] == execute.PLAN_CHANGED
    else:
        result = execute.preview(runtime, "lab", req)
        assert result["reason_codes"] == ["device_answer_unreadable"], result
        assert result["reasons"] == ["the device clock cannot be read from the system status"]
    assert result["result"] == "rejected"
    clock_read, = [index for index, command in enumerate(commands) if command == missing_clock]
    assert commands[clock_read - 1] == "get system admin list", commands
    if before_write:
        assert commands.index("_execute") < clock_read - 1, commands
    assert lab.applied_blocks == [] and lab.slots[WRITER] == lab.initial


def test_preview_reports_unopened_rescue_without_exposing_transport_error(tmp_path, monkeypatch):
    lab, runtime = setup(tmp_path)
    lab.missing_session = RESCUE

    def failed_login(_rescue):
        raise RuntimeError(SECRET)

    monkeypatch.setattr(lab, "fortios_rescue", failed_login)
    result = execute.preview(runtime, "lab", change())
    assert result["result"] == "rejected" and result["reason_codes"] == [trust.SOURCE], result
    writer, check, rescue = result["reason_details"]
    assert writer["result"] == check["result"] == "proved"
    assert rescue["account"] == RESCUE and rescue["row_count"] == 0
    assert rescue["result"] == "unproved" and "could not be opened" in rescue["reason"]
    assert SECRET not in json.dumps(result)
    assert lab.applied_blocks == []


def test_rescue_is_out_of_scope_with_the_measured_profile(tmp_path):
    lab, runtime = setup(tmp_path, simulate_unmeasured_profiles=False)
    rejected = execute.preview(runtime, "lab", change(key=RESCUE))
    assert trust.SCOPE in rejected["reason_codes"], rejected
    assert not rejected["reason_details"]
    assert lab.applied_blocks == []


@pytest.mark.parametrize("missing", [None, "management_sources", "rescue_admin", "accounts"])
def test_lab_measurement_still_checks_all_trusthost_requirements(tmp_path, monkeypatch, missing):
    lab, runtime = setup(tmp_path, simulate_unmeasured_profiles=False)
    profiles = execute.load_profiles()
    key = ("fortios", trust.TABLE)
    profiles[key] = replace(profiles[key], measured=False, measured_evidence=())
    monkeypatch.setattr(execute, "load_profiles", lambda: profiles.copy())
    device = runtime.config.devices["lab"]
    runtime.config = replace(runtime.config, lab_measurement={"lab": device.host_key_fingerprint})
    approved = execute.preview(runtime, "lab", change(), allow_lab=True)
    assert approved["result"] == "ready" and approved["lab_measurement"] is True
    if missing is None:
        record = execute.apply(runtime, "lab", change(), expected_plan_sha256=approved["plan_sha256"], allow_lab=True)
        assert record["result"] == "confirmed" and lab.fresh == [False, True]
        assert record["measured_evidence"][0]["change_id"] == record["change_id"]
        return
    runtime.config.devices["lab"] = replace(device, **{missing: () if missing == "accounts" else None})
    preview = execute.preview(runtime, "lab", change(), allow_lab=True)
    assert preview["result"] == "rejected", preview
    assert trust.SCOPE in preview["reason_codes"], preview
    with pytest.raises(Rejected) as refused:
        execute.apply(runtime, "lab", change(), expected_plan_sha256=approved["plan_sha256"], allow_lab=True)
    assert trust.SCOPE in refused.value.reason_codes
    assert not lab.applied_blocks and not runtime.store.records()


def test_the_write_account_must_see_the_rescue_configuration(tmp_path, monkeypatch):
    lab, runtime = setup(tmp_path)
    full_query = lab.query
    restricted = (FIXTURES / "7.6.8/restricted-administrators.out").read_text()
    queries = []

    def query(command):
        queries.append(command)
        return restricted if command == "show system admin" else full_query(command)

    monkeypatch.setattr(lab, "query", query)
    preview = execute.preview(runtime, "lab", change())
    assert preview["result"] == "rejected"
    assert any("not visible: " + RESCUE in reason for reason in preview["reasons"])
    assert "get system admin list" not in queries
    assert not lab.applied_blocks


def test_other_visible_administrators_are_listed_and_left_untouched(tmp_path):
    lab, runtime = setup(tmp_path, multi_admin=True)
    req = change()
    other_admins = ["audit-reader", "branch-operator", "incident-admin", "noc-operator", "spare-admin"]
    before = {name: lab.admin(name) for name in [CHECKER, RESCUE, *other_admins]}

    preview = execute.preview(runtime, "lab", req)
    assert preview["result"] == "ready", preview
    assert [check for check in preview["prechecks"] if check.startswith("Other visible administrators:")] == [
        "Other visible administrators: " + json.dumps(other_admins)
    ]
    assert all(value not in json.dumps(preview) for value in (SECRET, "198.51.100.39", "restricted-operator"))
    assert not lab.applied_blocks

    record = execute.apply(runtime, "lab", req, expected_plan_sha256=preview["plan_sha256"])
    assert record["result"] == "confirmed", record
    for commands in (preview["commands"], record["plan"]["commands"], record["plan"]["inverse"]):
        assert [shlex.split(line) for line in commands if line.lstrip().startswith("edit ")] == [["edit", WRITER]]
    assert {name: lab.admin(name) for name in before} == before

    request_other = change(key=other_admins[0], request_id="trust-other-account")
    preview_other = execute.preview(runtime, "lab", request_other)
    assert preview_other["reason_codes"] == [trust.SCOPE]
    with pytest.raises(Rejected) as refused:
        execute.apply(runtime, "lab", request_other, expected_plan_sha256=preview["plan_sha256"])
    assert refused.value.reason_codes == [trust.SCOPE]
    assert len(runtime.store.records()) == 1


@pytest.mark.parametrize("drift", ["added", "removed", "profile", "trusthost"])
def test_unmanaged_administrator_drift_invalidates_approved_plan(tmp_path, drift):
    from enrollment_helpers import certify

    lab, runtime = setup(tmp_path, multi_admin=True)
    req = change()
    approved = execute.preview(runtime, "lab", req)
    assert approved["result"] == "ready", approved
    assert len(lab.admins) > 3

    name = "branch-operator"
    if drift == "added":
        lab.admins.append("new-operator")
        lab.roles["new-operator"] = lab.roles[name]
        lab.slots["new-operator"] = dict(lab.slots[name])
    elif drift == "removed":
        lab.admins.remove(name)
    elif drift == "profile":
        assert lab.roles[name] != "super_admin"
        lab.roles[name] = "super_admin"
    else:
        lab.slots[name]["ip6-trusthost7"] = "2001:db8:2::/64"

    if drift != "trusthost":
        with pytest.raises(Rejected) as refused:
            execute.apply(runtime, "lab", req, expected_plan_sha256=approved["plan_sha256"])
        assert refused.value.reason_codes == ["enrollment_required"]
        assert not lab.applied_blocks and not runtime.store.records()
        # A current enrollment must still not authorize an earlier preview.
        certify(runtime, lab, "lab")

    with pytest.raises(Rejected) as refused:
        execute.apply(runtime, "lab", req, expected_plan_sha256=approved["plan_sha256"])
    assert refused.value.reason_codes == ["plan_changed"]
    assert not lab.applied_blocks and not runtime.store.records()


@pytest.mark.parametrize("hidden", [RESCUE, CHECKER, WRITER])
def test_required_administrator_disappears_after_preview(tmp_path, hidden):
    lab, runtime = setup(tmp_path, multi_admin=True)
    req = change()
    approved = execute.preview(runtime, "lab", req)
    assert approved["result"] == "ready", approved
    lab.admins.remove(hidden)

    preview = execute.preview(runtime, "lab", req)
    assert preview["result"] == "rejected"
    assert preview["reason_codes"] == [trust.SCOPE]
    assert any("not visible: " + hidden in reason for reason in preview["reasons"])
    with pytest.raises(Rejected) as refused:
        execute.apply(runtime, "lab", req, expected_plan_sha256=approved["plan_sha256"])
    assert refused.value.reason_codes == [trust.SCOPE]
    assert not lab.applied_blocks and not runtime.store.records()


@pytest.mark.parametrize("slots", [{}, {"trusthost1": "198.51.100.11 255.255.255.255"}])
def test_rescue_trusthosts_must_cover_the_observed_source(tmp_path, slots):
    lab, runtime = setup(tmp_path, multi_admin=True)
    lab.slots[RESCUE] = slots

    preview = execute.preview(runtime, "lab", change())
    assert preview["result"] == "rejected", preview
    assert preview["reason_codes"] == [trust.CUTS_MANAGEMENT]
    assert not preview["reason_details"]
    assert not lab.applied_blocks


def test_8_0_2_has_no_return_mechanism_for_trusthost(tmp_path):
    lab, runtime = setup(tmp_path)
    lab.firmware = ("8.0.2", "0251")
    result = execute.preview(runtime, "lab", change())
    assert "safeguard_no_rest_inverse" in result["reason_codes"], result
    assert not lab.applied_blocks


def test_mcp_uses_the_two_cidr_lists_and_the_approved_hash(tmp_path, monkeypatch):
    from netops_admin import mcp_server

    lab, runtime = setup(tmp_path)
    monkeypatch.setattr(mcp_server, "configured_runtime", lambda: runtime)
    args = dict(device="lab", table=trust.TABLE, op="update", key=WRITER, reason="change host coverage",
                user_request="limit the two address families", request_id="trust-mcp-01",
                changes={"trusted": ["192.0.2.12/31"], "ip6-trusted": ["2001:db8:1::/64"]})
    preview = mcp_server.admin_preview(**args)
    assert preview["result"] == "ready", preview
    refused = mcp_server.admin_apply(**args)
    assert "fortios_object_preview_required" in refused["reason_codes"], refused
    assert not lab.applied_blocks
    record = mcp_server.admin_apply(**args, expected_plan_sha256=preview["plan_sha256"])
    assert record["result"] == "confirmed", record


def test_separate_fingerprints_and_legacy_baseline(tmp_path):
    lab, runtime = setup(tmp_path)
    device = runtime.config.devices["lab"]
    observed = admin_accounts.observe(runtime, exec_fortios, lab, device, lab.snapshot())
    runtime.store.save_baseline("lab", observed.legacy)
    assert apply(runtime)["result"] == "confirmed"
    assert any(event.get("action") == "baseline_migrated" for event in audit_lines(tmp_path))
    after = admin_accounts.observe(runtime, exec_fortios, lab, device, lab.snapshot())
    assert after.accounts == observed.accounts and after.trust != observed.trust
    lab.secret = "another-canary"
    altered = admin_accounts.observe(runtime, exec_fortios, lab, device, lab.snapshot())
    assert altered.accounts != after.accounts and altered.trust == after.trust


def test_legacy_enrollment_requires_operator_probe_even_if_baseline_matches(tmp_path):
    lab, runtime = setup(tmp_path)
    device = runtime.config.devices["lab"]
    observed = admin_accounts.observe(runtime, exec_fortios, lab, device, lab.snapshot())
    runtime.store.save_baseline("lab", observed.legacy)
    runtime.store.save_enrollment("lab", {"protocol": enrollment.PROTOCOL, "binding": "0" * 64})
    result = execute.preview(runtime, "lab", change())
    assert "enrollment_required" in result["reason_codes"], result
    assert not runtime.store.baseline_document("lab").get("fp_version")
    assert not lab.applied_blocks


@pytest.mark.parametrize("binding_matches", [True, False])
def test_af16_legacy_enrollment_migrates_only_a_matching_certificate(tmp_path, binding_matches):
    import hashlib
    from dataclasses import asdict
    from netops_admin.profiles import profile_sources

    lab, runtime = setup(tmp_path, opt_in=(), management_sources=None, rescue_admin=None)
    lab.admins.remove(RESCUE)
    device = runtime.config.devices["lab"]
    observed = admin_accounts.observe(runtime, exec_fortios, lab, device, lab.snapshot())
    fields = asdict(device)
    for name in ("host_key", "management_sources", "rescue_admin", "reauth_readback_seconds",
                 "isolated_diagnostic_ports", "junos_managed_login_users", "fortiadc_maintenance", "managed_accounts",
                 "junos_reboot_return_seconds", "fortios_maintenance", "vdom", "eos_boot_wait_seconds",
                 "fabric_engine_isolated"):
        fields.pop(name)
    old_profiles = {profile.name: hashlib.sha256(profile.read_bytes()).hexdigest()
                    for _, _, _, profile in profile_sources()
                    if profile.name.endswith(".json")
                    and not profile.name.startswith(("fabric-engine-", "ruckus-zoneflex-"))
                    and profile.name != "fortios-admin-trusthost.json"}
    firmware = "7.6.8 build3744"
    document = dict(protocol=enrollment.PROTOCOL, device=fields, accounts=observed.legacy, firmware=firmware,
                    profiles=old_profiles, notify=None, export_status_file=None)
    old = hashlib.sha256(json.dumps(document, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
    runtime.store.save_baseline("lab", observed.legacy)
    runtime.store.save_enrollment("lab", {"protocol": enrollment.PROTOCOL,
                                         "binding": old if binding_matches else "0" * 64, "firmware": firmware})
    req = request(request_id="af16-legacy-enrollment")
    preview = execute.preview(runtime, "lab", req)
    if not binding_matches:
        assert preview["result"] == "rejected" and preview["reason_codes"] == ["enrollment_required"], preview
        with ExitStack() as stack:
            *_, plan, audit_before, policy, coverage = execute._prepared(
                runtime, device, exec_fortios, req, execute.ANY_STATE, False, stack, missing=[])
        with pytest.raises(Rejected) as caught:
            execute.apply(runtime, "lab", req, expected_plan_sha256=plan["plan_sha256"])
        assert caught.value.reason_codes == ["enrollment_required"]
        assert not runtime.store.records()
        assert "fp_version" not in runtime.store.enrollment("lab") and not lab.applied_blocks
        return
    assert preview["result"] == "ready", preview
    assert "fp_version" not in runtime.store.enrollment("lab")
    result = execute.apply(runtime, "lab", req, expected_plan_sha256=preview["plan_sha256"])
    assert result["result"] == "confirmed"
    assert runtime.store.baseline_document("lab")["fp_version"] == 2
    assert runtime.store.enrollment("lab")["fp_version"] == 2
    assert any(event.get("action") == "enrollment_migrated" for event in audit_lines(tmp_path))


@pytest.mark.parametrize("foreign", ["trust", "accounts"])
def test_foreign_trust_or_account_mutation_blocks_next_apply(tmp_path, foreign):
    lab, runtime = setup(tmp_path)
    assert apply(runtime)["result"] == "confirmed"
    next_request = request(request_id="trust-foreign")
    preview = execute.preview(runtime, "lab", next_request)
    assert preview["result"] == "ready"
    if foreign == "trust":
        lab.slots[CHECKER]["trusthost1"] = "192.0.2.12 255.255.255.254"
    else:
        lab.secret = "changed-foreign-password"
    with pytest.raises(Rejected, match="changed since"):
        execute.apply(runtime, "lab", next_request, expected_plan_sha256=preview["plan_sha256"])
    assert runtime.store.blocked("lab") is not None


def test_restore_after_fresh_login_failure(tmp_path):
    lab, runtime = setup(tmp_path)
    lab.fail_after_write = True
    record = apply(runtime)
    assert record["result"] == "reverted", (record["steps"], lab.slots[WRITER])
    assert lab.slots[WRITER] == lab.initial and lab.automatic_admin_changes == 1
    assert runtime.store.baseline_document("lab")["trust"] == record["plan"]["trust_before"]


class Interrupted(BaseException):
    pass


@pytest.mark.parametrize(("phase", "outcome"), [
    ("checked", "reverted"), ("disarmed", "confirmed"), ("finished", "confirmed"),
    ("baseline-written", "confirmed"),
])
def test_interrupted_trusthost_apply_recovers_and_allows_next_operation(tmp_path, monkeypatch, phase, outcome):
    lab, runtime = setup(tmp_path)
    with monkeypatch.context() as patch:
        if phase == "checked":
            step = execute._step

            def interrupt(rt, record, name, detail=None):
                step(rt, record, name, detail)
                if name == "trust_fresh_logins":
                    raise Interrupted

            patch.setattr(execute, "_step", interrupt)
        elif phase == "disarmed":
            finish = execute._finish

            def interrupt(runtime, record, result, *args, **kwargs):
                if result == "confirmed":
                    raise Interrupted
                return finish(runtime, record, result, *args, **kwargs)

            patch.setattr(execute, "_finish", interrupt)
        else:
            def interrupt(rt, record):
                if phase == "baseline-written":
                    plan = record["plan"]
                    rt.store.save_baseline("lab", plan["accounts_fp"], plan["trust_after"])
                raise Interrupted

            patch.setattr(admin_accounts, "finalize", interrupt)
        with pytest.raises(Interrupted):
            apply(runtime)
    records = execute.recover(runtime, "lab")
    if phase in ("finished", "baseline-written"):
        assert not records
    else:
        assert records[0]["result"] == outcome, records
    assert apply(runtime, request(request_id="followup-" + phase))["result"] == "confirmed"
    trust_record = next(record for record in runtime.store.records() if record["request_id"] == "trust-demo-01")
    assert trust_record["result"] == outcome
    assert runtime.store.baseline_document("lab")["trust"] == trust_record["plan"][
        "trust_after" if outcome == "confirmed" else "trust_before"]


def test_recover_without_confirmation_evidence_blocks_the_device(tmp_path, monkeypatch):
    lab, runtime = setup(tmp_path)
    step = execute._step

    def interrupt(rt, record, name, detail=None):
        if name == "trust_fresh_logins":
            raise Interrupted
        step(rt, record, name, detail)

    with monkeypatch.context() as patch:
        patch.setattr(execute, "_step", interrupt)
        with pytest.raises(Interrupted):
            apply(runtime)
    lab.stitches.clear()
    lab.triggers.clear()
    lab.actions.clear()
    result, = execute.recover(runtime, "lab")
    assert result["result"] == "unknown" and runtime.store.blocked("lab")
    assert "both management paths through the rescue administrator" in result["reason"]
    assert "admin unblock" in result["reason"]
    assert runtime.store.baseline_document("lab")["trust"] == result["plan"]["trust_before"]


def test_configuration_and_key_loss_reject(tmp_path):
    _, runtime = setup(tmp_path)
    cfg = {"platform": "fortios", "address": "192.0.2.250", "credential": "rw", "check_credential": "ro",
           "management_sources": {"ipv4": ["192.0.2.12/31"], "ipv6": []}, "rescue_admin": RESCUE_ENTRY}
    assert family_rule("fortios", "_trusthost_fields")(cfg, (WRITER, CHECKER), None, [trust.TABLE], require=_require) == (
        {"ipv4": ("192.0.2.12/31",), "ipv6": ()}, RESCUE_ENTRY)
    with pytest.raises(Rejected):
        family_rule("fortios", "_trusthost_fields")(
            cfg | {"rescue_admin": RESCUE_ENTRY | {"name": WRITER}}, (WRITER, CHECKER), None, [trust.TABLE], require=_require)
    runtime.store.save_baseline("lab", "a" * 64, "b" * 64)
    (runtime.store.root / "secret-tag.key").unlink()
    with pytest.raises(StateUnreadable):
        runtime.store.secret_tag_key()


IPV6_ONLY = {"ip6-trusthost1": "2001:db8:1::/64"}


@pytest.mark.parametrize(("initial", "changes"), [
    # Only IPv4 and fewer slots while IPv6 stays unrestricted (captured FG-60F state)
    (None, {"trusted": ["192.0.2.12/31", "192.0.2.10/32"]}),
    (None, {"trusted": ["192.0.2.12/31"]}),
    # only IPv6, more slots, while IPv4 stays unrestricted
    (IPV6_ONLY, {"ip6-trusted": ["2001:db8:1::/64", "2001:db8:2::/64"]}),
    # only IPv4 restricted, IPv6 kept: the finding of the account disappears
    (IPV6_ONLY, {"trusted": ["192.0.2.12/31"]}),
])
def test_one_family_or_slot_count_passes_the_audit_gate_and_undo(tmp_path, initial, changes):
    lab, runtime = setup(tmp_path, initial)
    req = change(changes=changes)
    preview = execute.preview(runtime, "lab", req)
    assert preview["result"] == "ready", preview
    record = execute.apply(runtime, "lab", req, expected_plan_sha256=preview["plan_sha256"])
    assert record["result"] == "confirmed", record["steps"]
    assert lab.slots[WRITER] != lab.initial
    undo = execute.preview_undo(runtime, record["change_id"], "restore the slots", issue=True)
    assert undo["result"] == "ready", undo
    assert execute.undo(runtime, record["change_id"], "restore the slots", undo["plan_sha256"])["result"] == "confirmed"
    assert lab.slots[WRITER] == lab.initial


@pytest.mark.parametrize(("initial", "changes"), [
    (None, {"trusted": []}),
    (None, {"trusted": [], "ip6-trusted": ["2001:db8:1::/64"]}),
    (IPV6_ONLY, {"ip6-trusted": []}),
])
def test_a_family_that_becomes_unrestricted_is_refused(tmp_path, initial, changes):
    lab, runtime = setup(tmp_path, initial)
    result = execute.preview(runtime, "lab", change(changes=changes))
    assert result["result"] == "rejected", result
    assert result["reason_codes"] == [trust.UNRESTRICTED]
    assert trust.UNRESTRICTED_FAMILY in result["reasons"]
    assert not result["reason_details"]
    assert lab.applied_blocks == []


def test_reset_of_a_family_after_apply_is_refused_and_undo_restores_defaults(tmp_path):
    # An empty list is a weakening, only the exact undo returns to the default slots
    lab, runtime = setup(tmp_path)
    record = apply(runtime)
    assert record["result"] == "confirmed"
    reset = execute.preview(runtime, "lab", change(changes={"ip6-trusted": []}, request_id="trust-reset"))
    assert reset["result"] == "rejected" and trust.UNRESTRICTED_FAMILY in reset["reasons"], reset
    undo = execute.preview_undo(runtime, record["change_id"], "back to defaults", issue=True)
    assert undo["result"] == "ready", undo
    assert execute.undo(runtime, record["change_id"], "back to defaults", undo["plan_sha256"])["result"] == "confirmed"
    assert lab.slots[WRITER] == lab.initial and not any(name.startswith("ip6") for name in lab.slots[WRITER])


def test_single_family_change_recovers_as_confirmed(tmp_path, monkeypatch):
    lab, runtime = setup(tmp_path)
    finish = execute._finish

    def interrupt(rt, record, result, *args, **kwargs):
        if result == "confirmed":
            raise Interrupted
        return finish(rt, record, result, *args, **kwargs)

    with monkeypatch.context() as patch:
        patch.setattr(execute, "_finish", interrupt)
        with pytest.raises(Interrupted):
            apply(runtime, change(changes={"trusted": ["192.0.2.12/31", "192.0.2.10/32"]}))
    recovered, = execute.recover(runtime, "lab")
    assert recovered["result"] == "confirmed", recovered["steps"]
    assert not runtime.store.blocked("lab")


def test_audit_evidence_matches_the_auditor_and_tolerance_is_narrow():
    lab = TrustLab()
    evidence = {}
    audit_gate.findings("fortios", lab.snapshot(), "lab", None, audit_gate.BASELINE, None, evidence)
    before = trust.audit_evidence(WRITER, lab.slots[WRITER])
    assert [item for item in evidence.values() if item.get("admin") == WRITER] == [before]
    assert before["unrestricted"] == "ipv6" and before["trusthost_count"] == 4
    plan = {"platform": "fortios", "table": trust.TABLE, "key": WRITER, "predicted": {"before": lab.slots[WRITER]}}
    tolerated = admin_accounts.audit_tolerance(plan)
    rule = audit_gate.TRUSTHOST_RULE

    def value(item):
        return rule, "medium", audit_gate.signature(item)

    fewer = dict(before, trusthost_count=2)
    assert tolerated(value(before), value(fewer), fewer)
    widened = dict(before, trusthost_count=0, unrestricted="ipv4 ipv6")
    assert not tolerated(value(before), value(widened), widened)
    other = dict(fewer, admin=CHECKER)
    assert not tolerated(value(before), value(other), other)
    assert not tolerated((rule, "medium", "0" * 64), value(fewer), fewer)
    assert not tolerated(value(before), ("fortios.mgmt.other", "medium", value(fewer)[2]), fewer)
    assert admin_accounts.audit_tolerance({"platform": "fortios", "table": "firewall address"}) is None


def test_acceptance_switch_forces_only_the_new_check_login_after_the_write(tmp_path):
    # The live inversion scenario needs a forced failure of the new login
    lab, runtime = setup(tmp_path)
    runtime.simulate_trust_check_login_failure = True
    record = apply(runtime)
    failed = [step for step in record["steps"] if step["step"] == "trust_login_failed"]
    assert record["result"] == "reverted", record["steps"]
    assert failed and "ForcedLoginFailure" in failed[0].get("detail", ""), failed
    # the write account logged in after the write; the check account was not contacted then, and both new logins
    # after the timed return passed
    assert lab.fresh == [False, False, True]
    assert lab.slots[WRITER] == lab.initial and lab.automatic_admin_changes == 1
    assert "trust_fresh_logins" not in {step["step"] for step in record["steps"]}


def test_acceptance_switch_is_off_by_default_and_unreachable_from_cli_and_mcp(tmp_path):
    from importlib import resources

    from netops_admin import cli

    with pytest.raises(ValueError):
        execute.Runtime(None, None, simulate_trust_check_login_failure="yes")
    _, runtime = setup(tmp_path)
    assert runtime.simulate_trust_check_login_failure is False
    assert cli.build_runtime(runtime.config).simulate_trust_check_login_failure is False
    for entry in resources.files("netops_admin").iterdir():
        if entry.name.endswith(".py") and entry.name not in ("execute.py", "execute_change.py"):
            assert "simulate_trust_check_login_failure" not in entry.read_text(encoding="utf-8"), entry.name


# The real DeviceAccess methods over a fake SSH transport (only session and vault are faked)
STATUS = "Version: FortiGate-60F v7.6.8,build3744,260420 (GA.F)\nSystem time: 2026-11-25 12:00:00\n"


class Transport:
    def __init__(self, monkeypatch, answers=None, fail=()):
        from netops_admin import access

        self.access = access
        self.answers = answers or {}
        self.fail = set(fail)
        self.opened, self.closed, self.commands = [], [], []
        self.tick = 0.0
        monkeypatch.setattr(access.session, "fortinet_session", self.session)
        monkeypatch.setattr("time.monotonic", self.monotonic)

    def monotonic(self):
        self.tick += 1.0
        return self.tick

    @contextmanager
    def session(self, device, credential, *, address=None, connect_timeout_seconds=None):
        assert connect_timeout_seconds == self.access.LOGIN_TIMEOUT_SECONDS
        self.opened.append((credential.login, address))
        if credential.login in self.fail:
            raise self.access.session.SessionError("login refused")
        login = credential.login

        def run(command, **_options):
            self.commands.append((login, command))
            rc, text = self.answers.get((login, command), (0, STATUS))
            return types.SimpleNamespace(rc=rc, stdout=text.encode(), continuation=False, context=None)

        try:
            yield types.SimpleNamespace(run=run, context=None, _closed=False, close=lambda: None)
        finally:
            self.closed.append(login)


def device_access(rescue_login=RESCUE, check_address="198.51.100.1"):
    from netops_admin import access

    handle = access.DeviceAccess.__new__(access.DeviceAccess)
    handle.device = types.SimpleNamespace(name="fixture", address="192.0.2.1", check_address=check_address, port=22,
                                          host_key_fingerprint="SHA256:x", legacy_ssh=None, platform="fortios",
                                          vault="/nonexistent/vault.json")
    handle.credential = types.SimpleNamespace(login=WRITER)
    handle.check_credential = types.SimpleNamespace(login=CHECKER)
    handle._host_key_lines = {}
    store = types.SimpleNamespace(credential=lambda name: types.SimpleNamespace(login=rescue_login, name=name))
    return handle, store


def test_login_times_are_the_interval_of_each_held_login(monkeypatch):
    transport = Transport(monkeypatch, fail={CHECKER})
    handle, _ = device_access()
    with handle.operation():
        handle.query("get system status")
        handle.query("get system status")
        with pytest.raises(Exception):
            handle.check_query("get system status")
        times = handle.fortios_login_times()
        times[WRITER] = (0.0, 0.0)
        assert handle.fortios_login_times() == {WRITER: (1.0, 2.0)}
    # one login per account and operation; a failed login has no interval, so its session is never matched
    assert transport.opened == [(WRITER, "192.0.2.1"), (CHECKER, "198.51.100.1")]
    with handle.operation():
        assert handle.fortios_login_times() == {}


def test_rescue_session_checks_the_login_and_the_status(monkeypatch):
    from netops_admin import access

    transport = Transport(monkeypatch)
    handle, store = device_access()
    loads = []
    monkeypatch.setattr(access.vault, "load", lambda path, names: loads.append((path, names)) or store)
    with handle.operation():
        with handle.fortios_rescue(RESCUE_ENTRY) as opened:
            assert opened == (1.0, 2.0)
            assert transport.closed == []
        assert handle.fortios_login_times() == {}
    assert loads == [("/nonexistent/vault.json", ["rescue"])]
    assert transport.opened == [(RESCUE, RESCUE_ENTRY["address"])] and transport.closed == [RESCUE]
    assert transport.commands == [(RESCUE, "get system status")]


@pytest.mark.parametrize(("login", "answer"), [
    ("another-admin", (0, STATUS)),
    (RESCUE, (1, "Command fail. Return code -1\n")),
    (RESCUE, (0, STATUS.replace("FortiGate-60F", "FortiADC-VM"))),
    (RESCUE, (0, "no version line\n")),
])
def test_rescue_session_refuses_an_unproved_account(monkeypatch, login, answer):
    from netops_admin import access

    transport = Transport(monkeypatch, {(RESCUE, "get system status"): answer})
    handle, store = device_access(rescue_login=login)
    monkeypatch.setattr(access.vault, "load", lambda path, names: store)
    with pytest.raises(access.AccessError):
        with handle.fortios_rescue(RESCUE_ENTRY):
            raise AssertionError("an unproved rescue session must not be used")
    if login != RESCUE:
        assert transport.opened == []
    else:
        assert transport.closed == [RESCUE]


@pytest.mark.parametrize("check_address", ["198.51.100.1", None])
def test_fresh_query_opens_a_new_session_of_the_named_account(monkeypatch, check_address):
    from netops_admin import access

    command = 'show system admin "%s"' % WRITER
    admin = TrustLab().admin(WRITER)
    transport = Transport(monkeypatch, {(WRITER, command): (0, admin), (CHECKER, command): (0, admin)})
    handle, _ = device_access(check_address=check_address)
    with handle.operation():
        handle.query("get system status")
        for check in (False, True):
            answer = handle.fresh_fortios_query(command, check=check)
            assert answer == fortios_redact.public_text(access.prompt.cleaned(admin, "fortios"),
                                                      configuration=plugin_host.host().configuration)
            assert "af6-synthetic-password-canary" not in answer
        # the new logins are not the held ones and leave the login times of the held sessions alone
        assert handle.fortios_login_times() == {WRITER: (1.0, 2.0)}
    assert transport.opened == [(WRITER, "192.0.2.1"), (WRITER, "192.0.2.1"), (CHECKER, check_address or "192.0.2.1")]
    assert transport.closed[:2] == [WRITER, CHECKER]


def test_fresh_query_refuses_a_failed_read(monkeypatch):
    from netops_admin import access

    command = 'show system admin "%s"' % WRITER
    transport = Transport(monkeypatch, {(CHECKER, command): (1, "Command fail. Return code -1\n")})
    handle, _ = device_access()
    with pytest.raises(access.AccessError):
        handle.fresh_fortios_query(command, check=True)
    assert transport.closed == [CHECKER]


@pytest.mark.parametrize(("flag", "code"), [
    ("duplicate", trust.SOURCE),
    ("bad_time", trust.SOURCE),
    ("rescue_same_path", trust.SCOPE),
    ("rescue_same_source", trust.SCOPE),
    ("fortios_login_times", trust.SOURCE),
])
def test_check_before_the_write_keeps_the_refusal_code(tmp_path, monkeypatch, flag, code):
    # The repeated path check right before the write names its own code, not plan_changed
    lab, runtime = setup(tmp_path)
    req = change()
    preview = execute.preview(runtime, "lab", req)
    assert preview["result"] == "ready", preview
    original, enter, listed = lab.query, execute._execute, []

    def query(command):
        if command == "get system admin list":
            listed.append(command)
        return original(command)

    def execute_with_changed_sessions(*args, **kwargs):
        # the admission (_prepared) saw the sessions as previewed; they change before the check in _execute
        listed.append("_execute")
        monkeypatch.setattr(lab, flag, fail_login_times if flag == "fortios_login_times" else True)
        return enter(*args, **kwargs)

    lab.query = query
    monkeypatch.setattr(execute, "_execute", execute_with_changed_sessions)
    record = execute.apply(runtime, "lab", req, expected_plan_sha256=preview["plan_sha256"])
    assert "_execute" in listed[1:-1], listed
    assert record["result"] == "rejected" and record["reason_codes"] == [code], record
    assert record["reason"] != execute.PLAN_CHANGED
    assert [detail["account"] for detail in record["reason_details"]] == [WRITER, CHECKER, RESCUE]
    if code == trust.SCOPE:
        assert record["reason"] == "the rescue administrator did not use a distinct management path"
        assert record["reason_details"][-1]["result"] == "unproved"
    elif flag == "fortios_login_times":
        assert_failed_login_times(record["reason_details"])
        assert SECRET not in json.dumps(record)
    else:
        assert record["reason_details"][0]["result"] == "unproved"
    assert runtime.store.operation(record["change_id"])["reason_details"] == record["reason_details"]
    assert any(line.get("reason") == record["reason"] for line in audit_lines(tmp_path))
    assert lab.applied_blocks == [] and lab.slots[WRITER] == lab.initial


def test_mcp_unblock_of_an_unknown_trusthost_operation_is_operator_only(tmp_path, monkeypatch):
    # A clear unblock_operator_only before any device read instead of unblock_state_unverified
    lab, runtime = setup(tmp_path)
    step = execute._step

    def interrupt(rt, record, name, detail=None):
        if name == "trust_fresh_logins":
            raise Interrupted
        step(rt, record, name, detail)

    with monkeypatch.context() as patch:
        patch.setattr(execute, "_step", interrupt)
        with pytest.raises(Interrupted):
            apply(runtime)
    lab.stitches.clear()
    lab.triggers.clear()
    lab.actions.clear()
    result, = execute.recover(runtime, "lab")
    assert result["result"] == "unknown" and runtime.store.blocked("lab")

    def untouchable(_device):
        raise AssertionError("the device must not be read for this refusal")

    runtime.access_factory = untouchable
    for call in (lambda: execute.preview_unblock(runtime, "lab", issue=True),
                 lambda: execute.unblock_observed(runtime, "lab", "slots checked", "0" * 64)):
        with pytest.raises(Rejected) as refused:
            call()
        assert refused.value.reason_codes == ["unblock_operator_only"], refused.value.reasons
        assert "admin recover" not in refused.value.reasons[0]
        assert "admin unblock" in refused.value.reasons[0]
    assert runtime.store.blocked("lab")


@pytest.mark.parametrize("changes", [
    {"trusted": ["0.0.0.0/1", "128.0.0.0/1"]},
    {"ip6-trusted": ["::/1", "8000::/1"]},
])
def test_af16_full_address_family_union_is_refused(tmp_path, changes):
    initial = {"trusthost1": "192.0.2.12 255.255.255.254", "ip6-trusthost1": "2001:db8:1::/64"}
    lab, runtime = setup(tmp_path, initial)
    result = execute.preview(runtime, "lab", change(changes=changes))
    assert result["result"] == "rejected" and trust.SCOPE in result["reason_codes"], result
    assert not lab.applied_blocks


def test_af16_reset_has_a_machine_readable_refusal(tmp_path):
    lab, runtime = setup(tmp_path)
    assert apply(runtime)["result"] == "confirmed"
    before = list(lab.applied_blocks)
    result = execute.preview(runtime, "lab", change(request_id="af16-reset", changes={"ip6-trusted": []}))
    assert result["result"] == "rejected" and "fortios_trusthost_unrestricted" in result["reason_codes"], result
    assert lab.applied_blocks == before


def test_af16_readable_rescue_account_alone_cannot_prove_the_managed_backup_path(tmp_path):
    lab, runtime = setup(tmp_path)
    lab.backup_sources[WRITER] = "198.51.100.99"
    result = execute.preview(runtime, "lab", change())
    assert result["result"] == "rejected" and trust.CUTS_MANAGEMENT in result["reason_codes"], result
    assert not lab.applied_blocks


@pytest.mark.parametrize("fault", ["account", "source"])
def test_trusthost_requires_a_fresh_managed_rescue_path_after_the_write(tmp_path, monkeypatch, fault):
    lab, runtime = setup(tmp_path)
    lab.slots[CHECKER] = {"trusthost1": "192.0.2.12 255.255.255.254"}
    path = lab.fortios_managed_path

    @contextmanager
    def open_path(address, *, check=False):
        source = lab.backup_sources[CHECKER]
        if check and lab.slots[WRITER] != lab.initial:
            if fault == "account":
                raise RuntimeError("simulated check account login failure on the alternate path")
            lab.backup_sources[CHECKER] = "198.51.100.99"
        try:
            with path(address, check=check) as interval:
                yield interval
        finally:
            lab.backup_sources[CHECKER] = source

    monkeypatch.setattr(lab, "fortios_managed_path", open_path)
    record = apply(runtime)
    assert record["result"] == "reverted", record
    assert "trust_login_failed" in {step["step"] for step in record["steps"]}
    assert lab.slots[WRITER] == lab.initial and lab.automatic_admin_changes == 1


def test_trusthost_approval_binds_ssh_pin_even_after_new_enrollment(tmp_path):
    from enrollment_helpers import certify

    lab, runtime = setup(tmp_path)
    req = change()
    preview = execute.preview(runtime, "lab", req)
    assert preview["result"] == "ready", preview
    device = replace(runtime.config.devices["lab"], host_key_fingerprint="SHA256:" + "B" * 43)
    runtime.config.devices["lab"] = device
    certify(runtime, lab, "lab")

    with pytest.raises(Rejected) as caught:
        execute.apply(runtime, "lab", req, expected_plan_sha256=preview["plan_sha256"])
    assert caught.value.reason_codes == ["plan_changed"]
    assert not lab.applied_blocks and not runtime.store.records()
    record = apply(runtime, req)
    assert record["result"] == "confirmed" and record["plan"]["host_key_fingerprint"] == device.host_key_fingerprint


def test_apply_requires_a_new_preview_for_a_saved_plan_without_the_ssh_pin(tmp_path):
    lab, runtime = setup(tmp_path)
    req = change()
    with ExitStack() as stack:
        *_, plan, audit_before, policy, coverage = execute._prepared(
            runtime, runtime.config.devices["lab"], exec_fortios, req, execute.ANY_STATE, False, stack, missing=[])
    del plan["host_key_fingerprint"]
    plan["plan_sha256"] = engine.plan_digest(plan)
    path = tmp_path / "legacy-plan.json"
    path.write_text(json.dumps(plan))
    legacy = engine._read_plan(json.loads(path.read_text()))

    with pytest.raises(Rejected, match="run a new preview") as caught:
        execute.apply(runtime, "lab", req, expected_plan_sha256=legacy["plan_sha256"])
    assert caught.value.reason_codes == ["plan_changed"]
    assert not lab.applied_blocks and not runtime.store.records()
    assert apply(runtime, req)["result"] == "confirmed"


def test_af16_foreign_slots_during_safeguard_install_are_preserved(tmp_path, monkeypatch):
    lab, runtime = setup(tmp_path)
    simulate_write = lab.apply
    external_slots = {"trusthost1": "192.0.2.0 255.255.255.0", "ip6-trusthost1": "2001:db8:1::/64"}

    def foreign_write(lines, spec):
        result = simulate_write(lines, spec)
        if lines[0] == "config system automation-action":
            lab.slots[WRITER] = dict(external_slots)
        return result

    monkeypatch.setattr(lab, "apply", foreign_write)
    record = apply(runtime)
    assert record["result"] in ("rejected", "unknown"), record
    assert lab.slots[WRITER] == external_slots
    assert not lab.stitches
    assert not any(block[0] == "config system admin" for block in lab.applied_blocks)


def test_trusthost_write_can_overwrite_a_same_slot_change_after_the_final_read(tmp_path, monkeypatch):
    lab, runtime = setup(tmp_path)
    write = lab.apply
    concurrent_writes = []

    def write_with_conflict(lines, spec):
        if lines[0] == "config system admin":
            lab.slots[WRITER]["trusthost1"] = "192.0.2.0 255.255.255.0"
            concurrent_writes.append(lab.slots[WRITER]["trusthost1"])
        return write(lines, spec)

    monkeypatch.setattr(lab, "apply", write_with_conflict)
    assert apply(runtime)["result"] == "confirmed"
    assert concurrent_writes == ["192.0.2.0 255.255.255.0"]
    assert lab.slots[WRITER]["trusthost1"] == "192.0.2.12 255.255.255.254"


@pytest.mark.parametrize("linked", [True, False])
def test_af16_finish_reconciliation_survives_an_older_future_timestamp(tmp_path, monkeypatch, linked):
    lab, runtime = setup(tmp_path)
    older = apply(runtime, change(request_id="af16-older", changes={"trusted": ["192.0.2.0/24"]}))
    assert older["result"] == "confirmed"
    older["finished_at_epoch"] += 3600
    runtime.store.save(older)
    save = runtime.store.save_baseline

    def crash_once(device, fingerprint, trust=None, **kwargs):
        if trust != before and trust is not None:
            raise Interrupted
        return save(device, fingerprint, trust, **kwargs)

    before = runtime.store.baseline_document("lab")["trust"]
    with monkeypatch.context() as patch:
        patch.setattr(runtime.store, "save_baseline", crash_once)
        with pytest.raises(Interrupted):
            apply(runtime)
    baseline = runtime.store.baseline_document("lab")
    change_id = baseline["pending_trust_change"]
    if not linked:
        save("lab", baseline["accounts"], baseline["trust"])
    assert apply(runtime, request(request_id="af16-followup"))["result"] == "confirmed"
    recovered = runtime.store.operation(change_id)
    assert recovered["result"] == "confirmed"
    assert "trust_baseline_finalized" in {step["step"] for step in recovered["steps"]}
    assert runtime.store.baseline_document("lab")["trust"] == recovered["plan"]["trust_after"]
    events = [event for event in audit_lines(tmp_path)
              if event.get("action") == "trust_baseline_finalized" and event.get("change_id") == change_id]
    assert len(events) == 1


def test_interruption_after_baseline_write_cannot_authorize_later_foreign_slots(tmp_path, monkeypatch):
    lab, runtime = setup(tmp_path)
    save = runtime.store.save_baseline
    original = admin_accounts.observe(runtime, exec_fortios, lab, runtime.config.devices["lab"], lab.snapshot())
    req = change()
    preview = execute.preview(runtime, "lab", req)
    assert preview["result"] == "ready", preview

    def crash_after_write(device, fingerprint, trust=None, **kwargs):
        save(device, fingerprint, trust, **kwargs)
        if trust != original.trust:
            raise Interrupted

    with monkeypatch.context() as patch:
        patch.setattr(runtime.store, "save_baseline", crash_after_write)
        with pytest.raises(Interrupted):
            execute.apply(runtime, "lab", req, expected_plan_sha256=preview["plan_sha256"])

    runtime = execute.Runtime(runtime.config, runtime.access_factory, sleep=lab.advance,
                              simulate_unmeasured_profiles=True)
    record = runtime.store.records()[0]
    assert record["result"] == "confirmed"
    assert runtime.store.baseline_document("lab")["trust"] == record["plan"]["trust_after"]
    assert "trust_baseline_finalized" not in {step["step"] for step in record["steps"]}
    after = dict(lab.slots[WRITER])
    assert execute.undo(runtime, record["change_id"], "restore earlier trusted hosts")["result"] == "confirmed"
    assert lab.slots[WRITER] == lab.initial

    followup = request(request_id="after-foreign-slot-change")
    preview = execute.preview(runtime, "lab", followup)
    assert preview["result"] == "ready", preview
    lab.slots[WRITER] = after
    with pytest.raises(Rejected, match="trusthost slots changed since"):
        execute.apply(runtime, "lab", followup, expected_plan_sha256=preview["plan_sha256"])
    assert runtime.store.blocked("lab") is not None
    assert lab.slots[WRITER] == after


def test_af16_key_loader_preserves_the_shared_binary_format(tmp_path):
    import os
    import stat

    lab, runtime = setup(tmp_path)
    path = runtime.store.root / "secret-tag.key"
    key = runtime.store.secret_tag_key()
    assert len(key) == 32 and path.read_bytes() == key
    info = path.stat()
    assert stat.S_IMODE(info.st_mode) == 0o600 and info.st_uid == os.getuid()
    assert apply(runtime)["result"] == "confirmed"
    assert runtime.store.secret_tag_key() == key
