"""Approved Junos authentication and maintenance through MCP and Admin."""

from dataclasses import replace
import json
from pathlib import Path
import time
from types import SimpleNamespace

import pytest

from enrollment_helpers import certify
from test_junos import NAME, make_runtime
from test_junos_admin_profiles import Switch
from test_mcp_server import call
from test_access import Shell, device_access

from netops_admin import cli, execute, mcp_server, plugin_host
from netops_admin.access import AccessError

exec_junos = plugin_host.family_layer("junos", "adapter.exec_junos")
junos = plugin_host.family_layer("junos", "plan.junos")
junos_aaa = plugin_host.family_layer("junos", "plan.junos_aaa")
maintenance = plugin_host.family_layer("junos", "adapter.junos_maintenance")

CAPTURES = Path(__file__).parent / "fixtures" / "junos_aaa_maintenance"
EXAMPLE = "192.0.2.41"
TACACS_EXAMPLE = "192.0.2.42"


def fixture(name):
    return (CAPTURES / name).read_text()


class Device(Switch):
    def __init__(self):
        super().__init__()
        self.lines = [line for line in self.lines if "set system radius-server " not in line
                      and "set system tacplus-server " not in line]
        self.check_credential = SimpleNamespace(login="netops-ro")
        self.boot = json.loads(fixture("uptime.json"))["system-uptime-information"][0]
        self.boot_epoch = int(self.boot["system-booted-time"][0]["date-time"][0]["attributes"]["junos:seconds"])
        self.epoch = self.boot_epoch + 100
        self.restart = True
        self.prompt = True
        self.sent = 0
        self.return_version = self.firmware
        self.checked_login = True
        self.next_secret = 0
        self.authorization_change = None
        self.secret_terminal = None
        self.transport_error = None

    def secret_value(self, name):
        assert name == "JUNOS_AAA_EXAMPLE"
        return "example-lab-token"

    def apply(self, steps, spec):
        if not isinstance(steps[0], str) and steps[0][0] == "ask":
            assert steps[0][1] == maintenance.COMMAND
            assert steps[0][2].search(b"\r\nReboot the system ?  [yes,no] (no) ")
            assert steps[1] == "yes"
            self.line_sent(1)
            if not self.prompt:
                raise AccessError("reboot prompt unavailable")
            self.line_sent(2)
            self.sent += 1
            if self.restart:
                self.boot_epoch = int(self.epoch) + 1
            raise AccessError("reboot disconnected the management session", 1)
        self.sealed_for_write = None
        for line in steps:
            if line.endswith(junos_aaa.TOKEN):
                resolved = spec.resolve(line, self)
                value = resolved.rsplit('"', 2)[1]
                if junos_aaa.SECRET.fullmatch(value):
                    self.sealed_for_write = value
                else:
                    self.next_secret += 1
                    self.sealed_for_write = f"$9$fixture{self.next_secret}"
                assert spec.answer_secrets(resolved) == (value,)
                if self.secret_terminal is not None:
                    self._transport_secret(line, spec)
        return super().apply(steps, spec)

    def _transport_secret(self, line, spec):
        typed = spec.resolve(line, self)
        prompt = b"netops-admin@" + self.hostname.encode() + b"# "
        compare = b'show | compare\r\n[edit system radius-server]\r\n+ secret "$9$fiction";\r\n'
        if self.secret_terminal == "refused":
            compare += ('error: refused ' + typed + ' "$9$fiction"\r\n').encode()
        shell = Shell([prompt, typed.encode() + b"\r\n" + prompt, compare + prompt])
        handle = device_access(shell)
        try:
            handle.apply([line, junos.COMPARE], spec)
        except AccessError as exc:
            self.transport_error = str(exc)
            raise
        finally:
            self.transport_answers = handle.last_answers

    def _line(self, line, session):
        if line.startswith("set system authentication-order [ ") and line.endswith(" ]"):
            for method in line.split()[4:-1]:
                super()._line("set system authentication-order " + method, session)
            return ""
        if line.endswith(junos_aaa.TOKEN):
            line = line.removesuffix(junos_aaa.TOKEN) + '"' + self.sealed_for_write + '"'
        return super()._line(line, session)

    def query(self, command):
        if self.fault and (answer := self.fault(command)) is not None:
            return answer
        if command == exec_junos.QUERY_USERS:
            return fixture("system-users.txt")
        if command == exec_junos.QUERY_AUTHORIZATION:
            base = super().query(command)
            return base if "maintenance" in self.permissions_missing else base + "    maintenance -- Reboot\n"
        if command == maintenance.ROUTING_ENGINES:
            return fixture("routing-engine.json")
        if command == maintenance.SCHEDULE:
            return fixture("reboot-schedule.txt")
        if command == maintenance.UPTIME:
            uptime = json.loads(fixture("uptime.json"))
            for key, epoch in (("current-time", self.epoch), ("system-booted-time", self.boot_epoch)):
                uptime["system-uptime-information"][0][key][0]["date-time"][0]["attributes"][
                    "junos:seconds"] = str(int(epoch))
            return json.dumps(uptime)
        if command == maintenance.junos_platform_profiles.VERSION:
            version = fixture("version.txt")
            version = version.replace(version.splitlines()[0], "Hostname: " + self.hostname, 1)
            return version.replace(self.firmware, self.return_version if self.sent else self.firmware)
        return super().query(command)

    def check_query(self, command):
        if command == exec_junos.QUERY_AUTHORIZATION:
            if not self.checked_login:
                return "access denied\n"
            klass, permissions = "read-only", "    view -- View operational status\n"
            if self.authorization_change and any("set system radius-server " in row for row in self.lines):
                if self.authorization_change == "class":
                    klass = "remote-template"
                else:
                    permissions += "    configure -- Configure the system\n"
            return f"Current user: 'netops-ro   ' class '{klass}'\n" + permissions
        if command in (maintenance.UPTIME, maintenance.junos_platform_profiles.VERSION):
            return self.query(command)
        return super().check_query(command)


@pytest.fixture
def served(tmp_path, monkeypatch):
    board = Device()
    runtime = make_runtime(tmp_path, board)
    enrolled = runtime.config.devices[NAME]
    runtime.config.devices[NAME] = replace(enrolled, opt_in=(*junos_aaa.TABLES, maintenance.TABLE))
    runtime.config.limits["changes_per_device_per_hour"] = 20
    certify(runtime, board, NAME)
    runtime.config = replace(runtime.config, mcp_undo=True)
    monkeypatch.setattr(mcp_server, "_CONFIGURATION", runtime.config)
    monkeypatch.setattr(mcp_server, "_RUNTIME_FACTORY", lambda _: runtime)
    return board, runtime


def arguments(table, op, key, *, changes=None, tag=None):
    return {"device": NAME, "table": table, "op": op, "key": key, "changes": changes or {},
            "endpoint_impact": key, "reason": "approve the test change", "user_request": "verify Junos",
            "request_id": "junos-test-" + (tag or f"{table}-{op}")}


def apply(body, *, expected="confirmed"):
    planned = call("admin_preview", body)
    assert planned["result"] == "ready", planned
    result = call("admin_apply", dict(body, expected_plan_sha256=planned["plan_sha256"]))
    assert result["result"] == expected, result
    return result


def undo(change):
    body = {"change_id": change["change_id"], "reason": "restore exact baseline"}
    plan = call("admin_undo_preview", body)
    assert plan["result"] == "ready", plan
    result = call("admin_undo", dict(body, expected_plan_sha256=plan["plan_sha256"]))
    assert result["result"] == "confirmed", result


@pytest.mark.parametrize("table", junos_aaa.TARGETS)
def test_create_delete_and_undo_preserve_secret_and_neighbors(served, table):
    device, runtime = served
    original = list(device.lines)
    address = EXAMPLE if table == junos_aaa.RADIUS else TACACS_EXAMPLE
    settings = {"secret-ref": "JUNOS_AAA_EXAMPLE", "timeout": 1}
    if table == junos_aaa.RADIUS:
        settings["retry"] = 1
    created = apply(arguments(table, "create", address, changes=settings))
    configured = list(device.lines)
    assert set(configured) - set(original) == set(fixture(table + ".set").strip().replace(
        "[REDACTED]", '"$9$fixture1"').splitlines())
    deleted = apply(arguments(table, "delete", address))
    assert device.lines == original
    undo(deleted)
    assert device.lines == configured
    undo(created)
    assert device.lines == original
    stored = runtime.store.operation(deleted["change_id"])
    assert "sealed" in stored["plan"][junos_aaa.STATE]
    for document in (created, deleted, stored):
        assert "example-lab-token" not in repr(document)
        assert "$9$fixture" not in repr(document)


def test_order_uses_preview_and_restores_implicit_local_policy(served):
    device, _ = served
    create = arguments(junos_aaa.RADIUS, "create", EXAMPLE, changes={"secret-ref": "JUNOS_AAA_EXAMPLE"})
    assert call("admin_apply", create)["reason_codes"] == ["plan_changed"]
    apply(create)
    apply(arguments(junos_aaa.TACACS, "create", TACACS_EXAMPLE, changes={"secret-ref": "JUNOS_AAA_EXAMPLE"}))
    original = list(device.lines)
    body = arguments(junos_aaa.ORDER, "update", "system", changes={"methods": "radius tacplus password"})
    change = apply(body)
    assert [line for line in device.lines if line.startswith("set system authentication-order ")] == (
        fixture("authentication-order.set").splitlines())
    refused = call("admin_preview", arguments(junos_aaa.RADIUS, "delete", EXAMPLE))
    assert refused["reason_codes"] == ["junos_profile_scope"]
    undo(change)
    assert device.lines == original


@pytest.mark.parametrize("condition, expected", [
    ("same", "confirmed"), ("configuration", "unknown"), ("version", "unknown"),
    ("offline", "restarting"), ("previous-boot", "restarting"), ("clock-drift", "restarting"),
])
def test_reboot_dispatch_then_checks_both_accounts_and_new_boot(served, monkeypatch, condition, expected):
    device, runtime = served
    original_boot = device.boot_epoch
    body = arguments(maintenance.TABLE, "reboot", maintenance.TABLE)
    assert call("admin_apply", body)["reason_codes"] == ["plan_changed"]
    device.restart = False
    started = apply(body, expected="restarting")
    assert started["status"] == "running" and started["readback"] is None
    assert device.sent == 1
    current = call("admin_status", {"change_id": started["change_id"]})
    assert current["result"] == "restarting"
    stored = runtime.store.operation(started["change_id"])
    assert stored["result"] == "restarting"
    assert stored["device_requested_at"] == device.epoch
    assert 0 < time.time() - stored["requested_at"] < 10
    restarted = execute.Runtime(runtime.config, lambda _: device, require_export=False)
    monkeypatch.setattr(mcp_server, "_RUNTIME_FACTORY", lambda _: restarted)
    device.epoch += 10
    device.boot_epoch = {"previous-boot": original_boot, "clock-drift": original_boot + 1}.get(
        condition, device.epoch - 1)
    if condition == "configuration":
        device.lines.append("set system domain-name changed.example")
    if condition == "version":
        device.return_version = "26.2R2.1"
    if condition == "offline":
        monkeypatch.setattr(device, "check_query", lambda _: "")
    final = call("admin_status", {"request_id": body["request_id"]})
    assert final["result"] == expected
    assert final["foreign_sessions"] == 0
    assert device.sent == 1
    if expected == "confirmed":
        assert final["readback"]["boot_time"] == device.boot_epoch


def test_reboot_window_comes_from_approved_journal_after_runtime_restart(served, monkeypatch):
    device, runtime = served
    runtime.config.devices[NAME] = replace(runtime.config.devices[NAME], junos_reboot_return_seconds=1200)
    device.restart = False
    body = arguments(maintenance.TABLE, "reboot", maintenance.TABLE)
    change = apply(body, expected="restarting")
    record = runtime.store.operation(change["change_id"])
    assert record["plan"][maintenance.WINDOW] == 1200
    runtime.config.devices[NAME] = replace(runtime.config.devices[NAME], junos_reboot_return_seconds=900)
    restarted = execute.Runtime(runtime.config, lambda _: device, require_export=False)
    monkeypatch.setattr(mcp_server, "_RUNTIME_FACTORY", lambda _: restarted)
    clock = SimpleNamespace(time=lambda: record["requested_at"] + 1000)
    monkeypatch.setattr(execute, "time", clock)
    assert call("admin_status", {"change_id": change["change_id"]})["result"] == "restarting"
    clock.time = lambda: record["requested_at"] + 1200
    assert call("admin_status", {"request_id": body["request_id"]})["result"] == "unknown"
    assert device.sent == 1


def test_reboot_submission_status_follows_the_journal(served):
    device, runtime = served
    device.restart = False
    body = arguments(maintenance.TABLE, "reboot", maintenance.TABLE)
    preview = call("admin_preview", body)
    submitted = {"tool": "admin_apply", "request_id": body["request_id"],
                 "arguments": dict(body, expected_plan_sha256=preview["plan_sha256"])}
    assert call("admin_submit", submitted)["result"] == "accepted"
    until = time.monotonic() + 10
    while time.monotonic() < until:
        pending = call("admin_status", {"request_id": body["request_id"]})
        if pending["result"] == "restarting":
            break
        time.sleep(0.01)
    assert pending["result"] == "restarting"
    assert pending["response"]["status"] == "running"
    stored = runtime.store.operation(pending["change_id"])
    device.epoch += 10
    device.boot_epoch = stored["device_requested_at"] + 1
    final = call("admin_status", {"request_id": body["request_id"]})
    assert final["result"] == final["response"]["result"] == "confirmed"
    assert call("admin_submit", submitted)["response"] == final["response"]
    assert device.sent == 1


def test_reboot_without_confirmation_prompt_checks_the_original_boot(served):
    device, runtime = served
    device.prompt = False
    answer = apply(arguments(maintenance.TABLE, "reboot", maintenance.TABLE), expected="rejected")
    assert answer["reason_codes"] == ["junos_reboot_not_dispatched"]
    assert device.sent == 0
    assert not runtime.store.running(NAME)


@pytest.mark.parametrize("condition, code", [
    ("schedule", "junos_reboot_scope"), ("pending", "junos_reboot_scope"),
    ("permission", "write_account_privilege"), ("virtual-chassis", "junos_reboot_scope"),
    ("cluster", "junos_reboot_scope"), ("two-engines", "junos_reboot_scope"),
    ("candidate", "foreign_config_session"), ("editor", "foreign_config_session"),
])
def test_reboot_preflight_refuses_instead_of_dispatch(served, condition, code):
    device, runtime = served
    if condition == "schedule":
        device.fault = lambda command: "Reboot scheduled\n" if command == maintenance.SCHEDULE else None
    elif condition == "pending":
        device._record("operator", "cli", minutes=5, comment="maintenance", pending=True)
    elif condition == "permission":
        device.permissions_missing = ("maintenance",)
    elif condition == "virtual-chassis":
        device.lines.append("set virtual-chassis preprovisioned")
    elif condition == "cluster":
        device.lines.append("set chassis cluster reth-count 2")
    elif condition == "two-engines":
        payload = json.loads(fixture("routing-engine.json"))
        rows = payload["route-engine-information"][0]["route-engine"]
        rows.extend(rows[:])
        device.fault = lambda command: json.dumps(payload) if command == maintenance.ROUTING_ENGINES else None
    elif condition == "candidate":
        device.foreign_candidate = device.lines + ["set system domain-name uncommitted.example"]
    else:
        device.foreign_editor = True
    candidate = device.foreign_candidate
    body = arguments(maintenance.TABLE, "reboot", maintenance.TABLE)
    denied = call("admin_preview", body)
    assert denied["reason_codes"] == [code]
    answer = call("admin_apply", dict(body, expected_plan_sha256="0" * 64))
    assert answer["reason_codes"] == [code]
    assert device.sent == 0 and not runtime.store.running(NAME)
    assert device.foreign_candidate == candidate


def test_upgrade_return_replay_uses_target_version_and_later_boot(served):
    device, _ = served
    before, requested_at = maintenance.observe(device)
    device.sent = 1
    device.return_version = "26.2R2.1"
    device.boot_epoch = requested_at + 1
    device.epoch += 2
    observed, _ = maintenance.observe(device)
    assert maintenance.new_boot(observed, before, requested_at)
    assert observed["version"] == device.return_version


@pytest.mark.parametrize("difference", ["class", "permissions"])
def test_aaa_same_login_with_different_authorization_returns_change(served, difference):
    device, runtime = served
    before = device.snapshot()
    device.authorization_change = difference
    change = apply(arguments(junos_aaa.RADIUS, "create", EXAMPLE,
                             changes={"secret-ref": "JUNOS_AAA_EXAMPLE"}), expected="reverted")
    assert "check_identity_failed" in change["steps"]
    record = runtime.store.operation(change["change_id"])
    assert record["plan"][junos_aaa.AUTHORIZATION]["check"] == {
        "login": "netops-ro", "class": "read-only", "permissions": ["view"],
    }
    assert device.snapshot() == before


@pytest.mark.parametrize("phase", ["new", "undo"])
def test_aaa_requires_dedicated_management_for_apply_and_undo(served, phase):
    device, _ = served
    body = arguments(junos_aaa.RADIUS, "create", EXAMPLE, changes={"secret-ref": "JUNOS_AAA_EXAMPLE"})
    if phase == "undo":
        change = apply(body)
    device.ssh_paths = [("198.51.100.1", "192.0.2.81")]
    if phase == "new":
        answer = call("admin_preview", body)
    else:
        answer = call("admin_undo_preview", {"change_id": change["change_id"], "reason": "restore the target"})
    assert answer["reason_codes"] == ["port_management_interface"]


def test_aaa_undo_requires_table_to_remain_opted_in(served):
    _, runtime = served
    change = apply(arguments(junos_aaa.RADIUS, "create", EXAMPLE, changes={"secret-ref": "JUNOS_AAA_EXAMPLE"}))
    runtime.config.devices[NAME] = replace(runtime.config.devices[NAME], opt_in=())
    answer = call("admin_undo_preview", {"change_id": change["change_id"], "reason": "restore the target"})
    assert answer["reason_codes"] == ["opt_in_required"]


@pytest.mark.parametrize("terminal", ["accepted", "refused"])
def test_aaa_secret_echo_compare_and_refusal_use_the_real_transport(served, caplog, terminal):
    device, runtime = served
    device.secret_terminal = terminal
    before = device.snapshot()
    body = arguments(junos_aaa.RADIUS, "create", EXAMPLE, changes={"secret-ref": "JUNOS_AAA_EXAMPLE"})
    expected = "confirmed" if terminal == "accepted" else "reverted"
    change = apply(body, expected=expected)
    record = runtime.store.operation(change["change_id"])
    audit = Path(runtime.config.audit_file).read_text()
    documents = (change, record, audit, caplog.text, device.transport_answers, device.transport_error)
    for document in documents:
        assert "example-lab-token" not in repr(document)
        assert "$9$fiction" not in repr(document)
    assert all("<redacted>" in answer for answer in device.transport_answers)
    if terminal == "refused":
        assert "sensitive command refused" in device.transport_error
        assert device.snapshot() == before


def test_aaa_undo_envelope_only_in_private_journal(served, capsys):
    _, runtime = served
    delivered = []
    runtime.notifier = lambda record: delivered.append(record) or "sent"
    apply(arguments(junos_aaa.RADIUS, "create", EXAMPLE, changes={"secret-ref": "JUNOS_AAA_EXAMPLE"}))
    deleted = apply(arguments(junos_aaa.RADIUS, "delete", EXAMPLE))
    record = runtime.store.operation(deleted["change_id"])
    envelope = record["plan"][junos_aaa.STATE]["sealed"]
    cli._emit({"settled": [record]})
    documents = [deleted, call("admin_status", {"change_id": deleted["change_id"]}), delivered,
                 Path(runtime.config.audit_file).read_text(), capsys.readouterr().out]
    assert all(envelope not in repr(document) for document in documents)
    undo(deleted)


@pytest.mark.parametrize("methods, target", [("radius", True), ("password password", False),
                                            ("radius password", False)])
def test_aaa_refuses_unsafe_authentication_order(served, methods, target):
    if target:
        apply(arguments(junos_aaa.RADIUS, "create", EXAMPLE, changes={"secret-ref": "JUNOS_AAA_EXAMPLE"}))
    answer = call("admin_preview", arguments(junos_aaa.ORDER, "update", "system", changes={"methods": methods}))
    assert answer["reason_codes"] == ["junos_profile_scope"]


@pytest.mark.parametrize("condition", ["active", "earlier", "accounting"])
def test_aaa_refuses_deleting_required_or_nonfinal_target(served, condition):
    device, _ = served
    apply(arguments(junos_aaa.RADIUS, "create", EXAMPLE, changes={"secret-ref": "JUNOS_AAA_EXAMPLE"}))
    if condition == "active":
        apply(arguments(junos_aaa.ORDER, "update", "system", changes={"methods": "radius password"}))
    elif condition == "earlier":
        device.lines.append('set system radius-server 192.0.2.43 secret "$9$example"')
    else:
        device.lines.append("set system accounting destination radius")
    before = device.snapshot()
    answer = call("admin_preview", arguments(junos_aaa.RADIUS, "delete", EXAMPLE))
    assert answer["reason_codes"] == ["junos_profile_scope"]
    assert device.snapshot() == before


def test_aaa_undo_create_refuses_replaced_secret(served):
    device, _ = served
    change = apply(arguments(junos_aaa.RADIUS, "create", EXAMPLE, changes={"secret-ref": "JUNOS_AAA_EXAMPLE"}))
    device.lines = [line.replace("$9$fixture1", "$9$replacement") for line in device.lines]
    answer = call("admin_undo_preview", {"change_id": change["change_id"], "reason": "remove created target"})
    assert answer["reason_codes"] == ["undo_identity_mismatch"]


def test_reboot_rejected_in_profile_batches_and_changesets(served):
    device, runtime = served
    reboot = {"table": maintenance.TABLE, "op": "reboot", "key": maintenance.TABLE, "changes": {},
              "endpoint_impact": maintenance.TABLE}
    edit = {"table": "interface", "op": "update", "key": "ge-0/0/2", "changes": {"description": "changed"}}
    batch = {**arguments("batch", "update", "batch"), "changes": [edit, reboot]}
    batch.pop("endpoint_impact")
    assert call("admin_preview", batch)["result"] == "rejected"
    mistyped = dict(batch, changes=[edit, dict(reboot, op="update")])
    assert call("admin_preview", mistyped)["reason_codes"] == ["action_unsupported"]
    other = "other-switch"
    runtime.config.devices[other] = replace(runtime.config.devices[NAME], name=other,
                                            host_key_fingerprint="SHA256:" + "B" * 43)
    changeset = {"changeset_id": "junos-reboot-check", "reason": "check exclusion", "user_request": "verify Junos",
                 "steps": [{"device": NAME, **reboot}, {"device": other, **edit}]}
    assert call("admin_changeset_preview", changeset)["reason_codes"] == ["changeset_step_unsupported"]
    changeset["steps"][0] = {**batch, "device": NAME}
    for field in ("reason", "user_request", "request_id"):
        changeset["steps"][0].pop(field)
    assert call("admin_changeset_preview", changeset)["reason_codes"] == ["changeset_step_unsupported"]
    assert device.sent == 0


def test_junos_ordinary_batch_still_previews_and_applies(tmp_path, monkeypatch):
    from test_junos_junos_interface_recovery import CREATE_VLAN, DESCRIBE, batch, setup

    device, _ = setup(tmp_path, monkeypatch)
    change = apply(batch(DESCRIBE, CREATE_VLAN))
    assert [step["result"] for step in change["operations"]] == ["verified", "verified"]
    snapshot = junos.load(device.snapshot(), device.firmware)
    assert snapshot.entries("interface")[DESCRIBE["key"]].attributes == DESCRIBE["changes"]
    assert CREATE_VLAN["changes"]["name"] in snapshot.vlans


def test_junos_schema_transaction_uses_the_schema_refusal(served):
    device, runtime = served
    body = {"device": NAME, "operations": [{"path": "system settings", "scope": None, "owners": [],
                                            "op": "update", "changes": {"hostname": "changed"}}],
            "reason": "check schema dispatch", "user_request": "verify Junos", "request_id": "junos-schema-test"}
    for tool, args in (("admin_schema_preview", body), ("admin_schema_apply", dict(body, expected_plan_sha256="0" * 64))):
        answer = call(tool, args)
        assert answer["result"] == "rejected"
        assert "schema" in " ".join(answer["reasons"]).lower()
    assert not runtime.store.records()
    assert not any(line.startswith("commit ") for block in device.applied_blocks for line in block)


def test_junos_headerless_nonzero_sessions_remain_unverified(served):
    device, _ = served
    device.fault = lambda command: fixture("system-users.txt").replace(
        "0 users", "1 user") if command == exec_junos.QUERY_USERS else None
    change = apply(arguments(maintenance.TABLE, "reboot", maintenance.TABLE), expected="restarting")
    assert change["foreign_sessions"] is None
    assert "foreign_sessions_unreadable" in change["steps"]
