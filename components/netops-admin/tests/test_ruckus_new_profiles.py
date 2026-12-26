"""MCP, Admin planning, and the Unleashed command interpreter over physical readback excerpts."""
from __future__ import annotations

import json
import re
import sys
from contextlib import nullcontext
from pathlib import Path
from types import SimpleNamespace

import pytest

from fake_ruckus_e23 import FakeRuckusE23, OK
from test_mcp_server import call
from test_ruckus_wireless_wlans import Shell, make_runtime

from netops_core import transport_session
from netops_admin import access, engine, execute, mcp_server, plugin_host
from netops_admin.errors import Rejected, StateUnreadable
from netops_admin.request import parse_request

exec_ruckus = plugin_host.ru_layer("adapter.exec_ruckus")
ruckus_maintenance = plugin_host.ru_layer("adapter.ruckus_maintenance")
FIXTURES = Path(__file__).with_name("fixtures") / "ruckus_management_live"
WLAN = "host02"
USER = "user01"
USER_REF = "RUCKUS_USER_PASSWORD_PRIMARY"
TRAP_REF = "SNMP_COMMUNITY_RECEIVER"
USER_PASSWORD = "FictitiousUserPass04"
TRAP_COMMUNITY = "Fictitious-trap-05"
TRAP_ADDRESS = "192.0.2.66"


def fixture(name):
    return (FIXTURES / name).read_text()


class Device(FakeRuckusE23):
    PROMPTS = {**FakeRuckusE23.PROMPTS, "user": "(config-user)"}

    def __init__(self):
        super().__init__()
        self.user = None
        self.trap = None
        self.login_attempts = []
        self.user_role_admin = False
        self.mask_user_password = True

    def _answer(self, command, **kwargs):
        if command == "show user all":
            if self.user is None:
                text = fixture("user-empty.out")
            else:
                text = (fixture("user-present.out").replace("ExampleUser", self.user["full-name"])
                        .replace("Role= Default", "Role= " + self.user["role"])
                        .replace("<redacted>", "********" if self.mask_user_password else self.user["password"]))
            return text + "\nruckus# "
        if command == "show role all":
            roles = fixture("role-default.out")
            if self.user_role_admin:
                # The physical monitoring role reports the same administration field as Default, with Allowed.
                roles = roles.replace("Status= Disallowed", "Status= Allowed")
            return roles + "\nruckus# "
        return super()._answer(command, **kwargs)

    def _config(self, text):
        text = super()._config(text)
        if self.trap is not None:
            receiver = fixture("trap-present.out").replace(TRAP_ADDRESS, self.trap[0]).replace("<redacted>", self.trap[1])
            text = text.replace("SNMP Trap:\n  Format= Version2\n  Status= Disabled\n", receiver)
        return text

    def check_ruckus_user_password(self, name, password):
        self.login_attempts.append(name)
        return (self.user_role_admin and self.user is not None and name == self.user["user-name"]
                and password == self.user["password"])

    def _line(self, text, mode, pending, name):
        words = text.split()
        if mode == "config" and words == ["user", USER]:
            state = "created" if self.user is None else "loaded"
            return "The User entry '%s' has been %s." % (USER, state), "user", dict(self.user or {}), USER
        if mode == "config" and words == ["no", "user", USER]:
            self.user = None
            return "The User '%s' has been deleted." % USER, mode, None, None
        if mode == "user":
            if words == ["end"]:
                self.user = pending
                return "The User entry has saved successfully.\nYour changes have been saved.", "config", None, None
            if len(words) == 2 and words[0] in ("user-name", "full-name", "password", "role"):
                pending[words[0]] = words[1]
                return OK, mode, pending, name
        if mode == "sys" and len(words) == 4 and words[:2] == ["snmpv2-trap", "1"]:
            self.trap = tuple(words[2:])
            return "The SNMP trap settings have been updated.", mode, pending, name
        if mode == "sys" and words == ["no", "snmp-trap"]:
            self.trap = None
            return "The SNMP trap settings have been updated.", mode, pending, name
        return super()._line(text, mode, pending, name)

    def _tuning(self, words, block):
        applied = fixture("wlan-roaming-applied.out")
        fields = {"rrm-neigh-report": "802.11k Neighbor report", "mcast-filter": "Multicast Filter State"}
        if words[-1:] and words[-1] in fields:
            field = fields[words[-1]]
            if words in (["no", "rrm-neigh-report"], ["mcast-filter"]):
                value = re.search(r"%s = (.*)" % re.escape(field), applied)[1]
            else:
                value = "Disabled" if words[0] == "no" else "Enabled"
            self._set(block, field, value)
            return OK
        if len(words) == 2 and words[0] == "smart-roam":
            self._set(block, "SmartRoam", "Enabled  Roam-factor = " + words[1])
            return OK
        if words == ["no", "smart-roam"]:
            value = next(row.strip().split(" = ", 1)[1] for row in block if row.strip().startswith("SmartRoam ="))
            self._set(block, "SmartRoam", value.replace("Enabled", "Disabled"))
            return OK
        return super()._tuning(words, block)


@pytest.fixture
def served(tmp_path, monkeypatch):
    device = Device()
    device.vault.update({USER_REF: USER_PASSWORD, TRAP_REF: TRAP_COMMUNITY})
    runtime = make_runtime(tmp_path, device, wlans=(WLAN, "host01", USER, "1"))
    runtime.config.limits.update(changes_per_device_per_hour=100, changes_per_day=100)
    monkeypatch.setattr(mcp_server, "_CONFIGURATION", runtime.config)
    monkeypatch.setattr(mcp_server, "build_runtime", lambda _config: runtime)
    return runtime, device


def request(table, op, key, changes, **extra):
    request_id = extra.pop("request_id", "request-%s-%s-%s" % (table, op, key))
    return dict(device="ap", table=table, op=op, key=key, changes=changes,
                request_id=request_id, reason="approved change", user_request="configured target",
                **extra)


def apply(runtime, args):
    preview = call("admin_preview", args)
    assert preview["result"] == "ready", preview
    refused = call("admin_apply", args)
    assert refused["result"] == "rejected" and "plan_changed" in refused["reason_codes"], refused
    result = call("admin_apply", dict(args, expected_plan_sha256=preview["plan_sha256"]))
    assert result["result"] == "confirmed", result
    record = runtime.store.operation(result["change_id"])
    return preview, record


def run(runtime, args):
    change = parse_request(json.dumps(args).encode())
    preview = execute.preview(runtime, "ap", change)
    assert preview["result"] == "ready", preview
    return execute.apply(runtime, "ap", change, expected_plan_sha256=preview["plan_sha256"])


def test_roaming_round_trip_and_active_impact(served):
    runtime, device = served
    before = device.snapshot_state()
    values = {"rrm-neigh-report": "disabled", "mcast-filter": "enabled", "smart-roam": "enabled:3"}
    live = call("admin_preview", request("wlan-roaming", "update", "host01", values))
    assert live["reason_codes"] == ["endpoint_impact_required"], live
    _, active = apply(runtime, request("wlan-roaming", "update", "host01", values, endpoint_impact="host01"))
    undone = execute.undo(runtime, active["change_id"], "restore active WLAN")
    assert undone["result"] == "confirmed" and undone["plan"]["endpoint_impact"] == "host01"
    assert device.snapshot_state() == before
    active_wlan = device.wlans["host01"]
    device._set(active_wlan, "Service", "Unknown")
    unreadable = call("admin_preview", request("wlan-roaming", "update", "host01", values,
                                               request_id="unknown-service"))
    assert unreadable["reason_codes"] == ["endpoint_impact_required"], unreadable
    device._set(active_wlan, "Service", "Enabled")
    preview, record = apply(runtime, request("wlan-roaming", "update", WLAN, values))
    assert "smart-roam 3" in preview["commands"]
    undone = execute.undo(runtime, record["change_id"], "restore WLAN")
    assert undone["result"] == "confirmed"
    commands = undone["plan"]["commands"]
    assert commands[commands.index("smart-roam 1"):][:2] == ["smart-roam 1", "no smart-roam"]
    assert device.snapshot_state() == before


def test_tuning_undo_preview_can_accept_impact_when_wlan_became_active(served):
    runtime, device = served
    object.__setattr__(runtime.config, "mcp_undo", True)
    _, tuned = apply(runtime, request("wlan-tuning", "update", WLAN, {"load-balancing": "enabled"}))
    assert "endpoint_impact" not in tuned["plan"]
    device._set(device.wlans[WLAN], "Service", "Enabled")
    sent = list(device.sent)
    args = {"change_id": tuned["change_id"], "reason": "restore bandwidth settings"}
    blocked = call("admin_undo_preview", args)
    assert blocked["reason_codes"] == ["endpoint_impact_required"], blocked
    approved = call("admin_undo_preview", dict(args, endpoint_impact=WLAN))
    assert approved["result"] == "ready" and approved["endpoint_impact"] == WLAN, approved
    assert device.sent == sent
    result = call("admin_undo", dict(args, endpoint_impact=WLAN, expected_plan_sha256=approved["plan_sha256"]))
    assert result["result"] == "confirmed", result
    assert device.values(WLAN)["Load Balancing"] == "Disabled"


@pytest.mark.parametrize("table,values", [("wlan-tuning", {"load-balancing": "enabled"}),
                                          ("wlan-roaming", {"smart-roam": "enabled:1"})])
def test_missing_service_is_rejected(served, table, values):
    _, device = served
    wlan = device.wlans["host01"]
    wlan[:] = [row for row in wlan if not row.strip().startswith("Service =")]
    preview = call("admin_preview", request(table, "update", "host01", values))
    assert preview["result"] == "rejected" and "has no Service" in " ".join(preview["reasons"]), preview
    assert not device.sent


def test_smartroam_preserves_the_disabled_factor(served):
    _, device = served
    preview = call("admin_preview", request("wlan-roaming", "update", WLAN, {"smart-roam": "disabled:3"}))
    assert preview["result"] == "rejected" and "factor" in " ".join(preview["reasons"])
    assert not device.sent


def test_enabled_smartroam_can_change_factor_and_return(served):
    runtime, device = served
    device._set(device.wlans[WLAN], "SmartRoam", "Enabled  Roam-factor = 1")
    _, record = apply(runtime, request("wlan-roaming", "update", WLAN, {"smart-roam": "enabled:3"}))
    assert execute.undo(runtime, record["change_id"], "restore factor")["result"] == "confirmed"
    assert device.values(WLAN)["SmartRoam"] == "Enabled  Roam-factor = 1"


def test_legacy_smartroam_undo_cannot_send_an_unbound_factor_transition(served):
    runtime, device = served
    _, record = apply(runtime, request("wlan-roaming", "update", WLAN, {"smart-roam": "enabled:3"}))
    legacy = record["plan"]
    del legacy["ruckus_smart_roam_bound"]
    legacy["inverse"].remove("smart-roam 1")
    legacy["plan_sha256"] = engine.plan_digest(legacy)
    runtime.store.save(record)
    sent = list(device.sent)
    with pytest.raises(Rejected) as preview:
        execute.preview_undo(runtime, record["change_id"], "undo old SmartRoam")
    assert preview.value.reason_codes == ["ruckus_smart_roam_unbound"]
    with pytest.raises(StateUnreadable, match="does not bind the SmartRoam factor transition") as undo:
        execute.undo(runtime, record["change_id"], "undo old SmartRoam")
    assert undo.value.reason_codes == ["state_unreadable", "ruckus_smart_roam_unbound"]
    assert "operations/%s.json" % record["change_id"] in undo.value.reasons[0]
    assert device.sent == sent


def test_create_update_and_undo_local_user_with_protected_login(served):
    runtime, device = served
    protected = call("admin_preview", request("admin-account", "update", USER, {"role": "Default"}))
    assert protected["reason_codes"] == ["ruckus_admin_access_protected"]
    attrs = {"full-name": "ExampleUser", "role": "Default", "password-ref": USER_REF}
    preview, created = apply(runtime, request("local-user", "create", USER, attrs))
    assert USER_PASSWORD not in json.dumps([preview, created])
    assert device.user["password"] == USER_PASSWORD
    _preview, updated = apply(runtime, request("local-user", "update", USER, {"full-name": "UpdatedUser"}))
    assert device.user["full-name"] == "UpdatedUser"
    assert execute.undo(runtime, updated["change_id"], "restore full name")["result"] == "confirmed"
    assert device.user["full-name"] == "ExampleUser"
    result = execute.undo(runtime, created["change_id"], "remove created user")
    assert result["result"] == "confirmed", result
    assert device.user is None


@pytest.mark.parametrize("account", ["credential", "check_credential"])
def test_local_user_cannot_change_an_admin_transport_login(served, account):
    _, device = served
    setattr(device, account, SimpleNamespace(login=USER.upper()))
    preview = call("admin_preview", user_create())
    assert preview["reason_codes"] == ["ruckus_admin_access_protected"]
    assert not device.sent


def user_create():
    return request("local-user", "create", USER,
                   {"full-name": "ExampleUser", "role": "Default", "password-ref": USER_REF})


def trap_create():
    return request("snmp-trap", "create", "1", {"ip-addr": TRAP_ADDRESS, "community-ref": TRAP_REF})


@pytest.mark.parametrize("allows_login", [True, False])
def test_create_with_masked_password_uses_the_new_login_when_supported(served, allows_login):
    runtime, device = served
    device.user_role_admin = allows_login
    _, record = apply(runtime, user_create())
    assert device.login_attempts == ([USER] if allows_login else [])
    assert record["plan"]["ruckus_user_login"] is allows_login
    assert record.get("reason") == (None if allows_login else exec_ruckus.ruckus_users.PASSWORD_UNVERIFIED)
    assert not any(step["step"] == "compensation_applied" for step in record["steps"])
    assert execute.undo(runtime, record["change_id"], "remove user")["result"] == "confirmed"
    assert device.user is None


def test_rejected_new_account_login_compensates_create(served, monkeypatch):
    runtime, device = served
    device.user_role_admin = True
    original = device.apply

    def corrupt(steps, spec):
        accepted = original(steps, spec)
        if device.user:
            device.user["password"] = "FictitiousDifferent07"
        return accepted

    monkeypatch.setattr(device, "apply", corrupt)
    result = run(runtime, user_create())
    assert result["result"] == "reverted" and device.user is None
    assert any(step["step"] == "check_identity_failed" for step in result["steps"])


@pytest.mark.parametrize("readback_fails", [False, True])
def test_undo_user_create_does_not_require_the_password(served, monkeypatch, readback_fails):
    runtime, device = served
    _, created = apply(runtime, user_create())
    del device.vault[USER_REF]
    if readback_fails:
        check_query = device.check_query
        monkeypatch.setattr(device, "check_query", lambda command: "unreadable" if device.user is None
                            else check_query(command))
    undone = execute.undo(runtime, created["change_id"], "remove user without password")
    assert device.user is None
    assert undone["result"] == ("unknown" if readback_fails else "confirmed")
    assert any("needs no vault password" in check for check in undone["plan"]["prechecks"])


def test_undo_delete_inverse_renders_the_current_user_fields(served):
    runtime, device = served
    _, created = apply(runtime, user_create())
    original = created["plan"]
    device.user.update({"full-name": "ChangedName", "role": "DifferentRole"})
    request, _expected = execute.undo_request(created, "delete user")
    snapshot = exec_ruckus.with_table(device, device.snapshot(), "local-user")
    plan = engine.build_plan("ruckus", snapshot.encode(), request, undo=True, undo_plan=original)
    assert "full-name ChangedName" in plan["inverse"] and "role DifferentRole" in plan["inverse"]
    assert "password <vault-secret:%s>" % USER_REF in plan["inverse"]


@pytest.mark.parametrize("rotate", [None, "before-delete", "after-delete", "after-recreation"])
def test_undo_delete_compensation_requires_proof_of_the_original_password(served, monkeypatch, rotate):
    runtime, device = served
    device.user_role_admin = True
    _, created = apply(runtime, user_create())
    check_query = device.check_query
    failed = False

    def fail_after_delete(command):
        nonlocal failed
        if device.user is None and not failed:
            failed = True
            if rotate == "after-delete":
                device.vault[USER_REF] = "FictitiousRotated07"
            return "unreadable"
        return check_query(command)

    monkeypatch.setattr(device, "check_query", fail_after_delete)
    if rotate == "before-delete":
        device.vault[USER_REF] = "FictitiousRotated07"
    if rotate == "after-recreation":
        original_apply = device.apply

        def recreate_then_rotate(steps, spec):
            accepted = original_apply(steps, spec)
            if device.user is not None:
                device.vault[USER_REF] = "FictitiousRotated07"
            return accepted

        monkeypatch.setattr(device, "apply", recreate_then_rotate)
    sent = len(device.sent)
    result = execute.undo(runtime, created["change_id"], "confirm compensation after deletion")
    assert result["result"] == ("reverted" if rotate is None else "unknown")
    if rotate in ("before-delete", "after-delete"):
        assert device.user is None
        assert "user " + USER not in device.sent[sent:]
        return
    assert device.user["full-name"] == "ExampleUser"
    assert device.user["password"] == USER_PASSWORD


@pytest.mark.parametrize("readback", ["present", "missing", "unreadable"])
def test_partial_local_user_update_compensates_only_when_the_account_is_still_present(served, monkeypatch, readback):
    runtime, device = served
    _, _created = apply(runtime, user_create())
    original = device.apply

    def partial(steps, spec):
        if "full-name ChangedName" in steps:
            if readback == "missing":
                device.user = None
            else:
                device.user["full-name"] = "PartialName"
            if readback == "unreadable":
                check_query = device.check_query
                monkeypatch.setattr(device, "query", lambda cmd: "unreadable" if cmd == "show user all" else check_query(cmd))
            raise access.AccessError("partial write", 3)
        return original(steps, spec)

    monkeypatch.setattr(device, "apply", partial)
    sent = len(device.sent)
    result = run(runtime, request("local-user", "update", USER, {"full-name": "ChangedName"}))
    if readback == "present":
        assert result["result"] == "reverted" and device.user["full-name"] == "ExampleUser"
    else:
        assert result["result"] == "unknown"
        assert "user " + USER not in device.sent[sent:]


def test_trap_compensation_checks_before_disabling(served, monkeypatch):
    runtime, device = served
    query = device.query
    failed_relogin = False

    def fail_relogin(command):
        nonlocal failed_relogin
        if command == "show sysinfo" and device.trap and not failed_relogin:
            failed_relogin = True
            return "unreadable"
        return query(command)

    monkeypatch.setattr(device, "query", fail_relogin)
    result = run(runtime, trap_create())
    assert result["result"] == "reverted" and device.trap is None
    assert "no snmp-trap" in device.sent


def test_trap_vault_rotation_changes_the_approved_plan(served):
    _, device = served
    args = trap_create()
    preview = call("admin_preview", args)
    device.vault[TRAP_REF] = "Fictitious-rotated-06"
    changed = call("admin_apply", dict(args, expected_plan_sha256=preview["plan_sha256"]))
    assert changed["reason_codes"] == ["plan_changed"] and not device.sent


def test_ruckus_secrets_never_enter_artifacts(served, tmp_path, monkeypatch):
    runtime, device = served
    previous_config = device._config
    monkeypatch.setattr(device, "_config", lambda text: previous_config(text).replace(
        "Trap Server Community", "tRaP sErVeR cOmMuNiTy"))
    user_preview, user = apply(runtime, user_create())
    trap_preview, trap = apply(runtime, trap_create())
    snapshots = [exec_ruckus.with_table(device, device.snapshot(), table) for table in ("local-user", "snmp-trap")]
    assert "<redacted>" in snapshots[1] and "trap_community_tag" in snapshots[1]
    assert execute.undo(runtime, trap["change_id"], "remove receiver")["result"] == "confirmed"
    assert execute.undo(runtime, user["change_id"], "remove user")["result"] == "confirmed"
    paths = [path for path in tmp_path.rglob("*") if path.is_file()]
    assert paths and (tmp_path / "audit" / "audit.jsonl") in paths
    payloads = [path.read_bytes() for path in paths] + [json.dumps(
        [user_preview, user, trap_preview, trap, snapshots]).encode()]
    assert all(secret.encode() not in payload for secret in (USER_PASSWORD, TRAP_COMMUNITY) for payload in payloads)


def test_device_access_redacts_user_listing(monkeypatch):
    connection = access.DeviceAccess.__new__(access.DeviceAccess)
    connection.device = SimpleNamespace(name="fixture", platform="ruckus", address=TRAP_ADDRESS, check_address=None, port=22,
                                        legacy_ssh=False)
    connection.credential = connection.check_credential = SimpleNamespace(login="operator", use=lambda: "synthetic")
    monkeypatch.setattr(connection, "_host_key", lambda _address: "unused")
    monkeypatch.setattr(connection, "secret_value", lambda _name: USER_PASSWORD)
    response = fixture("user-present.out").replace("Password=", "pAsSwOrD=").replace("<redacted>", USER_PASSWORD)

    def session(*args, **kwargs):
        return nullcontext(Shell([(exec_ruckus.LOGIN_PROMPT, b"Please login: "),
                                  (exec_ruckus.PASSWORD_PROMPT, b"Password: "),
                                  (exec_ruckus.USER_PROMPT, b"\nruckus>"),
                                  (exec_ruckus.ENABLE_PROMPT, b"\nruckus# "),
                                  (exec_ruckus.ENABLE_PROMPT, (response + "\nruckus# ").encode())]))

    monkeypatch.setattr(access.session, "Session", session)
    assert USER_PASSWORD not in connection.query("show user all")
    assert USER_PASSWORD not in connection.query("show user name " + USER)
    assert USER_PASSWORD not in connection.check_query("show user all")


def test_user_listing_ssh_disconnect_after_password_is_redacted(monkeypatch):
    connection = access.DeviceAccess.__new__(access.DeviceAccess)
    connection.device = SimpleNamespace(platform="ruckus", address=TRAP_ADDRESS, port=22, legacy_ssh=None)
    connection.credential = access.vault.Credential("read", "password", "SyntheticPassword", login="operator")
    monkeypatch.setattr(connection, "_host_key", lambda _address: "unused")
    monkeypatch.setattr(access.hostkey, "known_hosts_file", lambda workspace, _line: workspace + "/known_hosts")
    spawn = transport_session._spawn
    transcript = """
import sys
for prompt in ("Please login: ", "Password: ", "ruckus>", "ruckus# "):
    print(prompt, end="", flush=True)
    sys.stdin.readline()
print("      Password= " + sys.argv[1], flush=True)
"""
    monkeypatch.setattr(transport_session, "_spawn",
                        lambda _call, env: spawn([sys.executable, "-c", transcript, USER_PASSWORD], env))
    with pytest.raises(access.AccessError, match="user listing did not return a complete answer") as caught:
        connection.query("show user name " + USER)
    assert USER_PASSWORD not in str(caught.value)
    assert caught.value.__suppress_context__
    # the plugin's api error stands between the Admin error and the SSH error
    refusal = caught.value.__cause__
    assert refusal.__suppress_context__ and refusal.__context__.transcript_bytes > len(USER_PASSWORD)


@pytest.mark.parametrize("prompt,verified", [(b"\nruckus>", True), (exec_ruckus.LOGIN_PROMPT, False)])
def test_device_access_logs_in_as_the_created_user_without_enable(monkeypatch, prompt, verified):
    connection = access.DeviceAccess.__new__(access.DeviceAccess)
    connection.device = SimpleNamespace(platform="ruckus", address=TRAP_ADDRESS, port=22, legacy_ssh=False)
    monkeypatch.setattr(connection, "_host_key", lambda _address: "unused")
    shell = Shell([(exec_ruckus.LOGIN_PROMPT, b"Please login: "),
                   (exec_ruckus.PASSWORD_PROMPT, b"Password: "), (prompt, prompt)])

    def session(_address, _port, _login, credential, _known_hosts, **_kwargs):
        assert credential.login == USER and credential.use() == USER_PASSWORD
        return nullcontext(shell)

    monkeypatch.setattr(access.session, "Session", session)
    assert connection.check_ruckus_user_password(USER, USER_PASSWORD) is verified
    assert shell.sent == [USER, USER_PASSWORD]


def test_create_verify_and_undo_trap_receiver(served):
    runtime, device = served
    preview, record = apply(runtime, request("snmp-trap", "create", "1",
                                             {"ip-addr": TRAP_ADDRESS, "community-ref": TRAP_REF}))
    assert TRAP_COMMUNITY not in json.dumps([preview, record])
    assert device.trap == (TRAP_ADDRESS, TRAP_COMMUNITY)
    outcome = execute.undo(runtime, record["change_id"], "restore trap settings")
    assert outcome["result"] == "confirmed", outcome
    assert device.trap is None


def test_trap_undo_refuses_a_replaced_receiver(served):
    runtime, device = served
    _, record = apply(runtime, request("snmp-trap", "create", "1",
                                       {"ip-addr": TRAP_ADDRESS, "community-ref": TRAP_REF}))
    device.trap = (TRAP_ADDRESS, "OtherCommunity")
    before = list(device.sent)
    with pytest.raises(Rejected, match="sole SNMPv2 receiver"):
        execute.undo(runtime, record["change_id"], "restore trap settings")
    assert device.sent == before


def test_legacy_trap_undo_refuses_same_address_replacement_without_original_tag(served):
    runtime, device = served
    _, record = apply(runtime, trap_create())
    del record["plan"]["ruckus_community_tag"]
    record["plan"]["plan_sha256"] = engine.plan_digest(record["plan"])
    runtime.store.save(record)
    device.vault[TRAP_REF] = "OtherCommunity"
    device.trap = (TRAP_ADDRESS, device.vault[TRAP_REF])
    sent = list(device.sent)
    with pytest.raises(Rejected, match="original Ruckus trap plan has no approved community tag"):
        execute.undo(runtime, record["change_id"], "return old receiver")
    assert device.sent == sent


def test_upgrade_replay_proves_the_target_version_and_ap_return(tmp_path):
    device = Device()
    image = tmp_path / "r610_200.15.6.212.30.bl7"
    image.write_bytes(b"fixture image")
    backup = tmp_path / "current.bak"
    backup.write_bytes(b"fixture backup")
    plan = ruckus_maintenance.run(device, "ap", "upgrade", image=image, target="200.15.6.212.30",
                                  current_backup=backup)["plan"]
    assert plan["before"]["ap_models"] == {"00:00:5e:00:53:02": "r610"}

    def upgraded(command):
        return device.check_query(command).replace("200.15.6.212 build 27", "200.15.6.212 build 30")

    device.missing_aps_polls = 1
    missing = ruckus_maintenance.verify_return(upgraded, plan, seconds=0)
    assert missing == {"result": "unknown", "reason": "the AP count is inconsistent with the approved and total AP listings"}
    assert ruckus_maintenance.verify_return(upgraded, plan, seconds=0)["result"] == "returned"
    assert not device.sent


def test_upgrade_verify_refuses_a_plan_without_approved_ap_models(tmp_path, monkeypatch):
    device = Device()
    image = tmp_path / "r610_200.15.6.212.30.bl7"
    image.write_bytes(b"fixture image")
    backup = tmp_path / "current.bak"
    backup.write_bytes(b"fixture backup")
    plan = ruckus_maintenance.run(device, "ap", "upgrade", image=image, target="200.15.6.212.30",
                                  current_backup=backup)["plan"]
    del plan["before"]["ap_models"]
    plan["plan_sha256"] = ruckus_maintenance._digest(plan)
    monkeypatch.setattr(device, "check_query", lambda cmd: pytest.fail("unexpected device read: " + cmd))
    with pytest.raises(Rejected, match="does not bind the models") as caught:
        ruckus_maintenance.run(device, "ap", "verify", plan=plan)
    assert caught.value.reason_codes == ["ruckus_maintenance_plan_changed"]
    assert not device.sent


def test_upgrade_preflight_refuses_a_mixed_model_inventory(tmp_path):
    device = Device()
    image = tmp_path / "r610_200.15.6.212.30.bl7"
    image.write_bytes(b"fixture image")
    backup = tmp_path / "current.bak"
    backup.write_bytes(b"fixture backup")
    query = device.query

    def mixed(command):
        if command == "show sysinfo":
            return query(command).replace("Number of APs= 1", "Number of APs= 2")
        return query(command).replace("ruckus# ", "      MAC Address= 00:00:5e:00:53:03\n"
                                                 "      Model= r510\n"
                                                 "      Approved= Yes\nruckus# ")

    device.query = mixed
    with pytest.raises(Rejected, match="all approved APs"):
        ruckus_maintenance.run(device, "ap", "upgrade", image=image, target="200.15.6.212.30",
                                current_backup=backup)
    assert not device.sent


def test_upgrade_preflight_and_return_ignore_unapproved_aps(tmp_path):
    device = Device()
    image = tmp_path / "r610_200.15.6.212.30.bl7"
    image.write_bytes(b"fixture image")
    backup = tmp_path / "current.bak"
    backup.write_bytes(b"fixture backup")
    query = device.query

    def with_unapproved(command):
        if command == "show sysinfo":
            return query(command).replace("Number of APs= 1", "Number of APs= 2")
        return query(command).replace("ruckus# ", "      MAC Address= 00:00:5e:00:53:03\n"
                                                 "      Model= r510\n"
                                                 "      Approved= No\nruckus# ")

    device.query = with_unapproved
    plan = ruckus_maintenance.run(device, "ap", "upgrade", image=image, target="200.15.6.212.30",
                                  current_backup=backup)["plan"]
    assert plan["before"]["ap_models"] == {"00:00:5e:00:53:02": "r610"}
    assert plan["before"]["aps"] == 1

    def upgraded(command):
        return query(command).replace("200.15.6.212 build 27", "200.15.6.212 build 30")

    assert ruckus_maintenance.verify_return(upgraded, plan, seconds=0)["result"] == "returned"
