"""Management table planning and independent FortiOS readbacks.

The synthetic CLI snippets use the structure of the FortiOS 7.6 CLI reference.
The event fields use the configuration event form emitted by FortiOS.
"""
from netops_core import api as plugin_api
import hashlib
import json
import re
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace

import pytest

from fake_fortios_af34 import FakeFortiOSAF34
from fake_fortios_tables import Table
from test_af34_secrets import Crash, everything, keyed_enrollment, steps
from test_fortios_tables_registry import runtime_for  # noqa: F401 (fixture)

from netops_admin import access, engine, execute, mcp_server, plugin_host, prediction
from netops_core.plugins.ft.plan import fortios, fortios_tab_admin as management
from netops_admin.fortinet_execution import exec_fortios
from netops_admin.errors import Rejected
from netops_admin.request import parse_request

FIRMWARE = "7.6.8 build3744"
KEY = "managed-object"
BASE = """#config-version=FGT60F-7.6.8-FW-build3744-260929:opmode=0:vdom=0:user=operator
config system admin
    edit "operator"
        set accprofile "super_admin"
    next
    edit "reviewer"
        set accprofile "super_admin_readonly"
    next
end
config system accprofile
    edit "limited-access"
        set sysgrp read
    next
end
config system api-user
end
"""


def create_request(table, changes):
    return parse_request(json.dumps({"table": table, "op": "create", "key": KEY, "changes": changes,
                                     "endpoint_impact": KEY, "reason": "Set up an approved object",
                                     "user_request": "Set up an approved object", "request_id": "test-create"}).encode())


@pytest.mark.parametrize(("table", "changes"), [
    (management.PROFILE_TABLE, {"sysgrp": "read"}),
    (management.API_TABLE, {"accprofile": "limited-access", "trusted-ipv4": "192.0.2.50"}),
])
def test_management_plan_predicts_create_and_has_device_inverse(table, changes):
    plan = engine.build_plan("fortios", BASE.encode(), create_request(table, changes), firmware=FIRMWARE)
    assert plan["predicted"]["after"] == changes
    assert any(line.strip() == f'delete "{KEY}"' for line in plan["inverse"])
    actual = prediction.snapshot_after(BASE, plan)
    assert engine.verify(plan, actual.encode(), expect="after")["result"] == "match"


def test_api_user_with_a_token_is_refused_before_any_inverse_can_be_built():
    body = BASE.replace("config system api-user\nend", """config system api-user
    edit "managed-object"
        set accprofile "limited-access"
        set api-key ENC redacted-fixture
        config trusthost
            edit 1
                set ipv4-trusthost 192.0.2.50 255.255.255.255
            next
        end
    next
end""")
    req = parse_request(json.dumps({"table": management.API_TABLE, "op": "delete", "key": KEY, "changes": {},
                                    "endpoint_impact": KEY, "reason": "Remove an account",
                                    "user_request": "Remove an account", "request_id": "test-delete"}).encode())
    with pytest.raises(Rejected, match="api-key") as refusal:
        engine.build_plan("fortios", body.encode(), req, firmware=FIRMWARE)
    assert "redacted-fixture" not in str(refusal.value)


def test_api_user_trusted_host_update_predicts_and_restores_the_original_slot():
    table = management.API_TABLE
    before = {"accprofile": "limited-access", "trusted-ipv4": "192.0.2.50"}
    created = engine.build_plan("fortios", BASE.encode(), create_request(table, before), firmware=FIRMWARE)
    snapshot = prediction.snapshot_after(BASE, created)
    update = parse_request(json.dumps({
        "table": table, "op": "update", "key": KEY, "changes": {"trusted-ipv4": "192.0.2.51"},
        "endpoint_impact": KEY, "reason": "Move the trusted host", "user_request": "Move the trusted host",
        "request_id": "test-update",
    }).encode())
    plan = engine.build_plan("fortios", snapshot.encode(), update, firmware=FIRMWARE)
    assert plan["predicted"]["before"] == before
    assert plan["predicted"]["after"] == {**before, "trusted-ipv4": "192.0.2.51"}
    assert any("192.0.2.50 255.255.255.255" in line for line in plan["inverse"])
    after = prediction.snapshot_after(snapshot, plan)
    assert engine.verify(plan, after.encode(), expect="after")["result"] == "match"


def test_live_api_checksums_are_bound_and_accepted_by_plan_verification():
    changes = {"accprofile": "limited-access", "trusted-ipv4": "192.0.2.50"}
    plan = engine.build_plan("fortios", BASE.encode(), create_request(management.API_TABLE, changes), firmware=FIRMWARE)
    plan.update(api_checksum="a" * 64, api_return_checksum="b" * 64)
    plan["plan_sha256"] = engine.plan_digest(plan)
    assert engine.verify(plan, BASE.encode(), expect="before")["result"] == "match"
    edited = dict(plan, api_return_checksum="c" * 64)
    assert engine.plan_digest(edited) != plan["plan_sha256"]
    with pytest.raises(Rejected, match="API administrator checksums"):
        engine.verify(dict(plan, api_checksum="invalid"), BASE.encode(), expect="before")


def test_api_before_state_uses_the_held_write_session():
    plan = {"table": management.API_TABLE, "key": KEY}
    seen = []

    def writer_query(command):
        seen.append(command)
        return 0, f"""config system api-user
    edit "{KEY}"
        set accprofile "limited-access"
        config trusthost
            edit 1
                set ipv4-trusthost 192.0.2.50 255.255.255.255
            next
        end
    next
end
"""

    access = SimpleNamespace(query_status=writer_query)
    assert exec_fortios.observe(access, plan, before=True) == {
        "accprofile": "limited-access", "trusted-ipv4": "192.0.2.50"
    }
    assert seen == [f'show system api-user "{KEY}"']


class Channel:
    credential = SimpleNamespace(login="operator")

    def __init__(self, log, checksum="before"):
        self.log = log
        self.checksum = checksum

    def check_query_status(self, command):
        return 0, self.log if command == "execute log display" else ""


def log(*events):
    lines = [f"{len(events)} logs returned."]
    for tick, (key, action, actor) in enumerate(events, 1760101000123456000):
        lines.append(f'{len(lines)}: date=2025-10-10 eventtime={tick} user="{actor}" '
                     f'cfgpath="system.api-user" cfgobj="{key}" action="{action}"')
    return "\n".join(lines)


def test_api_verification_needs_one_matching_event_and_a_changed_checksum(monkeypatch):
    prior = ("older-account", "Delete", "operator")
    matching = (KEY, "Add", "operator")
    other = ("other-account", "Add", "operator")
    access = Channel(log(prior))
    plan = {"key": KEY, "op": "create", "api_checksum": "before"}
    before = management.api_events(access)
    monkeypatch.setattr(plugin_host.native("admin.fortios_tab_admin"), "api_checksum", lambda channel: channel.checksum)
    access.log = log(prior, matching)
    with pytest.raises(plugin_api.Rejected, match="checksum"):
        management.verify_api_change(access, plan, before)
    access.checksum = "changed"
    management.verify_api_change(access, plan, before)
    access.log = log(prior, matching, other)
    with pytest.raises(plugin_api.Rejected, match="event"):
        management.verify_api_change(access, plan, before)
    access.log = log(matching)
    with pytest.raises(plugin_api.Rejected, match="no longer covers"):
        management.verify_api_change(access, plan, before)


def test_api_undo_checks_exact_config_return(monkeypatch):
    access = Channel(log((KEY, "Delete", "operator")), checksum="changed")
    monkeypatch.setattr(plugin_host.native("admin.fortios_tab_admin"), "api_checksum", lambda channel: channel.checksum)
    plan = {"key": KEY, "op": "delete", "api_checksum": "current", "api_return_checksum": "original"}
    with pytest.raises(plugin_api.Rejected, match="checksum"):
        management.verify_api_change(access, plan, {})
    access.checksum = "original"
    management.verify_api_change(access, plan, {})


def test_scheduled_event_without_user_is_a_cursor_without_confirming_a_write(monkeypatch):
    automated = log((KEY, "Delete", "operator")).replace(' user="operator"', "")
    access = Channel(automated, checksum="original")
    before = management.api_events(access)
    assert list(before.values()) == [(KEY, "Delete", None)]
    plan = {"key": KEY, "op": "delete", "api_checksum": "current"}
    monkeypatch.setattr(plugin_host.native("admin.fortios_tab_admin"), "api_checksum", lambda channel: channel.checksum)
    with pytest.raises(plugin_api.Rejected, match="event"):
        management.verify_api_change(access, plan, {})


def test_admin_fingerprints_accept_the_builtin_readonly_profile_omitted_from_the_table():
    admins = BASE[BASE.index("config system admin"):BASE.index("config system accprofile")]
    with pytest.raises(plugin_api.Rejected, match="super_admin_readonly"):
        fortios.admin_fingerprint(admins, BASE, immutable_profiles=("super_admin",))
    digest = fortios.admin_fingerprint(admins, BASE, immutable_profiles=fortios.BUILTIN_ADMIN_PROFILES)
    assert len(digest) == 64
    with pytest.raises(plugin_api.Rejected, match="other-profile"):
        fortios.admin_fingerprint(admins.replace("super_admin_readonly", "other-profile"), BASE,
                                  immutable_profiles=fortios.BUILTIN_ADMIN_PROFILES)


INVENTORY = Path(__file__).parent / "fixtures" / "fortios_7_6_8_e15" / "accprofile-readonly.txt"
TEST_PROFILE = "limited-access"
EDITABLE_PROFILE = "editable-access"
WRITE_PASSWORD = "fixture-password"


class ManagementFortiOS(FakeFortiOSAF34):
    def __init__(self):
        super().__init__()
        self.admins = [self.credential.login, self.check_credential.login]
        self.admin_extra = ""
        self.tables[management.API_TABLE] = Table(children=("trusthost",), print_empty=True,
                                                   quoted_names=("accprofile",))
        self.api_events = []
        self.concurrent = False
        self.fail_api_event_read = False

    def admins_text(self):
        return BASE.split("config system accprofile", 1)[0].split("\n", 1)[1].replace(
            '"operator"', f'"{self.credential.login}"').replace(
            '"reviewer"', f'"{self.check_credential.login}"').removesuffix("end\n") + self.admin_extra + "end\n"

    def profiles_text(self):
        extra = "".join(f'    edit "{name}"\n        set fwgrp read\n    next\n'
                        for name in (TEST_PROFILE, EDITABLE_PROFILE))
        return INVENTORY.read_text().removesuffix("end\n") + extra + "end\n"

    def snapshot(self):
        text = re.sub(r"(?ms)^config system admin\n.*?^end\n", lambda _: self.admins_text(), super().snapshot())
        return text + self.profiles_text()

    def query(self, command):
        if command == "show system admin":
            return self.admins_text()
        if command == "show system accprofile":
            return self.profiles_text()
        if command == "get log memory setting":
            return "status : enable\n"
        if command == "show system api-user":
            return "\n".join(self.table_lines(management.API_TABLE)) + "\n"
        return super().query(command)

    def check_query(self, command):
        if command in ("show system admin", "show system accprofile"):
            return self.query(command)
        if command.startswith("execute log filter "):
            return ""
        if command == "execute log display":
            if self.fail_api_event_read and self.stitches:
                raise ConnectionError("the check session closed while reading configuration events")
            return log(*self.api_events)
        return super().check_query(command)

    def own_query(self, command, check=False):
        if command.startswith("show system accprofile "):
            key = fortios.l1_fortios.tokenize(command)[-1]
            stanza = re.search(r'(?ms)^    edit "' + re.escape(key) + r'"\n.*?^    next\n', self.profiles_text())
            if stanza is None:
                return "entry is not found in table\n"
            return f"config system accprofile\n{stanza[0]}end\n"
        return super().own_query(command, check)

    def diagnose_query(self, command):
        if command != management.API_CHECKSUM:
            return super().diagnose_query(command)
        accounts = self.tables[management.API_TABLE].objects
        if self.concurrent and self.stitches:
            self.concurrent = False
            accounts[KEY]["attrs"]["comments"] = "concurrent comment"
        return "\n".join(hashlib.md5(json.dumps(row, sort_keys=True).encode(), usedforsecurity=False).hexdigest()
                         for row in accounts.values())

    def _run(self, lines, automatic=False):
        if lines[0].strip() != "config " + management.API_TABLE:
            return super()._run(lines, automatic)
        verb, key = fortios.l1_fortios.tokenize(lines[1].strip())
        exists = key in self.tables[management.API_TABLE].objects
        action = "Delete" if verb == "delete" else ("Edit" if exists else "Add")
        count = super()._run(lines, automatic)
        self.api_events.append((key, action, self.credential.login))
        return count

    def api_account(self, key, **attrs):
        self.tables[management.API_TABLE].objects[key] = {
            "attrs": {"accprofile": TEST_PROFILE, **attrs},
            "children": {"trusthost": {"1": {"ipv4-trusthost": "192.0.2.50 255.255.255.255"}}},
        }


@pytest.fixture
def management_lab(runtime_for, tmp_path, monkeypatch):
    def start(device):
        runtime = runtime_for(tmp_path, device)
        configured = runtime.config.devices["lab"]
        runtime.config = replace(runtime.config, mcp_undo=True, devices={"lab": replace(
            configured, accounts=tuple(device.admins),
            opt_in=(*configured.opt_in, management.PROFILE_TABLE, management.API_TABLE))})
        runtime.accesses = []

        def remember(configured):
            held = access.DeviceAccess(configured)
            runtime.accesses.append(held)
            return held

        runtime.access_factory = execute._keyed(remember, runtime.store)
        keyed_enrollment(runtime)
        monkeypatch.setattr(mcp_server, "_CONFIGURATION", runtime.config)
        monkeypatch.setattr(mcp_server, "build_runtime", lambda config: runtime)
        monkeypatch.setattr(access.DeviceAccess, "space_fortios_login", lambda self, **kwargs: None)
        return runtime

    return start


def api_request(*, op="update", request_id="management-api", changes=None, impact=KEY):
    return dict(device="lab", table=management.API_TABLE, op=op, key=KEY, endpoint_impact=impact,
                changes={"comments": "approved comment"} if changes is None else changes,
                request_id=request_id, reason="Review the API account", user_request="Maintain the API account")


@pytest.mark.parametrize(("table", "attribute"), [
    ("system admin", f'accprofile "{TEST_PROFILE}"'),
    ("system api-user", f'accprofile "{TEST_PROFILE}"'),
    ("system sso-admin", f'accprofile "{TEST_PROFILE}"'),
    ("system sso-forticloud-admin", f'accprofile "{TEST_PROFILE}"'),
    ("system admin", "accprofile-override enable"),
])
@pytest.mark.parametrize("op", ["update", "delete"])
def test_access_profile_refuses_configured_references_and_remote_override(management_lab, table, attribute, op):
    device = ManagementFortiOS()
    stanza = f'    edit "remote-operator"\n        set {attribute}\n    next\n'
    if table == "system admin":
        device.admins.append("remote-operator")
        profile = "" if attribute.startswith("accprofile ") else '        set accprofile "super_admin"\n'
        device.admin_extra = stanza.replace('    next\n', profile + '    next\n')
    elif table == management.API_TABLE:
        device.api_account("remote-operator")
    else:
        device.snapshot_extra = [f"config {table}", *stanza.splitlines(), "end"]
    runtime = management_lab(device)
    refused = mcp_server.admin_preview(**dict(api_request(op=op, changes={"fwgrp": "read-write"} if op == "update"
                                                          else {}),
                                             table=management.PROFILE_TABLE, key=TEST_PROFILE,
                                             endpoint_impact=TEST_PROFILE))
    assert refused["reason_codes"] == ["fortios_admin_scope"], refused
    expected = "RADIUS or TACACS" if "override" in attribute else "referenced"
    assert expected in " ".join(refused["reasons"])
    assert not runtime.lab.device.applied_blocks


@pytest.mark.parametrize("op", ["create", "update", "delete"])
def test_live_readonly_profile_inventory_and_impact_for_both_management_tables(management_lab, op):
    device = ManagementFortiOS()
    if op != "create":
        device.api_account(KEY)
    runtime = management_lab(device)
    assert "super_admin_readonly" not in fortios.parse_snapshot(INVENTORY.read_text()).sub[
        management.PROFILE_TABLE].entries
    api_changes = {"accprofile": TEST_PROFILE, "trusted-ipv4": "192.0.2.50"}
    profile_key = "new-profile" if op == "create" else EDITABLE_PROFILE
    for fields in (api_request(op=op, changes={"create": api_changes, "update": None, "delete": {}}[op]),
                   dict(api_request(op=op, changes={} if op == "delete" else {"fwgrp": "read-write"}),
                        table=management.PROFILE_TABLE, key=profile_key, endpoint_impact=profile_key)):
        refused = mcp_server.admin_preview(**dict(fields, endpoint_impact=None))
        assert refused["reason_codes"] == ["endpoint_impact_required"], refused
        wrong = mcp_server.admin_preview(**dict(fields, endpoint_impact="other-object"))
        assert wrong["result"] == "rejected" and "endpoint_impact" in " ".join(wrong["reasons"]), wrong
        request = replace(parse_request(json.dumps(fields).encode()), endpoint_impact="other-object")
        refused = execute.preview(runtime, "lab", request)
        assert refused["reason_codes"] == ["endpoint_impact_required"], refused
        ready = mcp_server.admin_preview(**fields)
        assert ready["result"] == "ready", ready
    assert not runtime.lab.device.applied_blocks


@pytest.mark.parametrize("op", ["update", "delete"])
@pytest.mark.parametrize(("attribute", "value"), [
    ("api-key", "ENC SYNTHETIC-CANARY"), ("peer-auth", "enable"), ("schedule", "work-hours"),
    ("cors-allow-origin", "https://example.invalid"),
])
def test_api_secret_or_unmanaged_fields_refuse_before_write(management_lab, tmp_path, op, attribute, value):
    device = ManagementFortiOS()
    device.api_account(KEY, **{attribute: value})
    runtime = management_lab(device)
    request = api_request(op=op, changes={} if op == "delete" else None)
    refused = mcp_server.admin_preview(**request)
    assert refused["result"] == "rejected", refused
    if attribute == "api-key":
        assert refused["reason_codes"] == ["fortios_redacted_in_plan"], refused
        assert "SYNTHETIC-CANARY" not in everything(runtime, tmp_path, refused)
    assert not runtime.lab.device.applied_blocks


def test_api_keeps_a_concurrent_change_when_prewrite_checksum_differs(management_lab):
    device = ManagementFortiOS()
    device.api_account(KEY)
    device.concurrent = True
    runtime = management_lab(device)
    request = api_request()
    preview = mcp_server.admin_preview(**request)
    assert preview["result"] == "ready", preview
    result = mcp_server.admin_apply(**request, expected_plan_sha256=preview["plan_sha256"])
    stored = runtime.store.operation(result["change_id"])
    assert result["reason_codes"] == ["plan_changed"], result
    assert "starting_state_changed" in steps(stored)
    actual = runtime.lab.device
    assert not actual.stitches and not actual.actions and not actual.triggers
    assert actual.tables[management.API_TABLE].objects[KEY]["attrs"]["comments"] == "concurrent comment"
    assert not actual.api_events


def test_api_disarms_the_safeguard_when_the_event_read_loses_its_session(management_lab):
    device = ManagementFortiOS()
    device.api_account(KEY)
    device.fail_api_event_read = True
    runtime = management_lab(device)
    request = api_request()
    preview = mcp_server.admin_preview(**request)
    assert preview["result"] == "ready", preview
    result = mcp_server.admin_apply(**request, expected_plan_sha256=preview["plan_sha256"])
    assert result["result"] == "rejected", result
    assert result["reason_codes"] == [management.MANAGEMENT_READBACK], result
    stored = runtime.store.operation(result["change_id"])
    assert "change_start" not in steps(stored)
    assert "safeguard_removed" in steps(stored)
    actual = runtime.lab.device
    assert not actual.stitches and not actual.actions and not actual.triggers
    assert actual.tables[management.API_TABLE].objects == device.tables[management.API_TABLE].objects
    assert not actual.api_events


@pytest.mark.parametrize("expired", [False, True])
def test_api_recovery_distinguishes_disarming_before_expiry_from_a_possible_inverse(management_lab, monkeypatch,
                                                                                    expired):
    device = ManagementFortiOS()
    device.api_account(KEY)
    runtime = management_lab(device)
    request = api_request()
    preview = mcp_server.admin_preview(**request)
    assert preview["result"] == "ready", preview
    step = execute._step

    def interrupt(runtime, record, name, detail=None):
        if name == "change_start":
            raise Crash()
        return step(runtime, record, name, detail)

    with monkeypatch.context() as patch:
        patch.setattr(execute, "_step", interrupt)
        with pytest.raises(Crash):
            mcp_server.admin_apply(**request, expected_plan_sha256=preview["plan_sha256"])
    running, = runtime.store.running("lab")
    assert "safeguard_verified" in steps(running) and "change_start" not in steps(running)
    actual = runtime.lab.device
    actual.tables[management.API_TABLE].objects[KEY]["attrs"]["comments"] = "concurrent comment"
    runtime.lab.store(actual)
    duration = runtime.config.devices["lab"].safeguard_seconds
    runtime.lab.advance(duration + 1 if expired else duration - 1)

    result, = execute.recover(runtime, "lab")
    actual = runtime.lab.device
    assert "change_start" not in steps(result)
    assert "safeguard_removed" in steps(result)
    assert not actual.stitches and not actual.actions and not actual.triggers
    attrs = actual.tables[management.API_TABLE].objects[KEY]["attrs"]
    if expired:
        assert result["result"] == "unknown", result
        assert result["reason_codes"] == ["fortios_api_safeguard_expiry_unverified"]
        assert "inspect" in result["reason"] and result["device_blocked"]
        assert "comments" not in attrs and len(actual.api_events) == 1
    else:
        assert result["result"] == "rejected", result
        assert result["reason_codes"] == ["interrupted_before_mutation"]
        assert attrs["comments"] == "concurrent comment" and not actual.api_events


@pytest.mark.parametrize("foreign", [False, True])
def test_api_undo_checks_entire_verified_after_checksum_before_write(management_lab, foreign):
    device = ManagementFortiOS()
    device.api_account(KEY)
    runtime = management_lab(device)
    request = api_request()
    preview = mcp_server.admin_preview(**request)
    assert preview["result"] == "ready", preview
    result = mcp_server.admin_apply(**request, expected_plan_sha256=preview["plan_sha256"])
    stored = runtime.store.operation(result["change_id"])
    assert result["result"] == "confirmed", steps(stored)
    assert len(stored["api_after_checksum"]) == 64
    if foreign:
        actual = runtime.lab.device
        actual.api_account("added-by-another-admin")
        runtime.lab.store(actual)
    else:
        before = mcp_server.admin_undo_preview(result["change_id"], "Restore the prior comment")
        assert before["result"] == "ready", before
        back = mcp_server.admin_undo(result["change_id"], "Restore the prior comment", before["plan_sha256"])
        assert back["result"] == "confirmed", back
        return
    before = len(runtime.lab.device.applied_blocks)
    refusal = mcp_server.admin_undo_preview(result["change_id"], "Restore the prior comment")
    assert refusal["reason_codes"] == ["plan_changed"], refusal
    assert len(runtime.lab.device.applied_blocks) == before


def test_api_password_refusal_keeps_the_response_out_of_mcp_and_journal(management_lab, tmp_path, monkeypatch):
    device = ManagementFortiOS()
    device.api_account(KEY)
    device.api_password_dialog = device.api_password_refusal = True
    runtime = management_lab(device)
    sent, errors = [], []
    real_apply = access.DeviceAccess.apply

    def observe_failure(self, commands, spec):
        try:
            return real_apply(self, commands, spec)
        except access.AccessError as exc:
            errors.append(str(exc))
            raise

    monkeypatch.setattr(access.DeviceAccess, "apply", observe_failure)
    monkeypatch.setattr(access.DeviceAccess, "line_sent", lambda self, *args: sent.append(args))
    request = api_request()
    preview = mcp_server.admin_preview(**request)
    assert preview["result"] == "ready", preview
    result = mcp_server.admin_apply(**request, expected_plan_sha256=preview["plan_sha256"])
    assert result["result"] != "confirmed", result
    assert any(row[0] == "password" for row in map(json.loads, (runtime.lab.directory / "events").read_text().splitlines()))
    assert sent and errors
    assert WRITE_PASSWORD not in everything(runtime, tmp_path, preview, result, sent, errors)
