"""IOS XE SNMP changes through the normal preview, apply and undo paths."""
import asyncio
import hashlib
import json
import re
from types import SimpleNamespace
from uuid import uuid4

import pytest
import api_declarations

from netops_admin import engine, execute, plugin_host
from netops_admin.errors import Rejected
from netops_admin.profiles import find_profile
from test_cisco_identity import SNMP_FIXTURES, IdentityIos, ios_request, ios_runtime, outcome, return_change

cisco_snmp_profile = plugin_host.cisco_layer("plan.cisco_snmp_profile")
vacm = plugin_host.cisco_layer("plan.cisco_snmp_vacm")

CONFIG = (
    "snmp-server group ExamplePeer v3 priv read example-other",
    "snmp-server group ExampleReaders v3 priv read example-read write example-other notify example-other",
    "snmp-server view example-read sysUpTime included",
    "snmp-server view example-read 1.3.6.1.2.1.1.5 excluded",
    "snmp-server view example-other mib-2 included",
)


def fixture(name):
    return (SNMP_FIXTURES / f"iosxe-snmp-{name}-17.18.2.txt").read_text()


class SNMPIos(IdentityIos):
    def __init__(self):
        super().__init__("iolxe")
        self.lines[self.lines.index("end"):self.lines.index("end")] = CONFIG
        self.saved = list(self.lines)
        self.users = fixture("user")
        self.check_answers = {}
        self.notifications = {}

    def _line(self, line, mode):
        if mode[0] == "config":
            body = line.removeprefix("no ")
            fields = body.split()
            if fields[:2] in (["snmp-server", "view"], ["snmp-server", "group"]):
                count = 4 if fields[1] == "view" else 5
                if fields[1] == "group":
                    self.notifications.pop(fields[2], None)
                    if fields[-2] == "notify" and vacm.GENERATED_VIEW.fullmatch(fields[-1]):
                        self.notifications[fields[2]] = fields[-1]
                        line = body = " ".join(fields[:-2])
                prefix = fields[:count]
                index = next((i for i, old in enumerate(self.lines) if old.split()[:count] == prefix),
                             self.lines.index("end"))
                if self.lines[index].split()[:count] == prefix:
                    self.lines.pop(index)
                if line == body:
                    self.lines.insert(index, line)
                return ""
        return super()._line(line, mode)

    def _snmp_groups(self):
        return re.sub(r"(?m)^(groupname: (\S+)[^\n]*\n[^\n]*\n[^\n]*\nnotifyview: )"
                      r"<no notifyview specified>$",
                      lambda match: match[1] + self.notifications.get(match[2], "<no notifyview specified>"),
                      super()._snmp_groups())

    def snmp_answer(self, command):
        if command == "show snmp user":
            return self.users + "\n" + self._snmp_users()
        if command == "show snmp view":
            rows = (fixture("view") + fixture("view-masks")).splitlines()
            shown = {(name, oid): row for row in rows for name, oid, *_ in [row.split()]}
            output = []
            for line in self.lines:
                fields = line.split()
                if fields[:2] == ["snmp-server", "view"]:
                    name, oid, mode = fields[2:]
                    oid = {"1.3.6.1.2.1.1.5": "system.5", "1.3.6.1.2.1.1.*": "system.0",
                           "ifEntry.*.1": "ifEntry.0.1"}.get(oid, oid)
                    row = shown.get((name, oid), f"{name} {oid} - included nonvolatile active")
                    output.append(re.sub(r"\b(?:included|excluded)\b", mode, row))
            return "\n".join(output)
        return None

    def query_status(self, command):
        value = self.snmp_answer(command)
        return (0, value) if value is not None else super().query_status(command)

    def check_query_status(self, command):
        if command in self.check_answers:
            return self.check_answers[command]
        value = self.snmp_answer(command)
        return (0, value) if value is not None else super().check_query_status(command)


@pytest.fixture
def equipment(tmp_path):
    device = SNMPIos()

    def request(**fields):
        fields.setdefault("request_id", f"example-{fields['table']}-{fields['op']}")
        return ios_request(device, **fields)

    return device, ios_runtime(tmp_path, device), "lab-ios", request


def approved(equipment, request):
    _, runtime, name, _ = equipment
    preview = execute.preview(runtime, name, request)
    assert preview["result"] == "ready", preview
    record = execute.apply(runtime, name, request, expected_plan_sha256=preview["plan_sha256"])
    assert record["result"] == "confirmed", outcome(record)
    return record


def test_view_lifecycle(equipment):
    device, runtime, name, request = equipment
    table = "snmp-view"
    create = request(op="create", table=table, key="example-new", changes={"included": ["sysUpTime"]})
    with pytest.raises(Rejected, match="approved preview"):
        execute.apply(runtime, name, create)
    approved(equipment, create)
    record = approved(equipment, request(op="update", table=table, key="example-new",
                                         changes={"included": None, "excluded": ["sysUpTime", "system.5"]}))
    assert record["plan"]["commands"][1:3] == [
        "snmp-server view example-new sysUpTime excluded", "snmp-server view example-new system.5 excluded",
    ]
    return_change(runtime, record)
    assert "snmp-server view example-new sysUpTime included" in device.lines
    approved(equipment, request(op="delete", table=table, key="example-new", changes={}))
    assert all(not line.startswith("snmp-server view example-new ") for line in device.lines)


def test_group_update_restores_level_and_all_bindings(equipment):
    device, runtime, _, request = equipment
    before = device.snapshot()
    record = approved(equipment, request(op="update", table="snmpv3-group", key="ExamplePeer",
                                         changes={"level": "auth", "read-view": "example-read",
                                                  "write-view": "example-other", "notify-view": "example-read"}))
    assert record["plan"]["commands"][1:3] == [
        "snmp-server group ExamplePeer v3 auth read example-read write example-other notify example-read",
        "no snmp-server group ExamplePeer v3 priv",
    ]
    return_change(runtime, record)
    assert sorted(device.snapshot().splitlines()) == sorted(before.splitlines())


@pytest.mark.parametrize(("changes", "code"), [
    ({"auth-pwd-ref": "EXAMPLE_AUTH"}, "snmp_user_keys_unverifiable"),
    ({"group": "ExamplePeer"}, "snmp_user_group_move_unsupported"),
])
def test_user_update_is_refused_before_any_device_write(equipment, changes, code):
    device, runtime, name, request = equipment
    req = request(op="update", table="snmpv3-user", key="example-monitor", changes=changes)
    reply = execute.preview(runtime, name, req)
    assert reply["reason_codes"] == [code], reply
    assert not device.applied_blocks


def test_admin_snmp_group_and_its_view_are_protected(equipment):
    device, runtime, name, request = equipment
    device.users = fixture("user").replace("example-monitor", device.check_credential.login)
    fields = dict(op="update", table="snmp-view", key="example-read",
                  changes={"included": ["sysUpTime", "system.6"]})
    response = execute.preview(runtime, name, request(**fields))
    assert response["reason_codes"] == ["endpoint_impact_required"], response
    protected = request(op="update", table="snmpv3-group", key="ExampleReaders",
                        changes={"notify-view": None})
    response = execute.preview(runtime, name, protected)
    assert response["reason_codes"] == ["snmp_group_in_use"], response
    assert not device.applied_blocks
    record = approved(equipment, request(**fields, endpoint_impact="example-read"))
    return_change(runtime, record)


def test_group_can_clear_optional_views_and_restore_them(equipment):
    device, runtime, _, request = equipment
    before = device.snapshot()
    req = request(op="update", table="snmpv3-group", key="ExampleReaders",
                  changes={"notify-view": None, "write-view": None}, endpoint_impact="ExampleReaders")
    record = approved(equipment, req)
    assert record["plan"]["commands"][1] == "snmp-server group ExampleReaders v3 priv read example-read"
    return_change(runtime, record)
    assert device.snapshot() == before


@pytest.mark.parametrize("answer", ("groupname: ExamplePeer", "Line has invalid autocommand"))
def test_group_readback_refuses_incomplete_or_denied_answers(equipment, answer):
    device, runtime, name, request = equipment
    device.check_answers["show snmp group"] = (0, answer)
    req = request(op="update", table="snmpv3-group", key="ExamplePeer", changes={"level": "noauth"})
    response = execute.preview(runtime, name, req)
    assert response["reason_codes"] == ["snmp_vacm_readback_unverified"], response
    assert not device.applied_blocks


DENIED = 'Line has invalid autocommand "%s"'
SCOPED = ("show running-config | include ^hostname |^snmp-server view example-new( |$)"
          "|^no snmp-server view example-new( |$)")


@pytest.mark.parametrize(("command", "answer", "fields", "code", "reason"), [
    ("show snmp view", DENIED % "show snmp view",
     dict(op="create", table="snmp-view", key="example-new", changes={"included": ["sysUpTime"]}),
     "snmp_vacm_readback_unverified", "the device refused show snmp view to the check account"),
    (SCOPED, DENIED % SCOPED,
     dict(op="create", table="snmp-view", key="example-new", changes={"included": ["sysUpTime"]}),
     "snmp_vacm_readback_unverified", f"the device refused {SCOPED} to the check account"),
    ("show snmp group", DENIED % "show snmp group",
     dict(op="update", table="snmpv3-group", key="ExamplePeer", changes={"level": "noauth"}),
     "snmp_vacm_readback_unverified", "the device refused show snmp group to the check account"),
    ("show snmp group", "groupname: ExamplePeer",
     dict(op="update", table="snmpv3-group", key="ExamplePeer", changes={"level": "noauth"}),
     "snmp_vacm_readback_unverified", "the show snmp group inventory is incomplete"),
    ("show snmp view", "example-read sysUpTime\n --More-- ",
     dict(op="create", table="snmp-view", key="example-new", changes={"included": ["sysUpTime"]}),
     "snmp_vacm_readback_unverified", "the check account did not read show snmp view completely"),
    ("show snmp user", DENIED % "show snmp user",
     dict(op="update", table="snmpv3-group", key="ExamplePeer", changes={"level": "noauth"}),
     "snmp_vacm_readback_unverified", "the device refused show snmp user to the check account"),
    ("show snmp user", DENIED % "show snmp user",
     dict(op="delete", table="snmpv3-user", key="example-monitor", changes={}),
     "secret_readback_unverified", "the device refused show snmp user to the check account"),
    ("show snmp user", "User name: example-monitor",
     dict(op="delete", table="snmpv3-user", key="example-monitor", changes={}),
     "secret_readback_unverified", "the show snmp user inventory is incomplete"),
])
def test_a_refusal_names_the_snmp_command(equipment, command, answer, fields, code, reason):
    device, runtime, name, request = equipment
    device.check_answers[command] = (0, answer)
    response = execute.preview(runtime, name, request(**fields))
    assert (response["reason_codes"], response["reasons"]) == ([code], [reason]), response
    assert not device.applied_blocks


def test_snmp_mcp_routes_requests_and_declares_tool_changes(equipment, monkeypatch):
    from netops_admin import mcp_server
    from test_mcp_server import approved_call, call, fastmcp

    device, runtime, name, _ = equipment
    monkeypatch.setattr(mcp_server, "_CONFIGURATION", runtime.config)
    monkeypatch.setattr(mcp_server, "build_runtime", lambda config: runtime)
    body = {"device": name, "table": "snmp-view", "op": "create", "key": "example-mcp",
            "changes": {"included": ["sysUpTime"]}, "reason": "Verify the scoped SNMP change",
            "user_request": "Create a scoped SNMP view", "request_id": "example-mcp-view-create"}
    missing = call("admin_apply", body)
    assert missing["reason_codes"] == ["snmp_vacm_preview_required"]
    assert not device.applied_blocks
    assert approved_call(body)["result"] == "confirmed"

    # Mandatory: an absent declaration fails; it is part of the image and of the source.
    async def descriptions():
        async with fastmcp.Client(mcp_server.mcp) as client:
            return {tool.name: tool.description for tool in await client.list_tools()}

    # 1.0.16 declared the SNMP change of both descriptions: that very declaration is mandatory ...
    tools = ("admin_preview", "admin_apply")
    api_declarations.check_declared_description_change(SNMP_DECLARATION, tools)
    # ... and a later release may declare a newer text, so the current description must match the most
    # recent declaration of each tool.
    api_declarations.check_tool_descriptions(asyncio.run(descriptions()), tools)


SNMP_DECLARATION = "api-changes-1.0.15-1.0.16.json"


def _declared_tool_digest(directory, name, text, to="1.0.16", key="/description"):
    changes = [{"tool": name, "changed_keys": {key: {"sha256": hashlib.sha256(
        json.dumps(text, ensure_ascii=False).encode()).hexdigest()}}}]
    (directory / ("api-changes-1.0.15-%s.json" % to)).write_text(json.dumps({"to": to, "changes": changes}))


def test_description_comparison_requires_declaration_and_equal_digest(tmp_path):
    tools = ("admin_preview", "admin_apply")
    actual = {"admin_preview": "preview text", "admin_apply": "apply text"}
    with pytest.raises(AssertionError):
        api_declarations.check_tool_descriptions(actual, tools, tmp_path)  # no declaration at all
    _declared_tool_digest(tmp_path, "admin_preview", "preview text")
    with pytest.raises(AssertionError):
        api_declarations.check_tool_descriptions(actual, tools, tmp_path)  # admin_apply not declared
    _declared_tool_digest(tmp_path, "admin_apply", "apply text", to="1.0.17")
    api_declarations.check_tool_descriptions(actual, tools, tmp_path)
    with pytest.raises(AssertionError):
        api_declarations.check_tool_descriptions({**actual, "admin_apply": "changed"}, tools, tmp_path)
    with pytest.raises(AssertionError):
        api_declarations.check_tool_descriptions({"admin_preview": "preview text"}, tools, tmp_path)  # not published
    with pytest.raises(AssertionError):
        api_declarations.check_tool_descriptions(actual, (), tmp_path)  # empty tool list


def test_view_undo_recreates_the_exact_deleted_subtrees(equipment):
    device, runtime, _, request = equipment
    record = approved(equipment, request(op="delete", table="snmp-view", key="example-read", changes={}))
    assert all(not line.startswith("snmp-server view example-read ") for line in device.lines)
    return_change(runtime, record)
    assert set(line for line in device.lines if line.startswith("snmp-server view example-read ")) == {
        "snmp-server view example-read sysUpTime included",
        "snmp-server view example-read 1.3.6.1.2.1.1.5 excluded",
    }


def test_view_cannot_confirm_mismatching_operational_readback(equipment, monkeypatch):
    device, runtime, name, request = equipment
    native = device.check_query_status

    def incomplete_after_write(command):
        rc, output = native(command)
        if command == "show snmp view":
            output = "\n".join(line for line in output.splitlines() if not line.startswith("example-new "))
        return rc, output

    monkeypatch.setattr(device, "check_query_status", incomplete_after_write)
    req = request(op="create", table="snmp-view", key="example-new", changes={"included": ["sysUpTime"]})
    preview = execute.preview(runtime, name, req)
    assert preview["result"] == "ready", preview
    record = execute.apply(runtime, name, req, expected_plan_sha256=preview["plan_sha256"])
    assert record["result"] == "reverted", outcome(record)
    assert not any(line.startswith("snmp-server view example-new ") for line in device.lines)


def test_view_verifies_the_native_wildcard_masks(equipment, monkeypatch):
    device, runtime, name, request = equipment
    changes = {"included": ["ifEntry.*.1"], "excluded": ["1.3.6.1.2.1.1.*"]}
    create = request(op="create", table="snmp-view", key="example-new", changes=changes)
    record = approved(equipment, create)
    assert record["plan"]["firmware_support"]["status"] == "tested"

    current = device.check_query_status

    # A symbolic label does not identify its prefix length independently.
    # A numeric OID has a known absolute wildcard position.
    def wrong_numeric_mask(command):
        rc, output = current(command)
        return (rc, output.replace("system.0 FE", "system.0 FD")
                if command == "show snmp view" else output)

    delete = request(op="delete", table="snmp-view", key="example-new", changes={})
    with monkeypatch.context() as patch:
        patch.setattr(device, "check_query_status", wrong_numeric_mask)
        response = execute.preview(runtime, name, delete)
        assert response["reason_codes"] == ["snmp_vacm_readback_unverified"], response
    return_change(runtime, record)


@pytest.fixture
def trap_equipment(equipment):
    device, _, _, _ = equipment
    device.lines = [line for line in device.lines if line not in CONFIG]
    device.lines[device.lines.index("end"):device.lines.index("end")] = fixture("trap-config").splitlines()
    device.saved = list(device.lines)
    observed = fixture("trap-group")
    generated = re.search(r"notifyview: (\*tv\.\S+)", observed)[1]
    device.notifications["ExampleReaders"] = generated
    assert vacm.groups(device._snmp_groups()) == vacm.groups(observed)
    return equipment, generated


@pytest.mark.parametrize("configured", (False, True))
def test_create_user_in_group_with_trap_host(trap_equipment, configured):
    equipment, generated = trap_equipment
    device, _, _, request = equipment
    if configured:
        line = "snmp-server group ExampleReaders v3 priv read example-read"
        device.lines[device.lines.index(line)] = f"{line} notify {generated}"
        device.saved = list(device.lines)
    device.vault = {"DEMO_AUTH": uuid4().hex, "DEMO_PRIV": uuid4().hex}
    approved(equipment, request(op="create", table="snmpv3-user", key="example-new",
                                changes={"group": "ExampleReaders", "auth-pwd-ref": "DEMO_AUTH",
                                         "priv-pwd-ref": "DEMO_PRIV"}))
    assert device.snmp_users["example-new"] == "ExampleReaders"
    assert device.notifications["ExampleReaders"] == generated


def test_group_rollback_without_generated_binding_is_unverified(trap_equipment, monkeypatch):
    equipment, _ = trap_equipment
    device, runtime, name, request = equipment
    native_apply = device.apply

    def apply_losing_notify(steps, spec):
        accepted = native_apply(steps, spec)
        if any(isinstance(line, str) and line.startswith("snmp-server group ExampleReaders ") for line in steps):
            device.notifications.pop("ExampleReaders", None)
        return accepted

    monkeypatch.setattr(device, "apply", apply_losing_notify)
    req = request(op="update", table="snmpv3-group", key="ExampleReaders",
                  changes={"read-view": "Example-read"}, endpoint_impact="ExampleReaders")
    preview = execute.preview(runtime, name, req)
    assert preview["result"] == "ready"
    record = execute.apply(runtime, name, req, expected_plan_sha256=preview["plan_sha256"])
    assert record["result"] == "unknown", outcome(record)
    assert "snmp-server group ExampleReaders v3 priv read example-read" in device.lines


def test_group_approval_binds_the_generated_notification(trap_equipment):
    equipment, _ = trap_equipment
    device, runtime, name, request = equipment
    req = request(op="update", table="snmpv3-group", key="ExampleReaders",
                  changes={"read-view": "Example-read"}, endpoint_impact="ExampleReaders")
    preview = execute.preview(runtime, name, req)
    assert preview["result"] == "ready"
    device.notifications.clear()
    with pytest.raises(Rejected, match="plan"):
        execute.apply(runtime, name, req, expected_plan_sha256=preview["plan_sha256"])
    assert not device.applied_blocks


def test_group_keeps_generated_notify_on_update_and_undo(trap_equipment):
    equipment, generated = trap_equipment
    device, runtime, name, request = equipment
    original = device.snapshot()
    fields = dict(op="update", table="snmpv3-group", key="ExampleReaders",
                  changes={"read-view": "Example-read"})
    assert execute.preview(runtime, name, request(**fields))["reason_codes"] == ["endpoint_impact_required"]
    with pytest.raises(Rejected, match="endpoint_impact must explicitly name"):
        request(**fields, endpoint_impact="examplereaders")
    for value in (None, "Example-read"):
        req = request(**{**fields, "changes": {"notify-view": value}}, endpoint_impact="ExampleReaders")
        assert execute.preview(runtime, name, req)["reason_codes"] == ["snmp_group_notify_generated"]
    assert not device.applied_blocks
    record = approved(equipment, request(**fields, endpoint_impact="ExampleReaders"))
    assert record["plan"]["commands"][1].endswith("read Example-read notify " + generated)
    assert device.notifications["ExampleReaders"] == generated
    return_change(runtime, record)
    assert device.snapshot() == original
    assert device.notifications["ExampleReaders"] == generated


def test_delete_unused_group_with_generated_notify_and_recreate_it(trap_equipment):
    equipment, generated = trap_equipment
    device, runtime, _, request = equipment
    device.users = ""
    device.lines = [line for line in device.lines if not line.startswith("snmp-server host ")]
    device.saved = list(device.lines)
    record = approved(equipment, request(op="delete", table="snmpv3-group", key="ExampleReaders", changes={}))
    assert "ExampleReaders" not in device.notifications
    assert "snmp-server group examplereaders v3 priv read Example-read" in device.lines
    return_change(runtime, record)
    assert device.notifications["ExampleReaders"] == generated


def test_explicit_running_form_has_separate_generated_field(trap_equipment):
    equipment, generated = trap_equipment
    device, _, _, request = equipment
    old = "snmp-server group ExampleReaders v3 priv read example-read"
    device.lines[device.lines.index(old)] = f"{old} notify {generated}"
    plan = engine.build_plan("iosxe", device.snapshot().encode(),
                             request(op="update", table="snmpv3-group", key="ExampleReaders",
                                     changes={"read-view": "Example-read"}), firmware="17.18.2")
    assert plan["predicted"]["before"] == {"read-view": "example-read", "generated-notify": generated}
    assert plan["commands"][1].endswith("read Example-read notify " + generated)


def test_view_uses_exact_name_even_with_case_peer(trap_equipment):
    equipment, _ = trap_equipment
    device, runtime, name, request = equipment
    record = approved(equipment, request(op="update", table="snmp-view", key="Example-read",
                                         changes={"included": ["sysUpTime"]}))
    assert "snmp-server view example-read sysUpTime included" in device.lines
    return_change(runtime, record)
    req = request(op="update", table="snmp-view", key="EXAMPLE-READ", changes={"included": ["iso"]},
                  request_id="example-view-wrong-case")
    reply = execute.preview(runtime, name, req)
    assert reply["reason_codes"] == ["snmp_vacm_scope_unsupported"]
    assert any("differs only in letter case" in reason for reason in reply["reasons"])


@pytest.mark.parametrize(("table", "key", "changes", "command"), (
    ("snmp-view", "example-new", {"included": ["iso"]}, "show snmp view"),
    ("snmpv3-group", "ExampleNew", {"read-view": "example-read"}, "show snmp group"),
))
def test_disabled_agent_has_a_distinct_reason(equipment, monkeypatch, table, key, changes, command):
    device, runtime, name, request = equipment
    query = device.query_status
    monkeypatch.setattr(device, "query_status",
                        lambda cmd: (0, "%SNMP agent not enabled") if cmd == command else query(cmd))
    reply = execute.preview(runtime, name, request(op="create", table=table, key=key, changes=changes))
    assert reply["reason_codes"] == ["snmp_agent_disabled"]
    assert not device.applied_blocks


def test_user_update_guard_accepts_other_request_shapes():
    cisco_snmp_profile.reject_user_update("iosxe", SimpleNamespace(op="update"))
    with pytest.raises(Rejected, match="requires a supported operation"):
        cisco_snmp_profile.reject_user_update("iosxe", SimpleNamespace(op="update", table="snmpv3-user"))


def test_oid_canonical_string_is_accepted_only_for_undo():
    profile = find_profile("iosxe", "snmp-view", "17.18.2")
    changes = {"included": "ifEntry.*.1 sysUpTime"}
    assert engine.canonical_changes(profile, changes, undo=True) == changes
    with pytest.raises(Rejected, match="list of distinct"):
        engine.canonical_changes(profile, changes)


def test_the_snmp_declaration_must_declare_the_description_change_of_both_tools(tmp_path):
    tools = ("admin_preview", "admin_apply")
    with pytest.raises(AssertionError):
        api_declarations.check_declared_description_change(SNMP_DECLARATION, tools, tmp_path)  # file absent
    document = {"to": "1.0.16", "changes": [
        {"tool": "admin_preview", "changed_keys": {"/description": {"sha256": "0" * 64}}},
        {"tool": "admin_apply", "changed_keys": {"/description": {"sha256": "0" * 64}}}]}
    (tmp_path / SNMP_DECLARATION).write_text(json.dumps(document))
    api_declarations.check_declared_description_change(SNMP_DECLARATION, tools, tmp_path)
    for dropped in range(2):  # the change of either tool removed from the declaration
        changes = [item for index, item in enumerate(document["changes"]) if index != dropped]
        (tmp_path / SNMP_DECLARATION).write_text(json.dumps({"to": "1.0.16", "changes": changes}))
        with pytest.raises(AssertionError):
            api_declarations.check_declared_description_change(SNMP_DECLARATION, tools, tmp_path)
    document["changes"][0]["changed_keys"] = {"/inputSchema": {"sha256": "0" * 64}}  # another key, not the description
    (tmp_path / SNMP_DECLARATION).write_text(json.dumps(document))
    with pytest.raises(AssertionError):
        api_declarations.check_declared_description_change(SNMP_DECLARATION, tools, tmp_path)
