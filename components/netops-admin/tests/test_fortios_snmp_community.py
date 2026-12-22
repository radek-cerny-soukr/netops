"""SNMPv2c over the MCP, plan engine and the production SSH session."""
from dataclasses import replace
from pathlib import Path

import pytest
from fake_fortios_e15 import COMMUNITY, FakeFortiOSE15
from test_af34_secrets import ask, keyed_enrollment, lab, no_canary, steps  # noqa: F401
from test_fortios_tables_registry import runtime_for  # noqa: F401

from netops_admin import plugin_host
from netops_core.plugins.ft.plan import fortios_tables, fortios_tab_snmp as snmp
from netops_core.api import Rejected
from netops_admin import access, execute, mcp_server, profiles
from netops_core.plugins.ft.disclosure import fortios_redact
from netops_core.plugins.ft.plan import fortios_secrets
from netops_admin.fortinet_execution import exec_fortios

ID = "927"
VALUE = "v2c-CANARY-2D8Qph65jz"
SLOT = "SNMP_COMMUNITY"
CREATE = {"name-ref": SLOT, "status": "disable"}
REASON = "Remove the test community"
FIXTURE = Path(__file__).parent / "fixtures" / "fortios_7_6_8_e15" / "snmp-community.txt"


def with_write_profile():
    device = FakeFortiOSE15()
    device.write_profile = ("super_admin", {})
    return device


def existing(*, hosts=None):
    device = with_write_profile()
    device.tables[COMMUNITY].objects[ID] = {
        "attrs": {"name": VALUE, "status": "disable", "query-v1-status": "disable", "trap-v1-status": "disable"},
        "children": {"hosts": hosts or {}},
    }
    return device


def test_mcp_create_update_and_remove_keep_the_name_out_of_all_results(lab, tmp_path, monkeypatch):
    runtime = lab(with_write_profile(), entries={SLOT: VALUE})
    runtime.config = replace(runtime.config, mcp_undo=True)
    keyed_enrollment(runtime)
    monkeypatch.setattr(mcp_server, "_CONFIGURATION", runtime.config)
    monkeypatch.setattr(mcp_server, "build_runtime", lambda config: runtime)
    body = dict(device="lab", table=COMMUNITY, key=ID, reason="SNMPv2c test", user_request="Create a test community")

    def apply(request):
        approval = mcp_server.admin_preview(**request)
        assert approval["result"] == "ready", approval
        applied = mcp_server.admin_apply(**request, expected_plan_sha256=approval["plan_sha256"])
        assert applied["result"] == "confirmed", applied
        return approval, applied

    approval, created = apply(dict(body, op="create", changes=CREATE, request_id="community-create"))
    assert f'set name "<vault-secret:{SLOT}>"' in "\n".join(approval["commands"])
    row = runtime.lab.device.tables[COMMUNITY].objects[ID]["attrs"]
    assert row["name"] == VALUE
    assert row["query-v1-status"] == row["trap-v1-status"] == "disable"
    record = runtime.store.operation(created["change_id"])
    tag = fortios_secrets.value_tag(runtime.store.secret_tag_key(), "name", VALUE)
    assert record["identity"]["secret"] == record["plan"]["secret_tags"]["name"] == tag
    assert record["secret_confirmed"] == "keyed-tag-match"

    up_preview = mcp_server.admin_preview(**dict(body, op="update", changes={"status": "enable"},
                                                endpoint_impact=ID, request_id="community-update"))
    assert up_preview["result"] == "rejected" and "fortios.snmp.v1v2c-community" in str(up_preview)
    undo_preview = mcp_server.admin_undo_preview(created["change_id"], REASON)
    assert undo_preview["result"] == "ready", undo_preview
    assert undo_preview["commands"] == [f"config {COMMUNITY}", f"    delete {ID}", "end"]
    removed = mcp_server.admin_undo(created["change_id"], REASON, undo_preview["plan_sha256"])
    assert removed["result"] == "removed", removed
    assert ID not in runtime.lab.device.tables[COMMUNITY].objects
    no_canary(runtime, tmp_path, approval, created, up_preview, undo_preview, removed)


@pytest.mark.parametrize("default_v1", [False, True])
def test_an_active_community_can_be_disabled_and_undo_restores_its_prior_state(lab, tmp_path, monkeypatch, default_v1):
    device = existing()
    attrs = device.tables[COMMUNITY].objects[ID]["attrs"]
    attrs.pop("status")
    if default_v1:
        attrs.pop("query-v1-status")
        attrs.pop("trap-v1-status")
    runtime = lab(device, entries={SLOT: VALUE})
    runtime.config = replace(runtime.config, mcp_undo=True)
    keyed_enrollment(runtime)
    monkeypatch.setattr(mcp_server, "_CONFIGURATION", runtime.config)
    monkeypatch.setattr(mcp_server, "build_runtime", lambda config: runtime)
    for wrong in (None, "928"):
        request = replace(ask(COMMUNITY, ID, "update", {"status": "disable"}), endpoint_impact=wrong)
        refused = execute.preview(runtime, "lab", request)
        assert refused["reason_codes"] == ["endpoint_impact_required"], refused
    body = dict(device="lab", table=COMMUNITY, key=ID, op="update", changes={"status": "disable"},
                endpoint_impact=ID, request_id="community-disable", reason="Disable the community",
                user_request="Disable the community for maintenance")
    approval = mcp_server.admin_preview(**body)
    assert approval["result"] == "ready", approval
    assert not any("-v1-status" in line for line in approval["commands"])
    result = mcp_server.admin_apply(**body, expected_plan_sha256=approval["plan_sha256"])
    record = runtime.store.operation(result["change_id"])
    assert record["result"] == "confirmed", steps(record)
    assert record["plan"]["safeguard_id"] == record["change_id"]
    assert any(item[0] == "fortios.snmp.v1v2c-community" for item in record["audit_before"].values())
    back = mcp_server.admin_undo_preview(record["change_id"], REASON)
    assert back["result"] == "ready", back
    returned = mcp_server.admin_undo(record["change_id"], REASON, back["plan_sha256"])
    assert returned["result"] == "confirmed", returned
    assert runtime.lab.device.tables[COMMUNITY].objects[ID]["attrs"].get("status", "enable") == "enable"
    assert runtime.lab.device.table_lines(COMMUNITY) == device.table_lines(COMMUNITY)
    no_canary(runtime, tmp_path, refused, approval, record, back, returned)


@pytest.mark.parametrize("default_v1", [False, True])
def test_community_host_update_and_undo_preserve_addresses_and_masks(lab, default_v1):
    initial = {"2": {"ip": "192.0.2.9 255.255.255.255", "ha-direct": "enable", "host-type": "trap"},
               "8": {"ip": "198.51.100.0 255.255.255.0"}}
    device = existing(hosts=initial)
    if default_v1:
        attrs = device.tables[COMMUNITY].objects[ID]["attrs"]
        attrs.pop("query-v1-status")
        attrs.pop("trap-v1-status")
    baseline = device.table_lines(COMMUNITY)
    runtime = lab(device, entries={SLOT: VALUE})
    request = ask(COMMUNITY, ID, "update", {"hosts": "2=query 8=trap"})
    approval = execute.preview(runtime, "lab", request)
    assert approval["result"] == "ready", approval
    assert all(not any(field in line for field in ("set ip ", "ha-direct", "set name", "-v1-status"))
               for line in approval["commands"])
    record = execute.apply(runtime, "lab", request, expected_plan_sha256=approval["plan_sha256"])
    assert record["result"] == "confirmed", steps(record)
    assert runtime.lab.device.tables[COMMUNITY].objects[ID]["children"]["hosts"]["2"]["host-type"] == "query"
    back = execute.preview_undo(runtime, record["change_id"], REASON, issue=True)
    assert back["result"] == "ready", back
    returned = execute.undo(runtime, record["change_id"], REASON, back["plan_sha256"])
    assert returned["result"] == "confirmed", steps(returned)
    assert runtime.lab.device.table_lines(COMMUNITY) == baseline


class MixedV1FortiOS(FakeFortiOSE15):
    def snapshot(self):
        # The full snapshot includes the default that the targeted ordinary show omits.
        return super().snapshot().replace("        set trap-v1-status disable\n",
                                          "        set query-v1-status enable\n        set trap-v1-status disable\n")


def test_mixed_v1_flags_match_between_full_snapshot_and_ordinary_show(lab, monkeypatch):
    device = MixedV1FortiOS()
    device.tables[COMMUNITY].objects[ID] = existing(
        hosts={"1": {"ip": "203.0.113.1 255.255.255.255", "host-type": "query"}}).tables[COMMUNITY].objects[ID]
    device.tables[COMMUNITY].objects[ID]["attrs"]["query-v1-status"] = "enable"
    baseline = device.snapshot()
    show = device.table_lines(COMMUNITY, ID)
    assert "set query-v1-status enable" in baseline
    assert not any("query-v1-status" in line for line in show)
    assert "        set trap-v1-status disable" in show
    runtime = lab(device, entries={SLOT: VALUE})
    runtime.config = replace(runtime.config, mcp_undo=True)
    monkeypatch.setattr(mcp_server, "_CONFIGURATION", runtime.config)
    monkeypatch.setattr(mcp_server, "build_runtime", lambda config: runtime)
    request = dict(device="lab", table=COMMUNITY, key=ID, op="update", changes={"hosts": "1=trap"},
                   request_id="community-mixed-v1", reason="Update the test host type", user_request="Use traps")
    approval = mcp_server.admin_preview(**request)
    assert approval["result"] == "ready", approval
    assert approval["predicted"]["before"]["query-v1-status"] == "enable"
    assert not any("-v1-status" in line for line in approval["commands"])
    applied = mcp_server.admin_apply(**request, expected_plan_sha256=approval["plan_sha256"])
    assert applied["result"] == "confirmed", applied
    back = mcp_server.admin_undo_preview(applied["change_id"], REASON)
    assert back["result"] == "ready", back
    assert not any("-v1-status" in line for line in back["commands"])
    returned = mcp_server.admin_undo(applied["change_id"], REASON, back["plan_sha256"])
    assert returned["result"] == "confirmed", returned
    assert runtime.lab.device.snapshot() == baseline


def test_community_does_not_accept_enable_for_other_fixed_fields(lab, monkeypatch):
    device = existing(hosts={"1": {"ip": "203.0.113.1 255.255.255.255", "host-type": "query"}})
    device.tables[COMMUNITY].objects[ID]["attrs"]["query-v2c-status"] = "enable"
    runtime = lab(device, entries={SLOT: VALUE})
    find_profile = profiles.find_profile

    def profile_with_another_fixed_field(platform, table, *args, **kwargs):
        profile = find_profile(platform, table, *args, **kwargs)
        if table == COMMUNITY:
            return replace(profile, fixed={**profile.fixed, "query-v2c-status": "disable"})
        return profile

    monkeypatch.setattr(profiles, "find_profile", profile_with_another_fixed_field)
    result = execute.preview(runtime, "lab", ask(COMMUNITY, ID, "update", {"hosts": "1=trap"}))
    assert result["result"] == "rejected", result
    assert "query-v2c-status" in " ".join(result["reasons"])
    assert not runtime.lab.device.applied_blocks


@pytest.mark.parametrize(("value", "quoted"), [
    (VALUE, False), (VALUE, True), ("v2c-CANARY with space", True), ('v2c-CANARY-"quote"', True),
])
def test_vault_and_all_scoped_community_reads_use_the_same_decoded_tag(lab, tmp_path, value, quoted):
    item = existing()
    item.tables[COMMUNITY].objects[ID]["attrs"]["name"] = value
    command = f"show {COMMUNITY} {ID}"
    if not quoted:
        unquoted = "\n".join(item.table_lines(COMMUNITY)).replace(f'"{value}"', value) + "\n"
        item.check_override = {command: unquoted}
    runtime = lab(item, entries={SLOT: value})
    bundle = fortios_secrets.SecretBundle({"name": (SLOT, None)}, runtime.vault,
                 profiles=plugin_host.host().profiles)
    tag = bundle.tags(runtime.store.secret_tag_key())["name"]
    device = runtime.config.devices["lab"]
    with access.operation(runtime.access_factory(device)) as held:
        texts = [held.query(command), held.check_query(command),
                 held.fresh_fortios_query(command, check=True)]
        observed = exec_fortios.observe(held, {"table": COMMUNITY, "key": ID})
        for text in texts:
            assert isinstance(text, fortios_redact.Public)
            assert fortios_redact.community_tag(text, ID) == tag
    no_canary(runtime, tmp_path, observed, *texts)


def test_community_update_compares_tags_on_the_public_snapshots(lab, tmp_path, monkeypatch):
    runtime = lab(existing(hosts={"1": {"ip": "203.0.113.1 255.255.255.255", "host-type": "query"}}),
                  entries={SLOT: VALUE})
    compared = []
    original = execute.secret_object.matching_community_tag

    def matching(snapshot, targeted, key):
        assert isinstance(snapshot, fortios_redact.Public)
        assert isinstance(targeted, fortios_redact.Public)
        assert fortios_redact.community_tag(snapshot, key)
        compared.append(key)
        return original(snapshot, targeted, key)

    monkeypatch.setattr(execute.secret_object, "matching_community_tag", matching)
    request = ask(COMMUNITY, ID, "update", {"hosts": "1=trap"})
    approval = execute.preview(runtime, "lab", request)
    assert approval["result"] == "ready", approval
    assert compared
    compared.clear()
    result = execute.apply(runtime, "lab", request, expected_plan_sha256=approval["plan_sha256"])
    assert result["result"] == "confirmed", steps(result)
    assert len(compared) >= 2
    no_canary(runtime, tmp_path, approval, result)


@pytest.mark.parametrize("crash", [False, True])
def test_community_timed_return_and_recovery_keep_plaintext_out_of_results(lab, tmp_path, monkeypatch, crash):
    baseline = existing(hosts={"1": {"ip": "203.0.113.1 255.255.255.255", "host-type": "query"}})
    if not crash:
        command = f"show {COMMUNITY} {ID}"
        baseline.check_after_write[command] = "\n".join(baseline.table_lines(COMMUNITY)) + "\n"
    runtime = lab(baseline, entries={SLOT: VALUE})
    request = ask(COMMUNITY, ID, "update", {"hosts": "1=trap"})
    approval = execute.preview(runtime, "lab", request)
    assert approval["result"] == "ready", approval
    if crash:
        real = execute._step

        def interrupt(runtime, record, step, *args, **kwargs):
            real(runtime, record, step, *args, **kwargs)
            if step == "change_applied":
                raise KeyboardInterrupt

        with monkeypatch.context() as patch:
            patch.setattr(execute, "_step", interrupt)
            with pytest.raises(KeyboardInterrupt):
                execute.apply(runtime, "lab", request, expected_plan_sha256=approval["plan_sha256"])
        result, = execute.recover(runtime, "lab")
    else:
        result = execute.apply(runtime, "lab", request, expected_plan_sha256=approval["plan_sha256"])
    assert result["result"] == "reverted", steps(result)
    assert runtime.lab.device.table_lines(COMMUNITY) == baseline.table_lines(COMMUNITY)
    no_canary(runtime, tmp_path, approval, result)


def test_preview_reads_the_measured_community_reply_with_v1_flags_after_the_host_table(lab, tmp_path):
    device = existing(hosts={"1": {"ip": "203.0.113.1 255.255.255.255", "host-type": "query"}})
    device.check_override = {f"show {COMMUNITY} {ID}": FIXTURE.read_text().replace(
        "edit 37", f"edit {ID}").replace("<redacted>", VALUE)}
    runtime = lab(device, entries={SLOT: VALUE})
    approval = execute.preview(runtime, "lab", ask(COMMUNITY, ID, "update", {"hosts": "1=trap"}))
    assert approval["result"] == "ready", approval
    assert approval["predicted"]["before"]["hosts"] == "1=query"
    no_canary(runtime, tmp_path, approval)


@pytest.mark.parametrize(("op", "changes", "code"), [
    ("delete", {}, "secret_object_delete_refused"),
    ("update", {"name-ref": SLOT}, "secret_change_unsupported"),
    ("update", {"name": VALUE}, "fortios_redacted_in_plan"),
])
def test_unrestorable_changes_do_not_expose_the_community(lab, tmp_path, op, changes, code):
    runtime = lab(existing(), entries={SLOT: VALUE})
    approval = execute.preview(runtime, "lab", ask(COMMUNITY, ID, op, changes))
    assert approval["reason_codes"] == [code], approval
    assert not runtime.lab.device.applied_blocks
    no_canary(runtime, tmp_path, approval)


def test_check_account_must_see_the_same_community_name(lab, tmp_path):
    device = existing()
    device.tables[COMMUNITY].objects[ID]["attrs"]["status"] = "enable"
    command = f"show {COMMUNITY} {ID}"
    device.check_override = {command: "\n".join(device.table_lines(COMMUNITY)).replace(VALUE, "different") + "\n"}
    runtime = lab(device, entries={SLOT: VALUE})
    request = ask(COMMUNITY, ID, "update", {"status": "disable"}, endpoint_impact=ID)
    approval = execute.preview(runtime, "lab", request)
    assert approval["reason_codes"] == ["secret_readback_unverified"], approval
    no_canary(runtime, tmp_path, approval)


def test_replacement_at_the_same_id_refuses_undo(lab, tmp_path):
    runtime = lab(with_write_profile(), entries={SLOT: VALUE})
    request = ask(COMMUNITY, ID, "create", CREATE)
    approval = execute.preview(runtime, "lab", request)
    record = execute.apply(runtime, "lab", request, expected_plan_sha256=approval["plan_sha256"])
    assert record["result"] == "confirmed", steps(record)
    device = runtime.lab.device
    device.tables[COMMUNITY].objects[ID]["attrs"]["name"] = "different"
    runtime.lab.store(device)
    undo = execute.preview_undo(runtime, record["change_id"], REASON, issue=True)
    assert undo["reason_codes"] == ["secret_object_changed"], undo
    no_canary(runtime, tmp_path, undo)


@pytest.mark.parametrize("profile", [None, ("limited", {"sysgrp": "read"})])
def test_community_create_requires_a_proven_sysgrp_write_profile(lab, profile):
    device = FakeFortiOSE15()
    device.write_profile = profile
    runtime = lab(device, entries={SLOT: VALUE})
    approval = execute.preview(runtime, "lab", ask(COMMUNITY, ID, "create", CREATE))
    assert approval["reason_codes"] == ["fortios_write_permission_required"], approval


def test_community_delete_prechecks():
    check = fortios_tables.hooks(snmp.COMMUNITY).prechecks
    before = {"hosts": "1=query"}
    with pytest.raises(Rejected) as refused:
        check(None, None, "delete", "7", before, None, {}, None, False)
    assert refused.value.reason_codes == ["endpoint_impact_required"]
    assert check(None, None, "delete", "7", before, None, {}, "7", False) == []
    assert check(None, None, "delete", "7", before, None, {}, None, True) == []
    before["status"] = "disable"
    assert check(None, None, "delete", "7", before, None, {}, None, False) == []
