"""Ruckus Unleashed Admin: WLAN tuning, the single-radio action, SNMPv2 agent, AAA server,
restore and upgrade, through the common Admin engine and the maintenance command, against the
simulated R610 of fake_ruckus_e23 (an interpreter of the documented Unleashed 200.15 CLI lines that applies every typed
line to its configuration model). Every write test compares independent copies of the device model before, after and
after the return; where a return cannot restore everything (the undo of enabling the SNMPv2 agent keeps the
communities of the change: the earlier ones are never read into Admin) the test compares exactly what is returned and
asserts what is not. Verified only against fixtures and the vendor documentation (no live Unleashed write).
"""
from __future__ import annotations

import json
import re
from pathlib import Path

import pytest
from fake_ruckus_e23 import AAA_CREATED, AAA_LOADED, AAA_SAVED, RESTORE_FAILED, RESTORE_PROGRESS, SNMP_UPDATED, FakeRuckusE23
from test_ruckus_wireless_wlans import make_runtime, names, request, steps

from netops_admin import engine, execute, plugin_host
from netops_admin.audit import AuditLog
from netops_admin.errors import Rejected
from netops_admin.profiles import find_profile

exec_ruckus = plugin_host.ru_layer("adapter.exec_ruckus")
ruckus = plugin_host.ru_layer("plan.ruckus")
ruckus_maintenance = plugin_host.ru_layer("adapter.ruckus_maintenance")
management = plugin_host.ru_layer("plan.ruckus_management_profiles")
radio = plugin_host.ru_layer("plan.ruckus_radio_profiles")
FIXTURES = Path(__file__).with_name("fixtures") / "ruckus_e23"
REFERENCE = (FIXTURES / "vendor_cli_reference.txt").read_text(encoding="utf-8")
WLAN = "host02"
SELECTED = (WLAN, "agent", "radius-auth")
COMMUNITY_REF = "SNMP_COMMUNITY_MONITOR"
COMMUNITY = "Fictitious-ro-01"
FIRMWARE = "200.15.6.212 build 27"


def lab(tmp_path, **kwargs):
    target = FakeRuckusE23()
    runtime = make_runtime(tmp_path, target, wlans=SELECTED, **kwargs)
    runtime.config.limits.update(changes_per_device_per_hour=1000, changes_per_day=1000)
    target.vault[COMMUNITY_REF] = COMMUNITY
    return runtime, target


def change(table, key, **changes):
    changes = {name.replace("_", "-"): value for name, value in changes.items()}
    suffix = change.counter = getattr(change, "counter", 0) + 1
    return request(table=table, op="update", key=key, changes=changes, request_id="req-e23-%04d" % suffix,
                   user_request="E23 test", reason="E23 test")


def approved(runtime, req):
    preview = execute.preview(runtime, "ap", req)
    assert preview["result"] == "ready", preview
    return preview, execute.apply(runtime, "ap", req, expected_plan_sha256=preview["plan_sha256"])


def inverse(runtime, record):
    return runtime.store.operation(record["change_id"])["plan"]["inverse"]


def tuning(target, name=WLAN):
    values = target.values(name)
    return {field: values[field] for field in radio.FIELDS.values()}


# --- sources -----------------------------------------------------------------------------------------------------------

def test_fake_answers_are_documented_ones():
    for text in (SNMP_UPDATED, AAA_SAVED % "activedir", AAA_CREATED % "activedir", RESTORE_FAILED,
                 *(line.strip() for line in RESTORE_PROGRESS),
                 "The command was executed successfully. To save the changes, type 'end' or 'exit'."):
        assert text in REFERENCE, text
    # the loaded form of an existing AAA entry is modelled on the measured WLAN and DHCP relay entries
    assert (AAA_LOADED % "x") not in REFERENCE
    for syntax in ("no band-balancing", "no load-balancing", "no bss-minrate", "no ofdm-only", "directed-threshold",
                   "restore\n[\nall\n|\nfailover\n|\npolicy\n]", "snmpv2-trap", "ro-community", "no snmpv2"):
        assert syntax in REFERENCE, syntax
    # what Admin refuses has no syntax in the reference
    for missing in ("apfw_upgrade \n", "ft-roaming\nTo ", "smart-roam\nTo ", "reset radio", "radio reset"):
        assert missing not in REFERENCE, missing
    assert all(line.startswith("URL: https://docs.ruckusnetworks.com/prod/ruckus-docs/unleashed-200.15-commandref/")
               for line in REFERENCE.splitlines() if line.startswith("URL:"))


def test_profiles_and_adapter_agree():
    for table in ("wlan-tuning", "snmpv2-agent", "aaa-server"):
        profile = find_profile("ruckus", table, FIRMWARE)
        assert profile.ops == ("update",) and not profile.measured
    assert set(find_profile("ruckus", "wlan-tuning", FIRMWARE).attributes) == set(radio.FIELDS)


# --- refusals before the device is contacted -----------------------------------------------------------------------------

@pytest.mark.parametrize("table,key,code", [
    ("radio-reset", WLAN, "radio_reset_undocumented"),
    ("snmpv3-agent", "agent", "ruckus_operation_undocumented"),
])
def test_undocumented_operations_are_refused_with_their_reason(tmp_path, table, key, code):
    runtime, target = lab(tmp_path)
    queries = len(target.queries)
    preview = execute.preview(runtime, "ap", request(table=table, op="update", key=key, changes={"status": "enabled"},
                                                     request_id="req-e23-refused-" + table))
    assert preview["result"] == "rejected" and preview["reason_codes"] == [code], preview
    assert "reference" in " ".join(preview["reasons"])
    assert len(target.queries) == queries and target.sent == []


def test_an_undocumented_wlan_setting_is_not_in_the_profile(tmp_path):
    runtime, target = lab(tmp_path)
    for name in ("ft-roaming", "smart-roam", "multicast-filter", "rrm-neigh-report"):
        preview = execute.preview(runtime, "ap", change("wlan-tuning", WLAN, **{name: "enabled"}))
        assert preview["result"] == "rejected" and "not in the profile" in " ".join(preview["reasons"]), preview
    assert target.sent == []


# --- R30 WLAN tuning ---------------------------------------------------------------------------------------------------

def test_measured_listing_states_are_read_as_tuning():
    snapshot = ruckus.load(FakeRuckusE23().snapshot(), None)
    entries = snapshot.entries("wlan-tuning")
    assert entries[WLAN].attributes == {"band-balancing": "disabled", "load-balancing": "disabled",
                                        "ofdm-only": "disabled", "bss-minrate": "5.5", "directed-threshold": "1"}
    assert not entries[WLAN].unsupported
    state, unsupported = radio.listed_state({"Band Balancing": "Maybe", "Load Balancing": "Enabled",
                                             "OFDM-Only State": "Enabled", "BSS Minrate": "12.0 Mbps",
                                             "Directed MC/BC Threshold": "300"})
    assert state == {"load-balancing": "enabled", "ofdm-only": "enabled", "bss-minrate": "12"}
    assert unsupported == ["Band Balancing Maybe", "Directed MC/BC Threshold 300"]


def test_tuning_approval_binds_configuration_outside_the_target(tmp_path):
    runtime, target = lab(tmp_path)
    req = change("wlan-tuning", WLAN, band_balancing="enabled")
    preview = execute.preview(runtime, "ap", req)
    assert preview["result"] == "ready", preview

    other = next(name for name in target.wlans if name != WLAN)
    target._set(target.wlans[other], "SSID", "changed-outside-target")
    newer = execute.preview(runtime, "ap", req)
    assert newer["result"] == "ready" and newer["commands"] == preview["commands"]
    assert newer["plan_sha256"] != preview["plan_sha256"]

    with pytest.raises(Rejected, match="changed since the preview"):
        execute.apply(runtime, "ap", req, expected_plan_sha256=preview["plan_sha256"])
    assert not target.sent


def test_legacy_ruckus_plan_needs_a_new_preview():
    target = FakeRuckusE23()
    snapshot = target.snapshot().encode()
    req = change("wlan-tuning", WLAN, band_balancing="enabled")
    plan = engine.build_plan("ruckus", snapshot, req)
    legacy = dict(plan, admin_version="1.0.15")
    del legacy["ruckus_rest_bound"]
    legacy["plan_sha256"] = engine.plan_digest(legacy)
    assert plan["plan_sha256"] != legacy["plan_sha256"]
    with pytest.raises(Rejected, match="new preview"):
        engine.verify(legacy, snapshot, "before")


def test_tuning_is_applied_read_back_and_the_undo_restores_the_exact_block(tmp_path):
    runtime, target = lab(tmp_path)
    before = target.snapshot_state()
    preview, record = approved(runtime, change("wlan-tuning", WLAN, band_balancing="enabled", load_balancing="enabled",
                                                bss_minrate="12", directed_threshold=10))
    assert preview["commands"] == ["config", "wlan " + WLAN, "bss-minrate 12", "band-balancing", "load-balancing",
                                   "directed-threshold 10", "end", "exit"]
    assert record["result"] == "confirmed", (steps(record), record.get("postcheck_differences"))
    after = target.snapshot_state()
    assert tuning(target) == {"Band Balancing": "Enabled", "Load Balancing": "Enabled", "OFDM-Only State": "Disabled",
                              "BSS Minrate": "12.0 Mbps", "Directed MC/BC Threshold": "10"}
    assert after["wlans"] != before["wlans"] and after["agent"] == before["agent"] and after["aaa"] == before["aaa"]
    assert {name: lines for name, lines in after["wlans"].items() if name != WLAN} == {
        name: lines for name, lines in before["wlans"].items() if name != WLAN}
    undone = execute.undo(runtime, record["change_id"], "back")
    assert undone["result"] == "confirmed", steps(undone)
    assert target.applied[-1] == ["config", "wlan " + WLAN, "bss-minrate 5.5", "no band-balancing", "no load-balancing",
                                  "directed-threshold 1", "end", "exit"]
    assert target.snapshot_state() == before


def test_a_refused_tuning_line_is_returned_in_the_same_run(tmp_path):
    runtime, target = lab(tmp_path)
    before = target.snapshot_state()
    target.refuse["directed-threshold"] = "The command is either unrecognized or incomplete."
    _preview, record = approved(runtime, change("wlan-tuning", WLAN, ofdm_only="enabled", directed_threshold=20))
    assert record["result"] == "reverted", steps(record)
    assert target.snapshot_state() == before


def test_a_tuning_change_outside_admin_between_preview_and_apply_is_refused(tmp_path):
    runtime, target = lab(tmp_path)
    req = change("wlan-tuning", WLAN, band_balancing="enabled")
    preview = execute.preview(runtime, "ap", req)
    target._set(target.wlans[WLAN], "Load Balancing", "Enabled")
    with pytest.raises(Rejected) as caught:
        execute.apply(runtime, "ap", req, expected_plan_sha256=preview["plan_sha256"])
    assert caught.value.reason_codes == ["plan_changed"]
    assert target.applied == []


def test_tuning_of_an_unselected_wlan_is_refused(tmp_path):
    runtime, target = lab(tmp_path)
    preview = execute.preview(runtime, "ap", change("wlan-tuning", "host01", band_balancing="enabled"))
    assert preview["reason_codes"] == ["wlan_not_selected"]


# --- R26 SNMPv2 agent --------------------------------------------------------------------------------------------------

def test_enabling_the_agent_writes_the_vault_community_and_a_generated_read_write_one(tmp_path):
    runtime, target = lab(tmp_path)
    before = target.snapshot_state()
    preview, record = approved(runtime, change("snmpv2-agent", "agent", status="enabled", ro_community_ref=COMMUNITY_REF))
    assert preview["commands"] == ["config", "system", "snmpv2", "ro-community <vault-secret:%s>" % COMMUNITY_REF,
                                   "rw-community " + management.GENERATED_COMMUNITY, "end", "exit", "exit"]
    assert record["result"] == "confirmed", (steps(record), record.get("postcheck_differences"))
    assert inverse(runtime, record) == ["config", "system", "no snmpv2", "exit", "exit"]
    assert target.agent["Status"] == "Enabled" and target.agent["RO Community"] == COMMUNITY
    assert target.agent["RW Community"] not in (before["agent"]["RW Community"], management.GENERATED_COMMUNITY)
    stored = json.dumps(runtime.store.operation(record["change_id"]))
    assert COMMUNITY not in stored and target.agent["RW Community"] not in stored
    assert "check_identity_passed" in names(record)
    undone = execute.undo(runtime, record["change_id"], "back")
    assert undone["result"] == "confirmed", steps(undone)
    returned = target.snapshot_state()
    # returned: status, contact, location, every WLAN and AAA server
    assert {name: returned["agent"][name] for name in ("Status", "Contact", "Location")} == {
        name: before["agent"][name] for name in ("Status", "Contact", "Location")}
    assert returned["wlans"] == before["wlans"] and returned["aaa"] == before["aaa"]
    # not returned (documented): the communities stay those of the change on the disabled agent
    assert returned["agent"]["RO Community"] == COMMUNITY
    assert returned["agent"]["RO Community"] != before["agent"]["RO Community"]
    assert returned["agent"]["RW Community"] != before["agent"]["RW Community"]


def test_a_community_the_device_did_not_store_is_returned(tmp_path):
    runtime, target = lab(tmp_path)
    target.store_community = "Fictitious-other"
    _preview, record = approved(runtime, change("snmpv2-agent", "agent", status="enabled", ro_community_ref=COMMUNITY_REF))
    assert record["result"] == "reverted", steps(record)
    assert target.agent["Status"] == "Disabled"


@pytest.mark.parametrize("changes,reason", [
    ({"status": "enabled"}, "needs a new read-only community"),
    ({"status": "enabled", "ro-community-ref": "WLAN_PSK_X"}, "ro-community-ref"),
    ({"status": "enabled", "ro-community-ref": COMMUNITY_REF, "contact": "noc"}, "contact changes only"),
])
def test_agent_changes_that_could_not_be_returned_are_refused(tmp_path, changes, reason):
    runtime, target = lab(tmp_path)
    preview = execute.preview(runtime, "ap", change("snmpv2-agent", "agent", **changes))
    assert preview["result"] == "rejected" and reason in " ".join(preview["reasons"]), preview
    assert target.sent == []


def test_the_community_of_an_enabled_agent_is_not_changed_and_disabling_returns_by_its_contact(tmp_path):
    runtime, target = lab(tmp_path)
    target.agent.update({"Status": "Enabled", "Contact": "noc", "Location": "rack1"})
    preview = execute.preview(runtime, "ap", change("snmpv2-agent", "agent", ro_community_ref=COMMUNITY_REF))
    assert preview["result"] == "rejected" and "earlier community" in " ".join(preview["reasons"])
    before = target.snapshot_state()
    preview, record = approved(runtime, change("snmpv2-agent", "agent", status="disabled"))
    assert record["result"] == "confirmed" and target.agent["Status"] == "Disabled"
    assert inverse(runtime, record) == ["config", "system", "snmpv2", "contact noc", "end", "exit", "exit"]
    assert target.agent["RO Community"] == before["agent"]["RO Community"]
    assert target.agent["RW Community"] == before["agent"]["RW Community"]
    undone = execute.undo(runtime, record["change_id"], "back")
    assert undone["result"] == "confirmed", steps(undone)
    assert target.snapshot_state() == before


def test_disabling_an_agent_without_a_contact_is_refused_before_the_device_is_written(tmp_path):
    # the inverse of disabling types the earlier contact; without one there is no inverse
    runtime, target = lab(tmp_path)
    target.agent.update({"Status": "Enabled", "Contact": "", "Location": "rack1"})
    before = target.snapshot_state()
    req = change("snmpv2-agent", "agent", status="disabled")
    preview = execute.preview(runtime, "ap", req)
    assert preview["result"] == "rejected", preview
    assert "without a contact has no return" in " ".join(preview["reasons"]), preview
    with pytest.raises(Rejected):
        execute.apply(runtime, "ap", req)
    assert target.sent == [] and target.applied == [] and target.snapshot_state() == before
    # the inverse such a change would need is empty: the engine is never asked to accept it as a return
    assert management.render_update(management.SNMP_TABLE, "agent", {"status": "enabled"}, []) == []


def test_a_community_changed_outside_admin_between_preview_and_apply_is_refused(tmp_path):
    runtime, target = lab(tmp_path)
    target.agent.update({"Status": "Enabled", "Contact": "noc", "Location": "rack1"})
    req = change("snmpv2-agent", "agent", location="rack2")
    preview = execute.preview(runtime, "ap", req)
    assert preview["result"] == "ready", preview
    target.agent["RO Community"] = "FAKE-SECRET-05"  # changed in the web interface: redacted in every listing
    with pytest.raises(Rejected) as caught:
        execute.apply(runtime, "ap", req, expected_plan_sha256=preview["plan_sha256"])
    assert caught.value.reason_codes == ["plan_changed"]
    assert target.applied == []


def test_the_community_tag_needs_the_key_and_follows_the_communities():
    target = FakeRuckusE23()
    config = target._answer("show config", reveal_passphrases=True)
    assert management.community_tag(config, None) is None
    tag = management.community_tag(config, b"k" * 32)
    assert re.fullmatch(r"[0-9a-f]{64}", tag) and "FAKE-SECRET" not in tag
    assert management.community_tag(config, b"x" * 32) != tag
    target.agent["RW Community"] = "FAKE-SECRET-06"
    assert management.community_tag(target._answer("show config", reveal_passphrases=True), b"k" * 32) != tag
    # a snapshot without the tag cannot carry an SNMPv2 plan
    snapshot = ruckus.load(exec_ruckus.with_management(target, target.snapshot()), None)
    assert snapshot.management.community_tag is None
    reasons = management.prechecks(snapshot, management.SNMP_TABLE, "update", "agent", {"status": "disabled"},
                                   {"status": "disabled"}, {})
    assert any("community tag" in reason for reason in reasons)


def test_a_contact_change_is_returned_when_the_check_fails(tmp_path):
    runtime, target = lab(tmp_path)
    target.agent.update({"Status": "Enabled", "Contact": "noc", "Location": "rack1"})
    before = target.snapshot_state()
    target.refuse["location"] = "The command is either unrecognized or incomplete."
    _preview, record = approved(runtime, change("snmpv2-agent", "agent", contact="noc2", location="rack2"))
    assert record["result"] == "reverted", steps(record)
    assert target.snapshot_state() == before


# --- R25 AAA server ----------------------------------------------------------------------------------------------------

def test_aaa_address_and_port_are_changed_with_a_new_login_and_undone(tmp_path):
    runtime, target = lab(tmp_path)
    before = target.snapshot_state()
    preview, record = approved(runtime, change("aaa-server", "radius-auth", ip_addr="192.0.2.98", port=1645))
    assert preview["commands"] == ["config", "aaa radius-auth", "ip-addr 192.0.2.98", "port 1645", "end", "exit"]
    assert any("logs in again" in check for check in preview["prechecks"])
    assert record["result"] == "confirmed", (steps(record), record.get("postcheck_differences"))
    assert target.aaa_servers["radius-auth"]["ip"] == "192.0.2.98" and target.aaa_servers["radius-auth"]["port"] == "1645"
    assert target.snapshot_state()["aaa"]["radius-accounting"] == before["aaa"]["radius-accounting"]
    undone = execute.undo(runtime, record["change_id"], "back")
    assert undone["result"] == "confirmed", steps(undone)
    assert target.snapshot_state() == before


def test_a_change_that_cuts_the_login_of_admin_is_returned(tmp_path):
    runtime, target = lab(tmp_path)
    before = target.snapshot_state()
    # the write cuts the new login of the write account; the simulated device lets the return in (on a device whose
    # access is really cut the return cannot log in either, which is why the administrator login must be local)
    target.lock_on_aaa_write = True
    original = target.apply

    def apply(steps_, spec):
        if target.login_fails and steps_[1:2] == ["aaa radius-auth"]:
            target.login_fails = target.lock_on_aaa_write = False
        return original(steps_, spec)

    target.apply = apply
    _preview, record = approved(runtime, change("aaa-server", "radius-auth", port=1645))
    assert {"postcheck_failed", "check_identity_failed"} & set(names(record)), steps(record)
    assert record["result"] == "reverted", steps(record)
    assert target.snapshot_state()["aaa"] == before["aaa"]


def test_a_change_that_really_cuts_the_login_is_never_confirmed(tmp_path):
    # without the simulated unblocking: the new login fails and the return cannot log in either
    runtime, target = lab(tmp_path)
    target.lock_on_aaa_write = True
    _preview, record = approved(runtime, change("aaa-server", "radius-auth", port=1645))
    assert record["result"] not in ("confirmed", "reverted"), steps(record)
    assert {"postcheck_failed", "check_identity_failed"} & set(names(record)), steps(record)


def test_aaa_changes_are_refused_while_the_admin_login_is_not_local(tmp_path):
    runtime, target = lab(tmp_path)
    target.admin_mode = "Authenticate with the authentication server radius-auth"
    preview = execute.preview(runtime, "ap", change("aaa-server", "radius-auth", port=1645))
    assert preview["result"] == "rejected" and "administrator login" in " ".join(preview["reasons"]), preview
    assert target.sent == []


def test_an_aaa_server_that_does_not_exist_is_not_created(tmp_path):
    runtime, target = lab(tmp_path)
    preview = execute.preview(runtime, "ap", change("aaa-server", "radius-auth", port=1645))
    del target.aaa_servers["radius-auth"]
    with pytest.raises(Rejected):
        execute.apply(runtime, "ap", change("aaa-server", "radius-auth", port=1645),
                      expected_plan_sha256=preview["plan_sha256"])
    assert "radius-auth" not in target.aaa_servers
    # and a device answer that creates the entry is a refusal (only the loaded form is accepted)
    assert exec_ruckus.refusal("aaa radius-auth\n" + AAA_CREATED % "radius-auth") is not None
    assert exec_ruckus.refusal("aaa radius-auth\n" + AAA_LOADED % "radius-auth") is None


def test_management_snapshot_holds_no_secret():
    target = FakeRuckusE23()
    text = exec_ruckus.with_management(target, target.snapshot())
    assert "FAKE-SECRET" not in text and "<redacted>" in text
    snapshot = ruckus.load(text, None)
    assert snapshot.management.admin_local()
    assert snapshot.entries("snmpv2-agent")["agent"].attributes == {"status": "disabled"}
    assert snapshot.entries("aaa-server")["radius-auth"].attributes == {"type": "radius-auth", "ip-addr": "192.0.2.99",
                                                                        "port": "1812"}


# --- R28 restore, R29 upgrade --------------------------------------------------------------------------------------------

def files(tmp_path):
    backup = tmp_path / "approved.bak"
    backup.write_bytes(b"fictitious approved backup")
    current = tmp_path / "current.bak"
    current.write_bytes(b"fictitious current backup")
    return backup, current


def preflight(target, tmp_path, **kwargs):
    backup, current = files(tmp_path)
    arguments = dict(scope="policy", server="192.0.2.9", file_name="approved.bak", backup=backup, current_backup=current)
    arguments.update(kwargs)
    return ruckus_maintenance.run(target, "ap", "restore", sleep=lambda _s: None, **arguments)


def test_restore_preflight_plans_without_writing(tmp_path):
    target = FakeRuckusE23()
    document = preflight(target, tmp_path)
    plan = document["plan"]
    assert document["result"] == "ready" and plan["commands"] == ["debug", "restore policy 192.0.2.9 approved.bak"]
    assert plan["before"] == {"firmware": FIRMWARE, "model": "r610", "aps": 1, "approved": ["00:00:5e:00:53:02"]}
    assert target.sent == []


@pytest.mark.parametrize("kwargs,reason", [
    ({"scope": "everything"}, "scope"), ({"server": "2001:db8::1"}, "IPv4"), ({"file_name": "../x"}, "file name"),
    ({"file_name": "other.bak"}, "served file name"),
])
def test_restore_preflight_refusals(tmp_path, kwargs, reason):
    with pytest.raises(Rejected) as caught:
        preflight(FakeRuckusE23(), tmp_path, **kwargs)
    assert reason in " ".join(caught.value.reasons)


def test_restore_preflight_needs_both_backups(tmp_path):
    target = FakeRuckusE23()
    with pytest.raises(Rejected):
        preflight(target, tmp_path, current_backup=tmp_path / "missing.bak")
    empty = tmp_path / "empty.bak"
    empty.write_bytes(b"")
    with pytest.raises(Rejected):
        preflight(target, tmp_path, current_backup=empty)


def test_restore_runs_only_with_the_opt_in_and_the_previewed_hash(tmp_path):
    target = FakeRuckusE23()
    plan_hash = preflight(target, tmp_path)["plan_sha256"]
    with pytest.raises(Rejected) as caught:
        preflight(target, tmp_path, execute=True)
    assert caught.value.reason_codes == ["ruckus_maintenance_opt_in_required"]
    with pytest.raises(Rejected) as caught:
        preflight(target, tmp_path, execute=True, confirm="0" * 64)
    assert caught.value.reason_codes == ["ruckus_maintenance_plan_changed"]
    target._set(target.wlans[WLAN], "Band Balancing", "Enabled")
    assert preflight(target, tmp_path)["plan_sha256"] == plan_hash  # the WLANs are not part of the restore plan
    target.aaa_servers.clear()
    assert target.sent == [] and target.restored == []


def test_restore_applies_the_backup_and_waits_for_every_ap(tmp_path):
    target = FakeRuckusE23()
    before = target.snapshot_state()

    def restored(fake):
        fake._set(fake.wlans[WLAN], "Band Balancing", "Enabled")
        fake.restart_polls, fake.missing_aps_polls = 2, 1

    target.tftp["approved.bak"] = restored
    plan_hash = preflight(target, tmp_path)["plan_sha256"]
    audit = AuditLog(tmp_path / "audit.jsonl")
    document = preflight(target, tmp_path, execute=True, confirm=plan_hash, audit=audit)
    assert document["result"] == "confirmed", document
    assert target.restored == [["policy", "192.0.2.9", "approved.bak"]]
    assert document["after"]["approved"] == ["00:00:5e:00:53:02"] and document["after"]["uptime"] == 60
    assert target.snapshot_state() != before and target.values(WLAN)["Band Balancing"] == "Enabled"
    # the execution is in the Admin audit with its plan_sha256, before and after the device
    events = [json.loads(line) for line in (tmp_path / "audit.jsonl").read_text().splitlines()]
    assert [(event["event"], event["action"]) for event in events] == [
        ("administrative", "ruckus-restore started plan_sha256=" + plan_hash),
        ("administrative", "ruckus-restore confirmed plan_sha256=" + plan_hash)]
    assert {event["change_id"] for event in events} == {document["change_id"]} and events[0]["device"] == "ap"


def test_a_session_that_ends_after_debug_is_never_confirmed(tmp_path):
    # one accepted line (debug), the restore line never sent; the old controller still lists every AP
    target = FakeRuckusE23()
    target.tftp["approved.bak"] = lambda fake: None
    target.stop_after = 1
    plan_hash = preflight(target, tmp_path)["plan_sha256"]
    audit = AuditLog(tmp_path / "audit.jsonl")
    document = preflight(target, tmp_path, execute=True, confirm=plan_hash, audit=audit)
    assert document["result"] == "unknown", document
    assert "before the restore line was sent" in document["reason"]
    assert target.restored == [] and target.sent == ["debug"]
    assert "ruckus-restore unknown plan_sha256=" + plan_hash in (tmp_path / "audit.jsonl").read_text()


def test_a_controller_that_never_goes_down_is_not_taken_for_a_restored_one(tmp_path):
    # the restore line is answered and the controller keeps answering with its old uptime and every AP
    target = FakeRuckusE23()
    target.restart_on_restore = False
    target.tftp["approved.bak"] = lambda fake: None
    plan_hash = preflight(target, tmp_path)["plan_sha256"]
    document = preflight(target, tmp_path, execute=True, confirm=plan_hash)
    assert document["result"] == "unknown", document
    assert "not been observed down" in document["reason"]


def test_a_controller_that_answers_again_without_a_restart_is_not_confirmed(tmp_path):
    # the session ends after the restore line (outage) but the uptime shows no restart after it
    target = FakeRuckusE23()

    def dropped(fake):
        fake.uptime = None  # the measured 42 days: the controller did not restart
        fake.restart_polls = 1

    target.tftp["approved.bak"] = dropped
    plan_hash = preflight(target, tmp_path)["plan_sha256"]
    document = preflight(target, tmp_path, execute=True, confirm=plan_hash)
    assert document["result"] == "unknown", document
    assert "uptime shows no restart" in document["reason"]
    assert target.restored == [["policy", "192.0.2.9", "approved.bak"]]


def test_uptime_is_read_exactly():
    assert ruckus_maintenance.uptime_seconds("  Uptime= 42d 0h 46m\n") == 42 * 86400 + 46 * 60
    assert ruckus_maintenance.uptime_seconds("  Uptime= 1d 1h 40m\n") == 86400 + 3600 + 2400
    for text in ("", "  Uptime= soon\n", "  Uptime= 1d 1d\n", "  Uptime= 1m\n  Uptime= 2m\n"):
        assert ruckus_maintenance.uptime_seconds(text) is None


def test_a_refused_backup_file_restores_nothing(tmp_path):
    target = FakeRuckusE23()
    before = target.snapshot_state()
    plan_hash = preflight(target, tmp_path)["plan_sha256"]
    document = preflight(target, tmp_path, execute=True, confirm=plan_hash)
    assert document["result"] == "rejected" and RESTORE_FAILED in document["reasons"][0]
    assert target.snapshot_state() == before


def test_aps_that_do_not_return_leave_the_outcome_unknown(tmp_path):
    target = FakeRuckusE23()

    def restored(fake):
        fake.missing_aps_polls = 10 ** 6

    target.tftp["approved.bak"] = restored
    plan_hash = preflight(target, tmp_path)["plan_sha256"]
    document = preflight(target, tmp_path, execute=True, confirm=plan_hash)
    assert document["result"] == "unknown" and "APs returned" in document["reason"]


def test_upgrade_is_planned_and_verified_but_never_performed(tmp_path):
    target = FakeRuckusE23()
    _backup, current = files(tmp_path)
    image = tmp_path / "unleashed_r610_200.15.6.212.30.bl7"
    image.write_bytes(b"fictitious image")
    document = ruckus_maintenance.run(target, "ap", "upgrade", image=image, target="200.15.6.212.30",
                                      current_backup=current)
    assert document["result"] == "ready" and document["plan"]["commands"] == []
    assert "apfw_upgrade" in document["plan"]["refused"]
    with pytest.raises(Rejected) as caught:
        ruckus_maintenance.run(target, "ap", "upgrade", image=image, target="200.15.6.212.30", current_backup=current,
                               execute=True)
    assert caught.value.reason_codes == ["ruckus_upgrade_image_unbound"]
    assert target.sent == []
    # verify after the manual upgrade: the old version is not the target
    waiting = ruckus_maintenance.run(target, "ap", "verify", plan=document["plan"], sleep=lambda _s: None)
    assert waiting["result"] == "unknown" and "not 200.15.6.212.30" in waiting["reason"]


@pytest.mark.parametrize("name,target_version,reason", [
    ("unleashed_r750_200.15.6.212.30.bl7", "200.15.6.212.30", "model"),
    ("unleashed_r610_200.15.6.212.20.bl7", "200.15.6.212.20", "not newer"),
    ("unleashed_r610_300.1.0.0.1.bl7", "300.1.0.0.1", "release line"),
    # exact tokens, not substrings
    ("unleashed_r610_200.15.6.212.300.bl7", "200.15.6.212.30", "does not carry"),
    ("unleashed_r610_1200.15.6.212.30.bl7", "200.15.6.212.30", "does not carry"),
    ("unleashed_r6100_200.15.6.212.30.bl7", "200.15.6.212.30", "does not carry"),
])
def test_upgrade_preflight_checks_the_image(tmp_path, name, target_version, reason):
    _backup, current = files(tmp_path)
    image = tmp_path / name
    image.write_bytes(b"fictitious image")
    with pytest.raises(Rejected) as caught:
        ruckus_maintenance.run(FakeRuckusE23(), "ap", "upgrade", image=image, target=target_version,
                               current_backup=current)
    assert reason in " ".join(caught.value.reasons)
