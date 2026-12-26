"""Ruckus Unleashed Admin: WLAN tuning, the single-radio action, SNMPv2 agent, AAA server,
restore and upgrade, through the common Admin engine and the maintenance command, against the
simulated R610 of fake_ruckus_e23 (an interpreter of the documented Unleashed 200.15 CLI lines that applies every typed
line to its configuration model). Every write test compares independent copies of the device model before, after and
after the return; where a return cannot restore everything (the undo of enabling the SNMPv2 agent keeps the
communities of the change: the earlier ones are never read into Admin) the test compares exactly what is returned and
asserts what is not. WLAN tuning was also verified live on an R610.
"""
from __future__ import annotations

import json
import re
from pathlib import Path

import pytest
from fake_ruckus_e23 import (
    AAA_CREATED, AAA_LOADED, AAA_SAVED, BAND_REFUSED, MINRATE_FIELDS, MINRATE_FOLLOWS, MINRATE_LISTED, MINRATE_LISTED_OFDM,
    MINRATE_REFUSED_OFDM, MINRATE_RESET, MINRATE_RESET_OFDM, OFDM_DISABLED, OFDM_DISABLED_FOLLOWS, OFDM_ENABLED, OK,
    RESTORE_FAILED, RESTORE_PROGRESS, SNMP_UPDATED, THRESHOLD_REFUSED, FakeRuckusE23)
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
        assert profile.ops == ("update",)
        assert profile.measured is (table == "wlan-tuning")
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
    assert entries[WLAN].attributes == {"load-balancing": "disabled", "ofdm-only": "disabled", "bss-minrate": "5.5",
                                        "directed-threshold": "1"}
    assert not entries[WLAN].unsupported
    state, unsupported = radio.listed_state({"Load Balancing": "Maybe", "OFDM-Only State": "Enabled",
                                             "BSS Minrate": "12.0 Mbps", "Directed MC/BC Threshold": "11"})
    assert state == {"ofdm-only": "enabled", "bss-minrate": "12"}
    assert unsupported == ["Load Balancing Maybe", "Directed MC/BC Threshold 11"]


def test_tuning_approval_binds_configuration_outside_the_target(tmp_path):
    runtime, target = lab(tmp_path)
    req = change("wlan-tuning", WLAN, load_balancing="enabled")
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
    req = change("wlan-tuning", WLAN, load_balancing="enabled")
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
    preview, record = approved(runtime, change("wlan-tuning", WLAN, load_balancing="enabled", bss_minrate="12",
                                                directed_threshold=10))
    assert preview["commands"] == ["config", "wlan " + WLAN, "bss-minrate 12", "load-balancing",
                                   "directed-threshold 10", "end", "exit"]
    assert record["result"] == "confirmed", (steps(record), record.get("postcheck_differences"))
    after = target.snapshot_state()
    assert tuning(target) == {"Load Balancing": "Enabled", "OFDM-Only State": "Disabled", "BSS Minrate": "12.0 Mbps",
                              "Directed MC/BC Threshold": "10"}
    assert after["wlans"] != before["wlans"] and after["agent"] == before["agent"] and after["aaa"] == before["aaa"]
    assert {name: lines for name, lines in after["wlans"].items() if name != WLAN} == {
        name: lines for name, lines in before["wlans"].items() if name != WLAN}
    undone = execute.undo(runtime, record["change_id"], "back")
    assert undone["result"] == "confirmed", steps(undone)
    assert target.applied[-1] == ["config", "wlan " + WLAN, "bss-minrate 5.5", "no load-balancing",
                                  "directed-threshold 1", "end", "exit"]
    assert target.snapshot_state() == before


def test_a_refused_tuning_line_is_returned_in_the_same_run(tmp_path):
    runtime, target = lab(tmp_path)
    before = target.snapshot_state()
    target.refuse["directed-threshold"] = "The command is either unrecognized or incomplete."
    _preview, record = approved(runtime, change("wlan-tuning", WLAN, load_balancing="enabled", directed_threshold=10))
    assert record["result"] == "reverted", steps(record)
    assert target.snapshot_state() == before


def failure(record):
    return next(step["detail"] for step in record["steps"] if step["step"] == "change_failed")


def test_a_refused_line_is_reported_with_the_answer_of_the_device(tmp_path):
    runtime, target = lab(tmp_path)
    target.refuse["bss-minrate"] = "The BSS minrate\x07 is invalid. Password: Fictitious-pw-01"
    _preview, record = approved(runtime, change("wlan-tuning", WLAN, bss_minrate="12", load_balancing="enabled"))
    assert record["result"] == "reverted", steps(record)
    assert failure(record) == ("AccessError after 2 lines: line 3 refused: The BSS minrate is invalid."
                               " Password: [REDACTED]")
    # the stored operation and the audit file hold the same masked text
    assert failure(runtime.store.operation(record["change_id"])) == failure(record)
    audit = Path(runtime.config.audit_file).read_text(encoding="utf-8")
    assert "line 3 refused: The BSS minrate" in audit and "Fictitious-pw-01" not in audit


def test_a_long_answer_is_cut_to_the_limit_of_the_journal(tmp_path):
    runtime, target = lab(tmp_path)
    target.refuse["load-balancing"] = "The value is invalid. " * 20
    _preview, record = approved(runtime, change("wlan-tuning", WLAN, load_balancing="enabled"))
    assert record["result"] == "reverted", steps(record)
    detail = failure(record)
    assert detail.startswith("AccessError after 2 lines: line 3 refused: The value is invalid.")
    assert detail.endswith("...") and len(detail) == execute.FAILURE_DETAIL_LIMIT


def test_the_answer_to_a_line_with_a_secret_is_never_shown(tmp_path):
    runtime, target = lab(tmp_path)
    # a wrapped echo leaves a part of the community on its own row, which no mask of the whole value finds
    target.refuse["ro-community"] = COMMUNITY[-9:] + "\nThe community is invalid."
    _preview, record = approved(runtime, change("snmpv2-agent", "agent", status="enabled", ro_community_ref=COMMUNITY_REF))
    assert record["result"] == "reverted", steps(record)
    commands = record["plan"]["commands"]
    number = next(index for index, line in enumerate(commands, 1) if line.startswith("ro-community"))
    assert failure(record) == ("AccessError after %d lines: line %d carries a secret; its answer is not shown"
                               % (number - 1, number))
    stored = json.dumps(runtime.store.operation(record["change_id"]))
    audit = Path(runtime.config.audit_file).read_text(encoding="utf-8")
    assert COMMUNITY[-9:] not in stored and COMMUNITY[-9:] not in audit


def test_a_tuning_change_outside_admin_between_preview_and_apply_is_refused(tmp_path):
    runtime, target = lab(tmp_path)
    req = change("wlan-tuning", WLAN, directed_threshold=10)
    preview = execute.preview(runtime, "ap", req)
    target._set(target.wlans[WLAN], "Load Balancing", "Enabled")
    with pytest.raises(Rejected) as caught:
        execute.apply(runtime, "ap", req, expected_plan_sha256=preview["plan_sha256"])
    assert caught.value.reason_codes == ["plan_changed"]
    assert target.applied == []


def test_tuning_of_an_unselected_wlan_is_refused(tmp_path):
    runtime, target = lab(tmp_path)
    preview = execute.preview(runtime, "ap", change("wlan-tuning", "host01", load_balancing="enabled"))
    assert preview["reason_codes"] == ["wlan_not_selected"]


# --- the BSS minimum rate as measured on the R610 ----------------------------------------------------------------------

# each file holds the measurement of bss-minrate and, after the heading, the one of every WLAN tuning line
MINRATE_CLI, TUNING_CLI = (FIXTURES / "cli_bss_minrate.out").read_text(encoding="utf-8").split(
    "\n===== WLAN tuning =====\n\n")
MINRATE_LISTING, TUNING_LISTING = (FIXTURES / "show_wlan_bss_minrate.out").read_text(encoding="utf-8").split(
    "\n===== WLAN tuning =====\n\n")


def rates(target, name=WLAN):
    values = target.values(name)
    return tuple(values[field] for field in MINRATE_FIELDS)


def test_the_fake_bss_minrate_is_the_measured_one():
    for rate in ("5.5", "12", "2"):
        assert "bss-minrate %s\n%s\n%s\n" % (rate, MINRATE_FOLLOWS, OK) in MINRATE_CLI
    assert MINRATE_CLI.count("no bss-minrate\n%s\n%s\n" % (MINRATE_RESET, OK)) == 3
    for rate, listed in MINRATE_LISTED.items():
        heading = "===== after %s =====\n" % ("no bss-minrate" if rate is None else "bss-minrate " + rate)
        block = MINRATE_LISTING.split(heading)[1].split("\n\n")[0]
        assert tuple(re.split(r" *= ", line)[1] for line in block.strip().split("\n")) == listed


def test_every_measured_answer_is_accepted_and_only_for_its_own_line():
    answers = re.split(r"(?m)^ruckus(?:\([a-z-]+\))?# $\n", MINRATE_CLI)
    lines = [answer for answer in answers if "bss-minrate" in answer.split("\n")[0]]
    assert len(lines) == 6 and [exec_ruckus.refusal(answer) for answer in answers if answer] == [None] * 30
    for command, sentence in (("load-balancing", MINRATE_FOLLOWS), ("end", MINRATE_FOLLOWS), ("ofdm-only", MINRATE_RESET),
                              ("no bss-minrate", MINRATE_FOLLOWS), ("bss-minrate 12", MINRATE_RESET), ("", MINRATE_FOLLOWS)):
        assert exec_ruckus.refusal("%s\n%s\n%s\nruckus(config-wlan)# " % (command, sentence, OK)) == sentence
    for other in ("The mgmt-tx-rate will be set to 6Mbps.", MINRATE_FOLLOWS + " Reboot now.", "The rate is invalid."):
        assert exec_ruckus.refusal("bss-minrate 12\n%s\n%s\nruckus(config-wlan)# " % (other, OK)) == other


@pytest.mark.parametrize("start,wanted", [(None, "5.5"), (None, "12"), (None, "2"), ("12", "disabled"), ("5.5", "12"),
                                          ("5.5", "2")])
def test_a_bss_minrate_change_and_its_undo_carry_the_management_frame_rate(tmp_path, start, wanted):
    runtime, target = lab(tmp_path)
    target._minrate(target.wlans[WLAN], start)
    before, others = target.snapshot_state(), {name: rates(target, name) for name in target.wlans if name != WLAN}
    listed = MINRATE_LISTED[None if wanted == "disabled" else wanted]
    preview, record = approved(runtime, change("wlan-tuning", WLAN, bss_minrate=wanted))
    assert ("bss-minrate also sets the management frame rate of WLAN %s: 2.4 GHz %s -> %s, 5 GHz %s -> %s; the return"
            " restores it" % (WLAN, MINRATE_LISTED[start][1], listed[1], MINRATE_LISTED[start][2], listed[2])
            ) in preview["prechecks"]
    assert record["result"] == "confirmed", (steps(record), record.get("postcheck_differences"))
    assert rates(target) == listed and {name: rates(target, name) for name in others} == others
    undone = execute.undo(runtime, record["change_id"], "back")
    assert undone["result"] == "confirmed", steps(undone)
    assert target.snapshot_state() == before


def test_a_change_without_bss_minrate_names_no_management_frame_rate(tmp_path):
    runtime, _target = lab(tmp_path)
    preview = execute.preview(runtime, "ap", change("wlan-tuning", WLAN, load_balancing="enabled"))
    assert preview["result"] == "ready" and "management frame" not in " ".join(preview["prechecks"])


def test_a_management_frame_rate_other_than_predicted_is_returned(tmp_path):
    runtime, target = lab(tmp_path)
    target._minrate(target.wlans[WLAN], None)
    before = target.snapshot_state()
    target.keep_management_rate = True
    _preview, record = approved(runtime, change("wlan-tuning", WLAN, bss_minrate="12"))
    assert record["result"] == "reverted", steps(record)
    assert target.snapshot_state() == before


def test_a_management_frame_rate_of_another_wlan_is_a_foreign_change(tmp_path):
    runtime, target = lab(tmp_path)
    other = next(name for name in target.wlans if name != WLAN)
    # derived: only the management frame rate changes, not the BSS Minrate of that WLAN
    target.after_write = lambda fake: fake._set(fake.wlans[other], MINRATE_FIELDS[1], "11.0Mbps")
    _preview, record = approved(runtime, change("wlan-tuning", WLAN, bss_minrate="12"))
    assert record["result"] != "confirmed", steps(record)
    assert record["postcheck_differences"] == ["configuration outside the planned object changed"]


def test_a_management_frame_rate_changed_outside_admin_refuses_the_approved_plan(tmp_path):
    runtime, target = lab(tmp_path)
    req = change("wlan-tuning", WLAN, load_balancing="enabled")
    preview = execute.preview(runtime, "ap", req)
    target._set(target.wlans[WLAN], MINRATE_FIELDS[1], "11.0Mbps")
    with pytest.raises(Rejected) as caught:
        execute.apply(runtime, "ap", req, expected_plan_sha256=preview["plan_sha256"])
    assert caught.value.reason_codes == ["plan_changed"] and target.sent == []


@pytest.mark.parametrize("field,value", [(MINRATE_FIELDS[1], "11.0Mbps"), (MINRATE_FIELDS[2], "24.0Mbps"),
                                         (MINRATE_FIELDS[0], "24.0 Mbps")])
def test_a_rate_the_return_cannot_restore_refuses_the_change(tmp_path, field, value):
    runtime, target = lab(tmp_path)
    target._set(target.wlans[WLAN], field, value)
    preview = execute.preview(runtime, "ap", change("wlan-tuning", WLAN, bss_minrate="12"))
    assert preview["result"] == "rejected" and preview["reason_codes"] == ["bss_minrate_not_restorable"], preview
    assert value in " ".join(preview["reasons"])
    # the other settings of that WLAN do not touch the rates
    _preview, record = approved(runtime, change("wlan-tuning", WLAN, load_balancing="enabled"))
    assert record["result"] == "confirmed", steps(record)
    assert target.values(WLAN)[field] == value


@pytest.mark.parametrize("value", ["7", "99", "1", "24", "11", "5"])
def test_a_rate_without_evidence_is_refused_before_the_write(tmp_path, value):
    runtime, target = lab(tmp_path)
    preview = execute.preview(runtime, "ap", change("wlan-tuning", WLAN, bss_minrate=value))
    assert preview["result"] == "rejected" and preview["reason_codes"] == ["bss_minrate_unsupported"], preview
    assert "disabled, 2, 5.5, 12" in " ".join(preview["reasons"]) and target.sent == []


# --- every WLAN tuning line as measured on the R610 --------------------------------------------------------------------

# the pairs (ofdm-only, bss-minrate) the AP accepts, with the listing lines MINRATE_FIELDS of each
PAIRS = {**{("disabled", rate or "disabled"): listed for rate, listed in MINRATE_LISTED.items()},
         **{("enabled", rate or "disabled"): listed for rate, listed in MINRATE_LISTED_OFDM.items()}}
TRANSITIONS = [(start, wanted) for start in PAIRS for wanted in PAIRS if start != wanted]
REFUSED_PAIRS = [("enabled", "2"), ("enabled", "5.5")]


def sessions(text):
    """(typed lines, body) of each measured session."""
    parts = re.split(r"(?m)^===== (.*) =====\n", text)[1:]
    return [(head.split("; "), body.strip("\n")) for head, body in zip(parts[::2], parts[1::2])]


def answers(body):
    """typed line -> the answer of the AP, of one session."""
    rows = re.split(r"(?m)^ruckus(?:\([a-z-]+\))?# ?$\n?", body)
    return [row.strip("\n").split("\n", 1) for row in rows if row.strip()]


def set_pair(target, pair, name=WLAN):
    ofdm, rate = pair
    target._set(target.wlans[name], "OFDM-Only State", ofdm.capitalize())
    target._minrate(target.wlans[name], None if rate == "disabled" else rate, ofdm == "enabled")


def difference(start, wanted):
    return {name: after for name, before, after in zip(("ofdm_only", "bss_minrate"), start, wanted) if before != after}


def test_the_fake_repeats_every_measured_session():
    listed = dict(enumerate(sessions(TUNING_LISTING)))
    for number, (lines, body) in enumerate(sessions(TUNING_CLI)):
        if number % 12 == 0:  # each half of the sessions started on a new WLAN
            target = FakeRuckusE23()
            _answer, _mode, block, name = target._line("wlan netops-tuning-test", "config", None, None)
            target._line("end", "wlan", block, name)
        before, mode, pending, name = list(target.wlans["netops-tuning-test"]), "enable", None, None
        for typed, answer in answers(body):
            found, mode, pending, name = target._line(typed, mode, pending, name)
            assert found == answer, (number, typed)
        after = target.wlans["netops-tuning-test"]
        changed = ["- " + row.strip() for row in before if row not in after] + [
            "+ " + row.strip() for row in after if row not in before]
        assert listed[number][0] == lines and changed == listed[number][1].split("\n") * bool(listed[number][1]), number
    assert number == 23


def test_the_adapter_judges_every_measured_line_as_the_ap_did():
    refused = {"band-balancing": BAND_REFUSED, "no band-balancing": BAND_REFUSED, "bss-minrate 5.5": MINRATE_REFUSED_OFDM,
               "directed-threshold 64": THRESHOLD_REFUSED, "directed-threshold 0": THRESHOLD_REFUSED}
    seen = set()
    for _lines, body in sessions(TUNING_CLI):
        for typed, answer in answers(body):
            wanted = refused.get(typed) if OK not in answer else None
            assert exec_ruckus.refusal("%s\n%s\nruckus(config-wlan)# " % (typed, answer)) == wanted, (typed, answer)
            seen.add(answer)
    for sentence in (OFDM_ENABLED, OFDM_DISABLED, OFDM_DISABLED_FOLLOWS, MINRATE_FOLLOWS, MINRATE_RESET, MINRATE_RESET_OFDM):
        assert sentence + "\n" + OK in seen


@pytest.mark.parametrize("command,sentences", [
    ("ofdm-only", {OFDM_ENABLED}), ("no ofdm-only", {OFDM_DISABLED, OFDM_DISABLED_FOLLOWS}),
    ("bss-minrate 12", {MINRATE_FOLLOWS}), ("no bss-minrate", {MINRATE_RESET, MINRATE_RESET_OFDM}),
    ("load-balancing", set()), ("directed-threshold 5", set()), ("end", set())])
def test_a_management_rate_answer_belongs_to_its_own_line_only(command, sentences):
    for sentence in (OFDM_ENABLED, OFDM_DISABLED, OFDM_DISABLED_FOLLOWS, MINRATE_FOLLOWS, MINRATE_RESET, MINRATE_RESET_OFDM,
                     OFDM_ENABLED + " Reboot now.", "The mgmt-tx-rate will be set to 9Mbps due to ofdm-only enable."):
        assert exec_ruckus.refusal("%s\n%s\n%s\nruckus(config-wlan)# " % (command, sentence, OK)) == (
            None if sentence in sentences else sentence)


@pytest.mark.parametrize("start,wanted", TRANSITIONS)
def test_every_accepted_pair_is_previewed_written_and_undone(tmp_path, start, wanted):
    runtime, target = lab(tmp_path)
    set_pair(target, start)
    before = target.snapshot_state()
    changes = difference(start, wanted)
    preview, record = approved(runtime, change("wlan-tuning", WLAN, **changes))
    effect, = [check for check in preview["prechecks"] if "management frame rate" in check]
    assert effect.startswith(" and ".join(name.replace("_", "-") for name in changes))
    assert "2.4 GHz %s -> %s, 5 GHz %s -> %s; the return restores it" % (
        PAIRS[start][1], PAIRS[wanted][1], PAIRS[start][2], PAIRS[wanted][2]) in effect
    assert record["result"] == "confirmed", (steps(record), record.get("postcheck_differences"))
    assert target.values(WLAN)["OFDM-Only State"] == wanted[0].capitalize() and rates(target) == PAIRS[wanted]
    undo_preview = execute.preview_undo(runtime, record["change_id"], "back")
    assert "2.4 GHz %s -> %s, 5 GHz %s -> %s" % (
        PAIRS[wanted][1], PAIRS[start][1], PAIRS[wanted][2], PAIRS[start][2]) in " ".join(undo_preview["prechecks"])
    undone = execute.undo(runtime, record["change_id"], "back")
    assert undone["result"] == "confirmed", steps(undone)
    assert target.snapshot_state() == before


class Interrupted(BaseException):
    pass


@pytest.mark.parametrize("start,wanted", TRANSITIONS)
def test_recover_returns_every_accepted_pair(tmp_path, start, wanted):
    runtime, target = lab(tmp_path)
    set_pair(target, start)
    before, written = target.snapshot_state(), len(target.applied)
    query = target.check_query

    def interrupted(command):
        if len(target.applied) > written:
            raise Interrupted()
        return query(command)

    target.check_query = interrupted
    with pytest.raises(Interrupted):
        approved(runtime, change("wlan-tuning", WLAN, **difference(start, wanted)))
    assert rates(target) == PAIRS[wanted]
    target.check_query = query
    settled, = execute.recover(runtime, "ap")
    assert (settled["result"], settled["reason"]) == ("reverted", "interrupted"), steps(settled)
    assert target.snapshot_state() == before


def test_enabling_ofdm_only_types_only_measured_transitions(tmp_path):
    runtime, target = lab(tmp_path)
    set_pair(target, ("disabled", "12"))
    preview = execute.preview(runtime, "ap", change("wlan-tuning", WLAN, ofdm_only="enabled"))
    assert preview["commands"][2:-2] == ["no bss-minrate", "ofdm-only", "bss-minrate 12"]
    assert "bss-minrate is cleared before ofdm-only and set again" in " ".join(preview["prechecks"])


def test_a_named_value_the_wlan_already_has_is_not_typed(tmp_path):
    runtime, target = lab(tmp_path)
    set_pair(target, ("enabled", "12"))
    before = target.snapshot_state()
    preview, record = approved(runtime, change("wlan-tuning", WLAN, ofdm_only="enabled", bss_minrate="12",
                                                load_balancing="enabled"))
    assert preview["commands"][2:-2] == ["load-balancing"] and record["result"] == "confirmed", steps(record)
    assert "management frame" not in " ".join(preview["prechecks"])
    assert execute.undo(runtime, record["change_id"], "back")["result"] == "confirmed"
    assert target.snapshot_state() == before


@pytest.mark.parametrize("start", PAIRS)
@pytest.mark.parametrize("wanted", REFUSED_PAIRS)
def test_a_pair_the_ap_does_not_accept_is_refused_before_the_write(tmp_path, start, wanted):
    runtime, target = lab(tmp_path)
    set_pair(target, start)
    for changes in (difference(start, wanted), {"ofdm_only": wanted[0], "bss_minrate": wanted[1]}):
        preview = execute.preview(runtime, "ap", change("wlan-tuning", WLAN, **changes))
        assert preview["result"] == "rejected" and preview["reason_codes"] == ["ofdm_only_bss_minrate_conflict"], preview
        text = " ".join(preview["reasons"])
        assert "bss-minrate %s" % wanted[1] in text and "disabled or 12" in text
    assert target.sent == []


def test_a_refused_pair_the_wlan_already_has_blocks_only_its_own_change(tmp_path):
    runtime, target = lab(tmp_path)
    # derived: no measured line leads to this state
    target._set(target.wlans[WLAN], "OFDM-Only State", "Enabled")
    before = target.snapshot_state()
    _preview, record = approved(runtime, change("wlan-tuning", WLAN, load_balancing="enabled"))
    assert record["result"] == "confirmed", steps(record)
    undone = execute.undo(runtime, record["change_id"], "back")
    assert undone["result"] == "confirmed" and target.snapshot_state() == before, steps(undone)
    preview = execute.preview(runtime, "ap", change("wlan-tuning", WLAN, ofdm_only="disabled"))
    assert preview["result"] == "rejected" and preview["reason_codes"] == ["bss_minrate_not_restorable"], preview


def test_an_ofdm_only_change_is_returned_when_the_rates_differ_or_the_answer_is_unknown(tmp_path):
    runtime, target = lab(tmp_path)
    set_pair(target, ("disabled", "disabled"))
    before = target.snapshot_state()
    target.keep_management_rate = True
    _preview, record = approved(runtime, change("wlan-tuning", WLAN, ofdm_only="enabled"))
    assert record["result"] == "reverted", steps(record)
    target.keep_management_rate = False
    assert target.snapshot_state() == before
    target.refuse["ofdm-only"] = "The mgmt-tx-rate will be set to 9Mbps due to ofdm-only enable.\n" + OK
    _preview, record = approved(runtime, change("wlan-tuning", WLAN, ofdm_only="enabled"))
    assert record["result"] == "reverted" and "set to 9Mbps" in failure(record), steps(record)
    assert target.snapshot_state() == before


@pytest.mark.parametrize("value", [2, 9, 10])
def test_a_threshold_the_ap_accepts_is_written_and_undone(tmp_path, value):
    runtime, target = lab(tmp_path)
    before = target.snapshot_state()
    _preview, record = approved(runtime, change("wlan-tuning", WLAN, directed_threshold=value))
    assert record["result"] == "confirmed" and target.values(WLAN)["Directed MC/BC Threshold"] == str(value)
    assert execute.undo(runtime, record["change_id"], "back")["result"] == "confirmed"
    assert target.applied[-1][2] == "directed-threshold 1" and target.snapshot_state() == before


@pytest.mark.parametrize("value", [0, 11, 64, 128, 129])
def test_a_threshold_the_ap_refuses_is_refused_before_the_write(tmp_path, value):
    runtime, target = lab(tmp_path)
    preview = execute.preview(runtime, "ap", change("wlan-tuning", WLAN, directed_threshold=value))
    assert preview["result"] == "rejected" and "directed-threshold must lie in 1..10" in " ".join(preview["reasons"]), preview
    assert target.sent == []


@pytest.mark.parametrize("value", ["enabled", "disabled"])
def test_band_balancing_is_an_unknown_setting(tmp_path, value):
    runtime, target = lab(tmp_path)
    preview = execute.preview(runtime, "ap", change("wlan-tuning", WLAN, band_balancing=value))
    assert preview["result"] == "rejected", preview
    assert "attribute band-balancing is not in the profile" in " ".join(preview["reasons"])
    assert target.sent == []


def test_band_balancing_of_the_changed_wlan_is_bound_as_foreign_configuration(tmp_path):
    runtime, target = lab(tmp_path)
    target.after_write = lambda fake: fake._set(fake.wlans[WLAN], "Band Balancing", "Enabled")
    _preview, record = approved(runtime, change("wlan-tuning", WLAN, load_balancing="enabled"))
    assert record["result"] != "confirmed", steps(record)
    assert record["postcheck_differences"] == ["configuration outside the planned object changed"]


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
    snapshot = ruckus.load(exec_ruckus.with_management(target, target.snapshot(), management.SNMP_TABLE), None)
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
    assert preview["reason_codes"] == ["configuration_outside_profile"]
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
    texts = {table: exec_ruckus.with_table(target, target.snapshot(), table) for table in ("snmpv2-agent", "aaa-server")}
    assert all("FAKE-SECRET" not in text and "<redacted>" in text for text in texts.values())
    snapshots = {table: ruckus.load(text, None) for table, text in texts.items()}
    assert snapshots["snmpv2-agent"].entries("snmpv2-agent")["agent"].attributes == {"status": "disabled"}
    assert snapshots["aaa-server"].entries("aaa-server")["radius-auth"].attributes == {
        "type": "radius-auth", "ip-addr": "192.0.2.99", "port": "1812"}
    # show aaa all lists the server, so the slow show config is not part of its snapshot
    assert snapshots["snmpv2-agent"].management.blocks and not snapshots["aaa-server"].management.blocks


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


def test_a_busy_privileged_mode_rejects_the_restore_before_its_first_line(tmp_path, monkeypatch):
    target = FakeRuckusE23()
    plan_hash = preflight(target, tmp_path)["plan_sha256"]

    def busy(steps, spec):  # the answer of exec_ruckus.login when another user holds the privileged mode
        raise Rejected(["another user is in the privileged mode"], reason_codes=["ruckus_privileged_session_busy"])

    monkeypatch.setattr(target, "apply", busy)
    audit = AuditLog(tmp_path / "audit.jsonl")
    document = preflight(target, tmp_path, execute=True, confirm=plan_hash, audit=audit)
    assert document["result"] == "rejected", document
    assert document["reason_codes"] == ["ruckus_privileged_session_busy"]
    assert document["reasons"] == ["another user is in the privileged mode"]
    assert target.sent == [] and target.restored == []
    assert "ruckus-restore rejected plan_sha256=" + plan_hash in (tmp_path / "audit.jsonl").read_text()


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
