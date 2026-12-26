"""ZoneFlex family requests replay captured CLI frames through the Admin and Core PTY entry points."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from netops_admin import execute, gate
from netops_admin.errors import Rejected
from netops_admin.profiles import load_profiles
from netops_core.plugins.ru.adapter import zoneflex_compensation as compensation
from netops_core.plugins.ru.plan import zoneflex_admin as profile
from test_admin_gate import accept
from test_zoneflex_admin import (  # noqa: F401 (fixture)
    FIXTURE as PTY, OTHER_KEY, OTHER_SERIAL, Crash, enrolled, next_session, request, zoneflex)

FIXTURE = Path(__file__).parent / "fixtures" / "ruckus_zoneflex" / "families.json"
TESTED_BUILD = "104.0.0.0.1347"
UNVERIFIED_BUILD = "104.0.0.0.1348"


@pytest.fixture
def captures():
    return json.loads(FIXTURE.read_text())


def replaying(zoneflex, captures, **version):
    """The enrolled AP that replays the captured families; version replaces its get version answer from the start."""
    zoneflex[1].update(replies=version)
    runtime, ap, _ = enrolled(zoneflex)
    # every successful write answers with its own frame captured in the live run (write_frames, PROVENANCE.md)
    writes = {command: (captures["write_frames"][command], replies)
              for command, replies in captures["writes"].items()}
    ap.update(replies={**captures["before"], **version}, writes=writes)
    return runtime, ap


@pytest.fixture
def lab(zoneflex, captures):
    return replaying(zoneflex, captures)


@pytest.fixture
def unverified_lab(zoneflex, captures):
    """The lab on a build without live evidence (derived: only the build number of the captured answer differs)."""
    frame = PTY["captured_commands"]["get version"]
    assert frame.count(TESTED_BUILD) == 1
    return replaying(zoneflex, captures, **{"get version": frame.replace(TESTED_BUILD, UNVERIFIED_BUILD)})


CASES = (
    ("wlan", "wlan1", {"ssid": "sample-ssid-after", "state": "up"},
     ["set ssid wlan1 sample-ssid-after", "set state wlan1 up"],
     ["set state wlan1 down", "set ssid wlan1 sample-ssid-before"]),
    ("wlan-vlan", "wlan1", {"vlan": 3996},
     ["set interface wlan1 forward wan type access untag 3996"],
     ["set interface wlan1 forward wan type access untag 1"]),
    ("radio", "wifi0", {"channel": 11, "txpower": "half"},
     ["set channel wifi0 11", "set txpower wifi0 half"],
     ["set txpower wifi0 max", "set channel wifi0 auto"]),
    ("syslog", "syslog", {"ip": "192.0.2.2", "port": 5514},
     ["set syslog port 5514", "set syslog ip 192.0.2.2"],
     ["set syslog ip 0.0.0.0", "set syslog port 514"]),
    ("ntp", "ntp", {"server": "192.0.2.20"}, ["set ntp server 192.0.2.20"], ["set ntp server 192.0.2.10"]),
    ("management-access", "management-access", {"telnet": "disable", "http": "disable"},
     ["set telnet disable", "set http disable"], ["set http enable", "set telnet enable"]),
    ("snmp", "snmp", {"contact": "operator@example.invalid", "location": "example-location"},
     ["set snmp system contact operator@example.invalid", "set snmp system location example-location"],
     ["set snmp system location original-location", "set snmp system contact https://support.example.invalid"]),
)


@pytest.mark.parametrize(("table", "key", "changes", "forward", "inverse"), CASES, ids=[case[0] for case in CASES])
def test_each_family_applies_approved_steps_and_undoes_in_reverse(lab, captures, table, key, changes, forward, inverse):
    runtime, ap = lab
    impact = key if table in profile.IMPACT_TABLES else None
    submission = request(table=table, key=key, changes=changes, endpoint_impact=impact)
    preview = execute.preview(runtime, "ap", submission)
    assert preview["commands"] == forward
    assert preview["inverse"] == inverse
    text = load_profiles()[("ruckus_zoneflex", table)].rollback_evidence
    assert preview["rollback_evidence"] == text != profile.RETURN_MECHANISM == preview["return_mechanism"]
    with pytest.raises(Rejected, match="plan_sha256"):
        execute.apply(runtime, "ap", submission)
    assert ap.writes() == []
    record = execute.apply(runtime, "ap", submission, expected_plan_sha256=preview["plan_sha256"])
    assert record["result"] == "confirmed"
    undo_preview = execute.preview_undo(runtime, record["change_id"], "restore", issue=True, endpoint_impact=impact)
    assert undo_preview["commands"] == inverse
    assert undo_preview["rollback_evidence"] == text
    undo = execute.undo(runtime, record["change_id"], "restore", expected_plan_sha256=undo_preview["plan_sha256"],
                        endpoint_impact=impact)
    assert undo["result"] == "confirmed"
    assert ap.writes() == forward + inverse
    assert ap.state["replies"] == captures["before"]


@pytest.mark.parametrize(("table", "changes"), [
    ("ntp", {"server": "192.0.2.20"}),
    ("management-access", {"telnet": "disable", "http": "disable"}),
])
def test_an_unverified_build_is_refused_until_the_operator_accepts_it(unverified_lab, table, changes):
    runtime, ap = unverified_lab
    submission = request(table=table, key=table, changes=changes)
    with gate.use(gate.Input(document={})):
        preview = execute.preview(runtime, "ap", submission)
    assert preview["result"] == "refused" and "plan_sha256" not in preview
    assert preview["reason_codes"] == ["firmware_not_verified"]
    assert preview["firmware_support"]["status"] == "untested"
    with gate.use(accept(UNVERIFIED_BUILD, ["ap"], platform="ruckus_zoneflex")):
        preview = execute.preview(runtime, "ap", submission)
    assert preview["result"] == "ready", preview
    assert preview["gate_basis"] == "operator-accepted"
    assert preview["identity"]["version"] == UNVERIFIED_BUILD
    assert ap.writes() == []


@pytest.mark.parametrize(("table", "key", "changes"), [
    ("wlan", "wlan102", {"ssid": "sample-ssid-after"}),
    ("wlan", "wlan103", {"state": "down"}),
    ("wlan", "wlan1", {"ssid": "a\nset state wlan0 down"}),
    ("wlan-vlan", "wlan1", {"vlan": 4095}),
    ("radio", "wifi2", {"channel": 11}),
    ("radio", "wifi0", {"txpower": -25}),
    ("syslog", "syslog", {"ip": "192.0.2.256"}),
    ("syslog", "syslog", {"port": 65536}),
    ("snmp", "snmp", {"community": "example"}),
    ("ntp", "ntp", {"server": "ntp.example"}),
    ("ntp", "ntp", {"server": "0.0.0.0"}),
    ("ntp", "ntp", {"server": "192.0.2.256"}),
    ("ntp", "ntp", {"enabled": "disable"}),
    ("management-access", "management-access", {"telnet": "enable"}),
    ("management-access", "management-access", {"http": "enable"}),
    ("management-access", "management-access", {"telnet": "disable", "http": "enable"}),
    ("management-access", "telnet", {"telnet": "disable"}),
    ("snmp", "snmp", {"location": "a;set syslog port 123"}),
])
def test_invalid_requests_are_refused_before_opening_a_session(lab, table, key, changes):
    runtime, ap = lab
    before = len(ap.commands())
    with pytest.raises(Rejected) as caught:
        execute.preview(runtime, "ap", request(table=table, key=key, changes=changes))
    assert caught.value.reason_codes == [profile.REASON_VALUE]
    assert ap.commands(before) == []


def test_dynamic_wlan_checks_exclude_service_rows_and_unknown_wlans(lab):
    runtime, ap = lab
    replies = ap.state["replies"]
    line = next(line for line in replies["get wlanlist"].splitlines() if line.startswith("wlan1 "))
    replies["get wlanlist"] = replies["get wlanlist"].replace(line, line.replace("wlan1", "service", 1))
    ap.update(replies=replies)
    with pytest.raises(Rejected) as caught:
        execute.preview(runtime, "ap", request(table="wlan", key="wlan1", changes={"state": "up"}))
    assert caught.value.reason_codes == [profile.REASON_WLAN]
    assert ap.writes() == []


@pytest.mark.parametrize(("table", "key", "changes"), [
    ("wlan", "wlan1", {"ssid": "sample-ssid-after"}),
    ("radio", "wifi0", {"txpower": "half"}),
])
def test_incomplete_wlan_inventory_in_the_write_session_prevents_writes(lab, table, key, changes):
    from netops_admin import enrollment

    runtime, ap = lab
    if table == "radio":
        runtime.config.devices["ap"].protected["interface"] = ["wlan8"]
        enrollment.run(runtime, "ap", None)
    submission = request(table=table, key=key, changes=changes, endpoint_impact=key)
    preview = execute.preview(runtime, "ap", submission)
    ap.fault(profile.WLAN_LIST, 2, "incomplete")
    start = len(ap.commands())

    result = execute.apply(runtime, "ap", submission, expected_plan_sha256=preview["plan_sha256"])

    assert result["result"] == "rejected"
    assert result["reason_codes"] == [compensation.READ_UNAVAILABLE]
    assert ap.commands(start).count(profile.WLAN_LIST) == 2
    assert ap.writes() == []


def test_active_wlan_requires_approval_to_undo_after_enablement(lab):
    runtime, ap = lab
    writes = ap.state["writes"]
    active = writes["set state wlan1 up"][1]
    active["get wlanlist"] = active["get wlanlist"].replace("sample-ssid-after", "sample-ssid-before")
    ap.update(writes=writes)
    submission = request(table="wlan", key="wlan1", changes={"state": "up"})
    preview = execute.preview(runtime, "ap", submission)
    record = execute.apply(runtime, "ap", submission, expected_plan_sha256=preview["plan_sha256"])
    assert record["result"] == "confirmed"
    with pytest.raises(Rejected) as caught:
        execute.preview_undo(runtime, record["change_id"], "restore")
    assert caught.value.reason_codes == [profile.REASON_IMPACT]
    assert ap.writes() == ["set state wlan1 up"]



def test_a_live_refusal_frame_returns_prior_steps(lab, captures):
    runtime, ap = lab
    submission = request(table="wlan", key="wlan1", changes={"ssid": "sample-ssid-after", "state": "up"})
    preview = execute.preview(runtime, "ap", submission)
    command = "set state wlan1 up"
    echo, body = captures["refused"].split("\n", 1)
    assert echo == "set state wlan1 invalid-state"
    ap.fault(command, 1, "error", command + "\n" + body)
    result = execute.apply(runtime, "ap", submission, expected_plan_sha256=preview["plan_sha256"])
    assert result["result"] == "reverted"
    assert result["reason_codes"] == [compensation.WRITE_REFUSED]
    assert ap.writes() == ["set ssid wlan1 sample-ssid-after", command, "set ssid wlan1 sample-ssid-before"]
    assert ap.state["replies"] == captures["before"]

def test_channel_requires_availability_and_explicit_impact(lab):
    runtime, ap = lab
    for changes, impact, code in [
        ({"channel": 196}, "wifi0", profile.REASON_CHANNEL),
        ({"channel": 11}, None, profile.REASON_IMPACT),
    ]:
        submission = request(table="radio", key="wifi0", changes=changes, endpoint_impact=impact)
        with pytest.raises(Rejected) as caught:
            execute.preview(runtime, "ap", submission)
        assert caught.value.reason_codes == [code]
    assert ap.writes() == []



def test_wlan_interface_protection_applies_to_vlan_and_the_serving_radio(lab):
    from netops_admin import enrollment

    runtime, ap = lab
    runtime.config.devices["ap"].protected["interface"] = ["wlan1"]
    enrollment.run(runtime, "ap", None)
    for submission in (
        request(table="wlan-vlan", key="wlan1", changes={"vlan": 3996}),
        request(table="radio", key="wifi0", changes={"txpower": "half"}, endpoint_impact="wifi0"),
    ):
        with pytest.raises(Rejected) as caught:
            execute.preview(runtime, "ap", submission)
        assert caught.value.reason_codes == ["protected_object"]
    assert ap.writes() == []

def test_radio_waits_for_readback_after_transition(lab, captures, monkeypatch):
    runtime, ap = lab
    waits = []
    executor = compensation.Executor
    def with_test_clock(*args, **kwargs):
        return executor(*args, **kwargs, wait=waits.append)
    monkeypatch.setattr(compensation, "Executor", with_test_clock)
    command = "get channel wifi0"
    submission = request(table="radio", key="wifi0", changes={"channel": 11}, endpoint_impact="wifi0")
    preview = execute.preview(runtime, "ap", submission)
    # First read after the set returns the old physical channel. The next is still transitioning.
    ap.fault(command, 3, "stale", captures["radio_pending"]["previous"])
    ap.fault(command, 4, "stale", captures["radio_pending"]["off"])
    record = execute.apply(runtime, "ap", submission, expected_plan_sha256=preview["plan_sha256"])
    assert record["result"] == "confirmed"
    assert waits == [2, 2]


def test_admin_snmp_read_excludes_other_fields_even_when_the_ap_returns_them(lab):
    runtime, ap = lab
    replies = ap.state["replies"]
    reply = replies["get snmp"]
    replies["get snmp"] = reply.replace("get snmp\n", "get snmp\nSNMPv2 ro community : fixture-secret\n"
                                        "SNMPv3 auth key : fixture-auth-key\n")
    ap.update(replies=replies)
    submission = request(table="snmp", key="snmp", changes={"contact": "operator@example.invalid"})
    preview = execute.preview(runtime, "ap", submission)
    assert "fixture-secret" not in repr(preview)
    assert "fixture-auth-key" not in repr(preview)
    with runtime.access_factory(runtime.config.devices["ap"]).zoneflex_shell() as shell:
        assert b"community" not in shell.run("get snmp").stdout
        assert b"SNMPv3" not in shell.run("get snmp").stdout


@pytest.mark.parametrize(("setting", "target", "stdout"), [
    ("ssid", "wlan1", b"wlan2 SSID: wrong\n"),
    ("state", "wlan1", b"wlan1 State: down\nwlan1 State: up\n"),
    ("channel", "wifi0", b"wifi0 Channel: 11 (2462 MHz) (unexpected mode)\n"),
    ("txpower", "wifi0", b"wifi0 Radio Off\n"),
    ("wlan-vlan", "wlan1", b"Name Forwarding Port-Type Untag Vlans\n---\nwlan1 WAN ACCESS 1 1,2\n"),
    ("syslog-ip", "syslog", b"Server IP: <not specified>\nServer Port: 514\n"),
    ("snmp-contact", "snmp", b"SNMPv2 sys contact : example\n"),
    ("telnet", "management-access", b"Telnet Service is unknown\n"),
    ("http", "management-access", b"HTTPs access is enabled\n"),
    ("ntp-server", "ntp", b"Active NTP Server : 192.0.2.10\nBackup NTP Server : 192.0.2.10\n"),
])
def test_other_or_incomplete_readback_shapes_are_unusable(setting, target, stdout):
    assert profile.SETTINGS[setting].parse(stdout, target) is None


@pytest.mark.parametrize("command", [
    "set interface eth0 forward wan type access untag 1",
    "set interface wlan102 forward wan type access untag 1",
    "set interface wlan1 forward wan type trunk untag 1",
    "set interface wlan1 forward wan type access untag 4095",
    "set channel wifi2 11",
    "set txpower wifi0 -25",
    "set syslog ip 256.0.0.1",
    "set syslog port 65536",
    "set syslog level 2",
    "set snmp system ro public",
    "set snmpv3 system contact example",
    "set state wlan102 down",
    "set https disable",
    "set https enable",
    "set http disabled",
    "set telnet off",
    "set ntp server ntp.example",
    "set ntp server 0.0.0.0",
    "set ntp disable",
    "set ntp update",
    "set ntp sync_interval 60",
    "set ssid wlan1 sample-ssid-after\nset state wlan0 down",
])
def test_write_boundary_rejects_unregistered_commands(command):
    assert not profile.writable(command)


# -- the compensation of a multi-step family: identity of every session, the deadline before every further set, a
# -- failed second step after a verified first one, an inverse answered without OK, recover on another AP ----------
SNMP_CHANGES = {"contact": "operator@example.invalid", "location": "example-location"}
SNMP_FORWARD = CASES[-1][3]
SNMP_INVERSE = CASES[-1][4]


def crash_at_step(runtime, index, state):
    """The worker dies when the journal stores the given state of the given step."""
    original_save = runtime.store.save

    def save(record):
        steps = record.get("zoneflex_transaction", {}).get("steps", [])
        if len(steps) > index and steps[index]["state"] == state:
            raise Crash()
        original_save(record)

    runtime.store.save = save


def snmp_states(record):
    return [step["state"] for step in record["zoneflex_transaction"]["steps"]]


def sessions_of(ap, commands, since=0):
    log = ap.state["log"][since:]
    return [next(number for number, sent in log if sent == command) for command in commands]


def test_second_step_failing_after_a_verified_first_returns_both_in_reverse_order(lab, captures):
    runtime, ap = lab
    submission = request(table="snmp", key="snmp", changes=SNMP_CHANGES)
    preview = execute.preview(runtime, "ap", submission)
    assert preview["commands"] == SNMP_FORWARD
    start = len(ap.state["log"])
    # the AP applies the location, but its answer lacks OK: Core closes the session, the return reads the state anew
    ap.fault(SNMP_FORWARD[1], 1, "unconfirmed")
    result = execute.apply(runtime, "ap", submission, expected_plan_sha256=preview["plan_sha256"])
    assert result["result"] == "reverted" and not result.get("device_blocked")
    assert result["reason_codes"] == [compensation.WRITE_UNCONFIRMED]
    assert ap.writes() == SNMP_FORWARD + SNMP_INVERSE
    assert snmp_states(result) == ["returned", "returned"]
    assert ap.state["replies"] == captures["before"]
    write, first_inverse, second_inverse = sessions_of(ap, [SNMP_FORWARD[0], *SNMP_INVERSE], start)
    assert first_inverse == second_inverse > write


def test_a_new_session_readback_that_fails_returns_both_steps_in_reverse_order(lab, captures):
    runtime, ap = lab
    submission = request(table="snmp", key="snmp", changes=SNMP_CHANGES)
    preview = execute.preview(runtime, "ap", submission)
    stale = captures["writes"][SNMP_FORWARD[0]]["get snmp"]
    # get snmp: the plan read of apply, baseline 2x, same-session readbacks 2x, new-session readbacks (location stale)
    ap.fault("get snmp", 7, "stale", stale)
    result = execute.apply(runtime, "ap", submission, expected_plan_sha256=preview["plan_sha256"])
    assert result["result"] == "reverted"
    assert result["reason_codes"] == [compensation.VERIFY_FAILED]
    assert ap.writes() == SNMP_FORWARD + SNMP_INVERSE
    assert snmp_states(result) == ["returned", "returned"]
    assert ap.state["replies"] == captures["before"]


def test_a_multi_step_family_stops_before_the_next_set_when_the_window_passed(lab, captures):
    runtime, ap = lab
    submission = request(table="snmp", key="snmp", changes=SNMP_CHANGES)
    preview = execute.preview(runtime, "ap", submission)
    # every clock read advances 200 s: the 120 s window has passed when the first step is verified
    runtime.monotonic.step = 200.0
    result = execute.apply(runtime, "ap", submission, expected_plan_sha256=preview["plan_sha256"])
    assert result["result"] == "reverted"
    assert result["reason_codes"] == [compensation.CONFIRMATION_TIMEOUT]
    assert snmp_states(result) == ["returned", "pending"]
    assert ap.writes() == [SNMP_FORWARD[0], SNMP_INVERSE[1]]
    assert ap.state["replies"] == captures["before"]


def test_an_unconfirmed_inverse_of_a_multi_step_family_is_settled_in_a_new_session(lab, captures):
    runtime, ap = lab
    submission = request(table="snmp", key="snmp", changes=SNMP_CHANGES)
    preview = execute.preview(runtime, "ap", submission)
    ap.fault("get snmp", 7, "stale", captures["writes"][SNMP_FORWARD[0]]["get snmp"])
    # the AP applies the inverse of the location, but its answer lacks OK
    ap.fault(SNMP_INVERSE[0], 1, "unconfirmed")
    result = execute.apply(runtime, "ap", submission, expected_plan_sha256=preview["plan_sha256"])
    assert result["result"] == "reverted" and not result.get("device_blocked")
    # the next session read the location before: its inverse is not sent again, the contact follows
    assert ap.writes() == SNMP_FORWARD + SNMP_INVERSE
    assert snmp_states(result) == ["returned", "returned"]
    assert ap.state["replies"] == captures["before"]


@pytest.mark.parametrize("key_change", [False, True], ids=["serial", "pin-and-serial"])
def test_recover_of_a_multi_step_family_on_another_ap_writes_nothing(zoneflex, lab, key_change):
    runtime, ap = lab
    build = zoneflex[3]
    submission = request(table="snmp", key="snmp", changes=SNMP_CHANGES)
    preview = execute.preview(runtime, "ap", submission)
    crash_at_step(runtime, 1, "sending")
    with pytest.raises(Crash):
        execute.apply(runtime, "ap", submission, expected_plan_sha256=preview["plan_sha256"])
    assert ap.writes() == SNMP_FORWARD[:1]
    # another AP answers under the same inventory name (same serial check either way; a new pin is refused unseen)
    ap.update(serial=OTHER_SERIAL)
    restarted, _ = build(key=OTHER_KEY) if key_change else build()
    start = len(ap.commands())
    (settled,) = execute.recover(restarted, "ap")
    assert settled["result"] == "unknown" and settled["device_blocked"] is True
    assert settled["reason_codes"] == [compensation.IDENTITY_MISMATCH]
    assert ap.commands(start) == ([] if key_change else ["exit"])
    assert ap.writes() == SNMP_FORWARD[:1]


@pytest.mark.parametrize(("table", "key", "changes", "forward", "inverse"), CASES, ids=[case[0] for case in CASES])
def test_every_family_refuses_a_write_session_on_another_ap(lab, table, key, changes, forward, inverse):
    runtime, ap = lab
    impact = key if table in profile.IMPACT_TABLES else None
    submission = request(table=table, key=key, changes=changes, endpoint_impact=impact)
    preview = execute.preview(runtime, "ap", submission)
    # sessions of apply: the plan read, the write session
    ap.update(serials={next_session(ap, 2): OTHER_SERIAL})
    start = len(ap.commands())
    result = execute.apply(runtime, "ap", submission, expected_plan_sha256=preview["plan_sha256"])
    assert result["result"] == "rejected"
    assert result["reason_codes"] == [compensation.IDENTITY_MISMATCH]
    assert ap.writes() == []
    # the write session proved nothing before it read: only its logout follows the plan read
    assert ap.commands(start)[-1:] == ["exit"]


@pytest.mark.parametrize(("table", "key", "changes", "forward", "inverse"), CASES, ids=[case[0] for case in CASES])
def test_recover_returns_every_family_from_the_approved_plan(zoneflex, lab, captures, table, key, changes, forward,
                                                            inverse):
    runtime, ap = lab
    build = zoneflex[3]
    impact = key if table in profile.IMPACT_TABLES else None
    submission = request(table=table, key=key, changes=changes, endpoint_impact=impact)
    preview = execute.preview(runtime, "ap", submission)
    crash_at_step(runtime, len(forward) - 1, "sent")
    with pytest.raises(Crash):
        execute.apply(runtime, "ap", submission, expected_plan_sha256=preview["plan_sha256"])
    assert ap.writes() == forward
    restarted, _ = build()
    (settled,) = execute.recover(restarted, "ap")
    assert settled["result"] == "reverted"
    assert settled["reason_codes"] == [compensation.INTERRUPTED]
    assert ap.writes() == forward + inverse
    assert ap.state["replies"] == captures["before"]


# -- r4 ------------------------------------------------------------------------------------------------------------
def test_every_replayed_write_has_its_captured_answer(captures):
    assert set(captures["write_frames"]) == set(captures["writes"])
    for command, frame in captures["write_frames"].items():
        assert frame.split("\n", 1)[0] == command and "\nOK\n" in frame
    for case in CASES:
        assert set(case[3]) | set(case[4]) <= set(captures["write_frames"])


def syslog_frame(captures, ip):
    """The captured syslog read of the AP; the literal 0.0.0.0 form is derived (another firmware may print it)."""
    frame = captures["before"]["get syslog info"]
    assert "<not specified>" in frame
    return frame.replace("<not specified>", ip)


def core_output(frame):
    """The stdout Core returns for a captured frame: the lines between the echo and OK."""
    lines = frame.split("\n")
    return "\n".join(lines[1:lines.index("OK")]).encode() + b"\n"


def test_syslog_read_keeps_not_specified_and_a_literal_zero_address_apart(captures):
    setting = profile.SETTINGS["syslog-ip"]
    assert setting.parse(core_output(captures["before"]["get syslog info"])) == "<not specified>"
    assert setting.parse(core_output(syslog_frame(captures, "0.0.0.0"))) == "0.0.0.0"
    # both forms are written back with the live-measured clear command
    assert setting.render("<not specified>") == setting.render("0.0.0.0") == "set syslog ip 0.0.0.0"


def test_clearing_the_syslog_destination_predicts_the_unset_form(lab, captures):
    runtime, ap = lab
    replies = ap.state["replies"]
    replies["get syslog info"] = captures["writes"]["set syslog ip 192.0.2.2"]["get syslog info"]
    ap.update(replies=replies)
    submission = request(table="syslog", key="syslog", changes={"ip": "0.0.0.0"}, endpoint_impact="syslog")
    preview = execute.preview(runtime, "ap", submission)
    assert preview["commands"] == ["set syslog ip 0.0.0.0"] and preview["inverse"] == ["set syslog ip 192.0.2.2"]
    assert preview["predicted"] == {"before": {"syslog-ip": "192.0.2.2"}, "after": {"syslog-ip": "<not specified>"}}
    record = execute.apply(runtime, "ap", submission, expected_plan_sha256=preview["plan_sha256"])
    assert record["result"] == "confirmed"
    undo_preview = execute.preview_undo(runtime, record["change_id"], "restore", issue=True)
    assert undo_preview["commands"] == ["set syslog ip 192.0.2.2"]
    undo = execute.undo(runtime, record["change_id"], "restore", expected_plan_sha256=undo_preview["plan_sha256"])
    assert undo["result"] == "confirmed"
    assert ap.writes() == ["set syslog ip 0.0.0.0", "set syslog ip 192.0.2.2"]


@pytest.mark.parametrize("shown", ["<not specified>", "0.0.0.0"])
def test_clearing_an_unset_syslog_destination_is_no_change(lab, captures, shown):
    runtime, ap = lab
    replies = ap.state["replies"]
    replies["get syslog info"] = syslog_frame(captures, shown)
    ap.update(replies=replies)
    with pytest.raises(Rejected) as caught:
        execute.preview(runtime, "ap", request(table="syslog", key="syslog", changes={"ip": "0.0.0.0"},
                                               endpoint_impact="syslog"))
    assert caught.value.reason_codes == [profile.REASON_NO_CHANGE]
    assert ap.writes() == []


def test_a_return_to_a_literal_zero_address_is_not_verified_by_not_specified(lab, captures):
    runtime, ap = lab
    replies = ap.state["replies"]
    replies["get syslog info"] = syslog_frame(captures, "0.0.0.0")
    ap.update(replies=replies)
    submission = request(table="syslog", key="syslog", changes={"ip": "192.0.2.2"})
    preview = execute.preview(runtime, "ap", submission)
    assert preview["predicted"]["before"] == {"syslog-ip": "0.0.0.0"}
    assert preview["inverse"] == ["set syslog ip 0.0.0.0"]
    # derived fault: the AP applies the write without OK; the return then shows the measured "<not specified>"
    ap.fault("set syslog ip 192.0.2.2", 1, "unconfirmed")
    result = execute.apply(runtime, "ap", submission, expected_plan_sha256=preview["plan_sha256"])
    assert result["result"] == "unknown" and result["device_blocked"] is True
    assert result["reason_codes"] == [compensation.RETURN_UNVERIFIED]
    assert ap.writes() == ["set syslog ip 192.0.2.2", "set syslog ip 0.0.0.0"]


def test_an_unconfirmed_radio_write_that_still_shows_the_old_value_gets_its_inverse(lab, captures, monkeypatch):
    runtime, ap = lab
    waits = []
    executor = compensation.Executor
    monkeypatch.setattr(compensation, "Executor", lambda *args, **kwargs: executor(*args, **kwargs, wait=waits.append))
    submission = request(table="radio", key="wifi0", changes={"channel": 11}, endpoint_impact="wifi0")
    preview = execute.preview(runtime, "ap", submission)
    # derived fault: the answer lacks OK and the radio keeps its old channel for the whole polling of the return
    ap.fault("set channel wifi0 11", 1, "unconfirmed_ignored")
    result = execute.apply(runtime, "ap", submission, expected_plan_sha256=preview["plan_sha256"])
    assert result["result"] == "reverted" and not result.get("device_blocked")
    assert result["reason_codes"] == [compensation.WRITE_UNCONFIRMED]
    # the old channel after the polling is no proof of a return: the inverse is written and verified
    assert ap.writes() == ["set channel wifi0 11", "set channel wifi0 auto"]
    assert [step["state"] for step in result["zoneflex_transaction"]["steps"]] == ["returned"]
    assert waits == [2] * 7
    assert ap.state["replies"] == captures["before"]


def test_a_refused_radio_write_is_returned_without_an_inverse(lab, captures, monkeypatch):
    runtime, ap = lab
    executor = compensation.Executor
    monkeypatch.setattr(compensation, "Executor", lambda *args, **kwargs: executor(*args, **kwargs, wait=lambda _: None))
    submission = request(table="radio", key="wifi0", changes={"channel": 11}, endpoint_impact="wifi0")
    preview = execute.preview(runtime, "ap", submission)
    echo, body = captures["refused"].split("\n", 1)
    ap.fault("set channel wifi0 11", 1, "error", "set channel wifi0 11\n" + body)
    result = execute.apply(runtime, "ap", submission, expected_plan_sha256=preview["plan_sha256"])
    assert result["result"] == "reverted"
    assert result["reason_codes"] == [compensation.WRITE_REFUSED]
    assert ap.writes() == ["set channel wifi0 11"]


def test_the_command_limit_is_the_limit_of_the_core_session():
    from netops_core.plugins.ru.identity import ruckus_zoneflex_ssh

    assert profile.MAX_COMMAND == ruckus_zoneflex_ssh._MAX_COMMAND
    # the longest value of every family fits the limit
    longest = {"snmp-contact": "a" * 255, "snmp-location": "a" * 255, "device-name": "a" * 32, "ssid": "a" * 32}
    for name, value in longest.items():
        assert len(profile.SETTINGS[name].render(value, "wlan15")) <= profile.MAX_COMMAND


@pytest.mark.parametrize("side", ["write", "inverse"])
def test_a_write_or_inverse_over_the_command_limit_is_refused_in_the_preview(lab, monkeypatch, side):
    runtime, ap = lab
    long_value = "a" * 255
    contact = "operator@example.invalid"
    if side == "inverse":
        replies = ap.state["replies"]
        replies["get snmp"] = replies["get snmp"].replace("https://support.example.invalid", long_value)
        ap.update(replies=replies)
    # a lower limit stands in for a Core session that sends fewer characters than the longest command
    monkeypatch.setattr(profile, "MAX_COMMAND", len("set snmp system contact ") + 254)
    submission = request(table="snmp", key="snmp", changes={"contact": long_value if side == "write" else contact})
    with pytest.raises(Rejected) as caught:
        execute.preview(runtime, "ap", submission)
    assert caught.value.reason_codes == [profile.REASON_COMMAND_LENGTH] == ["zoneflex_command_too_long"]
    assert ap.writes() == []


RETURN_SESSIONS = "Admin verifies the return in the session of the return and in a new SSH session."


@pytest.mark.parametrize(("table", "key", "changes", "forward", "inverse"), CASES, ids=[case[0] for case in CASES])
def test_the_profile_names_the_sessions_in_which_the_return_is_verified(lab, captures, monkeypatch, table, key, changes,
                                                                       forward, inverse):
    runtime, ap = lab
    executor = compensation.Executor
    monkeypatch.setattr(compensation, "Executor", lambda *args, **kwargs: executor(*args, **kwargs, wait=lambda _: None))
    impact = key if table in profile.IMPACT_TABLES else None
    submission = request(table=table, key=key, changes=changes, endpoint_impact=impact)
    preview = execute.preview(runtime, "ap", submission)
    start = len(ap.state["log"])
    # the AP applies the last change, but its answer lacks OK
    ap.fault(forward[-1], 1, "unconfirmed")
    result = execute.apply(runtime, "ap", submission, expected_plan_sha256=preview["plan_sha256"])
    assert result["result"] == "reverted" and ap.state["replies"] == captures["before"]
    log = ap.state["log"][start:]
    (change,), (back,) = ({session for session, sent in log if sent in commands} for commands in (forward, inverse))
    last = max(number for number, (_session, sent) in enumerate(log) if sent == inverse[-1])
    reads = {step["read"] for step in result["zoneflex_transaction"]["steps"]}
    # the return is written in a second session and read back there and in a third one, never in the first
    assert change < back
    assert {session for session, sent in log[last:] if sent in reads} == {back, back + 1}
    text = load_profiles()[("ruckus_zoneflex", table)].rollback_evidence
    assert RETURN_SESSIONS in text and "original and" not in text
