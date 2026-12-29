"""The restoration check after an interruption accepts an approved downstream switch only on proof of its return.

oneshot.OffOn.oneshot_restored is the current-state check of `admin recover` (behind the journal check of
oneshot_recovered) and of MCP admin_unblock. With the port link up and the approved chassis listed it accepts the
switch only when the journal holds the proven return (neighbor_chassis in on_observed, written only by the wait through
endpoint_neighbors.ReturnWatch), or when the reading itself proves a fresh entry by the rules of ReturnWatch: every
approved entry younger than the time since the journaled on_sent step. ExtremeXOS 33.7.1.6 keeps an LLDP entry after
the link is lost until its TTL of 120 seconds expires, so presence alone proves nothing.

The tests use the X435 with the captured HP switch on port 3 (fixtures exos_port_poe/x435__lldp-hp-bridge.out) and
the real preview, apply, recover and unblock preview of Admin over the fake transport."""

import calendar
import re
import time

import pytest

from netops_admin import execute, oneshot, plugin_host
from netops_admin.errors import Rejected
from test_exos_oneshot_endpoints import HP_NEIGHBOR, X435PoweredSwitch, endpoint_request
from test_exos_port_admin_poe import poe_runtime

exos_poe = plugin_host.xt_layer("plan.exos_poe")

DETAIL = "show lldp port 3 neighbors detailed"
ON_SENT = "2026-11-28T15:20:46Z"
SENT_EPOCH = calendar.timegm(time.strptime(ON_SENT, "%Y-%m-%dT%H:%M:%SZ"))
CHASSIS = [HP_NEIGHBOR[0]]
NOT_RETURNED = "the port or its powered endpoint has not returned"


class AgedX435(X435PoweredSwitch):
    """The X435 whose LLDP entry of the HP switch shows a chosen age and whose port 3 link can be down (E/R)."""

    def __init__(self):
        super().__init__()
        self.age = None
        self.link_up = True

    def answer(self, command):
        text = super().answer(command)
        if command == "show ports 3 no-refresh" and not self.link_up:
            return text.replace("E     A", "E     R")
        if self.age is not None and command == DETAIL:
            return re.sub(r"age \d+ seconds", f"age {self.age} seconds", text)
        if self.age is not None and command == "show lldp neighbors":
            return re.sub(r"(%s\s+\S+\s+120\s+)\d+" % re.escape(HP_NEIGHBOR[0]), rf"\g<1>{self.age}", text)
        return text


def approved_plan(tmp_path, device):
    runtime = poe_runtime(tmp_path, device)
    preview = exos_poe.preview(runtime, "sw", endpoint_request("poe-cycle"), action="poe-cycle")
    assert preview["result"] == "ready", preview
    assert preview["port_impact"]["neighbors"][0]["neighbor_class"] == "downstream_switch"
    return {"platform": "exos", "key": preview["key"], "port_impact": preview["port_impact"],
            "oneshot": preview["oneshot"]}


def test_since_on_sent_reads_the_journal_conservatively():
    record = {"steps": [{"step": "off_sent", "at": "2026-11-28T15:20:30Z"}, {"step": "on_sent", "at": ON_SENT}]}
    # whole journal seconds: one second less than the wall-clock difference, never more than the real time
    assert execute.since_on_sent(record, now=SENT_EPOCH + 60) == 59
    assert execute.since_on_sent({"steps": [{"step": "off_sent", "at": ON_SENT}]}, now=SENT_EPOCH + 60) is None
    assert execute.since_on_sent({"steps": [{"step": "on_sent", "at": "not a time"}]}, now=SENT_EPOCH) is None
    assert execute.since_on_sent(record, now=SENT_EPOCH - 30) < 0


@pytest.mark.parametrize("case,age,since_on,journal,link,expected", [
    # interrupted after the on step, link up, the entry kept from before the off step (older than the on step)
    ("stale", 100, 59, False, True, False),
    ("stale-equal", 59, 59, False, True, False),
    # a new entry after the on step, read now
    ("fresh", 5, 59, False, True, True),
    # no journaled on_sent: nothing to measure the age against
    ("fresh-without-on-sent", 5, None, False, True, False),
    # the journal holds the return the wait proved: a later age does not matter
    ("journal-proven", 100, None, True, True, True),
    # never without the port link up, also with the proven return in the journal
    ("journal-proven-link-down", 5, 59, True, False, False),
    ("fresh-link-down", 5, 59, False, False, False),
])
def test_restored_accepts_only_a_proven_or_fresh_return(tmp_path, case, age, since_on, journal, link, expected):
    device = AgedX435()
    plan = approved_plan(tmp_path, device)
    device.age, device.link_up = age, link
    before = exos_poe._action_state(device, "poe-cycle", "3")
    cycle = {"before": before, "after": dict(before, **({"neighbor_chassis": CHASSIS} if journal else {}))}
    driver = oneshot.driver_for(plan)
    assert driver.oneshot_restored(device, plan, cycle, since_on=since_on) is expected, case


def test_a_platform_without_an_age_needs_the_journal(tmp_path):
    """IOS, IOS XE and NX-OS print no age: without the journaled return the current reading confirms nothing."""
    device = AgedX435()
    plan = approved_plan(tmp_path, device)
    device.age = 5
    before = exos_poe._action_state(device, "poe-cycle", "3")
    ageless = oneshot.OffOn(exos_poe._action_state, exos_poe._action_off, exos_poe._action_restored,
                            exos_poe._action_ready, exos_poe._action_send, "",
                            read_neighbors=plugin_host.xt_layer("adapter.exec_exos").port_neighbors, read_link=exos_poe._action_link)
    assert ageless.oneshot_restored(device, plan, {"before": before}, since_on=59) is False
    assert ageless.oneshot_restored(device, plan, {"before": before, "after": {"neighbor_chassis": CHASSIS}},
                                    since_on=None) is True


class Interrupted(BaseException):
    pass


def interrupted_after_on_sent(tmp_path, monkeypatch, device):
    """apply stops right after it journaled on_sent; recover then settles it as unknown and the device is blocked."""
    runtime = poe_runtime(tmp_path, device)
    request = endpoint_request("poe-cycle")
    approved = exos_poe.preview(runtime, "sw", request, action="poe-cycle")
    assert approved["result"] == "ready", approved
    step = execute._step

    def interrupt(runtime, record, name, detail=None):
        step(runtime, record, name, detail)
        if name == "on_sent":
            raise Interrupted

    with monkeypatch.context() as fault:
        fault.setattr(execute, "_step", interrupt)
        with pytest.raises(Interrupted):
            exos_poe.apply(runtime, "sw", request, action="poe-cycle", expected_plan_sha256=approved["plan_sha256"])
    assert device.applied_blocks == [["disable inline-power ports 3"], ["enable inline-power ports 3"]]
    record, = execute.recover(runtime, "sw")
    steps = [event["step"] for event in record["steps"]]
    assert record["result"] == "unknown" and record["reason_codes"] == ["action_interrupted"], record
    assert "on_sent" in steps and "on_observed" not in steps
    assert "neighbor_chassis" not in record["cycle"].get("after", {})
    sent = next(event["at"] for event in record["steps"] if event["step"] == "on_sent")
    since = execute.since_on_sent
    # 60 seconds after the journaled on step, measured from the journal as admin_unblock does
    at = calendar.timegm(time.strptime(sent, "%Y-%m-%dT%H:%M:%SZ"))
    monkeypatch.setattr(execute, "since_on_sent", lambda record, now=None: since(record, now=at + 60))
    device.advance(120)  # the powered HP switch draws power again
    return runtime, record


@pytest.mark.parametrize("case", ["stale", "fresh"])
def test_unblock_after_an_interruption_needs_a_fresh_entry(tmp_path, monkeypatch, case):
    device = AgedX435()
    runtime, record = interrupted_after_on_sent(tmp_path, monkeypatch, device)
    device.age = 100 if case == "stale" else 5
    assert device.link_up
    if case == "stale":
        with pytest.raises(Rejected) as refused:
            execute.preview_unblock(runtime, "sw")
        assert refused.value.reason_codes == ["unblock_state_unverified"]
        assert NOT_RETURNED in refused.value.reasons[0]
    else:
        try:
            checked = execute.preview_unblock(runtime, "sw")
        except Rejected as exc:
            assert NOT_RETURNED not in " ".join(exc.reasons), exc.reasons
        else:
            assert checked["result"] == "ready", checked
    assert runtime.store.operation(record["change_id"])["result"] == "unknown"


# ---- admin recover of an action interrupted after its confirmed wait ------------------------------------------

def _interrupt_confirmed(monkeypatch):
    """The live run stops right before it journals the confirmed result (after on_observed and the postcheck)."""
    finish = execute._finish

    def interrupted(runtime, record, result, *args, **kwargs):
        if result == "confirmed" and "recovery_start" not in [event["step"] for event in record["steps"]]:
            raise Interrupted
        return finish(runtime, record, result, *args, **kwargs)

    monkeypatch.setattr(execute, "_finish", interrupted)


@pytest.mark.parametrize("case", ["link-up", "link-down", "other-chassis"])
def test_exos_recover_needs_the_journaled_return_and_the_link_up_now(tmp_path, monkeypatch, case):
    from test_lldp_return_freshness import StaleLldpX435

    device = StaleLldpX435(link_up_after=75)
    runtime = poe_runtime(tmp_path, device)
    request = endpoint_request("poe-cycle")
    approved = exos_poe.preview(runtime, "sw", request, action="poe-cycle")
    assert approved["result"] == "ready", approved
    with monkeypatch.context() as fault:
        _interrupt_confirmed(fault)
        with pytest.raises(Interrupted):
            exos_poe.apply(runtime, "sw", request, action="poe-cycle", expected_plan_sha256=approved["plan_sha256"])
    running, = runtime.store.running("sw")
    assert running["cycle"]["after"]["neighbor_chassis"] == CHASSIS
    if case == "link-down":
        device.link_up_after = 10 ** 6  # the link of the HP switch is down at the time of recover
    elif case == "other-chassis":
        device.detail = device.detail.replace("00:00:5E:00:53:30", "00:00:5E:00:53:31")
    writes = list(device.applied_blocks)
    record, = execute.recover(runtime, "sw")
    assert device.applied_blocks == writes
    if case == "link-up":
        assert record["result"] == "confirmed", record
    else:
        assert record["result"] == "unknown", record
        assert record["reason_codes"] == ["action_interrupted"]


@pytest.mark.parametrize("case", ["link-up", "link-down"])
def test_nxos_bounce_recover_needs_the_link_up_now(tmp_path, monkeypatch, case):
    """The NX-OS bounce keeps its timed safeguard: exec_nxos.recover_bounce checks the journaled return, the approved
    chassis now and the port link up now (the switch was connected, so the link was up before the bounce)."""
    import json

    from oneshot_endpoint_replay import replay_check
    from test_downstream_switch_execution import setup

    device, runtime, name, port, _, req, answers, safety, _, _ = setup("nxos", tmp_path, monkeypatch)
    adapter = plugin_host.cisco_layer("adapter.exec_nxos")
    state_cmd = f"show interface {port} | json"
    up = json.loads(answers[state_cmd])
    down = json.loads(answers[state_cmd])
    down["TABLE_interface"]["ROW_interface"].update(admin_state="down", state="down")
    link_down = json.loads(answers[state_cmd])
    link_down["TABLE_interface"]["ROW_interface"].update(state="down")
    discovery = {command: text for command, text in answers.items()
                 if command.startswith(("show lldp neighbors", "show cdp neighbors"))}
    replay_check(monkeypatch, device, safety, discovery=discovery)
    check = device.check_query
    now = {"recovering": False}

    def read(command):
        if command == state_cmd and "shutdown" in device.interface(port):
            return json.dumps(down)
        if command == state_cmd and now["recovering"] and case == "link-down":
            return json.dumps(link_down)
        return check(command)

    monkeypatch.setattr(device, "check_query", read)
    request = req(port)
    preview = adapter.preview(runtime, name, "port-bounce", request)
    assert preview["result"] == "ready", preview
    execution = plugin_host.host().execute
    persist = execution.persist

    def interrupt(*_args, **_kwargs):
        raise Interrupted

    monkeypatch.setattr(execution, "persist", interrupt)
    with pytest.raises(Interrupted):
        adapter.apply(runtime, name, "port-bounce", request, expected_plan_sha256=preview["plan_sha256"])
    monkeypatch.setattr(execution, "persist", persist)
    running, = runtime.store.running(name)
    assert running["cycle"]["after"]["neighbor_chassis"] == ["0000.5e00.53a1"]
    assert running["cycle"]["after"]["link"] == "up"
    now["recovering"] = True
    if case == "link-down":
        # the interface state of every reader at recover, also of the write account
        query = device.query
        monkeypatch.setattr(device, "query", lambda command: json.dumps(link_down) if command == state_cmd
                            else query(command))
    record, = execute.recover(runtime, name)
    if case == "link-up":
        assert record["result"] == "confirmed", record
    else:
        assert record["result"] == "unknown", record
        assert record["reason"] == "interrupted; bounce link restoration unverified"
