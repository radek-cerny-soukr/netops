"""Fixed clocks, journal boundaries and prediction order across the Admin plugin boundary."""

import hashlib
import json
from types import SimpleNamespace as NS

import pytest

from netops_admin import audit, execute, execute_clear, oneshot, plugin_host, prediction
from netops_core.plugins.ar.adapter import eos_clear, eos_cycle, exec_eos
from netops_core.plugins.ju.adapter import junos_cycle, junos_maintenance


def journal(monkeypatch, target, events):
    services = plugin_host.host().execute
    monkeypatch.setattr(execute, "_clear_target", lambda platform, request: target)
    monkeypatch.setattr(execute, "_spec", lambda record: "spec")
    monkeypatch.setattr(execute, "_step", lambda runtime, record, name, detail=None: events.append(name))
    monkeypatch.setattr(execute, "_finish", lambda runtime, record, result, reason=None, **kw: (result, reason, kw))
    monkeypatch.setattr(services, "step", execute._step)
    monkeypatch.setattr(services, "spec", execute._spec)
    monkeypatch.setattr(execute, "time", NS(time=lambda: events.append("clock") or 130))


@pytest.mark.parametrize("age, result", [(5, "confirmed"), (6, "unknown")])
def test_counter_clear_uses_send_guard_and_readback_time(monkeypatch, age, result):
    events = []
    journal(monkeypatch, "Ethernet1", events)
    ticks = iter([20, 23])
    runtime = NS(monotonic=lambda: events.append("tick") or next(ticks))
    before = dict(port="Ethernet1", link="up", clearing=90, counters=dict.fromkeys(eos_clear.COUNTER_NAMES, 1000))
    observed = dict(before, clearing=age, counters=dict.fromkeys(eos_clear.COUNTER_NAMES, 0))
    plan = dict(platform="eos", table=eos_clear.COUNTERS, commands=["clear counters Ethernet1"],
                snapshot_sha256=eos_clear.config_digest("config"), predicted={"before": before})
    record = dict(plan=plan, created_at_epoch=101)
    guard = lambda: events.append("guard") or True

    def apply(commands, spec):
        assert access.line_guard()
        events.append((commands, spec))
        return 1

    def observe(reader, table, target):
        assert isinstance(reader, plugin_host.PluginAccess)
        assert access.line_guard is guard
        events.append((table, target))
        return observed

    original = eos_clear.readback

    def readback(plan, state, elapsed, *, since_send):
        events.append((elapsed, since_send))
        return original(plan, state, elapsed, since_send=since_send)

    access = NS(line_guard=guard, apply=apply, fresh_ssh_readback=lambda: events.append("fresh"),
                snapshot=lambda: events.append("snapshot") or "config")
    monkeypatch.setattr(exec_eos, "observe_clear", observe)
    monkeypatch.setattr(eos_clear, "readback", readback)
    outcome = execute_clear._execute_clear(runtime, access, record, None)
    assert outcome == (("confirmed", None, {}) if result == "confirmed" else
                       ("unknown", "clear readback mismatch", {"verified_clear_config": False}))
    assert record["readback"] == observed
    assert events == ["change_start", "guard", "tick", (plan["commands"], "spec"), "change_applied", "fresh",
                      (plan["table"], "Ethernet1"), "tick", "clock", (29, 3), "snapshot",
                      "postcheck_passed" if result == "confirmed" else "postcheck_failed"]


def test_reboot_samples_clock_after_prechecks_before_dispatch(monkeypatch):
    events = []
    journal(monkeypatch, junos_maintenance.Target(), events)
    plan = dict(platform="junos", op="reboot", predicted={"before": {"boot_time": 70}},
                snapshot_sha256=hashlib.sha256(b"config").hexdigest())
    record = dict(plan=plan)
    access = NS(snapshot=lambda: events.append("snapshot") or "config")
    monkeypatch.setattr(junos_maintenance, "observe", lambda reader: events.append("observe") or ({"boot_time": 70}, 95))
    monkeypatch.setattr(junos_maintenance, "prechecks", lambda *args: events.append("checks"))
    monkeypatch.setattr(junos_maintenance, "send", lambda reader, spec: events.append(("send", spec)) or True)
    assert execute_clear._execute_clear(None, access, record, None) is record
    assert list(record.items()) == [("plan", plan), ("requested_at", 130), ("device_requested_at", 95),
                                    ("result", "restarting")]
    assert events == ["snapshot", "observe", "checks", "clock", "change_start", ("send", "spec"), "change_applied"]


@pytest.mark.parametrize("start, end, result", [(189, 189, "confirmed"), (189, 190, "unknown"), (190, 190, "unknown")])
def test_reboot_readback_must_finish_inside_the_approved_window(monkeypatch, start, end, result):
    events = []
    journal(monkeypatch, junos_maintenance.Target(), events)
    services = plugin_host.host().execute
    monkeypatch.setattr(services, "stored_plan", lambda runtime, record: record["plan"])
    monkeypatch.setattr(services, "finish", execute._finish)
    plan = {"platform": "junos", junos_maintenance.WINDOW: 60, "host_key_fingerprint": "pinned",
            "snapshot_sha256": hashlib.sha256(b"config").hexdigest(),
            "predicted": {"before": {"boot_time": 70}, "after": {"name": "sw"}}}
    record = dict(plan=plan, requested_at=130, device_requested_at=95,
                  steps=[{"step": "change_start"}, {"step": "change_applied"}])
    device = NS(platform="junos", host_key_fingerprint="pinned")
    reader = NS(snapshot=lambda: events.append("snapshot") or "config", read_seconds=30)
    runtime = NS(monotonic=lambda: 10, access_factory=lambda device: events.append("open") or reader)

    def observe(access):
        events.append(("read", access.read_seconds))
        return {"boot_time": 105, "name": "sw"}, 150

    monkeypatch.setattr(junos_maintenance, "observe", observe)
    clock = iter([start, end])
    dispatch = plugin_host.family_layer("junos", "adapter.family_junos_dispatch")
    status, _, details = dispatch.verify_reboot(runtime, device, record, now=lambda: next(clock))
    assert status == result
    assert details == ({} if result == "confirmed" else {"reason_code": junos_maintenance.UNVERIFIED})
    expected = ["open", ("read", 1), "snapshot"] if start < 190 else []
    assert events == expected + (["postcheck_passed"] if result == "confirmed" else [])
    assert reader.read_seconds == 30


class Interrupted(BaseException):
    pass


@pytest.mark.parametrize("platform, module, port, up, down", [
    ("eos", eos_cycle, "Ethernet1", {"status": "connected"}, {"status": "disabled"}),
    ("junos", junos_cycle, "ge-0/0/1", {"admin": "up", "link": "up"}, {"admin": "down", "link": "down"}),
])
@pytest.mark.parametrize("stop", ["off_sent", "on_observed"])
def test_restart_only_confirms_a_complete_cycle(monkeypatch, platform, module, port, up, down, stop):
    events, saved = [], []
    action = oneshot.off_on_plan("port-bounce", ["off"], ["on"], pause=5, on_seconds=30)
    plan = dict(platform=platform, key=port, oneshot=action, cycle_state={"link": up.get("link", up.get("status"))})
    record = dict(plan=plan, device="switch", change_id="test")
    state = up

    def apply(commands, spec):
        nonlocal state
        events.append((commands, spec))
        state = down if commands == ["off"] else up
        return len(commands)

    def save(row):
        saved.append(json.dumps(row))
        if row["steps"][-1]["step"] == stop:
            raise Interrupted

    access = NS(apply=apply)
    runtime = NS(store=NS(save=save), audit=NS(event=lambda event, **kw: events.append(kw["step"])),
                 access_factory=lambda device: access, monotonic=lambda: 10, sleep=events.append)
    monkeypatch.setattr(audit, "now_utc", lambda: "2020-01-01T00:00:00Z")
    monkeypatch.setattr(execute, "_spec", lambda record: "spec")
    monkeypatch.setattr(execute, "_finish", lambda rt, row, result, reason=None, **kw: (result, kw.get("reason_code")))
    monkeypatch.setattr(oneshot, "recheck", lambda *args: events.append("recheck"))
    monkeypatch.setattr(oneshot, "_postcheck", lambda *args: events.append("postcheck") or True)
    monkeypatch.setattr(module, "_state", lambda *args, **kw: state)
    with pytest.raises(Interrupted):
        oneshot.run(runtime, None, access, record, plan, None)
    resumed = json.loads(saved[-1])
    outcome = oneshot.recover(runtime, None, resumed, resumed["plan"], None)
    expected = ["recheck", "change_start", "off_sending", (["off"], "spec")]
    if stop == "off_sent":
        assert outcome == ("unknown", "action_interrupted")
        assert resumed["cycle"] == {"before": up, "current": down}
        expected += ["recovery_start", "action_readback"]
    else:
        assert outcome == ("confirmed", None)
        assert resumed["cycle"] == {"before": up, "down": down, "after": up}
        expected += ["off_sent", "off_observed", 5, "on_sending", (["on"], "spec"), "on_sent",
                     "recovery_start", "postcheck"]
    assert events == expected
    assert [json.loads(row)["steps"][-1] for row in saved] == resumed["steps"]


def test_driver_lifetime_and_missing_driver(monkeypatch):
    first = oneshot.driver_for({"platform": "eos"})
    assert isinstance(first, oneshot.OffOn)
    assert oneshot.driver_for({"platform": "eos"}) is first
    other = oneshot.driver_for({"platform": "junos"})
    assert isinstance(other, oneshot.OffOn)
    assert oneshot.driver_for({"platform": "junos"}) is not other
    monkeypatch.delattr(junos_cycle, "ONESHOT_DRIVER")
    monkeypatch.delattr(eos_cycle, "ONESHOT_DRIVER")
    monkeypatch.delattr(eos_cycle, "bind_oneshot")
    for platform in ("eos", "junos", "unknown"):
        assert oneshot.action_adapter(platform) is None
        assert oneshot.driver_for({"platform": platform}) is None


@pytest.mark.parametrize("platform, port, before, after", [
    ("eos", "Ethernet1", "interface Ethernet1\r\n   description old\r\n   switchport\r\n!\r\nend\r\n",
     "interface Ethernet1\n   switchport\n   description new\n!\nend\n"),
    ("junos", "ge-0/0/1", "set system host-name sw\r\nset interfaces ge-0/0/1 description old\r\n",
     "set system host-name sw\nset interfaces ge-0/0/1 description new\n"),
])
def test_prediction_audit_and_inverse(platform, port, before, after):
    def plan(value):
        return dict(platform=platform, table="interface", key=port,
                    commands=[f"set interfaces {port} description {value}"] if platform == "junos" else [],
                    predicted={"after": {"description": value}})

    forward = plan("new")
    original = json.dumps(forward)
    assert prediction.snapshot_after(before, forward) == after
    assert json.dumps(forward) == original
    assert prediction.audited(after, forward) == after
    assert prediction.snapshot_after(after, plan("old")) == after.replace("description new", "description old")


def test_active_renderer_keeps_indent_and_escaping():
    node = NS(attrs={"label": NS(unset=False, values=['a"b'])}, sub={}, entries={})
    renderer = plugin_host.exports("prediction")
    assert renderer.fortios_text(node, "  ") == ['  set label "a\\"b"']
