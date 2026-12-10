import asyncio
from concurrent.futures import ThreadPoolExecutor
from contextlib import nullcontext
from copy import deepcopy
from dataclasses import replace
from datetime import datetime, timezone
import hashlib
from http.client import HTTPConnection
import json
from pathlib import Path
import re
import socket
import time
from threading import Event, Lock
from types import SimpleNamespace

import pytest

from fake_fortios import FakeFortiOS
from test_execute import SECRET, audit_lines, make_runtime, request as fortios_address_request, steps
from test_mcp_server import arguments, call, mcp_server

from netops_admin.access import AccessError, DeviceAccess
from netops_admin.errors import StateUnreadable
from netops_admin import access as transport
from netops_admin import audit_gate, enrollment, engine, exec_fortios, execute, fortios, fortios_redact, oneshot, readiness
from netops_admin.config import Notify
from netops_admin.errors import Rejected
from netops_auditor.management import load_policy
from netops_core import vault
from netops_core.session import SessionError, _FortinetSession, _fortinet_prompt


CAPTURES = Path(__file__).parent / "fixtures" / "fortios_oneshot"
DHCP_CAPTURES = CAPTURES.with_name("fortios_webhook_dhcp")
AP_SERIAL = "FAPEXAMPLE0000001"
AP_MAC = "00:00:5e:00:53:01"


def _unqualified(preview):
    """Admin 1.0.14 shows no qualification notice (live verification or automated tests only) in a preview."""
    return not any("live verification" in check or "automated tests only" in check or "tested versions" in check
                   for check in preview["prechecks"])


def capture(name):
    return (CAPTURES / f"{name}.txt").read_text()


class Switch(FakeFortiOS):
    def __init__(self, data):
        super().__init__()
        self.data = data
        self.model = "fg60" if data == "fg60" else "fg80"
        self.config = capture(data + "-config")
        self.firmware = re.search(r" v([\d.]+),build(\d+)", capture(self.model + "-version")).groups()
        self.serial = re.search(r'edit "(S\w+)"', self.config)[1]
        self.port = "port5" if data == "fg80-spare" else "port3"
        self.key = f"{self.serial}:{self.port}"
        self.admin = "up"
        self.write_fault = None
        self.diagnostic_lost = False
        self.ap_is_bridge = True
        self.ap_capabilities = "BRWS"
        self.ap_neighbor = None
        self.ap_med_type = "-"
        self.managed_aps = ""
        self.ap_binding_reads = {}
        self.power = []
        self.reset_dialog = False
        self.reset_effect = "power"
        self.lldp_samples = []
        self.restore_link = True
        self.power_loss = capture("fg80-searching").replace("S224EPTF00000001", "S224EPTF00000002")
        self.powered = capture("fg80-powered")
        self.status = capture({"fg60": "fg60-port", "fg80-spare": "fg80-spare-port",
                               "fg80-poe": "fg80-active-port"}[data])

    def port_config(self):
        if self.admin == "up":
            return self.config
        marker = f'            edit "{self.port}"\n'
        return self.config.replace(marker, marker + "                set status down\n")

    def snapshot(self):
        config = super().snapshot()
        if self.model == "fg80":
            config = config.replace("FGT60F-", "FGT80F-", 1)
        return config + self.port_config()

    def query(self, command):
        assert "api-user" not in command and "show system global" != command
        return super().query(command)

    def query_status(self, command):
        return 0, self.check_query(command)

    def check_query(self, command):
        if command in self.ap_binding_reads:
            return self.ap_binding_reads[command]
        if command == f"show {fortios.MANAGED_SWITCH} {self.serial}":
            return self.port_config()
        prefix = exec_fortios.SWITCH_INFO
        if command == f"{prefix} status":
            version = ("FortiSwitch-108E v7.4.9,build0946" if self.model == "fg60"
                       else "FortiSwitch-224E-POE v8.0.1,build0069")
            return f"Managed Switch : {self.serial}  0\nVersion: {version}\nSerial-Number: {self.serial}\n"
        if command == f"{prefix} port-stats {self.serial} {self.port}":
            if self.diagnostic_lost:
                return "Permission denied"
            if self.admin == "down":
                return self.status.replace("SW Admin up", "SW Admin down").replace(
                    "line protocol is up", "line protocol is down")
            if not self.restore_link and self.applied_blocks:
                return self.status.replace("line protocol is up", "line protocol is down")
            return self.status
        if command == f"{prefix} trunk status {self.serial}":
            return capture(self.data + "-trunk")
        if command == f"{prefix} mac-table {self.serial}":
            return capture(self.data + "-mac")
        if command == f"{prefix} lldp neighbors-summary {self.serial}":
            if self.lldp_samples:
                return self.lldp_samples.pop(0)
            text = capture("fg80-poe-lldp")
            if self.ap_neighbor is not None:
                name, port_id = self.ap_neighbor
                text = text.replace("port3     Up     endpoint  120   BRWS    -         peer-port",
                                    f"port3     Up     {name}  120   BRWS    {self.ap_med_type}    {port_id}")
            capabilities = self.ap_capabilities if self.ap_is_bridge else "WS"
            return text.replace("BRWS", capabilities.ljust(4))
        if command == "get wireless-controller wtp-status":
            return self.managed_aps
        if command == f"{prefix} poe detail {self.serial} {self.port}":
            if self.model == "fg60":
                return capture("fg60-no-poe")
            return self.power.pop(0) if self.power else self.powered
        raise AssertionError(command)

    def _run(self, lines, automatic=False):
        assert not automatic
        if lines == [fortios.switch_poe_reset(self.key)]:
            self.power = [self.power_loss, self.powered]
            return 1
        assert lines[0] == "config " + fortios.MANAGED_SWITCH
        self.admin = next(line.split()[-1] for line in lines if "set status " in line)
        if self.admin == self.write_fault:
            self.admin = "down"
            raise ConnectionError("simulated failure on the wire")
        return len(lines)


def runtime_for(tmp_path, switch):
    runtime = make_runtime(tmp_path, switch)
    start = switch.clock
    runtime.monotonic = lambda: (switch.clock - start).total_seconds()
    return runtime


def prepare(runtime, switch, action):
    request = exec_fortios.request(action, "lab", switch.key, "test " + SECRET, SECRET, "oneshot-test-1",
                                   switch.key if switch.data == "fg80-poe" else None)
    preview = exec_fortios.preview(runtime, "lab", action, request)
    assert preview["result"] == "ready", preview
    return request, preview


@pytest.mark.parametrize("action", ["port-bounce", "poe-cycle"])
def test_operator_cli_supplies_the_config_for_port_actions(tmp_path, monkeypatch, capsys, action):
    from netops import operator
    from netops_admin import cli, config, gate

    switch = Switch("fg80-poe")
    switch.ap_is_bridge = False
    runtime = runtime_for(tmp_path, switch)
    monkeypatch.setattr(operator, "STATE", tmp_path)
    monkeypatch.setattr(operator, "demote", lambda uid: None)
    monkeypatch.setattr(operator, "role_environment", lambda role: None)
    monkeypatch.setenv(gate.ENVIRONMENT, "")
    monkeypatch.setattr(operator, "admin_security_modes", lambda: json.dumps({
        "document": {"schema": "netops-security-modes-1", "admin_gate": "warn"}}))

    def load_config(path):
        assert path == tmp_path / "admin" / "config.json"
        return runtime.config

    monkeypatch.setattr(config, "load_config", load_config)
    monkeypatch.setattr(cli, "build_runtime", lambda config, require_export: runtime)
    args = [action, "--device", "lab", "--port", switch.key, "--reason", "maintenance",
            "--user-request", "restart the endpoint", "--request-id", "operator-cycle-1",
            "--endpoint-impact", switch.key]
    assert operator._role_main("admin", [*args, "--preview"]) == 0
    preview = json.loads(capsys.readouterr().out)
    assert preview["result"] == "ready", preview
    assert operator._role_main("admin", [*args, "--expect-plan-sha256", preview["plan_sha256"]]) == 0
    result = json.loads(capsys.readouterr().out)
    assert result["result"] == "confirmed", result


def apply(runtime, action, request, preview):
    return exec_fortios.apply(runtime, "lab", action, request, expected_plan_sha256=preview["plan_sha256"])


@pytest.mark.parametrize("action", ["port-bounce", "poe-cycle"])
def test_loaded_fortios_policy_protects_the_qualified_switch_port(tmp_path, action):
    switch = Switch("fg80-poe")
    switch.ap_is_bridge = False
    runtime = runtime_for(tmp_path, switch)
    request, approved = prepare(runtime, switch, action)
    path = tmp_path / "policy.json"
    path.write_text(json.dumps({"version": 1, "platform": "fortios", "protected_ports": [switch.key.swapcase()]}))
    runtime.config.devices["lab"] = replace(runtime.config.devices["lab"], audit_policy=load_policy(path, "fortios"))

    with pytest.raises(Rejected) as refused:
        apply(runtime, action, request, approved)
    assert refused.value.reason_codes == ["port_protected"]
    preview = exec_fortios.preview(runtime, "lab", action, request)
    assert preview["result"] == "rejected" and preview["reason_codes"] == ["port_protected"]
    assert not switch.applied_blocks and not runtime.store.records()


@pytest.mark.parametrize("data", ["fg60", "fg80-spare"])
def test_real_capture_bounce_through_mcp(tmp_path, monkeypatch, data):
    switch = Switch(data)
    runtime = runtime_for(tmp_path, switch)
    monkeypatch.setattr(mcp_server, "configured_runtime", lambda: runtime)
    args = arguments(table="port-bounce", key=switch.key, op="update", changes={"status": "down"},
                     reason="test " + SECRET, user_request=SECRET)
    preview = call("admin_preview", args)
    assert preview["result"] == "ready", preview
    assert preview["oneshot"]["primitive"] == "off-on"
    assert preview["oneshot"]["criteria"]["pause_seconds"] == 2
    assert preview["inverse_commands"] == 0 and preview["safeguard_seconds"] is None
    assert preview["predicted"]["before"] == preview["predicted"]["after"]
    assert _unqualified(preview)
    assert "without a safeguard" in readiness._operations("fortios", preview["firmware"])["port-bounce"]
    assert call("admin_apply", args)["reason_codes"] == ["plan_changed"]
    before = switch.snapshot()
    result = call("admin_apply", {**args, "expected_plan_sha256": preview["plan_sha256"]})
    assert result["result"] == "confirmed", result
    assert result["readback"]["after"] == {"admin": "up", "link": "down"}
    assert switch.snapshot() == before
    assert switch.applied_blocks == [item["commands"] for item in preview["oneshot"]["steps"]]
    assert result["steps"][1:] == [
        "change_start", "off_sending", "off_sent", "off_observed", "on_sending",
        "on_sent", "on_observed", "postcheck_passed",
    ]
    assert audit_lines(tmp_path)[0]["safeguard"] is None
    assert SECRET not in str(result) + str(runtime.store.records()) + str(audit_lines(tmp_path))
    with pytest.raises(Rejected) as refused:
        execute.preview_undo(runtime, result["change_id"], "Undo")
    assert refused.value.reason_codes == ["undo_not_applicable"]


@pytest.mark.parametrize("case, replies, failure", [
    ("disconnected", ["down"], None),
    ("delayed", ["up", "up", "up", "down"], None),
    ("incomplete", ["incomplete"], "unreadable"),
    ("wrong-port", ["wrong-port"], "unreadable"),
    ("unchanged", ["up"], "not_observed"),
])
def test_bounce_observes_scoped_fortilink_samples(tmp_path, monkeypatch, case, replies, failure):
    switch = Switch("fg80-spare")
    switch.port = "port24"
    switch.key = f"{switch.serial}:{switch.port}"
    switch.status = (CAPTURES / "bounce-port24-up.out").read_text()
    runtime = runtime_for(tmp_path, switch)
    request, preview = prepare(runtime, switch, "port-bounce")
    assert preview["oneshot"]["criteria"]["off_seconds"] == exec_fortios.BOUNCE_OFF_SECONDS == 60
    read = switch.check_query
    answers = iter(replies)

    def query(command):
        if command == f"{exec_fortios.SWITCH_INFO} port-stats {switch.serial} {switch.port}" and len(switch.applied_blocks) == 1:
            reply = next(answers, replies[-1])
            if case == "delayed" and reply == "up":
                switch.advance(3)
            return (CAPTURES / f"bounce-port24-{reply}.out").read_text()
        return read(command)

    monkeypatch.setattr(switch, "check_query", query)
    result = apply(runtime, "port-bounce", request, preview)
    cycle = result["cycle"]
    samples = cycle["samples"]["down"]
    assert switch.applied_blocks == [step["commands"] for step in preview["oneshot"]["steps"]]
    assert cycle["before"] == cycle["after"] == {"admin": "up", "link": "down"}
    assert cycle["samples"]["after"] == [
        {"elapsed_ms": 0, "admin": "up", "link": "down", "outcome": "accepted"},
    ]
    assert runtime.store.operation(result["change_id"])["cycle"] == cycle
    if failure is None:
        assert result["result"] == "confirmed"
        assert cycle["down"] == {"admin": "down", "link": "down"}
        assert all(sample["admin"] == "up" and sample["link"] == "down" and sample["outcome"] == "not_matched"
                   for sample in samples[:-1])
        assert samples[-1] == {"elapsed_ms": 12_000 if case == "delayed" else 0,
                               "admin": "down", "link": "down", "outcome": "accepted"}
        assert len(samples) == len(replies)
    else:
        assert result["result"] == "unknown"
        assert result["reason_codes"] == ["action_effect_unverified"]
        assert cycle["phase_failures"] == {"down": failure}
        assert "down" not in cycle
        assert len(samples) == exec_fortios.BOUNCE_OFF_SECONDS
        for second, sample in enumerate(samples):
            assert sample == ({"elapsed_ms": second * 1000, "admin": None, "link": None, "outcome": "unreadable"}
                              if failure == "unreadable" else
                              {"elapsed_ms": second * 1000, "admin": "up", "link": "down", "outcome": "not_matched"})
        message = "Shutdown readback unreadable." if failure == "unreadable" else "Shutdown state not observed."
        assert result["reason"].startswith(message)
    assert switch.serial not in str(cycle) and "00:00:5e" not in str(cycle)


def test_bounce_connected_port_requires_link_loss_and_return(tmp_path, monkeypatch):
    switch = Switch("fg80-poe")
    switch.ap_is_bridge = False
    switch.status = (CAPTURES / "bounce-active-up.out").read_text()
    runtime = runtime_for(tmp_path, switch)
    request, preview = prepare(runtime, switch, "port-bounce")
    read = switch.check_query
    answers = iter(["link-up", "down", "down", "up"])

    def query(command):
        if command == f"{exec_fortios.SWITCH_INFO} port-stats {switch.serial} {switch.port}" and switch.applied_blocks:
            return (CAPTURES / f"bounce-active-{next(answers)}.out").read_text()
        return read(command)

    monkeypatch.setattr(switch, "check_query", query)
    result = apply(runtime, "port-bounce", request, preview)
    assert result["result"] == "confirmed"
    assert result["cycle"]["samples"] == {
        "down": [
            {"elapsed_ms": 0, "admin": "down", "link": "up", "outcome": "not_matched"},
            {"elapsed_ms": 1000, "admin": "down", "link": "down", "outcome": "accepted"},
        ],
        "after": [
            {"elapsed_ms": 0, "admin": "down", "link": "down", "outcome": "not_matched"},
            {"elapsed_ms": 1000, "admin": "up", "link": "up", "outcome": "accepted"},
        ],
    }


def test_bounce_rejects_link_drift_at_the_final_prewrite_read(tmp_path, monkeypatch):
    switch = Switch("fg80-poe")
    switch.status = (CAPTURES / "bounce-active-down.out").read_text().replace("SW Admin down", "SW Admin up")
    switch.ap_is_bridge = False
    query = switch.check_query

    def without_learned_clients(command):
        reply = query(command)
        if command == f"{exec_fortios.SWITCH_INFO} mac-table {switch.serial}":
            return reply.replace("Port: port3(", "Port: port4(")
        return reply

    monkeypatch.setattr(switch, "check_query", without_learned_clients)
    runtime = runtime_for(tmp_path, switch)
    request = exec_fortios.request("port-bounce", "lab", switch.key, "test bounce", "test bounce", "bounce-drift")
    approved = exec_fortios.preview(runtime, "lab", "port-bounce", request)
    assert approved["result"] == "ready" and approved["cycle_state"] == {"admin": "up", "link": "down"}
    query_write = switch.query

    def connect_endpoint(command):
        reply = query_write(command)
        if command == fortios.QUERY_SESSIONS and runtime.store.records():
            switch.status = (CAPTURES / "bounce-active-up.out").read_text()
        return reply

    monkeypatch.setattr(switch, "query", connect_endpoint)
    result = apply(runtime, "port-bounce", request, approved)
    assert result["result"] == "rejected" and result["reason_codes"] == ["plan_changed"]
    assert "change_start" not in steps(result)
    assert not switch.applied_blocks


@pytest.mark.parametrize(("initial_link", "failed_phase"), [("down", "down"), ("up", "down"), ("up", "after")])
def test_bounce_requires_both_readable_link_observations(tmp_path, monkeypatch, initial_link, failed_phase):
    switch = Switch("fg80-poe")
    switch.ap_is_bridge = False
    switch.status = (CAPTURES / "bounce-active-up.out").read_text().replace(
        "line protocol is up", f"line protocol is {initial_link}")
    runtime = runtime_for(tmp_path, switch)
    request, approved = prepare(runtime, switch, "port-bounce")
    read = switch.check_query
    port_stats = f"{exec_fortios.SWITCH_INFO} port-stats {switch.serial} {switch.port}"

    def query(command):
        if command == port_stats:
            if len(switch.applied_blocks) == 1 and failed_phase == "down":
                return (CAPTURES / "bounce-active-link-up.out").read_text()
            if len(switch.applied_blocks) == 2 and failed_phase == "after":
                return (CAPTURES / "bounce-active-down.out").read_text().replace("SW Admin down", "SW Admin up")
        return read(command)

    monkeypatch.setattr(switch, "check_query", query)
    result = apply(runtime, "port-bounce", request, approved)
    assert result["result"] == "unknown"
    assert result["reason_codes"] == ["action_up_failed" if failed_phase == "after" else "action_effect_unverified"]
    cycle = result["cycle"]
    assert cycle["before"] == approved["cycle_state"] == {"admin": "up", "link": initial_link}
    assert cycle["phase_failures"] == {failed_phase: "not_observed"}
    assert failed_phase not in cycle
    elapsed = range(exec_fortios.BOUNCE_ON_SECONDS if failed_phase == "after" else exec_fortios.BOUNCE_OFF_SECONDS)
    admin, link = ("up", "down") if failed_phase == "after" else ("down", "up")
    assert cycle["samples"][failed_phase] == [
        {"elapsed_ms": second * 1000, "admin": admin, "link": link, "outcome": "not_matched"}
        for second in elapsed
    ]
    assert switch.applied_blocks == [step["commands"] for step in approved["oneshot"]["steps"]]


class PropagatingSwitch(Switch):
    """A FortiSwitch that applies each status write only after a FortiLink delay, in the order of the writes; the
    configuration of the FortiGate holds the written status at once. Every port-stats read takes read_cost seconds.
    All waits run on the one device clock: runtime.monotonic and runtime.sleep of runtime_for, the deadlines of the
    observation windows and the read limits derived from them."""

    def __init__(self, down_delay, up_delay, read_cost=0.25):
        super().__init__("fg80-spare")
        self.delays, self.read_cost, self.applied_at = [down_delay, up_delay], read_cost, []

    def _run(self, lines, automatic=False):
        done = super()._run(lines, automatic)
        due = self.clock + datetime_delta(self.delays[len(self.applied_at)])
        if self.applied_at:
            due = max(due, self.applied_at[-1][0])
        self.applied_at.append((due, self.admin))
        return done

    def check_query(self, command):
        if command != f"{exec_fortios.SWITCH_INFO} port-stats {self.serial} {self.port}":
            return super().check_query(command)
        self.advance(self.read_cost)
        configured = self.admin
        self.admin = next((state for due, state in reversed(self.applied_at) if due <= self.clock), "up")
        try:
            return super().check_query(command)
        finally:
            self.admin = configured


def datetime_delta(seconds):
    from datetime import timedelta
    return timedelta(seconds=seconds)


@pytest.mark.parametrize("down_delay, up_delay", [
    (4.9, 11), (6.7, 27.9),
    # the unknown run of 2026-12-09: the down state showed only after 19.1 s, about 22 s after the write
    (22.5, 1.5),
    (55, 55),
])
def test_bounce_through_a_slow_fortilink_is_confirmed_within_the_windows(tmp_path, down_delay, up_delay):
    """The measured delays of the FortiLink (FortiGate-60F with NetOps 1.0.18, HA FortiGate-80F 8.0.3 over a VPN)
    end confirmed; the wait ends at the first matching sample, not at the limit."""
    switch = PropagatingSwitch(down_delay, up_delay)
    runtime = runtime_for(tmp_path, switch)
    request, preview = prepare(runtime, switch, "port-bounce")
    criteria = preview["oneshot"]["criteria"]
    assert (criteria["off_seconds"], criteria["on_seconds"]) == (60, 60)
    result = apply(runtime, "port-bounce", request, preview)
    assert result["result"] == "confirmed", result
    samples = result["cycle"]["samples"]
    down, after = samples["down"][-1], samples["after"][-1]
    assert down["outcome"] == after["outcome"] == "accepted"
    assert down_delay * 1000 <= down["elapsed_ms"] <= (down_delay + 1.5) * 1000
    assert after["elapsed_ms"] <= (max(up_delay, 0) + 1.5) * 1000
    assert all(sample["outcome"] == "not_matched" for sample in samples["down"][:-1] + samples["after"][:-1])
    assert result["steps"][-1]["step"] == "postcheck_passed"


@pytest.mark.parametrize("side", ["down", "after"])
def test_bounce_not_observed_within_the_window_stays_unknown(tmp_path, side):
    """A longer window changes no safety rule: an action whose state is not observed within the limit stays unknown,
    blocks the device and keeps its samples."""
    switch = PropagatingSwitch(75 if side == "down" else 1, 75 if side == "after" else 1)
    runtime = runtime_for(tmp_path, switch)
    request, preview = prepare(runtime, switch, "port-bounce")
    started = runtime.monotonic()
    result = apply(runtime, "port-bounce", request, preview)
    assert result["result"] == "unknown", result
    assert result["reason_codes"] == ["action_effect_unverified" if side == "down" else "action_up_failed"]
    assert result["cycle"]["phase_failures"] == {side: "not_observed"}
    window = exec_fortios.BOUNCE_OFF_SECONDS if side == "down" else exec_fortios.BOUNCE_ON_SECONDS
    assert window - 1.5 <= result["cycle"]["samples"][side][-1]["elapsed_ms"] / 1000 < window
    assert runtime.store.blocked("lab")["change_id"] == result["change_id"]
    # both writes were sent; the whole action is bounded by the windows, the hold and the reads around them
    assert len(switch.applied_blocks) == 2
    assert runtime.monotonic() - started < 2 * 60 + 2 + 30


@pytest.mark.parametrize("windows", [(20, 60), (60, 30), (21, 30), (10, 30)])
def test_bounce_plan_with_other_windows_is_invalid(tmp_path, windows):
    """Only the current windows and those of earlier builds (exec_fortios.FORMER_BOUNCE_WINDOWS, with their criteria
    texts) are read; any other pair, also a mix of old and new, is an invalid plan."""
    switch = Switch("fg80-spare")
    runtime = runtime_for(tmp_path, switch)
    request, preview = prepare(runtime, switch, "port-bounce")
    plan = deepcopy(apply(runtime, "port-bounce", request, preview)["plan"])
    plan["oneshot"]["criteria"].update(off_seconds=windows[0], on_seconds=windows[1])
    plan["plan_sha256"] = engine.plan_digest(plan)
    with pytest.raises(Rejected, match="invalid one-shot"):
        engine._read_plan(plan)


@pytest.mark.parametrize("foreign_change", [False, True])
def test_first_preview_and_apply_after_unblock_and_restart_have_the_same_plan(tmp_path, foreign_change):
    """Finding 2 of the 1.0.19 live check: after admin unblock and a restart the first apply returned plan_changed.
    Unblock removes the block and the account baseline (execute.unblock); the baseline is not bound in the plan
    (engine.plan_digest) and is written only after the plan check of an apply, and the secret tag key stays with the
    state. So the first preview and apply after unblock and a restart have the same plan_sha256 and run; only a
    configuration change between them (here another port of the same switch, as the concurrent change of the live
    check) is plan_changed."""
    switch = PropagatingSwitch(75, 1)
    runtime = runtime_for(tmp_path, switch)
    request, preview = prepare(runtime, switch, "port-bounce")
    first = apply(runtime, "port-bounce", request, preview)
    assert first["result"] == "unknown" and runtime.store.blocked("lab")["change_id"] == first["change_id"]
    assert runtime.store.baseline_document("lab") is not None
    assert execute.unblock(runtime, "lab", "the port was checked after the unknown bounce")
    assert runtime.store.blocked("lab") is None and runtime.store.baseline_document("lab") is None
    switch.delays += [1, 1]
    # a restart: a new runtime over the same state directory and configuration
    restarted = execute.Runtime(runtime.config, lambda _device: switch, sleep=switch.advance)
    restarted.monotonic = runtime.monotonic
    again = exec_fortios.request("port-bounce", "lab", switch.key, "test", "bounce after unblock", "oneshot-test-2")
    approved = exec_fortios.preview(restarted, "lab", "port-bounce", again)
    assert approved["result"] == "ready", approved
    if foreign_change:
        switch.config = switch.config.replace('            edit "port1"\n',
                                              '            edit "port1"\n                set description "x"\n', 1)
    try:
        result = exec_fortios.apply(restarted, "lab", "port-bounce", again,
                                    expected_plan_sha256=approved["plan_sha256"])
    except Rejected as exc:
        result = {"result": "rejected", "reason_codes": exc.reason_codes}
    if foreign_change:
        assert result["result"] == "rejected" and result["reason_codes"] == ["plan_changed"], result
        assert len(switch.applied_blocks) == 2
        return
    assert result["result"] == "confirmed", result
    assert restarted.store.baseline_document("lab") is not None
    assert len(switch.applied_blocks) == 4


def test_bounce_late_readable_sample_is_not_unreadable(tmp_path, monkeypatch):
    switch = Switch("fg80-spare")
    runtime = runtime_for(tmp_path, switch)
    request, approved = prepare(runtime, switch, "port-bounce")
    read = switch.check_query

    def query(command):
        if command == f"{exec_fortios.SWITCH_INFO} port-stats {switch.serial} {switch.port}" and switch.admin == "down":
            switch.advance(approved["oneshot"]["criteria"]["off_seconds"] + 1)
        return read(command)

    monkeypatch.setattr(switch, "check_query", query)
    result = apply(runtime, "port-bounce", request, approved)
    assert result["result"] == "unknown"
    assert result["cycle"]["phase_failures"] == {"down": "not_observed"}
    assert result["cycle"]["samples"]["down"] == [
        {"elapsed_ms": (exec_fortios.BOUNCE_OFF_SECONDS + 1) * 1000, "admin": "down", "link": "down", "outcome": "late"},
    ]


def test_real_non_poe_switch_refused_before_write(tmp_path):
    switch = Switch("fg60")
    runtime = runtime_for(tmp_path, switch)
    req = exec_fortios.request("poe-cycle", "lab", switch.key, "test", "cycle", "oneshot-test-1")
    preview = exec_fortios.preview(runtime, "lab", "poe-cycle", req)
    assert preview["reason_codes"] == ["poe_not_capable"]
    assert not switch.applied_blocks


def test_real_powered_bridge_advertising_router_is_protected_for_poe(tmp_path):
    switch = Switch("fg80-poe")
    runtime = runtime_for(tmp_path, switch)
    missing = exec_fortios.request("poe-cycle", "lab", switch.key, "test", "cycle", "oneshot-test-0")
    assert exec_fortios.preview(runtime, "lab", "poe-cycle", missing)["reason_codes"] == ["endpoint_impact_required"]
    req = exec_fortios.request("poe-cycle", "lab", switch.key, "test", "cycle", "oneshot-test-1", switch.key)
    preview = exec_fortios.preview(runtime, "lab", "poe-cycle", req)
    assert preview["result"] == "rejected" and preview["reason_codes"] == ["port_protected"], preview
    assert not switch.applied_blocks


@pytest.mark.parametrize(("path", "failure"), [
    ("management-ip", None),
    ("dhcp", None),
    ("dhcp-check-address", None),
    ("dhcp", "missing-address"),
    ("dhcp", "multiple-holders"),
    ("dhcp", "no-ssh"),
    ("management-ip", "other-serial"),
    ("management-ip", "read-only"),
    ("management-ip", "no-notification"),
])
def test_scoped_enrollment_without_a_webhook(tmp_path, monkeypatch, path, failure):
    switch = Switch("fg80-spare")
    interface = (DHCP_CAPTURES / "interface_wan1.txt").read_text()
    addresses = (DHCP_CAPTURES / "diagnose_ip_address_list.txt").read_text()
    lease, management_ip = "192.0.2.206", "192.0.2.204"
    address = lease if path == "dhcp" else management_ip
    check_address = lease if path == "dhcp-check-address" else None
    if failure == "missing-address":
        addresses = "\n".join(line for line in addresses.splitlines() if not line.startswith(f"IP={lease}->"))
    elif failure == "multiple-holders":
        interface += interface.replace('"wan1"', '"wan2"').replace(management_ip, "192.0.2.205")
        addresses = addresses.replace("IP=198.51.100.1->198.51.100.1", f"IP={lease}->{lease}")
    elif failure == "no-ssh":
        interface = interface.replace(" https ssh http", " https http")
    switch.snapshot_extra += interface.splitlines()
    switch.firmware = ("8.0.3", "0253")
    status = "Version: FortiGate-80F v8.0.3,build0253\nSerial-Number: FOSLABEXAMPLE001\nCurrent virtual domain: root\n"
    write_query, own_query = switch.query, switch.own_query
    address_reads = []

    def query(command):
        if command == "get system status":
            return status
        if command == "diagnose ip address list":
            address_reads.append(command)
            return addresses
        return write_query(command)

    monkeypatch.setattr(switch, "query", query)
    def check(command):
        if command == "get system status":
            return status.replace("FOSLABEXAMPLE001", "FOSLABEXAMPLE002") if failure == "other-serial" else status
        if command == 'show firewall address "all"':
            return FakeFortiOS.check_query(switch, command)
        return Switch.check_query(switch, command)
    monkeypatch.setattr(switch, "check_query", check)
    custom = 'config system accprofile\n    edit "netops-write"\n        set wifi %s\n' \
             '        set cli-config enable\n        set cli-exec enable\n    next\nend\n'
    monkeypatch.setattr(switch, "own_query", lambda command, check=False:
                        custom % ("read" if failure == "read-only" else "read-write")
                        if command == 'show full-configuration system accprofile "netops-write"' and not check else own_query(command, check))
    status_file = tmp_path / "export.json"
    status_file.write_text('{"pending": 0, "updated_at": %s}' % time.time())
    runtime = make_runtime(tmp_path, switch, export_status=str(status_file), address=address, check_address=check_address)
    runtime.config = replace(runtime.config, notify=Notify("https://example.test", "/unused", 5, True))
    runtime.store.clear_enrollment("lab")
    sent = []
    runtime.notifier = lambda record: sent.append(record) or ("failed" if failure == "no-notification" else "sent")
    if failure:
        result = enrollment.run(runtime, "lab", None, oneshot=True)
        assert result["enrollment"] == "refused" and runtime.store.enrollment("lab", oneshot=True) is None, result
        code = {"other-serial": "enrollment_identity_unverified", "read-only": "fortiswitch_write_permission_required",
                "no-notification": "notification_unavailable"}.get(failure, "enrollment_management_path_unverified")
        assert code in result.get("reason_codes", []) + [code for item in result["checks"]
                                                         for code in item.get("reason_codes", [])], result["checks"]
        assert not switch.applied_blocks
        return
    assert not readiness.doctor(runtime, "lab", oneshot=True)["ready"]
    address_reads.clear()
    result = enrollment.run(runtime, "lab", None, oneshot=True)
    assert result["enrollment"] == "valid", [check for check in result["checks"] if check["status"] != "ok"]
    assert len(address_reads) == (0 if path == "management-ip" else 1)
    scoped = readiness.doctor(runtime, "lab", oneshot=True)
    assert scoped["ready"] and set(scoped["operations"]) == {"port-bounce", "poe-cycle"}
    detail = f"{address} via wan1"
    if check_address is not None:
        detail += f", {check_address} via wan1"
    assert any(item["detail"] == detail for item in scoped["checks"])
    assert not readiness.doctor(runtime, "lab")["ready"]
    assert runtime.store.enrollment("lab") is None and not switch.applied_blocks
    assert len(sent) == 1
    req, preview = prepare(runtime, switch, "port-bounce")
    assert apply(runtime, "port-bounce", req, preview)["result"] == "confirmed"
    ordinary = execute.preview(runtime, "lab", fortios_address_request())
    assert ordinary["result"] == "rejected"
    runtime.store.clear_enrollment("lab")
    assert runtime.store.enrollment("lab", oneshot=True) is None
    assert not readiness.doctor(runtime, "lab", oneshot=True)["ready"]


def test_clearing_enrollment_keeps_the_regular_certificate_of_a_different_alias(tmp_path):
    runtime = make_runtime(tmp_path, Switch("fg80-spare"))
    certificate = {"protocol": enrollment.PROTOCOL, "binding": "example"}
    runtime.store.save_enrollment("lab.oneshot", certificate)
    runtime.store.clear_enrollment("lab")
    assert runtime.store.enrollment("lab.oneshot") == certificate


@pytest.mark.parametrize(("capabilities", "med_type", "match", "eligible"), [
    ("BRWS", "-", "serial", True),
    ("BRWS", "-", "mac", True),
    ("BRWS", "-", "alias", False),
    ("BRWS", "-", "disconnected", False),
    ("BRWS", "-", "other-port", False),
    ("BRWS", "-", "other-switch", False),
    ("BWS", "-", "serial", True),
    ("BWS", "-", "alias", False),
    ("R", "-", "serial", True),
    ("R", "-", "alias", False),
    ("BWS", "Network", "serial", True),
    ("T", "Network", "alias", False),
    ("BT", "Comms", "alias", True),
])
def test_poe_cycle_lldp_requires_reciprocal_managed_ap_identity(
        tmp_path, monkeypatch, capabilities, med_type, match, eligible):
    switch = Switch("fg80-poe")
    # BRWS is the unmodified capability field from the FortiSwitch AP-port capture.
    switch.ap_capabilities = capabilities
    switch.ap_med_type = med_type
    # Identity and reciprocal LLDP fields from the anonymized FortiOS 8.0.2 WTP status capture.
    serial, mac = AP_SERIAL, AP_MAC
    switch.ap_neighbor = ("lab-ap" if match in {"mac", "alias"} else serial,
                          mac if match == "mac" else "lan1")
    state = "Disconnected" if match == "disconnected" else "Connected"
    port = "port16" if match == "other-port" else switch.port
    peer_switch = "S224EPTF00000001" if match == "other-switch" else switch.serial
    switch.managed_aps = (
        f"WTP: {serial}  0-192.0.2.10:5246\n"
        f"    vdom             : root\n"
        f"    wtp-id           : {serial}\n"
        f"    name             : lab-ap\n"
        f"    board-mac        : {mac}\n"
        f"    connection-state : {state}\n"
        f"  LLDP               : enabled (total 1)\n"
        f"    local port       : lan1\n"
        f"    sys name         : {peer_switch}\n"
        f"    port id          : {port}\n")
    ap_binding_captures(switch)
    runtime = runtime_for(tmp_path, switch)
    monkeypatch.setattr(mcp_server, "configured_runtime", lambda: runtime)
    args = arguments(table=fortios.SWITCH_POE_CYCLE, key=switch.key, op="update", changes={"poe-status": "disable"})
    assert call("admin_preview", args)["reason_codes"] == ["endpoint_impact_required"]
    args["endpoint_impact"] = switch.key
    preview = call("admin_preview", args)
    if eligible:
        assert preview["result"] == "ready", preview
        assert preview["cycle_state"].get("managed_ap") == (None if match == "alias" else serial)
        assert call("admin_apply", args)["reason_codes"] == ["plan_changed"]
        result = call("admin_apply", {**args, "expected_plan_sha256": preview["plan_sha256"]})
        assert result["result"] == "confirmed", result
        assert switch.applied_blocks == [[fortios.switch_poe_reset(switch.key)]]
    else:
        assert preview["result"] == "rejected" and preview["reason_codes"] == ["port_protected"], preview
        assert not switch.applied_blocks


def ap_binding_captures(switch):
    switch.ap_binding_reads = {
        f"diagnose wireless-controller wlac -c wtp {AP_SERIAL}": capture("managed-ap/controller"),
        "diagnose wireless-controller wlac wtpcmd 192.0.2.10 5246 r&s fap-get-status": capture("managed-ap/ap"),
        f"{exec_fortios.SWITCH_INFO} lldp neighbors-detail {switch.serial} {switch.port}":
            capture("managed-ap/lldp"),
        f"{exec_fortios.SWITCH_INFO} mac-table {switch.serial}": capture("managed-ap/fdb"),
    }


def test_real_power_samples_replay_a_single_reset_on_802(tmp_path):
    switch = Switch("fg80-poe")
    switch.ap_is_bridge = False
    runtime = runtime_for(tmp_path, switch)
    request, preview = prepare(runtime, switch, "poe-cycle")
    assert preview["endpoint_impact"] == switch.key
    assert preview["firmware"] == "8.0.2 build0251"
    assert preview["oneshot"]["primitive"] == "reset"
    result = apply(runtime, "poe-cycle", request, preview)
    assert result["result"] == "confirmed", result
    assert switch.applied_blocks == [[fortios.switch_poe_reset(switch.key)]]
    assert result["cycle"]["down"] == {"poe": "Searching", "watts": "0.00", "current_ma": 0}
    assert result["cycle"]["after"] == {"poe": "Delivering Power", "watts": "7.70", "current_ma": 145}
    assert steps(result)[2:] == ["reset_sending", "reset_sent", "depleted_observed",
                                  "restored_observed", "postcheck_passed"]


@pytest.mark.parametrize("fault", ["before", "unsent", "down", "up", "read", "link", "audit"])
def test_refuses_or_reports_only_proven_effects(tmp_path, monkeypatch, fault):
    switch = Switch("fg80-poe" if fault == "link" else "fg60")
    switch.ap_is_bridge = False
    runtime = runtime_for(tmp_path, switch)
    request, preview = prepare(runtime, switch, "port-bounce")
    if fault == "before":
        def unreadable(*_):
            raise TimeoutError
        monkeypatch.setattr(exec_fortios, "oneshot_prepare", unreadable)
    elif fault == "unsent":
        def unsent(*_):
            raise oneshot.NotSent
        monkeypatch.setattr(exec_fortios, "oneshot_send", unsent)
    elif fault in {"down", "up"}:
        switch.write_fault = fault
    elif fault == "read":
        switch.on_apply = lambda *_: setattr(switch, "diagnostic_lost", True)
    elif fault == "link":
        switch.restore_link = False
    elif fault == "audit":
        prior = audit_gate.new_blocking
        monkeypatch.setattr(audit_gate, "new_blocking",
                            lambda *args: ["test.finding"] if switch.applied_blocks else prior(*args))
    result = apply(runtime, "port-bounce", request, preview)
    assert "safeguard" not in result
    if fault in {"before", "unsent"}:
        assert result["result"] == "rejected" and not switch.applied_blocks
    else:
        assert result["result"] == "unknown" and result["device_blocked"] is True
        assert len(switch.applied_blocks) == 2
        expected = "action_up_failed" if fault in {"up", "read", "link"} else "action_effect_unverified"
        assert result["reason_codes"] == [expected]
        assert result["cycle"]["current"]["admin"] == (None if fault == "read" else "down" if fault == "up" else "up")
    if fault == "down":
        assert "off_uncertain" in steps(result) and "off_observed" not in steps(result)
    elif fault == "read":
        assert result["cycle"]["phase_failures"] == {"down": "unreadable", "after": "unreadable"}
        assert result["reason"].startswith("Shutdown readback unreadable. Restoration readback unreadable.")


class Interrupted(BaseException):
    pass


@pytest.mark.parametrize("boundary, expected", [
    ("change_start", "rejected"), ("off_sending", "unknown"), ("off_sent", "unknown"),
    ("off_observed", "unknown"), ("on_sending", "unknown"), ("on_sent", "unknown"),
    ("on_observed", "confirmed"), ("postcheck_passed", "confirmed"),
    ("reset_sending", "unknown"), ("reset_sent", "unknown"), ("depleted_observed", "unknown"),
    ("restored_observed", "confirmed"),
])
def test_recover_never_writes_and_requires_both_journal_observations(tmp_path, monkeypatch, boundary, expected):
    poe = boundary.startswith("reset_") or boundary in {"depleted_observed", "restored_observed"}
    switch = Switch("fg80-poe" if poe else "fg60")
    switch.ap_is_bridge = False
    action = "poe-cycle" if poe else "port-bounce"
    runtime = runtime_for(tmp_path, switch)
    request, preview = prepare(runtime, switch, action)
    journal = execute._step

    def interrupt(runtime, record, name, detail=None):
        journal(runtime, record, name, detail)
        if name == boundary:
            raise Interrupted

    with monkeypatch.context() as patch:
        patch.setattr(execute, "_step", interrupt)
        with pytest.raises(Interrupted):
            apply(runtime, action, request, preview)
    writes = switch.applied_blocks[:]
    saved = execute.recover(runtime, "lab")
    assert len(saved) == 1 and saved[0]["result"] == expected, saved
    assert switch.applied_blocks == writes
    if expected == "unknown":
        assert saved[0]["reason_codes"] == ["action_interrupted"]
        assert saved[0]["device_blocked"] and runtime.store.blocked("lab")["change_id"] == saved[0]["change_id"]
        assert saved[0]["cycle"]["current"]["admin"] == ("up" if poe else switch.admin)
    if boundary == "off_sent":
        second = exec_fortios.request(action, "lab", switch.key, "second request", "cycle", "oneshot-test-2")
        with pytest.raises(Rejected) as blocked:
            apply(runtime, action, second, preview)
        assert blocked.value.reason_codes == ["device_blocked"]
        with pytest.raises(Rejected) as unverified:
            execute.preview_unblock(runtime, "lab")
        assert unverified.value.reason_codes == ["unblock_state_unverified"]
        switch.admin = "up"  # The operator restores the port outside Admin.
        switch.diagnostic_lost = True
        with pytest.raises(Rejected) as unverified:
            execute.preview_unblock(runtime, "lab")
        assert unverified.value.reason_codes == ["unblock_state_unverified"]
        switch.diagnostic_lost = False
        check = execute.preview_unblock(runtime, "lab", issue=True)
        assert check["result"] == "ready", check
        assert execute.unblock_observed(runtime, "lab", "verified repair", check["unblock_sha256"])["result"] == "unblocked"
        assert runtime.store.blocked("lab") is None and switch.applied_blocks == writes


def test_hash_changes_with_plan_bound_fields(tmp_path):
    switch = Switch("fg60")
    runtime = runtime_for(tmp_path, switch)
    request, preview = prepare(runtime, switch, "port-bounce")
    plan = apply(runtime, "port-bounce", request, preview)["plan"]
    assert engine.plan_digest(plan) == preview["plan_sha256"]
    for field, value in (("cycle_state", {"admin": "up", "link": "up"}), ("endpoint_impact", switch.key),
                         ("port_impact", {"demo": True})):
        assert engine.plan_digest(dict(plan, **{field: value})) != preview["plan_sha256"]
    tampered = deepcopy(plan)
    tampered["oneshot"]["criteria"]["pause_seconds"] = 10
    assert engine.plan_digest(tampered) != preview["plan_sha256"]
    tampered["plan_sha256"] = engine.plan_digest(tampered)
    with pytest.raises(Rejected, match="invalid one-shot"):
        engine._read_plan(tampered)


@pytest.mark.parametrize("unmarked", [False, True], ids=["public", "legacy-raw"])
def test_former_poe_reset_plan_is_only_read_for_status_and_recovery(tmp_path, monkeypatch, unmarked):
    switch = Switch("fg80-poe")
    switch.ap_is_bridge = False
    runtime = runtime_for(tmp_path, switch)
    request, preview = prepare(runtime, switch, "poe-cycle")
    journal = execute._step

    def interrupt(runtime, record, name, detail=None):
        if name == "restored_observed":
            plan = record["plan"]
            profile = engine.find_profile("fortios", plan["table"], plan["firmware"])
            plan["oneshot"] = exec_fortios.oneshot_plan(profile, plan["key"], legacy=True)
            plan["commands"] = plan["oneshot"]["steps"][0]["commands"]
            if unmarked:
                raw = switch.snapshot()
                plan["admin_version"] = "1.0.13"
                del plan["snapshot_input"], plan["secret_digest"]
                plan["snapshot_sha256"] = hashlib.sha256(raw.encode()).hexdigest()
                plan["rest_sha256"] = fortios.load(raw, plan["firmware"]).rest_digest(plan["table"], plan["key"])
                # a plan of 1.0.13 has no rest scope (1.0.20) and hashes the whole rest
                plan.pop(engine.REST_SCOPE, None)
            plan["plan_sha256"] = engine.plan_digest(plan)
        journal(runtime, record, name, detail)
        if name == "restored_observed":
            raise Interrupted

    with monkeypatch.context() as patch, pytest.raises(Interrupted):
        patch.setattr(execute, "_step", interrupt)
        apply(runtime, "poe-cycle", request, preview)

    record, = runtime.store.records()
    plan = record["plan"]
    assert plan["commands"] == [fortios.switch_poe_reset(switch.key, legacy=True)]
    with pytest.raises(Rejected, match="invalid one-shot"):
        engine._read_plan(plan)
    with pytest.raises(Rejected, match="invalid one-shot"):
        engine.verify(plan, switch.snapshot().encode(), expect="before", offline=True)
    writes = switch.applied_blocks[:]
    monkeypatch.setattr(mcp_server, "configured_runtime", lambda: runtime)
    status = call("admin_status", {"change_id": record["change_id"]})
    assert status["change_id"] == record["change_id"]
    assert switch.applied_blocks == writes
    if unmarked:
        assert engine.legacy_fortios(plan)
        monkeypatch.setattr(switch, "raw_snapshot", switch.snapshot, raising=False)

        def audit_snapshot():
            public = fortios_redact.public_text(switch.snapshot())
            public.legacy_match = lambda plan, expect, **options: exec_fortios.legacy_match(
                switch, plan, expect, **options)
            return public, None

        monkeypatch.setattr(switch, "snapshot_for_audit", audit_snapshot, raising=False)
    recovered, = execute.recover(runtime, "lab")
    assert recovered["result"] == "confirmed"
    assert switch.applied_blocks == writes


@pytest.mark.parametrize("criteria", [
    {"off": "admin down and link down", "off_seconds": 10, "on_seconds": 30,
     "outage_estimate": "two-second hold plus link renegotiation"},
    {"off": "software admin down and link down if it was up before the action"},
    # the observation windows of NetOps 1.0.18 and earlier builds of 1.0.19 (20 s down, 30 s up)
    {"off": "software admin down and link down if it was up before the action", "off_seconds": 20, "on_seconds": 30},
    {"off_seconds": 20, "on_seconds": 30},
], ids=["legacy", "former-text", "former-text-1018-windows", "1018-windows"])
def test_recover_reads_bounce_records_with_former_criteria(tmp_path, criteria):
    switch = Switch("fg80-spare")
    runtime = runtime_for(tmp_path, switch)
    request, preview = prepare(runtime, switch, "port-bounce")
    record = apply(runtime, "port-bounce", request, preview)
    plan = record["plan"]
    plan["oneshot"]["criteria"].update(criteria)
    plan["plan_sha256"] = engine.plan_digest(plan)
    record["cycle"].pop("samples")
    record.update(status="running", result=None)
    runtime.store.save(record)

    recovered, = execute.recover(runtime, "lab")
    assert recovered["result"] == "confirmed"
    assert len(switch.applied_blocks) == 2


def test_legacy_fortios_safeguard_uses_legacy_recover(tmp_path, monkeypatch):
    switch = Switch("fg60")
    runtime = runtime_for(tmp_path, switch)
    request, preview = prepare(runtime, switch, "port-bounce")
    record = apply(runtime, "port-bounce", request, preview)
    plan = record["plan"]
    plan["inverse"] = plan.pop("oneshot")["steps"][-1]["commands"]
    # a safeguarded plan of a former build has no rest scope (1.0.20) and hashes the whole rest
    plan.pop(engine.REST_SCOPE, None)
    plan["rest_sha256"] = fortios.load(switch.snapshot(), plan["firmware"]).rest_digest(plan["table"], plan["key"])
    plan["predicted"]["after"] = {**plan["predicted"]["before"], "status": "down"}
    plan["safeguard_id"] = record["change_id"]
    plan["plan_sha256"] = engine.plan_digest(plan)
    record.update(status="running", result=None, safeguard={"name": exec_fortios.safeguard_label(record["change_id"]),
                                                            "fire_at": "2026-11-25 00:00:00"})
    execute._step(runtime, record, "confirm_unverified")

    def unexpected(*_):
        pytest.fail("legacy safeguard must stay on the legacy recover path")

    monkeypatch.setattr(oneshot, "recover", unexpected)
    writes = switch.applied_blocks[:]
    settled, = execute.recover(runtime, "lab")
    assert settled["result"] == "unknown" and settled["reason"] == execute.UNVERIFIED_CYCLE
    assert settled["device_blocked"] and switch.applied_blocks == writes


def test_fixtures_contain_no_device_derived_identifier():
    # An automatic trunk name is derived from a hardware address; only documentation values may remain
    for path in [*CAPTURES.glob("*.txt"), *CAPTURES.glob("*.out")]:
        for found in re.findall(r"(?<![0-9A-Fa-f])[0-9A-Fa-f]{12}(?![0-9A-Fa-f])", path.read_text()):
            assert found == "00005E005300", (path.name, "device-derived identifier")


class ReplayShell(_FortinetSession):
    """Replay the PTY below DeviceAccess, the CLI dialog and prompt validation."""

    def __init__(self, hostname, answer=None, drop_reply=None):
        self.hostname = hostname
        self.answer = answer or (lambda _line: "")
        self.drop_reply = drop_reply
        self.sent = []
        self.scopes = []
        self._platform = "fortios"
        self._limits = (5, 5, 2 ** 20, 10)
        self._timestamp = lambda: datetime.now(timezone.utc)
        self._command_lock = Lock()
        self._prompt_pattern = _fortinet_prompt("fortios", hostname.encode("ascii"))
        self._accept_prompt(self._prompt_pattern.fullmatch(self.prompt()))
        self.closed = False
        self.seen_bytes = 0

    def prompt(self):
        scope = " (" + self.scopes[-1] + ")" if self.scopes else ""
        return (self.hostname + scope + " # ").encode()

    def _alive(self):
        if self.closed:
            raise SessionError("replay session closed", code="closed")

    def close(self):
        self.closed = True

    def _write_input(self, data, _deadline):
        line = data.decode().strip()
        self.sent.append(line)
        reply = self.answer(line)
        if not isinstance(reply, str):
            self.pending = line.encode() + b"\r\n" + reply
            return
        if line.startswith("config "):
            self.scopes.append(line.split()[-1])
        elif line.startswith("edit "):
            self.scopes[-1] = line.split()[1].strip('"')
        elif line == "end":
            self.scopes.pop()
        self.pending = line.encode() + b"\r\n" + reply.replace("\n", "\r\n").encode() + self.prompt()

    def _read_output(self, output, _deadline, _idle, _budget, _pages):
        if len(self.sent) - 1 == self.drop_reply:
            raise SessionError("reply lost after the CLI line was sent", code="disconnected")
        output.feed(self.pending)
        self.seen_bytes += len(self.pending)
        return output.prompt()


BOUNCE_LINES = ["config " + fortios.MANAGED_SWITCH, 'edit "S1"', "config ports", 'edit "port3"',
                "set status down", "end", "end"]
RESET_LINES = ["config global", "execute switch-controller poe-reset S1 port3", "end"]


def cli_access(shell):
    access = DeviceAccess.__new__(DeviceAccess)
    access.device = SimpleNamespace(platform="fortios")
    access.credential = SimpleNamespace(kind="ssh_key")
    access._fortinet = lambda _credential: nullcontext(shell)
    return access


@pytest.mark.parametrize("lines, write_line", [(BOUNCE_LINES, 4), (RESET_LINES, 1)])
@pytest.mark.parametrize("mode", ["drop", "stop"])
def test_oneshot_send_not_sent_only_before_the_write_line(lines, write_line, mode):
    spec = exec_fortios.prompt_spec("fw-replay")
    for position in range(len(lines)):
        shell = ReplayShell("fw-replay", drop_reply=position if mode == "drop" else None)
        access = cli_access(shell)
        if mode == "stop":
            access.line_guard = lambda: len(shell.sent) < position
        guard = access.line_guard
        not_sent = position < write_line or (mode == "stop" and position == write_line)
        with pytest.raises(oneshot.NotSent if not_sent else AccessError):
            exec_fortios.oneshot_send(access, lines, spec)
        assert access.line_guard is guard
        assert shell.sent == lines[:position + (mode == "drop")]


def test_oneshot_send_restores_the_guard_and_acknowledges_each_line():
    shell = ReplayShell("fw-replay")
    access = cli_access(shell)
    guard = lambda: True
    access.line_guard = guard
    exec_fortios.oneshot_send(access, BOUNCE_LINES, exec_fortios.prompt_spec("fw-replay"))
    assert access.line_guard is guard and shell.sent == BOUNCE_LINES
    assert len(access.last_answers) == len(BOUNCE_LINES)


def test_poe_reset_confirmation_uses_resolved_and_typed_command_and_original_prompt(monkeypatch):
    access = cli_access(ReplayShell("fw-replay"))
    command = fortios.switch_poe_reset("S12345678901:port3")
    resolved = fortios.switch_poe_reset("S12345678902:port3")
    spec = SimpleNamespace(**vars(exec_fortios.prompt_spec("fw-replay")))
    spec.secret_bundle = SimpleNamespace(resolve_all=lambda lines: [line.replace(command, resolved) for line in lines],
                                        hide=lambda text: text)
    calls = []

    def dialog(shell, line, seconds, **options):
        calls.append((line, options))
        return transport.fortinet_cli.Reply(0, b"", shell.context, False, False, len(calls) == 1)

    monkeypatch.setattr(transport.fortinet_cli, "dialog", dialog)
    assert access.apply([command], spec) == 1
    assert calls == [(resolved, {"typed": spec.typed, "confirmation": True, "sent": None}),
                     ("y", {"confirmation": True, "prompt_for": resolved})]


def test_unknown_instruction_follows_the_firmware():
    for action in ("port-bounce", "poe-cycle"):
        plan = {"oneshot": {"primitive": "off-on" if action == "port-bounce" else "reset"}}
        old = exec_fortios.oneshot_recovery_instruction({**plan, "firmware": "7.6.4 build3456"})
        new = exec_fortios.oneshot_recovery_instruction({**plan, "firmware": "8.0.2 build0251"})
        assert "preview" in old.lower() or "Preview" in old
        assert "Preview" not in new and "preview" not in new and "console" in new and "refused" in new


def test_unknown_after_a_failed_up_gives_the_console_instruction_on_802(tmp_path):
    switch = Switch("fg80-spare")
    switch.write_fault = "up"
    runtime = runtime_for(tmp_path, switch)
    request, preview = prepare(runtime, switch, "port-bounce")
    assert preview["firmware"] == "8.0.2 build0251"
    result = apply(runtime, "port-bounce", request, preview)
    assert result["result"] == "unknown" and "console" in result["reason"] and "preview" not in result["reason"].lower()


def test_switch_diagnostic_connection_errors_are_unreadable_not_raw():
    class Access:
        def __init__(self, error):
            self.error = error

        def check_query(self, command):
            raise self.error

    with pytest.raises(StateUnreadable):
        exec_fortios._switch_query(Access(ConnectionResetError("reset")), "diagnose x")
    with pytest.raises(Rejected) as timed:
        exec_fortios._switch_query(Access(TimeoutError()), "diagnose x")
    assert timed.value.reason_codes == ["fortiswitch_read_timeout"]


def test_live_verification_is_not_computed_for_preview_or_doctor():
    assert not hasattr(oneshot, "live_verified") and not hasattr(oneshot, "observed_model")


@pytest.mark.parametrize("action", ("port-bounce", "poe-cycle"))
def test_live_verification_identifies_the_switch_behind_one_controller(tmp_path, monkeypatch, action):
    from dataclasses import replace

    from netops_admin import profiles

    switch = Switch("fg80-poe")
    switch.ap_is_bridge = False
    runtime = runtime_for(tmp_path, switch)
    other = "S000000000000001"
    switches = switch.config
    start = switches.index(f'    edit "{switch.serial}"')
    switch.config = switches[:-4] + switches[start:-4].replace(switch.serial, other) + "end\n"
    status = (
        f"Vdom: root\nManaged Switch : {switch.serial}  0\n"
        f"Version: FortiSwitch-224E-POE v8.0.1,build0069,261107 (GA)\nSerial-Number: {switch.serial}\n\n"
        f"Managed Switch : {other}  1\n"
        f"Version: FortiSwitch-124F-POE v7.6.2,build1066,250212 (GA)\nSerial-Number: {other}\n"
    )
    query = switch.check_query

    def read(command):
        if command == f"{exec_fortios.SWITCH_INFO} status":
            return status
        if command.startswith(f"show {fortios.MANAGED_SWITCH} "):
            return switches.replace(switch.serial, command.split()[-1])
        return query(command.replace(other, switch.serial)).replace(switch.serial, other) if other in command else query(command)

    monkeypatch.setattr(switch, "check_query", read)
    registry = profiles.load_profiles()
    table = exec_fortios.TABLES[action]
    profile = registry["fortios", table]
    evidence = next(record for record in profile.measured_evidence if record.version == "8.0.2 build0251")
    monkeypatch.setattr(mcp_server, "configured_runtime", lambda: runtime)
    request = arguments(table=table, key=switch.key, op="update", changes=exec_fortios.ACTION_CHANGES[action],
                        endpoint_impact=switch.key)
    chosen = call("admin_preview", request)
    assert chosen["result"] == "ready", chosen
    assert chosen["firmware_support"]["status"] == "tested"
    expected_versions = ["7.6.8 build3744", "8.0.2 build0251"]
    if action == "port-bounce":
        expected_versions.append("7.6.9 build3752")
    expected_versions.append("8.0.3 build0253")
    assert chosen["firmware_support"]["tested_versions"] == expected_versions
    assert _unqualified(chosen)

    second_key = other + ":" + switch.port
    second = call("admin_preview", dict(request, key=second_key, endpoint_impact=second_key))
    assert second["result"] == "ready", second
    assert _unqualified(second)

    # No positive match on an ambiguous identity or a controller-only or preview-only measurement.
    status += status
    ambiguous = call("admin_preview", request)
    assert ambiguous["result"] == "ready" and _unqualified(ambiguous)
    status = status[:len(status) // 2]
    monkeypatch.setattr(profiles, "load_profiles", lambda: registry)
    monkeypatch.setattr(readiness, "load_profiles", lambda: registry)
    for rejected in (replace(evidence, platform="FortiGate-80F"), replace(evidence, operations=("preview",))):
        monkeypatch.setitem(registry, ("fortios", table), replace(profile, measured_evidence=(rejected,)))
        shown = call("admin_preview", request)
        assert shown["result"] == "ready" and _unqualified(shown)
        assert "automated tests only" not in readiness.doctor(runtime, "lab")["operations"][table]


def test_doctor_does_not_count_a_controller_model_as_switch_evidence(tmp_path, monkeypatch):
    from dataclasses import replace

    from netops_admin import profiles

    runtime = runtime_for(tmp_path, Switch("fg80-spare"))
    registry = profiles.load_profiles()
    key = ("fortios", "port-bounce")
    evidence = profiles.Evidence("FortiGate-80F", "8.0.2 build0251", None, ("apply",))
    registry[key] = replace(registry[key], measured=True, versions=(evidence.version,), measured_evidence=(evidence,))
    monkeypatch.setattr(readiness, "load_profiles", lambda: registry)
    assert "automated tests only" not in readiness.doctor(runtime, "lab")["operations"]["port-bounce"]


@pytest.fixture
def wired_802(tmp_path, monkeypatch):
    switch = Switch("fg80-poe")
    switch.restore_link = True
    switch.ap_is_bridge = False
    runtime = runtime_for(tmp_path, switch)
    # The vault returns netops_core.vault.Credential records: DeviceAccess reads their values with use() for the
    # FortiOS known-value masking (fail closed without them), so the fixture uses that type with synthetic values.
    credentials = {alias: vault.Credential(alias, "password", f"Synthetic-W13-{alias}-802", login=account.login)
                   for alias, account in (("rw", switch.credential), ("ro", switch.check_credential))}
    monkeypatch.setattr(transport.vault, "load", lambda *_args, **_options:
                        SimpleNamespace(credential=credentials.__getitem__))
    mutations, network = [], []
    entered, release = Event(), Event()
    awaiting_reset = False

    def network_attempt(*_args, **_kwargs):
        network.append("unexpected network request")
        pytest.fail("the replay may only use the substituted SSH transport")

    monkeypatch.setattr(HTTPConnection, "request", network_attempt)
    monkeypatch.setattr(socket.socket, "connect", network_attempt)
    monkeypatch.setattr(socket.socket, "connect_ex", network_attempt)

    def answer(command, read_only):
        nonlocal awaiting_reset
        if command == "get system console":
            return "output: standard\n"
        if command == "show":
            return switch.snapshot()
        if command in switch.ap_binding_reads:
            assert not read_only
            return switch.check_query(command)
        if command.startswith(("show " + fortios.MANAGED_SWITCH, exec_fortios.SWITCH_INFO)):
            assert read_only or "lldp neighbors-summary" in command
            return switch.check_query(command)
        if command == "get wireless-controller wtp-status":
            return switch.check_query(command)
        if command.startswith(("show ", "get ")):
            return switch.query(command)
        assert not read_only
        if awaiting_reset:
            assert command == "y"
            awaiting_reset = False
            mutations.append(command)
        elif command.startswith(("set status ", fortios.SWITCH_POE_RESET)):
            mutations.append(command)
            if len(mutations) == 1:
                entered.set()
                assert release.wait(15)
            if command.startswith("set status "):
                switch.admin = command.split()[-1]
                return ""
            else:
                assert command == fortios.switch_poe_reset(switch.key)
                if switch.reset_dialog:
                    awaiting_reset = True
                    return (CAPTURES / "af7a/reset-confirmation.out").read_bytes()
        else:
            # A REST webhook or API user cannot be staged on this transport.
            assert command in ("config " + fortios.MANAGED_SWITCH, "config ports", "end", "next",
                               f'edit "{switch.serial}"', f'edit "{switch.port}"'), command
            return ""
        if switch.reset_effect == "power":
            switch.power = [switch.power_loss, switch.powered]
        elif switch.reset_effect == "lldp":
            switch.lldp_samples = [(CAPTURES / "af7a/lldp-loss.out").read_text()]
        return ""

    def open_shell(_device, credential, **_options):
        return nullcontext(ReplayShell(switch.hostname, lambda command: answer(command, credential.login == credentials["ro"].login)))

    monkeypatch.setattr(transport.session, "fortinet_session", open_shell)
    runtime.access_factory = DeviceAccess
    return runtime, switch, mutations, network, entered, release


@pytest.mark.parametrize("event", ["same-lldp", "moved", "last-read", "stale-lldp", "duplicate-fdb", "expired",
                                   "expires-during-proof"])
def test_managed_ap_requires_fresh_physical_binding(wired_802, monkeypatch, event):
    from fastmcp import Client
    from netops import gateway

    runtime, switch, mutations, network, _entered, release = wired_802
    release.set()
    switch.ap_is_bridge = True
    switch.ap_neighbor = ("FortiAP-23JK", AP_MAC)
    switch.managed_aps = (
        f"WTP: FortiAP-23JK  0-192.0.2.10:5246\n"
        f"    vdom             : root\n"
        f"    wtp-id           : {AP_SERIAL}\n"
        f"    board-mac        : {AP_MAC}\n"
        f"    connection-state : Connected\n"
        f"  LLDP               : enabled (total 1)\n"
        f"    local port       : wan\n"
        f"    sys name         : {switch.serial}\n"
        f"    port id          : {switch.port}\n")
    ap_binding_captures(switch)
    fdb = f"{exec_fortios.SWITCH_INFO} mac-table {switch.serial}"
    lldp = f"{exec_fortios.SWITCH_INFO} lldp neighbors-detail {switch.serial} {switch.port}"
    rows = switch.ap_binding_reads[fdb]

    def moved():
        switch.ap_binding_reads[fdb] = rows.replace("port3(port-id 3)", "port5(port-id 5)")

    if event == "same-lldp":
        # The switch still advertises the same chassis/port IDs and the controller reports the old peer.
        # Traffic sourced by the real AP now enters a different port.
        moved()
    elif event == "stale-lldp":
        switch.ap_binding_reads[lldp] = switch.ap_binding_reads[lldp].replace(
            "Last packet received 3", "Last packet received 119")
    elif event == "duplicate-fdb":
        row = rows[rows.index("MAC:"):rows.index("Total Displayed:")]
        switch.ap_binding_reads[fdb] = rows.replace("Total Displayed: 1", row.replace(
            "port3(port-id 3)", "port5(port-id 5)") + "Total Displayed: 2")
    monkeypatch.setattr(mcp_server, "configured_runtime", lambda: runtime)

    def proxy_call(name, arguments):
        async def invoke():
            async with Client(mcp_server.mcp) as client:
                descriptor = next(tool for tool in await client.list_tools() if tool.name == name)

                async def worker_rpc(role, message):
                    assert role == "admin" and message["action"] == "call"
                    response = await client.call_tool(message["name"], message["arguments"], raise_on_error=False)
                    return {"result": {
                        "content": [item.model_dump(by_alias=True, exclude_none=True) for item in response.content],
                        "structuredContent": response.structured_content,
                        "isError": response.is_error,
                    }}

                monkeypatch.setattr(gateway, "rpc", worker_rpc)
                schema = descriptor.model_dump(by_alias=True)["inputSchema"]
                tool = gateway.RemoteTool(name=name, role="admin", parameters=schema)
                result = await tool.run(arguments)
                assert result.is_error == (result.structured_content["result"] == "rejected")
                return result.structured_content

        return asyncio.run(invoke())

    args = arguments(table=fortios.SWITCH_POE_CYCLE, key=switch.key, op="update",
                     changes={"poe-status": "disable"}, endpoint_impact=switch.key)
    preview = proxy_call("admin_preview", args)
    if event in {"same-lldp", "stale-lldp", "duplicate-fdb"}:
        assert preview["result"] == "rejected" and preview["reason_codes"] == ["port_protected"], preview
    else:
        assert preview["result"] == "ready" and preview["cycle_state"]["managed_ap"] == AP_SERIAL, preview
        now = runtime.store.budget_now
        if event == "moved":
            moved()
        elif event == "expired":
            monkeypatch.setattr(runtime.store, "budget_now", lambda: now() + execute.PREVIEW_TICKET_SECONDS + 1)
        else:
            step = execute._step

            def at_send(runtime, record, name, detail=None):
                step(runtime, record, name, detail)
                if name == "reset_sending" and event == "last-read":
                    moved()
                elif name == "reset_sending":
                    check = switch.check_query

                    def expire_after_read(command):
                        answer = check(command)
                        if command == fdb:
                            monkeypatch.setattr(runtime.store, "budget_now", lambda: now() + execute.PREVIEW_TICKET_SECONDS + 1)
                        return answer

                    monkeypatch.setattr(switch, "check_query", expire_after_read)

            monkeypatch.setattr(execute, "_step", at_send)
        result = proxy_call("admin_apply", {**args, "expected_plan_sha256": preview["plan_sha256"]})
        code = "plan_changed" if event.startswith("expire") else "port_protected"
        assert result["result"] == "rejected" and result["reason_codes"] == [code], result
    assert not mutations and not network


@pytest.mark.parametrize("action", ("port-bounce", "poe-cycle"))
def test_802_real_apply_replays_one_change_without_rest(wired_802, action):
    runtime, switch, mutations, network, entered, release = wired_802
    request, preview = prepare(runtime, switch, action)
    other = exec_fortios.request(action, "lab", switch.key, "second request", "cycle", "oneshot-test-2", switch.key)
    with ThreadPoolExecutor(2) as pool:
        first = pool.submit(apply, runtime, action, request, preview)
        try:
            assert entered.wait(15), first.result() if first.done() else "mutation was never sent"
            competing = pool.submit(apply, runtime, action, other, preview)
            with pytest.raises(Rejected, match="device lock"):
                competing.result(timeout=15)
        finally:
            release.set()
        result = first.result(timeout=15)
    assert result["result"] == "confirmed", result
    replay = apply(runtime, action, request, preview)
    assert replay["change_id"] == result["change_id"]
    assert len(runtime.store.records()) == 1
    assert mutations == (["set status down", "set status up"] if action == "port-bounce"
                         else [fortios.switch_poe_reset(switch.key)])
    assert network == []


@pytest.mark.parametrize("effect", ["lldp", "none"])
def test_802_poe_confirms_the_prompt_once_and_requires_an_observed_interruption(wired_802, monkeypatch, effect):
    runtime, switch, mutations, network, _entered, release = wired_802
    release.set()
    switch.reset_dialog = True
    switch.reset_effect = effect
    switch.powered = (CAPTURES / "af7a/poe-powered.out").read_text()
    original = switch.check_query

    def observed(command):
        if command == f"{exec_fortios.SWITCH_INFO} lldp neighbors-summary {switch.serial}" and not switch.lldp_samples:
            return (CAPTURES / "af7a/lldp-present.out").read_text()
        return original(command)

    monkeypatch.setattr(switch, "check_query", observed)
    req, preview = prepare(runtime, switch, "poe-cycle")
    reset = f"execute switch-controller switch-action poe reset {switch.serial} port3"
    assert preview["commands"] == [reset]
    record = apply(runtime, "poe-cycle", req, preview)
    assert mutations == [reset, "y"] and not network
    if effect == "lldp":
        assert record["result"] == "confirmed", record
        assert record["cycle"]["down"] == {"lldp": "absent"}
        assert record["cycle"]["after"]["current_ma"] == 149
    else:
        assert record["result"] == "unknown" and record["reason_codes"] == ["action_effect_unverified"]
        assert "No power drop or LLDP neighbor loss was verified within 10 seconds" in record["reason"]
        assert "down" not in record["cycle"]
