"""FortiOS NTP through the Admin executor and the FortiOS SSH fixture."""
from __future__ import annotations

from netops_core import api as plugin_api
import datetime
import datetime as dt
import json
from dataclasses import replace
from pathlib import Path
from zoneinfo import ZoneInfo

import pytest
from enrollment_helpers import certify
from fake_fortios import FakeFortiOS, quoted
from test_fortios_tables_registry import approved, ask, runtime_for, undone  # noqa: F401

from netops_admin import execute, plugin_host, profiles
from netops_core.plugins.ft.plan import fortios_ntp
from netops_admin.fortinet_execution import exec_fortios
from netops_core.plugins.ft.plan import fortios_tab_ntp as ntp
from netops_admin.errors import Rejected
from netops_core.plugins.ft.identity import fortios as l1_fortios

FIXTURES = Path(__file__).parent / "fixtures" / "fortios_ntp"
BASE_STATUS = (FIXTURES / "system-status.txt").read_text()
ZONE_REPLY = (FIXTURES / "system-global.txt").read_text()
LOG_REPLY = (FIXTURES / "log-display.txt").read_text()
LOCAL = dt.datetime(2026, 11, 25, 14, 26, 38)
HOST_UTC = dt.datetime(2026, 11, 25, 13, 26, 38, tzinfo=dt.timezone.utc)


class LabNtp(FakeFortiOS):
    firmware = ("7.6.8", "3744")
    defaults = {"ntpsync": "disable", "type": "fortiguard", "syncinterval": "60",
                "source-ip": "0.0.0.0", "ntpv3": "disable"}

    def __init__(self):
        super().__init__()
        self.clock = LOCAL
        captured = l1_fortios.parse((FIXTURES / "system-ntp.txt").read_text()).section(ntp.TABLE)
        self.ntp = {name: attr.value() for name, attr in captured.attrs.items()}
        self.servers = {}
        self.jump = 0
        self.rotate_log = False
        self.log_unreadable = False
        self.zone_reply = ZONE_REPLY
        self.check_text = None
        self.event_times = {}
        # FG-38: the autod scheduler answer (measured format of fixtures/fortios_ntp/autod-*.txt); None = no answer
        self.autod = None

    def autod_text(self):
        """diagnose test application autod 3 as FortiOS 7.6.8 prints it: a pending one-shot lists its local fire time,
        a fired one local hit 1, done 1 and trigger expired."""
        blocks, scheduled = [], []
        for name, stitch in self.stitches.items():
            fired = name in self.fired or self.autod == "expired"
            due = dt.datetime.strptime(self.triggers[stitch["trigger"]], fortios_ntp.FIRE_FORMAT)
            listed = "trigger expired\t" if fired else due.strftime("%a %b %e %H:%M:%S %Y") + "\n\t"
            count = int(fired)
            # a fired one-shot lists the local time it ran (measured: on the stitch and on its action)
            ran = self.event_times.get(name)
            ran = (ran.replace(tzinfo=None) if ran is not None else due).strftime("%a %b %e %H:%M:%S %Y")
            last, action_last = ("%s\n\t" % ran, "%s\n\t\t\t" % ran) if fired else ("\t", "\t\t\t")
            blocks.append(f"stitch: {name} (scheduled)\n\n\tlocal hit: {count} relayed to: 0 relayed from: 0\n"
                          f"\tlast trigger:{last}last relay:\n\tnext scheduled trigger:{listed}actions:\n"
                          f"\t\t{stitch['action']}:\n\t\t\tdone: {count} relayed to: 0 relayed from: 0\n"
                          f"\t\t\tlast trigger:{action_last}last relay:\n")
            scheduled.append("\t" + name)
        return ("alert mail log count: 0\n\n" + "\n".join(blocks) + "\nlogid to stitch mapping:\n"
                "id:0 (scheduled stitches) local hit: 0 relayed hits: 0\n" + "\n".join(scheduled) + "\n")

    def ntp_text(self):
        def settings(attrs, indent):
            return [f"{indent}set {key} {quoted(value) if key in ('server', 'interface') else value}"
                    for key, value in attrs.items() if self.defaults.get(key) != value]

        lines = ["config system ntp", *settings(self.ntp, "    ")]
        if self.servers:
            lines.append("    config ntpserver")
            for key, attrs in self.servers.items():
                lines.extend([f"        edit {key}", *settings(attrs, "            "), "        next"])
            lines.append("    end")
        return "\n".join([*lines, "end", ""])

    def snapshot(self):
        return super().snapshot() + self.ntp_text()

    def _run(self, lines, automatic=False):
        if lines[0] != "config system ntp":
            return super()._run(lines, automatic=automatic)
        attrs, child = self.ntp, False
        for line in lines[1:]:
            command, *args = l1_fortios.tokenize(line)
            if command == "config":
                assert args == ["ntpserver"]
                child = True
            elif command == "edit":
                assert child
                attrs = self.servers.setdefault(args[0], {})
            elif command == "next":
                attrs = self.ntp
            elif command == "delete":
                assert child
                self.servers.pop(args[0], None)
            elif command == "set":
                attrs[args[0]] = args[1]
            elif command == "unset":
                attrs.pop(args[0], None)
            else:
                assert command == "end"
        if self.jump and not automatic:
            self.advance(self.jump)
            self.jump = 0
        return len(lines)

    def _fire(self):
        fired = self.fired.copy()
        super()._fire()
        for name in self.fired - fired:
            self.event_times[name] = self.clock.replace(tzinfo=ZoneInfo("Europe/Prague"))

    def query(self, command):
        if command == fortios_ntp.STATUS:
            return BASE_STATUS.split("System time:")[0] + "System time: " + self.clock.strftime(
                "%a %b %d %H:%M:%S %Y") + "\n"
        if command == fortios_ntp.ZONE:
            return self.zone_reply
        if command == fortios_ntp.AUTOD:
            self._fire()
            return "Command fail. Return code -1\n" if self.autod is None else self.autod_text()
        if command == fortios_ntp.EVENTS:
            if self.log_unreadable:
                return "Command fail. Return code -61\n"
            self._fire()
            rows = [] if self.rotate_log else [
                f'eventtime={int(value.timestamp()) * 1_000_000_000} logid="0100046600" '
                f'type="event" subtype="system" stitch="{name}" trigger="{name[:-1]}t" stitchaction="{name[:-1]}a"'
                for name, value in self.event_times.items()]
            return LOG_REPLY + "".join(row + "\n" for row in rows)
        return super().query(command)

    def diagnose_query(self, command):
        return self.query(command)

    def check_query(self, command):
        if command == "show " + ntp.TABLE:
            self._fire()
            return self.ntp_text() if self.check_text is None else self.check_text
        return super().check_query(command)


@pytest.fixture
def simulated_profiles(monkeypatch):
    loaded = profiles.load_profiles()
    for name in ("profile-ntp.json", "profile-ntpserver.json"):
        profile = profiles.parse_profile(json.loads((FIXTURES / name).read_text()))
        loaded[(profile.platform, profile.table)] = profile
    for module in (execute, profiles):
        monkeypatch.setattr(module, "load_profiles", lambda: dict(loaded))


@pytest.fixture
def run_ntp(simulated_profiles, monkeypatch, runtime_for, tmp_path):
    def make(device=None, *, prove_pending=True):
        """prove_pending=True replaces the product `ntp_pending_observed` with an oracle over the simulator state.
        prove_pending=False keeps the product reader (FG-38: the autod scheduler answer, fortios_ntp.autod_pending);
        without a simulated autod answer (LabNtp.autod None) it proves nothing and no apply reaches a write."""
        device = device or LabNtp()
        runtime = runtime_for(tmp_path, device)
        configured = replace(runtime.config.devices["lab"], opt_in=(ntp.TABLE, ntp.SERVER), safeguard_seconds=240)
        runtime.config = replace(runtime.config, devices={"lab": configured},
                                 limits={**runtime.config.limits, "changes_per_device_per_hour": 20})
        certify(runtime, device, "lab")
        runtime.simulate_unmeasured_profiles = True
        ticks = 0

        def sleep(seconds):
            nonlocal ticks
            ticks += seconds
            runtime.lab.advance(seconds)

        runtime.sleep = sleep
        runtime.monotonic = lambda: ticks
        monkeypatch.setattr(plugin_host.native("admin.fortios_ntp"), "utc_now", lambda: HOST_UTC + dt.timedelta(seconds=ticks))
        if prove_pending:
            def pending_observed(_access, names, _fire_at):
                device = runtime.lab.device
                return names["stitch"] in device.stitches and names["stitch"] not in device.fired

            monkeypatch.setattr(plugin_host.native("admin.exec_fortios"), "ntp_pending_observed", pending_observed)
        return runtime
    return make


def add_server():
    return ask(ntp.SERVER, "-:1", "create", {"server": "ntp.example", "ntpv3": "enable"})


def mode(value):
    return ask(ntp.TABLE, "-", "update", {"type": value}, endpoint_impact="-")


def test_profiles_are_unavailable_to_product():
    assert all(("fortios", table) not in profiles.load_profiles() for table in ntp.TABLE_NAMES)


def test_ntp_transitions_apply_and_undo(run_ntp):
    runtime = run_ntp()
    initial = runtime.lab.device.snapshot()
    missing = execute.preview(runtime, "lab", mode("custom"))
    assert missing["reason_codes"] == ["fortios_ntp_last_server"]

    created, before_create = approved(runtime, add_server())
    assert created["plan"]["commands"] == ["config system ntp", "config ntpserver", "edit 1",
                                           'set ntpv3 enable', 'set server "ntp.example"', "next", "end", "end"]
    assert runtime.lab.device.ntp.get("type", "fortiguard") == "fortiguard"
    custom, before_custom = approved(runtime, mode("custom"))
    assert runtime.lab.device.ntp["type"] == "custom"
    removal = ask(ntp.SERVER, "-:1", "delete", {}, endpoint_impact="-:1")
    assert execute.preview(runtime, "lab", removal)["reason_codes"] == ["fortios_ntp_last_server"]
    edited, before_edit = approved(runtime, ask(ntp.SERVER, "-:1", "update", {
        "server": "ntp2.example", "ntpv3": "disable"}, endpoint_impact="-:1"))
    assert runtime.lab.device.servers["1"]["server"] == "ntp2.example"
    undone(runtime, edited, before_edit)
    guard, before_guard = approved(runtime, mode("fortiguard"))
    removed, before_delete = approved(runtime, ask(ntp.SERVER, "-:1", "delete", {}))
    assert removed["plan"]["commands"] == ["config system ntp", "config ntpserver", "delete 1", "end", "end"]
    assert runtime.lab.device.snapshot() == initial
    undone(runtime, removed, before_delete)
    undone(runtime, guard, before_guard)
    undone(runtime, custom, before_custom)
    undone(runtime, created, before_create)
    assert runtime.lab.device.snapshot() == initial


def test_clock_attributes_and_unmanaged_serving_state(run_ntp):
    runtime = run_ntp()
    disabled = ask(ntp.TABLE, "-", "update", {"ntpsync": "disable"}, endpoint_impact="-")
    preview = execute.preview(runtime, "lab", disabled)
    assert preview["result"] == "rejected"
    assert "fortios.time.no-ntp-sync" in preview["reasons"][0]
    request = ask(ntp.TABLE, "-", "update", {"syncinterval": 120, "source-ip": "192.0.2.10"},
                  endpoint_impact="-")
    row, before = approved(runtime, request)
    assert runtime.lab.device.ntp["interface"] == "lab-interface"
    assert runtime.lab.device.ntp["server-mode"] == "enable"
    assert row["plan"]["predicted"]["after"] == {"ntpsync": "enable", "syncinterval": "120", "source-ip": "192.0.2.10"}
    undone(runtime, row, before)


@pytest.mark.parametrize("skew", [-300, 300])
def test_clock_skew_before_install(run_ntp, skew):
    device = LabNtp()
    device.advance(skew)
    runtime = run_ntp(device)
    request = add_server()
    assert execute.preview(runtime, "lab", request)["reason_codes"] == ["fortios_ntp_clock_skew"]
    assert runtime.lab.device.applied_blocks == []


@pytest.mark.parametrize("timezone", ["", 'set timezone 28\n', 'set timezone "Europe/Unknown"\n'])
def test_clock_refuses_unknown_timezone(run_ntp, timezone):
    device = LabNtp()
    device.zone_reply = timezone
    runtime = run_ntp(device)
    assert execute.preview(runtime, "lab", add_server())["reason_codes"] == ["fortios_ntp_clock_unreadable"]


@pytest.mark.parametrize("when", [dt.datetime(2026, 3, 29, 2, 30), dt.datetime(2026, 10, 25, 2, 30)])
def test_clock_refuses_unmapped_local_times(when):
    with pytest.raises(ValueError):
        fortios_ntp.local_to_utc(when, ZoneInfo("Europe/Prague"))


@pytest.mark.parametrize("jump", [-120, 120])
def test_clock_jump_after_write_returns_in_session(run_ntp, jump):
    device = LabNtp()
    device.jump = jump
    runtime = run_ntp(device)
    request = add_server()
    ready = execute.preview(runtime, "lab", request)
    row = execute.apply(runtime, "lab", request, expected_plan_sha256=ready["plan_sha256"])
    assert row["result"] == "reverted" and row["clock_step_seconds"] == jump, row
    assert "confirm_start" not in {step["step"] for step in row["steps"]}
    assert not runtime.lab.device.servers and not runtime.lab.device.stitches


class Interrupted(BaseException):
    pass


def interrupted_apply(runtime, monkeypatch, phase):
    step = execute._step

    def kill(run, record, name, detail=None):
        step(run, record, name, detail)
        if name == phase:
            raise Interrupted()

    request = add_server()
    ready = execute.preview(runtime, "lab", request)
    assert ready["result"] == "ready", ready
    with monkeypatch.context() as patch:
        patch.setattr(execute, "_step", kill)
        with pytest.raises(Interrupted):
            execute.apply(runtime, "lab", request, expected_plan_sha256=ready["plan_sha256"])
    return runtime.store.running("lab")[0]


@pytest.mark.parametrize("phase", ["change_applied", "confirm_start", "safeguard_removed"])
@pytest.mark.parametrize("proof", ["completed", "started", "rotated"])
def test_recover_requires_firing_completion_and_performs_no_writes(run_ntp, monkeypatch, phase, proof):
    runtime = run_ntp()
    if phase == "safeguard_removed":
        # Run through removal but interrupt before the following snapshot.
        remove = exec_fortios.remove_safeguard

        def kill_after_removal(*args):
            assert remove(*args)
            raise Interrupted()

        monkeypatch.setattr(exec_fortios, "remove_safeguard", kill_after_removal)
    record = interrupted_apply(runtime, monkeypatch, phase)
    if proof == "completed":
        monkeypatch.setattr(plugin_host.native("admin.exec_fortios"), "ntp_completion_observed", lambda *_: True)
    if proof == "rotated":
        device = runtime.lab.device
        device.rotate_log = True
        runtime.lab.store(device)
    writes = runtime.lab.device.applied_blocks
    [row] = execute.recover(runtime, "lab")
    assert row["change_id"] == record["change_id"]
    expected = "reverted" if proof == "completed" and phase != "safeguard_removed" else "unknown"
    assert row["result"] == expected, row
    assert runtime.lab.device.applied_blocks == writes
    assert row["device_blocked"] and runtime.store.blocked("lab")
    assert bool(runtime.lab.device.stitches) == (phase != "safeguard_removed")


def test_recover_is_repeatable_when_interrupted_waiting(run_ntp, monkeypatch):
    runtime = run_ntp()
    interrupted_apply(runtime, monkeypatch, "change_applied")
    writes, pause = runtime.lab.device.applied_blocks, runtime.sleep

    def kill(seconds):
        pause(seconds)
        raise Interrupted()

    with monkeypatch.context() as patch:
        patch.setattr(runtime, "sleep", kill)
        with pytest.raises(Interrupted):
            execute.recover(runtime, "lab")
    [row] = execute.recover(runtime, "lab")
    assert row["result"] == "unknown" and row["device_blocked"]
    assert runtime.lab.device.applied_blocks == writes


@pytest.mark.parametrize("jump", [-300, 300])
def test_recover_detects_a_late_clock_step(run_ntp, monkeypatch, jump):
    runtime = run_ntp()
    interrupted_apply(runtime, monkeypatch, "change_applied")
    runtime.lab.advance(jump)
    writes = runtime.lab.device.applied_blocks
    [row] = execute.recover(runtime, "lab")
    assert row["result"] == "unknown" and row["device_blocked"]
    assert row["reason_details"] == [{"code": "safeguard_late_clock_step", "clock_step_seconds": jump}]
    assert runtime.lab.device.applied_blocks == writes


@pytest.mark.parametrize("drift", ["check-account", "rest"])
def test_recover_needs_the_independent_read_and_unchanged_rest(run_ntp, monkeypatch, drift):
    runtime = run_ntp()
    interrupted_apply(runtime, monkeypatch, "change_applied")
    monkeypatch.setattr(plugin_host.native("admin.exec_fortios"), "ntp_completion_observed", lambda *_: True)
    device = runtime.lab.device
    if drift == "check-account":
        device.check_text = device.ntp_text()
    else:
        device.addresses["srv-web"]["comment"] = "different baseline"
    runtime.lab.store(device)
    [row] = execute.recover(runtime, "lab")
    assert row["result"] == "unknown" and row["device_blocked"]


@pytest.mark.parametrize("settings", [{"key": '"placeholder"'}, {"authentication": "enable"}, {"key-id": "1"}])
def test_scope_refuses_authentication_before_hashing_or_writing(run_ntp, settings):
    device = LabNtp()
    device.servers["2"] = {"server": "other.example", **settings}
    runtime = run_ntp(device)
    result = execute.preview(runtime, "lab", add_server())
    assert result["reason_codes"] == ["fortios_service_scope"]
    assert "placeholder" not in json.dumps(result) and "plan_sha256" not in result
    assert runtime.lab.device.applied_blocks == []


def test_firmware_without_inverse_refuses_even_simulated_profile(run_ntp):
    device = LabNtp()
    device.firmware = ("8.0.2", "0251")
    runtime = run_ntp(device)
    preview = execute.preview(runtime, "lab", add_server())
    assert preview["reason_codes"] == ["safeguard_no_rest_inverse"], preview
    assert runtime.lab.device.applied_blocks == []


def test_hash_and_opt_in_gate_apply(run_ntp):
    runtime = run_ntp()
    request = add_server()
    with pytest.raises(Rejected) as caught:
        execute.apply(runtime, "lab", request)
    assert caught.value.reason_codes == ["fortios_object_preview_required"]
    configured = replace(runtime.config.devices["lab"], opt_in=())
    runtime.config = replace(runtime.config, devices={"lab": configured})
    with pytest.raises(Rejected, match="opt_in"):
        execute.preview(runtime, "lab", request)
    assert runtime.lab.device.applied_blocks == []



def test_log_read_permission_is_required_before_install(run_ntp):
    device = LabNtp()
    device.log_unreadable = True
    runtime = run_ntp(device)
    assert execute.preview(runtime, "lab", add_server())["reason_codes"] == ["fortios_service_readback_unreadable"]
    assert runtime.lab.device.applied_blocks == []


def test_started_evidence_correlates_stitch_trigger_action_and_time():
    from netops_core.plugins.ft.plan import fortios

    names = fortios.safeguard_names("0123456789ab" + "0" * 20)
    fields = {'type': 'event', 'subtype': 'system', 'logid': '0100046600',
              'stitch': names['stitch'], 'trigger': names['trigger'], 'stitchaction': names['action'],
              'eventtime': str(int(HOST_UTC.timestamp()) * 1_000_000_000)}

    def started(values):
        text = ' '.join(f'{key}="{value}"' for key, value in values.items())
        return fortios_ntp.firing_started(text, names, HOST_UTC, HOST_UTC)

    assert started(fields)
    for key in ("stitch", "trigger", "stitchaction", "logid", "eventtime"):
        assert not started({**fields, key: "other"})
    assert not started({**fields, "eventtime": str(int(HOST_UTC.timestamp()) - 1)})


@pytest.mark.parametrize("request_factory", [mode, add_server], ids=["system ntp", "system ntp/ntpserver"])
def test_product_refusal_names_the_requested_ntp_table(runtime_for, tmp_path, request_factory):
    """Without the withheld profiles find_profile refuses each table by its own name (legatus-21 finding 9)."""
    device = LabNtp()
    runtime = runtime_for(tmp_path, device)
    configured = replace(runtime.config.devices["lab"], opt_in=(ntp.TABLE, ntp.SERVER), safeguard_seconds=240)
    runtime.config = replace(runtime.config, devices={"lab": configured})
    certify(runtime, device, "lab")
    request = request_factory() if request_factory is add_server else request_factory("custom")
    try:
        reasons = execute.preview(runtime, "lab", request)["reasons"]
    except Rejected as exc:
        reasons = exc.reasons
    assert reasons == ["no profile for fortios table %r" % request.table]


AUTOD_PENDING = (FIXTURES / "autod-pending.txt").read_text()
AUTOD_EXPIRED = (FIXTURES / "autod-expired.txt").read_text()
MEASURED = {"stitch": "e14r2-n-s", "trigger": "e14r2-n-t", "action": "e14r2-n-a"}


def test_autod_proves_a_pending_one_shot_with_the_planned_time_only():
    """FG-38: the measured autod 3 answer of an armed one-shot (r2, FortiGate-60F 7.6.8) is the positive proof."""
    assert fortios_ntp.autod_pending(AUTOD_PENDING, MEASURED, "2026-12-02 03:05:00")
    # another planned time (a changed trigger is still listed with its old time), another name, a fired one-shot
    assert not fortios_ntp.autod_pending(AUTOD_PENDING, MEASURED, "2026-12-02 02:27:00")
    assert not fortios_ntp.autod_pending(AUTOD_PENDING, dict(MEASURED, stitch="netops-sg-x"), "2026-12-02 03:05:00")
    assert not fortios_ntp.autod_pending(AUTOD_EXPIRED, MEASURED, "2026-12-02 02:27:00")
    assert not fortios_ntp.autod_pending(AUTOD_PENDING, dict(MEASURED, action="other"), "2026-12-02 03:05:00")


@pytest.mark.parametrize("mutate", [
    lambda text: text.replace("(scheduled)\n\n\tlocal hit: 0", "(scheduled)\n\n\tlocal hit: 1"),
    lambda text: text.replace("\t\t\tdone: 0", "\t\t\tdone: 1"),
    lambda text: text.split("logid to stitch mapping:")[0],
    lambda text: text + text[text.index("stitch: e14r2-n-s (scheduled)"):],
    lambda text: text.replace("Wed Dec  2 03:05:00 2026", "trigger expired"),
    lambda text: text + "--More--",
    lambda text: "Command fail. Return code -1\n",
])
def test_autod_refuses_anything_but_one_armed_block(mutate):
    assert not fortios_ntp.autod_pending(mutate(AUTOD_PENDING), MEASURED, "2026-12-02 03:05:00")


def test_the_product_reader_proves_the_pending_safeguard_and_the_change_is_confirmed(run_ntp):
    """FG-38: with the autod answer the product reader (no oracle) lets the NTP change through and the undo returns it."""
    device = LabNtp()
    device.autod = "scheduled"
    runtime = run_ntp(device, prove_pending=False)
    created, before = approved(runtime, add_server())
    assert runtime.lab.device.servers["1"]["server"] == "ntp.example"
    undone(runtime, created, before)


def test_the_product_reader_refuses_a_spent_one_shot_before_the_write(run_ntp):
    device = LabNtp()
    device.autod = "expired"
    runtime = run_ntp(device, prove_pending=False)
    request = add_server()
    ready = execute.preview(runtime, "lab", request)
    row = execute.apply(runtime, "lab", request, expected_plan_sha256=ready["plan_sha256"])
    assert row["result"] == "reverted", row
    assert not runtime.lab.device.servers


def test_autod_after_a_clock_step_past_the_fire_time_is_no_longer_pending():
    """FG-38 (r3, measured): a clock step 10 minutes past the fire time runs the one-shot at once; autod then lists it
    as fired, so the reader proves no armed safeguard and the NTP flow cannot rely on it (settlement instead)."""
    names = {"stitch": "e14r3-c-s", "trigger": "e14r3-c-t", "action": "e14r3-c-a"}
    pending = (FIXTURES / "autod-jump-pending.txt").read_text()
    fired = (FIXTURES / "autod-jump-fired.txt").read_text()
    assert fortios_ntp.autod_pending(pending, names, "2026-12-02 04:05:54")
    assert not fortios_ntp.autod_pending(fired, names, "2026-12-02 04:05:54")
    assert "trigger expired" in fired and "done: 1" in fired


JUMP_NAMES = {"stitch": "e14r3-c-s", "trigger": "e14r3-c-t", "action": "e14r3-c-a"}


def test_autod_proves_a_fired_one_shot_after_a_clock_step():
    """FG-38 (r3, measured): after a clock step past the fire time autod lists the one-shot as run to the end
    (local hit 1, done 1, trigger expired, last trigger on the stitch and its action); the event log held no start."""
    pending = (FIXTURES / "autod-jump-pending.txt").read_text()
    fired = (FIXTURES / "autod-jump-fired.txt").read_text()
    assert fortios_ntp.autod_fired(fired, JUMP_NAMES, "2026-12-02 04:05:54")
    assert fortios_ntp.autod_fired(AUTOD_EXPIRED, MEASURED, "2026-12-02 02:27:00")
    assert not fortios_ntp.autod_fired(pending, JUMP_NAMES, "2026-12-02 04:05:54")
    assert not fortios_ntp.autod_fired(AUTOD_PENDING, MEASURED, "2026-12-02 03:05:00")
    # a run before the planned time is no run of this safeguard; other names prove nothing
    assert not fortios_ntp.autod_fired(fired, JUMP_NAMES, "2026-12-02 04:20:00")
    assert not fortios_ntp.autod_fired(fired, dict(JUMP_NAMES, stitch="netops-sg-x"), "2026-12-02 04:05:54")
    assert not fortios_ntp.autod_fired(fired, dict(JUMP_NAMES, action="other"), "2026-12-02 04:05:54")


@pytest.mark.parametrize("mutate", [
    lambda text: text.replace("\t\t\tdone: 1 relayed to: 0 relayed from: 0\n\t\t\tlast trigger:Wed Dec  2 04:11:22",
                              "\t\t\tdone: 0 relayed to: 0 relayed from: 0\n\t\t\tlast trigger:Wed Dec  2 04:11:22"),
    lambda text: text.replace("trigger expired", "Wed Dec  2 04:05:54 2026"),
    lambda text: text.replace("stitch: e14r3-c-s (scheduled)\n\tlocal hit: 1", "stitch: e14r3-c-s (scheduled)\n\tlocal hit: 2"),
    lambda text: text.split("logid to stitch mapping:")[0],
    lambda text: text.replace("\te14r3-c-s\n", "\tother\n"),
    lambda text: text + text[text.index("stitch: e14r3-c-s"):text.index("logid to stitch mapping:")],
    lambda text: text.replace("\t\t\tlast trigger:Wed Dec  2 04:11:22", "\t\t\tlast trigger:Wed Dec  2 04:11:23"),
    lambda text: text + "--More--",
    lambda text: "Command fail. Return code -1\n",
], ids=["action-not-done", "not-expired", "two-hits", "cut-off", "not-scheduled", "repeated", "other-action-run",
        "paged", "error"])
def test_autod_fired_refuses_anything_but_one_finished_block(mutate):
    fired = (FIXTURES / "autod-jump-fired.txt").read_text()
    assert fortios_ntp.autod_fired(fired, JUMP_NAMES, "2026-12-02 04:05:54")
    assert not fortios_ntp.autod_fired(mutate(fired), JUMP_NAMES, "2026-12-02 04:05:54")


def test_a_clock_step_past_the_fire_time_during_the_apply_is_settled_reverted_by_the_product_readers(run_ntp):
    """FG-38: a clock step 10 minutes past the fire time right after the write runs the one-shot at once and leaves no
    start entry in the event log (measured r3). The product readers (no oracle) prove the run from autod, both accounts
    read the NTP configuration before the change, and the apply ends reverted instead of unknown."""
    device = LabNtp()
    device.autod = "scheduled"
    device.rotate_log = True
    device.jump = 600
    runtime = run_ntp(device, prove_pending=False)
    request = add_server()
    ready = execute.preview(runtime, "lab", request)
    assert ready["result"] == "ready", ready
    row = execute.apply(runtime, "lab", request, expected_plan_sha256=ready["plan_sha256"])
    steps = [step["step"] for step in row["steps"]]
    assert row["result"] == "reverted", row
    assert row["clock_step_seconds"] == 600 and "ntp_safeguard_completed" in steps
    assert "confirm_start" not in steps
    assert not runtime.lab.device.servers


def test_recover_after_a_clock_step_settles_from_the_fired_one_shot(run_ntp, monkeypatch):
    """FG-38: Admin lost after the write, the clock steps past the fire time, the event log holds no start entry;
    recover proves the run from autod and the configuration before the change, and performs no write."""
    device = LabNtp()
    device.autod = "scheduled"
    device.rotate_log = True
    runtime = run_ntp(device, prove_pending=False)
    record = interrupted_apply(runtime, monkeypatch, "change_applied")
    runtime.lab.advance(600)
    writes = runtime.lab.device.applied_blocks
    [row] = execute.recover(runtime, "lab")
    assert row["change_id"] == record["change_id"]
    assert row["result"] == "reverted", row
    assert runtime.lab.device.applied_blocks == writes
    assert not runtime.lab.device.servers


def test_the_time_zone_is_read_from_the_whole_global_block_through_the_redaction():
    """FG-38 (measured 2026-12-02, FortiGate-60F 7.6.8): "| grep timezone" answers the bare set line outside any config
    block, which the redaction of the write-account read refuses (the product preview ended fortios_ntp_clock_unreadable);
    the whole "show full-configuration system global" passes the redaction and holds the zone once."""
    from netops_core.plugins.ft.disclosure import fortios_redact

    bare = (FIXTURES / "system-global-grep-timezone-live.txt").read_text()
    with pytest.raises(fortios_redact.SecretUnredacted):
        fortios_redact.public_text(bare, configuration=plugin_host.host().configuration)
    whole = fortios_redact.public_text((FIXTURES / "system-global-full-live.txt").read_text(),
                configuration=plugin_host.host().configuration)
    assert "|" not in fortios_ntp.ZONE
    assert fortios_ntp.TIMEZONE_LINE.findall(whole) == ["Europe/Prague"]
    sample = fortios_ntp.clock(lambda command: whole if command == fortios_ntp.ZONE else BASE_STATUS, iter(range(9)).__next__)
    assert sample.zone.key == "Europe/Prague"


@pytest.mark.parametrize("utc", [dt.datetime(2026, 10, 25, 0, 10, tzinfo=dt.timezone.utc),
                                 dt.datetime(2026, 10, 25, 1, 10, tzinfo=dt.timezone.utc)])
def test_no_fire_time_is_planned_in_the_repeated_hour_of_a_dst_change(utc):
    """Autod_fired and autod_pending compare local times; a planned time in the repeated hour (Europe/Prague
    2026-10-25 02:00-03:00, both offsets) is refused by the schedule, so the local order equals the order in UTC."""
    zone = ZoneInfo("Europe/Prague")
    sample = fortios_ntp.Clock(utc, zone, utc, 0.0)
    with pytest.raises(plugin_api.Rejected) as caught:
        sample.schedule(60)
    assert caught.value.reason_codes == ["fortios_ntp_clock_unreadable"]
    # an hour after the repeated one the schedule plans again
    later = utc.replace(hour=2) + dt.timedelta(minutes=5)
    assert fortios_ntp.Clock(later, zone, later, 0.0).schedule(60)[0] == "2026-10-25 03:%02d:00" % (later.minute + 1)


def test_a_paged_global_block_is_no_time_zone():
    """The session answers the pager of show full-configuration system global; a marker left in the answer
    is a cut-off read and the clock is unreadable."""
    answers = {fortios_ntp.ZONE: ZONE_REPLY + "--More--"}
    with pytest.raises(plugin_api.Rejected) as caught:
        fortios_ntp.clock(answers.__getitem__, lambda: 0.0)
    assert caught.value.reason_codes == ["fortios_ntp_clock_unreadable"]
