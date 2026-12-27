"""Coordinated Fabric Engine Admin writes over fixture-backed ACLI transports."""
import json
from base64 import b64encode
from contextlib import ExitStack, contextmanager, redirect_stdout
from dataclasses import replace
from functools import partial
from io import StringIO
from types import SimpleNamespace

import pytest

from netops_admin import plugin_host
from netops_admin import audit_gate
from netops_admin import cli, config, execute, mcp_server
from netops_core.plugins.xt.plan import fabric_engine_fabric as fabric
from netops_core import api, hostkey, registry, session
from netops_core.host import role_callback
from netops_core.plugins.xt.identity import fabric_engine as core
from netops_core.plugins.xt.identity.fabric_engine_ssh import Result

from test_fabric_engine_exec import Shell, PROMPT, STARTUP, fixture
from test_fabric_engine_profiles import (
    FABRIC_PROTECTION, VIST_VALUES, adjacency_result, fabric_capture, fabric_output, management_reply, vist_down,
)

guard = plugin_host.xt_layer("adapter.exec_fabric_engine")
save = plugin_host.xt_layer("adapter.fabric_engine_save")

pair = plugin_host.xt_layer("plan.fabric_engine_pair")
pair_module = registry.layer(api.Family.EXTREME, "plan.fabric_engine_pair")
admin = plugin_host.xt_layer("plan.fabric_engine_admin")
enrollment = plugin_host.xt_layer("plan.fabric_engine_enrollment")


def text(snapshot):
    lines = ["config terminal"]
    mode = ()
    for row in snapshot.entries:
        if mode and mode != row.path:
            lines.append("exit")
            mode = ()
        lines.append(row.text)
        if row.kind == "context":
            mode = row.path
    return "\n".join((*lines, *(("exit",) if mode else ()), "end", ""))


def vist_output(name, address):
    fixture_output = vist_down() if name == "down" else fabric_output("vist-" + name)
    output = fixture_output.stdout.replace(b"198.51.100.2", address.encode())
    if name == "down":
        return output.rstrip() + b"\nNONE         Down                             Slave\n"
    return output


class WorkerStopped(BaseException):
    pass


class Lab:
    def __init__(self, mode, failure):
        self.mode = mode
        self.failure = failure
        self.events = []
        self.before = []
        self.after = []
        self.plans = []
        self.sides = [0, 0]
        self.armed = [False, False]
        self.deadlines = [0, 0]
        self.restarted = [False, False]
        self.checker_boot_choice = None
        self.checker_startup = None
        self.checker_uptime = None
        self.writes = [0, 0]
        self.clock = 10000.0
        self.first_write_delay = 0.0
        for index in range(2):
            remote = f"198.51.100.{2 - index}"
            updated = f"198.51.100.{4 - index}"
            oob = ("mgmt oob", f"ip address 192.0.2.{10 + index}/24", "enable", "exit")
            if mode == "smlt":
                before = fabric_capture("mlt-create", vist=True, smlt=True, second_peer=bool(index), extra=oob)
                after = fabric_capture("mlt-create", vist=True, second_peer=bool(index), extra=oob)
                domain = fabric.plan(before, "smlt", "63", "update", {"configured": "no"},
                                     protection=FABRIC_PROTECTION, endpoint_impact=True,
                                     operational=fabric_output("smlt-paired"),
                                     vist_operational=fabric_output("vist-up", stdout=vist_output("up", remote)))
            else:
                before = fabric_capture(vist=mode != "create", second_peer=bool(index), extra=oob)
                after = fabric_capture(vist=mode != "delete", second_peer=bool(index),
                                       peer_ip=updated if mode == "update" else remote, extra=oob)
                values = {
                    "create": VIST_VALUES | {"peer-ip": remote,
                                              "peer-system-id": f"02ff.0000.00{20 - index * 10}"},
                    "update": {"peer-ip": updated},
                    "delete": {},
                }[mode]
                domain = fabric.plan(before, "virtual-ist", "global", mode, values, protection=FABRIC_PROTECTION,
                                     endpoint_impact=True, spbm_operational=fabric_output("spbm-instance"),
                                     operational=fabric_output("vist-" + ("absent" if mode == "create" else "up"),
                                                               stdout=vist_output("absent" if mode == "create" else "up", remote)))
            self.before.append(text(before))
            self.after.append(text(after))
            self.plans.append(domain)
        self.saved = list(self.before)

    def advance(self, seconds):
        self.clock += seconds

    def use_clock(self, monkeypatch, runtime):
        """Keep both executors and the polling loop on the simulated countdown clock."""
        runtime.monotonic = lambda: self.clock
        runtime.sleep = self.advance
        monkeypatch.setattr(pair_module, "_executor", partial(pair_module._executor, clock=runtime.monotonic))

    def operational(self, index, command):
        sides = self.sides
        remote = f"198.51.100.{2 - index}"
        if command == fabric.VIST_QUERY:
            if self.mode == "smlt":
                return vist_output("up", remote)
            if (self.mode == "create" and not sides[index] or self.mode == "delete" and sides[index]):
                return vist_output("absent", remote)
            if self.mode == "update" and sides[index]:
                remote = f"198.51.100.{4 - index}"
            down = sides[0] != sides[1] or self.failure == "final" and all(sides) and index == 1
            if down:
                self.events.append(("pending-read", index))
            return vist_output("down" if down else "up", remote)
        assert command == fabric.smlt_query("63")
        if not sides[index]:
            operational = fabric_output("smlt-paired").stdout
            if sides[1 - index]:
                self.events.append(("pending-read", index))
                return operational.replace(b"LOC & REM", b"LOCAL")
            return operational
        output = fabric_output("smlt-standalone").stdout
        if not sides[1 - index]:
            return output.replace(b"MLT-63                LOCAL", b"MLT-63                LOC & REM")
        return output


class Transport(Shell):
    def __init__(self, lab, index, *, check=False):
        super().__init__(login="example-reader" if check else "example-admin", role="ro" if check else "rwa")
        self.lab = lab
        self.index = index
        self.check = check
        self.batch = []
        self.disconnected = False

    def run(self, command):
        lab, index = self.lab, self.index
        if self.disconnected:
            raise session.SessionError("writer disconnected", code="disconnected")
        if command in (fabric.VIST_QUERY, fabric.smlt_query("63")):
            output = lab.operational(index, command)
        elif command == fabric.ISIS_ADJACENCY_QUERY:
            output = adjacency_result().stdout
        elif command == fabric.ISIS_STATUS_QUERY:
            system_id = f"02ff.0000.00{10 + index * 10}"
            output = f"System ID : {system_id}\nDesignated BN Home System ID :\n".encode()
        elif command == fabric.SPBM_QUERY:
            output = fabric_output("spbm-instance").stdout
        elif command == "show mgmt interface oob":
            output = management_reply(command).stdout
        elif command == save.BOOT_CHOICE and self.check and index == 1 and lab.checker_boot_choice is not None:
            return self._result(lab.checker_boot_choice)
        elif command == STARTUP:
            override = lab.checker_startup if self.check and index == 1 else None
            output = (lab.saved[index] if override is None else override).encode()
        elif command == save.RUNNING:
            output = (lab.after if lab.sides[index] else lab.before)[index].encode()
        elif command == core.SOFTWARE:
            output = fixture("software-idle")
            if lab.armed[index]:
                minutes, seconds = divmod(int(lab.deadlines[index] - lab.clock), 60)
                output += f"\nReset in : {minutes} minutes and {seconds} seconds\n"
            return self._result(output)
        elif command == guard.UPTIME and lab.restarted[index]:
            if self.check and index == 1 and lab.checker_uptime is not None:
                return self._result(lab.checker_uptime)
            return self._result(fixture("uptime-after"))
        else:
            return super().run(command)
        return Result(0, output, "", "t0", "t1", prompt=PROMPT, complete=True)

    def arm_reset(self, minutes):
        assert not self.lab.armed[self.index]
        self.lab.events.append(("arm", self.index))
        if self.lab.failure == "rearm-fails" and self.index == 0 and self.lab.writes[0]:
            raise session.SessionError("connection closed before rearm", code="disconnected")
        self.lab.armed[self.index] = True
        self.lab.deadlines[self.index] = self.lab.clock + minutes * 60
        return self._result("")

    def run_config(self, command, *, confirmation):
        assert not self.check
        if self.lab.failure == "inverse-session" and self.index == 1 and self.lab.writes[1]:
            self.disconnected = True
        if self.disconnected:
            raise session.SessionError("writer disconnected", code="disconnected")
        self.batch.append(command)
        return self._result("")

    def recover_config(self, command):
        if self.disconnected:
            self.lab.events.append(("recover-config-disconnected", self.index, command))
        return self.run_config(command, confirmation=None)

    def finish_config(self):
        lab, index = self.lab, self.index
        if self.disconnected:
            raise session.SessionError("writer disconnected", code="disconnected")
        assert lab.armed[index]
        self.batch.clear()
        lab.writes[index] += 1
        inverse = lab.writes[index] == 2
        lab.events.append(("inverse" if inverse else "write", index))
        lab.sides[index] = 0 if inverse else 1
        if index == 0 and not inverse:
            lab.advance(lab.first_write_delay)
            if lab.failure == "foreign-timer":
                # A replacement timer still shows the full interval after the write.
                lab.deadlines[index] += lab.first_write_delay

    def execute(self, command):
        if command == save.COMMAND:
            lab, index = self.lab, self.index
            lab.saved[index] = (lab.after if lab.sides[index] else lab.before)[index]
            return self._result("")
        assert command == guard.CANCEL
        if self.index == 1 and self.lab.failure in ("interrupt", "unexpected"):
            failure, self.lab.failure = self.lab.failure, None
            if failure == "interrupt":
                raise WorkerStopped()
            raise RuntimeError("unexpected failure")
        if self.index == 1 and self.lab.failure in ("cancel", "inverse-session", "rearm-fails") and self.lab.writes[1] == 1:
            if self.lab.failure == "cancel":
                self.lab.failure = None
            self.lab.events.append(("cancel-refused", self.index))
            return self._result(fixture("refused"))
        self.lab.events.append(("cancel", self.index))
        self.lab.armed[self.index] = False
        if self.index == 1 and self.lab.failure == "cancel-reply-lost":
            self.lab.failure = None
            raise session.SessionError("cancel reply lost")
        return self._result(fixture("canceled"))


def peers_and_runtime(monkeypatch, mode, failure=None):
    lab = Lab(mode, failure)
    peers = []
    for index in range(2):
        writer = Transport(lab, index)
        reader = Transport(lab, index, check=True)
        proof = enrollment.enroll(writer, checker=reader, target=f"example-peer-{index}", firmware="9.3.1.0")
        configs = save.snapshot(writer)
        plan = lab.plans[index]
        predicted, compare = admin._render(configs, plan, plan.before.owned, False)
        change = guard.plan_change(proof, configs, predicted, plan.commands, timer_minutes=5,
                                   domain_plan=plan, comparison=role_callback(compare))
        device = SimpleNamespace(name=f"peer-{index}", confirm_margin_seconds=5,
            host_key_fingerprint=f"pin-{index}",
            protected={}, accounts=(), address=f"192.0.2.{10 + index}", check_address=None,
            fabric_engine_isolated=FABRIC_PROTECTION.isolated)
        adjacent = fabric.isis_adjacencies(adjacency_result())
        system_id = fabric.local_system_id(configs.running)
        peers.append(pair.Peer(device, writer, reader, proof, configs, change, system_id, adjacent, {}, {}))
    monkeypatch.setattr(pair_module, "WAIT", 1)
    monkeypatch.setattr(plugin_host.host().execute, "fabric_engine_audit_after", lambda *args: {})
    monkeypatch.setattr(plugin_host.host().execute, "step", lambda runtime, record, name, detail: lab.events.append((name, detail)))
    monkeypatch.setattr(plugin_host.host().execute, "finish", lambda runtime, record, result, *args, **kwargs: dict(record, result=result))
    runtime = SimpleNamespace(notifier=None, store=SimpleNamespace(save=lambda record: None))
    lab.use_clock(monkeypatch, runtime)
    return peers, runtime, lab


@pytest.mark.parametrize("mode", ["create", "delete", "update", "smlt"])
def test_pair_arms_both_and_checks_second_baseline_and_both_final_readbacks(monkeypatch, mode):
    peers, runtime, lab = peers_and_runtime(monkeypatch, mode)
    result = pair._run(runtime, {"pair_transactions": [None, None]}, peers)
    assert result["result"] == "confirmed", lab.events
    events = lab.events
    assert events.index(("arm", 0)) < events.index(("write", 0))
    assert events.index(("arm", 1)) < events.index(("write", 0))
    assert events.index(("write", 0)) < events.index(("fabric_engine_pair_second_baseline",
                                                     "verified" if mode == "create" else "peer_pending"))
    assert events.index(("fabric_engine_pair_second_baseline", "verified" if mode == "create" else "peer_pending")) < events.index(("write", 1))
    for index in range(2):
        assert events.index(("fabric_engine_pair_strict_verified", f"peer-{index}")) < events.index(("cancel", 0))


def test_pair_pending_on_final_read_never_confirms_and_inverts_both(monkeypatch):
    peers, runtime, lab = peers_and_runtime(monkeypatch, "create", "final")
    result = pair._run(runtime, {"pair_transactions": [None, None]}, peers)
    assert result["result"] == "reverted", lab.events
    events = lab.events
    assert ("fabric_engine_pair_first_readback", "peer_pending") in events
    assert ("fabric_engine_pair_strict_verified", "peer-1") not in events
    assert events.index(("inverse", 1)) < events.index(("inverse", 0)) < events.index(("cancel", 0))
    assert lab.sides == [0, 0] and lab.armed == [False, False]


def test_pair_rearms_a_canceled_peer_to_invert_after_second_cancel_fails(monkeypatch):
    peers, runtime, lab = peers_and_runtime(monkeypatch, "create", "cancel")
    result = pair._run(runtime, {"pair_transactions": [None, None]}, peers)
    assert result["result"] == "reverted", lab.events
    labels = [event for event in lab.events if event[0] in {"arm", "cancel-refused", "inverse", "cancel"}]
    assert labels == [("arm", 0), ("arm", 1), ("cancel", 0), ("cancel-refused", 1),
                      ("arm", 0), ("inverse", 1), ("inverse", 0), ("cancel", 0), ("cancel", 1)]
    assert lab.sides == [0, 0] and lab.armed == [False, False]


def _interrupted_pair(monkeypatch, failure):
    executor_class = registry.layer(api.Family.EXTREME, "adapter.exec_fabric_engine").Executor
    confirm = executor_class.confirm
    peers, runtime, lab = peers_and_runtime(monkeypatch, "create", failure)
    record = dict(status="running", pair_transactions=[None, None],
                  plan=dict(table="virtual-ist", peers=[peer.change.preview() for peer in peers]),
                  pair_bindings=[peer.proof.binding for peer in peers],
                  pair_targets=[peer.device.host_key_fingerprint for peer in peers],
                  pair_baselines=[peer.change.baseline for peer in peers],
                  pair_inverses=[admin.inverse_data(peer.change) for peer in peers],
                  pair_adjacencies=[peer.adjacent for peer in peers])

    @contextmanager
    def locked(*_):
        with ExitStack() as stack:
            yield [peer.device for peer in peers], stack

    @contextmanager
    def connect(_, device):
        index = [peer.device for peer in peers].index(device)
        yield Transport(lab, index), Transport(lab, index, check=True)

    monkeypatch.setattr(pair_module, "_locked", locked)
    monkeypatch.setattr(plugin_host.host().execute, "fabric_engine_session", connect)
    monkeypatch.setattr(plugin_host.host().enrollment, "fabric_engine_evidence",
                        lambda _, device, *_sessions: next(peer.proof for peer in peers if peer.device == device))
    runtime.store.operation = lambda change_id: record
    runtime.notifier = lambda _: "sent"
    monkeypatch.setattr(plugin_host.host().execute, "note_notification", lambda _, __, status: lab.events.append(("notice", status)))
    monkeypatch.setattr(plugin_host.host().execute, "deliver_notification", lambda _, __: lab.events.append(("notice", "sent")))
    if failure in ("interrupt", "between-cancels"):
        def stop_before_second_cancel(executor, transaction):
            if executor.shell.index == 1:
                raise WorkerStopped()
            return confirm(executor, transaction)

        with monkeypatch.context() as interrupted:
            if failure == "between-cancels":
                interrupted.setattr(executor_class, "confirm", stop_before_second_cancel)
            with pytest.raises(WorkerStopped):
                pair._run(runtime, record, peers)
    else:
        if failure == "before-second-cancel":
            def lose_second_writer(executor, transaction):
                if executor.shell.index == 1:
                    executor._armed_plan = None
                return confirm(executor, transaction)

            monkeypatch.setattr(executor_class, "confirm", lose_second_writer)
        assert pair._run(runtime, record, peers)["result"] == "unknown"
        assert ("notice", "sent") in lab.events
        monkeypatch.setattr(executor_class, "confirm", confirm)
    return runtime, lab, record


def test_pair_leaves_confirmed_peer_untouched_when_second_cancel_reply_is_lost(monkeypatch):
    runtime, lab, record = _interrupted_pair(monkeypatch, "cancel-reply-lost")
    assert record["reason_codes"] == ["fabric_engine_cancel_unknown"]
    assert lab.events.count(("arm", 0)) == 1 and ("inverse", 0) not in lab.events
    assert lab.sides == [1, 1] and lab.armed == [False, False]
    assert pair.recover(runtime, "example", ())["result"] == "confirmed"
    assert lab.writes == [1, 1]


@pytest.mark.parametrize(("failure", "phase"), [("between-cancels", "verified"), ("interrupt", "canceling")])
def test_pair_recover_after_interruption_checks_both_then_cancels_the_remaining_timer(monkeypatch, failure, phase):
    runtime, lab, record = _interrupted_pair(monkeypatch, failure)
    assert [item["phase"] for item in record["pair_transactions"]] == ["confirmed", phase]
    lab.failure = "final"
    assert pair.recover(runtime, "example", ())["result"] == "unknown"
    assert lab.armed == [False, True] and ("cancel", 1) not in lab.events
    lab.failure = None
    assert pair.recover(runtime, "example", ())["result"] == "confirmed"
    assert lab.sides == [1, 1] and lab.writes == [1, 1] and lab.armed == [False, False]


def reboot_second_peer(monkeypatch, lab):
    lab.advance(310)
    lab.armed[1] = False
    lab.sides[1] = 0
    lab.restarted[1] = True
    module = registry.layer(api.Family.EXTREME, "adapter.exec_fabric_engine")
    uptime_before = module.boot_time
    monkeypatch.setattr(module, "boot_time", lambda shell, clock: uptime_before(shell, clock) -
                        (310 if shell.index == 0 else 0))


@pytest.mark.parametrize("failure", ["interrupt", "before-second-cancel"])
def test_pair_recover_after_second_peer_reboots_inverts_only_the_confirmed_peer(monkeypatch, failure):
    runtime, lab, record = _interrupted_pair(monkeypatch, failure)
    if failure == "before-second-cancel":
        assert record["pair_transactions"][1]["phase"] == "recovery_pending"
    reboot_second_peer(monkeypatch, lab)
    assert pair.recover(runtime, "example", ())["result"] == "reverted"
    assert [event for event in lab.events if event[0] == "inverse"] == [("inverse", 0)]
    assert lab.sides == [0, 0] and lab.armed == [False, False]


def test_pair_inverse_session_loss_leaves_both_safeguards_and_recovers(monkeypatch):
    runtime, lab, record = _interrupted_pair(monkeypatch, "inverse-session")
    assert [item["phase"] for item in record["pair_transactions"]] == ["armed", "recovery_pending"]
    assert ("recover-config-disconnected", 1, fabric.ISIS_ENABLE) in lab.events
    assert lab.armed == [True, True] and lab.sides == [1, 1]
    assert pair.recover(runtime, "example", ())["result"] == "unknown"
    lab.advance(310)
    lab.armed[:] = lab.sides[:] = [False, False]
    lab.restarted[:] = [True, True]
    assert pair.recover(runtime, "example", ())["result"] == "reverted"


def test_pair_does_not_invert_either_peer_if_rearming_fails(monkeypatch):
    runtime, lab, record = _interrupted_pair(monkeypatch, "rearm-fails")
    assert lab.armed == [False, True] and lab.sides == [1, 1] and lab.writes == [1, 1]
    assert record["pair_transactions"][0]["phase"] == "unknown"
    reboot_second_peer(monkeypatch, lab)
    retry = pair.recover(runtime, "example", ())
    assert retry["result"] == "unknown" and retry["reason_codes"] == ["fabric_engine_arming_unknown"]
    assert record["pair_transactions"][0]["predicted"] == save._parsed(lab.after[0], "running")[1]
    assert lab.writes == [1, 1]
    lab.failure = None
    recovered = pair.recover(runtime, "example", ())
    assert recovered["result"] == "reverted", (recovered.get("reason_codes"), lab.events)
    assert [event for event in lab.events if event[0] == "inverse"] == [("inverse", 0)]
    assert lab.sides == [0, 0] and lab.armed == [False, False]


@pytest.mark.parametrize(("uptime", "result"), [("00:03:24", "reverted"), ("00:03:25", "unknown")])
def test_pair_recovery_compares_independent_boot_epochs_with_clock_tolerance(monkeypatch, uptime, result):
    runtime, lab, _ = _interrupted_pair(monkeypatch, "before-second-cancel")
    reboot_second_peer(monkeypatch, lab)
    lab.checker_uptime = fixture("uptime-after").replace("00:03:22", uptime)
    recovered = pair.recover(runtime, "example", ())
    assert recovered["result"] == result
    inverses = [event for event in lab.events if event[0] == "inverse"]
    if result == "reverted":
        assert inverses == [("inverse", 0)]
    else:
        assert recovered["reason_codes"] == ["fabric_engine_recovery_mismatch"]
        assert inverses == [] and lab.events.count(("arm", 0)) == 1


@pytest.mark.parametrize("invalid", ["timer", "writer-timer", "running", "startup"])
def test_pair_inverse_checks_first_peer_before_arming(monkeypatch, invalid):
    runtime, lab, record = _interrupted_pair(monkeypatch, "before-second-cancel")
    reboot_second_peer(monkeypatch, lab)
    with pair._locked(runtime, ()) as (devices, stack):
        peers = [pair._recovery_peer(runtime, stack, device, record, index)
                 for index, device in enumerate(devices)]
        first = peers[0]
        if invalid == "timer":
            first.timer_active = True
        elif invalid == "writer-timer":
            writer_run = first.writer.run
            active_timer = fixture("software-idle") + "\nReset in : 1 minutes and 0 seconds\n"
            monkeypatch.setattr(first.writer, "run", lambda command: first.writer._result(active_timer)
                                if command == core.SOFTWARE else writer_run(command))
        else:
            first.configs = replace(first.configs, **{f"{invalid}_sha256": "unexpected"})
        executors = [pair._executor(runtime, peer, record, index) for index, peer in enumerate(peers)]
        with pytest.raises(admin.l2.Refused, match="fabric_engine_recovery_mismatch"):
            pair._invert_after_peer_reset(runtime, record, peers, executors, [item.load() for item in executors], False)
    assert lab.events.count(("arm", 0)) == 1 and lab.writes == [1, 1]


def test_pair_recovers_legacy_partial_rollback_with_second_prediction_at_baseline(monkeypatch):
    runtime, lab, record = _interrupted_pair(monkeypatch, "between-cancels")
    # Older workers could invert peer 1 while peer 0 was still unguarded.
    second = record["pair_transactions"][1]
    second["predicted"] = second["baseline"]
    reboot_second_peer(monkeypatch, lab)
    assert pair.recover(runtime, "example", ())["result"] == "reverted"
    assert [event for event in lab.events if event[0] == "inverse"] == [("inverse", 0)]


def test_pair_requires_independent_startup_readback_before_inverting_confirmed_peer(monkeypatch):
    runtime, lab, _ = _interrupted_pair(monkeypatch, "before-second-cancel")
    reboot_second_peer(monkeypatch, lab)
    lab.checker_startup = lab.after[1]
    outcome = pair.recover(runtime, "example", ())
    assert outcome["reason_codes"] == ["fabric_engine_recovery_mismatch"]
    assert lab.events.count(("arm", 0)) == 1 and lab.writes == [1, 1]


def test_pair_requires_identical_boot_paths_before_inverting_confirmed_peer(monkeypatch):
    runtime, lab, _ = _interrupted_pair(monkeypatch, "before-second-cancel")
    reboot_second_peer(monkeypatch, lab)
    lab.checker_boot_choice = fixture("boot-choice").replace(
        'backup-config-file "/intflash/config.cfg"', 'backup-config-file "/intflash/alternate.cfg"')
    outcome = pair.recover(runtime, "example", ())
    assert outcome["result"] == "unknown"
    assert outcome["reason_codes"] == ["fabric_engine_recovery_mismatch"]
    assert lab.events.count(("arm", 0)) == 1 and lab.writes == [1, 1]


def test_pair_unexpected_exception_records_unknown_and_notifies(monkeypatch):
    _, lab, record = _interrupted_pair(monkeypatch, "unexpected")
    assert record["status"] == "running"
    assert record["reason_codes"] == ["fabric_engine_pair_failed"]
    assert lab.sides == [1, 1] and lab.armed == [False, True]


def test_polling_stops_at_remaining_time_less_the_confirmation_margin():
    clock = [0]
    shell = Shell()
    shell.reads[core.SOFTWARE] = fixture("software-idle") + "\nReset in : 8 seconds\n"
    peer = SimpleNamespace(device=SimpleNamespace(confirm_margin_seconds=5), checker=shell)
    runtime = SimpleNamespace(monotonic=lambda: clock[0], sleep=lambda seconds: clock.__setitem__(0, clock[0] + seconds))
    reads = []

    def pending():
        reads.append(clock[0])
        raise admin.l2.Refused("virtual_ist_unverified")

    with pytest.raises(admin.l2.Refused, match="virtual_ist_unverified"):
        pair._poll(runtime, (peer,), pending)
    assert reads == [0, 1, 2]


def test_two_peer_system_ids_are_cross_checked_against_running(monkeypatch):
    peers, _, lab = peers_and_runtime(monkeypatch, "create")
    assert pair._identities(peers) == ("02ff.0000.0010", "02ff.0000.0020")
    peer = peers[0]
    plan = replace(peer.plan, after=replace(peer.plan.after, values=tuple(sorted(
        (dict(peer.plan.after.values) | {"peer-system-id": "02ff.0000.0030"}).items()))))
    peer.change = replace(peer.change, domain_plan=plan)
    with pytest.raises(admin.l2.Refused, match="fabric_engine_peer_identity"):
        pair._identities(peers)
    assert lab.events == []


@pytest.mark.parametrize("mode", ["create", "update", "delete", "smlt"])
def test_pair_requires_same_vist_vlan_on_both_peers(monkeypatch, mode):
    peers, _, lab = peers_and_runtime(monkeypatch, mode)
    peer = peers[1]
    if mode != "smlt":
        side = "before" if mode == "delete" else "after"
        observation = getattr(peer.plan, side)
        observation = replace(observation, values=tuple(sorted((dict(observation.values) | {"vlan": "3994"}).items())))
        peer.change = replace(peer.change, domain_plan=replace(peer.plan, **{side: observation}))
    else:
        running = lab.before[1].replace("peer-ip 198.51.100.1 vlan 3993", "peer-ip 198.51.100.1 vlan 3994")
        peer.configs = replace(peer.configs, running=save._parsed(running, "running")[0])
    with pytest.raises(admin.l2.Refused, match="fabric_engine_peer_service"):
        pair._identities(peers)
    assert lab.events == []


@pytest.mark.parametrize("mode", ["update", "delete"])
def test_pair_accepts_vist_vlan_update_and_delete(monkeypatch, mode):
    peers, _, lab = peers_and_runtime(monkeypatch, mode)
    if mode == "update":
        for index, peer in enumerate(peers):
            running = lab.before[index].removesuffix("end\n") + (
                f"interface vlan 3994\nip address 198.51.100.{3 + index} 255.255.255.0 0\n"
                "vlan i-sid 3994 399444\nexit\nend\n")
            peer.configs = replace(peer.configs, running=save._parsed(running, "running")[0])
            after = replace(peer.plan.after, values=tuple(sorted((dict(peer.plan.after.values) | {"vlan": "3994"}).items())))
            peer.change = replace(peer.change, domain_plan=replace(peer.plan, after=after))
    assert pair._identities(peers) == ("02ff.0000.0010", "02ff.0000.0020")


@pytest.mark.parametrize("field,value", [
    ("recovery_command", "example-recovery"), ("vist_readback", "show example"),
    ("peer_precondition", "example precondition"),
])
def test_pair_peer_fields_are_bound_to_plan_hash(monkeypatch, field, value):
    peers, runtime, _ = peers_and_runtime(monkeypatch, "smlt")
    monkeypatch.setattr(plugin_host.host().execute, "generation", lambda runtime, name: name)
    ids = pair._identities(peers)
    approved = pair.approval_hash(runtime, peers, "request", ids, None)
    for peer in peers:
        change = peer.change
        peer.change = replace(change, domain_plan=replace(change.domain_plan, **{field: value}))
        assert pair.approval_hash(runtime, peers, "request", ids, None) != approved
        peer.change = change


def test_smlt_readback_consumes_vist_readback_and_peer_precondition(monkeypatch):
    peers, _, _ = peers_and_runtime(monkeypatch, "smlt")
    peer = peers[0]
    assert pair._observe(peer, baseline=True) == "verified"
    peer.change = replace(peer.change, domain_plan=replace(peer.plan, peer_precondition="different"))
    with pytest.raises(admin.l2.Refused, match="peer_precondition_unverified"):
        pair._observe(peer, baseline=True)
    peer.change = replace(peer.change, domain_plan=replace(peer.plan, peer_precondition=fabric.SMLT_PEER_PRECONDITION,
                                                         vist_readback=None))
    with pytest.raises(admin.l2.Refused, match="peer_precondition_unverified"):
        pair._observe(peer, baseline=True)


def mcp_pair_lab(tmp_path, monkeypatch, mode="create", automatic_id=False, timer_seconds=300, *,
                 names=("example-left", "example-right")):
    """Two enrolled Fabric Engine peers behind the MCP server and the pair request (also test_admin_approval)."""
    lab = Lab(mode, None)
    if automatic_id:
        for snapshots in (lab.before, lab.after, lab.saved):
            snapshots[:] = ["\n".join(line for line in snapshot.split("\n")
                                      if not line.strip().startswith("system-id ")) for snapshot in snapshots]
    devices = {}
    for index, name in enumerate(names):
        key = b64encode(b"\x00\x00\x00\x0bssh-ed25519\x00\x00\x00 " + bytes((index + 1,)) * 32).decode()
        devices[name] = dict(platform="fabric_engine", address=f"192.0.2.{10 + index}",
                             host_key_fingerprint=hostkey.fingerprint_of(key), host_key="ssh-ed25519 " + key,
                             vault=str(tmp_path / "vault.json"), credential="writer", check_credential="checker",
                             firmware="9.3.1.0", safeguard_seconds=timer_seconds, confirm_margin_seconds=20,
                             fabric_engine_isolated={"virtual-ist": ["global"], "isis": ["global"], "spbm": ["global"],
                                                     "vlan": ["3993"], "interface": ["vlan 3993", "mlt 63"],
                                                     "i-sid": ["399333"], "smlt": ["63"], "mlt": ["63"]})
    cfg = tmp_path / "admin.json"
    cfg.write_text(json.dumps(dict(version=1, state_dir=str(tmp_path / "state"), audit_file=str(tmp_path / "audit.jsonl"),
                                   mcp_undo=True, devices=devices)), encoding="utf-8")

    class Access:
        def __init__(self, device):
            self.index = names.index(device.name)

        @contextmanager
        def fabric_engine_shell(self, *, check=False):
            yield Transport(lab, self.index, check=check)

    runtime = execute.Runtime(config.load_config(cfg), Access, require_export=False)
    lab.use_clock(monkeypatch, runtime)
    monkeypatch.setattr(mcp_server, "configured_runtime", lambda: runtime)
    monkeypatch.setattr(cli, "build_runtime", lambda *args, **kwargs: runtime)
    for name in names:
        with redirect_stdout(StringIO()):
            assert cli.main(["enroll", "--config", str(cfg), "--device", name, "--fabric-engine"],
                            require_export=False) == 0
    change = VIST_VALUES | {"peer-ip": "198.51.100.1", "peer-system-id": "02ff.0000.0010"}
    body = dict(table="virtual-ist", op="create", key="global",
                peers=[dict(device=names[0], changes=VIST_VALUES), dict(device=names[1], changes=change)],
                reason="Test paired ACLI run", user_request="Create a virtual IST pair", request_id="example-pair",
                endpoint_impact="global")
    if mode == "smlt":
        body.update(table="smlt", op="update", key="63", endpoint_impact="63", user_request="Remove SMLT",
                    peers=[dict(device=name, changes={"configured": "no"}) for name in names])
    return lab, runtime, body, names


@pytest.mark.parametrize("delay,failure", [(2.51, None), (2.69, None), (2.51, "foreign-timer")])
def test_mcp_pair_countdown_after_first_write(tmp_path, monkeypatch, delay, failure):
    lab, runtime, body, _ = mcp_pair_lab(tmp_path, monkeypatch)
    lab.first_write_delay = delay
    lab.failure = failure
    started = lab.clock
    preview = mcp_server.admin_fabric_engine_pair_preview(**body)
    assert preview["result"] == "ready", preview
    result = mcp_server.admin_fabric_engine_pair_apply(**body, expected_plan_sha256=preview["plan_sha256"])
    assert lab.clock == started + delay
    if failure:
        assert result["result"] == "unknown"
        assert result["reason_codes"] == ["fabric_engine_timer_ownership_unknown"]
        assert lab.writes == [1, 0] and lab.armed == [True, True]
    else:
        assert result["result"] == "confirmed", result.get("reason_codes")
        assert lab.writes == [1, 1] and not any(lab.armed)
    record = runtime.store.operation_for_request(body["request_id"])
    assert [tx["arming_started"] for tx in record["pair_transactions"]] == [started, started]


@pytest.mark.parametrize("mode,automatic_id,timer_seconds", [
    ("create", False, 300), ("create", True, 300), ("create", False, 60), ("smlt", False, 300),
])
def test_mcp_pair_uses_a_single_hash_and_durable_undo(tmp_path, monkeypatch, mode, automatic_id, timer_seconds):
    lab, runtime, body, names = mcp_pair_lab(tmp_path, monkeypatch, mode, automatic_id, timer_seconds)
    single = {key: value for key, value in body.items() if key != "peers"} | body["peers"][0]
    assert mcp_server.admin_preview(**single)["reason_codes"] == ["fabric_engine_pair_required"]
    if timer_seconds == 60:
        assert mcp_server.admin_fabric_engine_pair_preview(**body)["reason_codes"] == ["fabric_engine_pair_timer"]
        assert mcp_server.admin_fabric_engine_pair_apply(
            **body, expected_plan_sha256="0" * 64)["reason_codes"] == ["fabric_engine_pair_timer"]
        assert lab.events == []
        return
    if mode == "create":
        wrong = dict(body, peers=[body["peers"][0], dict(device=names[1], changes=body["peers"][1]["changes"] | {
            "peer-system-id": "02ff.0000.0030"})])
        assert mcp_server.admin_fabric_engine_pair_preview(**wrong)["reason_codes"] == ["fabric_engine_peer_identity"]
    assert lab.events == []

    def incomplete_audit(*args):
        raise audit_gate.Incomplete(["The mandatory audit could not be completed"], {"rule": "truncated"})

    with monkeypatch.context() as audit:
        audit.setattr(plugin_host.host().execute, "fabric_engine_audit", plugin_host._service(incomplete_audit))
        assert mcp_server.admin_fabric_engine_pair_preview(**body)["reason_codes"] == ["fabric_engine_audit_incomplete"]
    assert lab.events == []

    preview = mcp_server.admin_fabric_engine_pair_preview(**body)
    assert preview["result"] == "ready", preview
    for supplied in (None, "", 0, "0" * 64, preview["plan_sha256"].upper()):
        refused = mcp_server.admin_fabric_engine_pair_apply(**body, expected_plan_sha256=supplied)
        assert refused["reason_codes"] == ["plan_changed"], supplied
    assert lab.events == []
    assert runtime.store.operation_for_request(body["request_id"]) is None
    approved = mcp_server.admin_fabric_engine_pair_apply(**body, expected_plan_sha256=preview["plan_sha256"])
    assert approved["result"] == "confirmed", approved
    assert approved["peers"] == list(names)
    assert mcp_server.admin_fabric_engine_pair_apply(
        **body, expected_plan_sha256=preview["plan_sha256"])["change_id"] == approved["change_id"]
    assert lab.writes == [1, 1]
    # a repeat of the applied pair with a missing, empty or other hash is refused without a write
    for supplied in (None, "", "0" * 64):
        refused = mcp_server.admin_fabric_engine_pair_apply(**body, expected_plan_sha256=supplied)
        assert refused["reason_codes"] == ["plan_changed"], supplied
    assert lab.writes == [1, 1]

    # The next operation uses the separately saved configuration as its restart baseline.
    for index, name in enumerate(names):
        request = dict(device=name, table="startup-config", key="startup-config", op="save", changes={},
                       reason="Save the approved pair", user_request="Save the lab config", request_id=f"example-save-{index}")
        planned = mcp_server.admin_preview(**request)
        assert planned["result"] == "ready", planned
        saved = mcp_server.admin_apply(**request, expected_plan_sha256=planned["plan_sha256"])
        assert saved["result"] == "confirmed", saved
    inverse = mcp_server.admin_undo_preview(approved["change_id"], "Restore the original pair", body["key"])
    assert inverse["result"] == "ready", inverse
    for supplied in (None, "", "0" * 64):
        refused = mcp_server.admin_undo(approved["change_id"], "Restore the original pair", supplied, body["key"])
        assert refused["reason_codes"] == ["plan_changed"], supplied
    assert lab.writes == [1, 1]
    restored = mcp_server.admin_undo(approved["change_id"], "Restore the original pair", inverse["plan_sha256"], body["key"])
    assert restored["result"] == "confirmed", restored
    assert lab.sides == [0, 0] and lab.writes == [2, 2] and lab.armed == [False, False]


@pytest.fixture
def interrupted_mcp_pair(tmp_path, monkeypatch):
    lab, runtime, body, names = mcp_pair_lab(tmp_path, monkeypatch)
    preview = mcp_server.admin_fabric_engine_pair_preview(**body)
    lab.failure = "interrupt"
    with pytest.raises(WorkerStopped):
        mcp_server.admin_fabric_engine_pair_apply(**body, expected_plan_sha256=preview["plan_sha256"])
    record = runtime.store.operation_for_request(body["request_id"])
    assert record["status"] == "running"
    assert [item["phase"] for item in record["pair_transactions"]] == ["confirmed", "canceling"]
    return runtime, names, record


def test_recover_pair_writer_login_refused(interrupted_mcp_pair, monkeypatch):
    from netops_admin import access

    runtime, names, record = interrupted_mcp_pair
    attempts, notices = [], []

    def refuse(device, credential, **kwargs):
        attempts.append((device.name, credential.login))
        raise session.SessionError("Writer login refused", code="credential_refused")

    # Use both real session managers. Only the credential source and SSH transport are fixtures.
    store = SimpleNamespace(credential=lambda name: SimpleNamespace(login=name))
    monkeypatch.setattr(access.vault, "load", lambda *args, **kwargs: store)
    transport = registry.layer(api.Family.EXTREME, "identity.fabric_engine_ssh")
    monkeypatch.setattr(transport, "open_session", refuse)
    runtime.access_factory = access.DeviceAccess
    runtime.notifier = lambda message: notices.append(message) or "sent"
    result, = execute.recover(runtime, names[0])
    assert attempts == [(names[0], "writer")]
    for outcome in (result, runtime.store.operation(record["change_id"])):
        assert outcome["status"] == "running" and outcome["result"] == "unknown"
        assert outcome["reason_codes"] == ["fabric_engine_read_unavailable"]
        assert outcome.get("notification") == record.get("notification")
    assert not notices


def test_recover_pair_journal_busy(interrupted_mcp_pair):
    from netops_admin.errors import DeviceBusy

    runtime, names, record = interrupted_mcp_pair
    # Hold the other peer's journal so only pair recovery can encounter this lock.
    with runtime.store.lock(names[1]), pytest.raises(DeviceBusy, match="another operation holds the device lock"):
        execute.recover(runtime, names[0])
    assert runtime.store.operation(record["change_id"]) == record


def test_mcp_pair_stale_binding_reverts(tmp_path, monkeypatch):
    lab, runtime, body, names = mcp_pair_lab(tmp_path, monkeypatch)
    plan = pair_module.admin.admin_plan

    def stale_plan(device, *args, **kwargs):
        change = plan(device, *args, **kwargs)
        return replace(change, binding="stale") if device.name == names[0] else change

    # Preview and apply agree on the hash. The executor checks the binding against enrollment.
    monkeypatch.setattr(pair_module.admin, "admin_plan", stale_plan)
    preview = mcp_server.admin_fabric_engine_pair_preview(**body)
    result = mcp_server.admin_fabric_engine_pair_apply(**body, expected_plan_sha256=preview["plan_sha256"])
    for outcome in (result, runtime.store.operation_for_request(body["request_id"])):
        assert outcome["result"] == "reverted"
        assert outcome["reason_codes"] == ["plan_changed"]
    assert lab.writes == [0, 0] and not any(lab.armed)
