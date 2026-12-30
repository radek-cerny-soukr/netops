"""One approval and one guarded transaction for two Fabric Engine peers."""

from __future__ import annotations

import json
import time
from collections import Counter
from contextlib import ExitStack, contextmanager
from dataclasses import asdict, dataclass

from netops_core.admin_gate import CHANGE
from netops_core.api import Refused, Rejected
from netops_core.domain import Role
from netops_core.host import current_host
from netops_core.profile_request import Request
from netops_core.session import SessionError

from ..adapter import exec_fabric_engine as guard, fabric_engine_save as persistence
from ..identity.fabric_engine_config import Context
from . import fabric_engine_admin as admin, fabric_engine_enrollment, fabric_engine_fabric as fabric

TICKET = "fabric-engine-pair"
WAIT = 90
PHASE_RESERVE = 30
OPERATIONAL_PENDING = {"virtual_ist_unverified", "smlt_unverified", "isis_adjacencies_unverified",
                       "fabric_engine_pair_adjacencies"}


@dataclass
class Peer:
    device: object
    writer: object
    checker: object
    proof: object
    configs: persistence.Configs
    change: guard.ChangePlan
    system_id: str
    adjacent: tuple
    audit_before: dict
    public_plan: dict

    @property
    def plan(self):
        return self.change.domain_plan

    def protection(self, config):
        return admin._protection(self.device, config, self.writer, self.checker)


def approval_device(peers):
    return peers[0].get("device") if isinstance(peers, list) and peers and isinstance(peers[0], dict) else None


def requests(table, op, key, peers, reason, user_request, request_id, endpoint_impact):
    if (table not in fabric.PAIR_PROFILES or len(peers) != 2 or endpoint_impact != key
            or any(not isinstance(peer, dict) or set(peer) != {"device", "changes"}
                   or not isinstance(peer["device"], str) or not isinstance(peer["changes"], dict)
                   for peer in peers)):
        raise persistence.reject("fabric_engine_pair_request", "Specify two devices and approve impact on the paired object")
    parse_request = current_host(Role.ADMIN).request.parse_request
    parsed = tuple(parse_request(json.dumps(dict(peer, table=table, op=op, key=key, reason=reason,
        user_request=user_request, request_id=request_id, endpoint_impact=endpoint_impact)).encode()) for peer in peers)
    if any(type(item) is not Request for item in parsed):
        raise persistence.reject("fabric_engine_pair_request", "Each peer must specify one profile operation")
    return parsed


def request_fingerprint(requests):
    return persistence.digest([item.fingerprint() for item in requests])


def approval_hash(runtime, peers, subject, ids, undo_of, modes=None):
    """Bind each peer's gate decision so that changing modes invalidates the preview."""
    execute = current_host(Role.ADMIN).execute
    body = {
        "request": subject, "undo_of": undo_of, "snapshot_input": persistence.SNAPSHOT_INPUT,
        "peers": [(peer.device.name, peer.change.plan_sha256, identity, peer.adjacent,
                   execute.generation(runtime, peer.device.name))
                  for peer, identity in zip(peers, ids, strict=True)],
    }
    if modes is not None:
        body["security_modes"] = modes
    return persistence.digest(body)


def gate_peers(peers, *, undo, preview):
    """admin_gate of a pair: each peer is decided with its own mode and the acceptance of its build; the undo of a
    pair is never gated (None). A refused preview raises Refused, a refused apply the refusal."""
    if undo:
        return None
    gate = current_host(Role.ADMIN).gate
    return [gate.plan_field(gate.decide(CHANGE, peer.proof.firmware_support(), platform="fabric_engine",
                                        device=peer.device.name, preview=preview))
            for peer in peers]


@contextmanager
def _locked(runtime, names):
    execute = current_host(Role.ADMIN).execute
    devices = tuple(runtime.config.devices.get(name) for name in names)
    if (len(devices) != 2 or any(device is None or device.platform != "fabric_engine"
                                 or device.protected_device for device in devices)
            or len({device.host_key_fingerprint for device in devices}) != 2):
        raise persistence.reject("fabric_engine_pair_target", "The pair requires two distinct pinned Fabric Engine devices")
    with ExitStack() as stack:
        for device in sorted(devices, key=lambda device: device.name):
            stack.enter_context(runtime.store.lock(device.name))
        for device in sorted(devices, key=lambda device: device.host_key_fingerprint):
            stack.enter_context(execute.device_lock(device))
        yield devices, stack


def _prepare(runtime, device, request, writer, checker, original):
    host = current_host(Role.ADMIN)
    execute = host.execute
    proof = host.enrollment.fabric_engine_evidence(runtime, device, writer, checker)
    if execute.fabric_engine_status(checker) is not None:
        raise persistence.reject("fabric_engine_foreign_timer", "A peer already has a scheduled reset")
    configs = persistence.snapshot(writer)
    system_id = fabric.local_system_id(configs.running, checker.run)
    change = admin.admin_plan(device, request, proof, configs, writer, checker, original=original, paired=True,
                              system_id=system_id)
    plan = change.domain_plan
    limit = min(runtime.config.limits["plan_commands"], 32)
    if max(len(plan.commands), len(plan.inverse)) + bool(plan.recovery_command) > limit:
        raise persistence.reject("plan_commands", "Fabric Engine pair plan exceeds the command limit")
    adjacent = fabric.isis_adjacencies(checker.run(fabric.ISIS_ADJACENCY_QUERY))
    before, coverage = execute.fabric_engine_audit(device, proof.identity, configs.running_text, change.predicted_text)
    details = change.preview()
    preview = dict(details, device=device.name, commands=list(change.commands),
                   inverse=list(plan.commands if change.reverse else plan.inverse),
                   recovery_command=plan.recovery_command, vist_readback=plan.vist_readback,
                   peer_precondition=plan.peer_precondition, audit_coverage=coverage)
    return Peer(device, writer, checker, proof, configs, change, system_id, adjacent, before, preview)


def _identities(peers):
    configs = [peer.configs.running for peer in peers]
    ids = tuple(peer.system_id for peer in peers)
    if len(set(ids)) != 2:
        raise admin.l2.Refused("fabric_engine_peer_identity")
    if peers[0].plan.table == "smlt":
        observations = [tuple(fabric.vist_config(config, "global").values or ()) for config in configs]
        pairs = (observations,)
        for side in ("before", "after"):
            if getattr(peers[0].plan, side).values != getattr(peers[1].plan, side).values:
                raise admin.l2.Refused("fabric_engine_pair_state")
    else:
        pairs = ([getattr(peer.plan, side).values for peer in peers] for side in ("before", "after"))
    for left, right in pairs:
        if left is None and right is None:
            continue
        if not left or not right:
            raise admin.l2.Refused("fabric_engine_pair_state")
        a, b = dict(left), dict(right)
        if (a["peer-system-id"], b["peer-system-id"]) != ids[::-1] or a["virtual-bmac"] != b["virtual-bmac"]:
            raise admin.l2.Refused("fabric_engine_peer_identity")
        if a["vlan"] != b["vlan"]:
            raise admin.l2.Refused("fabric_engine_peer_service")
        if peers[0].plan.table == "virtual-ist":
            endpoints = []
            services = []
            for config, state in zip(configs, (a, b), strict=True):
                context = (Context("vlan", state["vlan"]),)
                endpoints.extend(row.arguments[0] for row in config.entries
                                 if row.path == context and row.verb == "ip address")
                services.extend(row.arguments[1] for row in config.entries
                                if row.path == context and row.verb == "vlan i-sid")
            if endpoints != [b["peer-ip"], a["peer-ip"]] or len(services) != 2 or services[0] != services[1]:
                raise admin.l2.Refused("fabric_engine_peer_service")
    return ids


def _observe(peer, *, baseline=False, pending=False, expected=None, check_adjacencies=False):
    result, fingerprint = admin.pair_observe(
        peer.checker, peer.plan, undo=peer.change.reverse != baseline,
        allow_peer_pending=pending, protected=peer.protection)
    if (expected is not None and fingerprint != expected
            or not pending and result.status != "verified"):
        raise admin.l2.Refused("readback_mismatch")
    if check_adjacencies and fabric.isis_adjacencies(peer.checker.run(fabric.ISIS_ADJACENCY_QUERY)) != peer.adjacent:
        raise admin.l2.Refused("fabric_engine_pair_adjacencies")
    return result.status


def _poll(runtime, peers, observe, *, later_phases=0):
    deadline = runtime.monotonic() + WAIT
    for peer in peers:
        started = runtime.monotonic()
        deadline = min(deadline, started + _require_timer(peer) - later_phases * PHASE_RESERVE)
    while True:
        try:
            return observe()
        except admin.l2.Refused as error:
            if error.code not in OPERATIONAL_PENDING or runtime.monotonic() + 1 >= deadline:
                raise
            runtime.sleep(1)


def _require_timer(peer):
    execute = current_host(Role.ADMIN).execute
    remaining = execute.fabric_engine_status(peer.checker)
    if remaining is None or remaining <= peer.device.confirm_margin_seconds:
        raise admin.l2.Refused("fabric_engine_pair_timer")
    return remaining - peer.device.confirm_margin_seconds


def _require_phase_budget(devices):
    # Reserve time for both guarded writes and for each of the three readback phases.
    if any(device.safeguard_seconds - device.confirm_margin_seconds < 4 * PHASE_RESERVE for device in devices):
        raise persistence.reject("fabric_engine_pair_timer", "The safeguard is too short for the paired write and readbacks")


def _stage_observation(peer, expected, *, baseline):
    _require_timer(peer)
    return _observe(peer, baseline=baseline, pending=True, expected=expected)


def _strict_observations(peers, executors, *, baseline):
    for peer, executor in zip(peers, executors, strict=True):
        transaction = executor.load()
        if transaction and transaction.phase == "verified":
            _require_timer(peer)
        expected = peer.change.baseline if baseline else transaction.predicted
        _observe(peer, baseline=baseline, expected=expected, check_adjacencies=True)


def _executor(runtime, peer, record, index, *, clock=time.time):
    execute = current_host(Role.ADMIN).execute

    def journal(transaction):
        record["pair_transactions"][index] = asdict(transaction)
        execute.step(runtime, record, "fabric_engine_pair_" + transaction.phase, peer.device.name)

    def load():
        value = record["pair_transactions"][index]
        return guard.Record(**dict(value, boot=tuple(value["boot"]))) if value is not None else None

    return guard.Executor(
        peer.writer, peer.proof, load=load, journal=journal,
        exclusive=lambda: True, clock=clock,
        confirm_margin_seconds=peer.device.confirm_margin_seconds)


def _safe_inverse(peer, current):
    # Allow partial effects from the approved batch, including temporarily disabled IS-IS.
    before = admin._projection(peer.configs.running)
    predicted, _ = persistence._parsed(peer.change.predicted_text, "running")
    after = admin._projection(predicted)
    first, second = Counter(before), Counter(after)
    optional = (first - second) | (second - first)
    if peer.plan.recovery_command:
        optional.update(row for row in before if row[0] == () and row[2:] == ("router isis", ("enable",)))
    fixed = tuple(row for row in before if row not in optional)
    rows = admin._projection(current)
    return (tuple(row for row in rows if row not in optional) == fixed
            and not (Counter(row for row in rows if row in optional) - optional))


def _rollback(runtime, peers, executors, started):
    active = [(index, peer, executor, transaction)
              for index, (peer, executor) in enumerate(zip(peers, executors, strict=True))
              if (transaction := executor.load()) is not None and transaction.phase != "refused"]
    # Preflight both peers, then restore safeguards before sending any inverse.
    active.sort(key=lambda item: (item[3].phase == "confirmed", -item[0]))
    try:
        for index, peer, executor, transaction in active:
            executor.pair_rollback_ready(transaction, peer.change, started=index in started,
                                         safe_to_invert=lambda current: _safe_inverse(peer, current))
        for index, peer, executor, transaction in active:
            if transaction.phase == "confirmed":
                armed = executor.rearm_pair_rollback(transaction, peer.change, started=index in started,
                                                    safe_to_invert=lambda current: _safe_inverse(peer, current))
                if armed.phase != "armed":
                    return False
        for index, peer, executor, _ in active:
            result = executor.restore_pair_baseline(executor.load(), peer.change, started=index in started,
                                                    safe_to_invert=lambda current: _safe_inverse(peer, current))
            if result.phase != "verified":
                return False
        _poll(runtime, (peer for _, peer, _, _ in active),
              lambda: _strict_observations(peers, executors, baseline=True))
        for _, _, executor, _ in sorted(active, key=lambda item: item[0]):
            confirmed = executor.confirm(executor.load())
            if confirmed.phase != "confirmed":
                return False
    except (Rejected, SessionError, admin.l2.Refused):
        return False
    return True


def _recovery_required(runtime, record, code, *, notify=False):
    execute = current_host(Role.ADMIN).execute
    record.update(result="unknown", reason_codes=[code], warnings=[
        "Pair recovery is required on both peers. Check their pinned console if SSH is unavailable."])
    runtime.store.save(record)
    if notify and runtime.notifier is not None:
        execute.note_notification(runtime, record, "pending")
        execute.deliver_notification(runtime, record)
    return record


def _run(runtime, record, peers):
    host = current_host(Role.ADMIN)
    execute = host.execute
    executors = [_executor(runtime, peer, record, index) for index, peer in enumerate(peers)]
    started = set()
    try:
        for peer, executor in zip(peers, executors, strict=True):
            armed = executor.arm(peer.change, expected_plan_sha256=peer.change.plan_sha256)
            if armed.phase != "armed":
                raise admin.l2.Refused(armed.reason)
        for peer in peers:
            _observe(peer, baseline=True, expected=peer.change.baseline, check_adjacencies=True)
        for index, (peer, executor) in enumerate(zip(peers, executors, strict=True)):
            if index:
                # The first write may have torn down the old operational session on peer 2.
                state = _poll(runtime, peers, lambda: _stage_observation(peer, peer.change.baseline, baseline=True),
                              later_phases=1)
                execute.step(runtime, record, "fabric_engine_pair_second_baseline", state)
            for other in executors:
                other._owned(other.load())
            started.add(index)
            active = executor.apply(executor.load(), peer.change)
            if active.phase != "verified":
                raise admin.l2.Refused(active.reason)
            if index == 0:
                state = _poll(runtime, peers, lambda: _stage_observation(peer, active.predicted, baseline=False),
                              later_phases=2)
                execute.step(runtime, record, "fabric_engine_pair_first_readback", state)
        for peer in peers:
            if fabric_engine_enrollment.identity(peer.checker) != peer.proof.identity:
                raise admin.l2.Refused("fabric_engine_check_unverified")
        _poll(runtime, peers, lambda: _strict_observations(peers, executors, baseline=False))
        for peer, executor in zip(peers, executors, strict=True):
            active = executor.load()
            audited = persistence.read(peer.checker, peer.plan.readback_command)
            if persistence._parsed(audited, "running")[1] != active.predicted:
                raise admin.l2.Refused("readback_mismatch")
            execute.fabric_engine_audit_after(peer.device, peer.proof.identity, peer.audit_before, audited)
            execute.step(runtime, record, "fabric_engine_pair_strict_verified", peer.device.name)
        for executor in executors:
            executor.confirmable(executor.load())
        for executor in executors:
            result = executor.confirm(executor.load())
            if result.phase != "confirmed":
                raise admin.l2.Refused(result.reason)
    except (Rejected, SessionError, admin.l2.Refused, host.audit_gate.Incomplete) as error:
        code = ("fabric_engine_audit_incomplete" if isinstance(error, host.audit_gate.Incomplete)
                else getattr(error, "code", None) or next(iter(getattr(error, "reason_codes", ())),
                                                         "fabric_engine_pair_failed"))
        try:
            if _rollback(runtime, peers, executors, started):
                return execute.finish(runtime, record, "reverted", "Fabric Engine pair returned to its baseline", reason_code=code)
        except Exception:
            return _recovery_required(runtime, record, "fabric_engine_pair_failed", notify=True)
        return _recovery_required(runtime, record, code, notify=True)
    except Exception:
        return _recovery_required(runtime, record, "fabric_engine_pair_failed", notify=True)
    return execute.finish(runtime, record, "confirmed")


def operate(runtime, requests, *, apply=False, expected=None, original=None, issue=True):
    host = current_host(Role.ADMIN)
    execute = host.execute
    primary = requests[0]
    table, op, key = primary.table, primary.op, primary.key
    if op not in fabric.ADMIN_LIVE_OPERATIONS.get(table, ()):
        raise persistence.reject("fabric_engine_profile_unverified", "The paired operation is unavailable on this build")
    names = tuple(item.device for item in requests)
    subject = request_fingerprint(requests)
    if apply:
        execute.require_fabric_engine_approval(expected)
    with _locked(runtime, names) as (devices, stack):
        if apply:
            execute.check_submission_owner(runtime, primary.request_id)
        known = runtime.store.operation_for_request(primary.request_id)
        if known is not None:
            if not apply or known.get("kind") != execute.FABRIC_ENGINE_PAIR_KIND or known["request_sha256"] != subject:
                raise persistence.reject("request_id_reused", "The request already owns an Admin operation")
            execute.check_known_plan(known, expected)
            return known
        _require_phase_budget(devices)
        for device in devices:
            if apply:
                execute.fabric_engine_write_preflight(runtime, device)
        peers = []
        try:
            for index, (device, request) in enumerate(zip(devices, requests, strict=True)):
                prior = None
                if original is not None:
                    prior = {"plan": original["plan"],
                             "fabric_engine_inverse": original["pair_inverses"][index],
                             "fabric_engine_transaction": original["pair_transactions"][index]}
                writer, checker = stack.enter_context(execute.fabric_engine_session(runtime, device))
                peers.append(_prepare(runtime, device, request, writer, checker, prior))
            ids = _identities(peers)
        except host.audit_gate.Incomplete as exc:
            raise Rejected(exc.reasons, reason_codes=["fabric_engine_audit_incomplete"]) from None
        except admin.l2.Refused as exc:
            raise persistence.reject(exc.code, "The Fabric Engine pair prerequisites could not be verified") from None
        plan = dict(platform="fabric_engine", table=table, op=op, key=key, peers=[peer.public_plan for peer in peers],
                    firmware=peers[0].proof.identity.version, devices=list(names), snapshot_input=persistence.SNAPSHOT_INPUT)
        undo_of = None if original is None else original["change_id"]
        try:
            modes = gate_peers(peers, undo=original is not None, preview=not apply)
        except Refused as refused:
            return host.gate.refused_reply(refused, **{name: plan[name] for name in ("platform", "table", "op", "key",
                                                                                 "devices", "firmware")},
                                      commands={peer.device.name: list(peer.change.commands) for peer in peers})
        if modes is not None:
            plan["security_modes"] = modes
        plan["plan_sha256"] = approval_hash(runtime, peers, subject, ids, undo_of, modes)
        if not apply:
            if issue:
                execute.issue_preview(runtime, names[0], TICKET, subject, plan["plan_sha256"])
            profile = host.profiles.find_profile("fabric_engine", table, plan["firmware"])
            return {"result": "ready", "plan": plan, "plan_sha256": plan["plan_sha256"],
                    "rollback_evidence": profile.rollback_evidence}
        if expected != plan["plan_sha256"]:
            raise persistence.reject("plan_changed", "The fresh pair plan differs from the approved one")
        execute.redeem_preview(runtime, names[0], TICKET, subject, expected, "plan_changed")
        paired = dict(pair_devices=list(names), pair_targets=[device.host_key_fingerprint for device in devices],
                      pair_transactions=[None, None], pair_inverses=[admin.inverse_data(peer.change) for peer in peers],
                      pair_adjacencies=[peer.adjacent for peer in peers], pair_bindings=[peer.proof.binding for peer in peers],
                      pair_baselines=[peer.change.baseline for peer in peers])
        record, created = execute.fabric_engine_pair_start(runtime, devices, primary, subject, plan, paired,
                                                            undo_of=undo_of)
        return _run(runtime, record, peers) if created else record


def undo(runtime, original, reason, endpoint_impact, *, apply=False, expected=None, issue=True):
    plan = original["plan"]
    if original.get("result") != "confirmed" or original.get("undo_of"):
        raise persistence.reject("undo_not_applicable", "The Fabric Engine pair has no approved inverse")
    op = {"create": "delete", "delete": "create", "update": "update"}[plan["op"]]
    pending = requests(plan["table"], op, plan["key"], [dict(device=name, changes={})
                       for name in original["pair_devices"]], reason, "Undo approved Fabric Engine pair",
                       "undo-" + original["change_id"], endpoint_impact)
    return operate(runtime, pending, apply=apply, expected=expected, original=original, issue=issue)


@dataclass
class RecoveryPeer:
    device: object
    writer: object
    checker: object
    proof: object
    configs: persistence.Configs
    plan: object
    baseline: str
    adjacent: tuple
    timer_active: bool


def _recovery_peer(runtime, stack, device, record, index):
    host = current_host(Role.ADMIN)
    execute = host.execute
    writer, checker = stack.enter_context(execute.fabric_engine_session(runtime, device))
    proof = host.enrollment.fabric_engine_evidence(runtime, device, writer, checker)
    if proof.binding != record["pair_bindings"][index]:
        raise admin.l2.Refused("plan_changed")
    timer_active = execute.fabric_engine_status(writer) is not None
    if timer_active != (execute.fabric_engine_status(checker) is not None):
        raise admin.l2.Refused("fabric_engine_pair_timer")
    configs = persistence.snapshot(writer)
    baseline = record["pair_baselines"][index]
    transaction = record["pair_transactions"][index]
    boot = transaction["boot"] if transaction else record["plan"]["peers"][index]["boot"]
    if configs.startup_sha256 != baseline or configs.boot != tuple(boot):
        raise admin.l2.Refused("fabric_engine_recovery_mismatch")
    plan = admin.stored_plan(record["plan"]["table"], record["pair_inverses"][index])
    adjacent = tuple(map(tuple, record["pair_adjacencies"][index]))
    return RecoveryPeer(device, writer, checker, proof, configs, plan, baseline, adjacent, timer_active)


def _recovery_readback(peer, expected, *, undo):
    result, fingerprint = admin.pair_observe(
        peer.checker, peer.plan, undo=undo,
        protected=lambda config: admin._protection(peer.device, config, peer.writer, peer.checker))
    adjacent = fabric.isis_adjacencies(peer.checker.run(fabric.ISIS_ADJACENCY_QUERY))
    if result.status != "verified" or fingerprint != expected or adjacent != peer.adjacent:
        raise admin.l2.Refused("fabric_engine_recovery_mismatch")


def _complete_interrupted_cancel(peers, executors, transactions, undo):
    for peer, executor, transaction in zip(peers, executors, transactions, strict=True):
        if peer.configs.running_sha256 != transaction.predicted:
            raise admin.l2.Refused("fabric_engine_recovery_mismatch")
        boot_delta = executor.check_pair_boot(transaction)
        if abs(boot_delta) > guard._CLOCK_ERROR:
            raise admin.l2.Refused("fabric_engine_recovery_mismatch")
        if peer.timer_active:
            executor._owned(transaction)
        _recovery_readback(peer, transaction.predicted, undo=undo)
    pending = transactions[1]
    if pending.phase == "confirmed":
        return
    executors[0]._clean(peers[0].writer)
    if peers[1].timer_active:
        confirmed = executors[1].resume_pair_cancel(pending)
        if confirmed.phase != "confirmed":
            raise admin.l2.Refused(confirmed.reason or "fabric_engine_cancel_unknown")
    else:
        # A lost cancel reply can leave the approved state on both peers, with neither timer active.
        if pending.phase == "verified":
            raise admin.l2.Refused("fabric_engine_pair_timer")
        executors[1]._clean(peers[1].writer)
        executors[1]._clean(peers[1].checker)
        executors[1]._transition(pending, phase="confirmed", remaining=None, reason=None)


def _invert_after_peer_reset(runtime, record, peers, executors, transactions, undo):
    execute = current_host(Role.ADMIN).execute
    first, second = peers
    active, pending = transactions
    if (first.timer_active or first.configs.running_sha256 != active.predicted
            or first.configs.startup_sha256 != active.baseline or active.baseline != first.baseline
            or active.predicted == first.baseline
            or execute.fabric_engine_status(first.writer) is not None
            or execute.fabric_engine_status(first.checker) is not None):
        raise admin.l2.Refused("fabric_engine_recovery_mismatch")
    # Verify the reset peer's baseline from both sessions before touching its partner.
    # An operational pair may become healthy only after the first peer has also been restored.
    checked = persistence.snapshot(second.checker)
    writer_boot_delta = executors[1].check_pair_boot(pending)
    checker_boot_delta = guard.boot_time(second.checker, executors[1].clock) - pending.prior_boot
    # Configs.boot holds the configured primary and backup file paths, not a boot timestamp.
    if (checked.boot != second.configs.boot or checked.running_sha256 != second.baseline
            or checked.startup_sha256 != second.baseline
            or writer_boot_delta <= guard._CLOCK_ERROR
            or abs(checker_boot_delta - writer_boot_delta) > guard._CLOCK_ERROR
            or execute.fabric_engine_status(second.writer) is not None
            or execute.fabric_engine_status(second.checker) is not None):
        raise admin.l2.Refused("fabric_engine_recovery_mismatch")

    commands = first.plan.commands if undo else first.plan.inverse
    if fabric.ISIS_DISABLE in commands:
        protection = admin._protection(first.device, first.configs.running, first.writer, first.checker)
        fabric.require_isis_isolation(first.configs.running, protection, first.checker.run,
                                      (first.device.address, first.device.check_address or first.device.address))
    change = guard.ChangePlan(active.binding, active.boot, active.baseline, active.baseline,
                              record["plan"]["peers"][0]["timer_minutes"], commands,
                              domain_plan=first.plan, reverse=undo)
    armed = executors[0].arm_pair_recovery(active, change)
    if armed.phase != "armed":
        raise admin.l2.Refused(armed.reason)
    restored = executors[0].restore_pair_baseline(
        armed, change, started=True,
        safe_to_invert=lambda current: persistence.fingerprint(current) == active.predicted)
    if restored.phase != "verified":
        raise admin.l2.Refused(restored.reason)

    def observe_baseline():
        for peer in peers:
            _recovery_readback(peer, peer.baseline, undo=not undo)

    _poll(runtime, (first,), observe_baseline)
    canceled = executors[0].confirm(restored)
    if canceled.phase != "confirmed":
        raise admin.l2.Refused(canceled.reason or "fabric_engine_cancel_unknown")


def _recover_pair(runtime, record, peers):
    executors = [_executor(runtime, peer, record, index) for index, peer in enumerate(peers)]
    transactions = [executor.load() for executor in executors]
    first, second = peers
    active, pending = transactions
    undo = bool(record.get("undo_of"))
    if (active and pending and not first.timer_active
            and first.configs.running_sha256 == active.predicted and active.predicted != first.baseline):
        if (not second.timer_active
                and second.configs.running_sha256 == second.configs.startup_sha256 == second.baseline):
            boot_delta = executors[1].check_pair_boot(pending)
            if boot_delta > guard._CLOCK_ERROR:
                _invert_after_peer_reset(runtime, record, peers, executors, transactions, undo)
                return "reverted"
        can_resume_cancel = (pending.phase == "confirmed" and not second.timer_active
                or pending.phase in ("verified", "canceling")
                or pending.phase == "unknown" and pending.reason == "fabric_engine_cancel_unknown")
        if (active.phase == "confirmed" and can_resume_cancel and pending.predicted != second.baseline
                and second.configs.running_sha256 == pending.predicted):
            _complete_interrupted_cancel(peers, executors, transactions, undo)
            return "confirmed"
    for peer in peers:
        if peer.timer_active:
            raise admin.l2.Refused("fabric_engine_pair_timer")
        if peer.configs.running_sha256 != peer.baseline:
            raise admin.l2.Refused("fabric_engine_recovery_mismatch")
        _recovery_readback(peer, peer.baseline, undo=not undo)
    return "reverted"


def recover(runtime, change_id, names):
    """Reconcile the approved pair under both device locks after an interruption."""
    execute = current_host(Role.ADMIN).execute
    with _locked(runtime, names) as (devices, stack):
        record = runtime.store.operation(change_id)
        if record["status"] != "running":
            return record
        if [device.host_key_fingerprint for device in devices] != record["pair_targets"]:
            raise persistence.reject("plan_changed", "Fabric Engine pair targets changed")
        if not any(record["pair_transactions"]):
            return execute.finish(runtime, record, "rejected", "No pair safeguard was started",
                                   reason_code="fabric_engine_interrupted_before_write")
        try:
            peers = [_recovery_peer(runtime, stack, device, record, index) for index, device in enumerate(devices)]
            result = _recover_pair(runtime, record, peers)
        except (Rejected, SessionError, admin.l2.Refused) as exc:
            code = getattr(exc, "code", None) or next(iter(getattr(exc, "reason_codes", ())),
                                                     "fabric_engine_recovery_required")
            return _recovery_required(runtime, record, code)
        except Exception:
            return _recovery_required(runtime, record, "fabric_engine_pair_failed", notify=True)
        record.pop("reason_codes", None)
        record.pop("warnings", None)
        return execute.finish(runtime, record, result)
