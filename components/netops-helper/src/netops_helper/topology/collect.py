"""Execute H-REG plans and admit complete, redacted topology evidence."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field, replace
import time

from netops_core.firmware_warnings import firmware_context
from netops_core.read import overview as core

from .. import engine, plugin_host, progress, sources
from ..auth import PolicyScopeError, TargetAuth
from ..history import kinds, store
from ..overview import adapter, model
from ..overview.runner import _alias_lane, _refusal, _skipped, _transport_result
from .plan import redundancy_specs, snapshot_kind, unavailable

COMPLETE = {"ok", "empty"}
FORTINET = "fortinet"
TOPOLOGY_OPTIONAL = {
    "lldp": {"neighbor", "neighbor_port", "management_ip", "capabilities"},
    "interface": {"vlan_id", "trunk"},
    "port_vlan": {"oper_status"},
}
INCOMPLETE_VLAN = {"vlan_name_not_resolved", "allowed_vlans_all_context_missing", "port_vlan_voice_unverified"}


@dataclass(frozen=True)
class Evidence:
    kind: str
    observed_at: str
    rows: list[dict]
    sources: list[dict]
    scope: tuple = ()
    snapshot_id: str | None = None

    def reference(self):
        result = {"kind": self.kind, "observed_at": self.observed_at, "sources": self.sources}
        if self.snapshot_id is not None:
            result["snapshot_id"] = self.snapshot_id
        return result


@dataclass
class Node:
    target: str
    platform: str | None
    serial: str | None = None
    host: str | None = None
    evidence: dict[str, Evidence] = field(default_factory=dict)
    missing: list[dict] = field(default_factory=list)
    reads: list[dict] = field(default_factory=list)

    @property
    def id(self):
        return f"{self.target}/{self.serial}" if self.serial else self.target

    def miss(self, kind, reason, **details):
        self.missing.append({"kind": kind, "reason": reason, **details})


def _fortinet():
    return plugin_host.family_layer(FORTINET, "read.topology_fortinet")


def _extreme():
    return plugin_host.family_layer("exos", "read.topology_exos")


def expected_disk_scope(auth, item, spec):
    """Bind stored output to the current enrollment and the semantics of that exact query (the plugin's rule)."""
    return plugin_host.plugin_call("history.expected_disk_scope", FORTINET, dict(auth=auth, item=item, spec=spec))


def _scope(auth, source_scope):
    """All applicable FortiOS selectors carry consistent, proven output scope; the plugin's refusal is a
    `PolicyScopeError` of the role."""
    if auth.ssh_platform not in _fortinet().PLATFORMS:
        return ()
    return plugin_host.plugin_call("history.output_scope", FORTINET, dict(auth=auth, source_scope=source_scope))


def _result_reason(result):
    """The vocabulary of the FortiOS refusals applies to a result of any family, as in 1.0.23."""
    return plugin_host.plugin_call("history.result_reason", FORTINET, dict(result=result, reasons=model.REASONS))


def _redundancy_reason(result):
    """The overview's reason of a refused answer, so that its adapters recognize the same answers here."""
    if result.get("ok"):
        return None
    reason, _ = _refusal(result)
    return reason if reason in model.REASONS else _result_reason(result)


def _complete_table(kind, result):
    coverage = result["coverage"]
    if kind == "port_vlan" and INCOMPLETE_VLAN.intersection(result.get("warnings", ())):
        return False
    if coverage["complete"]:
        return True
    missing = set(coverage.get("missing_fields", ()))
    summary_platforms = _extreme().VLAN_SUMMARY_PLATFORMS
    optional = ({"ports"} if kind == "vlan" and result["profile"] in summary_platforms
                else TOPOLOGY_OPTIONAL.get(kind, set()))
    return (bool(missing) and missing <= optional
            and not result["unparsed"] and not coverage.get("warnings"))


def _not_configured(result):
    """The reader confirmed the whole reply as the statement that the function is not configured."""
    return (result.get("ok") is True and result["status"] == "not_applicable"
            and (result.get("coverage") or {}).get("complete") is True)


def _mark_read(node, spec, kind, result, started, sessions, reason):
    node.reads.append({"id": spec["id"], "kind": kind, "status": "incomplete" if reason else result["status"],
                       "commands_reserved": spec["cost"], "sessions": sessions,
                       "duration_ms": max(0, int((time.monotonic() - started) * 1000)),
                       **({"reason": "not_applicable"} if not reason and result.get("reason") == "not_applicable" else {})})
    if reason:
        node.miss(kind, reason, read_id=spec["id"])


def _live_read(node, auth, spec, kind, cancelled, deadline, budget, redundancy):
    started = time.monotonic()
    initial_sessions = budget.sessions
    result = {}
    try:
        result = engine.read_planned_step(auth, spec, cancelled, deadline)
        when = model.utc_now()
        proof = result["source_scope"]
        if kind.startswith("red_"):
            # The overview adapter recognizes exact unsupported replies for some hardware.
            # The raw text remains in memory while assembling these facts.
            redundancy[spec["id"].split(":", 1)[1]] = (result, when)
            reason = _redundancy_reason(result)
        elif _not_configured(result):
            # A complete table without rows, shown like a redundancy read that does not apply.
            result = {**result, "status": "empty", "reason": "not_applicable"}
            rows, reason = [], None
        elif not result.get("ok") or result["status"] not in COMPLETE:
            reason = _result_reason(result)
        elif kind == "edp":
            rows, reason = plugin_host.xt_layer("read.edp").parse(result["text"])
        elif _complete_table(kind, result):
            rows, reason = result["records"], None
        else:
            reason = _result_reason(result)

        if not kind.startswith("red_") and reason is None:
            scope = _scope(auth, proof)
            if _fortinet().outside_scope(scope, rows):
                raise PolicyScopeError("record VDOM does not match its source scope")
            if len(rows) > store.MAX_ROWS:
                reason = "truncated"
            else:
                node.evidence[kind] = Evidence(kind, when, engine._overview_redact(rows, auth), proof, scope)
    except engine.PlannedCostExceeded:
        reason = "source_limit"
    except PolicyScopeError:
        reason = "policy_scope"
    except plugin_host.capability("fortios_vdom.VdomRefused", "fortinet", services=()):
        reason = "policy_scope"
    except engine._ProductIdentityError:
        reason = "identity_unverified"
    except TimeoutError:
        reason = "timeout"
    except Exception as error:
        reason, _ = _transport_result(engine._transport_cause(error))
    _mark_read(node, spec, kind, result, started, budget.sessions - initial_sessions, reason)


def _revise_read(node, name, status, reason=None):
    """Replace the preliminary state of a redundancy read by the one its adapter established."""
    read_id = f"redundancy:{name}"
    for read in node.reads:
        if read["id"] == read_id:
            read["status"] = status
            if reason is not None:
                read["reason"] = reason
    preliminary = {"kind": f"red_{name}", "reason": "unparsed", "read_id": read_id}
    node.missing = [item for item in node.missing if item != preliminary]
    if status == "incomplete":
        node.missing.append(preliminary)


def _redundancy_gaps(node, declared, usable, gaps, incomplete):
    """Admit what the adapter could not establish about redundancy; gaps of other overview fields stay out."""
    lowered = set()
    for name in declared:
        # A read that serves more fields is incomplete here only when redundancy is among the unparsed ones.
        unparsed = {gap["field"] for gap in gaps if gap.get("read_id") == name and gap["reason"] == "unparsed"}
        if name in incomplete and (not unparsed or "redundancy" in unparsed):
            _revise_read(node, name, "incomplete")
            lowered.add(name)
    for gap in gaps:
        name = gap.get("read_id")
        if gap["field"] != "redundancy" or gap["reason"] == "not_applicable":
            continue
        if name is None:
            node.miss("redundancy", gap["reason"])
        elif name in usable and not (name in lowered and gap["reason"] == "unparsed"):
            # A read without a usable answer already carries its own reason.
            node.miss("redundancy", gap["reason"], read_id=f"redundancy:{name}")


def _live_redundancy(node, auth, inputs):
    scope = sources.scope_for(auth)
    specs = redundancy_specs(scope)
    adapter_module = adapter(scope.platform)
    when = max(value[1] for value in inputs.values())
    # The adapters interpret a complete overview plan. A read that topology does not make, or that gave no
    # answer here, enters as not run: unmeasured, never an absent key and never a statement about redundancy.
    planned = model.with_identity(scope, adapter_module.plan(scope))
    reads = {spec.id: _skipped(spec, "source_limit") for spec in planned}
    for name, (result, observed) in inputs.items():
        state = result.get("status")
        reason = _redundancy_reason(result)
        reads[name] = model.ReadResult(specs[name], state if state in COMPLETE else "failed",
                                      observed_at=observed, reason=reason, text=result.get("text"), rc=result.get("rc"))
    fields, gaps, _, incomplete, answers = core.validated(adapter_module.assemble(scope, reads), reads)
    core.answered(reads, answers, incomplete)
    # A refused reply is evidence only when the adapter recognized it as a valid answer without data, or as the
    # statement that the device has no such redundancy.
    recognized = {name for name, (result, _) in inputs.items() if not result.get("ok")
                  and (reads[name].reason == "not_applicable"
                       or reads[name].status == "empty" and reads[name].reason is None)}
    usable = recognized | {name for name, (result, _) in inputs.items() if result.get("ok")}
    for name in recognized:
        _revise_read(node, name, "empty", reads[name].reason)
    declared = [spec.id for spec in planned if "redundancy" in spec.fields]
    _redundancy_gaps(node, [name for name in declared if name in usable], usable, gaps, incomplete)
    # A failed detail read keeps its own gap, even when the prerequisite already proved redundancy absent.
    causes = {gap["reason"] for gap in gaps if gap["field"] == "redundancy"}
    causes.update("unparsed" if name in incomplete else reads[name].reason for name in declared
                  if not core.prerequisites_not_applicable(reads[name], reads))
    absent = not fields.get("redundancy") and causes - {None} == {"not_applicable"}
    for row in fields.get("redundancy") or []:
        names = row.get("read_ids", ())
        if not names or not usable.issuperset(names):
            continue
        proof = [item for name in names for item in inputs[name][0]["source_scope"]]
        # A device-wide FortiOS value from a multi-VDOM session is not usable here.
        try:
            scope_key = _scope(auth, proof)
        except PolicyScopeError:
            node.miss("redundancy", "policy_scope")
            continue
        evidence = Evidence("redundancy", when, engine._overview_redact([row], auth), proof, scope_key)
        node.evidence[f"redundancy:{len(node.evidence)}"] = evidence
    if (not absent and not any(key.startswith("redundancy:") for key in node.evidence)
            and {"kind": "redundancy", "reason": "source_limit"} not in node.missing):
        node.miss("redundancy", "source_limit")


def _latest_attempt(entries):
    """Keep the start of a failed read as an ordering bound if the clock went backwards."""
    from ..history.capture import completion_id

    by_id = {entry.snapshot_id: entry for entry in entries}
    for entry in reversed(entries):
        if entry.complete:
            return entry
        completion = by_id.get(completion_id(entry.snapshot_id))
        if completion is None:
            return entry
        if not completion.complete:
            # Read and authorize the actual failure even if its timestamp precedes an older success.
            return completion
        # A successful completion stands on its own timestamp, as in history.
    return None


def _snapshot_read(node, auth, spec, kind, budget, now, max_age):
    try:
        latest = _latest_attempt(store.entries(auth, auth.ssh_platform, kind, node.serial))
        if latest is None:
            return node.miss(kind, "kind_not_captured")
        age = now - store.parse_utc(latest.captured_at)
        if age < 0:
            return node.miss(kind, "store_unreadable")
        if age > max_age:
            return node.miss(kind, "stale_snapshot")

        record = store.read(auth, auth.ssh_platform, latest, budget, {spec["id"]: spec},
                            lambda item: expected_disk_scope(auth, item, spec))
        node.reads.append({"id": spec["id"], "kind": kind, "status": record["status"],
                           "sessions": 0, "snapshot_id": latest.snapshot_id})
        if record["truncated"] or record["status"] not in COMPLETE:
            return node.miss(kind, "truncated" if record["truncated"] else "incomplete")
        proof = record["source_scope"]
        scope = _scope(auth, proof)
        rows = record["rows"]
        if (record["status"] == "empty") != (not rows):
            return node.miss(kind, "store_unreadable")
        if not kind.startswith("red_") and _fortinet().outside_scope(scope, rows):
            raise PolicyScopeError("stored row VDOM does not match its source scope")
        lost = store.unrecorded(auth, auth.ssh_platform, kind, node.serial)
        if lost is None:
            return node.miss(kind, "store_unreadable")
        if (latest.captured_at < (lost.discarded_through or "")
                or any(moment > latest.captured_at for moment in lost.times)):
            return node.miss(kind, "attempt_unrecorded")
        node.evidence[kind] = Evidence(kind, latest.captured_at, rows, proof, scope, latest.snapshot_id)
    except store.StoreError as error:
        node.miss(kind, error.reason)
    except PolicyScopeError:
        node.miss(kind, "policy_scope")


def _target(row, auth, source, cancelled, deadline, budget, now, max_age):
    parent = Node(row["target"], row["platform"], host=auth.host if auth else None)
    if row["reason"] or auth is None:
        parent.miss("target", row["reason"] or "auth_failed")
        return [parent]

    scope = sources.scope_for(auth)
    serials = scope.read_inventory.get("managed_switches", ()) if scope.platform in _fortinet().PLATFORMS else ()
    nodes = {None: parent, **{serial: Node(parent.target, parent.platform, serial) for serial in sorted(serials)}}
    steps = row["steps"]
    for kind, serial in unavailable(scope, [step["spec"] for step in steps]):
        nodes[serial].miss(kind, "source_limit")
    pending = []
    for step in steps:
        spec = step["spec"]
        kind, serial = snapshot_kind(spec)
        node = nodes[serial]
        if step["reason"]:
            retry = step.get("retry_after_seconds")
            fields = {"read_id": spec["id"]}
            if retry is not None:
                fields["retry_after_seconds"] = retry
            node.miss(kind, step["reason"], **fields)
        else:
            pending.append((node, spec, kind))

    if source == "snapshot":
        for node, spec, kind in pending:
            if cancelled.is_set() or time.monotonic() >= deadline:
                node.miss(kind, "timeout")
            elif kind not in kinds.KINDS:
                node.miss(kind, "unmeasured")
            else:
                _snapshot_read(node, auth, spec, kind, budget, now, max_age)
    elif pending:
        redundancy = {}
        with _alias_lane(parent.target, deadline, cancelled) as acquired:
            target_end = min(deadline, time.monotonic() + model.TARGET_SECONDS)
            try:
                if not acquired:
                    raise TimeoutError()
                with engine.planned_reads(auth, cancelled, target_end) as target_budget:
                    for node, spec, kind in pending:
                        _live_read(node, auth, spec, kind, cancelled, target_end, target_budget, redundancy)
            except TimeoutError:
                for node, spec, kind in pending:
                    node.miss(kind, "timeout", read_id=spec["id"])
        if redundancy:
            try:
                _live_redundancy(parent, auth, redundancy)
            except Exception:
                # The neighbors and ports of this target are already read and admitted; only redundancy is lost.
                parent.miss("redundancy", "internal_error")

    return list(nodes.values())


def collect(plan, source, max_age, cancelled, deadline):
    """Process at most four live targets concurrently. Disk scope uses one shared expanded-byte budget."""
    secrets = list(plan["secrets"])
    rows = plan["rows"]
    auths = []
    for row in rows:
        context = row["context"]
        try:
            auth = TargetAuth.decode(row["target"], context) if context is not None else None
        except ValueError:
            auth = None
        if auth:
            secrets.extend((context, *auth.secrets))
        auths.append(auth)
    secrets = tuple(dict.fromkeys(secrets))
    collected = {}
    now = time.time()
    budget = store.ReadBudget() if source == "snapshot" else None

    def execute(row, auth):
        auth = replace(auth, output_secrets=secrets) if auth else None
        try:
            return _target(row, auth, source, cancelled, deadline, budget, now, max_age)
        except Exception:
            node = Node(row["target"], row["platform"])
            node.miss("target", "internal_error")
            return [node]

    def finish(target, nodes):
        collected[target] = nodes
        if source == "live" and not cancelled.is_set():
            progress.report(len(collected), len(rows), "Topology target processed")

    if source == "live" and rows:
        with ThreadPoolExecutor(max_workers=model.MAX_PARALLEL, thread_name_prefix="topology") as executor:
            futures = {
                executor.submit(firmware_context().run, execute, row, auth): row["target"]
                for row, auth in zip(rows, auths, strict=True)
            }
            for future in as_completed(futures):
                finish(futures[future], future.result())
    else:
        for row, auth in zip(rows, auths, strict=True):
            finish(row["target"], execute(row, auth))
    return [node for row in rows for node in collected[row["target"]]], secrets
