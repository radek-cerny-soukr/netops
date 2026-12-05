"""Execute H-REG plans and admit complete, redacted topology evidence."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field, replace
import time

from netops_core.firmware_warnings import firmware_context

from .. import edp, engine, fortios_vdom, progress, sources
from ..auth import PolicyScopeError, TargetAuth
from ..history import kinds, store
from ..overview import adapter, model
from ..overview.runner import _alias_lane, _transport_result
from .plan import redundancy_specs, snapshot_kind, unavailable

COMPLETE = {"ok", "empty"}
FORTI_REASONS = {
    "vdom_unverified", "vdom_scope_required", "vdom_membership_unverified", "vdom_context_unverified",
    "vdom_not_found", fortios_vdom.VDOM_ADMIN_GLOBAL,
}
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


def expected_disk_scope(auth, item, spec):
    """Bind stored output to the current enrollment and the semantics of that exact query."""
    names = auth.read_inventory.get("diagnostic_vdoms", ())
    if not names:
        return {"vdom_mode": "disable", "vdom": "root", "data_scope": "device"}
    if len(names) != 1:
        return None
    query = item["query"]
    if query == fortios_vdom.MEMBERSHIP_QUERY:
        if spec["arguments"].get("table") in {"vlan", "port_vlan"}:
            return {"vdom_mode": "multiple", "vdom": names[0], "data_scope": "vdom"}
        return {"vdom_mode": "multiple", "vdom": names[0], "data_scope": "all_vdoms",
                "projection": "interface_membership"}
    scope = fortios_vdom.DATA_SCOPES.get(query, "vdom")
    if query in fortios_vdom.MEMBERSHIP_READS:
        # The normalized reader projects these tables using the separately admitted membership proof.
        scope = "vdom"
    if scope == "vdom":
        return {"vdom_mode": "multiple", "vdom": names[0], "data_scope": scope}
    return None


def _scope(auth, source_scope):
    """All applicable FortiOS selectors carry consistent, proven output scope."""
    if auth.ssh_platform != "fortinet":
        return ()
    applicable = [item for item in source_scope if sources.needs_fortios_scope(item)]
    if not applicable:
        return ()
    found = set()
    for item in applicable:
        proof = item.get("data_scope", {})
        mode, vdom, output = (proof.get(key) for key in ("vdom_mode", "vdom", "data_scope"))
        if (mode, vdom, output) == ("disable", "root", "device"):
            found.add((mode, vdom))
            continue
        projected = (item["query"] == fortios_vdom.MEMBERSHIP_QUERY and output == "all_vdoms"
                     and proof.get("projection") == "interface_membership")
        if (mode != "multiple" or vdom not in auth.read_inventory.get("diagnostic_vdoms", ())
                or output != "vdom" and not projected):
            raise PolicyScopeError("unverified topology output scope")
        if output == "vdom" and fortios_vdom.DATA_SCOPES.get(item["query"]) == "device":
            raise PolicyScopeError("device-wide output is not a VDOM projection")
        if item["query"] in fortios_vdom.MEMBERSHIP_READS and not any(
            candidate["query"] == fortios_vdom.MEMBERSHIP_QUERY
            and candidate.get("data_scope") == {"vdom_mode": mode, "vdom": vdom, "data_scope": "all_vdoms",
                                               "projection": "interface_membership"}
            for candidate in applicable
        ):
            raise PolicyScopeError("interface ownership is not proven")
        found.add((mode, vdom))
    if len(found) != 1:
        raise PolicyScopeError("inconsistent topology output scope")
    return next(iter(found))


def _result_reason(result):
    for key in ("error_code", "reason", "status"):
        reason = result.get(key)
        if reason in FORTI_REASONS:
            return "policy_scope"
        if reason in model.REASONS:
            return reason
        if reason == "unsupported":
            return "source_limit"
    if result.get("coverage", {}).get("missing_fields"):
        return "source_limit"
    return "unparsed"


def _complete_table(kind, result):
    coverage = result["coverage"]
    if kind == "port_vlan" and INCOMPLETE_VLAN.intersection(result.get("warnings", ())):
        return False
    if coverage["complete"]:
        return True
    missing = set(coverage.get("missing_fields", ()))
    # EXOS VLAN summaries enumerate names and tags, and a separate port_vlan read supplies membership.
    optional = {"ports"} if kind == "vlan" and result["profile"] == "extreme_exos" else TOPOLOGY_OPTIONAL.get(kind, set())
    return (bool(missing) and missing <= optional
            and not result["unparsed"] and not coverage.get("warnings"))


def _mark_read(node, spec, kind, result, started, sessions, reason):
    node.reads.append({"id": spec["id"], "kind": kind, "status": "incomplete" if reason else result["status"],
                       "commands_reserved": spec["cost"], "sessions": sessions,
                       "duration_ms": max(0, int((time.monotonic() - started) * 1000))})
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
            reason = None if result.get("ok") else _result_reason(result)
        elif not result.get("ok") or result["status"] not in COMPLETE:
            reason = _result_reason(result)
        elif kind == "edp":
            rows, reason = edp.parse(result["text"])
        elif _complete_table(kind, result):
            rows, reason = result["records"], None
        else:
            reason = _result_reason(result)

        if not kind.startswith("red_") and reason is None:
            scope = _scope(auth, proof)
            if scope and scope[0] == "multiple" and any(row.get("vdom") != scope[1] for row in rows):
                raise PolicyScopeError("record VDOM does not match its source scope")
            if len(rows) > store.MAX_ROWS:
                reason = "truncated"
            else:
                node.evidence[kind] = Evidence(kind, when, engine._overview_redact(rows, auth), proof, scope)
    except engine.PlannedCostExceeded:
        reason = "source_limit"
    except PolicyScopeError:
        reason = "policy_scope"
    except fortios_vdom.VdomRefused:
        reason = "policy_scope"
    except engine._ProductIdentityError:
        reason = "identity_unverified"
    except TimeoutError:
        reason = "timeout"
    except Exception as error:
        reason, _ = _transport_result(engine._transport_cause(error))
    _mark_read(node, spec, kind, result, started, budget.sessions - initial_sessions, reason)


def _live_redundancy(node, auth, inputs):
    scope = sources.scope_for(auth)
    specs = redundancy_specs(scope)
    adapter_module = adapter(scope.platform)
    when = max(value[1] for value in inputs.values())
    reads = {}
    for name, (result, observed) in inputs.items():
        state = result.get("status")
        reason = None if result.get("ok") else _result_reason(result)
        reads[name] = model.ReadResult(specs[name], state if state in COMPLETE else "failed",
                                      observed_at=observed, reason=reason, text=result.get("text"), rc=result.get("rc"))
    facts = adapter_module.assemble(scope, reads)
    for row in facts.fields.get("redundancy") or []:
        names = row.get("read_ids", ())
        if not names or any(name not in inputs or not inputs[name][0].get("ok") for name in names):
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
    if not any(key.startswith("redundancy:") for key in node.evidence):
        node.miss("redundancy", "source_limit")


def _snapshot_read(node, auth, spec, kind, budget, now, max_age):
    try:
        entries = store.entries(auth, auth.ssh_platform, kind, node.serial)
        if not entries:
            return node.miss(kind, "kind_not_captured")
        latest = entries[-1]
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
        if scope and scope[0] == "multiple" and not kind.startswith("red_") and any(
                row.get("vdom") != scope[1] for row in rows):
            raise PolicyScopeError("stored row VDOM does not match its source scope")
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
    serials = scope.read_inventory.get("managed_switches", ()) if scope.platform == "fortinet" else ()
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
            _live_redundancy(parent, auth, redundancy)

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
