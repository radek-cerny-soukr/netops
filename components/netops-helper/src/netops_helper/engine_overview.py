"""The network overview, the planned reads and the configuration backup of the Helper engine.

The names of the engine are read through `_engine` at each use. Only engine.py imports this module."""

from __future__ import annotations

from contextlib import ExitStack, contextmanager
import secrets
from types import SimpleNamespace
from typing import Any

from netops_core import api
from netops_core.read import sources as core_sources
from netops_core.transport_read import PlannedCostExceeded
from netops_core import transport_read

from . import engine as _engine
from . import deferred, plugin_host
from .auth import TargetAuth
from . import normalization

_audit_device_call = _engine._audit_device_call

# The families that have steps of their own here, as in engine_tables.py. The order of the steps stays here.
_planned_steps = deferred.once(lambda: plugin_host.family_layer("fortinet", "read.planned").OverviewSteps)
_role_steps = deferred.once(lambda: dict.fromkeys(_planned_steps().PLATFORMS, _planned_steps()))
_PLUGIN_STEPS = {"exos": "read.table_read_extreme", "fabric_engine": "read.table_read_extreme",
                 "ruckus_unleashed": "read.table_read_ruckus"}
# Lambdas, because every function defined in a part is a name that engine.py hands out.
_family = lambda platform: (  # noqa: E731
    plugin_host.family_layer(platform, _PLUGIN_STEPS[platform]) if platform in _PLUGIN_STEPS else _role_steps().get(platform))
# What the family of the platform does at this point of the read, or None.
_family_step = lambda platform, name: (  # noqa: E731
    getattr(family, name) if (family := _family(platform)) is not None and platform in family.STEPS.get(name, ()) else None)


def _check_planned_source(profile, query, parameters, transport="ssh", *, used=True):
    """Refuse a read outside the active plan and add it to the sources used; used=False only checks it."""
    active = _engine._PLANNED_SOURCES.get()
    if active is None:
        return
    from .sources import session_scope, source
    allowed, recorded = active
    item = session_scope(source(profile, query, parameters, transport=transport))
    if item not in allowed:
        raise _engine.PolicyScopeError("read is outside its authorized plan")
    if used and not any(session_scope(previous) == item for previous in recorded):
        recorded.append(item)


def _record_planned_scope(profile, query, parameters, result, *, transport="ssh"):
    active = _engine._PLANNED_SOURCES.get()
    if active is not None and (step := _family_step(profile, "record_planned_scope")) is not None:
        step(_engine._triage_plan, active, profile, query, parameters, result, transport)


def _active_read_budget():
    return _engine._OVERVIEW_BUDGET.get()


def _overview_read_timeout(seconds):
    budget = _engine._OVERVIEW_BUDGET.get()
    return min(seconds, budget.remaining()) if budget is not None else seconds


def _overview_redact(value, auth=None, *, secrets=()):
    from netops.redaction import redact
    from .proxy_sanitize import sanitize_object

    if auth is not None:
        secrets = auth.redaction_secrets
    # The proxy's pattern rules handle labelled secrets. The product redactor
    # covers enrolled values under three bytes before an adapter sees them.
    return redact(sanitize_object(value, secrets), secrets)[0]


def _overview_identity(auth, read):
    platform = auth.ssh_platform
    if (step := _family_step(platform, "overview_identity")) is not None:
        return step(_engine, auth, read)
    with _engine._scope_capture() as holder:
        _engine._check_identity(auth, platform, read)
    return holder.get("device_identity")


def _overview_transport(auth, budget):
    return transport_read.overview_transport(
        operation=lambda: _engine._fortinet_operation(auth), budget=budget,
        bind_budget=lambda value: _engine._bind_read_context(_engine._OVERVIEW_BUDGET, value),
        bind_endpoint=lambda value: _engine._bind_read_context(_engine._OVERVIEW_ENDPOINT, value))


def _overview_ssh(auth, spec, scope):
    from .read_policy import is_read_sequence, render_read_sequence

    host = SimpleNamespace(
        ssh_read_state=_engine._ssh_read_state, read_queries=_engine.READ_QUERIES, is_read_sequence=is_read_sequence,
        render_read_sequence=render_read_sequence, read_from_device=_engine.read_from_device,
        output_status=normalization.output_status, capture_max=_engine._SSH_CAPTURE_MAX_BYTES, cli_refused=_engine._cli_refused,
        diagnose_refused=_engine._fortiadc_diagnose_refused, redact_output=_engine._redact_output, triage_read=_engine._triage_read,
        bind_scope=lambda value: _engine._bind_read_context(_engine._TRIAGE_SCOPE, value))
    if (step := _family_step(auth.ssh_platform, "overview_ssh")) is not None:
        return step(_engine._triage_plan, auth, spec, scope, host)
    return transport_read.overview_ssh(auth, spec, scope, host=host)


def _overview_audit_skipped(target, reason):
    # Even an alias without usable auth has one operation in the audit ledger.
    operation_id = f"op_{secrets.token_hex(16)}"
    _engine.record("network_overview", operation_id=operation_id, device=target, status="started")
    _engine.record("network_overview", operation_id=operation_id, device=target, status="failed", detail=reason)


@_audit_device_call
def network_overview(auth: TargetAuth, execute) -> dict[str, Any]:
    result = execute()
    return {**result, "ok": result["status"] == "complete"}


@contextmanager
def planned_reads(auth: TargetAuth, cancelled, deadline):
    """Share a target's pinned Fortinet session and deadline across its audited plan steps."""
    from .overview.runner import Budget
    budget = Budget(deadline, cancelled)
    budget.cancel_io = True
    budget.remaining()
    with _overview_transport(auth, budget):
        yield budget


def _read_planned_ssh(auth, arguments):
    from .overview.model import ReadSpec
    from .sources import identity_query

    profile, query = arguments["platform"], arguments["query"]
    if (step := _family_step(profile, "planned_read")) is not None:
        return step(_engine, auth, arguments)
    spec = ReadSpec(query, query, (), parameters=arguments.get("parameters") or {})
    scope = {}
    identity = identity_query(profile)
    if identity and identity != query:
        if (step := _family_step(profile, "planned_identity")) is not None:
            step(_engine, auth, profile, identity)
        else:
            _, _, status = _engine._check_identity(auth, profile, _engine.read_from_device)
            if (step := _family_step(profile, "planned_scope")) is not None:
                found, refusal = step(_engine._planned_ft, auth, query, status)
                if refusal is not None:
                    return refusal
                scope["scope"] = found
    result = _engine._overview_ssh(auth, spec, scope)
    if (step := _family_step(profile, "planned_result")) is not None:
        result = step(_engine._planned_ft, result, scope.get("scope"))
    _engine._record_planned_scope(profile, query, arguments.get("parameters"), result)
    if (step := _family_step(profile, "planned_membership")) is not None:
        step(_engine._planned_ft, profile, result,
             membership_query=lambda: plugin_host.capability("fortios_vdom.MEMBERSHIP_QUERY", "fortinet", services=()),
             check_source=_engine._check_planned_source, record_scope=_engine._record_planned_scope)
    return result


@_audit_device_call
def _execute_planned_read(auth, spec, budget):
    from . import sources

    @contextmanager
    def bind(allowed, used, counter):
        token = _engine._PLANNED_SOURCES.set((allowed, used))
        counting = _engine._PLANNED_COMMANDS.set(counter)
        budget.step = (counter, budget.sessions)
        try:
            yield
        finally:
            _engine._PLANNED_COMMANDS.reset(counting)
            _engine._PLANNED_SOURCES.reset(token)

    def add_session():
        budget.sessions += 1

    def dispatch(tool, arguments, step_id):
        if tool == "switch_read":
            return _engine._switch_table_data(auth, **arguments)
        if tool == "ssh_read":
            result = _read_planned_ssh(auth, arguments)
            if step_id in ("user_devices", "wifi_clients"):
                from .clients.capture import cli_rows
                return cli_rows(step_id, result)
            return result
        if tool == sources.REST_CLIENTS:
            result = _engine._planned_ft(
                "rest_clients", auth=auth, rest_queries=sources.REST_QUERIES, clients_result=_engine._wifi_clients_result,
                remaining=budget.remaining, charge_command=_engine._charge_command, add_session=add_session,
                check_source=_engine._check_planned_source, record_scope=_engine._record_planned_scope)
            if step_id == "wifi_clients":
                from .clients.capture import rest_rows
                return rest_rows(result)
            return result
        raise _engine.PolicyScopeError("unsupported planned tool")

    # Only the SSH and REST projections need a step ID. Direct switch plans can omit it.
    if "id" not in spec and spec.get("tool") not in ("ssh_read", sources.REST_CLIENTS):
        spec = dict(spec, id=None)
    try:
        return core_sources.run_planned(spec, budget, new_counter=transport_read.PlannedCommands, bind=bind,
                                        dispatch=dispatch, exceeded=PlannedCostExceeded)
    except api.PolicyScopeError as exc:
        error = _engine.PolicyScopeError(str(exc))
        for spent in ("planned_commands", "planned_sessions"):
            if hasattr(exc, spent):
                setattr(error, spent, getattr(exc, spent))
        raise error from None


def read_planned_step(auth: TargetAuth, spec, cancelled, deadline):
    """Run an authorized plan step through the audited, cancellable read path."""
    with ExitStack() as stack:
        budget = _engine._OVERVIEW_BUDGET.get()
        if budget is None:
            budget = stack.enter_context(planned_reads(auth, cancelled, deadline))
        if (step := _family_step(auth.ssh_platform, "bind_planned_login")) is not None:
            step(_engine, auth, stack)
        before = getattr(budget, "step", None)
        try:
            return _execute_planned_read(auth, spec, budget)
        except Exception as error:
            # The mandatory audit can fail after the read; its error replaces the result or the failure of the step.
            ran = getattr(budget, "step", None)
            if ran is not None and ran is not before:
                error.planned_commands, error.planned_sessions = ran[0].sent, budget.sessions - ran[1]
            raise


@_audit_device_call
def config_backup(auth, arguments, operation, cancelled, deadline):
    """Bind a configuration capture callback to the mandatory audit and transport budget."""
    from . import configuration
    platform = arguments["platform"]
    for right in ("read", "compare"):
        configuration.require(auth, platform, right)
    with planned_reads(auth, cancelled, deadline) as budget:
        result = operation(auth, arguments)
        budget.remaining()
        return result
