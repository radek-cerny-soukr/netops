"""Host services of the Admin role that every plugin passes before a write.

``AdminRegistry.pin`` checks each typed call: its operation, the device and its platform in the inventory, the journal
record of a return, both members of a pair and every step of a batch. A call that belongs elsewhere is refused with
``MissingOperation`` before the plugin handler runs.

The handlers of the Extreme, Linux and Ruckus plugins tell ``Pair``, ``Disclosure`` and ``Grammar`` apart by class name.
"""

from __future__ import annotations

from collections.abc import Mapping
from contextlib import contextmanager, nullcontext
from dataclasses import dataclass, field, replace

from netops_core.api import AdminDisclosure, Apply, CapabilityKind, MissingOperation, Plan, Preview, Undo
from netops_core.domain import Operation, Role
from netops_core.host import operation_context
from netops_core.platforms import MANIFEST
from netops_core.profile_request import BATCH, ProfileBatch, Request
from netops_core.registry import Registry

from . import plugin_host
from .slots import ONESHOT_ACTIONS

UNDO = "undo:"
PAIR = "pair:"


@dataclass(frozen=True, slots=True)
class Pair:
    """Both peer requests of one Fabric Engine pair change, in the order the caller approved.

    The released pair tool calls ``operate`` without ``issue``, so the pair binding never passes it either.
    """

    requests: tuple[Request, Request]
    apply: bool = False
    expected_plan_sha256: str | None = None
    runtime: object = field(default=None, kw_only=True, repr=False, compare=False)


class Disclosure(AdminDisclosure):
    """Keep the request name used by the earlier native handlers."""

    __slots__ = ()


@dataclass(frozen=True, slots=True)
class Grammar:
    """Request the secret grammar bound for this OS."""


@dataclass(frozen=True, slots=True)
class _Target:
    """One declared operation. ``key`` is the Admin platform key of the canonical OS."""

    operation: Operation
    key: str
    kind: CapabilityKind
    table: str | None = None
    op: str | None = None
    undo: bool = False
    pair: bool = False

    def refuse(self):
        raise MissingOperation(self.operation)

    def matches(self, request) -> bool:
        return (isinstance(request, Request) and isinstance(request, ProfileBatch) == (self.table == BATCH)
                and (request.table, request.op) == (self.table, self.op))

    def inventory_device(self, runtime, name):
        devices = getattr(getattr(runtime, "config", None), "devices", None)
        device = devices.get(name) if isinstance(devices, Mapping) else None
        if device is None or getattr(device, "name", name) != name:
            self.refuse()
        return device

    def device(self, runtime, name):
        device = self.inventory_device(runtime, name)
        if getattr(device, "platform", None) != self.key:
            self.refuse()
        return device

    def check_device(self, runtime, target, request):
        if not self.matches(request) or request.device not in (None, target):
            self.refuse()
        if isinstance(request, ProfileBatch):
            if not isinstance(request.changes, tuple) or any(
                    type(step) is not Request or step.device not in (None, target) for step in request.changes):
                self.refuse()
        self.device(runtime, target)

    def check_peers(self, runtime, target, call):
        if (not isinstance(call, Pair) or not isinstance(call.requests, tuple) or len(call.requests) != 2
                or not all(self.matches(item) for item in call.requests) or call.requests[0].device != target
                or call.requests[1].device == target):
            self.refuse()
        for item in call.requests:
            self.device(runtime, item.device)

    def recorded(self, runtime, target, change_id) -> bool:
        lookup = getattr(getattr(runtime, "store", None), "operation", None)
        if not callable(lookup):
            return False
        record = lookup(change_id)
        plan = record.get("plan") if isinstance(record, dict) else None
        if (not isinstance(plan, dict) or record.get("change_id", change_id) != change_id
                or (plan.get("table"), plan.get("op")) != (self.table, self.op)
                or plan.get("platform", self.key) != self.key or plan.get("device", target) != target
                or record.get("device") != target):
            return False
        names = record.get("pair_devices")
        if self.pair:
            if (not isinstance(names, list) or len(names) != 2 or names[0] != target or names[1] == target
                    or plan.get("devices", names) != names):
                return False
            self.device(runtime, names[1])
        elif names is not None:
            return False
        self.device(runtime, target)
        return True


def _restore(execute, runtime, call):
    if call.apply:
        return execute.undo(runtime, call.change_id, call.reason,
                            expected_plan_sha256=call.expected_plan_sha256, allow_lab=call.allow_lab,
                            endpoint_impact=call.endpoint_impact)
    return execute.preview_undo(runtime, call.change_id, call.reason, issue=call.issue,
                                allow_lab=call.allow_lab, endpoint_impact=call.endpoint_impact)


def checked_request(operation, kind, target, runtime, call):
    """Validate device and journal ownership in the role before handing the runtime to the plugin."""
    if kind not in (CapabilityKind.PROFILE, CapabilityKind.STEP_ADAPTER):
        raise MissingOperation(operation)
    spec = MANIFEST.get(operation.os)
    if spec is None or spec.admin is None:
        raise MissingOperation(operation)
    if operation.name in ONESHOT_ACTIONS:
        bindings = plugin_host.family_layer("fortios", "adapter.bindings")
        cycle = bindings.cycle_binding(operation.os, operation.name)
        if cycle is None:
            raise MissingOperation(operation)
        types, table, op = cycle
        if not any(type(call) is accepted for accepted in types):
            raise MissingOperation(operation)
        binding = _Target(operation, spec.admin, kind, table, op)
        if runtime is not None:
            call = replace(call, runtime=runtime)
        binding.check_device(call.runtime, target, call.request)
        return call
    try:
        binding = _target(operation.os, spec.admin, kind, operation.name)
    except ValueError:
        raise MissingOperation(operation) from None
    if type(call) is Plan and not binding.pair and binding.matches(call.request):
        return call
    if binding.undo or type(call) not in (Preview, Apply, Pair, Undo):
        binding.refuse()
    if runtime is None:
        runtime = call.runtime
    if isinstance(call, Undo):
        if runtime is None or not binding.recorded(runtime, target, call.change_id):
            binding.refuse()
    elif binding.pair:
        binding.check_peers(runtime, target, call)
    else:
        if isinstance(call, Pair):
            binding.refuse()
        binding.check_device(runtime, target, call.request)
    return call if runtime is call.runtime else replace(call, runtime=runtime)


def _target(os: str, key: str, kind: CapabilityKind, name: str, factory=_Target) -> _Target:
    operation = Operation(Role.ADMIN, os, name)
    if kind not in (CapabilityKind.PROFILE, CapabilityKind.STEP_ADAPTER):
        raise ValueError(f"unexpected Admin capability: {kind}")
    rest = name
    undo = rest.startswith(UNDO)
    rest = rest.removeprefix(UNDO)
    pair = rest.startswith(PAIR)
    rest = rest.removeprefix(PAIR)
    table, _, op = rest.rpartition(":")
    if not table or not op:
        raise ValueError(f"malformed Admin operation: {name}")
    if pair:
        fabric_engine_fabric = plugin_host.xt_layer("plan.fabric_engine_fabric")
        if not fabric_engine_fabric.supports_pair(os, table):
            raise ValueError(f"pair binding outside the Fabric Engine pair profiles: {name}")
    return factory(operation, key, kind, table, op, undo, pair)


def _check_step(operation, target, arguments, step):
    """Validate a declared target without passing unchecked arguments to the adapter."""
    binding = _Target(operation, MANIFEST[operation.os].admin, CapabilityKind.STEP_ADAPTER)
    if operation.os != step.os:
        binding.refuse()
    if step.named_target is not None:
        if arguments.get(step.named_target) != target:
            binding.refuse()
        return
    runtime = arguments.get("runtime")
    if step.inventory_object:
        # The handler owns platform rejection and interrupted imports after device replacement.
        if arguments.get("device") is not binding.inventory_device(runtime, target):
            binding.refuse()
        if step.op is None:
            return
    else:
        binding.device(runtime, target)
    record = arguments.get("record")
    plan = record.get("plan") if isinstance(record, dict) else None
    if (not isinstance(plan, dict) or record.get("device") != target or plan.get("device", target) != target
            or (not step.inventory_object and plan.get("platform") != binding.key)):
        binding.refuse()
    if step.record_kind is not None and record.get("kind") != step.record_kind:
        binding.refuse()
    table = plan.get("table")
    if not isinstance(table, str) or table not in step.tables or plan.get("op") != step.op:
        binding.refuse()
    if not step.inventory_object:
        actual = arguments.get("target")
        if step.native_target is not None and isinstance(actual, step.native_target):
            return
        if getattr(actual, "table", None) != table:
            binding.refuse()


def _direct_undo(os):
    """These handlers would otherwise look up the checked journal entry again."""
    return (plugin_host.family_layer("linux", "adapter.undo_linux").direct_undo(os)
            or plugin_host.family_layer("ruckus", "adapter.undo_ruckus").direct_undo(os))


class AdminRegistry(Registry):
    """Enforce ownership even for callers pinning a native profile directly."""

    __slots__ = ()

    @contextmanager
    def pin(self, operation, resources, **selectors):
        with resources as bound, super().pin(operation, nullcontext(bound), **selectors) as dispatch:
            selected = self.select(operation, **selectors)
            # A profile document is data. Changes are table:op bindings (including
            # pair and inverse operations) or standalone port actions.
            name = operation.name
            bindings = plugin_host.family_layer("fortios", "adapter.bindings")
            document = bindings.profile_document(operation.os, name)
            step_target = bindings.TARGETED_STEPS.get(name)
            change = not document and (selected.kind is CapabilityKind.PROFILE or ":" in name or name in ONESHOT_ACTIONS)
            if change or step_target is not None or selected.requires_host:
                # A direct caller can construct OperationContext without operation_context().
                if not isinstance(bound.services, plugin_host.api.OperationContext):
                    raise MissingOperation(operation)
                try:
                    operation_context(operation, bound.services.host)
                except TypeError:
                    raise MissingOperation(operation) from None

            def invoke(call):
                if bound is None:
                    raise RuntimeError("operation scope has ended")
                target = bound.target
                if change:
                    call = checked_request(operation, selected.kind, target, None, call)
                    if type(call) in (Preview, Apply) and isinstance(call.request, ProfileBatch):
                        for step in call.request.changes:
                            child = Operation(Role.ADMIN, operation.os, f"{step.table}:{step.op}")
                            if step.table == BATCH or child not in self.operations:
                                raise MissingOperation(operation)
                    if isinstance(call, Undo) and _direct_undo(operation.os):
                        return _restore(bound.services.host.execute, call.runtime, call)
                elif step_target is not None:
                    if not isinstance(call, Mapping):
                        raise MissingOperation(operation)
                    _check_step(operation, target, call, step_target)
                elif (isinstance(call, (Preview, Apply, Pair, Undo, Plan, Request))
                      or isinstance(getattr(call, "request", None), Request)
                      or (document and call is not None)):
                    # An unrelated capability cannot accept a change under an opaque name.
                    raise MissingOperation(operation)
                return dispatch(call)

            try:
                yield invoke
            finally:
                bound = None


def registry() -> Registry:
    """Share the process registry with the plugin host and profile validation."""
    return plugin_host.native_registry()
