"""Admin bindings for the adapted families: plans, steps and grammars behind the Core registry.

Each binding declared by ``netops_core.legacy`` for the Admin role gets exactly one handler. A handler
checks that the typed call names its own operation and target, then calls the released Admin entry point
once and returns its result unchanged. Errors of that entry point propagate as raised. A call meant for
another operation or OS is refused before Admin runs. There is no fallback and no second attempt.

The profile batch of 1.0.23 (table and key ``batch``, op ``update``) is bound as ``batch:update`` on each OS
whose Admin platform plans batches. Its steps run inside the released batch path, not through the profile bindings.

The NX-OS grammar is the object the released Admin modules already use. This module never imports it
from the Helper role.

The request types and ``_Target`` are also a host service of the native plugin path: before a plugin handler
runs, the Admin plugin host checks device, journal and pair ownership here (request check below).
"""

from __future__ import annotations

from collections.abc import Callable, Mapping
from contextlib import contextmanager, nullcontext
from dataclasses import dataclass, field, replace
from types import MappingProxyType

from netops_core import legacy as declared
from netops_core.api import (
    AdminDisclosure, Apply as Apply, CapabilityKind, MissingOperation, Plan as Plan, PluginResources,
    Preview as Preview, Undo as Undo,
)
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


def _nxos_grammar():
    from . import exec_nxos

    return exec_nxos.cisco


# Resolve only the requested grammar after registry startup.
GRAMMARS = MappingProxyType({
    "cisco_nxos": _nxos_grammar,
})


@dataclass(frozen=True, slots=True)
class _Batch:
    """The catalogue entry of the profile batch on one Admin platform that plans batches."""

    platform: str
    table: str = BATCH
    ops: tuple[str, ...] = ("update",)
    undo_ops: tuple[str, ...] = ()


def _members(contract) -> tuple[str, ...]:
    return tuple(name for name in vars(contract) if not name.startswith("_"))


def _grammar(os: str):
    contract = declared.GRAMMARS[os]
    grammar = GRAMMARS[os]()
    if not all(callable(getattr(grammar, name, None)) for name in _members(contract)):
        raise ValueError(f"grammar for {os} does not satisfy {contract.__name__}")
    return grammar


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


class _Binding(_Target):
    """Role-owned handler of an adapted operation."""

    __slots__ = ()

    def __call__(self, resources: PluginResources, call):
        from . import engine, execute

        if not isinstance(resources, PluginResources):
            self.refuse()
        runtime, target = resources.services, resources.target
        name = self.operation.name
        if name == "disclosure":
            if not isinstance(call, Disclosure):
                self.refuse()
            from . import public_output
            return public_output.response(call.document)
        if name == "secret_syntax":
            if not isinstance(call, Grammar):
                self.refuse()
            return _grammar(self.operation.os)
        if isinstance(call, Plan):
            if not isinstance(call.snapshot, bytes) or not self.matches(call.request):
                self.refuse()
            options = dict(call.options)
            if "platform" in options or (self.undo and options.get("undo") is not True):
                self.refuse()
            return engine.build_plan_with_operation(self.key, call.snapshot, call.request, **options)
        if self.undo:
            self.refuse()
        if isinstance(call, Undo):
            if not self.recorded(runtime, target, call.change_id):
                self.refuse()
            return _restore(execute, runtime, call)
        if isinstance(call, Preview):
            self.check_device(runtime, target, call.request)
            return execute.preview(runtime, target, call.request, allow_lab=call.allow_lab)
        if isinstance(call, Apply):
            self.check_device(runtime, target, call.request)
            return execute.apply(runtime, target, call.request, expected_plan_sha256=call.expected_plan_sha256,
                                 allow_lab=call.allow_lab)
        self.refuse()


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
        adapter = plugin_host.exports("exec_fortios")
        if operation.os != "fortios" or type(call) is not adapter.CycleCall:
            raise MissingOperation(operation)
        binding = _Target(operation, spec.admin, kind, adapter.TABLES[operation.name], "update")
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
    if kind is CapabilityKind.DISCLOSURE:
        if name == "secret_syntax":
            _grammar(os)
        elif name != "disclosure":
            raise ValueError(f"unknown Admin disclosure binding: {name}")
        return factory(operation, key, kind)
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
        if os != "fabric_engine" or table not in fabric_engine_fabric.PAIR_PROFILES:
            raise ValueError(f"pair binding outside the Fabric Engine pair profiles: {name}")
    return factory(operation, key, kind, table, op, undo, pair)


def catalogs():
    """The Admin catalogue of the adapted families, from the released profiles and batches."""
    from . import engine, profiles

    batches = tuple(_Batch(key) for key in engine._batch_platforms())
    return declared.admin((*profiles.load_profiles().values(), *batches))


def bindings(catalog) -> dict[tuple[Operation, str], Callable[[PluginResources, object], object]]:
    """One handler per declared Admin capability. An unknown kind or name stops startup."""
    if set(GRAMMARS) != set(declared.GRAMMARS):
        raise ValueError("Admin grammar bindings disagree with the Core declarations")
    result = {}
    for plugin in declared.declarations(Role.ADMIN, catalog):
        for system in plugin.systems:
            key = system.role_keys.admin
            for cap in system.capabilities:
                if cap.role is not Role.ADMIN:
                    continue
                binding = (Operation(Role.ADMIN, system.name, cap.operation), cap.variant.name)
                if binding in result:
                    raise ValueError(f"duplicate Admin binding: {binding}")
                result[binding] = _target(system.name, key, cap.kind, cap.operation, _Binding)
    return result


def _check_step(operation, target, arguments):
    """Check explicit targets of steps that receive a device or journal record as keyword arguments."""
    name = operation.name
    if name == "actions.read_fortios_poe":
        if arguments.get("device_name") != target:
            raise MissingOperation(operation)
        return
    binding = _Target(operation, MANIFEST[operation.os].admin, CapabilityKind.STEP_ADAPTER)
    runtime = arguments.get("runtime")
    certificate = name in ("certificate-import", "certificate-import.recover")
    if certificate:
        # The certificate handler owns platform rejection and interrupted imports after device replacement.
        if arguments.get("device") is not binding.inventory_device(runtime, target):
            binding.refuse()
        if name == "certificate-import":
            return
    else:
        binding.device(runtime, target)
    record = arguments.get("record")
    plan = record.get("plan") if isinstance(record, dict) else None
    if (not isinstance(plan, dict) or record.get("device") != target or plan.get("device", target) != target
            or (not certificate and plan.get("platform") != binding.key)):
        binding.refuse()
    if name == "certificate-import.recover":
        certificates = plugin_host.exports("fortiadc_certificate_import", "fortiadc")
        if (record.get("kind") != certificates.KIND or plan.get("table") != certificates.CERT_TABLE
                or plan.get("op") != "create"):
            binding.refuse()
        return
    if name == "clear.execute_fortios_clear":
        if (plan.get("table"), plan.get("op")) != (plugin_host.exports("fortios").SESSION_TABLE, "clear"):
            binding.refuse()
        return
    table = getattr(arguments.get("target"), "table", None)
    if name == "exec_fortiadc.run_device_action":
        tables = (plugin_host.exports("fortiadc_maintenance", "fortiadc").TABLES
                  | plugin_host.exports("fortiadc_ha_action", "fortiadc").TABLES)
        op = "execute"
    else:
        tables = plugin_host.exports("fortiadc_counter_actions", "fortiadc").TABLES
        op = "clear"
    if table not in tables or (plan.get("table"), plan.get("op")) != (table, op):
        binding.refuse()


_TARGETED_STEPS = frozenset((
    "certificate-import", "certificate-import.recover", "actions.read_fortios_poe",
    "clear.execute_fortios_clear", "exec_fortiadc.run_counter_action", "exec_fortiadc.run_device_action",
))


class AdminRegistry(Registry):
    """Enforce ownership even for callers pinning a native profile directly."""

    __slots__ = ()

    @contextmanager
    def pin(self, operation, resources, **selectors):
        with resources as bound, super().pin(operation, nullcontext(bound), **selectors) as dispatch:
            selected = self.select(operation, **selectors)
            if type(selected.handler) is _Binding:
                # The adapted binding uses resources.services as its runtime.
                if selected.handler.operation != operation:
                    raise MissingOperation(operation)
                yield dispatch
                return

            # A profile document is data. Changes are table:op bindings (including
            # pair and inverse operations) or standalone port actions.
            name = operation.name
            document = operation.os in ("fortios", "fortiadc") and name.startswith("profile:")
            change = not document and (selected.kind is CapabilityKind.PROFILE or ":" in name or name in ONESHOT_ACTIONS)
            if change or name in _TARGETED_STEPS or selected.requires_host:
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
                    # These older handlers would look up the same record a second time.
                    # Use the same host service with the already validated request.
                    if isinstance(call, Undo) and operation.os in ("linux", "ruckus_unleashed", "ruckus_zoneflex"):
                        return _restore(bound.services.host.execute, call.runtime, call)
                elif name in _TARGETED_STEPS:
                    if not isinstance(call, Mapping):
                        raise MissingOperation(operation)
                    _check_step(operation, target, call)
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
    """Build the Admin registry at role startup. A missing or extra binding fails the start."""
    catalog = catalogs()
    return AdminRegistry(Role.ADMIN, bindings(catalog), catalogs=catalog)
