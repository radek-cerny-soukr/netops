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
from dataclasses import dataclass, field, replace
from types import MappingProxyType

from netops_core import legacy as declared
from netops_core.api import CapabilityKind, MissingOperation, PluginResources
from netops_core.domain import Operation, Role
from netops_core.registry import Registry

from . import engine, execute, plugin_host
from . import zoneflex_admin
from netops_core.profile_request import BATCH, ProfileBatch, Request

UNDO = "undo:"
PAIR = "pair:"


@dataclass(frozen=True, slots=True)
class Plan:
    """The offline planner (``admin plan``): snapshot bytes, one request and its keyword options."""

    snapshot: bytes
    request: Request
    options: Mapping[str, object] = field(default_factory=dict)


@dataclass(frozen=True, slots=True)
class Preview:
    request: Request
    allow_lab: bool = False
    runtime: object = field(default=None, kw_only=True, repr=False, compare=False)


@dataclass(frozen=True, slots=True)
class Apply:
    request: Request
    expected_plan_sha256: str | None = None
    allow_lab: bool = False
    runtime: object = field(default=None, kw_only=True, repr=False, compare=False)


@dataclass(frozen=True, slots=True)
class Pair:
    """Both peer requests of one Fabric Engine pair change, in the order the caller approved.

    The released pair tool calls ``operate`` without ``issue``, so the pair binding never passes it either.
    """

    requests: tuple[Request, Request]
    apply: bool = False
    expected_plan_sha256: str | None = None
    runtime: object = field(default=None, kw_only=True, repr=False, compare=False)


@dataclass(frozen=True, slots=True)
class Undo:
    """The return of a journaled change through the binding of the operation it recorded."""

    change_id: str
    reason: str
    apply: bool = False
    expected_plan_sha256: str | None = None
    endpoint_impact: str | None = None
    issue: bool = False
    allow_lab: bool = False
    runtime: object = field(default=None, kw_only=True, repr=False, compare=False)


@dataclass(frozen=True, slots=True)
class Disclosure:
    document: object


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

    def device(self, runtime, name):
        devices = getattr(getattr(runtime, "config", None), "devices", None)
        device = devices.get(name) if isinstance(devices, Mapping) else None
        if device is None or device.platform != self.key:
            self.refuse()
        return device

    def check_peers(self, runtime, target, call):
        if (not isinstance(call, Pair) or not isinstance(call.requests, tuple) or len(call.requests) != 2
                or not all(self.matches(item) for item in call.requests) or call.requests[0].device != target):
            self.refuse()
        for item in call.requests:
            self.device(runtime, item.device)

    def recorded(self, runtime, target, change_id) -> bool:
        record = runtime.store.operation(change_id)
        plan = record.get("plan") if isinstance(record, dict) else None
        if not isinstance(plan, dict) or (plan.get("table"), plan.get("op")) != (self.table, self.op):
            return False
        names = record.get("pair_devices") if self.pair else [record.get("device")]
        return isinstance(names, list) and bool(names) and names[0] == target and all(
            self.device(runtime, name) for name in names)


class _Binding(_Target):
    """Role-owned handler of an adapted operation."""

    __slots__ = ()

    def __call__(self, resources: PluginResources, call):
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
            if call.apply:
                return execute.undo(runtime, call.change_id, call.reason,
                                    expected_plan_sha256=call.expected_plan_sha256, allow_lab=call.allow_lab,
                                    endpoint_impact=call.endpoint_impact)
            return execute.preview_undo(runtime, call.change_id, call.reason, issue=call.issue,
                                        allow_lab=call.allow_lab, endpoint_impact=call.endpoint_impact)
        if isinstance(call, Preview) and self.matches(call.request):
            self.device(runtime, target)
            return execute.preview(runtime, target, call.request, allow_lab=call.allow_lab)
        if isinstance(call, Apply) and self.matches(call.request):
            self.device(runtime, target)
            return execute.apply(runtime, target, call.request, expected_plan_sha256=call.expected_plan_sha256,
                                 allow_lab=call.allow_lab)
        self.refuse()


def extreme_request(operation, kind, target, runtime, call):
    """Validate device and journal ownership in the role before handing the runtime to the plugin."""
    if type(call) in (Plan, Grammar, Disclosure):
        return call
    if type(call) not in (Preview, Apply, Pair, Undo):
        raise MissingOperation(operation)
    if kind not in (CapabilityKind.PROFILE, CapabilityKind.STEP_ADAPTER):
        raise MissingOperation(operation)
    binding = _target(operation.os, operation.os, kind, operation.name)
    if runtime is None:
        runtime = call.runtime
    if isinstance(call, Undo):
        if runtime is None or not binding.recorded(runtime, target, call.change_id):
            binding.refuse()
    elif binding.pair:
        binding.check_peers(runtime, target, call)
    else:
        if isinstance(call, Pair) or not binding.matches(call.request):
            binding.refuse()
        binding.device(runtime, target)
    return replace(call, runtime=runtime)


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
    """The Admin catalogue of the adapted families, from the released profiles, batches and special paths."""
    from . import profiles

    batches = tuple(_Batch(key) for key in engine.BATCH_PLATFORMS)
    return declared.admin((*profiles.load_profiles().values(), *batches),
                          zoneflex_tables=zoneflex_admin.FAMILIES)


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


def registry() -> Registry:
    """Build the Admin registry at role startup. A missing or extra binding fails the start."""
    catalog = catalogs()
    return Registry(Role.ADMIN, bindings(catalog), catalogs=catalog)
