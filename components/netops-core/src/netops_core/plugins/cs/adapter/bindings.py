"""Bind Cisco profile operations to the Admin host and verify the NX-OS command grammar."""

from collections.abc import Iterable
from dataclasses import dataclass
import json

from netops_core import api
from netops_core.domain import Operation, Role
from netops_core.platforms import MANIFEST
from netops_core.profile_request import BATCH, ProfileBatch, Request

from ..plan.bindings import profile_files

GRAMMAR = "secret_syntax"


def secret_syntax(os: str):
    """The command grammar that the NX-OS execution adapter uses. The other systems declare none."""
    if os != "cisco_nxos":
        raise KeyError(os)
    from . import exec_nxos

    if not callable(getattr(exec_nxos.cisco, "Masker", None)):
        raise ValueError(f"grammar for {os} does not satisfy CommandGrammar")
    return exec_nxos.cisco


@dataclass(frozen=True, slots=True)
class _Handler:
    operation: Operation
    key: str
    table: str | None = None
    op: str | None = None
    undo_only: bool = False

    def matches(self, request) -> bool:
        return (isinstance(request, Request) and isinstance(request, ProfileBatch) == (self.table == BATCH)
                and (request.table, request.op) == (self.table, self.op))

    def __call__(self, resources, call):
        if (not isinstance(resources, api.PluginResources)
                or not isinstance(resources.services, api.OperationContext)
                or resources.services.operation != self.operation):
            raise api.MissingOperation(self.operation)
        host = resources.services.host
        if self.operation.name == GRAMMAR:
            # Admin supplies its request class with the operation host.
            if not isinstance(call, getattr(host, "Grammar", ())):
                raise api.MissingOperation(self.operation)
            return secret_syntax(self.operation.os)
        if self.table is None:
            if not isinstance(call, api.AdminDisclosure):
                raise api.MissingOperation(self.operation)
            return host.public_output.response(call.document)
        if isinstance(call, api.Plan):
            if not isinstance(call.snapshot, bytes) or not self.matches(call.request):
                raise api.MissingOperation(self.operation)
            options = dict(call.options)
            if "platform" in options or (self.undo_only and options.get("undo") is not True):
                raise api.MissingOperation(self.operation)
            return host.engine.build_plan_with_operation(self.key, call.snapshot, call.request, **options)
        if self.undo_only:
            raise api.MissingOperation(self.operation)
        # The host validates the device and journal before passing the opaque runtime.
        if isinstance(call, api.Undo):
            if call.apply:
                return host.execute.undo(call.runtime, call.change_id, call.reason,
                                         expected_plan_sha256=call.expected_plan_sha256, allow_lab=call.allow_lab,
                                         endpoint_impact=call.endpoint_impact)
            return host.execute.preview_undo(call.runtime, call.change_id, call.reason, issue=call.issue,
                                             allow_lab=call.allow_lab, endpoint_impact=call.endpoint_impact)
        if isinstance(call, api.Preview) and self.matches(call.request):
            return host.execute.preview(call.runtime, resources.target, call.request, allow_lab=call.allow_lab)
        if isinstance(call, api.Apply) and self.matches(call.request):
            return host.execute.apply(call.runtime, resources.target, call.request,
                                      expected_plan_sha256=call.expected_plan_sha256, allow_lab=call.allow_lab)
        raise api.MissingOperation(self.operation)


def admin(os: str) -> Iterable[api.Capability]:
    spec = MANIFEST[os]
    if spec.vendor != "cisco":
        raise KeyError(os)

    def capability(name, table=None, op=None, *, undo_only=False):
        kind = api.CapabilityKind.DISCLOSURE if table is None else api.CapabilityKind.PROFILE
        handler = _Handler(Operation(Role.ADMIN, os, name), spec.admin, table, op, undo_only)
        return api.Capability(Role.ADMIN, kind, name, handler=handler, requires_host=True)

    yield capability("disclosure")
    if os == "cisco_nxos":
        secret_syntax(os)
        yield capability(GRAMMAR)
    for _, path in profile_files(os):
        profile = json.loads(path.read_bytes())
        if profile["platform"] != spec.admin:
            raise ValueError("unexpected Cisco profile platform")
        table = profile["table"]
        for op in profile["ops"]:
            yield capability(f"{table}:{op}", table, op)
        for op in profile.get("undo_ops", ()):
            yield capability(f"undo:{table}:{op}", table, op, undo_only=True)
    yield capability(f"{BATCH}:update", BATCH, "update")
