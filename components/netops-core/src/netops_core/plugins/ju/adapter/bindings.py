"""Junos profile operations and their calls into the Admin host."""

from collections.abc import Iterable
from dataclasses import dataclass
import json

from netops_core import api
from netops_core.domain import Operation, Role
from netops_core.platforms import MANIFEST
from netops_core.profile_request import BATCH, ProfileBatch, Request

from ..bindings import validate
from ..plan.bindings import profile_files


@dataclass(frozen=True, slots=True)
class _Handler:
    operation: Operation
    key: str
    table: str | None = None
    op: str | None = None
    undo: bool = False

    def matches(self, request) -> bool:
        return (isinstance(request, Request) and isinstance(request, ProfileBatch) == (self.table == BATCH)
                and (request.table, request.op) == (self.table, self.op))

    def __call__(self, resources, call):
        validate(resources, self.operation)
        host = resources.services.host

        def service(group, member):
            function = getattr(getattr(host, group, None), member, None)
            if not callable(function):
                raise api.MissingOperation(self.operation)
            return function

        if self.table is None:
            if not isinstance(call, api.AdminDisclosure):
                raise api.MissingOperation(self.operation)
            return service("public_output", "response")(call.document)
        if isinstance(call, api.Plan):
            if not isinstance(call.snapshot, bytes) or not self.matches(call.request):
                raise api.MissingOperation(self.operation)
            options = dict(call.options)
            if "platform" in options or (self.undo and options.get("undo") is not True):
                raise api.MissingOperation(self.operation)
            return service("engine", "build_plan_with_operation")(self.key, call.snapshot, call.request, **options)
        if self.undo:
            raise api.MissingOperation(self.operation)
        if isinstance(call, api.Undo):
            if call.apply:
                return service("execute", "undo")(
                    call.runtime, call.change_id, call.reason, expected_plan_sha256=call.expected_plan_sha256,
                    allow_lab=call.allow_lab, endpoint_impact=call.endpoint_impact)
            return service("execute", "preview_undo")(
                call.runtime, call.change_id, call.reason, issue=call.issue,
                allow_lab=call.allow_lab, endpoint_impact=call.endpoint_impact)
        if isinstance(call, api.Preview) and self.matches(call.request):
            return service("execute", "preview")(call.runtime, resources.target, call.request, allow_lab=call.allow_lab)
        if isinstance(call, api.Apply) and self.matches(call.request):
            return service("execute", "apply")(
                call.runtime, resources.target, call.request, expected_plan_sha256=call.expected_plan_sha256,
                allow_lab=call.allow_lab)
        raise api.MissingOperation(self.operation)


def admin(os: str) -> Iterable[api.Capability]:
    key = MANIFEST[os].admin
    if os != "juniper_junos" or key is None:
        return

    def capability(name, table=None, op=None, undo=False):
        kind = api.CapabilityKind.DISCLOSURE if table is None else api.CapabilityKind.PROFILE
        handler = _Handler(Operation(Role.ADMIN, os, name), key, table, op, undo)
        return api.Capability(Role.ADMIN, kind, name, handler=handler, requires_host=True)

    yield capability("disclosure")
    for _, path in profile_files(os):
        data = json.loads(path.read_text(encoding="utf-8"))
        if data["platform"] != key:
            raise ValueError("unexpected Admin profile platform")
        table = data["table"]
        for op in data["ops"]:
            yield capability(f"{table}:{op}", table, op)
        for op in data.get("undo_ops", ()):
            yield capability(f"undo:{table}:{op}", table, op, True)
    yield capability(f"{BATCH}:update", BATCH, "update")
