"""Bind EOS profile operations to the Admin host without loading execution modules."""

from collections.abc import Iterable
from dataclasses import dataclass
import json

from netops_core import api
from netops_core.domain import Operation, Role
from netops_core.platforms import MANIFEST
from netops_core.profile_request import BATCH, ProfileBatch, Request

from .. import OS
from ..plan.bindings import profile_files


def bind_services(*, vlan, route, snmp, execution) -> None:
    """Load the planners and execution adapter only when the host supplies their callbacks."""
    from ..plan import eos, eos_l3, eos_snmp_user
    from . import exec_eos

    eos.bind_vlan(**vlan)
    eos_l3.bind_route(**route)
    eos_snmp_user.bind_snmp(**snmp)
    exec_eos.bind_execution(**execution)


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
    if os != OS:
        raise KeyError(os)
    key = MANIFEST[os].admin

    def capability(name, table=None, op=None, *, undo_only=False):
        kind = api.CapabilityKind.DISCLOSURE if table is None else api.CapabilityKind.PROFILE
        handler = _Handler(Operation(Role.ADMIN, os, name), key, table, op, undo_only)
        return api.Capability(Role.ADMIN, kind, name, handler=handler, requires_host=True)

    yield capability("disclosure")
    for _, path in profile_files(os):
        profile = json.loads(path.read_bytes())
        if profile["platform"] != key:
            raise ValueError("unexpected EOS profile platform")
        table = profile["table"]
        for op in profile["ops"]:
            yield capability(f"{table}:{op}", table, op)
        for op in profile.get("undo_ops", ()):
            yield capability(f"undo:{table}:{op}", table, op, undo_only=True)
    yield capability(f"{BATCH}:update", BATCH, "update")
