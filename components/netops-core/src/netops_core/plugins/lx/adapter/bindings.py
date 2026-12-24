"""Admin declaration of the Linux plugin.

`admin(os)` gives the Admin `disclosure` entry, then one STEP_ADAPTER entry `table:op` per operation of a profile and
one `undo:table:op` per operation of its inverse. The profile files stay with the Admin, so PROFILES names their
operations here; an Admin test compares both. The Helper and Auditor entries come from read/bindings.py and
audit/bindings.py.

A handler calls the Admin entry point through the Admin host (`resources.services.host`) and takes the Admin runtime
from the request. It tells the Admin request types apart by class name. Before the call it checks that the request
names its own operation, that the target is a Linux device of the runtime and, for an undo, that the journal records
this operation on that target. A call that fails a check is refused before the Admin runs.
"""

from collections.abc import Mapping
from dataclasses import dataclass

from netops_core.api import Capability, CapabilityKind as Kind, MissingOperation, PluginResources
from netops_core.domain import Operation, Role
from netops_core.platforms import MANIFEST
from netops_core.profile_request import Request

# (table, operations, operations of the inverse) of each Admin profile, by file name.
PROFILES = (
    ("firewall-rule", ("create", "delete"), ("create", "delete")),
    ("ip-address", ("create", "delete"), ("create", "delete")),
    ("local-user", ("create", "update"), ("create", "update", "delete")),
    ("ntp-server", ("create", "delete"), ("create", "delete")),
    ("ssh-key", ("create", "delete"), ("create", "delete")),
    ("static-route", ("create", "delete"), ("create", "delete")),
    ("syslog-host", ("create", "delete"), ("create", "delete")),
    ("vlan", ("create", "delete"), ("create", "delete")),
)


@dataclass(frozen=True, slots=True)
class Handler:
    """The handler of one Admin capability; `key` is the Admin platform key, `table` is None for `disclosure`."""

    operation: Operation
    key: str
    table: str | None = None
    op: str | None = None
    undo: bool = False

    def refuse(self):
        raise MissingOperation(self.operation)

    def matches(self, request):
        return isinstance(request, Request) and (request.table, request.op) == (self.table, self.op)

    def on_device(self, runtime, name):
        devices = getattr(getattr(runtime, "config", None), "devices", None)
        device = devices.get(name) if isinstance(devices, Mapping) else None
        return device is not None and device.platform == self.key

    def recorded(self, runtime, target, change_id):
        """The journal records a change of this operation on the target."""
        if not self.on_device(runtime, target):
            return False
        record = runtime.store.operation(change_id)
        plan = record.get("plan") if isinstance(record, dict) else None
        return (isinstance(plan, dict) and (plan.get("table"), plan.get("op")) == (self.table, self.op)
                and record.get("device") == target)

    def __call__(self, resources, request):
        if not isinstance(resources, PluginResources):
            self.refuse()
        kind, target = type(request).__name__, resources.target
        if self.table is None:
            if kind != "Disclosure":
                self.refuse()
            return resources.services.host.public_output.response(request.document)
        if kind == "Plan":
            options = dict(request.options)
            if (not isinstance(request.snapshot, bytes) or not self.matches(request.request) or "platform" in options
                    or self.undo and options.get("undo") is not True):
                self.refuse()
            return resources.services.host.engine.build_plan_with_operation(self.key, request.snapshot,
                                                                            request.request, **options)
        if self.undo or kind not in ("Preview", "Apply", "Undo"):
            self.refuse()
        runtime = request.runtime
        if kind == "Undo":
            if not self.recorded(runtime, target, request.change_id):
                self.refuse()
            execute = resources.services.host.execute
            if request.apply:
                return execute.undo(runtime, request.change_id, request.reason,
                                    expected_plan_sha256=request.expected_plan_sha256, allow_lab=request.allow_lab,
                                    endpoint_impact=request.endpoint_impact)
            return execute.preview_undo(runtime, request.change_id, request.reason, issue=request.issue,
                                        allow_lab=request.allow_lab, endpoint_impact=request.endpoint_impact)
        if not self.matches(request.request) or not self.on_device(runtime, target):
            self.refuse()
        execute = resources.services.host.execute
        if kind == "Preview":
            return execute.preview(runtime, target, request.request, allow_lab=request.allow_lab)
        return execute.apply(runtime, target, request.request, expected_plan_sha256=request.expected_plan_sha256,
                             allow_lab=request.allow_lab)


def admin(os):
    """The Admin capabilities: `disclosure`, then the operations of each profile and of its inverse."""
    key = MANIFEST[os].admin

    def capability(kind, name, *target):
        return Capability(Role.ADMIN, kind, name, handler=Handler(Operation(Role.ADMIN, os, name), key, *target))

    yield capability(Kind.DISCLOSURE, "disclosure")
    for table, ops, undo_ops in PROFILES:
        for op in ops:
            yield capability(Kind.STEP_ADAPTER, f"{table}:{op}", table, op)
        for op in undo_ops:
            yield capability(Kind.STEP_ADAPTER, f"undo:{table}:{op}", table, op, True)
