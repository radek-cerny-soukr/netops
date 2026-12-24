"""Admin declarations of the Ruckus plugin.

`admin(os)` gives the Admin `disclosure` entry of one OS, then one entry `table:op` per operation of a profile and one
`undo:table:op` per operation of its inverse: PROFILE entries on Unleashed, STEP_ADAPTER entries on ZoneFlex. The
profile files stay with the Admin, so PROFILES names their operations here; an Admin test compares both. The Helper and
Auditor entries come from read/bindings.py and audit/bindings.py.

A handler calls the Admin entry point through the Admin host (`resources.services.host`) and takes the Admin runtime
from the request. It tells the Admin request types apart by class name. Before the call it checks that the request
names its own operation, that the target is a device of the same Ruckus OS in the runtime and, for an undo, that the
journal records this operation on that target. A call that fails a check is refused before the Admin runs.
"""

from collections.abc import Mapping
from dataclasses import dataclass

from netops_core.api import Capability, CapabilityKind as Kind, MissingOperation, PluginResources
from netops_core.domain import Operation, Role
from netops_core.platforms import MANIFEST
from netops_core.profile_request import Request

# OS -> the kind of its operations and (table, operations, operations of the inverse) of each Admin profile, in the
# order of the file names.
PROFILES = {
    "ruckus_unleashed": (Kind.PROFILE, (
        ("aaa-server", ("update",), ()),
        ("dhcp-relay", ("create", "update", "delete"), ()),
        ("local-user", ("create", "update"), ("delete",)),
        ("snmp-trap", ("create",), ("delete",)),
        ("snmpv2-agent", ("update",), ()),
        ("wlan-roaming", ("update",), ()),
        ("wlan-tuning", ("update",), ()),
        ("wlan", ("create", "update", "delete"), ()),
    )),
    "ruckus_zoneflex": (Kind.STEP_ADAPTER, (
        ("device-name", ("update",), ()),
        ("management-access", ("update",), ()),
        ("ntp", ("update",), ()),
        ("radio", ("update",), ()),
        ("snmp", ("update",), ()),
        ("syslog", ("update",), ()),
        ("wlan-vlan", ("update",), ()),
        ("wlan", ("update",), ()),
    )),
}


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

    def plan(self, host, request):
        options = dict(request.options)
        offline = isinstance(request.snapshot, bytes) and self.matches(request.request) and "platform" not in options
        if not offline or self.undo and options.get("undo") is not True:
            self.refuse()
        return host.engine.build_plan_with_operation(self.key, request.snapshot, request.request, **options)

    def change(self, host, target, request):
        """A preview or an apply; the inverse operation has none of its own."""
        if self.undo or not self.matches(request.request) or not self.on_device(request.runtime, target):
            self.refuse()
        if type(request).__name__ == "Preview":
            return host.execute.preview(request.runtime, target, request.request, allow_lab=request.allow_lab)
        return host.execute.apply(request.runtime, target, request.request, allow_lab=request.allow_lab,
                                  expected_plan_sha256=request.expected_plan_sha256)

    def restore(self, host, target, request):
        """The return of a journaled change through the operation it recorded."""
        if self.undo or not self.recorded(request.runtime, target, request.change_id):
            self.refuse()
        options = dict(allow_lab=request.allow_lab, endpoint_impact=request.endpoint_impact)
        if request.apply:
            return host.execute.undo(request.runtime, request.change_id, request.reason,
                                     expected_plan_sha256=request.expected_plan_sha256, **options)
        return host.execute.preview_undo(request.runtime, request.change_id, request.reason, issue=request.issue,
                                         **options)

    def __call__(self, resources, request):
        if not isinstance(resources, PluginResources):
            self.refuse()
        host, kind = getattr(resources.services, "host", None), type(request).__name__
        if self.table is None:
            if kind != "Disclosure":
                self.refuse()
            return host.public_output.response(request.document)
        if kind == "Plan":
            return self.plan(host, request)
        if kind in ("Preview", "Apply"):
            return self.change(host, resources.target, request)
        if kind == "Undo":
            return self.restore(host, resources.target, request)
        self.refuse()


def admin(os):
    """The Admin capabilities of one OS: `disclosure`, then the operations of each profile and of its inverse."""
    key = MANIFEST[os].admin
    kind, profiles = PROFILES[os]

    def capability(name, *target, kind=kind):
        return Capability(Role.ADMIN, kind, name, handler=Handler(Operation(Role.ADMIN, os, name), key, *target))

    yield capability("disclosure", kind=Kind.DISCLOSURE)
    for table, ops, undo_ops in profiles:
        for op in ops:
            yield capability(f"{table}:{op}", table, op)
        for op in undo_ops:
            yield capability(f"undo:{table}:{op}", table, op, True)
