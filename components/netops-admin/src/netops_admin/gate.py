"""Admin gate (security mode ``admin_gate``): changes on firmware that NetOps has not verified.

``admin_gate=enforce`` (the default from 1.0.19) refuses a new change, a one-shot action (port bounce, PoE cycle,
failover, reboot) and a scoped clear with ``firmware_not_verified`` unless ``firmware_support`` of the operation is
``tested`` or the operator accepted exactly this build (``netops mode accept-firmware``, gate_basis
``operator-accepted``). ``warn`` keeps the 1.0.18 behaviour: the firmware_support stays informative and nothing is
refused. The way back is never gated: undo (also of a change made earlier in ``warn``), recover, unblock, save,
backup, enrollment, doctor and the restore of a backup of the same device and the same build (a restore of another
or an unproven build is gated).

The mode is decided by Core (``netops_core.security_modes``); the Admin process cannot read the private file of the
gateway. The gateway passes the validated document and the client header with every Admin call (``security_modes``
of the worker message) and the operator command passes them in the environment; Admin resolves the mode of each
device and the acceptance of its build with the Core functions ``resolve`` and ``accepted``. Without that input the
default (strictest) mode applies. The MCP parameter ``admin_gate`` can only make the mode stricter.

The classification of operation kinds is closed: every MCP tool and operator command of Admin, every kind of the
preview/apply pipeline and every op a request can name (OPERATIONS) has an explicit entry, and a kind without an
entry is refused in ``enforce``.
"""
from __future__ import annotations

import os
from contextlib import contextmanager
from contextvars import ContextVar
from netops_core import admin_gate as core, platforms, security_modes
from netops_core.admin_gate import (
    ACTION, ALLOWED, AXIS, BASIS_ACCEPTED, BASIS_NOT_APPLIED, BASIS_TESTED, BATCH, CHANGE, CLEAR, CODE,
    DEFAULT, DISCLOSURE, ENFORCE, ENROLL, ENVIRONMENT, GATED, INVALID_PARAMETER, MAINTENANCE, MAX_INPUT,
    NOT_GATED, ONESHOT, OPERATIONS, PIPELINE, PLAN_KEYS, REFUSED, REQUEST_SOURCE, RESTORE, RESTORE_OTHER_BUILD,
    SAVE, SCHEMA, UNDO, WARN, Input, InvalidParameter, _observed, _remedy, check_parameter, parse,
)
from netops_admin.errors import Rejected

# Every MCP tool of Admin, including the changeset slot tools. A preview is gated like its apply: it refuses
# without an approvable plan_sha256. admin_submit dispatches to one of these tools, which applies its own entry.
MCP_TOOLS = {
    "admin_preview": GATED, "admin_apply": GATED, "admin_schema_preview": GATED, "admin_schema_apply": GATED,
    "admin_fabric_engine_pair_preview": GATED, "admin_fabric_engine_pair_apply": GATED,
    "admin_fortios_maintenance": GATED, "admin_changeset_preview": GATED, "admin_changeset_apply": GATED,
    "admin_undo_preview": NOT_GATED, "admin_undo": NOT_GATED, "admin_unblock_preview": NOT_GATED,
    "admin_unblock": NOT_GATED, "admin_changeset_undo_preview": NOT_GATED, "admin_changeset_undo": NOT_GATED,
    "admin_status": NOT_GATED, "admin_doctor": NOT_GATED, "admin_poe_status": NOT_GATED, "admin_submit": NOT_GATED,
}
# Every operator command of netops-admin. Offline planning and backups contact no device for a change. Every gated
# command runs the gate in its own pipeline (preview and before the first write). A restore command is not gated for
# a backup of the same device and the same build (RESTORE) and gated for any other (RESTORE_OTHER_BUILD): its
# pipeline decides with restore_kind.
CLI_COMMANDS = {
    "apply": GATED, "preview": GATED, "poe-cycle": GATED, "port-bounce": GATED, "changeset": GATED,
    "fortios-maintenance": GATED, "certificate-import": GATED, "exos-maintenance": GATED,
    "ruckus-maintenance": GATED,
    "pool-member": NOT_GATED, "pool-member-add": NOT_GATED, "pool-member-remove": NOT_GATED,  # retired, refuse
    "plan": NOT_GATED, "schema-plan": NOT_GATED, "schema-verify": NOT_GATED, "verify": NOT_GATED,
    "doctor": NOT_GATED, "status": NOT_GATED, "recover": NOT_GATED, "unblock": NOT_GATED, "undo": NOT_GATED,
    "notify-retry": NOT_GATED, "enroll": NOT_GATED, "restore-lab-measurement-state": NOT_GATED,
    "approve": NOT_GATED, "approval-mode": NOT_GATED,  # the human approval of an MCP apply (netops_admin.approval)
    "backup": NOT_GATED, "backup-eos": NOT_GATED, "backup-nxos": NOT_GATED, "backup-xe": NOT_GATED,
    "backup-xe-status": NOT_GATED, "backup-unseal": NOT_GATED, "backup-ios": NOT_GATED,
    "backup-ios-status": NOT_GATED, "backup-exos": NOT_GATED, "backup-exos-unseal": NOT_GATED,
    "backup-fabric-engine": NOT_GATED, "backup-fabric-engine-inspect": NOT_GATED,
    "backup-fabric-engine-unseal": NOT_GATED, "backup-junos": NOT_GATED, "backup-junos-unseal": NOT_GATED,
    "restore-junos": RESTORE, "exos-restore": RESTORE, "fabric-engine-restore": RESTORE, "fortios-restore": RESTORE,
}
CLASSIFICATION = {**PIPELINE, **{"mcp:" + name: value for name, value in MCP_TOOLS.items()},
                  **{"cli:" + name: PIPELINE.get(value, value) for name, value in CLI_COMMANDS.items()}}


def classification(kind):
    return core.classification(kind, commands=CLASSIFICATION)


def restore_kind(backup_build, device_build):
    """RESTORE (not gated) for a backup whose build is exactly the running build of the same device; otherwise
    RESTORE_OTHER_BUILD (gated), also when either build is unknown."""
    same = isinstance(backup_build, str) and bool(backup_build) and backup_build == device_build
    return RESTORE if same else RESTORE_OTHER_BUILD


_CURRENT = ContextVar("netops_admin_security_modes", default=None)
# The input when no call set one: the strictest default mode (the worker and `netops admin` always set one).
_FALLBACK = {"input": DEFAULT}


def environment_input():
    return core.environment_input(os.environ.get(ENVIRONMENT))


def current() -> Input:
    value = _CURRENT.get()
    return _FALLBACK["input"] if value is None else value


@contextmanager
def use(value):
    """Run one Admin call with this input (None: keep the current one)."""
    if value is None:
        yield current()
        return
    token = _CURRENT.set(value)
    try:
        yield value
    finally:
        _CURRENT.reset(token)


@contextmanager
def requested(value):
    with use(core.requested(current(), value)) as stricter:
        yield stricter


def bound(function):
    """function run later in another thread with the input of this call (admin_submit)."""
    captured = current()

    def run(*args, **keywords):
        with use(captured):
            return function(*args, **keywords)

    return run


def modes(device=None, value=None) -> dict:
    return core.modes(device, value or current())


def accepted(platform, firmware, device, value=None):
    return core.accepted(platform, firmware, device, value or current())


def check(op_kind, firmware_support, modes, accept, *, platform=None, device=None) -> dict:
    return core.check(op_kind, firmware_support, modes, accept, platform=platform, device=device,
                      commands=CLASSIFICATION)


def evaluate(op_kind, firmware_support, *, platform, device, operation=None) -> dict:
    """check() with the mode and the acceptance of the current call for this device."""
    if operation is not None and (operation.profile.platform != platform
                                  or operation.identity.os != platforms.ADMIN_PROFILES.get(platform)):
        raise Rejected(["The profile does not match the device platform"], reason_codes=["plan_changed"])
    effective = modes(device)
    decision = check(op_kind, firmware_support, effective, accepted(platform, _observed(firmware_support), device),
                     platform=platform, device=device)
    decision["modes"] = effective
    return decision


def plan_field(decision) -> dict:
    """security_modes of the canonical plan input (plan_sha256)."""
    effective = decision["modes"]
    return {AXIS: effective[AXIS], "gate_basis": decision["gate_basis"], DISCLOSURE: effective[DISCLOSURE]}


def valid_plan_field(value) -> bool:
    """Validate a stored plan's modes, including plans written before disclosure was bound."""
    return (isinstance(value, dict)
            and all(isinstance(item, str) for item in value.values())
            and (value.keys() == PLAN_KEYS
                 or (value.keys() == PLAN_KEYS | {DISCLOSURE}
                     and value[DISCLOSURE] in security_modes.AXES[DISCLOSURE])))


def refusal(decision, op_kind=None) -> Rejected:
    detail = decision["refusal"]
    support = detail["firmware_support"]
    text = ("admin_gate %s refuses this operation: firmware_support is %s%s; %s"
            % (detail[AXIS], support["status"],
               " (" + support["observed"] + ")" if support.get("observed") else "", detail["remedy"]))
    if detail.get("operation") == "unclassified":
        text = "admin_gate %s refuses the unclassified operation %s; %s" % (detail[AXIS], op_kind, detail["remedy"])
    return Rejected([text], reason_codes=[CODE], reason_details=[detail])


class Refused(Rejected):
    """A preview that the gate refused: it keeps the plan for the information of the person (no plan_sha256)."""

    def __init__(self, decision, plan, op_kind=None):
        base = refusal(decision, op_kind)
        super().__init__(base.reasons, reason_codes=base.reason_codes, reason_details=base.reason_details)
        self.plan = plan


def decide(op_kind, firmware_support, *, platform, device, preview):
    """The gate of an operator pipeline with its own plan (restore, certificate import, maintenance, Fabric Engine
    pair): None for a kind that is not gated, else the allowed decision (plan_field binds it into the plan hash).
    A refused preview raises Refused (refused_reply builds its answer), a refused apply raises the Rejected refusal
    before any write."""
    if classification(op_kind) == NOT_GATED:
        return None
    decision = evaluate(op_kind, firmware_support, platform=platform, device=device)
    if decision["gate"] != ALLOWED:
        if preview:
            raise Refused(decision, None, op_kind)
        raise refusal(decision, op_kind)
    return decision


def refused_reply(exc, **fields) -> dict:
    """The answer of a preview that the gate refused in an operator pipeline: no plan_sha256; fields (the operation,
    its commands) stay for information."""
    return {"result": "refused", **fields, "reasons": list(exc.reasons), "reason_codes": list(exc.reason_codes),
            "reason_details": list(exc.reason_details),
            "firmware_support": exc.reason_details[0]["firmware_support"]}


def doctor(platform, device, firmware, supports, operations=None, *, listed=None) -> dict:
    return core.doctor(platform, device, firmware, supports, operations, listed=listed, value=current(),
                       commands=CLASSIFICATION)
