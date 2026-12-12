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

import json
import os
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass, field

from netops_core import security_modes, tested

from netops_admin.errors import Rejected

AXIS = "admin_gate"
ENFORCE, WARN = security_modes.AXES[AXIS]
DISCLOSURE = "disclosure"
PLAN_KEYS = {AXIS, "gate_basis"}
CODE = "firmware_not_verified"
GATED = "gated"
NOT_GATED = "not-gated"
ALLOWED = "allowed"
REFUSED = "refused (" + CODE + ")"
BASIS_TESTED = "tested"
BASIS_ACCEPTED = "operator-accepted"
BASIS_NOT_APPLIED = "not-applied"
REQUEST_SOURCE = "request"
ENVIRONMENT = "NETOPS_ADMIN_SECURITY_MODES"
MAX_INPUT = security_modes.MAX_CONFIG_BYTES + 4096
INVALID_PARAMETER = (AXIS + " accepts only " + ENFORCE + "; relaxing it is operator-only: docker compose exec netops "
                     "netops mode set --admin-gate " + WARN + " [--device NAME] --reason \"...\" or netops mode "
                     "accept-firmware")

# Kinds of the preview/apply pipeline (execute._prepared and the platform pipelines).
CHANGE = "change"          # create, update, delete or move of a profile object
BATCH = "batch"            # ordered profile batch
SCHEMA = "schema"          # calibrated schema transaction
ONESHOT = "oneshot"        # port bounce, PoE cycle and other one-shot endpoint actions
CLEAR = "clear"            # operational and FortiOS scoped clears
ACTION = "action"          # failover, reboot, execute, Cisco checkpoint and upgrade
MAINTENANCE = "maintenance"  # HA failover, restart, image and firmware actions, controller restore
SAVE = "save"
UNDO = "undo"
ENROLL = "enroll"
RESTORE = "restore"        # restore of an Admin backup of the same device and the same build
RESTORE_OTHER_BUILD = "restore-other-build"  # any other restore (another or an unproven build)

PIPELINE = {
    CHANGE: GATED, BATCH: GATED, SCHEMA: GATED, ONESHOT: GATED, CLEAR: GATED, ACTION: GATED, MAINTENANCE: GATED,
    RESTORE_OTHER_BUILD: GATED,
    SAVE: NOT_GATED, UNDO: NOT_GATED, ENROLL: NOT_GATED, RESTORE: NOT_GATED,
}
# Every op that a request of the preview/apply pipeline can name (request.REQUEST_OPS and the ops of the profiles):
# the pipeline kind of a plan with that op. An op without an entry is unclassified (refused in enforce).
OPERATIONS = {
    "create": CHANGE, "update": CHANGE, "delete": CHANGE, "move": CHANGE, "clear": CLEAR, "save": SAVE,
    "failover": ACTION, "reboot": ACTION, "execute": ACTION, "checkpoint": ACTION, "upgrade": ACTION,
}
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
    """gated, not-gated, or None for a kind without an entry (refused in enforce). A restore command is not gated by
    itself (the backup of the same build); its pipeline gates any other restore as RESTORE_OTHER_BUILD."""
    return CLASSIFICATION.get(kind)


def restore_kind(backup_build, device_build):
    """RESTORE (not gated) for a backup whose build is exactly the running build of the same device; otherwise
    RESTORE_OTHER_BUILD (gated), also when either build is unknown."""
    same = isinstance(backup_build, str) and bool(backup_build) and backup_build == device_build
    return RESTORE if same else RESTORE_OTHER_BUILD


@dataclass(frozen=True)
class Input:
    """The security modes input of one Admin call: the validated document of security-modes.json (None when missing
    or unusable), the problem of an unusable file, the client header values and the stricter tool parameter."""
    document: dict | None = None
    error: str | None = None
    header: dict = field(default_factory=dict)
    request: str | None = None

    def config(self):
        return security_modes.Config(self.document, None, self.error,
                                     self.document is not None or self.error is not None)


DEFAULT = Input()
_CURRENT = ContextVar("netops_admin_security_modes", default=None)
# The input when no call set one: the strictest default mode (the worker and `netops admin` always set one).
_FALLBACK = {"input": DEFAULT}


def parse(value) -> Input:
    """The input of a worker message or of the environment; an unusable value is the default with config_error."""
    if value is None:
        return Input(error="the security modes were not passed to Admin; the default mode applies")
    try:
        if not isinstance(value, dict) or set(value) - {"document", "error", "header"}:
            raise security_modes.ConfigError("the security modes input is malformed")
        document = value.get("document")
        if document is not None:
            document = security_modes.validate(document)
        error = value.get("error")
        if error is not None and not isinstance(error, str):
            raise security_modes.ConfigError("the security modes input is malformed")
        header = value.get("header") or {}
        if not isinstance(header, dict) or any(header.get(axis) not in (None, values[0])
                                               for axis, values in security_modes.AXES.items()) \
                or set(header) - set(security_modes.AXES):
            raise security_modes.ConfigError("the security modes header is malformed")
        return Input(document, error[:512] if error else None, dict(header))
    except security_modes.ConfigError as problem:
        return Input(error=str(problem))


def environment_input():
    """The input that the operator command passed (None: not run by netops admin)."""
    raw = os.environ.get(ENVIRONMENT)
    if raw is None:
        return None
    try:
        value = json.loads(raw) if len(raw) <= MAX_INPUT else None
    except (ValueError, RecursionError):
        value = None
    return parse(value if isinstance(value, dict) else {"error": "the security modes input is unreadable"})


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


def check_parameter(value):
    """The MCP parameter admin_gate: None or enforce; anything else is the caller's error (-32602)."""
    if value is not None and value != ENFORCE:
        raise InvalidParameter(INVALID_PARAMETER)
    return value


class InvalidParameter(ValueError):
    """A tool parameter that asks to relax the mode (JSON-RPC -32602)."""


@contextmanager
def requested(value):
    """Make the current input stricter with the admin_gate parameter of a tool call."""
    check_parameter(value)
    if value is None:
        yield current()
        return
    base = current()
    with use(Input(base.document, base.error, base.header, value)) as stricter:
        yield stricter


def bound(function):
    """function run later in another thread with the input of this call (admin_submit)."""
    captured = current()

    def run(*args, **keywords):
        with use(captured):
            return function(*args, **keywords)

    return run


def modes(device=None, value=None) -> dict:
    """Effective security modes of a device with their sources."""
    value = value or current()
    effective = security_modes.resolve(value.config(), device, value.header)
    if value.request == ENFORCE and effective[AXIS] != ENFORCE:
        effective.update({AXIS: ENFORCE, AXIS + "_source": REQUEST_SOURCE})
    return effective


def accepted(platform, firmware, device, value=None):
    """The operator acceptance of exactly this build for the device (Core security_modes.accepted), or None."""
    if not isinstance(firmware, str) or not firmware:
        return None
    value = value or current()
    return security_modes.accepted(value.config(), platform, firmware, device)


def _observed(support):
    if not isinstance(support, dict):
        return None
    observed = support.get("device_version")
    return observed if isinstance(observed, str) and observed else None


def _remedy(status, platform, observed, device):
    name = device or "NAME"
    relax = ("netops mode set --device %s --admin-gate %s --reason \"...\"" % (name, WARN))
    if status == tested.UNKNOWN or observed is None:
        return ("operator: run admin_doctor for the device and fix the firmware identity read, or " + relax)
    return ("operator: netops mode accept-firmware --platform %s --firmware \"%s\" --device %s --reason \"...\" | %s"
            % (platform or "PLATFORM", observed, name, relax))


def check(op_kind, firmware_support, modes, accept, *, platform=None, device=None) -> dict:
    """The gate decision of one operation.

    op_kind: a kind of CLASSIFICATION; firmware_support: the tested/untested/unknown structure of the operation;
    modes: the effective {admin_gate, admin_gate_source}; accept: the acceptance of this build or None. Returns
    {"gate": allowed|refused (firmware_not_verified), "gate_basis": tested|operator-accepted|not-applied} and, when
    refused, "refusal" with the code, the mode and its source, the firmware_support and the operator remedy.
    """
    kind = classification(op_kind)
    mode = modes.get(AXIS) if modes.get(AXIS) in (ENFORCE, WARN) else ENFORCE
    if kind == NOT_GATED or (mode == WARN and kind is not None):
        return {"gate": ALLOWED, "gate_basis": BASIS_NOT_APPLIED}
    if mode == WARN:
        # an operation without a classification is refused only in enforce (fail-closed)
        return {"gate": ALLOWED, "gate_basis": BASIS_NOT_APPLIED}
    status = firmware_support.get("status") if isinstance(firmware_support, dict) else None
    if status not in tested.STATUSES:
        status = tested.UNKNOWN
    if kind == GATED and status == tested.TESTED:
        return {"gate": ALLOWED, "gate_basis": BASIS_TESTED}
    observed = _observed(firmware_support)
    if kind == GATED and accept and observed is not None and status == tested.UNTESTED:
        return {"gate": ALLOWED, "gate_basis": BASIS_ACCEPTED}
    versions = firmware_support.get("tested_versions") if isinstance(firmware_support, dict) else None
    detail = {
        "code": CODE, AXIS: mode, AXIS + "_source": modes.get(AXIS + "_source", "default"),
        "firmware_support": {"status": status, "observed": observed,
                             "tested_versions": list(versions) if isinstance(versions, list) else []},
        "remedy": _remedy(status, platform, observed, device),
    }
    if kind is None:
        detail["operation"] = "unclassified"
    return {"gate": REFUSED, "gate_basis": None, "refusal": detail}


def evaluate(op_kind, firmware_support, *, platform, device) -> dict:
    """check() with the mode and the acceptance of the current call for this device."""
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


def doctor(platform, device, firmware, supports, operations=None) -> dict:
    """The gate report of the doctor: the mode and, for each table (a change) and for each operation with a firmware
    support of its own (operations: {name: (kind, firmware_support)}, a field such as PoE, a one-shot action, a
    scoped clear), whether it would pass the gate."""
    effective = modes(device)
    report = {AXIS: effective[AXIS], AXIS + "_source": effective[AXIS + "_source"]}
    if effective.get("config_error"):
        report["config_error"] = effective["config_error"]
    if firmware is None:
        unknown = {"status": tested.UNKNOWN, "device_version": None, "tested_versions": []}
        report["gate_firmware_unknown"] = check(CHANGE, unknown, effective, None)["gate"]
        report["gate"] = {}
        report["gate_operations"] = {}
        return report

    def decided(kind, support):
        return check(kind, support, effective, accepted(platform, _observed(support) or firmware, device))["gate"]

    report["gate"] = {table: decided(CHANGE, support) for table, support in supports.items()}
    report["gate_operations"] = {name: decided(kind, support)
                                 for name, (kind, support) in sorted((operations or {}).items())}
    return report
