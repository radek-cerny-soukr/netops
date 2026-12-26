"""Firmware gate policy for an explicit, per-call security mode input."""
from __future__ import annotations

from dataclasses import dataclass
import json

from netops_core import disclosure_channels, security_modes, tested

AXIS = "admin_gate"
ENFORCE, WARN = security_modes.AXES[AXIS]
DISCLOSURE = "disclosure"
PLAN_KEYS = {AXIS, "gate_basis"}
CODE = "firmware_not_verified"
GATED = "gated"
NOT_GATED = "not-gated"
ALLOWED = "allowed"
REFUSED = "refused (" + CODE + ")"
UNSUPPORTED = "refused (linux_family_unsupported)"  # only in the doctor report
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
CLEAR = "clear"            # operational and scoped clears
ACTION = "action"          # failover, reboot, execute, checkpoint and upgrade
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


def classification(kind, *, commands=None):
    """The role supplies its prefixed CLI and MCP classifications. Unknown kinds stay unclassified."""
    if kind in PIPELINE or commands is None:
        return PIPELINE.get(kind)
    return commands.get(kind)


@dataclass(frozen=True)
class Input(disclosure_channels.Input):
    request: str | None = None


DEFAULT = Input()


def parse(value) -> Input:
    if value is None:
        return Input(error="the security modes were not passed to Admin; the default mode applies")
    parsed = disclosure_channels.parse(value)
    return Input(parsed.document, parsed.error, parsed.header)


def environment_input(raw):
    """The input that the operator command passed (None: not run by netops admin)."""
    if raw is None:
        return None
    try:
        value = json.loads(raw) if len(raw) <= MAX_INPUT else None
    except (ValueError, RecursionError):
        value = None
    return parse(value if isinstance(value, dict) else {"error": "the security modes input is unreadable"})


def check_parameter(value):
    """The MCP parameter admin_gate: None or enforce; anything else is the caller's error (-32602)."""
    if value is not None and value != ENFORCE:
        raise InvalidParameter(INVALID_PARAMETER)
    return value


class InvalidParameter(ValueError):
    """A tool parameter that asks to relax the mode (JSON-RPC -32602)."""


def requested(base: Input, value) -> Input:
    """The role binds the returned input for the duration of a call."""
    check_parameter(value)
    return base if value is None else Input(base.document, base.error, base.header, value)


def modes(device=None, value=DEFAULT) -> dict:
    """Effective security modes of a device with their sources."""
    effective = security_modes.resolve(value.config(), device, value.header)
    if value.request == ENFORCE and effective[AXIS] != ENFORCE:
        effective.update({AXIS: ENFORCE, AXIS + "_source": REQUEST_SOURCE})
    return effective


def accepted(platform, firmware, device, value=DEFAULT):
    """The operator acceptance of exactly this build for the device (Core security_modes.accepted), or None."""
    if not isinstance(firmware, str) or not firmware:
        return None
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


def check(op_kind, firmware_support, modes, accept, *, platform=None, device=None, commands=None) -> dict:
    """The gate decision of one operation.

    op_kind: a pipeline kind or a command from the role; firmware_support: the tested/untested/unknown structure of the operation;
    modes: the effective {admin_gate, admin_gate_source}; accept: the acceptance of this build or None. Returns
    {"gate": allowed|refused (firmware_not_verified), "gate_basis": tested|operator-accepted|not-applied} and, when
    refused, "refusal" with the code, the mode and its source, the firmware_support and the operator remedy.
    """
    kind = classification(op_kind, commands=commands)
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


def _measured_operations(platform, firmware, supports, listed) -> dict:
    """The Linux operations with live evidence on this host, named as in the operations of the doctor. The support of
    a table is tested only when all its operations are, but a preview decides by the evidence of its own operation.
    An operation of a service (create@timesyncd) is named only when listed, the operations of the doctor, has it: that
    service runs on the host."""
    if platform != "linux":
        return {}
    from .registry import tested_identities

    present = {name for names in (listed or {}).values() for name in names}
    found = {}
    for row in tested_identities():
        table, _, operation = (row.function or "").removeprefix("admin_profile:").partition(":")
        support = supports.get(table)
        if (row.os, row.build) == (platform, firmware) and support and support["status"] != tested.UNKNOWN \
                and row.model == support["model"]:
            name = "%s:%s" % (table, operation)
            if "@" in operation and name not in present:
                continue
            found[name] = (CHANGE, tested.identity_support(
                platform, firmware, row.model, row.function))
    return found


def doctor(platform, device, firmware, supports, operations=None, *, listed=None, value=DEFAULT,
           commands=None) -> dict:
    """The gate report of the doctor: the mode and, for each table (a change) and for each operation with a firmware
    support of its own (operations: {name: (kind, firmware_support)}, a field such as PoE, a one-shot action, a
    scoped clear, a Linux operation with live evidence), whether it would pass the gate. listed: the operations that the
    doctor of a Linux host lists, {group: names}."""
    effective = modes(device, value)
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
        accept = accepted(platform, _observed(support) or firmware, device, value)
        return check(kind, support, effective, accept, commands=commands)["gate"]

    def table_gate(support):
        if platform == "linux" and support["status"] == tested.UNKNOWN:
            # the version is known, so Admin has no operation of the table on this host (or cannot name the one
            # running time service): the preview refuses it in every mode, also with an accepted version
            return UNSUPPORTED
        return decided(CHANGE, support)

    operations = {**(operations or {}), **_measured_operations(platform, firmware, supports, listed)}
    report["gate"] = {table: table_gate(support) for table, support in supports.items()}
    report["gate_operations"] = {name: decided(kind, support)
                                 for name, (kind, support) in sorted(operations.items())}
    return report
