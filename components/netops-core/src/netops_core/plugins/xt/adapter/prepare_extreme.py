"""Switch Engine (EXOS) branches of the Admin preparation before a write (A/execute_prepare).

The role keeps the order of the steps, the journal, the audit calls and the dispatch between the families. It asks
these functions at the place of each former branch. A function whose branch does not apply returns None, the value it
was given, or does nothing. ``adapter_key`` is the role's name of the selected adapter. Errors are ``netops_core.api``
errors, which the role translates.
"""

from __future__ import annotations

from netops_core.api import PRECONDITION_FAILED, StateUnreadable

from ..plan import exos, exos_acl as acl, exos_g44, exos_secrets, exos_services
from . import exec_exos, exec_exos_acl, exos_save

SAVE_MODE = "exos_save_mode"
SAVED, RUNNING = "startup-config", "running-configuration-only"
# the plan fields of the family that the role binds in plan_sha256 after the prechecks
DIGEST_FIELDS = frozenset(("exos_acl_file_sha256", SAVE_MODE))


def clear_target(request):
    return exos.clear_target(request.table, request.key, request.changes)


def configures(adapter_key) -> bool:
    """The adapter of the configuration operations: its ports follow the change and its prechecks know an undo."""
    return adapter_key == "exec_exos"


def file_access(adapter_key, access, key):
    """The access of a policy file operation, None for any other operation."""
    if adapter_key == "exec_exos_acl":
        return exec_exos_acl.wrap_access(access, key)
    return None


def allows_unsaved(adapter_key, request, saving) -> bool:
    """The prechecks of a save and of a change that stays in the running configuration accept unsaved changes."""
    return adapter_key == "exec_exos" and (saving or request.table in exec_exos.RUNNING_ONLY)


def vlan_read_refusal(adapter_key, request, unreadable):
    """The refusal of a VLAN change whose preflight could not read the device, else None."""
    if adapter_key == "exec_exos" and request.table == "vlan" and unreadable:
        return StateUnreadable(["the Switch Engine VLAN preflight could not read the device"])
    return None


def saves(adapter_key, saving) -> bool:
    return saving and adapter_key == "exec_exos"


def prepare_save(access, device, request, text, spec):
    """(plan, refusal or None, the plan_sha256 the plan had in the earlier public form)."""
    return exos_save.prepare(access, device, request, text, spec)


def refuse_earlier_save(earlier_sha256, expected_plan) -> None:
    if earlier_sha256 is not None and expected_plan == earlier_sha256:
        # an ExtremeXOS save approved in the public form before redacted-v2 (exos_save.earlier_plan_sha256): the same
        # state previewed again gives another plan_sha256, so the advice is a new preview, not a changed device
        raise exos_save.redaction_changed()


def plan_options(adapter_key, access, request, text, hostname) -> dict:
    """What the plan of a table takes from the switch besides the snapshot."""
    options = {}
    if adapter_key == "exec_exos":
        if request.table == exos_services.NAME:
            # the SysName of show switch: the name in effect on a switch with its factory name
            options["exos_sysname"] = hostname
        if request.table in exos_g44.TABLES:
            # the System Type of show switch when a port link configuration has no vsm module
            options["exos_model"] = exec_exos.link_model(access, text)
        if request.table == exos.exos_vlan_vr.VR:
            # the System Type of show switch for a virtual router (create option by model)
            options["exos_model"] = exec_exos.vr_model(access)
    return options


def binds_secret(plan) -> bool:
    return bool(plan.get("exos_secret"))


def bind_secret(runtime, access, plan, text, profile) -> None:
    """The vault values and the encrypted device values of the write are read once; the plan binds their tags."""
    exos_secrets.bind(runtime, access, plan, text, profile)


def check_changeset_ports(adapter_key, applies, access, plan, text) -> None:
    """applies: a step of a changeset that is not its undo."""
    if applies and adapter_key == "exec_exos" and plan["table"] == "vlan" and plan["op"] == "create":
        exec_exos.changeset_vlan_ports(access, plan, text)


def undo_view(undo_plan, plan, observed):
    """The observed state without the fields that the original operation did not journal."""
    if undo_plan and plan["platform"] == "exos" and plan["table"] == "ports" and "state_schema" not in undo_plan:
        observed = {name: value for name, value in observed.items() if name != "description-string"}
    return observed


def require_same_file(undo_plan, plan) -> None:
    if undo_plan and "exos_acl_file_sha256" in plan:
        if plan["exos_acl_file_sha256"] != undo_plan.get("exos_acl_file_sha256"):
            acl.unsafe("Switch Engine policy file changed since the original attachment operation")


def mark_plan(platform, plan, action, cycle) -> None:
    """The port cycle (cycle: the action is one) and the save mode of the change, bound in its plan_sha256."""
    if platform == "exos" and cycle and not plan.get("oneshot"):
        plan["cycle_action"] = action
    if platform == "exos" and plan["op"] != "save" and "batch_steps" not in plan:
        plan[SAVE_MODE] = RUNNING if plan["table"] in exec_exos.RUNNING_ONLY else SAVED


def restored_rule(adapter_key, undo_plan, plan):
    """An exact return to the approved pre-create state may restore the finding that the creation of a syslog target
    removed. The rule of the finding, else None."""
    if (undo_plan and adapter_key == "exec_exos" and plan["table"] == exos_services.SYSLOG
            and undo_plan["op"] == "create" and plan["op"] == "delete"
            and plan["rest_sha256"] == undo_plan["rest_sha256"]):
        return "exos.logging.no-syslog-target"
    return None


def audit_codes(platform):
    """ExtremeXOS names its audit refusal like the Fabric Engine gate (for example the deletion of the last syslog
    target, exos.logging.no-syslog-target); every other platform answers the shared code."""
    return ["exos_audit_findings"] if platform == "exos" else [PRECONDITION_FAILED]


def refuse_membership(adapter_key, plan) -> None:
    """The check account sees another state of an STPD port binding than the snapshot."""
    if adapter_key == "exec_exos" and plan["table"] == exos_g44.STP_BINDING:
        exos_g44.binding_refuse("the check account's STPD port membership differs from the configuration")
