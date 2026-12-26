"""The FortiOS configuration save mode (system global cfg-save) as a condition of every Admin configuration write.

With cfg-save manual the device forgets the change at its next restart; with revert it also restarts by itself. The mode
is taken from the system global section of the snapshot the plan was built from, so it costs no read of its own. In a
VDOM that section is read in the global context.
"""
from __future__ import annotations

from netops_core.api import Rejected

from ..disclosure import fortios_redact
from ..identity import fortios as cli
from ..plan import fortios

AUTOMATIC, MANUAL, REVERT = MODES = ("automatic", "manual", "revert")
NOT_AUTOMATIC = "fortios_cfg_save_not_automatic"
UNREADABLE = "fortios_cfg_save_unreadable"
LOST = {MANUAL: "FortiOS would lose the change at its next restart",
        REVERT: "FortiOS would restart by itself and lose the change"}
REMEDY = "Turn on automatic saving first: config system global / set cfg-save automatic / end"
UNREADABLE_NOTE = ("The write account could not read cfg-save in system global. If it is not automatic, FortiOS loses"
                   " this change at its next restart.")
# a command that changes the running state only (sessions, leases, quarantine, a PoE reset)
RUNTIME_COMMANDS = ("diagnose ", "execute ")


def refusal(mode) -> str:
    return "cfg-save is %s: %s. %s" % (mode, LOST[mode], REMEDY)


def mode_of(text, *, full):
    """The save mode in a snapshot, None when the snapshot does not show it.

    full: the section comes from show full-configuration. A plain show leaves out the default, which is automatic."""
    try:
        tree = fortios.shared_tree(text)
    except cli.ParseError:
        return None
    section = (tree.section("global") or tree).section("system global")
    if section is None:
        return None
    mode = section.value("cfg-save", None if full else AUTOMATIC)
    return mode if mode in MODES else None


def _applies(plan) -> bool:
    return (plan["platform"] == "fortios" and plan["op"] != "clear"
            and any(not line.startswith(RUNTIME_COMMANDS) for line in plan["commands"]))


def _plan_mode(plan, text):
    """The mode of the plan's snapshot. A public read (fortios_redact.Public) carries the answer, because the preview
    asks once more after the operation, when the parsed configuration is gone."""
    full = "vdom" in plan
    known = getattr(text, "cfg_save", {})
    if full not in known:
        known = {**known, full: mode_of(text, full=full)}
        if isinstance(text, fortios_redact.Public):
            text.cfg_save = known
    return known[full]


def observe(plan, text) -> None:
    """Read the mode within the operation for the warnings of an undo preview, which is never refused."""
    if _applies(plan):
        _plan_mode(plan, text)


def require(plan, text) -> None:
    """Refuse a configuration write that the device would not keep. An unreadable mode does not refuse (warnings)."""
    if _applies(plan):
        mode = _plan_mode(plan, text)
        if mode in LOST:
            raise Rejected([refusal(mode)], reason_codes=[NOT_AUTOMATIC])


def mode_warnings(mode) -> list:
    """What a preview says when the save mode is unreadable, or when an undo, which is never refused, is not kept."""
    if mode in LOST:
        return [{"code": NOT_AUTOMATIC, "message": refusal(mode).replace("the change", "this undo")}]
    return [] if mode == AUTOMATIC else [{"code": UNREADABLE, "message": UNREADABLE_NOTE}]


def restore_undo_warnings(mode) -> list:
    """The undo of a restore replaces the whole configuration, cfg-save included, and needs the verified state."""
    if mode == AUTOMATIC:
        return []
    if mode in LOST:
        return [{"code": NOT_AUTOMATIC, "message": (
            "cfg-save is %s. Do not change it before this undo, which needs the verified state of the restore."
            " The undo returns the cfg-save of the pre-image and restarts FortiOS." % mode)}]
    return [{"code": UNREADABLE, "message": (
        "The write account could not read cfg-save in system global."
        " This undo returns the cfg-save of the pre-image and restarts FortiOS.")}]


def warnings(plan, text) -> list:
    return mode_warnings(_plan_mode(plan, text)) if _applies(plan) else []
