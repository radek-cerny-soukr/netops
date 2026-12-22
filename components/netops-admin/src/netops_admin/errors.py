from __future__ import annotations

import netops_admin


SHOWN_CHARACTERS = 64


def shown(value) -> str:
    text = str(value)
    if len(text) <= SHOWN_CHARACTERS:
        return repr(text)
    return "%r... (%d characters)" % (text[:SHOWN_CHARACTERS], len(text))


class Rejected(Exception):
    def __init__(self, reasons, *, reason_codes=None, reason_details=None):
        self.reason_codes = list(reason_codes) if reason_codes is not None else [getattr(self, "default_code", "unspecified_refusal")]
        self.reason_details = list(reason_details or [])
        self.reasons = [str(reason) for reason in reasons]
        super().__init__("; ".join(self.reasons))


class NotInlinePower(Rejected):
    """The Admin refusal for a port without inline power."""


def require_current_plan(plan):
    if not isinstance(plan, dict):
        return
    version = plan.get("admin_version")
    # Only the version text of another Admin makes a plan changed; a missing or malformed version is a broken
    # state file like any other broken plan field.
    if not isinstance(version, str):
        raise StateUnreadable(["the plan has no valid admin_version"])
    if version != netops_admin.__version__:
        raise Rejected(["The plan requires the current Admin version. Run a new preview and approve its plan_sha256."],
                       reason_codes=["plan_changed"])


def redaction_changed():
    return Rejected(["The plan uses an earlier redaction format. Run a new preview and approve its plan_sha256."],
                    reason_codes=["redaction_version_changed"])


SNAPSHOT_INCOMPLETE = "snapshot incomplete"
SNAPSHOT_SCOPE_UNSUPPORTED = "snapshot scope unsupported"
SNAPSHOT_UNREADABLE = "snapshot unreadable"
SNAPSHOT_FIRMWARE_MISMATCH = "snapshot firmware mismatch"
SNAPSHOT_CATEGORIES = (SNAPSHOT_INCOMPLETE, SNAPSHOT_SCOPE_UNSUPPORTED, SNAPSHOT_UNREADABLE, SNAPSHOT_FIRMWARE_MISMATCH)


class SnapshotRejected(Rejected):
    def __init__(self, reasons, category):
        super().__init__(reasons)
        self.category = category


class BudgetExhausted(Rejected):
    default_code = "budget_exhausted"


class StateUnreadable(Rejected):
    default_code = "state_unreadable"


class DeviceBusy(Rejected):
    pass
