"""Linux part of the Admin undo and its preview.

The role counts the refusals and answers a repeated undo; the errors raised here leave as its own.
"""

from __future__ import annotations

from netops_core.api import Rejected
from netops_core.domain import Role
from netops_core.host import current_host

from . import linux_admin

# A repeated request answers that the undo is done.
UNDO_REPORTS_REPEAT = True
PREVIEW_REPORTS_REPEAT = True


def direct_undo(os):
    """Use the host return service after the role has checked the journal record."""
    return os == "linux"


def undoes(original) -> bool:
    return original.get("kind") == linux_admin.KIND


def undo(runtime, original, reason, expected_plan_sha256, *, changeset_owner, endpoint_impact):
    if changeset_owner is not None:
        raise Rejected(["Linux undo requires standalone approval"], reason_codes=["action_unsupported"])
    return linux_admin.undo(
        runtime, original, reason, current_host(Role.ADMIN).execute.expected_plan(None, expected_plan_sha256),
        endpoint_impact)


def preview_undo(runtime, original, reason, *, issue, endpoint_impact, known):
    """known is the role's _known."""
    device, request = linux_admin.undo_request(runtime, original, reason, endpoint_impact)
    if known(runtime, device, request) is not None:
        raise Rejected([current_host(Role.ADMIN).execute.UNDO_DONE], reason_codes=["undo_already_done"])
    return linux_admin.preview(runtime, device, request, original=original, issue=issue)
