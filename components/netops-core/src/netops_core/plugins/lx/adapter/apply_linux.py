"""Linux part of the Admin apply and its preview: the whole operation runs in linux_admin.

The role selects the device and counts the refusals; the errors raised here leave as its own.
"""

from __future__ import annotations

from netops_core.api import Rejected
from netops_core.profile_request import ProfileBatch, Request

from . import linux_admin


def runs_apply(platform) -> bool:
    return platform == "linux"


def apply(runtime, device, request, expected_plan, *, shared):
    """shared: the request belongs to a changeset or expects a state."""
    if (shared or not isinstance(request, Request)
            or isinstance(request, ProfileBatch)):
        raise Rejected(["Linux operations need standalone approval"], reason_codes=["action_unsupported"])
    return linux_admin.apply(runtime, device, request, expected_plan)


def preview(runtime, device, request):
    if not isinstance(request, Request) or isinstance(request, ProfileBatch):
        raise Rejected(["Linux operations need standalone approval"], reason_codes=["action_unsupported"])
    return linux_admin.preview(runtime, device, request)
