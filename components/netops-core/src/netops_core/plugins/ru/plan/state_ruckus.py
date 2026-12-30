"""The Ruckus Unleashed part of the plan state of Admin: normalization and the digest."""

from . import ruckus

# The listing of these platforms has no secret tags.
PLATFORMS = ("ruckus",)


def read_only_state(profile, name):
    """Whether an attribute outside the profile is compared as read-only state."""
    return profile.platform == "ruckus" and name in ruckus.SECURITY_FIELDS


def bind_digest(plan, bound):
    if plan.get("ruckus_rest_bound"):
        bound.update(table=plan["table"], key=plan["key"], rest_sha256=plan["rest_sha256"])
    if "ruckus_community_tag" in plan:
        # the HMAC tag of the SNMPv2 communities (redacted in the snapshot) binds them to the approved preview
        bound["ruckus_community_tag"] = plan["ruckus_community_tag"]


def bind_snapshot_digest(plan, bound):
    """Other marked plans bind even a missing digest as None."""
    if plan["platform"] not in PLATFORMS:
        bound["secret_digest"] = plan.get("secret_digest")
