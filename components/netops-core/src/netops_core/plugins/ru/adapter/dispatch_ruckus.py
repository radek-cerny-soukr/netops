"""Ruckus part of the Admin dispatch: the prompt and snapshot of Unleashed, the answers and the ZoneFlex kind.

The role keeps the order of its steps, the journal and the locks. It calls these functions at the place of each
condition, for every platform, and passes what it holds as parameters; `exec_ruckus` is the Unleashed adapter as the
role compares it.
"""

from __future__ import annotations

PLATFORM = "ruckus"
import_state__OWN_ENROLLMENT = {"ruckus_zoneflex": ("--zoneflex", ("ruckus-zoneflex-",))}
# Unleashed has no built-in WLAN. Only verify that the check account can read the listing.
readiness__IDENTITY_PROBES = {PLATFORM: ("wlan", "*")}
SINGLE_ACCOUNT_PLATFORMS = (PLATFORM, "ruckus_zoneflex")
# The platforms whose failed change also names the answer of the device.
ANSWER_PLATFORMS = (PLATFORM,)


def snapshot_method(adapter, exec_ruckus):
    """The method with which the Unleashed adapter completes the snapshot text, None for another adapter."""
    return "with_table" if adapter is exec_ruckus else None


def prompt_fields(adapter, exec_ruckus, plan, compensation):
    """The prompt fields of a local user or a trap receiver, None for another operation."""
    from ..plan import ruckus

    if adapter is exec_ruckus and plan["table"] == ruckus.ruckus_users.TABLE:
        operation = plan["op"]
        create = (operation == "create" and not compensation) or (operation == "delete" and compensation)
        return dict(user_context="created" if create else "loaded",
                    user_key=plan["key"] if create else None,
                    user_tag=plan.get("ruckus_user_password_tag"))
    if adapter is exec_ruckus and plan["table"] == ruckus.management.TRAP_TABLE:
        return dict(trap_tag=plan.get("ruckus_community_tag"))
    return None


def withholds_answer(platform, refused):
    """The answer to an Unleashed line that types a secret is not shown."""
    if platform == PLATFORM:
        from . import exec_ruckus

        return any(map(exec_ruckus.carries_secret, refused))
    return False


def redacted_answer(platform, answer):
    """A device answer through the secret labels (exec_ruckus.masked); of another platform unchanged."""
    if platform == PLATFORM:
        from . import exec_ruckus

        answer = exec_ruckus.masked(answer)
    return answer


def counted_kinds():
    """A ZoneFlex change has no on-device safeguard; each started change counts."""
    from ..plan import zoneflex_admin

    return (zoneflex_admin.KIND,)
