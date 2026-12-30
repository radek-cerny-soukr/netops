"""Constants, texts and record kinds of the Admin execution."""

from __future__ import annotations

import re


from netops_admin import engine, plugin_host


# How long after the proven end of a timer the configuration before the change may still be on its way back.
EXPIRY_GRACE_SECONDS = 20
# The wait past the planned fire time of a safeguard whose end the device does not show (FortiOS).
UNOBSERVED_GRACE_SECONDS = 5
EXPIRY_POLL_SECONDS = 2
# The time an immediate return of recover needs when the adapter names no REVERT_NOW_SECONDS of its own.
RECOVER_REVERT_SECONDS = 30
EXPIRY_WAIT_SLACK_SECONDS = 60
READ_FLOOR_SECONDS = 1.0
UNDELIVERED = ("pending", "failed", "sending")
FIRE_AT_FORMAT = "%Y-%m-%d %H:%M:%S"
HOUR = 3600
ANY_STATE = object()
DAY = 86400
REUSED_REQUEST = "request_id was already used for a different request"
UNDO_DONE = ("undo of this change has already been performed; "
             "after a reverted change remove the object with regular administration")
PLAN_SHA256 = re.compile(r"^[0-9a-f]{64}$")
PLAN_CHANGED = ("the fresh plan differs from the previewed plan (another device or firmware, or the object"
                " changed since the preview); run a new preview and approve its plan_sha256")
NO_UNDO = "a PoE cycle returns the configuration to its state before the operation; it has no undo"
NO_UNDO_BOUNCE = "a port bounce returns the configuration to its state before the operation; it has no undo"
# operations that end on the configuration before them (the EOS port bounce too)
CYCLE_KINDS = ("poe-cycle", "port-bounce")
CLEAR_KIND = "exos-clear"
CLEAR_RETURN = "irreversible"
JUNOS_FAILOVER_KIND = plugin_host.family_layer("junos", "adapter.aback").execute_values__JUNOS_FAILOVER_KIND
UNBLOCK_CHANGED = ("the block, its operation or the state read on the device differs from the approved"
                   " admin_unblock_preview; run a new preview and approve its unblock_sha256")
MAX_UNBLOCK_REASON = 500
# A preview ticket authorizes its hash once, within this time and while the device's journal is unchanged.
PREVIEW_TICKET_SECONDS = 600
PREVIEW_NOT_ISSUED = ("the hash is not the one of the last %s this server issued for the device, or"
                      " that preview was already presented, is older than %d seconds, or an operation or block of the"
                      " device changed since; run a new preview, show it to the person and use its hash")
# A change_failed step detail is also an audit text (audit.SAFE_TEXT: printable ASCII, at most 200 characters).
FAILURE_DETAIL_LIMIT = 200
# The save mode of an ExtremeXOS change (review exos-opravy-rb finding 2): a machine field of the plan, bound in its
# plan_sha256 (engine.plan_digest) and returned in the preview, decides whether _persist saves the running
# configuration after the confirmation (startup-config) or leaves it in the running configuration until the explicit
# startup-config save (running-configuration-only, the RUNNING_ONLY tables). Neither the prompt marker nor another
# state read at the apply changes it: an apply plans again and a plan with another mode has another hash. A plan
# without the field (an operation recorded before 1.0.18) keeps the mode of its table.
EXOS_SAVE_MODE = engine.EXOS_SAVE_MODE
EXOS_SAVED, EXOS_RUNNING_ONLY = engine.EXOS_SAVE_MODES
# a failure that is returned by the expiry of the timer although the adapter can return at once: the enrollment
# self-test is left unconfirmed on purpose, and recover decides by the state of the timer
EXPIRY_ONLY_REASONS = ("enrollment self-test", "interrupted",
                       *plugin_host.cisco_layer("adapter.aapply").execute_values__EXPIRY_ONLY_REASONS)
UNVERIFIED_CYCLE = ("interrupted after an unverified confirmation; the port is back on its configuration before, "
                    "the cycle is not confirmed")
UNPROVEN_IDENTITY = ("interrupted; the device shows the change under an identity it assigned (uuid_changed) and the"
                     " journal record of an earlier version holds no identity checked before the confirmation")
# The entry point exports these values before it loads any write layer.
FABRIC_ENGINE_KIND, FABRIC_ENGINE_RESTART_KIND, FABRIC_ENGINE_PAIR_KIND = (
    plugin_host._xt_module("identity.fabric_engine_config").JOURNAL_KINDS)
# a save keeps the reason code it had before every apply required the approved preview
SAVE_PREVIEW_REQUIRED = {
    **plugin_host.family_layer("eos", "adapter.family_eos_dispatch").SAVE_PREVIEW_REQUIRED,
    **plugin_host.cisco_layer("adapter.aapply").execute_values__SAVE_PREVIEW_REQUIRED,
    **plugin_host._xt_module("identity.exos_config").SAVE_PREVIEW_REQUIRED,
}
FIRED_DURING_CONFIRMATION = "safeguard fired during confirmation"
RETURNED_DURING_CONFIRMATION = "the state before the change returned during confirmation; firing not observed"
