"""Constants and field names of the Admin plans."""

from __future__ import annotations

import re

from netops_admin import plugin_host


# Compatibility for readers of engine_values only.
FORTINET = plugin_host.family_layer("fortios", "plan.state_fortinet").PLATFORMS

# (platform, table): fields whose change has no live measurement (unmeasured_fields)
UNMEASURED_FIELDS = {**plugin_host.family_layer("eos", "adapter.family_eos_state").UNMEASURED_FIELDS,
                     **plugin_host.family_layer("junos", "adapter.family_junos_state").UNMEASURED_FIELDS}
# (platform, table): (name, key test) of the keys whose change has no live measurement (unmeasured_key)
UNMEASURED_KEYS = {**plugin_host.family_layer("junos", "adapter.family_junos_state").UNMEASURED_KEYS}
REFERENCE_TEXT_ATTRIBUTES = {"vlan-membership": ("untagged",)}

# Keep the plan and execution entry points bound to the same field declarations.
_EXTREME_STATE = plugin_host._xt_module("identity.exos_config")
EXOS_SAVE_MODE = _EXTREME_STATE.EXOS_SAVE_MODE
EXOS_SAVE_MODES = _EXTREME_STATE.EXOS_SAVE_MODES
EXOS_AAA_REST = _EXTREME_STATE.EXOS_AAA_REST


def __getattr__(name):
    if name != "BATCH_UNSUPPORTED":
        raise AttributeError(name)
    first, last = plugin_host.cisco_layer("plan.aread").engine_values__BATCH_UNSUPPORTED()
    return "profile batches are available on %s, %s, %s, %s, %s and %s" % (
        first, plugin_host.family_layer("eos", "adapter.family_eos_state").BATCH_SYSTEM,
        plugin_host.family_layer("junos", "adapter.family_junos_state").BATCH_SYSTEM,
        plugin_host.family_layer("fortios", "plan.state_fortinet").BATCH_SYSTEM, *last)


PLAN_FIELDS = frozenset((
    "format", "admin_version", "platform", "firmware", "table", "op", "key", "device", "request_id",
    "request_sha256", "reason_characters", "user_request_characters", "snapshot_sha256", "rest_sha256",
    "prechecks", "commands", "inverse", "predicted", "ignored_attributes", "inverse_identity_changes",
    "rollback_evidence", "plan_sha256", "safeguard_id",
))

PLAN_TEXTS = ("format", "admin_version", "table", "key", "request_sha256", "snapshot_sha256", "rest_sha256",
              "plan_sha256", "rollback_evidence")
PLAN_OPTIONAL_TEXTS = ("firmware", "device", "request_id", "safeguard_id")
PLAN_COUNTS = ("reason_characters", "user_request_characters")
PLAN_TEXT_LISTS = ("prechecks", "commands", "inverse", "ignored_attributes", "inverse_identity_changes")

# the fields of a plan of an object with a vault secret
SECRET_PLAN_FIELDS = ("secret_operation", "secret_refs", "secret_tags", "secret_identity", "undo_of")
_HEX64 = re.compile(r"[0-9a-f]{64}")
