"""Shared operation kinds, results and reason codes for Admin.

The reason-code contract test checks their documentation in docs/admin-configuration.md.
"""
from __future__ import annotations

# Creating a vault-backed object and undoing its creation use dedicated operations outside
# changesets, without a timed safeguard or an inverse command block.
SECRET_CREATE = "secret-create"
SECRET_REMOVE = "secret-remove"
SECRET_KINDS = (SECRET_CREATE, SECRET_REMOVE)

# the results of a secret-remove; removed is the success of the gateway, not_removed a failure
# (src/netops/results.py); the next attempt after not_removed or rejected is undo-<change_id>-<n>
RESULT_REMOVED = "removed"
RESULT_NOT_REMOVED = "not_removed"
SECRET_REMOVE_RESULTS = (RESULT_REMOVED, RESULT_NOT_REMOVED)

# port bounce and PoE cycle are one-shot actions and never a changeset step
ONESHOT_ACTIONS = ("port-bounce", "poe-cycle")

# reason code -> the group that raises it; every code has its row in the
# reason code table of docs/admin-configuration.md
REASON_CODES = {
    "eos_identity_scope": "EOS identity",
    "eos_identity_login_unverified": "EOS identity",
    "eos_snmp_user_unsupported": "EOS SNMPv3",
    "eos_snmp_user_unverified": "EOS SNMPv3",
    "eos_maintenance_image_invalid": "EOS maintenance",
    "eos_maintenance_image_missing": "EOS maintenance",
    "eos_maintenance_no_return_image": "EOS maintenance",
    "eos_maintenance_no_change": "EOS maintenance",
    "eos_maintenance_image_checksum": "EOS maintenance",
    "eos_maintenance_flash_unreadable": "EOS maintenance",
    "eos_maintenance_readback_unverified": "EOS maintenance",
    "eos_maintenance_read_timeout": "EOS maintenance",
    "eos_restore_input_invalid": "EOS maintenance",
    "eos_restore_identity_mismatch": "EOS maintenance",
    "eos_restore_accounts_differ": "EOS maintenance",
    "eos_restore_management_path": "EOS maintenance",
    "eos_restore_readback_unverified": "EOS maintenance",
    "eos_restore_unsaved": "EOS maintenance",
    # IPv6 address use in local-in-policy6
    "fortios_local_in_unsupported": "AF1",
    "fortios_local_in_protected": "AF1",
    # FortiOS configuration redaction
    "snapshot_secret_unredacted": "AF2",
    "fortios_unknown_table": "AF2",
    "fortios_redacted_in_plan": "AF2",
    "fortios_legacy_plan_offline": "AF2",
    # Vault-backed IPsec and VAP profiles
    "secret_ref_unusable": "AF3",
    "secret_value_unsupported": "AF3",
    "secret_change_unsupported": "AF3",
    "secret_object_delete_refused": "AF3",
    "secret_readback_unverified": "AF3",
    "fortios_derived_object_conflict": "AF3",
    "fortios_derived_object_in_use": "AF3",
    # User, group and SNMP profiles and vault-backed undo
    "secret_object_changed": "AF4",
    "secret_object_active": "AF4",
    "secret_undo_hash_required": "AF4",
    # IOS XE SNMP view and group operations
    "snmp_vacm_preview_required": "B3",
    "snmp_vacm_scope_unsupported": "B3",
    "snmp_vacm_readback_unverified": "B3",
    "snmp_vacm_read_timeout": "B3",
    "snmp_user_keys_unverifiable": "B3",
    "snmp_user_group_move_unsupported": "B3",
    "snmp_group_in_use": "B3",
    "snmp_group_notify_generated": "B3",
    "snmp_agent_disabled": "B3",
    # FortiOS NTP changes
    "fortios_ntp_clock_skew": "AF5",
    "fortios_ntp_clock_unreadable": "AF5",
    "fortios_ntp_last_server": "AF5",
    # Administrator trusted hosts
    "fortios_admin_scope": "AF6",
    "fortios_session_source_unknown": "AF6",
    "fortios_trusthost_cuts_management": "AF6",
    "fortios_trusthost_unrestricted": "AF6",
    # One-shot actions
    "action_up_failed": "AF7",
    "action_effect_unverified": "AF7",
    "action_interrupted": "AF7",
    # Changesets
    "changeset_input_invalid": "M0",
    "changeset_step_unsupported": "M0",
    "changeset_step_not_returnable": "M0",
    "changeset_step_foreign": "M0",
    "changeset_id_reused": "M0",
    "changeset_plan_changed": "M0",
    "changeset_preview_required": "M0",
    "changeset_preview_not_issued": "M0",
    "changeset_running": "M0",
    "changeset_not_found": "M0",
    "changeset_target_changed": "M0",
    "undo_capacity_low": "M0",
    # FortiADC audits before and after changes
    "fortiadc_audit_unreadable": "U1b",
    # FortiOS identity and scope (1.0.16): users in use, URL filter entries, write account access group
    "fortios_reference_unknown": "E15",
    "fortios_webfilter_unbound": "E15",
    "fortios_webfilter_order": "E15",
    "fortios_webfilter_shadowed": "E15",
    "fortios_write_permission_required": "E15",
    "fortios_vdom_scope": "E15",
    "fortios_api_safeguard_expiry_unverified": "E15",
}

# NTP recovery detail for a clock step detected after the write
DETAIL_CODES = {"safeguard_late_clock_step": "AF5"}

# the action refusals that one-shot actions no longer use (the codes stay for the other operations)
ONESHOT_RETIRED_CODES = ("safeguard_margin_insufficient", "safeguard_no_rest_inverse", "profile_not_measured")
