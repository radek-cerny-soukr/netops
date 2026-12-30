"""Admin bindings to the registered Unleashed and ZoneFlex layers."""

from __future__ import annotations

from netops_admin import plugin_host

_profiles = plugin_host.family_layer("ruckus", "plan.profile_rules_ruckus")
_verify = plugin_host.family_layer("ruckus", "plan.verify_ruckus")
_return = plugin_host.family_layer("ruckus", "adapter.return_ruckus")

E23_ATTRIBUTES = _profiles.E23_ATTRIBUTES
RUCKUS_PROFILE_CONTRACTS = _profiles.RUCKUS_PROFILE_CONTRACTS
ZONEFLEX_KIND = plugin_host.family_layer("ruckus_zoneflex", "plan.zoneflex_admin").KIND

secret_tag_key_applies = plugin_host.family_layer("ruckus", "adapter.device_access_ruckus").secret_tag_key_applies
_ruckus_wlan_without_security = _verify.wlan_without_security
matches_legacy_ruckus_approval = _verify.matches_legacy_ruckus_approval
_ruckus_relay_missing = _return.relay_missing
_defer_ruckus_relay_compensation = _return.defer_relay_compensation


def planning():
    """The Unleashed plan adapter, with its management, radio and ruckus_users tables."""
    return plugin_host.ru_layer("plan.ruckus")


def execution():
    """The Unleashed execution adapter; always the same object, as execute compares adapters by identity."""
    return plugin_host.ru_layer("adapter.exec_ruckus")


def zoneflex_execution():
    """The module with the ZoneFlex apply, preview, undo, preview_undo, recover and enroll."""
    from netops_admin import profiles

    module = plugin_host.ru_layer("adapter.zoneflex_execution")
    module.provide_profiles(profiles._role_directory())  # the JSON profiles stay in the Admin
    return module


# Resolve the role's adapter at call time, just as the snapshot and prompt bindings do.
_ruckus_relay_update = lambda adapter, plan: _return.relay_update(adapter, plan, execution())
