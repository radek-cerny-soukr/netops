"""The Cisco (IOS, IOS XE, NX-OS) steps of the Admin recover.

The modules that import execute are imported on the first call."""

from __future__ import annotations

import netops_admin
from netops_admin import cisco_bgp_profiles, cisco_capture_profiles, cisco_routing, iosxe_wlc_profiles
from netops_admin import engine, eos_identity
from netops_admin.errors import ADMIN_CONFIGURATION_INVALID, Rejected


def _recover_capture(runtime, device, record, steps):
    from netops_admin.access import AccessError, operation

    try:
        plan = netops_admin.execute._stored_plan(runtime, record)
        target = cisco_capture_profiles.capture_from_plan(plan)
        if device.protected_device or target.key not in device.isolated_diagnostic_ports:
            raise Rejected(["the isolated capture port is no longer designated"],
                           reason_codes=[ADMIN_CONFIGURATION_INVALID])
        with operation(runtime.access_factory(device)) as access:
            # The interrupted capture can itself appear in running-config. Verify its scoped ownership during cleanup.
            runtime.sleep(cisco_capture_profiles.CAPTURE_SECONDS + 1)
            cisco_capture_profiles.cleanup_capture(access, netops_admin.execute._spec(record), target, verify_owner=True,
                                                   file_attempted="capture_export_started" in steps)
    except (Rejected, AccessError, TimeoutError):
        return netops_admin.execute._finish(runtime, record, "unknown", "interrupted capture cleanup could not be verified")
    netops_admin.execute._step(runtime, record, "capture_cleanup_verified")
    return netops_admin.execute._finish(runtime, record, "reverted", "interrupted capture artifacts removed")


def snmp_user(record):
    return record["plan"]["table"] == engine.cisco_snmp_profile.USER


def recover_snmp_user(runtime, device, record):
    return engine.cisco_snmp_profile.recover_user(runtime, device, record)


def capture_unfinished(plan, steps):
    return plan["table"] == cisco_capture_profiles.EPC and "postcheck_passed" not in steps


def refresh_sent(plan, steps):
    return bool(plan["table"] == cisco_bgp_profiles.REFRESH and plan["platform"] in cisco_routing.PLATFORMS
                and steps.intersection(("bgp_refresh_sent", "postcheck_passed")))


def channel_access(access, device, plan):
    return iosxe_wlc_profiles.channel_access(access, device, plan["table"], plan["key"])


def account_plan(plan):
    from netops_admin import cisco_accounts

    return cisco_accounts.FIELD in plan


def account_after(runtime, adapter, access, device, record, plan, text, steps, unverified):
    """The changed management account is on its after side and its login works."""
    from netops_admin import cisco_accounts

    is_after = (cisco_accounts.matches_after(runtime, adapter, access, device, record, plan, text)
                and "cisco_management_login_verified" in steps)
    if is_after and "confirm_start" in steps and not unverified:
        if device.platform == "eos":
            if not eos_identity.verify_remote_logins(access, plan, text):
                eos_identity.fresh_logins(access)
        else:
            engine.cisco_management_auth.fresh_logins(access, device.platform, plan, netops_admin.execute._spec(record))
        cisco_accounts.fresh_check(access, device.platform)
    return is_after


def bounce_confirmed(device, record, steps):
    return device.platform == "nxos" and record.get("kind") == "port-bounce" and "confirm_start" in steps


def recover_bounce(runtime, adapter, access, record, plan, is_before):
    from netops_admin import exec_nxos

    return exec_nxos.recover_bounce(runtime, adapter, access, record, plan, is_before)


def cycle(device, record, cycle_kinds):
    return device.platform == "iosxe" and record.get("kind") in cycle_kinds


def recover_cycle(runtime, access, record, is_before, steps):
    from netops_admin import ios_cycle

    return ios_cycle.recover_return(runtime, access, record, is_before, steps)
