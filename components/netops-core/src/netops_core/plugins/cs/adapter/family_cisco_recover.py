"""The Cisco (IOS, IOS XE, NX-OS) steps of the Admin recover.

The other Cisco modules are imported on the first call."""

from __future__ import annotations

from netops_core.api import AccessError, ADMIN_CONFIGURATION_INVALID, Rejected
from netops_core.domain import Role
from netops_core.host import current_host


def _recover_capture(runtime, device, record, steps):
    from ..plan import cisco_capture_profiles

    host = current_host(Role.ADMIN)
    execute = host.execute
    try:
        plan = execute.stored_plan(runtime, record)
        target = cisco_capture_profiles.capture_from_plan(plan)
        if device.protected_device or target.key not in device.isolated_diagnostic_ports:
            raise Rejected(["the isolated capture port is no longer designated"],
                           reason_codes=[ADMIN_CONFIGURATION_INVALID])
        with host.access.operation(runtime.access_factory(device)) as access:
            # The interrupted capture can itself appear in running-config. Verify its scoped ownership during cleanup.
            runtime.sleep(cisco_capture_profiles.CAPTURE_SECONDS + 1)
            cisco_capture_profiles.cleanup_capture(access, execute.spec(record), target, verify_owner=True,
                                                   file_attempted="capture_export_started" in steps)
    except (Rejected, host.access.AccessError, AccessError, TimeoutError):
        return execute.finish(runtime, record, "unknown", "interrupted capture cleanup could not be verified")
    execute.step(runtime, record, "capture_cleanup_verified")
    return execute.finish(runtime, record, "reverted", "interrupted capture artifacts removed")


def snmp_user(record):
    from ..plan import cisco_snmp_profile

    return record["plan"]["table"] == cisco_snmp_profile.USER


def recover_snmp_user(runtime, device, record):
    from ..plan import cisco_snmp_profile

    return cisco_snmp_profile.recover_user(runtime, device, record)


def capture_unfinished(plan, steps):
    from ..plan import cisco_capture_profiles

    return plan["table"] == cisco_capture_profiles.EPC and "postcheck_passed" not in steps


def refresh_sent(plan, steps):
    from ..plan import cisco_bgp_profiles, cisco_routing

    return bool(plan["table"] == cisco_bgp_profiles.REFRESH and plan["platform"] in cisco_routing.PLATFORMS
                and steps.intersection(("bgp_refresh_sent", "postcheck_passed")))


def channel_access(access, device, plan):
    from ..plan import iosxe_wlc_profiles

    return iosxe_wlc_profiles.channel_access(access, device, plan["table"], plan["key"])


def account_plan(plan):
    from ..plan import cisco_accounts

    return cisco_accounts.FIELD in plan


def account_after(runtime, adapter, access, device, record, plan, text, steps, unverified):
    """The changed management account is on its after side and its login works."""
    from ..plan import cisco_accounts, cisco_management_auth

    is_after = (cisco_accounts.matches_after(runtime, adapter, access, device, record, plan, text)
                and "cisco_management_login_verified" in steps)
    if is_after and "confirm_start" in steps and not unverified:
        host = current_host(Role.ADMIN)
        if not host.admin_accounts.family_cisco_recover__account_after(access, device, plan, text):
            cisco_management_auth.fresh_logins(access, device.platform, plan, host.execute.spec(record))
        cisco_accounts.fresh_check(access, device.platform)
    return is_after


def bounce_confirmed(device, record, steps):
    return device.platform == "nxos" and record.get("kind") == "port-bounce" and "confirm_start" in steps


def recover_bounce(runtime, adapter, access, record, plan, is_before):
    from . import exec_nxos

    return exec_nxos.recover_bounce(runtime, adapter, access, record, plan, is_before)


def cycle(device, record, cycle_kinds):
    return device.platform == "iosxe" and record.get("kind") in cycle_kinds


def recover_cycle(runtime, access, record, is_before, steps):
    from . import ios_cycle

    return ios_cycle.recover_return(runtime, access, record, is_before, steps)
