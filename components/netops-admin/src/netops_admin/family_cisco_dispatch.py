"""IOS, IOS XE and NX-OS part of the Admin dispatch: the adapters, the kinds and the enrollment timer.

The shared parts call these functions at the place of each condition, for every platform. The operation modules are
imported on use, as execute_values reads the constants when it is imported."""

from __future__ import annotations

from netops_admin import cisco_capture_profiles

# IOL-L2 XE enrollment took 219.3 s with a 180 s timer. Allow a full minute for completion and polling,
# including a five-second window for the last SSH read.
IOS_ENROLLMENT_EXPIRY_RESERVE_SECONDS = 60
# IOSv 15.9(3)M12 can return the probe before Admin has time for both the snapshot and final timer read.
IOS_ENROLLMENT_RESERVE_BY_FIRMWARE = {"15.9(3)M12": 90}
IOS_ENROLLMENT_FINAL_READ_SECONDS = 5
# The device ends the enrollment timer on its own clock, which may run slower than nominal (an IOSvL2 node on a loaded
# GNS3 VM ran 7.5-9 % slow, its timer starting after the installation). Admin therefore follows the state the device
# reports (show archive config rollback timer) for up to one more full timer past the nominal end (with the reserve
# that is about twice the timer plus a minute from the request); a timer still pending then stays a failure.
IOS_ENROLLMENT_TIMER_WAITS = 2
IOS_ENROLLMENT_FORCED = "revert_timer_forced"
BGP_REFRESH_SENT = "BGP refresh request sent"
# The end of a monitor session capture, which the expiry of the timer returns.
EXPIRY_ONLY_REASONS = (cisco_capture_profiles.SPAN_COMPLETE,)
# a save keeps the reason code it had before every apply required the approved preview
SAVE_PREVIEW_REQUIRED = {"nxos": "nxos_save_preview_required",
                         "ios": "ios_save_preview_required", "iosxe": "ios_save_preview_required"}


def adapters():
    from netops_admin import exec_ios, exec_nxos

    return {"ios": exec_ios, "iosxe": exec_ios, "nxos": exec_nxos}


def vlan_adapter(platform, table):
    """The adapter of the VLAN database, None for another operation."""
    if platform in ("ios", "iosxe") and table == "vlan":
        from netops_admin import exec_ios_vlan
        return exec_ios_vlan
    return None


def nxos_clear_kinds():
    from netops_admin import nxos_clear

    return {"nxos": nxos_clear.KIND}


def ios_clear_kinds():
    from netops_admin import ios

    return dict.fromkeys(ios.PLATFORMS, "ios-clear")


def save_kinds():
    from netops_admin import ios, ios_save, nxos

    return {"nxos": nxos.SAVE_KIND, **dict.fromkeys(ios.PLATFORMS, ios_save.KIND)}


def irreversible_kinds():
    from netops_admin import cisco_restore

    return (cisco_restore.TABLE,)


def finalize_accounts(runtime, record, result):
    """Accept the accounts of a confirmed account change as the new baseline."""
    from netops_admin import cisco_accounts

    if result == "confirmed" and cisco_accounts.FIELD in record.get("plan", {}):
        cisco_accounts.finalize(runtime, runtime.config.devices[record["device"]], record["cisco_after"])
