"""The Cisco (IOS, IOS XE, NX-OS) branches of a change under the device safeguard (execute_change), with the management
accounts and logins that EOS shares.

The modules that import execute are imported on the first call."""

from __future__ import annotations

import netops_admin
from netops_admin import cisco_capture_profiles, engine, plugin_host
from netops_admin.errors import ANSWER_UNREADABLE, DEVICE_STATE_CHANGED, Rejected
from netops_admin.execute_values import PLAN_CHANGED


def waits_for_link(device, plan) -> bool:
    cisco = engine.cisco_port_settings
    return device.platform in cisco.PLATFORMS and cisco.waits_for_link(plan)


def observe_link(runtime, access, plan, device, due):
    cisco = engine.cisco_port_settings
    remaining = due - device.confirm_margin_seconds - runtime.monotonic()
    deadline = netops_admin.execute._Deadline(runtime, remaining, "the Cisco configuration readback deadline was reached")

    def start_link_poll():
        if deadline.left() <= 0:
            raise Rejected([deadline.expired], reason_codes=[ANSWER_UNREADABLE])
        deadline.tighten(runtime.monotonic() + cisco.LINK_SETTLE_SECONDS,
                         "the Cisco link readback deadline was reached")
        return lambda: deadline.poll(1, reserve=1)

    return engine.observed_state(plan, deadline.read(
        access, lambda check_access: cisco.observe(check_access, plan, start_link_poll=start_link_poll),
        floor=0))


def changes_identity(plan) -> bool:
    from netops_admin import cisco_accounts

    return cisco_accounts.FIELD in plan


def bounce_refusal(adapter, record, access, device, plan):
    """(journal step or None, reason, fields of the refusal) when an NX-OS bounce may not start."""
    from netops_admin import exec_nxos, oneshot

    if adapter is exec_nxos and record.get("kind") == "port-bounce":
        try:
            oneshot.recheck(access, device, adapter, plan)
        except Rejected as exc:
            return None, exc.reasons[0], dict(reason_codes=exc.reason_codes)
        except Exception as exc:
            return (("action_preflight_failed", type(exc).__name__), "could not recheck the port before the bounce",
                    dict(reason_code="state_unreadable"))
    return None


def runs_cycle(device, record, cycle_kinds) -> bool:
    from netops_admin import ios

    return (record.get("kind") == "port-bounce" and device.platform == "nxos"
            or record.get("kind") in cycle_kinds and device.platform in ios.PLATFORMS)


def run_cycle(runtime, adapter, access, record, plan, device, due, requested):
    if device.platform == "nxos":
        from netops_admin import exec_nxos

        return exec_nxos.run_bounce(runtime, adapter, access, record, plan, device, due)
    # port bounce and PoE cycle of an IOS or IOS XE port
    from netops_admin import ios_cycle

    return ios_cycle.run(runtime, adapter, access, record, plan, device, due)


def identity_recheck_failure(cisco_identity_change, runtime, adapter, access, device, record, plan):
    """The name of the error when the starting scope of the changed account no longer holds before the write."""
    from netops_admin import admin_accounts, cisco_accounts

    if cisco_identity_change:
        try:
            current = access.snapshot()
            cisco_accounts.plan_start(runtime, adapter, access, device, record, plan, current)
            if admin_accounts.verify(runtime, plan, current.encode(), "before")["result"] != "match":
                raise Rejected(["the Cisco identity starting scope changed"], reason_codes=[DEVICE_STATE_CHANGED])
        except Exception as exc:
            return type(exc).__name__
    return None


def recheck_before_write(adapter, access, device, plan) -> None:
    """A SPAN session and an SNMP access rule are checked again right before the write."""
    if (plan["table"] == cisco_capture_profiles.SPAN
            or engine.cisco_snmp_profile.vacm.manages(plan["platform"], plan["table"])):
        fresh = access.snapshot()
        if engine.verify(plan, fresh.encode("utf-8"), "before")["result"] != "match":
            raise Rejected([PLAN_CHANGED], reason_codes=["plan_changed"])
        adapter.plan_prechecks(access, device, dict(plan, prechecks=[]), fresh)


def write_spec(cisco_identity_change, access, spec, plan):
    from netops_admin import cisco_accounts

    return cisco_accounts.spec_for_write(access, spec, plan) if cisco_identity_change else spec


def require_accepted(cisco_identity_change, accepted, plan) -> None:
    if cisco_identity_change and accepted != len(plan["commands"]):
        raise Rejected(["the device did not acknowledge the Cisco identity change"], reason_codes=[ANSWER_UNREADABLE])


def accounts_after(runtime, adapter, access, device, record, plan, after_text):
    from netops_admin import cisco_accounts

    return cisco_accounts.plan_after(runtime, adapter, access, device, record, plan, after_text)


def journals_accounts(cisco_identity_change, record, accounts) -> bool:
    if cisco_identity_change:
        record["cisco_after"] = accounts
    return cisco_identity_change


def new_login(cisco_identity_change, runtime, access, device, plan, spec, after_text, due):
    """(step, step of a failure, reason of the return, the new logins) of a change of the management login."""
    from netops_admin import cisco_accounts

    if not (cisco_identity_change or device.platform in engine.cisco_port_settings.PLATFORMS
            and plan["table"] in engine.cisco_management_auth.TABLES):
        return None

    def fresh(reader):
        acs = plugin_host.family_layer("eos", "adapter.acs")
        check_subject = acs.family_cisco_change__new_login(plugin_host.as_api(reader), device, plan, after_text)
        if check_subject is NotImplemented:
            engine.cisco_management_auth.fresh_logins(reader, device.platform, plan, spec)
            check_subject = True
        if cisco_identity_change:
            cisco_accounts.fresh_check(reader, device.platform)
            if check_subject:
                cisco_accounts.fresh_subject(reader, spec, plan, after_text)

    def logins():
        netops_admin.execute._Deadline(runtime, min(30, due - device.confirm_margin_seconds - runtime.monotonic()),
                                       "new Cisco administrator login timed out").read(access, fresh, floor=0)

    return ("cisco_management_login_verified", "cisco_management_login_failed", "new administrator login unverified",
            logins)


def left_to_safeguard(plan):
    """(step, detail, reason) of a temporary SPAN session, which the device safeguard ends."""
    if plan["table"] == cisco_capture_profiles.SPAN and plan["op"] == "create":
        return ("span_session_verified", "temporary SPAN left to the device safeguard",
                cisco_capture_profiles.SPAN_COMPLETE)
    return None


def require_identity(cisco_identity_change, runtime, adapter, access, device, record, plan, text, when) -> None:
    from netops_admin import cisco_accounts

    if cisco_identity_change and not cisco_accounts.matches_after(runtime, adapter, access, device, record,
                                                                 plan, text):
        raise Rejected(["the verified Cisco identity changed %s confirmation" % when],
                       reason_codes=[DEVICE_STATE_CHANGED])
