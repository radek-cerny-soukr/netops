"""Cisco IOS, IOS XE and NX-OS steps of the plan verification."""

from __future__ import annotations

from netops_core.api import Rejected


def require_verifiable(plan) -> None:
    """Refuse a plan whose result a running configuration alone cannot show."""
    from ..plan import cisco_port_settings, cisco_snmp_profile

    if (isinstance(plan, dict) and plan.get("platform") in cisco_port_settings.PLATFORMS
            and plan.get("table") == cisco_snmp_profile.USER):
        raise Rejected(["a running configuration alone cannot verify a Cisco SNMPv3 user"],
                       reason_codes=["secret_readback_unverified"])


def batch_text(plan, text) -> str:
    from ..plan import ios

    if plan.get("ios_batch_step"):
        return ios.batch_snapshot(text, plan["firmware"], platform=plan["platform"])
    return text


def set_platform(plan, snapshot) -> None:
    from ..plan import ios

    if plan["platform"] in ios.PLATFORMS:
        snapshot.platform = plan["platform"]


def _port_settings(platform, table) -> bool:
    from ..plan import cisco_port_settings

    return platform in cisco_port_settings.PLATFORMS and table in cisco_port_settings.TABLES


def owns_entries(platform, table) -> bool:
    """Whether the port settings or the identity module reads the entries of the table."""
    from . import cisco_identity

    return _port_settings(platform, table) or cisco_identity.supports(platform, table)


def entries(platform, snapshot, table, key, entry_type):
    from ..plan import cisco_port_settings
    from . import cisco_identity

    module = cisco_port_settings if _port_settings(platform, table) else cisco_identity
    return module.entries(platform, snapshot, table, key, entry_type)


def effective_states(plan, actual, wanted) -> tuple:
    from ..plan import cisco_tracking_profiles

    if cisco_tracking_profiles.ios_vrrp(plan["platform"], plan["table"]):
        return (cisco_tracking_profiles.vrrp_effective_state(actual),
                cisco_tracking_profiles.vrrp_effective_state(wanted))
    return actual, wanted


def acl_sequence(plan, profile, actual, wanted, expect) -> tuple:
    """(observed state, differences) of a returned IPv4 ACL whose rules only have other sequence numbers."""
    from ..plan import ios

    if (plan["platform"] == "ios" and profile.table == ios.ios_acl.ACL and plan["key"].startswith("ipv4:")
            and expect == "before" and actual and wanted and actual != wanted
            and ios.ios_acl.same_order(actual, wanted)):
        # IOSv 15.9 returns the rules in order but can change the sequence numbers used for future edits.
        return wanted, ["IPv4 ACL rule sequence numbers differ from the original configuration"]
    return actual, []


def nat_vfr_differences(plan, snapshot, key, expect) -> list:
    from ..plan import cisco_edge_gateway

    nat_vfr = plan.get(cisco_edge_gateway.NAT_VFR_FIELD)
    if nat_vfr is not None and (cisco_edge_gateway.NAT_VFR in snapshot.interface_lines(key)) != nat_vfr[expect]:
        return ["the IOS NAT virtual reassembly state differs from the planned state"]
    return []


def nat_rest_digest(plan, snapshot, profile, key) -> str | None:
    """The rest digest of a NAT plan without the virtual reassembly line, None for any other plan."""
    from ..plan import cisco_edge_gateway, cisco_routing

    if plan.get(cisco_edge_gateway.NAT_VFR_FIELD) is None:
        return None
    return cisco_routing.digest(plan["platform"], snapshot, profile.table, key,
                                omit_path=("interface " + key, cisco_edge_gateway.NAT_VFR))


def expected_rest(plan, profile, expect) -> str | None:
    """The planned rest digest; a port-channel member plan records its own for the state after the change."""
    from ..plan import ios

    if plan["platform"] in ios.PLATFORMS and profile.table == ios.MEMBER_TABLE:
        if "member_digests" not in plan:
            return None
        if expect == "after":
            return plan["member_digests"]["rest_after"]
    return plan["rest_sha256"]
