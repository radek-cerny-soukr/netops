"""Firmware builds with live Admin evidence that the tested versions of an operation do not name.

The profiles list the release (``33.7.1.6``), while an ExtremeXOS device entry may state the full build it runs
(``33.7.1.6-patch1-11``, docs/admin-configuration.md); a Proxmox host reports its Debian point release (13.8).
A build of release/support-evidence.json with a live Admin record (``kind`` live, ``function.admin_profile``) was
therefore ``untested`` and ``admin_gate enforce`` refused the operation on the very switch it was verified on.

The tested versions of the profiles are part of the enrollment binding (enrollment.binding hashes every profile
file, release/enrollment_diff.py compares them), so a build added to a profile file would make every Admin device
enroll again after the upgrade. firmware_support compares the device with the union of the tested versions of the
operation and the builds below instead; the profile files stay unchanged.

Each entry is a build on which the operation (the table) has a live Admin record: the table that the record names
in ``function.admin_profile``, and the operations that its ``limits`` name as confirmed (apply with an independent
readback and undo, or a confirmed one-shot action). Refused, preview-only and setup steps add nothing. As in Core
(tested.VERIFIED_FIRMWARE), X435 and X440-G2 builds are keyed by the build and the universal hardware with the Switch
Engine banner (5320, 4220) by the System Type of show switch and the build.
"""
from __future__ import annotations

from netops_core import tested

X4XX = "33.7.1.6-patch1-11"                                 # X435-8P-4S, X440G2-12p-10G4
SW5320, SW4220 = tested.SWITCH_ENGINE_CORE_BUILDS          # (System Type, 33.7.1.6-patch1-32)

# (platform, table): builds; the comment names the record of release/support-evidence.json
BUILDS = {
    # x440-g2-aaa-and-dual-stack-vlan-1.0.18
    ("exos", "account"): (X4XX,),
    ("exos", "snmpv3-user"): (X4XX,),
    ("exos", "snmpv3-group"): (X4XX,),
    ("exos", "snmpv3-target"): (X4XX,),
    ("exos", "netlogin-mac"): (X4XX,),
    # x440-g2-aaa-and-dual-stack-vlan-1.0.18; 4220-aaa-and-startup-save-1.0.18
    ("exos", "radius-server"): (X4XX, SW4220),
    ("exos", "tacacs-server"): (X4XX, SW4220),
    # x440-g2-aaa-and-dual-stack-vlan-1.0.18; 5320-virtual-router-and-netlogin-1.0.18
    ("exos", "netlogin-port"): (X4XX, SW5320),
    # x440-g2-acl-and-services-1.0.18
    ("exos", "acl-policy"): (X4XX,),
    ("exos", "acl-attachment"): (X4XX,),
    ("exos", "elrp"): (X4XX,),
    ("exos", "syslog-target"): (X4XX,),
    ("exos", "stpd-port"): (X4XX,),
    ("exos", "ntp"): (X4XX,),
    ("exos", "ospf-area"): (X4XX,),
    # x440-g2-acl-and-services, -ipv4-vlan-and-ospf, -aaa-and-dual-stack-vlan-1.0.18; 4220-aaa-and-startup-save-1.0.18
    ("exos", "vlan"): (X4XX, SW4220),
    # x440-g2-layer2-topology-1.0.18
    ("exos", "mirror"): (X4XX,),
    ("exos", "lldp-voice"): (X4XX,),
    ("exos", "vlan-membership"): (X4XX,),
    # x440-g2-layer2-topology-1.0.18, x440-g2-routing-1.0.18
    ("exos", "mlag-peer"): (X4XX,),
    # x440-g2-routing-1.0.18
    ("exos", "iproute"): (X4XX,),
    ("exos", "vrrp"): (X4XX,),
    ("exos", "bootprelay"): (X4XX,),
    ("exos", "dhcp-server"): (X4XX,),
    # x440-g2-ipv4-vlan-and-ospf-1.0.18
    ("exos", "ospf"): (X4XX,),
    ("exos", "ospf-interface"): (X4XX,),
    # x440-g2-sntp-server-1.0.18; 5320-sntp-server-1.0.18
    ("exos", "sntp-server"): (X4XX, SW5320),
    # 5320-virtual-router-and-netlogin-1.0.18
    ("exos", "virtual-router"): (SW5320,),
    ("exos", "vr-vlan"): (SW5320,),
    # x435-empty-port-controls-1.0.18 (admin state, description; flood limit)
    ("exos", "ports"): (X4XX,),
    ("exos", "port-flood-limit"): (X4XX,),
    # x435-empty-port-jumbo-1.0.18 (per-port jumbo)
    ("exos", "port-link"): (X4XX,),
    # port-bounce-acceptance (X440-G2), x435-empty-port-controls-1.0.18 (X435), 4220-aaa-and-startup-save-1.0.18
    ("exos", "port-bounce"): (X4XX, SW4220),
    # poe-cycle-acceptance (X440-G2, X435)
    ("exos", "poe-cycle"): (X4XX,),
    # linux.admin.ip-address-1.0.18-proxmox (Proxmox VE on Debian 13.8)
    ("linux", "ip-address"): ("13.8",),
    # Profiles with measured false whose live Admin evidence is on record (docs/verified-support.md, profiles
    # awaiting live verification): only these builds count as tested; any other build stays untested with no
    # tested versions, as before.
    # extreme_exos.admin.stpd-vlan-port-x440-g2.1021 (X440G2-12p-10G4, 1.0.21: removal, addition, both undo
    # directions and an unconfirmed addition returned by UPM)
    ("exos", "stpd-vlan-port"): (X4XX,),
    # cisco_ios.admin.port-bounce-acceptance (IOSvL2, 1.0.14)
    ("ios", "port-bounce"): ("15.2(20200924:215240)",),
    # junos.admin.radius-target-create-undo (vJunos-switch, 1.0.16)
    ("junos", "radius-target"): ("26.2R1.7",),
    # fortiadc.admin.* (FortiADC-KVM, 1.0.16)
    **{("fortiadc", table): ("7.6.7 build0676",) for table in (
        "load-balance pool", "load-balance virtual-server/rollout", "log setting global_remote", "router static",
        "system dns", "system interface", "system snmp user", "system snmp user/lifecycle", "system time ntp")},
}

# (platform, table, operation): builds on which an operation that the profile does not count as measured
# (engine.build_plan: unmeasured_operation, untested with no tested versions) has live Admin evidence. Only this
# operation counts as tested on these builds (profiles.firmware_support with operation); the other operations of the
# table keep the tested versions of the profile and BUILDS. An IPsec update on FortiGate-60F 7.6.9 build3752
# (2026-12-10 and 2026-12-11, cli-script safeguard, independent readback by the check account): Phase 2 apply of
# proposal and DH groups, of pfs disable, undo of both and an expiry return after the loss of the check account (the
# selector returned; Admin blocked the device for a change outside the selector whose cause is not proven); Phase 1
# apply of proposal and DH groups with the pre-shared key unchanged, its undo and an expiry return. On FortiGate-VM
# with FortiOS 8.0.3 build0253 (2026-12-11, webhook safeguard with REST PUT, independent readback by a read-only
# account): Phase 2 apply and undo of proposal and DH groups (42635133, bfd63179) and an expiry return after the loss
# of the check account (772f6f7e, reverted without differences); Phase 1 apply and undo (4052827d, e2fed81f) and an
# expiry return (44fd1693) with the pre-shared key kept (checksum of the table equal to the state before). Any other
# build, other FortiOS 8.0.x included, stays untested.
LIVE_8_0_3 = "8.0.3 build0253"
OPERATION_BUILDS = {
    ("fortios", "vpn ipsec phase2-interface", "update"): ("7.6.9 build3752", LIVE_8_0_3),
    ("fortios", "vpn ipsec phase1-interface", "update"): ("7.6.9 build3752", LIVE_8_0_3),
}

# IP routing and VRRP (exos.l3_support: the IP attributes of a VLAN, iproute, vrrp): x440-g2-routing-1.0.18 (IPv4 and
# IPv6 routes, VRRP), x440-g2-ipv4-vlan-and-ospf-1.0.18 (IPv4 routed VLAN), x440-g2-aaa-and-dual-stack-vlan-1.0.18
# (dual-stack routed VLAN)
L3 = (X4XX,)


def versions(platform: str, table: str | None, listed) -> tuple:
    """The tested versions of an operation with the builds of its live Admin evidence (no entry is repeated)."""
    listed = tuple(listed)
    extra = BUILDS.get((platform, table), ()) if table is not None else ()
    return listed + tuple(item for item in extra if item not in listed)


def operation_versions(platform: str, table: str | None, operation: str | None) -> tuple:
    """The builds with live Admin evidence of one operation that its profile does not count as measured."""
    return tuple(OPERATION_BUILDS.get((platform, table, operation), ())) if table and operation else ()


def support(platform_name: str, firmware, listed, *, model=None, function: str = "this function") -> dict:
    """tested.support against listed plus extra builds. model is the System Type of an ExtremeXOS device: it selects
    the (model, build) entries only; the result names no model, as the plans always did (show version names none,
    execute._support_model adds the model to the reply)."""
    result = tested.support(platform_name, firmware, listed, model=model, function=function)
    return dict(result, model=None) if model is not None else result
