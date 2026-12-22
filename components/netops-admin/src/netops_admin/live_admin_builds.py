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

_SE = "exos"


def _x4xx_build():
    """Only the image declared for live X435 and X440-G2 operations qualifies."""
    build, = (row.build for row in tested.identities(_SE)
              if row.model is None and getattr(row.build, "purpose", None) == "live-admin-switch-engine-patch")
    return str(build)


X4XX = _x4xx_build()
SW5320, SW4220 = tested.SWITCH_ENGINE_CORE_BUILDS

# (platform, table): builds; the comment names the record of release/support-evidence.json
BUILDS = {
    # x440-g2-aaa-and-dual-stack-vlan-1.0.18
    (_SE, "account"): (X4XX,),
    (_SE, "snmpv3-user"): (X4XX,),
    (_SE, "snmpv3-group"): (X4XX,),
    (_SE, "snmpv3-target"): (X4XX,),
    (_SE, "netlogin-mac"): (X4XX,),
    # x440-g2-aaa-and-dual-stack-vlan-1.0.18; 4220-aaa-and-startup-save-1.0.18
    (_SE, "radius-server"): (X4XX, SW4220),
    (_SE, "tacacs-server"): (X4XX, SW4220),
    # x440-g2-aaa-and-dual-stack-vlan-1.0.18; 5320-virtual-router-and-netlogin-1.0.18
    (_SE, "netlogin-port"): (X4XX, SW5320),
    # x440-g2-acl-and-services-1.0.18
    (_SE, "acl-policy"): (X4XX,),
    (_SE, "acl-attachment"): (X4XX,),
    (_SE, "elrp"): (X4XX,),
    (_SE, "syslog-target"): (X4XX,),
    (_SE, "stpd-port"): (X4XX,),
    (_SE, "ntp"): (X4XX,),
    (_SE, "ospf-area"): (X4XX,),
    # x440-g2-acl-and-services, -ipv4-vlan-and-ospf, -aaa-and-dual-stack-vlan-1.0.18; 4220-aaa-and-startup-save-1.0.18
    (_SE, "vlan"): (X4XX, SW4220),
    # x440-g2-layer2-topology-1.0.18
    (_SE, "mirror"): (X4XX,),
    (_SE, "lldp-voice"): (X4XX,),
    (_SE, "vlan-membership"): (X4XX,),
    # x440-g2-layer2-topology-1.0.18, x440-g2-routing-1.0.18
    (_SE, "mlag-peer"): (X4XX,),
    # x440-g2-routing-1.0.18
    (_SE, "iproute"): (X4XX,),
    (_SE, "vrrp"): (X4XX,),
    (_SE, "bootprelay"): (X4XX,),
    (_SE, "dhcp-server"): (X4XX,),
    # x440-g2-ipv4-vlan-and-ospf-1.0.18
    (_SE, "ospf"): (X4XX,),
    (_SE, "ospf-interface"): (X4XX,),
    # x440-g2-sntp-server-1.0.18; 5320-sntp-server-1.0.18
    (_SE, "sntp-server"): (X4XX, SW5320),
    # 5320-virtual-router-and-netlogin-1.0.18
    (_SE, "virtual-router"): (SW5320,),
    (_SE, "vr-vlan"): (SW5320,),
    # x435-empty-port-controls-1.0.18 (admin state, description; flood limit)
    (_SE, "ports"): (X4XX,),
    (_SE, "port-flood-limit"): (X4XX,),
    # x435-empty-port-jumbo-1.0.18 (per-port jumbo)
    (_SE, "port-link"): (X4XX,),
    # port-bounce-acceptance (X440-G2), x435-empty-port-controls-1.0.18 (X435), 4220-aaa-and-startup-save-1.0.18
    (_SE, "port-bounce"): (X4XX, SW4220),
    # poe-cycle-acceptance (X440-G2, X435)
    (_SE, "poe-cycle"): (X4XX,),
    # linux.admin.ip-address-1.0.18-proxmox (Proxmox VE on Debian 13.8)
    ("linux", "ip-address"): ("13.8",),
    # Profiles with measured false whose live Admin evidence is on record (docs/verified-support.md, profiles
    # awaiting live verification): only these builds count as tested; any other build stays untested with no
    # tested versions, as before.
    # exos.admin.stpd-vlan-port-x440-g2.1021 (X440G2-12p-10G4, 1.0.21: removal, addition, both undo
    # directions and an unconfirmed addition returned by UPM)
    (_SE, "stpd-vlan-port"): (X4XX,),
    # cisco_ios.admin.port-bounce-acceptance (IOSvL2, 1.0.14)
    ("ios", "port-bounce"): ("15.2(20200924:215240)",),
    # junos.admin.radius-target-create-undo (vJunos-switch, 1.0.16)
    ("junos", "radius-target"): ("26.2R1.7",),
}

# Builds with live Admin evidence of a native plugin family (Fortinet) are declared by the plugin, not here: Core
# tested.identities answers for the function "admin_profile:<table>" (the builds of a table, like BUILDS) and
# "admin_profile:<table>:<operation>" (an operation that the profile does not count as measured, such as the IPsec
# updates; only this operation counts as tested on these builds, profiles.firmware_support with operation; the
# other operations of the table keep the tested versions of the profile). Any other build stays untested.

# IP routing and VRRP (exos.l3_support: the IP attributes of a VLAN, iproute, vrrp): x440-g2-routing-1.0.18 (IPv4 and
# IPv6 routes, VRRP), x440-g2-ipv4-vlan-and-ospf-1.0.18 (IPv4 routed VLAN), x440-g2-aaa-and-dual-stack-vlan-1.0.18
# (dual-stack routed VLAN)
L3 = (X4XX,)


def _declared(platform: str, function: str) -> tuple:
    """The builds that a plugin declares for one Admin function (podpora-api): a build or a (model, build)."""
    # The map of Admin platforms to Core OS names comes from profiles (the Admin gate admits platforms there only);
    # profiles imports this module, so the import waits for the call.
    from netops_admin.profiles import admin_os
    return tuple(row.build if row.model is None else (row.model, row.build)
                 for row in tested.identities(admin_os(platform), function))


def versions(platform: str, table: str | None, listed) -> tuple:
    """The tested versions of an operation with the builds of its live Admin evidence (no entry is repeated)."""
    listed = tuple(listed)
    extra = (BUILDS.get((platform, table)) or _declared(platform, "admin_profile:" + table)) if table is not None else ()
    return listed + tuple(item for item in extra if item not in listed)


def operation_versions(platform: str, table: str | None, operation: str | None) -> tuple:
    """The builds with live Admin evidence of one operation that its profile does not count as measured."""
    return _declared(platform, "admin_profile:%s:%s" % (table, operation)) if table and operation else ()


def support(platform_name: str, firmware, listed, *, model=None, function: str = "this function") -> dict:
    """tested.support against listed plus extra builds. model is the System Type of an ExtremeXOS device: it selects
    the (model, build) entries only; the result names no model, as the plans always did (show version names none,
    execute._support_model adds the model to the reply)."""
    result = tested.support(platform_name, firmware, listed, model=model, function=function)
    return dict(result, model=None) if model is not None else result
