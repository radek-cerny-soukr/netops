"""Cisco decisions and tool descriptions for Admin changesets, CLI and MCP."""

from netops_core.changeset import check_trunk_addition as changeset_model__check_trunk_addition


def changeset_model__eligibility(device, item):
    from ..plan import ios_services

    return device.platform == "iosxe" and item.table in ios_services.TABLES


def trunk_platforms():
    from ..plan import ios

    return ios.PLATFORMS


def handles_trunk(platform):
    return platform in trunk_platforms()


def cli__CYCLE_FAMILIES():
    from . import family_cisco_cli

    return family_cisco_cli


def cli___operate(platform):
    from ..plan import ios

    if platform == "nxos":
        from . import exec_nxos as cycle_adapter
    elif platform in ios.PLATFORMS:
        from . import ios_cycle as cycle_adapter
    else:
        return None
    return cycle_adapter


def cli___main(args, *, emit, exit_not_confirmed):
    """Return the command exit code, or None for a command handled by the role."""
    if args.command == "backup-nxos":
        from . import backup_nxos
        emit(backup_nxos.run(args.host, args.port, args.login, args.ssh_host_key, args.directory, args.keep,
                              args.confirm, status=args.status))
        return 0
    if args.command == "backup-xe":
        from . import backup_xe
        result = backup_xe.run(args.host, args.port, args.login, args.ssh_sha256, args.directory, args.keep,
                               args.confirm, legacy=args.legacy_ssh)
        emit(result)
        return 0 if result.get("retention_ok", True) else exit_not_confirmed
    if args.command == "backup-xe-status":
        from . import backup_xe
        result = backup_xe.status(args.host, args.port, args.directory)
        emit(result)
        return 0 if result["result"] == "confirmed" else exit_not_confirmed
    if args.command == "backup-unseal":
        if args.platform == "xe":
            from . import backup_xe as backup
        elif args.platform == "nxos":
            from . import backup_nxos as backup
        elif args.platform == "ios":
            from . import backup_ios as backup
        else:
            return None
        emit(backup.unseal(args.input, args.output))
        return 0
    if args.command == "backup-ios":
        from . import backup_ios
        result = backup_ios.run(args.host, args.port, args.login, args.ssh_sha256, args.directory,
                                args.keep, args.confirm, legacy=args.legacy_ssh)
        emit(result)
        return exit_not_confirmed if result.get("retention_ok") is False else 0
    if args.command == "backup-ios-status":
        from . import backup_ios
        result = backup_ios.status(args.host, args.port, args.directory)
        emit(result)
        return exit_not_confirmed if result["result"] == "missing" else 0


live_admin_builds__BUILDS = {
    # cisco_ios.admin.port-bounce-acceptance (IOSvL2, 1.0.14)
    ("ios", "port-bounce"): ("15.2(20200924:215240)",),
}


mcp_server__CYCLE_FAMILIES = cli__CYCLE_FAMILIES


def mcp_server__summary(record, plan, cycle_kinds):
    from ..plan import ios

    return ({"operation": record["kind"], "cycle": record.get("cycle")}
            if plan.get("platform") in ios.PLATFORMS and record.get("kind") in cycle_kinds else {})


def cycle_modules():
    from . import family_cisco_cli

    return family_cisco_cli.cycle_modules()


def mcp_server___cycle(platform, module):
    from ..plan import ios

    if platform in ios.PLATFORMS:
        from . import ios_cycle
        module = ios_cycle
    return module


def cycle_fallback(platform, body):
    from ..plan import ios

    if platform in ios.PLATFORMS:
        from . import ios_cycle
        action = next((action for action, name in ios_cycle.TABLES.items() if name == body["table"]), None)
        return (ios_cycle, action) if action else (None, None)


mcp_server__INSTRUCTIONS = "the IOS and IOS XE VLAN database"
mcp_server__CHANGESET_PREVIEW_DESCRIPTION = "Cisco checkpoints and upgrades"


mcp_server__admin_apply = {
    "refresh": (
        "Cisco BGP soft refresh returns refresh-sent when dispatch is verified "
        "and completion remains unverified. "
    ),
    "switches": (
        "IOS and IOS XE switches: "
        "endpoint_impact must name key exactly after the person "
        "accepts interruption of clients, phones or APs on an occupied port or trunk, and for every change of the "
        "switchport mode or trunk membership. For trunk mode set "
        "trunk-encapsulation=dot1q too. VLAN lifecycle uses table vlan, numeric key and name; its preview names "
        "the compensating return and requirement to recover after process/path loss. Cisco management-vty and "
        "management-ssh require a fresh privileged SSH login before confirming. IOS and IOS XE port-reauthentication "
        "and vty-session use op clear, empty changes, and endpoint_impact equal to the exact port or VTY key. "
        "Cisco local-account uses password-ref for create and update. Create also needs a privilege on IOS or IOS XE "
        "or a role on NX-OS. Delete takes empty changes. Both Admin identities are protected. "
        "NX-OS management-role and management-aaa "
        "manage a scoped custom role and the default login policy. "
    ),
    "snmp_user": (
        "Cisco snmpv3-user uses create with group and the auth-pwd-ref and priv-pwd-ref vault slots, or delete "
        "with empty changes. Both operations are verified with show snmp user. "
    ),
    "snmp_view": (
        "IOS XE snmp-view changes contain included and excluded OID lists. IOS XE snmpv3-group updates "
        "read-view, write-view, notify-view or level. Pass endpoint_impact equal to the view key when an "
        "Admin or protected SNMP user depends on the view. Cisco IOS XE SNMPv3 user key and group updates are refused. "
    ),
    "cycles": (
        "On EOS, Junos, IOS and IOS XE, use table port-bounce for a port bounce; for a PoE cycle, use inline-power on "
        "EOS and Junos or poe-cycle on IOS and IOS XE. "
    ),
    "checkpoints": (
        "Cisco checkpoints use table=cisco-checkpoint, op=checkpoint, a checkpoint name as key, and changes.operation "
        "set to create, restore or delete. Restore requires changes.console=verified and changes.rollback-checkpoint "
        "naming a separate checkpoint of the current running configuration. Restore and delete require endpoint_impact. "
    ),
    "batch": (
        "The same requirement applies to IOS and IOS XE batches. "
    ),
}


mcp_server__admin_preview = {
    "impact": (
        "An explicit NX-OS impact check uses the installer. "
    ),
    "snmp_view": (
        "IOS XE snmp-view accepts included and excluded subtree lists. IOS XE snmpv3-group accepts read-view, "
        "write-view, notify-view and level (priv, auth or noauth). A view used by an Admin or protected SNMP "
        "user requires endpoint_impact equal to its key. IOS XE SNMPv3 user key and group updates are refused. "
    ),
    "profiles": (
        "NX-OS op=clear accepts port-counters (key Ethernet<slot/port>), mac-address-table (one MAC or "
        "interface:Ethernet<slot/port>, dynamic entries only), ip-arp (one IPv4 address) and ipv6-neighbor (one IPv6 "
        "address, optional changes.interface); an address needs changes.vrf (default: default, never all or "
        "management). Cisco IOS, IOS XE and NX-OS routing configuration profiles use separately approved plans. "
        "Create an IPv4 prefix-list before its route-map and the route-map before its attachment to a neighbor or "
        "routed interface. Cisco bgp-neighbor-refresh is a clear for one configured IPv4 unicast peer. Set "
        "changes={\"mode\": \"soft-in\"} and endpoint_impact to the peer address. "
        "Cisco forwarding profiles cover QoS, IGMP snooping, static ARP/MAC, BFD and local temporary SPAN. "
        "IOS XE table packet-capture uses op=clear, one isolated inventory port as key and endpoint_impact, "
        "and changes.source, destination, protocol (tcp or udp), source-port and destination-port. The PCAP stays on the switch "
        "and is removed automatically. Readback reports only the packet count and file size. "
        "Cisco maintenance supports cisco-checkpoint, cisco-boot and nxos-feature. "
        "Table=cisco-upgrade, op=upgrade, key=local image path, changes.checksum, changes.console=verified and "
        "endpoint_impact=key produce a preflight-only plan for an opted-in Cisco device. "
        "On NX-OS, set changes.impact-check=run in a separate preview request to run the optional compatibility check. "
        "On some platforms or releases it can leave the installer busy until reload. "
        "Autonomous IOS AP and Catalyst 9800 profiles use normal create, update and delete requests within their scope. "
    ),
    "batch": (
        "The same requirement applies to IOS and IOS XE batches. "
        "An IOS XE batch containing an NTP, syslog or DNS profile changes running configuration only. "
    ),
}
