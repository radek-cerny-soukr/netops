"""Fixed, read-only Fabric Engine ACLI queries."""

from types import MappingProxyType

from .model import NO_SLOTS, Query, Slot

PORT = {"interface": Slot("interfaces", "fabric_engine_port")}
VLAN = {"vlan_id": Slot(None, "fabric_engine_vlan")}
MLT = {"mlt_id": Slot(None, "fabric_engine_mlt")}
VRF = {"vrf": Slot("vrfs", "fabric_engine_vrf")}
ACCOUNT = {"account": Slot(None, "fabric_engine_account")}
HOST = {"host_id": Slot(None, "fabric_engine_syslog_host")}

SNAPSHOT_QUERIES = frozenset({"snapshot", "snapshot_vlan"})
PRIVILEGED_QUERIES = SNAPSHOT_QUERIES | {
    "boot_choice", "boot_flags", "system_software", "ntp", "ntp_servers", "ntp_statistics",
    "ssh_global", "ssh_sessions",
}

QUERIES = MappingProxyType({
    "version": Query("show sys-info | include SysDescr", NO_SLOTS,
        "Fabric Engine system identity and running version."),
    "software": Query("show software", NO_SLOTS,
        "Installed software images and commit state."),
    "system_software": Query("show sys software", NO_SLOTS,
        "System software inventory."),
    "software_detail": Query("show software detail", NO_SLOTS,
        "Detailed software release inventory."),
    "boot_choice": Query("show boot config choice", NO_SLOTS,
        "Boot configuration file choices."),
    "boot_flags": Query("show boot config flags | include enhancedsecure", NO_SLOTS,
        "Enhanced-security boot flag."),
    "snapshot": Query("show running-config | no-more", NO_SLOTS,
        "Running configuration as typed JSON Lines with secret values masked.", high_volume=True),
    "snapshot_vlan": Query("show running-config module vlan | no-more", NO_SLOTS,
        "Running VLAN configuration as typed JSON Lines with secret values masked."),
    "ports": Query("show interfaces gigabitethernet", NO_SLOTS,
        "Gigabit Ethernet inventory.", high_volume=True),
    "port_l1": Query("show interfaces gigabitethernet l1-config {interface}", PORT,
        "Physical port negotiation and link settings."),
    "port_state": Query("show interfaces gigabitethernet state", NO_SLOTS,
        "Physical port administrative and operational state.", high_volume=True),
    "port_name": Query("show interfaces gigabitethernet name {interface}", PORT,
        "Physical port name and operating parameters."),
    "port_errors": Query("show interfaces gigabitethernet error {interface}", PORT,
        "Physical port Ethernet error counters."),
    "port_statistics": Query("show interfaces gigabitethernet statistics verbose {interface}", PORT,
        "Physical port detailed traffic counters."),
    "port_autosense": Query("show interfaces gigabitethernet auto-sense {interface}", PORT,
        "Physical port Auto-sense state."),
    "port_vlan": Query("show interfaces gigabitethernet vlan {interface}", PORT,
        "Physical port tagging, PVID and VLAN membership."),
    "vlan_summary": Query("show vlan basic {vlan_id}", VLAN,
        "VLAN identity and type, including SPBM backbone VLANs. For this query, empty output means "
        "a recognized table has no rows, or the switch reports that the selected VLAN is absent.", optional_slots={"vlan_id"}, empty_allowed=True),
    "vlan_advanced": Query("show vlan advance {vlan_id}", VLAN,
        "Advanced VLAN status. For this query, empty output means "
        "a recognized table has no rows and any reported count agrees.", empty_allowed=True),
    "vlan_members": Query("show vlan members {vlan_id}", VLAN,
        "VLAN membership. For this query, empty output means "
        "a recognized table has no rows and any reported count agrees.", optional_slots={"vlan_id"}, empty_allowed=True),
    "vlan_members_port": Query("show vlan members port {interface}", PORT,
        "VLAN membership for a physical port."),
    "mac_table": Query("show vlan mac-address-entry {vlan_id}", VLAN,
        "VLAN forwarding database, with remote tunnel names. For this query, empty output means "
        "the single display-count footer confirms zero displayed entries.", optional_slots={"vlan_id"}, empty_allowed=True, high_volume=True),
    "mac_table_backbone": Query("show vlan mac-address-entry spbm-tunnel-as-mac", NO_SLOTS,
        "VLAN forwarding database with remote backbone MACs. For this query, empty output means "
        "the single display-count footer confirms zero displayed entries.", empty_allowed=True, high_volume=True),
    "mac_table_backbone_vlan": Query("show vlan mac-address-entry {vlan_id} spbm-tunnel-as-mac", VLAN,
        "Backbone MAC forwarding entries in one VLAN. For this query, empty output means "
        "the single display-count footer confirms zero displayed entries.", empty_allowed=True, high_volume=True),
    "mac_table_remote": Query("show vlan remote-mac-table {vlan_id}", VLAN,
        "Remote C-VLAN forwarding entries. For this query, empty output means "
        "a recognized table has no rows and any reported count agrees.", empty_allowed=True),
    "isid_mac_table": Query("show i-sid mac-address-entry", NO_SLOTS,
        "I-SID forwarding entries for Flex UNI and ELAN. For this query, empty output means "
        "a recognized table has no rows and any reported count agrees.", empty_allowed=True, high_volume=True),
    "arp": Query("show ip arp", NO_SLOTS,
        "IPv4 ARP entries. For this query, empty output means "
        "a verified routing-instance section reports zero matching entries.", empty_allowed=True),
    "arp_vrf": Query("show ip arp vrf {vrf}", VRF,
        "IPv4 ARP entries in one VRF. For this query, empty output means "
        "a verified routing-instance section reports zero matching entries.", empty_allowed=True),
    "lldp_neighbors": Query("show lldp neighbor", NO_SLOTS,
        "Learned LLDP neighbors. For this query, empty output means "
        "the neighbor count confirms zero entries.", empty_allowed=True),
    "lldp_neighbors_port": Query("show lldp neighbor port {interface}", PORT,
        "Learned LLDP neighbors on a physical port. For this query, empty output means "
        "the neighbor count confirms zero entries.", empty_allowed=True),
    "lag": Query("show mlt {mlt_id}", MLT,
        "MLT and SMLT groups. For this query, empty output means "
        "a recognized table has no rows, or the switch reports that the selected MLT is absent.", optional_slots={"mlt_id"}, empty_allowed=True),
    "lacp_actor_admin": Query("show lacp actor-admin interface gigabitethernet {interface}", PORT,
        "LACP actor administrative configuration."),
    "lacp_statistics": Query("show interfaces gigabitethernet statistics lacp {interface}", PORT,
        "Physical port LACP counters. For this query, empty output means "
        "a recognized table has no rows and any reported count agrees.", empty_allowed=True),
    "lacp_actor": Query("show lacp actor-oper interface", NO_SLOTS,
        "Local LACP operational state. For this query, empty output means "
        "a recognized table has no rows and any reported count agrees.", empty_allowed=True),
    "lacp_actor_port": Query("show lacp actor-oper interface gigabitethernet {interface}", PORT,
        "Local LACP operational state on a physical port. For this query, empty output means "
        "a recognized table has no rows and any reported count agrees.", empty_allowed=True),
    "lacp_partner": Query("show lacp partner-oper interface", NO_SLOTS,
        "Partner LACP operational state. For this query, empty output means "
        "a recognized table has no rows and any reported count agrees.", empty_allowed=True),
    "lacp_partner_port": Query("show lacp partner-oper interface gigabitethernet {interface}", PORT,
        "Partner LACP operational state on a physical port. For this query, empty output means "
        "a recognized table has no rows and any reported count agrees.", empty_allowed=True),
    "vist": Query("show virtual-ist", NO_SLOTS,
        "Virtual IST state. For this query, empty output means "
        "a recognized table has no rows and any reported count agrees.", empty_allowed=True),
    "vist_statistics": Query("show virtual-ist stat", NO_SLOTS,
        "Virtual IST counters. For this query, empty output means "
        "a recognized table has no rows and any reported count agrees.", empty_allowed=True),
    "spbm": Query("show spbm", NO_SLOTS,
        "Global SPBM parameters."),
    "isis": Query("show isis", NO_SLOTS,
        "IS-IS global status."),
    "isis_interfaces": Query("show isis interface", NO_SLOTS,
        "IS-IS interface status."),
    "isis_spbm": Query("show isis spbm", NO_SLOTS,
        "IS-IS SPBM configuration."),
    "isis_neighbors": Query("show isis adjacencies", NO_SLOTS,
        "IS-IS adjacencies. For this query, empty output means "
        "a recognized table has no rows and any reported count agrees.", empty_allowed=True),
    "isis_lsdb": Query("show isis lsdb", NO_SLOTS,
        "IS-IS link state database.", high_volume=True),
    "isis_spbm_fib": Query("show isis spbm unicast-fib", NO_SLOTS,
        "SPBM unicast forwarding entries. For this query, empty output means "
        "the home total and any remote total confirm zero entries.", empty_allowed=True, high_volume=True),
    "isis_spbm_multicast_fib": Query("show isis spbm multicast-fib", NO_SLOTS,
        "SPBM multicast forwarding entries. For this query, empty output means "
        "the home total and any remote total confirm zero entries.", empty_allowed=True, high_volume=True),
    "isid": Query("show i-sid", NO_SLOTS,
        "Configured service identifiers. For this query, empty output means "
        "a recognized table has no rows and any reported count agrees.", empty_allowed=True),
    "isid_elan": Query("show i-sid elan", NO_SLOTS,
        "Configured switched UNI ELAN services. For this query, empty output means "
        "a recognized table has no rows and any reported count agrees.", empty_allowed=True),
    "isid_vlan": Query("show vlan i-sid {vlan_id}", VLAN,
        "I-SID assignment for a VLAN. For this query, empty output means "
        "a recognized table has no rows and any reported count agrees.", empty_allowed=True),
    "isid_mlt": Query("show mlt i-sid", NO_SLOTS,
        "I-SID assignments on MLTs."),
    "isid_port": Query("show interfaces gigabitethernet i-sid {interface}", PORT,
        "I-SID assignments on a physical port."),
    "isid_config": Query("show isis spbm i-sid config", NO_SLOTS,
        "Configured IS-IS SPBM I-SIDs. For this query, empty output means "
        "a recognized table has no rows and any reported count agrees.", empty_allowed=True),
    "isid_discovery": Query("show isis spbm i-sid discover", NO_SLOTS,
        "Discovered IS-IS SPBM I-SIDs. For this query, empty output means "
        "a recognized table has no rows and any reported count agrees.", empty_allowed=True),
    "ipvpn": Query("show ip ipvpn", NO_SLOTS,
        "IP VPN status."),
    "vrfs": Query("show ip vrf", NO_SLOTS,
        "Routing instances."),
    "ip_interfaces": Query("show ip interface", NO_SLOTS,
        "IPv4 interface addresses and state. For this query, empty output means "
        "a verified routing-instance section reports zero matching entries.", empty_allowed=True),
    "ip_interfaces_vrf": Query("show ip interface vrf {vrf}", VRF,
        "IPv4 interface addresses and state in one VRF. For this query, empty output means "
        "a verified routing-instance section reports zero matching entries.", empty_allowed=True),
    "ipv6_interfaces": Query("show ipv6 interface", NO_SLOTS,
        "IPv6 interface addresses and state. For this query, empty output means "
        "a verified routing-instance section reports zero matching entries.", empty_allowed=True),
    "route_table": Query("show ip route", NO_SLOTS,
        "IPv4 routing table. For this query, empty output means "
        "a verified routing-instance section reports zero matching entries.", empty_allowed=True, high_volume=True),
    "route_table_vrf": Query("show ip route vrf {vrf}", VRF,
        "IPv4 routing table in one VRF. For this query, empty output means "
        "a verified routing-instance section reports zero matching entries.", empty_allowed=True),
    "ipv6_routes": Query("show ipv6 route", NO_SLOTS,
        "IPv6 routing table. For this query, empty output means "
        "a verified routing-instance section reports zero matching entries.", empty_allowed=True, high_volume=True),
    "ipv6_routes_vrf": Query("show ipv6 route vrf {vrf}", VRF,
        "IPv6 routing table in one VRF. For this query, empty output means "
        "a verified routing-instance section reports zero matching entries.", empty_allowed=True),
    "bgp_summary": Query("show ip bgp summary", NO_SLOTS,
        "IPv4 BGP peers and summary. For this query, empty output means "
        "a verified routing-instance section reports zero matching entries.", empty_allowed=True),
    "bgp_summary_vrf": Query("show ip bgp summary vrf {vrf}", VRF,
        "IPv4 BGP peers and summary in one VRF. For this query, empty output means "
        "a verified routing-instance section reports zero matching entries.", empty_allowed=True),
    "bgp_networks": Query("show ip bgp networks", NO_SLOTS,
        "BGP network statements. For this query, empty output means "
        "a recognized table has no rows and any reported count agrees.", empty_allowed=True),
    "bgp_networks_vrf": Query("show ip bgp networks vrf {vrf}", VRF,
        "BGP network statements in one VRF. For this query, empty output means "
        "a recognized table has no rows and any reported count agrees.", empty_allowed=True),
    "ospf_neighbors": Query("show ip ospf neighbor", NO_SLOTS,
        "OSPFv2 neighbors. For this query, empty output means "
        "a verified routing-instance section reports zero matching entries.", empty_allowed=True),
    "ospf_neighbors_vrf": Query("show ip ospf neighbor vrf {vrf}", VRF,
        "OSPFv2 neighbors in one VRF. For this query, empty output means "
        "a verified routing-instance section reports zero matching entries.", empty_allowed=True),
    "ospf_interfaces": Query("show ip ospf interface", NO_SLOTS,
        "OSPFv2 interface status."),
    "ospf_interfaces_vrf": Query("show ip ospf interface vrf {vrf}", VRF,
        "OSPFv2 interface status in one VRF."),
    "ospfv3_neighbors": Query("show ipv6 ospf neighbor", NO_SLOTS,
        "OSPFv3 neighbors. For this query, empty output means "
        "a verified routing-instance section reports zero matching entries.", empty_allowed=True),
    "ospfv3_neighbors_vrf": Query("show ipv6 ospf neighbor vrf {vrf}", VRF,
        "OSPFv3 neighbors in one VRF. For this query, empty output means "
        "a verified routing-instance section reports zero matching entries.", empty_allowed=True),
    "snmp": Query("show snmp-server", NO_SLOTS,
        "Global SNMP settings."),
    "snmp_hosts": Query("show snmp-server host", NO_SLOTS,
        "SNMP notification target table; v1/v2c communities are masked."),
    "snmp_users": Query("show snmp-server user", NO_SLOTS,
        "SNMPv3 user table with key values masked."),
    "snmp_groups": Query("show snmp-server group", NO_SLOTS,
        "SNMP group table."),
    "snmp_communities": Query("show snmp-server community", NO_SLOTS,
        "SNMP communities table; their values are masked."),
    "snmp_contexts": Query("show snmp-server context", NO_SLOTS,
        "SNMP context table."),
    "snmp_notify_filters": Query("show snmp-server notify-filter", NO_SLOTS,
        "SNMP notification filter table."),
    "snmp_views": Query("show snmp-server view", NO_SLOTS,
        "SNMP view table."),
    "syslog": Query("show syslog", NO_SLOTS,
        "Remote syslog settings."),
    "syslog_host": Query("show syslog host {host_id}", HOST,
        "Settings of one remote syslog host. For this query, empty output means "
        "the switch reports that the selected syslog host has never been created.", empty_allowed=True),
    "log_messages": Query("show logging file tail", NO_SLOTS,
        "Local log tail with complete messages; secret values of logged commands are masked.", high_volume=True),
    "ntp": Query("show ntp", NO_SLOTS,
        "Global NTP state."),
    "ntp_servers": Query("show ntp server", NO_SLOTS,
        "NTP server state."),
    "ntp_statistics": Query("show ntp statistics", NO_SLOTS,
        "NTP counters."),
    "cli_info": Query("show cli info", NO_SLOTS,
        "CLI session metadata."),
    "accounts": Query("show cli username", NO_SLOTS,
        "Local accounts with access level and type; password values are masked."),
    "account": Query("show cli username {account}", ACCOUNT,
        "Role of one local account."),
    "ssh_global": Query("show ssh global", NO_SLOTS,
        "Global SSH settings."),
    "ssh_sessions": Query("show ssh session", NO_SLOTS,
        "SSH session table."),
    "poe_port": Query("show poe-port-status", NO_SLOTS,
        "Physical port PoE status."),
    "temperature": Query("show sys-info temperature", NO_SLOTS,
        "Temperature sensors."),
    "optics_detail": Query("show pluggable-optical-modules detail {interface}", PORT,
        "Detailed transceiver diagnostics. For this query, empty output means "
        "a complete reply with no payload, possibly with an execution timestamp, indicates no module details for the port.",
        empty_allowed=True),
    "optics_basic": Query("show pluggable-optical-modules basic {interface}", PORT,
        "Basic transceiver inventory. For this query, empty output means "
        "a recognized table has no rows and any reported count agrees.", empty_allowed=True),
    "optics_temperature": Query("show pluggable-optical-modules temperature {interface}", PORT,
        "Transceiver temperature readings. For this query, empty output means "
        "a recognized table has no rows and any reported count agrees.", empty_allowed=True),
    "optics_voltage": Query("show pluggable-optical-modules voltage {interface}", PORT,
        "Transceiver voltage readings. For this query, empty output means "
        "a recognized table has no rows and any reported count agrees.", empty_allowed=True),
})
