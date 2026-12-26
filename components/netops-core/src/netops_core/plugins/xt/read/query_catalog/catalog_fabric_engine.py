"""Fixed, read-only Fabric Engine ACLI queries."""

from types import MappingProxyType

from netops_core.read.query import NO_SLOTS, Query, Slot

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
        "Fabric Engine system identity and running version.", visibility="facts"),
    "software": Query("show software", NO_SLOTS,
        "Installed software images and commit state.", visibility="facts"),
    "system_software": Query("show sys software", NO_SLOTS,
        "System software inventory.", visibility="facts"),
    "software_detail": Query("show software detail", NO_SLOTS,
        "Detailed software release inventory.", visibility="facts"),
    "boot_choice": Query("show boot config choice", NO_SLOTS,
        "Boot configuration file choices.", visibility="config"),
    "boot_flags": Query("show boot config flags | include enhancedsecure", NO_SLOTS,
        "Enhanced-security boot flag.", visibility="config"),
    "snapshot": Query("show running-config | no-more", NO_SLOTS,
        "Running configuration as typed JSON Lines with secret values masked.", high_volume=True, visibility="config"),
    "snapshot_vlan": Query("show running-config module vlan | no-more", NO_SLOTS,
        "Running VLAN configuration as typed JSON Lines with secret values masked.", visibility="config"),
    "ports": Query("show interfaces gigabitethernet", NO_SLOTS,
        "Gigabit Ethernet inventory.", high_volume=True, visibility="facts"),
    "port_l1": Query("show interfaces gigabitethernet l1-config {interface}", PORT,
        "Physical port negotiation and link settings.", visibility="facts"),
    "port_state": Query("show interfaces gigabitethernet state", NO_SLOTS,
        "Physical port administrative and operational state.", high_volume=True, visibility="facts"),
    "port_name": Query("show interfaces gigabitethernet name {interface}", PORT,
        "Physical port name and operating parameters.", visibility="facts"),
    "port_errors": Query("show interfaces gigabitethernet error {interface}", PORT,
        "Physical port Ethernet error counters.", visibility="facts"),
    "port_statistics": Query("show interfaces gigabitethernet statistics verbose {interface}", PORT,
        "Physical port detailed traffic counters.", visibility="facts"),
    "port_autosense": Query("show interfaces gigabitethernet auto-sense {interface}", PORT,
        "Physical port Auto-sense state.", visibility="facts"),
    "port_vlan": Query("show interfaces gigabitethernet vlan {interface}", PORT,
        "Physical port tagging, PVID and VLAN membership.", visibility="facts"),
    "vlan_summary": Query("show vlan basic {vlan_id}", VLAN,
        "VLAN identity and type, including SPBM backbone VLANs. For this query, empty output means "
        "a recognized table has no rows, or the switch reports that the selected VLAN is absent.", optional_slots={"vlan_id"}, empty_allowed=True, visibility="facts"),
    "vlan_advanced": Query("show vlan advance {vlan_id}", VLAN,
        "Advanced VLAN status. For this query, empty output means "
        "a recognized table has no rows and any reported count agrees.", empty_allowed=True, visibility="facts"),
    "vlan_members": Query("show vlan members {vlan_id}", VLAN,
        "VLAN membership. For this query, empty output means "
        "a recognized table has no rows and any reported count agrees.", optional_slots={"vlan_id"}, empty_allowed=True, visibility="facts"),
    "vlan_members_port": Query("show vlan members port {interface}", PORT,
        "VLAN membership for a physical port.", visibility="facts"),
    "mac_table": Query("show vlan mac-address-entry {vlan_id}", VLAN,
        "VLAN forwarding database, with remote tunnel names. For this query, empty output means "
        "the single display-count footer confirms zero displayed entries.", optional_slots={"vlan_id"}, empty_allowed=True, high_volume=True, visibility="facts"),
    "mac_table_backbone": Query("show vlan mac-address-entry spbm-tunnel-as-mac", NO_SLOTS,
        "VLAN forwarding database with remote backbone MACs. For this query, empty output means "
        "the single display-count footer confirms zero displayed entries.", empty_allowed=True, high_volume=True, visibility="facts"),
    "mac_table_backbone_vlan": Query("show vlan mac-address-entry {vlan_id} spbm-tunnel-as-mac", VLAN,
        "Backbone MAC forwarding entries in one VLAN. For this query, empty output means "
        "the single display-count footer confirms zero displayed entries.", empty_allowed=True, high_volume=True, visibility="facts"),
    "mac_table_remote": Query("show vlan remote-mac-table {vlan_id}", VLAN,
        "Remote C-VLAN forwarding entries. For this query, empty output means "
        "a recognized table has no rows and any reported count agrees.", empty_allowed=True, visibility="facts"),
    "isid_mac_table": Query("show i-sid mac-address-entry", NO_SLOTS,
        "I-SID forwarding entries for Flex UNI and ELAN. For this query, empty output means "
        "a recognized table has no rows and any reported count agrees.", empty_allowed=True, high_volume=True, visibility="facts"),
    "arp": Query("show ip arp", NO_SLOTS,
        "IPv4 ARP entries. For this query, empty output means "
        "a verified routing-instance section reports zero matching entries.", empty_allowed=True, visibility="facts"),
    "arp_vrf": Query("show ip arp vrf {vrf}", VRF,
        "IPv4 ARP entries in one VRF. For this query, empty output means "
        "a verified routing-instance section reports zero matching entries.", empty_allowed=True, visibility="facts"),
    "lldp_neighbors": Query("show lldp neighbor", NO_SLOTS,
        "Learned LLDP neighbors. For this query, empty output means "
        "the neighbor count confirms zero entries.", empty_allowed=True, visibility="facts"),
    "lldp_neighbors_port": Query("show lldp neighbor port {interface}", PORT,
        "Learned LLDP neighbors on a physical port. For this query, empty output means "
        "the neighbor count confirms zero entries.", empty_allowed=True, visibility="facts"),
    "lag": Query("show mlt {mlt_id}", MLT,
        "MLT and SMLT groups. For this query, empty output means "
        "a recognized table has no rows, or the switch reports that the selected MLT is absent.", optional_slots={"mlt_id"}, empty_allowed=True, visibility="facts"),
    "lacp_actor_admin": Query("show lacp actor-admin interface gigabitethernet {interface}", PORT,
        "LACP actor administrative configuration.", visibility="facts"),
    "lacp_statistics": Query("show interfaces gigabitethernet statistics lacp {interface}", PORT,
        "Physical port LACP counters. For this query, empty output means "
        "a recognized table has no rows and any reported count agrees.", empty_allowed=True, visibility="facts"),
    "lacp_actor": Query("show lacp actor-oper interface", NO_SLOTS,
        "Local LACP operational state. For this query, empty output means "
        "a recognized table has no rows and any reported count agrees.", empty_allowed=True, visibility="facts"),
    "lacp_actor_port": Query("show lacp actor-oper interface gigabitethernet {interface}", PORT,
        "Local LACP operational state on a physical port. For this query, empty output means "
        "a recognized table has no rows and any reported count agrees.", empty_allowed=True, visibility="facts"),
    "lacp_partner": Query("show lacp partner-oper interface", NO_SLOTS,
        "Partner LACP operational state. For this query, empty output means "
        "a recognized table has no rows and any reported count agrees.", empty_allowed=True, visibility="facts"),
    "lacp_partner_port": Query("show lacp partner-oper interface gigabitethernet {interface}", PORT,
        "Partner LACP operational state on a physical port. For this query, empty output means "
        "a recognized table has no rows and any reported count agrees.", empty_allowed=True, visibility="facts"),
    "vist": Query("show virtual-ist", NO_SLOTS,
        "Virtual IST state. For this query, empty output means "
        "a recognized table has no rows and any reported count agrees.", empty_allowed=True, visibility="facts"),
    "vist_statistics": Query("show virtual-ist stat", NO_SLOTS,
        "Virtual IST counters. For this query, empty output means "
        "a recognized table has no rows and any reported count agrees.", empty_allowed=True, visibility="facts"),
    "spbm": Query("show spbm", NO_SLOTS,
        "Global SPBM parameters.", visibility="facts"),
    "isis": Query("show isis", NO_SLOTS,
        "IS-IS global status.", visibility="facts"),
    "isis_interfaces": Query("show isis interface", NO_SLOTS,
        "IS-IS interface status.", visibility="facts"),
    "isis_spbm": Query("show isis spbm", NO_SLOTS,
        "IS-IS SPBM configuration.", visibility="facts"),
    "isis_neighbors": Query("show isis adjacencies", NO_SLOTS,
        "IS-IS adjacencies. For this query, empty output means "
        "a recognized table has no rows and any reported count agrees.", empty_allowed=True, visibility="facts"),
    "isis_lsdb": Query("show isis lsdb", NO_SLOTS,
        "IS-IS link state database.", high_volume=True, visibility="facts"),
    "isis_spbm_fib": Query("show isis spbm unicast-fib", NO_SLOTS,
        "SPBM unicast forwarding entries. For this query, empty output means "
        "the home total and any remote total confirm zero entries.", empty_allowed=True, high_volume=True, visibility="facts"),
    "isis_spbm_multicast_fib": Query("show isis spbm multicast-fib", NO_SLOTS,
        "SPBM multicast forwarding entries. For this query, empty output means "
        "the home total and any remote total confirm zero entries.", empty_allowed=True, high_volume=True, visibility="facts"),
    "isid": Query("show i-sid", NO_SLOTS,
        "Configured service identifiers. For this query, empty output means "
        "a recognized table has no rows and any reported count agrees.", empty_allowed=True, visibility="facts"),
    "isid_elan": Query("show i-sid elan", NO_SLOTS,
        "Configured switched UNI ELAN services. For this query, empty output means "
        "a recognized table has no rows and any reported count agrees.", empty_allowed=True, visibility="facts"),
    "isid_vlan": Query("show vlan i-sid {vlan_id}", VLAN,
        "I-SID assignment for a VLAN. For this query, empty output means "
        "a recognized table has no rows and any reported count agrees.", empty_allowed=True, visibility="facts"),
    "isid_mlt": Query("show mlt i-sid", NO_SLOTS,
        "I-SID assignments on MLTs.", visibility="facts"),
    "isid_port": Query("show interfaces gigabitethernet i-sid {interface}", PORT,
        "I-SID assignments on a physical port.", visibility="facts"),
    "isid_config": Query("show isis spbm i-sid config", NO_SLOTS,
        "Configured IS-IS SPBM I-SIDs. For this query, empty output means "
        "a recognized table has no rows and any reported count agrees.", empty_allowed=True, visibility="config"),
    "isid_discovery": Query("show isis spbm i-sid discover", NO_SLOTS,
        "Discovered IS-IS SPBM I-SIDs. For this query, empty output means "
        "a recognized table has no rows and any reported count agrees.", empty_allowed=True, visibility="facts"),
    "ipvpn": Query("show ip ipvpn", NO_SLOTS,
        "IP VPN status.", visibility="facts"),
    "vrfs": Query("show ip vrf", NO_SLOTS,
        "Routing instances.", visibility="facts"),
    "ip_interfaces": Query("show ip interface", NO_SLOTS,
        "IPv4 interface addresses and state. For this query, empty output means "
        "a verified routing-instance section reports zero matching entries.", empty_allowed=True, visibility="facts"),
    "ip_interfaces_vrf": Query("show ip interface vrf {vrf}", VRF,
        "IPv4 interface addresses and state in one VRF. For this query, empty output means "
        "a verified routing-instance section reports zero matching entries.", empty_allowed=True, visibility="facts"),
    "ipv6_interfaces": Query("show ipv6 interface", NO_SLOTS,
        "IPv6 interface addresses and state. For this query, empty output means "
        "a verified routing-instance section reports zero matching entries.", empty_allowed=True, visibility="facts"),
    "route_table": Query("show ip route", NO_SLOTS,
        "IPv4 routing table. For this query, empty output means "
        "a verified routing-instance section reports zero matching entries.", empty_allowed=True, high_volume=True, visibility="facts"),
    "route_table_vrf": Query("show ip route vrf {vrf}", VRF,
        "IPv4 routing table in one VRF. For this query, empty output means "
        "a verified routing-instance section reports zero matching entries.", empty_allowed=True, visibility="facts"),
    "ipv6_routes": Query("show ipv6 route", NO_SLOTS,
        "IPv6 routing table. For this query, empty output means "
        "a verified routing-instance section reports zero matching entries.", empty_allowed=True, high_volume=True, visibility="facts"),
    "ipv6_routes_vrf": Query("show ipv6 route vrf {vrf}", VRF,
        "IPv6 routing table in one VRF. For this query, empty output means "
        "a verified routing-instance section reports zero matching entries.", empty_allowed=True, visibility="opaque"),
    "bgp_summary": Query("show ip bgp summary", NO_SLOTS,
        "IPv4 BGP peers and summary. For this query, empty output means "
        "a verified routing-instance section reports zero matching entries.", empty_allowed=True, visibility="facts"),
    "bgp_summary_vrf": Query("show ip bgp summary vrf {vrf}", VRF,
        "IPv4 BGP peers and summary in one VRF. For this query, empty output means "
        "a verified routing-instance section reports zero matching entries.", empty_allowed=True, visibility="opaque"),
    "bgp_networks": Query("show ip bgp networks", NO_SLOTS,
        "BGP network statements. For this query, empty output means "
        "a recognized table has no rows and any reported count agrees.", empty_allowed=True, visibility="facts"),
    "bgp_networks_vrf": Query("show ip bgp networks vrf {vrf}", VRF,
        "BGP network statements in one VRF. For this query, empty output means "
        "a recognized table has no rows and any reported count agrees.", empty_allowed=True, visibility="opaque"),
    "ospf_neighbors": Query("show ip ospf neighbor", NO_SLOTS,
        "OSPFv2 neighbors. For this query, empty output means "
        "a verified routing-instance section reports zero matching entries.", empty_allowed=True, visibility="facts"),
    "ospf_neighbors_vrf": Query("show ip ospf neighbor vrf {vrf}", VRF,
        "OSPFv2 neighbors in one VRF. For this query, empty output means "
        "a verified routing-instance section reports zero matching entries.", empty_allowed=True, visibility="opaque"),
    "ospf_interfaces": Query("show ip ospf interface", NO_SLOTS,
        "OSPFv2 interface status.", visibility="facts"),
    "ospf_interfaces_vrf": Query("show ip ospf interface vrf {vrf}", VRF,
        "OSPFv2 interface status in one VRF.", visibility="opaque"),
    "ospfv3_neighbors": Query("show ipv6 ospf neighbor", NO_SLOTS,
        "OSPFv3 neighbors. For this query, empty output means "
        "a verified routing-instance section reports zero matching entries.", empty_allowed=True, visibility="facts"),
    "ospfv3_neighbors_vrf": Query("show ipv6 ospf neighbor vrf {vrf}", VRF,
        "OSPFv3 neighbors in one VRF. For this query, empty output means "
        "a verified routing-instance section reports zero matching entries.", empty_allowed=True, visibility="opaque"),
    "snmp": Query("show snmp-server", NO_SLOTS,
        "Global SNMP settings.", visibility="config"),
    "snmp_hosts": Query("show snmp-server host", NO_SLOTS,
        "SNMP notification target table; v1/v2c communities are masked.", visibility="config"),
    "snmp_users": Query("show snmp-server user", NO_SLOTS,
        "SNMPv3 user table with key values masked.", visibility="config"),
    "snmp_groups": Query("show snmp-server group", NO_SLOTS,
        "SNMP group table.", visibility="config"),
    "snmp_communities": Query("show snmp-server community", NO_SLOTS,
        "SNMP communities table; their values are masked.", visibility="config"),
    "snmp_contexts": Query("show snmp-server context", NO_SLOTS,
        "SNMP context table.", visibility="config"),
    "snmp_notify_filters": Query("show snmp-server notify-filter", NO_SLOTS,
        "SNMP notification filter table.", visibility="config"),
    "snmp_views": Query("show snmp-server view", NO_SLOTS,
        "SNMP view table.", visibility="config"),
    "syslog": Query("show syslog", NO_SLOTS,
        "Remote syslog settings.", visibility="config"),
    "syslog_host": Query("show syslog host {host_id}", HOST,
        "Settings of one remote syslog host. For this query, empty output means "
        "the switch reports that the selected syslog host has never been created.", empty_allowed=True, visibility="config"),
    "log_messages": Query("show logging file tail", NO_SLOTS,
        "Local log tail with complete messages; secret values of logged commands are masked.", high_volume=True, visibility="log"),
    "ntp": Query("show ntp", NO_SLOTS,
        "Global NTP state.", visibility="config"),
    "ntp_servers": Query("show ntp server", NO_SLOTS,
        "NTP server state.", visibility="config"),
    "ntp_statistics": Query("show ntp statistics", NO_SLOTS,
        "NTP counters.", visibility="facts"),
    "cli_info": Query("show cli info", NO_SLOTS,
        "CLI session metadata.", visibility="opaque"),
    "accounts": Query("show cli username", NO_SLOTS,
        "Local accounts with access level and type; password values are masked.", visibility="config"),
    "account": Query("show cli username {account}", ACCOUNT,
        "Role of one local account.", visibility="config"),
    "ssh_global": Query("show ssh global", NO_SLOTS,
        "Global SSH settings.", visibility="config"),
    "ssh_sessions": Query("show ssh session", NO_SLOTS,
        "SSH session table.", visibility="opaque"),
    "poe_port": Query("show poe-port-status", NO_SLOTS,
        "Physical port PoE status.", visibility="facts"),
    "temperature": Query("show sys-info temperature", NO_SLOTS,
        "Temperature sensors.", visibility="facts"),
    "optics_detail": Query("show pluggable-optical-modules detail {interface}", PORT,
        "Detailed transceiver diagnostics. For this query, empty output means "
        "a complete reply with no payload, possibly with an execution timestamp, indicates no module details for the port.",
        empty_allowed=True, visibility="facts"),
    "optics_basic": Query("show pluggable-optical-modules basic {interface}", PORT,
        "Basic transceiver inventory. For this query, empty output means "
        "a recognized table has no rows and any reported count agrees.", empty_allowed=True, visibility="facts"),
    "optics_temperature": Query("show pluggable-optical-modules temperature {interface}", PORT,
        "Transceiver temperature readings. For this query, empty output means "
        "a recognized table has no rows and any reported count agrees.", empty_allowed=True, visibility="facts"),
    "optics_voltage": Query("show pluggable-optical-modules voltage {interface}", PORT,
        "Transceiver voltage readings. For this query, empty output means "
        "a recognized table has no rows and any reported count agrees.", empty_allowed=True, visibility="facts"),
    "khi_performance_cpu": Query("show khi performance cpu", NO_SLOTS,
        "CPU utilization: current, five-minute average and high water mark.", visibility="facts"),
    "khi_performance_memory": Query("show khi performance memory", NO_SLOTS,
        "Memory use: current, period averages and high water marks.", visibility="facts"),
    "khi_resource_scaling": Query("show khi resource-scaling", NO_SLOTS,
        "Use of the switch tables against their limits.", visibility="facts"),
    "sys_info_power": Query("show sys-info power", NO_SLOTS,
        "Installed power supplies and their status.", visibility="facts"),
    "sys_info_fan": Query("show sys-info fan", NO_SLOTS,
        "Fan status and speed.", visibility="facts"),
    "port_errors_all": Query("show interfaces gigabitethernet error", NO_SLOTS,
        "Ethernet error counters of all physical ports.", high_volume=True, visibility="facts"),
    "poe_main": Query("show poe-main-status", NO_SLOTS,
        "Switch PoE power budget, consumption and status.", visibility="facts"),
    "poe_power_measurement": Query("show poe-power-measurement", NO_SLOTS,
        "Measured PoE voltage, current and power of all ports.", visibility="facts"),
})
