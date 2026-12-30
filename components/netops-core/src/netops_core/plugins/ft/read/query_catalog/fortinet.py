"""Curated Fortinet FortiOS phase-1 diagnostic queries."""

from __future__ import annotations

from types import MappingProxyType
from typing import Mapping

from netops_core.read.query import (
    LITERAL,
    IPV4_LOOKUP,
    NO_SLOTS,
    SWITCH,
    Query,
    SequenceQuery,
    Slot,
)

from .fortiadc import FORTIADC_INTERFACE  # noqa: F401  (the interface slots of both Fortinet catalogues in one place)


FORTIOS_INTERFACE: Mapping[str, Slot] = MappingProxyType({
    "interface": Slot("interfaces", "fortios_interface"),
})
FORTIOS_PHYSICAL_INTERFACE: Mapping[str, Slot] = MappingProxyType({
    "interface": Slot("interfaces", "fortios_physical_interface"),
})
FORTIOS_WTP: Mapping[str, Slot] = MappingProxyType({
    "wtp_id": Slot("wtp_ids", "fortios_wtp_id"),
})

_PROFILE_ACCEPTED = "The tested FortiOS 7.6.8 read-only profile accepted this command."
_SUPER_ADMIN_VERIFIED = "Verified with super_admin on FortiOS 7.6.8. The tested read-only profile returned -61."


QUERIES: dict[str, Query] = {
    "configuration_revisions": Query(
        "execute revision list config", NO_SLOTS,
        "List local configuration revision IDs and timestamps. " + _SUPER_ADMIN_VERIFIED
        + " FortiOS 8.0.2 build0251 and 8.0.3 build0253 have no CLI list of configuration revisions; the read returns"
        " unsupported on these builds.",
        high_volume=True, pty=True, visibility="opaque",
    ),
    "log_pipeline_stats": Query(
        "diagnose test application miglogd 6", NO_SLOTS,
        "Read logging pipeline counters. " + _SUPER_ADMIN_VERIFIED,
        pty=True, visibility="facts",
    ),
    "fortianalyzer_delivery_stats": Query(
        "diagnose test application fgtlogd 4", NO_SLOTS,
        "Read FortiAnalyzer send, failure, cache, drop and queue counters. " + _SUPER_ADMIN_VERIFIED,
        high_volume=True, pty=True, visibility="facts",
    ),
    "syslog_delivery_stats": Query(
        "diagnose test application syslogd 4", NO_SLOTS,
        "Read syslog delivery counters. " + _SUPER_ADMIN_VERIFIED,
        high_volume=True, pty=True, visibility="facts",
    ),
    "fortiguard_service_expiries": Query(
        "get system fortiguard-service status", NO_SLOTS,
        "Show installed FortiGuard services and their reported expiration times. " + _PROFILE_ACCEPTED,
        high_volume=True, pty=True, visibility="opaque",
    ),
    "forticare_contract_expiries": Query(
        "diagnose test update info contract", NO_SLOTS,
        "Show the reported Firmware & General Updates (FMWR) contract code and expiry date (YYYY-MM-DD) when available. "
        + _PROFILE_ACCEPTED,
        high_volume=True, pty=True, visibility="opaque",
    ),
    "switch_module_dom": Query(
        "diagnose switch-controller switch-info modules status {managed_switch} {port}",
        {"managed_switch": Slot("managed_switches", "managed_switch_serial"),
         "port": Slot("managed_switch_ports", "managed_switch_port")},
        "Show module temperature and optical transmit and receive power for one enrolled managed switch port. "
        "A slot without a module returns present false. " + _PROFILE_ACCEPTED,
        pty=True, visibility="facts",
    ),
    "switch_poe_unit_temperature": Query(
        "diagnose switch-controller switch-info poe summary {managed_switch}",
        {"managed_switch": Slot("managed_switches", "managed_switch_serial")},
        "Show the PoE unit temperature reported by one enrolled managed switch. A switch that does not print it "
        "returns temperature_reported false; fortiswitch_overview lists the board temperature sensors. "
        + _PROFILE_ACCEPTED,
        pty=True, visibility="facts",
    ),
    "dns_proxy_status": Query(
        "diagnose test application dnsproxy 3", NO_SLOTS,
        "Show DNS proxy upstream addresses, counters, reported round-trip time and readiness by worker. "
        "In the output format observed on FortiOS 8.0.2 build0251 the server group and encryption are not printed; "
        "those fields are null there. "
        + _SUPER_ADMIN_VERIFIED,
        high_volume=True, pty=True, visibility="facts",
    ),
    "local_transceivers": Query(
        "get system interface transceiver", NO_SLOTS,
        "Show local SFP module presence, temperature, voltage and optical power where the module reports it.",
        high_volume=True, pty=True, visibility="facts",
    ),
    "lldp_details": Query(
        "diagnose lldp rx neighbor details", NO_SLOTS,
        "Show received LLDP neighbor details with system and port descriptions and advertised management addresses. An empty output means no LLDP neighbors were reported.",
        high_volume=True, empty_allowed=True, pty=True, visibility="facts",
    ),
    "bgp_prefix_paths": Query(
        "get router info bgp network {prefix}", {"prefix": Slot("addresses", "ipv4_lookup")},
        "Show IPv4 BGP paths for one enrolled address or network. A complete reply reports the selected BGP path. An empty output means no IPv4 BGP paths were reported.",
        high_volume=True, empty_allowed=True, pty=True, visibility="opaque",
    ),
    "ipv6_bgp_prefix_paths": Query(
        "get router info6 bgp network {prefix}", {"prefix": Slot("addresses", "ipv6_lookup")},
        "Show IPv6 BGP paths for one enrolled address or network. A complete reply reports the selected BGP path. An empty output means no IPv6 BGP paths were reported.",
        high_volume=True, empty_allowed=True, pty=True, visibility="facts",
    ),
    "admin_sessions": Query(
        "get system admin list", NO_SLOTS,
        "Show account-visible active administrator sessions as JSON lines with username, transport, VDOM and start time. "
        "The reply does not establish device-wide visibility.",
        high_volume=True, pty=True, visibility="opaque",
    ),
    "banned_ip_list": Query(
        "diagnose user banned-ip list", NO_SLOTS,
        "List banned addresses with creation time, expiry and cause. A heading without rows means the list is empty.",
        high_volume=True, pty=True, visibility="facts",
    ),
    "firmware_partitions": Query(
        "diagnose sys flash list", NO_SLOTS,
        "List installed flash images, partition usage and the active partition as JSON lines.",
        pty=True, visibility="opaque",
    ),
    "firmware_image_list": Query(
        "diagnose fdsm image-list", NO_SLOTS,
        "List FortiGuard's firmware image offers, including version, build and upgrade or downgrade classification. "
        "Accepted by the tested 8.0.2 VM read-only profile and refused by 7.6.8 super_admin_readonly.",
        high_volume=True, pty=True, visibility="opaque",
    ),
    "firmware_upgrade_matrix": Query(
        "diagnose fdsm image-upgrade-matrix", NO_SLOTS,
        "Show the FortiGuard upgrade transitions and paths reachable from the running build through listed image IDs. "
        "The tested read-only profiles refused this command on 7.6.8 and on the 8.0.2 VM.",
        high_volume=True, pty=True, visibility="opaque",
    ),
    "certificate_inventory": Query(
        "get vpn certificate local details", NO_SLOTS,
        "List visible local certificate names and UTC validity times as JSON lines.",
        high_volume=True, pty=True, visibility="opaque",
    ),
    "ipv6_interface_addresses": Query(
        "diagnose ipv6 address list",
        NO_SLOTS,
        "List kernel IPv6 address assignments and prefix lengths. switch_read ip_interface_v6 "
        "normalizes the addresses; this listing does not establish interface link state.",
        high_volume=True, pty=True, visibility="facts",
    ),
    "extender_list": Query(
        "show extension-controller extender", NO_SLOTS,
        "List configured FortiExtender serial numbers for extender_firmware. An empty output means no units "
        "are configured. A malformed or truncated listing returns complete: false.",
        empty_allowed=True, visibility="facts",
    ),
    "extender_modem_status": Query(
        "get extender modem-status {serial} {modem}",
        {"serial": Slot(LITERAL, "fortios_extender_serial"), "modem": Slot(LITERAL, "fortios_extender_modem")},
        "Read modem fields for one FortiExtender serial number (FX followed by 12 to 14 uppercase ASCII letters "
        "or digits), including connection and signal status, subscriber identifiers and the USB WAN MAC. "
        "The measured FortiOS 8.0.3 build0253 refused the serial number alone (-333). The live runs used modem ID 1 "
        "with FortiExtender 101F 8.0.1 build058. "
        "The modem ID (1 or 2) may be left out only for a firmware that accepts the serial number alone.",
        high_volume=False, optional_slots=frozenset({"modem"}), visibility="opaque",
    ),
    "extender_firmware": Query(
        "get extender sys-info {serial}",
        {"serial": Slot(LITERAL, "fortios_extender_serial")},
        "Read the firmware image, version and build, the hardware and modem firmware versions, MAC and address of "
        "one FortiExtender serial number (FX followed by 12 to 14 uppercase ASCII letters or digits). The output "
        "does not print the serial number: the FortiGate selects the unit by the serial number, and the result "
        "checks only that the model code of the firmware image matches the serial number (model-matched), not "
        "which unit answered. Measured on FortiOS 8.0.3 build0253 with FortiExtender 101F 8.0.1 build058.",
        high_volume=False, visibility="facts",
    ),
    "route_cache": Query(
        "diagnose ip rtcache list",
        NO_SLOTS,
        "List cached IPv4 routing decisions without clearing the cache; cached entries do not prove packet delivery.",
        high_volume=True, visibility="opaque",
    ),
    "ospf_database_brief_ipv4": Query(
        "get router info ospf database brief",
        NO_SLOTS,
        "Show the IPv4 OSPF link-state database summary; an LSA entry does not prove a route is installed or forwarding traffic.",
        high_volume=True, visibility="opaque",
    ),
    "ospf_database_ipv6": Query(
        "get router info6 ospf database",
        NO_SLOTS,
        "Show the IPv6 OSPF link-state database; an LSA entry does not prove a route is installed or forwarding traffic.",
        high_volume=True, visibility="opaque",
    ),
    "nat_pool_assignments": Query(
        "diagnose firewall ippool list nat-ip {pool}",
        {"pool": Slot("nat_pools", "fortios_nat_pool")},
        "List IP addresses allocated from one enrolled FortiOS NAT pool; pool names use the helper's conservative ASCII name validation.",
        high_volume=True, visibility="opaque",
    ),
    "nat_pool_usage": Query(
        "diagnose firewall ippool stats",
        NO_SLOTS,
        "Show IP pool statistics to investigate NAT pool usage.",
        high_volume=False, visibility="opaque",
    ),
    "fqdn_resolved_addresses": Query(
        "diagnose firewall fqdn list-ip",
        NO_SLOTS,
        "List resolved IP addresses for FQDN objects to investigate address matching.",
        high_volume=True, visibility="opaque",
    ),
    "dns_cache": Query(
        "diagnose test application dnsproxy 7",
        NO_SLOTS,
        "Dump the DNS cache to inspect cached DNS answers during troubleshooting.",
        high_volume=True,
        pty=True, visibility="opaque",
    ),
    "fqdn_cache": Query(
        "diagnose test application dnsproxy 6",
        NO_SLOTS,
        "Show DNS-proxy FQDN entries; this is distinct from the DNS cache and does not establish reachability.",
        high_volume=True,
        pty=True, visibility="opaque",
    ),
    "sdwan_zone": Query(
        "diagnose sys sdwan zone",
        NO_SLOTS,
        "Show kernel SD-WAN zone information.",
        high_volume=True, visibility="opaque",
    ),
    "fqdn_object_detail": Query(
        "diagnose firewall fqdn get-ip {name}",
        {"name": Slot("firewall_addresses", "fortios_address_object")},
        "Request the current IP FQDN result for one enrolled firewall address object.",
        high_volume=False, visibility="opaque",
    ),
    "lacp_detail": Query(
        "diagnose netlink aggregate name {aggregate} show",
        {"aggregate": Slot("interfaces", "fortios_interface")},
        "Show LACP details for one enrolled FortiOS interface; argument uses existing Helper interface validation.",
        high_volume=False, visibility="facts",
    ),
    "ike_object_counts": Query(
        "diagnose vpn ike counts",
        NO_SLOTS,
        "Show IKE object counts to investigate VPN resource usage.",
        high_volume=False, visibility="opaque",
    ),
    "ike_errors": Query(
        "diagnose vpn ike errors",
        NO_SLOTS,
        "Read the IKE errors statistics view for VPN troubleshooting.",
        high_volume=False, visibility="facts",
    ),
    "ike_statistics": Query(
        "diagnose vpn ike stats",
        NO_SLOTS,
        "Read the IKE stats statistics view for VPN troubleshooting.",
        high_volume=False, visibility="opaque",
    ),

    # State views measured on FortiGate-VM64-KVM 7.6.7 build3704 and
    # 8.0.0 build0167. Each query still requires its own target grant.
    "ping_options": Query(
        "execute ping-options view-settings",
        NO_SLOTS,
        "Read current and default IPv4 ping options without changing them.", visibility="opaque",
    ),
    "traceroute_options": Query(
        "execute traceroute-options view-settings",
        NO_SLOTS,
        "Read current IPv4 traceroute options without changing them.", visibility="opaque",
    ),
    "debug_state": Query(
        "diagnose debug info",
        NO_SLOTS,
        "Read enabled debug state without starting, stopping, or resetting debug.",
        high_volume=True, visibility="opaque",
    ),
    "session_filter_state": Query(
        "diagnose sys session filter",
        NO_SLOTS,
        "Read current session filters without replacing or clearing them.", visibility="opaque",
    ),
    "certificate_details": Query(
        "get vpn certificate local details {certificate}",
        {"certificate": Slot("certificates", "certificate_name")},
        "Show validity and public metadata of one enrolled local certificate.", visibility="opaque",
    ),
    'managed_switch_port_stats': Query(
        'diagnose switch-controller switch-info port-stats {managed_switch} {port}',
        {'managed_switch': Slot('managed_switches', 'managed_switch_serial'),
         'port': Slot('managed_switch_ports', 'managed_switch_port')},
        'Read link state, speed and cumulative error/drop counters of one enrolled FortiSwitch, optionally one enrolled port.',
        high_volume=True, optional_slots=frozenset({'port'}), visibility="facts"),
    'managed_switch_port_vlans': Query(
        'show switch-controller managed-switch {managed_switch}',
        {'managed_switch': Slot('managed_switches', 'managed_switch_serial')},
        'Read configured native, allowed and untagged VLAN names of one enrolled FortiSwitch; configuration, not forwarding state.',
        high_volume=True, visibility="opaque"),
    'interface_vlan_ids': Query(
        'show system interface', NO_SLOTS,
        'Read the configured VLAN interface names and VLAN IDs used to resolve FortiSwitch port membership.',
        high_volume=True, visibility="opaque"),
    'managed_switch_status': Query('diagnose switch-controller switch-info status {managed_switch}', {"managed_switch": Slot("managed_switches", "managed_switch_serial")}, "Show a bounded state view of one enrolled managed switch.", high_volume=False, visibility="facts"),
    'managed_switch_poe': Query('diagnose switch-controller switch-info poe summary {managed_switch}', {"managed_switch": Slot("managed_switches", "managed_switch_serial")}, "Show PoE status of one enrolled PoE-capable managed switch.", high_volume=False, visibility="facts"),
    'managed_switch_mac': Query('diagnose switch-controller switch-info mac-table {managed_switch}', {"managed_switch": Slot("managed_switches", "managed_switch_serial")}, "Show a bounded state view of one enrolled managed switch.", high_volume=True, visibility="facts"),
    'managed_switch_stacking': Query('diagnose switch-controller switch-info stacking status {managed_switch}', {"managed_switch": Slot("managed_switches", "managed_switch_serial")}, "Show stacking status of one enrolled stacking-capable switch on FortiOS 8.0; unavailable on FortiOS 7.6.7.", high_volume=False, visibility="opaque"),
    'managed_switch_lldp': Query('diagnose switch-controller switch-info lldp neighbors-summary {managed_switch}', {"managed_switch": Slot("managed_switches", "managed_switch_serial")}, "Show a bounded state view of one enrolled managed switch.", high_volume=True, visibility="facts"),
    "switch_loop_guard": Query("diagnose switch-controller switch-info loop-guard {managed_switch}", {"managed_switch": Slot("managed_switches", "managed_switch_serial")}, "Show loop-guard status for one enrolled managed switch.", high_volume=False, visibility="opaque"),
    "switch_bpdu_guard": Query("diagnose switch-controller switch-info bpdu-guard-status {managed_switch}", {"managed_switch": Slot("managed_switches", "managed_switch_serial")}, "Show STP BPDU guard status for one enrolled managed switch.", high_volume=False, visibility="opaque"),
    "switch_flap_guard": Query("diagnose switch-controller switch-info flapguard status {managed_switch}", {"managed_switch": Slot("managed_switches", "managed_switch_serial")}, "Show flapguard status for one enrolled managed switch.", high_volume=False, visibility="opaque"),
    "switch_dhcp_snooping": Query("diagnose switch-controller switch-info dhcp-snooping database {managed_switch}", {"managed_switch": Slot("managed_switches", "managed_switch_serial")}, "Show DHCP snooping settings for one enrolled managed switch: snooping-enabled VLANs, trusted and untrusted ports, and client and server database counts and limits; read the bindings themselves with switch_dhcp_bindings.", high_volume=False, visibility="facts"),
    "switch_dhcp_bindings": Query("diagnose switch-controller switch-info dhcp-snooping status {managed_switch}", {"managed_switch": Slot("managed_switches", "managed_switch_serial")}, "Show the DHCP snooping client bindings of one enrolled managed switch (MAC address, VLAN, client IP, port, lease, expiry, DHCP server IP) and the DHCP servers it has seen; ssh_read adds a parsed dhcp_bindings object for the IPv4 bindings.", high_volume=True, visibility="opaque"),
    "switch_fan_health": Query("diagnose switch-controller switch-info fan {managed_switch}", {"managed_switch": Slot("managed_switches", "managed_switch_serial")}, "Show fan status for one enrolled managed switch.", high_volume=False, visibility="facts"),
    "switch_source_guard": Query("diagnose switch-controller switch-info ip-source-guard violations {managed_switch}", {"managed_switch": Slot("managed_switches", "managed_switch_serial")}, "Show IP source guard violations recorded for one enrolled managed switch; nothing is recorded while violation logging is disabled or its timer is zero, so an empty result does not show that no traffic was dropped.", high_volume=True, visibility="opaque"),
    "switch_lldp_port": Query("diagnose switch-controller switch-info lldp neighbors-detail {managed_switch} {port}", {"managed_switch": Slot("managed_switches", "managed_switch_serial"), "port": Slot("managed_switch_ports", "managed_switch_port")}, "Show LLDP neighbors reported on one enrolled managed-switch port.", high_volume=False, visibility="opaque"),
    "switch_mac_limit": Query("diagnose switch-controller switch-info mac-limit-violations interface {managed_switch} {port}", {"managed_switch": Slot("managed_switches", "managed_switch_serial"), "port": Slot("managed_switch_ports", "managed_switch_port")}, "Show MAC learning-limit violations reported for one enrolled managed-switch port; an empty table is meaningful only when the port sets learning-limit above 0.", high_volume=False, visibility="opaque"),
    "switch_mclag_icl": Query("diagnose switch-controller switch-info mclag icl {managed_switch}", {"managed_switch": Slot("managed_switches", "managed_switch_serial")}, "Show the MCLAG inter-chassis link of one enrolled managed switch; this is only configuration (ICL ports, peer serial), read ICL link health with switch_trunk_status; unsupported switches report not_supported.", high_volume=False, visibility="facts"),
    "switch_trunk_status": Query("diagnose switch-controller switch-info trunk status {managed_switch} {mclag_trunk}", {"managed_switch": Slot("managed_switches", "managed_switch_serial"), "mclag_trunk": Slot("managed_switch_trunks", "managed_switch_trunk")}, "Show the trunk status and member port states of one enrolled trunk on one enrolled managed switch; unreadable output reports incomplete.", high_volume=False, visibility="facts"),
    "switch_mclag_consistency": Query("diagnose switch-controller switch-info mclag peer-consistency-check {managed_switch} {mclag_trunk}", {"managed_switch": Slot("managed_switches", "managed_switch_serial"), "mclag_trunk": Slot("managed_switch_trunks", "managed_switch_trunk")}, "Compare one enrolled MCLAG trunk with the MCLAG peer (configuration checks, LAG and STP state) and list inactive local or peer members; it does not show link state.", high_volume=False, visibility="opaque"),

    "system_status": Query(
        "get system status",
        NO_SLOTS,
        "Show FortiOS version, system identity, and operating status.", visibility="facts",
    ),
    "performance": Query(
        "get system performance status",
        NO_SLOTS,
        "Show system performance and resource utilization.", visibility="facts",
    ),
    "ha_status": Query(
        "get system ha status",
        NO_SLOTS,
        "Show high-availability cluster status.", visibility="facts",
    ),
    "session_stats": Query(
        "diagnose sys session stat",
        NO_SLOTS,
        "Show aggregate session table statistics.", visibility="facts",
    ),
    "conserve_state": Query(
        "diagnose hardware sysinfo conserve",
        NO_SLOTS,
        "Show memory conservation status to investigate resource-related session failures.", visibility="opaque",
    ),
    "cpu_cores": Query(
        "diagnose hardware sysinfo cpu",
        NO_SLOTS,
        "Show detailed information about installed CPUs; this is not a per-core utilization measurement.", visibility="facts",
    ),
    "fortiguard_communication": Query(
        "diagnose sys service-communication",
        NO_SLOTS,
        "Show historical FortiGuard communication statistics, not an active reachability probe.",
        high_volume=True, visibility="opaque",
    ),
    "hardware_memory": Query(
        "diagnose hardware sysinfo memory",
        NO_SLOTS,
        "Show hardware memory utilization.", visibility="opaque",
    ),
    "disk_status": Query(
        "diagnose hardware deviceinfo disk",
        NO_SLOTS,
        "Show disk inventory and health information.", visibility="opaque",
    ),
    # sensors crashlog (1.0.12): measured with a read-only account on FortiGate-80F 8.0.2 build0251 (fixture g13_20261117).
    "hardware_sensors": Query(
        "execute sensor detail",
        NO_SLOTS,
        "List the hardware sensors this FortiGate model reports (temperatures, power supplies, fans and voltages "
        "where present) with reading, type, sensor status, alarm flag and thresholds; ssh_read adds a parsed "
        "sensors object. An absent optional power supply is reported as absent, not as an alarm.", visibility="opaque",
    ),
    "crash_log": Query(
        "diagnose debug crashlog read",
        NO_SLOTS,
        "Read the crash log history (killed or restarted daemons, crash dumps, interface events) without clearing "
        "it; ssh_read adds a parsed crash_log object whose state is ok or empty (empty output means an empty crash "
        "log). A refused or unavailable read is an error, never an empty log. Times are the FortiGate wall clock "
        "without a time zone.",
        high_volume=True,
        empty_allowed=True, visibility="log",
    ),
    "config_error_log": Query(
        "diagnose debug config-error-log read",
        NO_SLOTS,
        "Read the configuration error log (configuration lines the device rejected when it loaded the "
        "configuration, for example after an upgrade) without clearing it; empty output means no error is recorded.",
        empty_allowed=True, visibility="log",
    ),
    "physical_interfaces": Query(
        "get system interface physical",
        NO_SLOTS,
        "Show physical interface status.",
        high_volume=True, visibility="facts",
    ),
    "system_interfaces": Query(
        "get system interface",
        NO_SLOTS,
        "Show every interface with its IPv4 address, mask, configured status and type.",
        high_volume=True, visibility="facts",
    ),
    "interface_details": Query(
        "diagnose netlink interface list {interface}",
        FORTIOS_INTERFACE,
        "Show detailed state for one enrolled interface.", visibility="facts",
    ),
    "interface_hardware": Query(
        "diagnose hardware deviceinfo nic {interface}",
        FORTIOS_PHYSICAL_INTERFACE,
        "Show hardware information for one enrolled interface.", visibility="opaque",
    ),
    "routing_table": Query(
        "get router info routing-table all",
        NO_SLOTS,
        "Show the IPv4 routing table.",
        high_volume=True, visibility="facts",
    ),
    # firewall routing (1.0.12): measured with read-only accounts on FortiGate-60F 7.6.8 build3744 and FortiGate-80F 8.0.2
    # build0251 (fixtures real/fortinet/g11_20261118).
    "ipv6_routing_table": Query(
        "get router info6 routing-table",
        NO_SLOTS,
        "Show the whole IPv6 routing table (installed routes); table route with address_family ipv6 parses it.",
        high_volume=True, visibility="facts",
    ),
    "routing_table_database": Query(
        "get router info routing-table database",
        NO_SLOTS,
        "Show the IPv4 routing information base including routes that are not selected or not installed; "
        "ssh_read adds a parsed route_database object that lists the inactive routes.",
        high_volume=True, visibility="facts",
    ),
    "ipv6_routing_table_database": Query(
        "get router info6 routing-table database",
        NO_SLOTS,
        "Show the IPv6 routing information base including routes that are not selected or not installed; "
        "ssh_read adds a parsed route_database object that lists the inactive routes.",
        high_volume=True, visibility="facts",
    ),
    "bgp_neighbor_detail": Query(
        "get router info bgp neighbors {peer}",
        {"peer": Slot("addresses", "ipv4_address")},
        "Show BGP neighbor detail (state, uptime, last reset and its reason, timers, capabilities, messages) of "
        "every neighbor or of one enrolled IPv4 peer; ssh_read adds a parsed bgp_neighbors object; empty output means "
        "no BGP neighbor is configured (measured on a FortiGate without BGP); an unknown peer is no_such_neighbor.",
        high_volume=True, optional_slots=frozenset({"peer"}), empty_allowed=True, visibility="facts",
    ),
    "ipv6_bgp_neighbor_detail": Query(
        "get router info6 bgp neighbors {peer6}",
        {"peer6": Slot("addresses", "ipv6_address")},
        "Show the IPv6 address-family BGP neighbor detail of every neighbor or of one enrolled IPv6 peer; "
        "ssh_read adds a parsed bgp_neighbors object; empty output means no BGP neighbor is configured.",
        high_volume=True, optional_slots=frozenset({"peer6"}), empty_allowed=True, visibility="opaque",
    ),
    "interface_list": Query(
        "diagnose netlink interface list",
        NO_SLOTS,
        "List every kernel interface (physical, VLAN, aggregate, tunnel, loopback) with its administrative and "
        "link state, MTU, aggregate membership, RX/TX byte counters, sampled bit rates and available link speeds; "
        "ssh_read adds a parsed interfaces object using two netlink device samples and one packet-rate query.",
        high_volume=True, visibility="facts",
    ),
    "local_stp_ports": Query(
        "get system stp list", NO_SLOTS,
        "Show STP state of the ports of FortiGate hardware switches; empty output means no STP state is reported.",
        high_volume=True, empty_allowed=True, visibility="facts",
    ),
    "local_switch_vlans": Query(
        "show system virtual-switch", NO_SLOTS,
        "Show port and VLAN membership of FortiGate hardware switches. switch_read port_vlan also reads "
        "get system interface to resolve VLAN IDs. Trunk membership is reported as incomplete when unavailable.",
        high_volume=True, visibility="opaque",
    ),
    "route_lookup": Query(
        "get router info routing-table details {address}",
        IPV4_LOOKUP,
        "Show the IPv4 route for one enrolled address; for a prefix inside an enrolled lookup prefix the route of its network address.", visibility="facts",
    ),
    "ipv6_route_lookup": Query(
        "get router info6 routing-table {address}",
        {"address": Slot("addresses", "ipv6_lookup")},
        "Show the IPv6 route for one enrolled IPv6 address; for a prefix inside an enrolled lookup prefix the route of "
        "its network address, which does not show that the whole prefix is reachable.", visibility="facts",
    ),
    "policy_lookup_ipv4": Query(
        "diagnose firewall iprope lookup {src_ip} {src_port} {dst_ip} {dst_port} {protocol} {device} {pol_type}",
        {
            "src_ip": Slot("addresses", "ipv4_lookup"),
            "src_port": Slot("flow_ports", "flow_port"),
            "dst_ip": Slot("addresses", "ipv4_lookup"),
            "dst_port": Slot("flow_ports", "flow_port"),
            "protocol": Slot("ip_protocols", "ip_protocol"),
            "device": Slot("interfaces", "fortios_interface"),
            "pol_type": Slot("policy_types", "fortios_policy_type"),
        },
        "Look up the IPv4 firewall policy that matches one enrolled flow tuple; a prefix inside an enrolled lookup prefix stands for its network address.",
        high_volume=False, visibility="opaque",
    ),
    "policy_lookup_ipv6": Query(
        "diagnose firewall iprope6 lookup {src_ip} {src_port} {dst_ip} {dst_port} {protocol} {device} {pol_type}",
        {
            "src_ip": Slot("addresses", "ipv6_lookup"),
            "src_port": Slot("flow_ports", "flow_port"),
            "dst_ip": Slot("addresses", "ipv6_lookup"),
            "dst_port": Slot("flow_ports", "flow_port"),
            "protocol": Slot("ip_protocols", "ip_protocol"),
            "device": Slot("interfaces", "fortios_interface"),
            "pol_type": Slot("policy_types", "fortios_policy_type"),
        },
        "Look up the IPv6 firewall policy that matches one enrolled flow tuple; a prefix inside an enrolled lookup prefix stands for its network address.",
        high_volume=False, visibility="opaque",
    ),
    "policy_routes_ipv4": Query(
        "diagnose firewall proute list",
        NO_SLOTS,
        "Show SD-WAN rule and policy routes in the data plane for route-selection investigation.",
        high_volume=True, visibility="facts",
    ),
    "policy_route_match_ipv4": Query(
        "diagnose ip proute match {dst_ip} {src_ip} {device} {protocol} {dst_port} {src_port}",
        {
            "dst_ip": Slot("addresses", "ipv4_address"),
            "src_ip": Slot("addresses", "ipv4_address"),
            "device": Slot("interfaces", "fortios_interface"),
            "protocol": Slot("ip_protocols", "ip_protocol"),
            "dst_port": Slot("flow_ports", "flow_port"),
            "src_port": Slot("flow_ports", "flow_port"),
        },
        "Match an IPv4 tuple against kernel policy routes and report the device-selected SD-WAN interface when present. "
        "The tested read-only profiles refused this command on 7.6.8 and on the 8.0.2 VM.", visibility="opaque",
    ),
    "policy_routes_ipv6": Query(
        "diagnose firewall proute6 list",
        NO_SLOTS,
        "List IPv6 policy routing.",
        high_volume=True, visibility="opaque",
    ),
    "route_protocols": Query(
        "get router info protocols",
        NO_SLOTS,
        "Show IPv4 routing protocol status.", visibility="opaque",
    ),
    "ipv6_route_protocols": Query(
        "get router info6 protocols",
        NO_SLOTS,
        "Show IPv6 routing protocol status.", visibility="opaque",
    ),
    "arp_table": Query(
        "get system arp",
        NO_SLOTS,
        "Show the IPv4 ARP table.",
        high_volume=True, visibility="facts",
    ),
    "ipv6_neighbors": Query(
        "diagnose ipv6 neighbor-cache list",
        NO_SLOTS,
        "Show the IPv6 neighbor cache.",
        high_volume=True, visibility="opaque",
    ),
    "lldp_summary": Query(
        "diagnose lldp rx neighbor summary",
        NO_SLOTS,
        "Summarize received LLDP neighbors.",
        high_volume=True, visibility="facts",
    ),
    "bridge_mac_table": Query(
        "diagnose netlink brctl name host {switch}",
        SWITCH,
        "Show the forwarding database for one enrolled software switch.",
        high_volume=True, visibility="facts",
    ),
    "sdwan_health": Query(
        "diagnose sys sdwan health-check",
        NO_SLOTS,
        "Show existing SD-WAN health-check status without generating traffic. " + _PROFILE_ACCEPTED,
        high_volume=True, visibility="facts",
    ),
    "sdwan_member_detail": Query(
        "diagnose sys sdwan member {member}",
        {"member": Slot("sdwan_members", "fortios_sdwan_member")},
        "Show state of one enrolled SD-WAN member.", visibility="opaque",
    ),
    "sdwan_service_ipv4": Query(
        "diagnose sys sdwan service4 {rule}",
        {"rule": Slot("sdwan_rules", "fortios_sdwan_rule")},
        "Show IPv4 path selection for one enrolled SD-WAN rule.", visibility="opaque",
    ),
    "sdwan_service_ipv6": Query(
        "diagnose sys sdwan service6 {rule}",
        {"rule": Slot("sdwan_rules", "fortios_sdwan_rule")},
        "Show IPv6 path selection for one enrolled SD-WAN rule.", visibility="opaque",
    ),
    "sdwan_routes_ipv4": Query(
        "diagnose sys sdwan route {member}",
        {"member": Slot("sdwan_members", "fortios_sdwan_member")},
        "Show IPv4 SD-WAN routes for one enrolled member.",
        high_volume=True, visibility="opaque",
    ),
    "sdwan_routes_ipv6": Query(
        "diagnose sys sdwan route6 {member}",
        {"member": Slot("sdwan_members", "fortios_sdwan_member")},
        "Show IPv6 SD-WAN routes for one enrolled member.",
        high_volume=True, visibility="opaque",
    ),
    "sdwan_interface_quality": Query(
        "diagnose sys sdwan intf-sla-log {interface}",
        FORTIOS_INTERFACE,
        "Show interface quality details for one enrolled interface.",
        high_volume=True, visibility="log",
    ),
    "sdwan_sla_history": Query(
        "diagnose sys sdwan sla-log {health_check} {member}",
        {
            "health_check": Slot("sdwan_health_checks", "fortios_sdwan_health_check"),
            "member": Slot("sdwan_members", "fortios_sdwan_member"),
        },
        "Show the last ten minutes of SLA history for an enrolled health check and member.",
        high_volume=True, visibility="log",
    ),
    "link_monitor_status": Query(
        "diagnose sys link-monitor status {monitor}",
        {"monitor": Slot("link_monitors", "fortios_link_monitor")},
        "Show status of one enrolled link monitor without restarting it.", visibility="opaque",
    ),
    "ha_checksum": Query(
        "diagnose sys ha checksum cluster",
        NO_SLOTS,
        "Show HA synchronization checksums across the cluster.", visibility="opaque",
    ),
    "ha_nonsync_checksum": Query(
        "diagnose sys ha checksum show-nonsync",
        NO_SLOTS,
        "Show non-sync HA checksum information; the reference does not specify tables or members.",
        high_volume=True, visibility="opaque",
    ),
    "ha_sync_statistics": Query(
        "diagnose sys ha sync-stats",
        NO_SLOTS,
        "Show HA synchronization statistics; the reference does not define output size or peer selection.",
        high_volume=True, visibility="opaque",
    ),
    "ha_history": Query(
        "diagnose sys ha history read",
        NO_SLOTS,
        "Show the high-availability event history.",
        high_volume=True, visibility="opaque",
    ),
    "ipsec_summary": Query(
        "get vpn ipsec tunnel summary",
        NO_SLOTS,
        "Summarize IPsec tunnel state.",
        high_volume=True, visibility="facts",
    ),
    "dhcp_leases": Query(
        "execute dhcp lease-list {interface}",
        {"interface": Slot("interfaces", "fortios_interface")},
        "List DHCP leases on one enrolled interface, retaining IP/MAC/hostname association; a lease does not prove current client connectivity.",
        high_volume=True, visibility="facts",
    ),
    # dhcp dns: every lease of every DHCP server interface at once; ssh_read adds a normalized `dhcp_leases`
    # object. Measured with a read-only account on FortiGate-60F 7.6.8 build3744 (tests/fixtures/real/fortinet/
    # fortigate60f_7.6.8_g20).
    "dhcp_leases_all": Query(
        "execute dhcp lease-list",
        NO_SLOTS,
        "List the DHCP leases of all server interfaces (interface, IP, MAC, host name, VCI, SSID, AP, server ID, "
        "expiry); ssh_read adds a parsed dhcp_leases object with per-interface counts. An empty output means no lease "
        "is held; a lease does not prove current client connectivity. Needs an account that may run execute.",
        high_volume=True,
        empty_allowed=True, visibility="facts",
    ),
    # DHCP server reservations of the session VDOM, separate from the leases and the ARP table. Measured with a
    # read-only account on FortiGate-60F 7.6.9 build3752 (tests/fixtures/real/fortinet/
    # fortigate60f_7.6.9_dhcp_reservations).
    "dhcp_reservations": Query(
        "show system dhcp server",
        NO_SLOTS,
        "List the DHCP servers of the VDOM (server ID, interface, status, netmask, gateway, IP and exclude ranges) "
        "and their MAC reservations (IP, MAC, action, description) as JSON lines: one line per server, followed by "
        "one line per reservation. The configuration text itself is not returned. A reservation does not prove a "
        "lease or a connected client; read leases with dhcp_leases_all and addresses with arp_table. A reply that "
        "is cut short or has an unrecognized reservation field is incomplete. The tested FortiOS 7.6.9 read-only "
        "profile accepted this command.",
        high_volume=True, visibility="facts",
    ),
    # The first command is the catalogue anchor. The page reader verifies both sources separately.
    "dhcp_range_usage": Query(
        "show system dhcp server",
        NO_SLOTS,
        "Estimate free dynamic IPv4 addresses per DHCP range in the session VDOM. Requires dhcp_reservations "
        "and dhcp_leases_all (execute dhcp lease-list). Counts active leases, exclusions and reservations "
        "without client identifiers. Disabled, ambiguous or incomplete ranges have no capacity estimate.",
        high_volume=True, visibility="facts",
    ),
    "ipsec_tunnel_statistics": Query(
        "diagnose vpn tunnel stat",
        NO_SLOTS,
        "Show aggregate IPsec tunnel/SA and crypto-work statistics; this does not establish per-tunnel traffic bytes.", visibility="opaque",
    ),
    "ipsec_status": Query(
        "diagnose vpn ipsec status",
        NO_SLOTS,
        "Show aggregate IPsec subsystem status.", visibility="opaque",
    ),
    # ipsec status: name-scoped detail of one enrolled phase-1 tunnel. Both commands print key material even to
    # a read-only account; the Helper masks the key values right after the read (sanitize.redact_fortios_ipsec_keys).
    "ike_gateway_detail": Query(
        "diagnose vpn ike gateway list name {tunnel}",
        {"tunnel": Slot("ipsec_tunnels", "fortios_ipsec_tunnel")},
        "Show the IKE (phase 1) SAs of one enrolled IPsec tunnel: peer, IKE version, SA counts, state, proposal "
        "and DPD counters. Full IPv6 addresses are preserved and IKE session key values are masked; "
        "empty output means no IKE SA exists for the name.",
        empty_allowed=True, visibility="opaque",
    ),
    "ipsec_tunnel_detail": Query(
        "diagnose vpn tunnel list name {tunnel}",
        {"tunnel": Slot("ipsec_tunnels", "fortios_ipsec_tunnel")},
        "Show the phase 2 selectors, SA presence, packet/byte counters and DPD state of one enrolled IPsec "
        "tunnel. Full IPv6 addresses are preserved and SA key values are masked.", visibility="opaque",
    ),
    "bgp_advertised_ipv4": Query(
        "get router info bgp neighbors {peer} advertised-routes",
        {"peer": Slot("addresses", "ipv4_address")},
        "Show IPV4 routes advertised to one enrolled BGP peer.",
        high_volume=True, visibility="opaque",
    ),
    "bgp_received_ipv4": Query(
        "get router info bgp neighbors {peer} received-routes",
        {"peer": Slot("addresses", "ipv4_address")},
        "Show IPV4 routes received from one enrolled BGP peer.",
        high_volume=True, visibility="facts",
    ),
    "bgp_accepted_ipv4": Query(
        "get router info bgp neighbors {peer} routes",
        {"peer": Slot("addresses", "ipv4_address")},
        "Show IPV4 routes accepted from one enrolled BGP peer.",
        high_volume=True, visibility="opaque",
    ),
    "bgp_advertised_ipv6": Query(
        "get router info6 bgp neighbors {peer6} advertised-routes",
        {"peer6": Slot("addresses", "ipv6_address")},
        "Show IPV6 routes advertised to one enrolled BGP peer.",
        high_volume=True, visibility="opaque",
    ),
    "bgp_received_ipv6": Query(
        "get router info6 bgp neighbors {peer6} received-routes",
        {"peer6": Slot("addresses", "ipv6_address")},
        "Show IPV6 routes received from one enrolled BGP peer.",
        high_volume=True, visibility="facts",
    ),
    "bgp_accepted_ipv6": Query(
        "get router info6 bgp neighbors {peer6} routes",
        {"peer6": Slot("addresses", "ipv6_address")},
        "Show IPV6 routes accepted from one enrolled BGP peer.",
        high_volume=True, visibility="opaque",
    ),
    "ospf_interfaces_ipv4": Query(
        "get router info ospf interface",
        NO_SLOTS,
        "Show IPV4 OSPF interface state and parameters.",
        high_volume=True, visibility="opaque",
    ),
    "ospf_interfaces_ipv6": Query(
        "get router info6 ospf interface",
        NO_SLOTS,
        "Show IPV6 OSPF interface state and parameters.",
        high_volume=True, visibility="opaque",
    ),
    "bgp_summary": Query(
        "get router info bgp summary",
        NO_SLOTS,
        "Summarize IPv4 BGP peers and routes.",
        high_volume=True, visibility="facts",
    ),
    "ipv6_bgp_summary": Query(
        "get router info6 bgp summary",
        NO_SLOTS,
        "Summarize IPv6 BGP peers and routes.",
        high_volume=True, visibility="facts",
    ),
    "ospf_status": Query(
        "get router info ospf status",
        NO_SLOTS,
        "Show IPv4 OSPF process status.", visibility="opaque",
    ),
    "ipv6_ospf_status": Query(
        "get router info6 ospf status",
        NO_SLOTS,
        "Show IPv6 OSPF process status.", visibility="opaque",
    ),
    "ospf_neighbors": Query(
        "get router info ospf neighbor all",
        NO_SLOTS,
        "Show IPv4 OSPF neighbors.",
        high_volume=True, visibility="facts",
    ),
    "ipv6_ospf_neighbors": Query(
        "get router info6 ospf neighbor all",
        NO_SLOTS,
        "Show IPv6 OSPF neighbors.",
        high_volume=True, visibility="opaque",
    ),
    "bfd_neighbors": Query(
        "get router info bfd neighbor",
        NO_SLOTS,
        "Show IPv4 BFD neighbors.",
        high_volume=True, visibility="opaque",
    ),
    "ipv6_bfd_neighbors": Query(
        "get router info6 bfd neighbor",
        NO_SLOTS,
        "Show IPv6 BFD neighbors.",
        high_volume=True, visibility="opaque",
    ),
    "ntp_status": Query(
        "diagnose sys ntp status",
        NO_SLOTS,
        "Show NTP synchronization status and configured servers.", visibility="facts",
    ),
    "system_top": Query(
        "diagnose sys top 1 5 1",
        NO_SLOTS,
        "Show one fixed five-line snapshot of the busiest processes.", visibility="opaque",
    ),
    "autoupdate_status": Query(
        "diagnose autoupdate status",
        NO_SLOTS,
        "Show FortiGuard automatic-update status.", visibility="opaque",
    ),
    "autoupdate_versions": Query(
        "diagnose autoupdate versions",
        NO_SLOTS,
        "Show the installed FortiGuard package versions.",
        high_volume=True, visibility="opaque",
    ),
    "sslvpn_sessions": Query(
        "diagnose vpn ssl list",
        NO_SLOTS,
        "List active SSL VPN (Agentless VPN) sessions; absent on models without SSL VPN.",
        high_volume=True, visibility="opaque",
    ),
    "sslvpn_statistics": Query(
        "diagnose vpn ssl statistics",
        NO_SLOTS,
        "Show aggregate SSL VPN (Agentless VPN) statistics; absent on models without SSL VPN.", visibility="opaque",
    ),
    # Measured with a read-only account on FortiGate-80F 8.0.2 build0251 (fixture g08_20261117/captures.json).
    "user_devices": Query(
        "diagnose user device list",
        NO_SLOTS,
        "List the devices this FortiGate has detected (MAC, IPv4/IPv6, host name, OS, vendor, type, interface, "
        "seconds since created and last seen), including devices that are no longer connected; ssh_read adds a "
        "parsed devices object. A large seen value means the device has not been seen for that long.",
        high_volume=True, visibility="opaque",
    ),
    "firewall_auth_users": Query(
        "diagnose firewall auth list",
        NO_SLOTS,
        "List authenticated firewall users.",
        high_volume=True, visibility="opaque",
    ),
    "ips_filter_status": Query(
        "diagnose ips filter status",
        NO_SLOTS,
        "Show the IPS engine filter status.", visibility="opaque",
    ),
    "ips_anomaly_status": Query(
        "diagnose ips anomaly status",
        NO_SLOTS,
        "Show the IPS anomaly and DoS sensor status.", visibility="opaque",
    ),
    "av_outbreak_stats": Query(
        "diagnose antivirus outbreak-prevention statistics list",
        NO_SLOTS,
        "Show antivirus outbreak-prevention statistics.", visibility="opaque",
    ),
    # Measured with a read-only account on FortiGate-80F 8.0.2 build0251 (fixtures fortios_80f_802_wifi_*).
    "wifi_ap_status": Query(
        "get wireless-controller wtp-status {wtp_id}", FORTIOS_WTP,
        "Show managed access points with their radios, client counts, channel utilisation and rogue counters; "
        "wtp_id narrows the output to one access point listed in wtp_ids or returned by an earlier wifi_ap_status for this target.",
        high_volume=True, optional_slots=frozenset({"wtp_id"}), visibility="opaque",
    ),
    "wifi_vap_status": Query(
        "get wireless-controller vap-status", NO_SLOTS,
        "Show wireless virtual access points (SSIDs) with state and station counts.", visibility="facts",
    ),
    "wifi_neighbors": Query(
        "get wireless-controller scan", NO_SLOTS,
        "Show the controller scan table of neighbouring, rogue and interfering access points; "
        "the table does not name the access point that heard each neighbour.",
        high_volume=True, visibility="facts",
    ),
    "wifi_controller_status": Query(
        "get wireless-controller status", NO_SLOTS,
        "Show wireless controller session and client counters.", visibility="opaque",
    ),
    "wifi_controller_statistics": Query(
        "get wireless-controller statistics", NO_SLOTS,
        "Show wireless controller totals for sessions, clients, rogue access points and rogue clients.", visibility="opaque",
    ),
    "wifi_rf_analysis": Query(
        "get wireless-controller rf-analysis {wtp_id}", FORTIOS_WTP,
        "Show per-channel RF analysis (rssi total, rf score, overlapping and interfering access points, "
        "channel utilisation); wtp_id narrows the output to one access point listed in wtp_ids or returned by an earlier wifi_ap_status for this target.",
        high_volume=True, optional_slots=frozenset({"wtp_id"}), visibility="facts",
    ),
    "wifi_events": SequenceQuery(
        "execute log filter category event; execute log filter field subtype wireless; "
        "execute log filter view-lines {lines}; execute log display",
        {"lines": Slot(LITERAL, "wifi_log_lines"), "mac_literal": Slot(LITERAL, "wifi_mac_literal")},
        "Show the newest wireless event log records (client connect, disconnect and failure events, rogue access point events) "
        "from one SSH session with a session-local display filter (no persistent configuration write); triage prefers an enrolled read-only REST log GET. Lines is 1 to 200 and the optional mac_literal "
        "keeps only records that contain that lower-case MAC address, applied by the Helper to the redacted records "
        "of the returned lines only.",
        high_volume=True, optional_slots=frozenset({"mac_literal"}),
        commands=(
            "execute log filter category event",
            "execute log filter field subtype wireless",
            "execute log filter view-lines {lines}",
            "execute log display",
        ),
        filter_slots=frozenset({"mac_literal"}), visibility="log",
    ),
    "wifi_clients": Query(
        "diagnose wireless-controller wlac -c sta",
        NO_SLOTS,
        "Show the wireless-controller station list for clients connected to managed FortiAPs.",
        requires_device_permission="wifi read-write", read_only_account="refused",
        high_volume=True, visibility="opaque",
    ),
    "wifi_client_signal": Query(
        "diagnose wireless-controller wlac -d sta {mac}",
        {"mac": Slot("wireless_clients", "fortios_station_mac")},
        "Show association, signal, reported RSSI and noise for one enrolled station on a managed FortiAP.",
        requires_device_permission="wifi read-write", read_only_account="refused",
        pty=True, visibility="facts",
    ),
    "wifi_client_detail": Query(
        "diagnose wireless-controller wlac -d sta {mac}",
        {"mac": Slot("wireless_clients", "fortios_station_mac")},
        "Show wireless station detail for one enrolled station MAC address.",
        requires_device_permission="wifi read-write", read_only_account="refused",
        high_volume=False, visibility="opaque",
    ),
    "wifi_access_points": Query(
        "diagnose wireless-controller wlac -c wtp",
        NO_SLOTS,
        "Show access-point control records and the status reported by the wireless controller.",
        requires_device_permission="wifi read-write", read_only_account="refused",
        high_volume=True, visibility="opaque",
    ),
    "wifi_ap_detail": Query(
        "diagnose wireless-controller wlac -d wtp",
        NO_SLOTS,
        "Show wireless access-point data-plane records without resetting their state.",
        requires_device_permission="wifi read-write", read_only_account="refused",
        high_volume=True, visibility="opaque",
    ),
    "wifi_ssid_mapping": Query(
        "diagnose wireless-controller wlac -c vap",
        NO_SLOTS,
        "Show virtual access-point records for mapping wireless service interfaces and SSIDs.",
        requires_device_permission="wifi read-write", read_only_account="refused",
        high_volume=True, visibility="opaque",
    ),
}
