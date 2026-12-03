"""Cisco per-port LLDP/CDP and DHCP snooping/DAI settings."""
DISCOVERY = "port-discovery"
TRUST = "l2-trust"
VLAN = "l2-vlan-security"
TABLES = (DISCOVERY, TRUST, VLAN)
VLAN_COMMANDS = {
    "dhcp-snooping": "ip dhcp snooping vlan",
    "arp-inspection": "ip arp inspection vlan",
}
