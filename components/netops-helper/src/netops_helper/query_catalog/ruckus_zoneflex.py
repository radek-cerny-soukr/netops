"""Read-only queries for Ruckus ZoneFlex standalone APs."""

from types import MappingProxyType

from netops_core.ruckus_zoneflex import VERSION

from .model import NO_SLOTS, Query

UPTIME = "get uptime"
DEVICE_NAME = "get device-name"
INTERFACES = "get interface"
WAN = "get ipaddr wan"
MGMT = "get ipaddr mgmt"
WLAN_LIST = "get wlanlist"
SSID = "get ssid {wlan}"
STATIONS = "get station {wlan} list all"
COUNTRY = "get countrycode"
CHANNEL = ("get channel wifi0", "get channel wifi1")
POWER = ("get txpower wifi0", "get txpower wifi1")
SNMP = "get snmp"

# A bounded fan-out using only deduplicated IDs from the observed WLAN table.
MAX_WLANS = 32

QUERIES = MappingProxyType({
    "system_info": Query(VERSION, NO_SLOTS,
        "Read model, firmware, serial number (from the login banner), device name and uptime."),
    "ethernet_info": Query("get eth", NO_SLOTS,
        "Read Ethernet ports and link speeds; join the forwarding and VLAN table from get interface."),
    "management_ip": Query(WAN, NO_SLOTS,
        "Read WAN and management addresses with get ipaddr wan and get ipaddr mgmt where applicable."),
    "wlans": Query(WLAN_LIST, NO_SLOTS,
        "Read WLAN status, SSID and VLAN by joining get interface and get ssid.", high_volume=True),
    "clients": Query(WLAN_LIST, NO_SLOTS,
        "Read associated stations for each active AP WLAN using get station WLAN-ID list all. "
        "A complete station read with empty output means no associated stations on that WLAN.",
        high_volume=True, empty_allowed=True),
    "radios": Query(COUNTRY, NO_SLOTS,
        "Read the AP country and the channel and configured power of wifi0 and wifi1."),
    "syslog": Query("get syslog info", NO_SLOTS,
        "Read the syslog configuration and daemon state."),
    "snmp": Query(SNMP, NO_SLOTS,
        "Read agent state, configured versions and SNMPv2c trap settings using get snmp."),
})
