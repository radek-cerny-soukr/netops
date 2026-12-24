"""Read-only queries for Ruckus ZoneFlex standalone APs."""

import re

from types import MappingProxyType

from netops_core.read.query import NO_SLOTS, Query

from ...identity.ruckus_zoneflex import VERSION

UPTIME = "get uptime"
DEVICE_NAME = "get device-name"
INTERFACES = "get interface"
WAN = "get ipaddr wan"
MGMT = "get ipaddr mgmt"
WLAN_LIST = "get wlanlist"
WLAN_ID = r"wlan[0-9]{1,3}"
SSID = "get ssid {wlan}"
ENCRYPTION = "get encryption {wlan}"
PMF = "get pmf {wlan}"
STATIONS = "get station {wlan} list all"
COUNTRY = "get countrycode"
CHANNEL = ("get channel wifi0", "get channel wifi1")
POWER = ("get txpower wifi0", "get txpower wifi1")
SNMP = "get snmp"
SNMPV3 = "get snmpv3"
NTP = "get ntp"
TELNET = "get telnet"
HTTP = "get http"

# Only the internal recipes use these supplementary PTY reads.
SECURITY_READ = re.compile(rf"(?:get encryption {WLAN_ID}|get pmf {WLAN_ID}|{SNMPV3}|{TELNET}|{HTTP})")

# A bounded fan-out using only deduplicated IDs from the observed WLAN table.
MAX_WLANS = 32

# What the AP prints about each service of management_access.
SERVICE_STATE = MappingProxyType({
    "telnet": re.compile(r"^[ \t]*Telnet Service is (enabled|disabled)[ \t\r]*$", re.I | re.M),
    "http": re.compile(r"^[ \t]*HTTP access is (enabled|disabled)[ \t\r]*$", re.I | re.M),
})


def _service_flags(record, page):
    """``enabled`` when the page states the same state of the service of the record, otherwise nothing."""
    statement = SERVICE_STATE.get(record.get("service"))
    states = {state.lower() == "enabled" for state in statement.findall(page)} if statement else set()
    return ("enabled",) if states == {record.get("enabled")} else ()


# In the strict disclosure mode a page keeps a boolean field only when it shows its value. The AP never prints true
# or false, so the query names the fields that the page states in words.
STATED_FLAGS = MappingProxyType({"management_access": _service_flags})

QUERIES = MappingProxyType({
    "system_info": Query(VERSION, NO_SLOTS,
        "Read model, firmware, serial number (from the login banner), device name and uptime.", visibility="opaque"),
    "ethernet_info": Query("get eth", NO_SLOTS,
        "Read Ethernet ports and link speeds; join the forwarding and VLAN table from get interface.", visibility="facts"),
    "management_ip": Query(WAN, NO_SLOTS,
        "Read WAN and management addresses with get ipaddr wan and get ipaddr mgmt where applicable.", visibility="facts"),
    "wlans": Query(WLAN_LIST, NO_SLOTS,
        "Read WLAN status, SSID, VLAN, encryption and PMF using get interface, get ssid, get encryption and get pmf. "
        "WLAN credential values are masked.", high_volume=True, visibility="opaque"),
    "clients": Query(WLAN_LIST, NO_SLOTS,
        "Read associated stations for each active AP WLAN using get station WLAN-ID list all. "
        "A complete station read with empty output means no associated stations on that WLAN.",
        high_volume=True, empty_allowed=True, visibility="facts"),
    "radios": Query(COUNTRY, NO_SLOTS,
        "Read the AP country and the channel and configured power of wifi0 and wifi1.", visibility="facts"),
    "syslog": Query("get syslog info", NO_SLOTS,
        "Read the syslog configuration and daemon state.", visibility="opaque"),
    "snmp": Query(SNMP, NO_SLOTS,
        "Read agent state, versions, contact, location, traps and SNMPv3 users using get snmp and get snmpv3. "
        "Community and key values are masked.", visibility="opaque"),
    "ntp": Query(NTP, NO_SLOTS,
        "Read the NTP servers, the sync interval, whether NTP is enabled and the device time. "
        "Enabled NTP does not mean that the clock is synchronized.", visibility="opaque"),
    "management_access": Query(TELNET, NO_SLOTS,
        "Read whether Telnet and HTTP management access are enabled using get telnet and get http.",
        visibility="facts"),
})
