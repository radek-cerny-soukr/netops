"""The reviewed ZoneFlex read commands."""

_ZONEFLEX_COMMANDS = frozenset({
    "get version", "get eth", "get ipaddr wan", "get wlanlist", "get countrycode", "get syslog info", "get snmp",
    "get ntp", "get telnet",
})
