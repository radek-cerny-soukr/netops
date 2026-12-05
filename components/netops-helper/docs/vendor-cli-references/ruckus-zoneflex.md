# Ruckus ZoneFlex standalone

Verification date: 2026-12-03.

The [ZoneFlex Indoor AP 104.0 User Guide (800-71241-001 Rev A)](https://support.ruckuswireless.com/documents/1137-zoneflex-indoor-ap-104-0-user-guide) documents the management, Ethernet and wireless settings. AP command syntax comes from `help get` and the command-specific help on Solo 104.0.0.0.1347. Ruckus Support also shows the [standalone WLAN and encryption CLI format](https://support.ruckuswireless.com/articles/000001670) and [a populated station list](https://support.ruckuswireless.com/articles/000008455). The [query catalogue](../query-catalog.md) has the machine-checked query names and starting commands.

## Accepted reads

| Query | Starting CLI | Parameters | Volume | Sources |
|---|---|---|---|---|
| `system_info` | `get version` | none | normal | R-ZF-INDOOR-104 |
| `ethernet_info` | `get eth` | none | normal | R-ZF-INDOOR-104 |
| `management_ip` | `get ipaddr wan` | none | normal | R-ZF-INDOOR-104 |
| `wlans` | `get wlanlist` | none | high-volume | R-ZF-INDOOR-104, R-ZF-WLAN-CLI |
| `clients` | `get wlanlist` | none | high-volume | R-ZF-INDOOR-104, R-ZF-STATION-CLI |
| `radios` | `get countrycode` | none | normal | R-ZF-INDOOR-104 |
| `syslog` | `get syslog info` | none | normal | R-ZF-INDOOR-104 |
| `snmp` | `get snmp` | none | normal | R-ZF-INDOOR-104 |

Every fresh capture validates the standalone identity with `get version` on its pinned PTY. `system_info` adds `get device-name` and `get uptime` and obtains the serial number from the login banner. `ethernet_info` joins `get eth` with `get interface`. `management_ip` adds `get ipaddr mgmt`, which can explicitly report `Network mgmt: n/a`.

`wlans` joins `get interface` and reads `get ssid <wlan>` for each AP WLAN. `clients` sends `get station <wlan> list all` for every active AP WLAN. The recipes accept up to 32 distinct AP or monitor rows from the listing. Only a validated `wlan` plus 1–3 digits is used as a CLI selector. An empty station reply ending in `OK` means the AP reported no active stations. Incomplete or refused station reads leave the aggregate incomplete.

`radios` adds `get channel wifi0`, `get channel wifi1`, `get txpower wifi0` and `get txpower wifi1`. The country code is AP-wide. `snmp` projects recognized agent, version and SNMPv2c trap settings from `get snmp`.

## Excluded commands

The Helper allowlist excludes `get encryption` and `get snmpv3` because both can return credentials. Auditor uses a separate read mode and projects its own allowlisted facts. WLAN authentication and encryption fields are null, and SNMPv3 trap details are unavailable. Core masks communities in `get snmp`, and Helper projects allowlisted agent and trap fields before returning, hashing or paging the response.

## Limitations and deferred verification

The observed hardware and software baseline is ZoneFlex 7055, Solo 104.0.0.0.1347. The built-in administrator login uses explicit `admin-bounded` / `catalogue` enrollment with a pinned host public key and a vault password. The live station list was empty on the observed AP, so populated rows use a vendor-documented parser fixture. The client IP is null when the listing has no IP column. Recovery WLANs can share a name and can be absent from the interface/VLAN table; their WLAN IDs remain separate and missing VLANs stay null.
