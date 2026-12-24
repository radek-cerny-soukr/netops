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
| `ntp` | `get ntp` | none | normal | R-ZF-INDOOR-104 |
| `management_access` | `get telnet` | none | normal | R-ZF-INDOOR-104 |

Every fresh capture validates the standalone identity with `get version` on its pinned PTY. `system_info` adds `get device-name` and `get uptime` and obtains the serial number from the login banner. `ethernet_info` joins `get eth` with `get interface`. `management_ip` adds `get ipaddr mgmt`, which can explicitly report `Network mgmt: n/a`.

`wlans` joins `get interface` and reads `get ssid <wlan>` and `get encryption <wlan>` for each AP WLAN. It reads `get pmf <wlan>` when the encryption reply has no PMF field. Normalized AP WLAN records include the security type, WPA version, authentication, encryption, cipher and PMF where reported. `clients` sends `get station <wlan> list all` for every active AP WLAN. The recipes accept up to 32 distinct AP or monitor rows from the listing. Only a validated `wlan` plus 1–3 digits is used as a CLI selector. An empty station reply ending in `OK` means the AP reported no active stations. Incomplete or refused supplementary reads leave the aggregate incomplete.

`radios` adds `get channel wifi0`, `get channel wifi1`, `get txpower wifi0` and `get txpower wifi1`. The country code is AP-wide. `snmp` reads agent, version and SNMPv2c trap settings from `get snmp`, including contact and location. The `get snmpv3` reply adds a normalized v3 record with trap settings and users, including name, access (`ro`, `rw` or `trap`), authentication type and privacy type.

`ntp` reads the active and backup server, the sync interval, whether NTP is enabled and the device time from `get ntp`. Enabled NTP does not mean that the clock is synchronized: the reply has no synchronization state. A missing, repeated or unknown line leaves the read incomplete. `management_access` adds `get http` to `get telnet` and returns one record per service that was read. With HTTP disabled the AP keeps port 80 open and redirects to HTTPS.

## Redaction

The version 2 reads keep every line of the `get encryption` and `get snmpv3` replies. The Helper replaces WPA passphrases and PSKs, WEP keys, RADIUS secrets, SNMPv3 authentication and privacy keys, and SNMP communities with `<REDACTED>` before hashing, paging and caching. Field labels and blank values stay visible. The same marker applies to configured communities in `get snmp`. Older responses can contain `[REDACTED]`.

Shapes measured live on the 7055 (Solo 104.0.0.0.1347) with a synthetic value in a down test WLAN:

- WPA2-PSK: `WPA PassPhrase   : <REDACTED>`.
- WPA2 802.1X: `Authentication   : 802.1X EAP (Radius)`, `(Radius) NAS-ID`, then `Auth(P) IP`, `Auth(P) Port` and `Auth(P) Secret` for the primary authentication server and the same three `Acct(P)` lines for the primary accounting server. Only the two `Secret` values are masked; NAS-ID, addresses and ports stay.
- WEP: `\tKey 1:128-bit HEX   "<REDACTED>"` and `\tdefault transmit key: 1`. Only the text between the quotes is masked; the key number, length and type stay.

The Auditor types these WLANs (`wpa2` with `aes`, `wep`) without keeping the masked values. The firmware offers no WPA3/SAE or WPA2/WPA3 mixed mode, no DHCP server and no VLAN pooling. Backup RADIUS server lines were not measured.

## Limitations and deferred verification

The observed hardware and software baseline is ZoneFlex 7055, Solo 104.0.0.0.1347. The built-in administrator login uses explicit `admin-bounded` / `catalogue` enrollment with a pinned host public key and a vault password. The live station list was empty on the observed AP, so populated rows use a vendor-documented parser fixture. The client IP is null when the listing has no IP column. Recovery WLANs can share a name and can be absent from the interface/VLAN table; their WLAN IDs remain separate and missing VLANs stay null.
