# ZoneFlex 7055, Solo 104.0.0.0.1347

`pty.json` contains the login prompts, login banner, 44 read-only exchanges,
and logout from the Core SSH PTY capture. The original command order is
preserved. The fixture appends 18 SSID and station reads from the Helper
capture on the same hardware and firmware. The frames retain command echoes,
status lines, prompts, and the terminal erase sequence. Line endings were
normalized to LF. Tests replay both LF and CRLF.

The shared fixture anonymizer substituted MAC addresses, IP addresses, SSIDs,
NTP server names, the device name, and the banner serial number. Each distinct active BSSID
retains its own documentation MAC at the original column width. The anonymizer
masks SNMPv2 communities, system contact, and system location. The `get snmp`
frame comes from the Helper capture, which retained the configured SNMP
versions. `super` is the built-in role identifier.

All captured `get station … list all` responses are empty. The format of a
list with associated clients is unverified. The capture contains no pagination
or pauses long enough to verify the prompt detection under those conditions.
