# Cisco read qualification

Read-only SSH captures from 2026-11-27. IOSv was running 15.9(3)M12, IOSvL2 was running
15.2(20200924:215240), both IOL XE images were running 17.18.2, and Nexus 9000v was running 9.3(12).

The filename suffix identifies the command output. `interface-brief` is from `show ip interface brief`,
`interface-counters` contains complete selected blocks from `show interfaces`, and `identity`
contains only public product and firmware lines from `show version`. The other captures are from
`show interfaces status` (NX-OS uses `show interface status`), `show ip arp`,
`show mac address-table`, `show lldp neighbors detail`, `show vlan brief`, `show interfaces trunk`,
`show etherchannel summary`, and `show ip bgp summary`. `nxos-lldp-data-1` is the empty-neighbor
answer from `show lldp neighbors interface Ethernet1/1 detail` (SSH exit 244).

The fixture anonymizer replaced site identifiers and retained column alignment. The captures preserve
the original operational states, VLAN IDs and counters. The IOS XE switch reported zero EtherChannels,
and the NX-OS capture contained one management neighbor. Configuration backups replay the existing
redacted configurations in the platform fixture directories.
