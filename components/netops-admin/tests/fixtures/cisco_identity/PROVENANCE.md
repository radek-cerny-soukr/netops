# Cisco identity fixtures

The tests use the anonymized IOS and NX-OS configuration captures and timer models referenced in [Cisco port settings](../cisco_port_settings/PROVENANCE.md). The tests add or remove lines in those models using the individual CLI commands issued by Admin. The operational sessions and SNMP entries are synthetic. IOS user readback follows the field names in the Cisco SNMP command reference. NX-OS user readback follows the [captured user listing](../../../../netops-auditor/tests/fixtures/cisco-nxos-taxonomy/nexus9000v-9.3.12/show-snmp-user.txt). The NX-OS model for user creation also includes the synchronization setting introduced in later firmware.

- [IOS authentication session commands and output](https://www.cisco.com/c/en/us/td/docs/switches/lan/catalyst2960x/software/release/15-2_2_e/consolidated_guide/command_reference/b_consolidated_2960x_1522e_cr/b_consolidated_1522e_cr_chapter_01011.html)
- [IOS SNMP configuration and operational readback](https://www.cisco.com/c/en/us/support/docs/ip/access-lists/13608-21.html)
- [NX-OS SNMP user and AAA synchronization](https://www.cisco.com/c/en/us/td/docs/dcn/nx-os/nexus9000/102x/configuration/system-management/cisco-nexus-9000-series-nx-os-system-management-configuration-guide-102x/m-configuring-snmp.html)

The role readbacks were captured from `show user-account NAME` on Nexus 9000v
NX-OS 9.3(12) using fresh write and check SSH sessions. The fixture keeps the
user and roles lines, including the leading tab and trailing space on the role
line, and substitutes a fictional login name. All other fields were omitted.

The invalid account request retains the lowercase, hyphenated vault-reference
form submitted to live IOS and NX-OS. It uses fictional account and vault names.

`iosxe-snmp-user.txt` transcribes the operational `show snmp user` fields
from IOS XE 17.18.2. The probe user and group names were replaced and the
engine ID was omitted. The user was absent from the running configuration.

## IOS XE 17.18.2 SNMP VACM

The `iosxe-snmp-*-17.18.2.txt` files are scoped rows from `show snmp view`,
`show snmp group` and `show snmp user`, captured with both SSH accounts on
2026-12-02 after temporary native setup. Object names are replaced and the
user engine ID is omitted. The view output renders numeric
`1.3.6.1.2.1.1.5` as `system.5`; the running configuration retains the
numeric spelling. The tests derive state transitions from these records.

The separate `iosxe-snmp-view-masks-17.18.2.txt` capture uses the same
accounts, firmware and redaction. Its configured subtrees were
`1.3.6.1.2.1.1.* excluded` and `ifEntry.*.1 included`. The output shows
zero at the wildcard subidentifier and the corresponding hexadecimal mask.

The `iosxe-snmp-trap-{config,group}-17.18.2.txt` pair was captured on 2026-12-02 from
IOL XE 17.18.2 with a temporary SNMPv3 trap recipient at a documentation address.
The group and view names were anonymized, preserving the case-only differences.
The running configuration omits the generated notification binding. Both SSH
accounts saw the literal binding in `show snmp group`.
