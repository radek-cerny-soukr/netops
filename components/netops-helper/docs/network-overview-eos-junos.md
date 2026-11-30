# Network overview for Arista EOS and Junos

Call `network_overview` on the Helper HTTPS MCP endpoint with enrolled
`targets` or a device `groups` filter. For each target, enable the queries
that its enrolled account can run. The result carries an evidence reference
for each configured read and reports incomplete coverage per field.

| Platform | Identity and resources | Interfaces | Redundancy and hardware |
| --- | --- | --- | --- |
| Arista EOS | `version` supplies model, version and uptime. `cpu` supplies CPU idle and memory totals from the top headers. The CPU sample interval is unspecified. | `interfaces` distinguishes an administratively disabled port from `notconnect` or `errdisabled`. Use `interfaces_counters_errors` for cumulative error counters: `rx_errors`, `tx_errors`, `crc` (FCS), the receive categories `rx_align` and `rx_symbol`, and the transmit categories `tx_runts` and `tx_giants`. A port with a non-zero value in any of these columns is listed. A missing column or cell leaves the read incomplete while preserving known counters. | `mlag_detail` gives local state and role. Opt in to `mlag_interfaces` for local members and the reported state of their peer ports. A disagreement between the reported state counts and the member table leaves the read incomplete. |
| Junos and Junos ELS | `version` and `uptime` supply identity and age. The age is read in the forms `22:54:06`, `6d 12:43` and `1w6d 10:00`. When multiple members are printed, Helper uses the active member identified by the Virtual Chassis table or routing-engine output. An explicit five-minute CPU header gives `sample_seconds: 300`. | `interfaces` reports administratively up physical Ethernet ports whose link is down. For physical Ethernet ports listed in `read_inventory.interfaces`, `interface_details` supplies the cumulative RX, TX and CRC counters used for `with_errors` and `interface_errors_present`. This is `enrolled_interfaces` coverage. | ELS uses `virtual_chassis` and `virtual_chassis_ports` for member roles, port state and redundancy. The `firewall` group on Junos uses `chassis_cluster_status` for explicit standalone status or each redundancy group, including peer loss. |

cEOSLab 4.36.1F supplies zone or system status where the environment data is
parseable. A zone status gives no individual fan speed or sensor temperature.
A device-wide EOS PoE budget and EOS license status require further source
evidence. Junos ELS can report PoE usage and budget from the controller
table. An explicit response that the PoE subsystem is unneeded is recorded
as `not_applicable`. Junos 26.2R1.7 can explicitly report empty license
usage and inventory, which yields `licenses: []`.

On SRX, the explicit non-clustered reply establishes standalone status.
An empty or refused read leaves cluster coverage incomplete. A reported
partner state of `lost`, `unavailable` or `ineligible` is degraded.
An active Virtual Chassis needs usable member and port tables for `ok`.
A confirmed down chassis port degrades the result. A missing member port
section leaves port coverage incomplete. The SRX and
active Virtual Chassis cases are covered by replay of documented output.
The live virtual Junos capture had an inactive Virtual Chassis and an
empty environment reply. Physical hardware and populated license tables were
not measured. FortiGuard and managed Fortinet children are
`not_applicable` for these platforms.

Traffic and cumulative counters can change between two independent reads.
Use `reads` and `missing` to check the source and coverage before drawing
a conclusion about the entire device.
