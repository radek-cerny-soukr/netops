# Extreme Switch Engine (EXOS) CLI references

<a name="extreme-networks-switch-engine-cli-references"></a>

## Review baseline and limits

- Vendor: Extreme Networks.
- Product and document title: Switch Engine v33.7.1 Command References.
- Reviewed version: Switch Engine 33.7.1.
- Verification date: 2026-09-09.
- Catalog module: `components/netops-core/src/netops_core/plugins/xt/read/query_catalog/extreme.py`.

The exact machine-checked templates and per-query source links are in the [generated query catalog](../query-catalog.md); the source-ID records are in [`query-sources.json`](../query-sources.json).

These first-party command-reference pages establish syntax and intended operational behavior. They are not proof that a particular switch model, software image, feature license, or read-only AAA role permits a command. They also do not prove the bytes a session emits around the command; those are pinned separately by `tests/test_ssh_wire_safety.py`. Each target therefore requires per-query opt-in and live validation with its actual model, image, and read-only account.

All output is sensitive, untrusted device data. Interface descriptions, topology, addresses, MAC tables, VLAN names, chassis identity, process state, and hardware inventory can disclose operational details.

## Load sharing (`lag_summary`)

The fixed `lag_summary` query reads `show sharing` for `switch_read table="lag"`.
Earlier measurements on physical 33.7.1.6 switches found complete
Load Sharing Monitor output with native STATUS -6 and SSH exit status 250.
The existing Switch Engine completion rule now accepts nonempty exit-250 output only
without Switch Engine error markers and preserves `rc: 250` and `exit_status_250`.
Other exit codes and empty/error output remain failures. The legacy query name
`sharing` stays excluded; enroll `lag_summary` explicitly.

The normalized group contains `name` (configured master port), `protocol`,
`status` and `members` with per-port state. No EXOS-VM `show sharing` output was captured; the empty case replays the empty output of the physical X435 with the EXOS-VM identity.
A populated physical X440G2 33.7.1.6 sharing group with members was captured on 2026-11-10 and is replayed by the engine tests.
`aggregate` continues to use `show lacp`.

## Identity and log history dates

Helper identifies the `exos` profile from the `Image` line of `show version` and accepts both of its measured
forms. EXOS-VM 33.6.1.14 and X435/X440-G2 with 33.7.1.6-patch1-11 print
`Image : ExtremeXOS version <version> <build>`; the universal hardware models 5320-48T-8XE and 4220-12P-4X with
33.7.1.6-patch1-32 print `Image : Extreme Networks Switch Engine version <version> <build>`. Both lines give the same
version and build, and `show switch` names the model (`System Type`), for example `5320-48T-8XE-SwitchEngine`.

The Switch Engine `triage_health` report includes rejected rows from `version`, `cpu_monitoring`,
`mlag_peer`, `ntp`, and the temperature, fan, power and stacking reads in
`coverage.<query>.unparsed_lines_text`. Credential values are masked and the
existing `missing` entries still describe any gap.

`log_history` takes `begin_date` and `end_date` as `YYYY-MM-DD` and sends them to the switch as `MM/DD/YYYY`.
On 33.7.1.6-patch1-32 (5320-48T-8XE, 4220-12P-4X) and 33.7.1.6-patch1-11 (X440-G2) the switch accepts this form;
`starting date 2026-12-05` is refused with `Error: Invalid starting date format.`

With an `interface` filter, the `log_history` coverage object includes `unparsed_lines_text` (`list[str]`)
with the log lines whose records could not be parsed, in capture order and with credential values masked.
Like `untrusted_device_output`, these lines retain diagnostic text such as `password:` and
`name` in `bad community name` after credential values are masked. This also applies to cached pages:
a secret learned after the first page that a listed line contains expires the snapshot (restart at offset 0).
Without the filter, those lines stay in `untrusted_device_output` and `unparsed_lines_text` is empty.
In both cases, `unreadable_lines` counts the unparsed records and `log_capture_incomplete` signals incomplete coverage.

`accounts` (`show accounts`) and `policies` (`show policy detail`) need a device account above the `user` level:
on 5320-48T-8XE and 4220-12P-4X with 33.7.1.6-patch1-32 a `user` account receives
`This user does not have permissions for this command.` and Helper returns `permission_denied`. Leave them disabled
for a read-only enrollment, or enroll them for an account whose permission was verified.

`traceroute` and `traceroute_source` have no hop limit or probe wait. The 33.7.1 command reference lists only
`vr`, `ipv4`/`ipv6`, `ttl`, `from`, `port` and `icmp`; measured on 5320-48T-8XE (33.7.1.6-patch1-32, 2026-12-05),
`ttl 3` makes the trace start at hop 3 and still run to hop 30. A destination or path that does not answer prints
30 lines of `*` in about 100 seconds (3.3 seconds per hop), beyond the 60-second Helper read deadline. Helper then
returns `error_code: timeout` with an error text that names this cause instead of the general SSH advice; a
destination that answers returns the path.

## Accepted Phase-1 queries

The table is the conservative Phase-1 whitelist. Inventory-bound template slots require matching enrolled inventory; literal slots use their fixed syntax rules, described in the parameter scope of `docs/helper-configuration.md`. `high-volume` follows the generated catalogue definition: it is a scheduling advisory for variable collections or histories that can require continuation, and changes no authorization or runtime limit. `normal` is not a bounded-output promise.

The fixed `no-refresh` token requests a one-shot display. It is part of the reviewed command template, not a caller-supplied argument and not a persistent configuration change.

| Query name | Exact command template | Inventory slot | Volume | Primary reference |
| --- | --- | --- | --- | --- |
| `switch` | `show switch` | none | normal | E-SWITCH |
| `version` | `show version` | none | normal | E-VERSION |
| `memory` | `show memory` | none | normal | E-MEMORY |
| `cpu_monitoring` | `show cpu-monitoring` | none | high-volume | E-CPU |
| `processes` | `show process` | none | high-volume | E-PROCESS |
| `diagnostics` | `show diagnostics` | none | normal | E-DIAGNOSTICS |
| `temperature` | `show temperature` | none | normal | E-TEMPERATURE |
| `fans` | `show fans` | none | normal | E-FANS |
| `power` | `show power` | none | normal | E-POWER |
| `ports` | `show ports no-refresh` | none | high-volume | E-PORTS |
| `ports_configuration` | `show ports configuration no-refresh` | none | high-volume | E-PORTS-CONFIG |
| `interface_details` | `show port {interface} information detail` | `interfaces.extreme_physical_port` | normal | E-PORT-INFO |
| `interface_statistics` | `show ports {interface} statistics no-refresh` | `interfaces.extreme_physical_port` | normal | E-PORT-STATS |
| `interface_rx_errors` | `show ports {interface} rxerrors no-refresh` | `interfaces.extreme_physical_port` | normal | E-PORT-RX |
| `interface_tx_errors` | `show ports {interface} txerrors no-refresh` | `interfaces.extreme_physical_port` | normal | E-PORT-TX |
| `interface_transceiver` | `show ports {interface} transceiver information detail` | `interfaces.extreme_physical_port` | normal | E-PORT-TRANSCEIVER |
| `route_summary` | `show iproute summary` | none | normal | E-IPROUTE |
| `ipv6_route_summary` | `show iproute ipv6 summary` | none | normal | E-IPROUTE6 |
| `arp_table` | `show iparp` | none | high-volume | E-IPARP |
| `arp_address` | `show iparp {address}` | `addresses.ipv4_address` | normal | E-IPARP |
| `arp_interface` | `show iparp port {interface}` | `interfaces.extreme_physical_port` | high-volume | E-IPARP |
| `ipv6_neighbors` | `show neighbor-discovery cache ipv6` | none | high-volume | E-ND6 |
| `ipv6_neighbor_address` | `show neighbor-discovery cache ipv6 {address}` | `addresses.ipv6_address` | normal | E-ND6 |
| `mac_table` | `show fdb` | none | high-volume | E-FDB |
| `mac_interface` | `show fdb ports {interface}` | `interfaces.extreme_physical_port` | high-volume | E-FDB |
| `lldp_neighbors` | `show lldp neighbors` | none | high-volume | E-LLDP |
| `lldp_interface` | `show lldp port {interface} neighbors` | `interfaces.extreme_physical_port` | normal | E-LLDP |
| `lldp_interface_details` | `show lldp port {interface} neighbors detailed` | `interfaces.extreme_physical_port` | normal | E-LLDP |
| `vlan_summary` | `show vlan` | none | high-volume | E-VLAN |
| `vlan_detail` | `show vlan detail` | none | high-volume | E-VLAN |
| `lacp` | `show lacp` | none | high-volume | E-LACP |
| `lag_summary` | `show sharing` | none | high-volume | E-INDEX |
| `stp_summary` | `show stpd` | none | high-volume | E-STPD |
| `stp_detail` | `show stpd detail` | none | high-volume | E-STPD |
| `stacking` | `show stacking` | none | normal | E-INDEX |
| `stacking_support` | `show stacking-support` | none | normal | E-INDEX |
| `stacking_detail` | `show stacking detail` | none | high-volume | E-STACK-GUIDE |
| `stacking_ports` | `show stacking stack-ports` | none | normal | E-STACK-GUIDE |
| `stack_slot_detail` | `show slot detail` | none | high-volume | E-STACK-SLOT |
| `inline_power` | `show inline-power` | none | normal | E-INDEX |
| `inline_power_port` | `show inline-power info ports {interface}` | `interfaces.extreme_physical_port` | normal | E-INDEX |
| `access_list_counters` | `show access-list counter` | none | high-volume | E-INDEX |
| `qos_profiles` | `show qosprofile` | none | normal | E-INDEX |
| `licenses` | `show licenses` | none | normal | E-INDEX |
| `ntp` | `show ntp` | none | normal | E-INDEX |
| `sntp_client` | `show sntp-client` | none | normal | E-INDEX |
| `sessions` | `show session` | none | normal | E-INDEX |
| `elrp` | `show elrp` | none | normal | E-INDEX |
| `mcast_cache_summary` | `show mcast cache summary` | none | normal | E-INDEX |
| `mirror` | `show mirror` | none | normal | E-INDEX |
| `edp_neighbors` | `show edp` | none | high-volume | E-INDEX |
| `edp_ports` | `show edp ports all` | none | high-volume | E-EDP |
| `ports_description` | `show ports description` | none | high-volume | E-INDEX |
| `ports_rx_errors` | `show ports rxerrors no-refresh` | none | high-volume | E-INDEX |
| `ports_tx_errors` | `show ports txerrors no-refresh` | none | high-volume | E-INDEX |
| `ipconfig` | `show ipconfig` | none | high-volume | E-INDEX |
| `route_table` | `show iproute` | none | high-volume | E-INDEX |
| `ipv6_route_table` | `show iproute ipv6` | none | high-volume | E-INDEX |
| `lldp_neighbors_detail` | `show lldp neighbors detailed` | none | high-volume | E-INDEX |
| `stp_ports` | `show stpd s0 ports` | none | high-volume | E-INDEX |
| `mlag_peer` | `show mlag peer` | none | normal | E-INDEX |
| `mlag_ports` | `show mlag ports` | none | high-volume | E-INDEX |
| `inline_power_stats` | `show inline-power stats` | none | normal | E-INDEX |
| `ntp_association` | `show ntp association` | none | normal | E-INDEX |
| `log_history` | `show log messages {source} severity {severity} starting date {begin_date} time {begin_time} ending date {end_date} time {end_time}` | `begin_date -> None.log_date, begin_time -> None.log_time, end_date -> None.log_date, end_time -> None.log_time, interface -> interfaces.extreme_physical_port, severity -> None.exos_log_severity, source -> None.exos_log_source` | high-volume | E-LOG |
| `log_messages` | `show log messages memory-buffer` | none | high-volume | E-INDEX |
| `log_warnings` | `show log messages memory-buffer severity warning` | none | high-volume | E-INDEX |
| `log_configuration` | `show log configuration` | none | high-volume | E-INDEX |

NetOps 1.0.12 adds these templates:

| Query name | Exact command template | Inventory slot | Volume | Primary references |
| --- | --- | --- | --- | --- |
| `access_lists` | `show access-list` | none | high-volume | E-INDEX |
| `policies` | `show policy detail` | none | high-volume | E-INDEX |
| `policy_details` | `show policy {policy}` | `None.acl_policy` | high-volume | E-INDEX |
| `dhcp_server` | `show dhcp-server vlan {vlan}` | `vlans.vlan_name` | high-volume | E-INDEX |
| `bootprelay` | `show bootprelay` | none | normal | E-INDEX |
| `bootprelay_configuration` | `show bootprelay configuration` | none | high-volume | E-INDEX |
| `radius` | `show radius` | none | high-volume | E-INDEX |
| `tacacs` | `show tacacs` | none | high-volume | E-INDEX |
| `accounts` | `show accounts` | none | high-volume | E-INDEX |
| `netlogin` | `show netlogin` | none | high-volume | E-INDEX |
| `netlogin_port` | `show netlogin port {interface}` | `interfaces.extreme_physical_port` | high-volume | E-INDEX |
| `dns_client` | `show dns-client` | none | normal | E-INDEX |
| `dns_lookup` | `nslookup {name}` | `None.diagnostic_dns_name` | normal | E-INDEX |
| `management` | `show management` | none | high-volume | E-INDEX |
| `snmp_engine` | `show snmpv3 engine-info` | none | normal | E-INDEX |
| `snmp_targets` | `show snmpv3 target-addr` | none | high-volume | E-SNMPV3-TARGET |
| `dhcp_snooping` | `show ip-security dhcp-snooping {vlan}` | `vlans.vlan_name` | high-volume | E-INDEX |
| `dhcp_snooping_violations` | `show ip-security dhcp-snooping violations vlan {vlan}` | `vlans.vlan_name` | high-volume | E-INDEX |
| `mac_address` | `show fdb {mac}` | `None.mac_literal` | high-volume | E-INDEX |
| `mac_vlan` | `show fdb vlan {vlan_id}` | `None.vlan_id` | high-volume | E-INDEX |
| `arp_vlan` | `show iparp vlan {vlan_id}` | `None.vlan_id` | high-volume | E-INDEX |

The `management` read retains SNMP community counts and notification receiver
rows. It masks the community values and retains receiver addresses, ports,
versions and flags. Service reads preserve credential labels and mask their
values before paging.

### Source-backed port syntax decisions

The two global port queries are distinct bounded views, not aliases:

- `show ports no-refresh` follows the official `show ports {port_list | tag tag} {no-refresh | refresh}` grammar and returns a one-shot operational port summary.
- `show ports configuration no-refresh` follows the official `show ports {mgmt | port_list | tag tag} configuration {no-refresh | refresh}` grammar and returns a one-shot Layer 1 view of administrative state, link state, autonegotiation, configured and actual speed and duplex, flow control, load sharing, and media. It is not a complete configuration-reading command.

Every `{interface}` slot is exactly one enrolled physical-port token. The conservative accepted forms are:

- a non-zero decimal physical port on a standalone switch, for example `1`;
- a two-component `slot:port` token on a stack, or `port:channel` on a supported standalone channelized port, for example `1:1` or `49:4`;
- a configured standalone `slot/port` token, for example `1/47`;
- a three-component `slot:port:channel` token on a supported channelized stack port, for example `2:49:4`.

Each decimal component is canonical, non-zero, and bounded to three digits. Ranges, lists, `all`, tags, wildcards, whitespace, extra CLI tokens, mixed separators, and three-component slash forms are rejected. The official `configure system ports notation [slot:port | slot/port]` command documents the optional standalone notation only; that mutating command is not present in the Phase-1 catalog.

<a name="extremexos-3371-query-grammar"></a>

### Switch Engine 33.7.1 query grammar

The Switch Engine 33.7.1 read profile uses exact documented grammar for stacking, stacking_support, inline_power, access_list_counters, qos_profiles, licenses, ntp, sntp_client, sessions, elrp, mcast_cache_summary, mirror, edp_neighbors and stp_detail. The NetOps 1.0.7 additions (`ports_description`, `ports_rx_errors`, `ports_tx_errors`, `ipconfig`, `route_table`, `ipv6_route_table`, `lldp_neighbors_detail`, `stp_ports`, `mlag_peer`, `mlag_ports`, `inline_power_stats`, `ntp_association`, `log_messages`, `log_warnings`, `log_configuration`) were run on four physical switches (X435-8P-4S and three X440G2-12p-10G4, all 33.7.1.6); their output is stored in `tests/fixtures/real/exos`. Account permissions and feature availability must be validated for the enrolled build; catalogue presence is not an authorization grant.

`inline_power_port` follows `show inline-power info {detail} ports {port_list}` with one enrolled port. The `all` token is not an enrolled single-port value and is refused; verify the exact build and account permission for that slotted query.

Measured refusals from the same session, recorded as facts rather than candidates:

- `show stacking configuration` returned `%% Unrecognized command` in the earlier 33.7.1 session.
- `show accounts` is refused for a user-level account. That is a property of the read-only boundary, not of the catalogue, and the command stays out.
- `show ip-security dhcp-snooping entries` is answered with `%% Incomplete command`; the binding database can only be asked for one VLAN, and Phase 1 has no VLAN inventory type.
- `show log configuration` was first left out as configuration and log content. NetOps 1.0.7 adds it and the two fixed buffer templates (see below), and NetOps 1.0.12 adds `log_history`, one fixed template whose source (`memory-buffer` or `nvram`), severity and time window are validated literals; `show log` with `match`, `events` or any other variant stays refused by the show-family policy.

### EXOS-VM 33.6.1.14 compatibility

Every catalogue template available at that time (slot values `1`, VLAN `Default`) was run on the EXOS-VM 33.6.1.14 of the GNS3 lab with a user-level account on 2026-11-08; the anonymised output is `tests/fixtures/real/exos/exosvm_33.6.1.14` (`vlan_details`, `interface_details`, `ipv6_route_summary`, `ipv6_neighbor_address` and `stacking` end with exit status 250, `stacking_support` and `qos_profiles` with 254).

The virtual-switch profile is bounded to Switch Engine 33.6.1.14, its user-level account and explicit legacy SSH policy. Exit status and parser interpretation are separate from device feature availability; compatibility with an unlisted physical switch is not implied. See [compatibility boundaries](../../../../docs/compatibility-boundaries.md).

The Switch Engine 33.6.1.14 virtual-image profile differs from the 33.7.1 hardware profile: `show qosprofile` can be incomplete, `show stacking-support` unrecognized, and `show stacking` can report `Method is not implemented on this platform.` with status 250 (measured before NetOps 1.0). Helper reports that unsupported-platform response as `device_cli_error`; a status alone does not establish successful interpretation.

### Version, model, and feature constraints

- The documentation baseline is 33.7.1. A switch running another Switch Engine release must be reviewed against that release before these templates are assumed compatible.
- Temperature, fan, power, diagnostics, and transceiver output depends on chassis and port hardware. Unsupported components can produce empty or unsupported results without making the command mutating.
- IPv4/IPv6 routing, Neighbor Discovery, LLDP, VLAN, LAG/LACP, and STP queries depend on the corresponding features, protocols, and licenses being present and enabled.
- Port identifiers are model-, topology-, channelization-, and configured-notation-dependent. Every port-bearing template uses the exact `interfaces` inventory; callers cannot synthesize a port discovered in output.
- High-volume queries are `cpu_monitoring`, `processes`, `ports`, `ports_configuration`, `arp_table`, `arp_interface`, `ipv6_neighbors`, `mac_table`, `mac_interface`, `lldp_neighbors`, `vlan_summary`, `vlan_detail`, `lacp`, `stp_summary`, `stp_detail`, `access_list_counters`, `edp_neighbors`, `ports_description`, `ports_rx_errors`, `ports_tx_errors`, `ipconfig`, `route_table`, `ipv6_route_table`, `lldp_neighbors_detail`, `stp_ports`, `mlag_ports`, `log_messages`, `log_warnings` and `log_configuration`. Prefer a normal scoped variant where one exists and answers the question; the scoped ARP and FDB collections remain high-volume because one port can still contain many entries.
- Output fields and table size are not a stable API contract. Consumers must handle the result as untrusted text.

## Explicitly excluded

| Excluded class | Examples | Reason |
| --- | --- | --- |
| Full or general configuration reading or export | `show configuration`, saved configuration, backup/export/upload of configuration | Complete configuration can expose credentials, management settings, topology, and policy. Phase 1 intentionally has no complete configuration-reading capability; the fixed `show ports configuration no-refresh` table is only a bounded port-state view. |
| Support and bulk collection | `show tech-support`, support bundles, full diagnostic collections | These can aggregate configuration and logs, generate very large output, and add meaningful device load. |
| Logs, monitoring, and packet capture | `show log` variants other than the fixed `log_messages`, `log_warnings`, `log_configuration` and `log_history` templates, live monitor streams, packet capture, debug output | The output can be secret-bearing or unbounded; only the fixed templates, with the validated source, severity and time window of `log_history`, have a safe contract. |
| Debug and tracing | debug/trace enable, filter, or state-changing diagnostic commands | Debug state can persist and can affect performance or runtime behavior. |
| Mutation or lifecycle control | configure/create/delete/enable/disable, clear, reset, restart, reboot, test, save, or upload operations | These alter persistent configuration or live state and are outside the read-only server. |
| Free-form CLI | arbitrary `show` suffixes, output pipes, caller-provided refresh mode | A caller-controlled command defeats the named-template and typed-inventory boundary. |

## Deferred: live-test-only candidates

No command in this section is callable. It records useful gaps that need exact 33.7.1 syntax review plus live read-only AAA and wire testing before a future whitelist change.

- VLAN tags, lists and broad selectors remain excluded. The separately documented `vlan_details` addition accepts only an enrolled VLAN name; fixed slot-free `vlan_detail` reads all VLANs without accepting a selector.
- Broader DHCP-snooping queries remain excluded; `dhcp_snooping_entries` below is limited to one enrolled VLAN name.
- Additional dynamic-routing detail is deferred until each protocol command has a bounded summary form, feature/license constraints, and read-only behavior verified on supported hardware.
- Any command that enters a refresh loop, prompts interactively, or requires a session-wide display setting remains deferred even if its visible output is operational.

Vendor documentation alone is insufficient to move a candidate from this section into the accepted table.

## Primary source manifest

All links are first-party Extreme Networks Switch Engine command-reference pages. The one `show stpd` link uses the Common EXOS/Switch Engine path linked from the v33.7.1 reference set.

| ID | Official document title and version | Query-name mapping | URL |
| --- | --- | --- | --- |
| E-INDEX | Switch Engine v33.7.1 Command References | baseline and command index for all accepted Extreme query names; chapter source for `stacking`, `stacking_support`, `inline_power`, `inline_power_port`, `access_list_counters`, `qos_profiles`, `licenses`, `ntp`, `sntp_client`, `sessions`, `elrp`, `mcast_cache_summary`, `mirror` and `edp_neighbors` | https://documentation.extremenetworks.com/Switch%20Engine%20v33.7.1%20Command%20References/content/documents/Switch_Operating_Systems/Switch_Engine/Command_References/structure_of_this_guide_1.shtml |
| E-SNMPV3-TARGET | Switch Engine v33.7.1 Command References: `show snmpv3 target-addr` | `snmp_targets` | https://documentation.extremenetworks.com/Switch%20Engine%20v33.7.1%20Command%20References/content/documents/Switch_Operating_Systems/Switch_Engine/Command_References/show_snmpv3_target_addr.shtml |
| E-LOG | ExtremeXOS Command Reference Guide: show log | `log_history` | https://documentation.extremenetworks.com/exos_commands_22.5/GUID-7A4531BF-8FAE-467D-8EC1-DB655E06C04B.shtml |
| E-SWITCH | Switch Engine v33.7.1 Command References: `show switch` | `switch` | https://documentation.extremenetworks.com/Switch%20Engine%20v33.7.1%20Command%20References/content/documents/Switch_Operating_Systems/Switch_Engine/Command_References/show_switch.shtml |
| E-VERSION | Switch Engine v33.7.1 Command References: `show version` | `version` | https://documentation.extremenetworks.com/Switch%20Engine%20v33.7.1%20Command%20References/content/documents/Switch_Operating_Systems/Switch_Engine/Command_References/show_version.shtml |
| E-MEMORY | Switch Engine v33.7.1 Command References: `show memory` | `memory` | https://documentation.extremenetworks.com/Switch%20Engine%20v33.7.1%20Command%20References/content/documents/Switch_Operating_Systems/Switch_Engine/Command_References/show_memory.shtml |
| E-CPU | Switch Engine v33.7.1 Command References: `show cpu-monitoring` | `cpu_monitoring` | https://documentation.extremenetworks.com/Switch%20Engine%20v33.7.1%20Command%20References/content/documents/Switch_Operating_Systems/Switch_Engine/Command_References/show_cpu_monitoring.shtml |
| E-PROCESS | Switch Engine v33.7.1 Command References: `show process` | `processes` | https://documentation.extremenetworks.com/Switch%20Engine%20v33.7.1%20Command%20References/content/documents/Switch_Operating_Systems/Switch_Engine/Command_References/show_process.shtml |
| E-DIAGNOSTICS | Switch Engine v33.7.1 Command References: `show diagnostics` | `diagnostics` | https://documentation.extremenetworks.com/Switch%20Engine%20v33.7.1%20Command%20References/content/documents/Switch_Operating_Systems/Switch_Engine/Command_References/show_diagnostics.shtml |
| E-TEMPERATURE | Switch Engine v33.7.1 Command References: `show temperature` | `temperature` | https://documentation.extremenetworks.com/Switch%20Engine%20v33.7.1%20Command%20References/content/documents/Switch_Operating_Systems/Switch_Engine/Command_References/show_temperature.shtml |
| E-EDP | Switch Engine v33.7.1 User Guide: Extreme Discovery Protocol | all-port EDP selector | [Official user guide](https://documentation.extremenetworks.com/Switch%20Engine%20v33.7.1%20User%20Guide/content/documents/Switch_Operating_Systems/Switch_Engine/User_Guide/extreme_discovery_protocol.shtml) |
| E-FANS | Switch Engine v33.7.1 Command References: `show fans` | `fans` | https://documentation.extremenetworks.com/Switch%20Engine%20v33.7.1%20Command%20References/content/documents/Switch_Operating_Systems/Switch_Engine/Command_References/show_fans.shtml |
| E-POWER | Switch Engine v33.7.1 Command References: `show power` | `power` | https://documentation.extremenetworks.com/Switch%20Engine%20v33.7.1%20Command%20References/content/documents/Switch_Operating_Systems/Switch_Engine/Command_References/show_power.shtml |
| E-PORTS | Switch Engine v33.7.1 Command References: `show ports` | `ports` | https://documentation.extremenetworks.com/Switch%20Engine%20v33.7.1%20Command%20References/content/documents/Switch_Operating_Systems/Switch_Engine/Command_References/show_ports.shtml |
| E-PORTS-CONFIG | Switch Engine v33.7.1 Command References: `show ports configuration` | `ports_configuration` | https://documentation.extremenetworks.com/Switch%20Engine%20v33.7.1%20Command%20References/content/documents/Switch_Operating_Systems/Switch_Engine/Command_References/show_ports_configuration.shtml |
| E-PORT-NUM-STANDALONE | Switch Engine v33.7.1 Command References: Stand-alone Switch Numerical Ranges | single-port inventory grammar | https://documentation.extremenetworks.com/Switch%20Engine%20v33.7.1%20Command%20References/content/documents/Switch_Operating_Systems/Switch_Engine/Command_References/stand_alone_switch_numerical_ranges.shtml |
| E-PORT-NUM-STACK | Switch Engine v33.7.1 Command References: SummitStack Numerical Ranges | single-port inventory grammar | https://documentation.extremenetworks.com/Switch%20Engine%20v33.7.1%20Command%20References/content/documents/Switch_Operating_Systems/Switch_Engine/Command_References/summitstack_numerical_ranges.shtml |
| E-PORT-NOTATION | Switch Engine v33.7.1 Command References: `configure system ports notation` | documentation-only source for standalone `slot:port` and `slot/port` forms; command is not callable | https://documentation.extremenetworks.com/Switch%20Engine%20v33.7.1%20Command%20References/content/documents/Switch_Operating_Systems/Switch_Engine/Command_References/configure_system_ports_notation.shtml |
| E-PORT-INFO | Switch Engine v33.7.1 Command References: `show port information` | `interface_details` | https://documentation.extremenetworks.com/Switch%20Engine%20v33.7.1%20Command%20References/content/documents/Switch_Operating_Systems/Switch_Engine/Command_References/show_port_information.shtml |
| E-PORT-STATS | Switch Engine v33.7.1 Command References: `show ports statistics` | `interface_statistics` | https://documentation.extremenetworks.com/Switch%20Engine%20v33.7.1%20Command%20References/content/documents/Switch_Operating_Systems/Switch_Engine/Command_References/show_ports_statistics.shtml |
| E-PORT-RX | Switch Engine v33.7.1 Command References: `show ports rxerrors` | `interface_rx_errors` | https://documentation.extremenetworks.com/Switch%20Engine%20v33.7.1%20Command%20References/content/documents/Switch_Operating_Systems/Switch_Engine/Command_References/show_ports_rxerrors.shtml |
| E-PORT-TX | Switch Engine v33.7.1 Command References: `show ports txerrors` | `interface_tx_errors` | https://documentation.extremenetworks.com/Switch%20Engine%20v33.7.1%20Command%20References/content/documents/Switch_Operating_Systems/Switch_Engine/Command_References/show_ports_txerrors.shtml |
| E-PORT-TRANSCEIVER | Switch Engine v33.7.1 Command References: `show ports transceiver information detail` | `interface_transceiver` | https://documentation.extremenetworks.com/Switch%20Engine%20v33.7.1%20Command%20References/content/documents/Switch_Operating_Systems/Switch_Engine/Command_References/show_ports_transceiver_informationdetail.shtml |
| E-IPROUTE | Switch Engine v33.7.1 Command References: `show iproute` | `route_summary` | https://documentation.extremenetworks.com/Switch%20Engine%20v33.7.1%20Command%20References/content/documents/Switch_Operating_Systems/Switch_Engine/Command_References/show_iproute.shtml |
| E-IPROUTE6 | Switch Engine v33.7.1 Command References: `show iproute ipv6` | `ipv6_route_summary` | https://documentation.extremenetworks.com/Switch%20Engine%20v33.7.1%20Command%20References/content/documents/Switch_Operating_Systems/Switch_Engine/Command_References/show_iproute_ipv6.shtml |
| E-IPARP | Switch Engine v33.7.1 Command References: `show iparp` | `arp_table`, `arp_address`, `arp_interface` | https://documentation.extremenetworks.com/Switch%20Engine%20v33.7.1%20Command%20References/content/documents/Switch_Operating_Systems/Switch_Engine/Command_References/show_iparp.shtml |
| E-ND6 | Switch Engine v33.7.1 Command References: `show neighbor-discovery cache ipv6` | `ipv6_neighbors`, `ipv6_neighbor_address` | https://documentation.extremenetworks.com/Switch%20Engine%20v33.7.1%20Command%20References/content/documents/Switch_Operating_Systems/Switch_Engine/Command_References/show_neighbor_discovery_cache_ipv6.shtml |
| E-FDB | Switch Engine v33.7.1 Command References: `show fdb` | `mac_table`, `mac_interface` | https://documentation.extremenetworks.com/Switch%20Engine%20v33.7.1%20Command%20References/content/documents/Switch_Operating_Systems/Switch_Engine/Command_References/show_fdb.shtml |
| E-LLDP | Switch Engine v33.7.1 Command References: `show lldp neighbors` | `lldp_neighbors`, `lldp_interface`, `lldp_interface_details` | https://documentation.extremenetworks.com/Switch%20Engine%20v33.7.1%20Command%20References/content/documents/Switch_Operating_Systems/Switch_Engine/Command_References/show_lldp_neighbors.shtml |
| E-VLAN | Switch Engine v33.7.1 Command References: `show vlan` | `vlan_summary`, `vlan_details`, `vlan_detail` | https://documentation.extremenetworks.com/Switch%20Engine%20v33.7.1%20Command%20References/content/documents/Switch_Operating_Systems/Switch_Engine/Command_References/show_vlan.shtml |
| E-LACP | Switch Engine v33.7.1 Command References: `show lacp` | `lacp` | https://documentation.extremenetworks.com/Switch%20Engine%20v33.7.1%20Command%20References/content/documents/Switch_Operating_Systems/Switch_Engine/Command_References/show_lacp.shtml |
| E-STACK-GUIDE | Switch Engine 33.7.1 User Guide, stack verification | `stacking_detail`, `stacking_ports` | https://documentation.extremenetworks.com/Switch%20Engine%20v33.7.1%20User%20Guide/content/documents/Switch_Operating_Systems/Switch_Engine/User_Guide/verifying_the_configuration.shtml |
| E-STACK-SLOT | ExtremeXOS 32.7.1 Command Reference, slot output | `stack_slot_detail` | https://documentation.extremenetworks.com/exos_commands_32.7.1/GUID-DFA267A2-C724-4E67-B4B2-78A41D75020E.shtml |
| E-STPD | Switch Engine v33.7.1 command set, Common EXOS/Switch Engine reference: `show stpd` | `stp_summary`, `stp_detail` | https://documentation.extremenetworks.com/Switch%20Engine%20v33.7.1%20Command%20References/content/documents/Switch_Operating_Systems/Common_EXOS_Switch_Engine/33.4.1/show_stpd.shtml |

## Scoped diagnostic queries

These opt-in templates are included in NetOps 1.0. The 20-21 September 2026 results below are direct CLI observations made before 1.0, not end-to-end MCP tests of these additions. Enrollment never derives automatically from device output. The existing dated measurements earlier on this page cover the earlier catalogue only.

| Query | Source | Live result |
|---|---|---|
| `vlan_details` | [E-VLAN](https://documentation.extremenetworks.com/Switch%20Engine%20v33.7.1%20Command%20References/content/documents/Switch_Operating_Systems/Switch_Engine/Command_References/show_vlan.shtml) | Switch Engine 33.7.1 returned complete details with status 250 on three VLANs; interactive comparison confirmed the output. The existing exec contract preserves this status. |
| `dhcp_snooping_entries` | [E-INDEX](https://documentation.extremenetworks.com/Switch%20Engine%20v33.7.1%20Command%20References/content/documents/Switch_Operating_Systems/Switch_Engine/Command_References/structure_of_this_guide_1.shtml) | Switch Engine 33.7.1 returned a binding table with exit status 0. |

NetOps 1.0.12 adds the following scoped templates; the September 2026 results above do not cover them:

| Query name | Exact command template | Inventory slot | Volume | Primary references |
| --- | --- | --- | --- | --- |
| `port_utilization` | `show ports {interface} utilization bandwidth` | `interfaces.extreme_physical_port` | normal | E-INDEX |
| `port_packets` | `show ports {interface} utilization packets` | `interfaces.extreme_physical_port` | normal | E-INDEX |
| `lacp_member` | `show lacp member-port {interface} detail` | `interfaces.extreme_physical_port` | normal | E-INDEX |
| `stp_domain_ports` | `show stpd {domain} ports` | `services.service` | high-volume | E-STPD |
| `stp_port_detail` | `show stpd {domain} ports {interface} detail` | `domain -> services.service, interface -> interfaces.extreme_physical_port` | normal | E-STPD |
| `port_qos` | `show ports {interface} qosmonitor no-refresh` | `interfaces.extreme_physical_port` | normal | E-INDEX |
| `port_qos_drops` | `show ports {interface} qosmonitor congestion no-refresh` | `interfaces.extreme_physical_port` | normal | E-INDEX |
| `igmp_snooping` | `show igmp snooping` | none | high-volume | E-INDEX |
| `igmp_groups` | `show igmp group` | none | high-volume | E-INDEX |
| `ipconfig_ipv6` | `show ipconfig ipv6` | none | high-volume | E-INDEX |

### Exact query templates

Acceptance here describes the code whitelist only. The live-result limitations above still apply.

| Query name | Exact command template | Inventory slot | Volume | Primary references |
| --- | --- | --- | --- | --- |
| `vlan_details` | `show vlan {vlan}` | `vlans.vlan_name` | high-volume | E-VLAN |
| `dhcp_snooping_entries` | `show ip-security dhcp-snooping entries vlan {vlan}` | `vlans.vlan_name` | high-volume | E-INDEX |

The slot-free `vlan_detail` (`show vlan detail`) follow-up was captured read-only on 2026-11-09 on EXOS-VM 33.6.1.14, X435 31.7.3.37 and three X440G2 33.7.1.6 switches; see `tests/fixtures/real/extreme_exos/*_pty*`. It supplies Tag/Untag port membership for `port_vlan`, without terminal-setting changes or new privileges.

## Additional exact query templates

| Query name | Exact command template | Inventory slot | Volume | Primary references |
| --- | --- | --- | --- | --- |
| `ping` | `ping count 5 vr {vr} {address}` | `address -> addresses.ipv4_address, vr -> virtual_routers.vr` | normal | E-SWITCH-ROUTING-PING |
| `ping_source` | `ping count 5 vr {vr} {address} from {source}` | `address -> addresses.ipv4_address, source -> addresses.ipv4_address, vr -> virtual_routers.vr` | normal | E-SWITCH-ROUTING-PING |
| `traceroute` | `traceroute vr {vr} {address}` | `address -> addresses.ipv4_address, vr -> virtual_routers.vr` | normal | E-SWITCH-ROUTING-TRACE |
| `traceroute_source` | `traceroute vr {vr} {address} from {source}` | `address -> addresses.ipv4_address, source -> addresses.ipv4_address, vr -> virtual_routers.vr` | normal | E-SWITCH-ROUTING-TRACE |
| `ospf_neighbors` | `show ospf neighbor` | none | high-volume | E-SWITCH-ROUTING-OSPF-NEIGHBOR |
| `ospf_interfaces` | `show ospf interfaces` | none | high-volume | E-SWITCH-ROUTING-OSPF-INTERFACES |
| `ospf_lsdb` | `show ospf lsdb` | none | high-volume | E-SWITCH-ROUTING-OSPF-LSDB |
| `ospfv3_neighbors` | `show ospfv3 neighbor` | none | high-volume | E-SWITCH-ROUTING-OSPFV3-NEIGHBOR |
| `ospfv3_interfaces` | `show ospfv3 interfaces` | none | high-volume | E-SWITCH-ROUTING-OSPFV3-INTERFACES |
| `bgp_summary` | `show bgp neighbor` | none | high-volume | E-SWITCH-ROUTING-BGP-NEIGHBOR |
| `bgp_neighbor` | `show bgp neighbor {address}` | `addresses.ipv4_address` | high-volume | E-SWITCH-ROUTING-BGP-NEIGHBOR |
| `bgp_routes` | `show bgp routes all` | none | high-volume | E-SWITCH-ROUTING-BGP-ROUTES |
| `vrrp` | `show vrrp` | none | high-volume | E-SWITCH-ROUTING-VRRP |
| `bfd_sessions` | `show bfd session vr all` | none | high-volume | E-SWITCH-ROUTING-BFD |
| `route_table_vr` | `show iproute vr {vr}` | `virtual_routers.vr` | high-volume | E-IPROUTE |
| `ipv6_route_table_vr` | `show iproute ipv6 vr {vr}` | `virtual_routers.vr` | high-volume | E-IPROUTE6 |
| `arp_table_vr` | `show iparp vr {vr}` | `virtual_routers.vr` | high-volume | E-IPARP |
| `ipv6_neighbors_vr` | `show neighbor-discovery cache ipv6 vr {vr}` | `virtual_routers.vr` | high-volume | E-ND6 |

- [E-SWITCH-ROUTING-BFD](https://documentation.extremenetworks.com/Switch%20Engine%20v33.7.1%20Command%20References/content/documents/Switch_Operating_Systems/Switch_Engine/Command_References/show_bfd_session_vr_all.shtml)
- [E-SWITCH-ROUTING-BGP-NEIGHBOR](https://documentation.extremenetworks.com/Switch%20Engine%20v33.7.1%20Command%20References/content/documents/Switch_Operating_Systems/Switch_Engine/Command_References/show_bgp_neighbor.shtml)
- [E-SWITCH-ROUTING-BGP-ROUTES](https://documentation.extremenetworks.com/Switch%20Engine%20v33.7.1%20Command%20References/content/documents/Switch_Operating_Systems/Switch_Engine/Command_References/show_bgp_routes.shtml)
- [E-SWITCH-ROUTING-OSPF-INTERFACES](https://documentation.extremenetworks.com/Switch%20Engine%20v33.7.1%20Command%20References/content/documents/Switch_Operating_Systems/Switch_Engine/Command_References/show_ospf_interfaces.shtml)
- [E-SWITCH-ROUTING-OSPF-LSDB](https://documentation.extremenetworks.com/Switch%20Engine%20v33.7.1%20Command%20References/content/documents/Switch_Operating_Systems/Switch_Engine/Command_References/show_ospf_lsdb.shtml)
- [E-SWITCH-ROUTING-OSPF-NEIGHBOR](https://documentation.extremenetworks.com/Switch%20Engine%20v33.7.1%20Command%20References/content/documents/Switch_Operating_Systems/Switch_Engine/Command_References/show_ospf_neighbor.shtml)
- [E-SWITCH-ROUTING-OSPFV3-INTERFACES](https://documentation.extremenetworks.com/Switch%20Engine%20v33.7.1%20Command%20References/content/documents/Switch_Operating_Systems/Switch_Engine/Command_References/show_ospfv3_interfaces.shtml)
- [E-SWITCH-ROUTING-OSPFV3-NEIGHBOR](https://documentation.extremenetworks.com/Switch%20Engine%20v33.7.1%20Command%20References/content/documents/Switch_Operating_Systems/Switch_Engine/Command_References/show_ospfv3_neighbor.shtml)
- [E-SWITCH-ROUTING-PING](https://documentation.extremenetworks.com/Switch%20Engine%20v33.7.1%20Command%20References/content/documents/Switch_Operating_Systems/Switch_Engine/Command_References/ping.shtml)
- [E-SWITCH-ROUTING-TRACE](https://documentation.extremenetworks.com/Switch%20Engine%20v33.7.1%20Command%20References/content/documents/Switch_Operating_Systems/Switch_Engine/Command_References/traceroute.shtml)
- [E-SWITCH-ROUTING-VRRP](https://documentation.extremenetworks.com/Switch%20Engine%20v33.7.1%20Command%20References/content/documents/Switch_Operating_Systems/Switch_Engine/Command_References/show_vrrp.shtml)

## SummitStack detail reads

- The fixed `stacking_detail` and `stacking_ports` commands are documented in the
  [Switch Engine 33.7.1 stack verification guide](https://documentation.extremenetworks.com/Switch%20Engine%20v33.7.1%20User%20Guide/content/documents/Switch_Operating_Systems/Switch_Engine/User_Guide/verifying_the_configuration.shtml).
- The fixed `stack_slot_detail` syntax is documented in
  [Troubleshooting a Stack for Switch Engine 33.7.1](https://documentation.extremenetworks.com/Switch%20Engine%20v33.7.1%20User%20Guide/content/documents/Switch_Operating_Systems/Switch_Engine/User_Guide/troubleshooting_a_stack.shtml).
  The parser replays the output layout from the
  [ExtremeXOS slot detail reference](https://documentation.extremenetworks.com/exos_commands_32.7.1/GUID-DFA267A2-C724-4E67-B4B2-78A41D75020E.shtml).

The stack summaries `show stacking` and `show stacking-support` have separate
live evidence on the cited platforms. The detail queries have fixture coverage.
Physical verification is pending.
On a standalone EXOS-VM 33.6.1.14 (live, 2026-12-02) `show stacking stack-ports`
prints `Method is not implemented on this platform.` with exit status 250 and
returns `unsupported`. `show slot detail` is not recognized and returns
`unsupported`. `show stacking detail` ends with exit status 250 and no output,
which Helper reports as a failed read without records.
