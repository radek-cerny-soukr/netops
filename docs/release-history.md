# NetOps release history

These summaries and dated verification records describe earlier versions. The source for earlier releases is available in the history of the `main` branch. See the [current changelog](../CHANGELOG.md) and [verified platform support](verified-support.md) for current scope. Redaction statements in these sections describe the release they belong to. Since 1.0.18 NetOps masks only the values of the [secret classes](security/secret-classes.md) and returns network information; this replaces the earlier promise that everything the 1.0.8 redaction hid stays hidden.

## What's new in 1.0.21

NetOps 1.0.21 added the read token, FortiOS DHCP reservation and FortiExtender firmware reads, IPsec updates, private FortiOS archive restore and Switch Engine STPD VLAN bindings. Admin notifications became optional. [Release notes](../release/notes-1.0.21.md)

## What's new in 1.0.20

NetOps 1.0.20 made strict disclosure the default for Helper and Auditor reads. For Admin port bounce and PoE cycle, FortiSwitch plan hashes bind only the configuration relevant to the action, and Switch Engine allows the actions on ordinary ports of an MLAG switch when the port checks pass. [Release notes](../release/notes-1.0.20.md) · [Changelog](../CHANGELOG.md#1020---2026-12-10)

## What's new in 1.0.19

NetOps 1.0.19 added Admin security modes and management-path checks for port actions, pseudonymized unknown login names in Helper log reads and extended credential masking. [Release notes](../release/notes-1.0.19.md) · [Changelog](../CHANGELOG.md#1019---2026-12-10)

## What's new in 1.0.18

NetOps 1.0.18 added the FortiSwitch Auditor catalog, redaction version 2 for configuration captures, support for Extreme Switch Engine (EXOS) on universal hardware and for physical Extreme Fabric Engine (VOSS) switches. [Release notes](../release/notes-1.0.18.md) · [Changelog](../CHANGELOG.md#1018---2026-12-08)

## What's new in 1.0.17

NetOps 1.0.17 added Ruckus ZoneFlex standalone as a new platform with Helper reads and Admin changes, Admin for Linux hosts, Auditor catalogs for Ruckus and Linux, Linux bonds in Helper and advisory firmware support warnings. The README and the verified support guide show the roles that each platform provides, with evidence by build. [Release notes](../release/notes-1.0.17.md) · [Changelog](../CHANGELOG.md#1017---2026-12-05)

## What's new in 1.0.16

NetOps 1.0.16 added Extreme Networks Fabric Engine support and extended Helper reads, Admin operations and Auditor coverage. [Release notes](../release/notes-1.0.16.md) · [Changelog](../CHANGELOG.md#1016---2026-12-03)

## What's new in 1.0.15

This maintenance release updates the quickstart download checks, specifies the scope of the historical Python 3.14.10 vulnerability assessments within NetOps 1.0.5 through 1.0.12, and requires a UTC run date in each report for the approved MCP client check set, `netops-client-acceptance/1`. The product features and MCP API are unchanged. [Release notes](../release/notes-1.0.15.md) · [Changelog](../CHANGELOG.md)

## What's new in 1.0.14

This version adds Admin changesets of 2 to 8 approved steps, makes port bounce and PoE cycle one-shot actions with independent readback on FortiOS (including managed FortiSwitch ports on FortiOS 8.0.x), EOS, IOS, IOS XE, Junos and ExtremeXOS, adds FortiOS objects with vault secrets and one redaction boundary for FortiOS configuration reads, and adds the Helper tools `history_capture`, `history_changes`, `client_inventory`, `topology`, `config_backup` and `config_drift`. Auditor coverage checks are stricter, and the audit policy loader rejects invalid protection selectors. The release notes list the known limitations, including the FortiOS 8.0.x tables without a measured REST inverse. [Release notes](../release/notes-1.0.14.md) · [Changelog](../CHANGELOG.md)

## What's new in 1.0.13

This version updates runtime dependencies, adds the `network_overview` Helper tool, Auditor rules for Cisco IOS/IOS XE, NX-OS, Arista EOS and Juniper Junos, FortiOS Admin tables for DHCP servers and ranges, DNS, syslog, service groups, schedules, IPv6 addresses and address groups and IPv6 static routes, and a configurable memory limit; every Admin apply requires the approved preview hash, and Admin profiles require live evidence. Admin returns `profile_not_measured` on every firmware for the PoE cycle on FortiOS, IOS, IOS XE, EOS and Junos, persistent PoE on IOS, IOS XE and Junos, MLAG peer settings on EOS and ExtremeXOS, the ExtremeXOS global jumbo frame size and NTP process state, and the Junos SRX profiles for address books, destination NAT pools and rules, source NAT rules, security policies and zones. [Disabled Admin profiles](admin-configuration.md#live-verification-required-for-admin-profiles) · [Release notes](../release/notes-1.0.13.md) · [Changelog](../CHANGELOG.md)

## What's new in 1.0.12

- **FortiOS and FortiSwitch.** Helper adds endpoint and managed-switch overviews, policy hit counts, bounded probes, and interface, routing and IPsec detail. Admin adds bounded port and managed-switch changes, routes, firewall objects and policies, IPsec selectors, managed-switch port bounce and PoE cycle, and targeted session clear, DHCP lease release and IPsec selector recovery. Managed-switch port bounce was verified live on the FortiGate 60F with a FortiSwitch 108E-series switch (an unused port, software admin up, down, up), and PoE cycle is covered by automated tests only. Admin refuses both on FortiOS 8.0.1 and later because the webhook safeguard has no REST inverse for either profile.
- **FortiADC.** Helper adds interface, TLS certificate, load-balancing, monitoring and bounded capture reads. Admin adds real-server and virtual-server changes, certificate import and selected session, persistence and WAF blocked-IP clears.
- **ExtremeXOS.** Helper adds health, port, routing and protocol reads. Admin adds link, VLAN, LAG, STP, routing, ACL and management changes, port bounce and configuration save, plus scoped cache and counter clears.
- **Cisco IOS and IOS XE.** Helper adds health, logs, routing, security and switching reads. IOS XE adds bounded probes and Catalyst 9800 and QFP diagnostics. Admin adds VLAN, trunk, EtherChannel, routing, ACL, DHCP and management profiles, combined plans, port bounce and PoE, configuration save, and scoped counter, MAC, ARP and IPv6 neighbor clears. Successful IPv6 neighbor clears are covered by automated tests only. Admin refuses per-address IPv6 neighbor clears on both the IOL XE router and the IOL-L2 XE switch. On IOS XE, Admin can disconnect one Catalyst 9800 wireless client (automated tests only).
- **Cisco NX-OS.** Helper adds vPC, port, routing, health and management reads. Admin adds VLAN and trunk, routing and relay, ACL, port-channel, vPC and management profiles, combined plans, port bounce, configuration save, and scoped counter, MAC, ARP and IPv6 neighbor clears. Successful IPv6 neighbor clears are covered by automated tests only.
- **Arista EOS.** Helper adds port, health, routing, protocol and configuration reads. Admin adds port, VLAN, port-channel, MLAG, STP, routing, ACL, DHCP and management profiles, port bounce and PoE, configuration save, scoped clears and BGP soft refresh.
- **Juniper Junos.** Helper adds routing, firewall-filter, health, configuration and SRX diagnostics. Admin adds VLAN and IRB, LAG and RSTP, routing, filters, DHCP and management profiles, including combined plans, port bounce and PoE, scoped counter, MAC, ARP and IPv6 neighbor clears, and BGP refresh. Successful IPv6 neighbor clears and BGP refreshes are covered by automated tests only. SRX security zones, address books, security policies and NAT are covered by automated tests only.
- **Ruckus Unleashed.** Helper adds client and AP triage, endpoint correlation and controller health and configuration reads. Admin adds WLAN lifecycle, access and DHCP relay settings.
- **Encrypted backups.** Admin operator commands preview and export an encrypted configuration backup of FortiOS, ExtremeXOS, Cisco IOS, IOS XE, NX-OS, Arista EOS and Junos into a private directory, and extract one for a restore. `admin restore-junos` restores a Junos backup under `commit confirmed`, and `admin backup-junos --rescue` also saves the Junos rescue configuration.
- **Across platforms.** For an untested build on a recognized platform, operations that report `firmware_support` can proceed with status `untested` and an explanatory message. Paths such as Helper triage and FortiOS backup export also emit a `firmware_untested` warning. Product identity, permissions and safeguards still apply. FortiOS and FortiADC SSH reuse one pinned session per operation and account. Admin refuses a stale approval with `plan_changed`. If IOS loses a pre-existing `banner exec` during rollback, Admin blocks the device and returns `exec_banner_lost`. Restore the banner manually, unblock the device (`admin unblock`), then retry the operation or enrollment. Admin adds the opt-in MCP tools `admin_undo`, `admin_unblock_preview` and `admin_unblock` (`mcp_undo: true`). `admin_undo` takes the approved `plan_sha256` from `admin_undo_preview` as `expected_plan_sha256`. The read-only `admin_unblock_preview` returns `unblock_sha256`, which `admin_unblock` takes as `expected_unblock_sha256` after approval. `netops check-intent` runs one read-only inventory intent check through the Helper endpoint and can send mismatches to a Discord webhook (`NETOPS_DISCORD_WEBHOOK`); the Discord delivery is covered by automated tests only.
- **Upgrade.** Upgrade only from 1.0.11. Restore its backup into a separate 1.0.12 instance. Follow the [upgrade guide](quickstart-1.0.md#upgrade-from-the-previous-release).

See the [1.0.12 release notes](../release/notes-1.0.12.md) and the [changelog](../CHANGELOG.md).

## What's new in 1.0.11

NetOps 1.0.11 follows NetOps 1.0.10. It removes the remaining conversion paths for data from before NetOps 1.0, returns a failed Junos change at once with a plain commit that the device timer cannot undo and describes an installation without sudo rights. Only 1.0.10 is accepted as the previous release; upgrade 1.0.9 to 1.0.10 first ([upgrade guide](quickstart-1.0.md#upgrade-from-the-previous-release)).

- **Admin Junos immediate return.** After a failed write or readback, Admin commits the inverse lines with a plain commit (`netops-<id>-revert`) instead of `commit confirmed`, so an interrupted return no longer lets the device timer bring the change back. After a Junos operation of 1.0.10 that ended `revert-failed` or `unknown`, check the port as described in the manual check of the [Admin configuration](admin-configuration.md#juniper-junos-interface-description-admin-state-and-access-vlan).
- **Conversions from before NetOps 1.0 removed.** The Auditor commands `auditor migrate-store` and `auditor migrate-suppressions` are removed, and a store or suppression file in the format before NetOps 1.0 is refused before any write. Admin refuses a plan written by Admin 0.x (`plan content does not match its plan_sha256`); run a new preview.
- **Quickstart without sudo.** Docker and `jq` are set up by the host administrator, and cosign is installed as a program of the own account in `~/.local/bin`.
- **Upgrade.** Upgrade only from 1.0.10 by restoring its backup into a separate 1.0.11 instance; do not run `init` on the restored state. Enrollments made with 1.0.10 stay valid: a device needs `admin enroll` again only when its device entry, its accounts, its firmware or the Admin notification or status file settings change.

See the [1.0.11 release notes](../release/notes-1.0.11.md) and the [changelog](../CHANGELOG.md).

## What's new in 1.0.10

NetOps 1.0.10 follows NetOps 1.0.9. It brings Arista EOS, FortiADC, Cisco IOS, IOS XE, NX-OS and Juniper Junos into the common Admin, makes FortiOS `config_diff` line-based, binds Admin `plan_sha256` to the device and firmware, runs the Auditor store in WAL mode, tightens the ExtremeXOS PoE cycle safeguard budget and recover, and hides typed Cisco-style hashes and whole account values in responses while keeping everything that 1.0.8 hid hidden. Only 1.0.9 is accepted as the previous release; upgrade 1.0.8 to 1.0.9 first ([upgrade guide](quickstart-1.0.md#upgrade-from-the-previous-release)).

- **Admin for Cisco IOS, IOS XE and NX-OS, Juniper Junos and Arista EOS.** Admin supports Cisco IOS 15.x and IOS XE 17.x (platforms `ios` and `iosxe`), Cisco NX-OS 9.3(12) (platform `nxos`), Juniper Junos 26.2R1.7 on ELS switches (platform `junos`) and Arista EOS (cEOSLab 4.36.1F) through the shared Admin path: preview with `plan_sha256`, enrollment, journal and audit, check-account readback, undo, recover and the existing MCP tools (no new tool). Operations: interface description, admin state and access VLAN (on Cisco IOS and IOS XE the access VLAN only on the switch images). Each change runs under a device-side safeguard: the IOS/IOS XE revert timer, an NX-OS checkpoint with a one-time `feature scheduler` job, Junos `commit confirmed 10` and the EOS configuration session `commit timer`. These were measured in the GNS3 lab only, through the operator command line; the MCP tools were not called live ([release notes](../release/notes-1.0.10.md#known-limitations)).
- **Admin for FortiADC through MCP.** Admin supports FortiADC (load-balance pool member state, add and remove) through the shared Admin path: preview with `plan_sha256`, enrollment, journal, audit, check-account readback, undo, recover and doctor; Admin MCP execution covers the FortiADC profiles ([FortiADC bounds](verified-support.md#fortiadc-bounds)). FortiADC 7.6.7 has no on-device timed return, so an unconfirmed write is reverted by Admin itself with an inverse write in the same run, or by `admin recover` after an interruption.
- **Response redaction.** Response redaction hides typed Cisco-style hashes and whole account values, for example the hash in Arista EOS `enable password sha512 <hash>`. Every character that the released 1.0.8 redaction hid stays hidden on every path to the AI client, also in diagnostic output cut to `max_bytes`; where the current chain cannot keep a JSON document's structure safely, the output is withheld ([security note](../release/notes-1.0.10.md#security)).
- **Admin approvals and ExtremeXOS.** Admin `plan_sha256` of profile plans now includes the device alias, platform and firmware, so a plan approved for one device or firmware is refused (`plan_changed`) on another. An ExtremeXOS PoE cycle needs `safeguard_seconds` of at least 221 with the default margin 45, and enabling an ExtremeXOS port is refused where disabling it is refused.
- **FortiOS `config_diff` and Auditor store.** FortiOS `config_diff` uses the line comparison (Myers) of the other platforms instead of positional comparison; FortiADC keeps positional comparison. The Auditor store runs in SQLite WAL mode; the first writer open converts an existing store once, and `store.sqlite-wal`/`-shm` belong to the store and to its backup.
- **Upgrade and re-enrollment.** Upgrade only from 1.0.9 by restoring its backup into a separate 1.0.10 instance; do not run `init` on the restored state. Re-enroll every Admin device (`admin enroll`), FortiOS and ExtremeXOS included, before its first change after the upgrade: every 1.0.9 enrollment is refused with `enrollment_required`. Approved `plan_sha256` values from a 1.0.9 preview do not pass after the upgrade; run a new preview.
- **Acceptance of the release candidate.** The MCP client checks, the installation by following the quickstart, the upgrade check from 1.0.9 and the release scan are part of the acceptance of the signed release candidate. The release notes describe the required checks and do not assert that publication acceptance has passed.

See the [1.0.10 release notes](../release/notes-1.0.10.md) and the [changelog](../CHANGELOG.md).

## What's new in 1.0.9

NetOps 1.0.9 follows NetOps 1.0.8. It adds configuration captures and `config_diff` for ExtremeXOS, Cisco and Arista, FortiOS IPv6 route lookup and multi-VDOM reads, NX-OS vPC and EOS/EXOS MLAG views, ExtremeXOS optics and chassis summaries, Wi-Fi AP backhaul correlation and FortiADC schedule-pool triage. The Auditor gains `findings_summary` and collection while NetOps runs; Admin gains `expected_plan_sha256`, `admin_undo_preview`, the measured FortiOS `firewall service custom` profile and ExtremeXOS port admin-state and PoE cycles.

- **Configuration captures and `config_diff` on ExtremeXOS, Cisco and Arista.** Configuration captures add narrowly gated ExtremeXOS, Cisco IOS, IOS XE, NX-OS and Arista EOS full views; each requires explicit configuration access, a supported live identity and device permission for the fixed command, and device refusal returns `device-refused`, never an empty snapshot ([identities and account requirements](helper-configuration.md#configuration-captures-on-exos-cisco-and-arista)). `config_diff` compares snapshots on those five platforms with a shortest line edit script (Myers), refuses oversized comparisons with `config_diff_limit_exceeded` and does not compare hidden content (`hidden_lines_compared: false`). FortiOS/FortiADC retain positional comparison.
- **FortiOS multi-VDOM reads.** Catalogue, normalized-table and routing/VPN/health triage reads verify the session VDOM and context, label `data_scope`, and fail closed on ambiguous identity, context or interface ownership; only the enrolled current VDOM is read. A per-VDOM administrator logged in through an interface of its VDOM reads that VDOM directly once the device proves the login context (verified live on the FortiGate-60F 7.6.8 build3744 on 2026-11-15, source 7bec0b7, 112/112 checks passed). Multi-VDOM `config_read` with `redaction="minimal"` and `triage_flow` remain unsupported ([scope and refusals](helper-configuration.md#fortios-multi-vdom-reads)).
- **More Helper reads.** FortiOS `ipv6_route_lookup` adds scoped IPv6 destination lookup. NX-OS vPC and EOS/EXOS MLAG summaries and members accompany the fixed `ssh_read` catalogue queries; they are not `switch_read` tables. ExtremeXOS optics/DOM and chassis summaries expose the measured metrics and partial evidence; physical DOM evidence is limited to the X440G2-12p-10G4 on 33.7.1.6-patch1-11 (two switches, one LX 1310 nm SFP each, read-only capture of 2026-11-13).
- **Wi-Fi backhaul and FortiADC schedules.** Helper can correlate a tunneled Wi-Fi client with its AP/radio and the AP's switch backhaul; the switch port belongs to the AP, not to the tunneled client. FortiADC SLB triage follows `schedule-list` through schedule-pool and schedule-group views and returns sourced candidate pools without claiming an active pool or backend health; schedule-window activity is not calculated.
- **Auditor while NetOps runs.** `collect`, `run` and `status` work through `docker compose exec` while NetOps runs, and a private store lock serializes writers; configuration and imports still require the stopped instance. `findings_summary` returns brief last-run findings across devices with severity/state/rule filters; it has no paging or historical detail.
- **Admin.** `expected_plan_sha256` optionally binds apply to the approved preview, and `admin_undo_preview` and CLI `admin undo --preview` show checks and impact without applying undo. Opt-in FortiOS `firewall service custom` supports create/update/delete and undo, measured end-to-end on 7.6.8 build3744 (`cli-script`) and 8.0.2 build0251 HA (`webhook`) on 2026-11-14. ExtremeXOS port `admin-state` updates and operator-only PoE cycles use the persistent UPM safeguard, measured only on 33.7.1.6-patch1-11 on X435-8P-4S/X440G2 (2026-11-14). Admin writes for Junos, Arista and Cisco are deferred to 1.0.10.
- **Base image and dependencies.** The pinned Python/Alpine base digest and compatible dependencies (FastMCP 4.1.3, PySNMP 7.1.32, cryptography 50.0.2) are refreshed. This does not claim that every dependency vulnerability is fixed or that release scans/signatures are complete.

See the [1.0.9 release notes](../release/notes-1.0.9.md) and the [changelog](../CHANGELOG.md).

## What's new in 1.0.8

NetOps 1.0.8 follows 1.0.7 on the same install, enrollment and audit procedures. It adds two daily-work reads, fixes FortiOS route and VLAN parsing, hardens the Auditor store and the HTTP response readers, and states the minimum requirements and the platforms on which the installation was run.

- **CDP neighbours.** `switch_read(table="cdp_neighbor")` returns the CDP neighbours of Cisco IOS, IOS XE and NX-OS from the opt-in `cdp_neighbors` query: local port, full Device ID, neighbour port, management IP, platform and capabilities.
- **Linux tables.** `switch_read` returns interfaces (state, MAC; MTU for one enrolled interface), IP addresses with MAC and default gateway, IPv4 routes, ARP/ND neighbours and the bridge forwarding table of a Linux host, and `locate_endpoint` reads the Linux neighbour and bridge tables. A neighbour is never reported as a switch port: when a Linux host has the endpoint as a neighbour but no matching bridge port, the result stays `incomplete` unless another enrolled switch locates the endpoint.
- **FortiOS routes and VLANs.** Recursive BGP next hops, summary and Null routes, the route codes of FortiOS 7.6 and 8.0 and VLAN interfaces with `config ipv6` are parsed instead of reported as unparsed.
- **Tunnel-mode Wi-Fi clients.** A Wi-Fi client of a tunnel-mode SSID (the SSID default) is expected not to be learned on the switches between its access point and controller because its traffic is carried in CAPWAP to the FortiGate; `locate_endpoint` then reports it as not found in the checked data. Use `wifi_clients` or `wifi_triage` to identify the access point, then locate the access point through LLDP or its MAC. In the recorded run the client's MAC was absent from both checked switch FDBs; the cause of that absence was not established.
- **Stricter HTTP response handling and Auditor store.** The Wi-Fi REST reader (Helper) and the FortiOS REST collector (Auditor) refuse a chunk-size line that is not plain hexadecimal, which the Python 3.14.10 standard library still accepts (CVE-2026-103995); the Auditor checks the type of every expected schema object of a store. Admin `doctor` reads the journal once per request in its local checks.
- **Requirements and platforms.** The quickstart procedure was run on Ubuntu 24.04 and 26.04, on rootless Docker (Ubuntu 24.04, Debian 13) and on Raspberry Pi OS 64-bit.
- **Open dependency findings.** Some findings remain in the pinned base image. Depending on the finding, no fixed Python 3.14 release was available, the upstream fix is not yet packaged in Alpine 3.24, or no fix is released at all (the `sqlite3` shell finding). NetOps lists them with written assessments instead of claiming they are gone ([details](../release/notes-1.0.8.md#known-dependency-findings)).

See the [1.0.8 release notes](../release/notes-1.0.8.md) and the [changelog](../CHANGELOG.md). Everything introduced by 1.0.7 (switch and router tables, `locate_endpoint`, Wi-Fi diagnostics, `triage_flow`) remains available and is described below; the 1.0.8 changes to it are listed above.

## What's new in 1.0.7

NetOps 1.0.7 is the largest extension of the Helper since 1.0: until 1.0.6 its guided diagnostics covered FortiGate and FortiADC, while the Cisco, Arista, Juniper and ExtremeXOS profiles offered raw catalogue reads only. 1.0.7 lets the assistant work with the switches and routers of six operating systems in one common data model, find where a device is connected, and diagnose FortiGate Wi-Fi clients and flows. Everything new is read-only and keeps the existing guardrails: enrolled targets only, fixed catalogue commands, pinned host keys, and every request written to the audit before it reaches a device.

- **Multi-vendor switches and routers.** The query catalogue grows from 380 to 547 templates. ExtremeXOS, Cisco IOS, IOS XE and NX-OS, Arista EOS and Junos (including EX/QFX ELS) gain the reads of daily operations: whole routing tables, OSPF interfaces, spanning tree, trunks, err-disabled ports, detailed LLDP, NTP, bounded logs, and vPC/MLAG, PoE and stack state where the platform has them.
- **One table format for every vendor (`switch_read`).** Interfaces, interface error counters, port VLAN membership, IP interfaces (address, prefix length, SVI VLAN), VLANs, MAC table, ARP/ND, LLDP neighbours, routes, OSPF neighbours, BGP peers, LAG and STP ports come back as the same records whatever the vendor prints. Every result names its source commands with a hash of their output; lines the parser does not recognize are returned in `unparsed`, never dropped, and `coverage` says which fields the device did not supply.
- **Find a device on the network (`locate_endpoint`).** One IP or MAC address across 1–64 enrolled targets (including managed-switch slots): ARP/ND on routers and firewalls gives the MAC, MAC tables on switches give the port and VLAN, LLDP tells an access port from an uplink, and an IP phone or Wi-Fi access point on the port is named. A MAC seen only on an uplink to a device you did not enroll is reported as such, never as "not found". Up to 8 concurrent readers, 40 reads for at most 8 aliases and otherwise 8 reads per alias, with a shared 59.5-second deadline.
- **FortiGate Wi-Fi diagnostics.** Seven Wi-Fi reads that work with a read-only account, and `wifi_triage` for one client by MAC, IP or exact hostname `name` (`identity_trust: client_supplied`): significant client history, access point, radio, SSID and RF state, with findings. An optional read-only REST token, enrolled separately, adds live clients with RSSI/SNR (`wifi_clients`), managed AP state (`wifi_aps_live`) and rogue and interfering APs (`wifi_rogue`): fixed GET requests, certificate pin or CA, no writes ([administrator checklist](fortios-wifi-rest.md#create-access-on-fortigate)).
- **Is this flow allowed? (`triage_flow`).** For one IPv4 flow through a FortiGate: the route to the destination and back to the source, the firewall policy lookup and, when enrolled, the sessions of the flow, with a verdict such as `allowed_and_session_seen` or `denied_by_policy`. Accepted only on the measured identity, FortiGate 80F with FortiOS 8.0.2 and VDOMs disabled.
- **Also new:** MCP progress notifications during triage, an authenticated `GET /healthz`, a `coverage` report in the Auditor, reason codes in Admin refusals, and a fix for a session or transport secret that could be rebuilt from two pages of `ssh_read`/`schema_read` ([security note](../release/notes-1.0.7.md#security)).

Examples of questions an administrator can ask the assistant once the devices are enrolled:

- "Where is the device with MAC 00:00:5e:00:53:10 connected?" or "Which switch port and VLAN does 192.0.2.10 use?" (`locate_endpoint`)
- "Why does the Wi-Fi client 00:00:5e:00:53:21 have a weak signal or keep disconnecting?" (`wifi_triage`; live RSSI/SNR needs the [optional REST token](fortios-wifi-rest.md#create-access-on-fortigate))
- "Are there rogue access points stronger than -70 dBm?" (`wifi_rogue`)
- "Is HTTPS from 192.0.2.10 to 198.51.100.20 allowed through the FortiGate, and is there a session?" (`triage_flow`)
- "Which OSPF neighbours does the core router have, and which ports are blocking in spanning tree on the access switch?" (`switch_read`)
- "Compare the VLANs and the LLDP neighbours of the two distribution switches." (`switch_read`)

The assistant answers from the device output it read and lists what it could not read; none of these tools changes the device configuration.

## Dated device verification

Live verification of NetOps 1.0.16 on 2026-12-01: development builds exercised Helper reads on a physical FortiGate 80F running FortiOS 8.0.2 build0251 in active-passive HA with managed FortiSwitch units. [Measured operations and limits](verified-support.md#fortios-bounds)

NetOps 1.0.15 carries forward the device verification of NetOps 1.0.14. [Verified platform support](verified-support.md)

Live verification of NetOps 1.0.12 on 2026-11-21: this summary covers selected development-build checks from 2026-11-17 through 2026-11-21 on physical devices and lab images, including FortiOS 7.6.8 build3744 and FortiOS 8.0.2 build0251, and standalone FortiADC 7.6.7 build0676. See [verified platform support](verified-support.md#live-verification-of-netops-1012) for the scope of the evidence and hardware limits.

Live verification of NetOps 1.0.11 on 2026-11-16: a locally built image of the development 1.0.11 source before the release candidate, Admin with its separately enrolled write and check accounts; no other change of 1.0.11 was verified live. On vJunos-switch 26.2R1.7 (ELS) in the GNS3 lab (test port ge-0/0/2), the expiry of `commit confirmed` after an immediate return and after an interrupted session was measured through the device command line: it returns the configuration before the newest `commit confirmed`. After the fix, Admin passed the operator command line scenarios on the same switch, including a forced readback failure returned at once with a plain commit (`reverted`), with the configuration equal before and after; the MCP tools were not called in these runs. The quickstart cosign block without sudo was run once on Debian 13 lab machines (amd64 and arm64) under an account that also had sudo rights; an account without them was not used. Details are in [verified support](verified-support.md#live-verification-of-netops-1011) and the [release notes](../release/notes-1.0.11.md#changes-in-1011).

Live verification of NetOps 1.0.10 on 2026-11-16: development builds of the 1.0.10 source before the release candidate, Admin with its separately enrolled write and check accounts, measured on 2026-11-15 and 2026-11-16 as dated in each sentence. On 2026-11-15, Admin on cEOSLab 4.36.1F in the GNS3 lab passed the operator command line scenarios. On 2026-11-16, Admin on IOSv 15.9(3)M12, IOSvL2 15.2(20200924:215240), IOL XE 17.18.2 and IOL-L2 XE 17.18.2, on a Nexus 9000v with NX-OS 9.3(12) and on vJunos-switch 26.2R1.7 (ELS) in the GNS3 lab passed the operator command line scenarios and, after the safeguard fixes, repeated runs including a forced readback failure (IOS and IOS XE on IOSvL2 and IOL XE); the MCP tools were not called in these runs. On 2026-11-16, Admin on FortiADC-KVM 7.6.7 build0676 (standalone) changed pool members through the common Admin path, including MCP `admin_preview`, `admin_apply` with `expected_plan_sha256` and `admin_undo_preview`, SIGKILL and `admin recover`, with the full configuration equal before and after. Details, and later fixes covered by automated tests only, are in [verified support](verified-support.md#live-verification-of-netops-1010) and the [release notes](../release/notes-1.0.10.md#changes-in-1010).

Live verification of NetOps 1.0.9 on 2026-11-15: development builds of the 1.0.9 source before the release candidate, measured from 2026-11-13 to 2026-11-15 as dated in each sentence. On 2026-11-15, a lab FortiGate-60F with FortiOS 7.6.8 build3744 in multi-VDOM mode: per-VDOM ARP, routing and IPsec matched independent CLI reads, reads beyond that account's VDOM were refused, and root-scoped reads and global health triage passed their control checks (112/112, source `7bec0b7`). On 2026-11-14, FortiADC 7.6.7 build0676 on FortiADC-KVM: `triage_slb` schedule-list references, candidate pools and the unavailable/recovered virtual-server states matched CLI reads (76/76, source `6d50417`), without claiming the active pool or calculating schedule-window activity. On 2026-11-13 at 23:42 UTC, two physical X440G2-12p-10G4 switches with ExtremeXOS 33.7.1.6-patch1-11 supplied read-only DOM captures, one LX 1310 nm SFP each; X435 optics and virtual hardware sensors remain unqualified. On 2026-11-14, IOSv 15.9(3)M12, IOL XE 17.18.2, N9300v 9.3(12) and cEOS 4.36.1F passed the corrected configuration-diff scenarios; X440G2 33.7.1.6-patch1-11 and IOSv 15.9(3)M12 passed the later hidden-line diff checks (33/33, source `2984f96`). On 2026-11-14, cEOS 4.36.1F supplied inactive MLAG and empty member results, and N9300v 9.3(12) refused vPC commands with the feature disabled; these results do not verify active peers ([verified support](verified-support.md#live-verification-of-netops-109)).

Live verification of NetOps 1.0.8 on 2026-11-12: development builds of the 1.0.8 source before the release candidate, read-only device accounts, and Admin with its separately enrolled accounts. The CDP output of IOSv 15.9(3)M12, IOSvL2 15.2(20200924), IOL XE 17.18.2 and Nexus 9300v with NX-OS 9.3(12) in the GNS3 lab (`table="cdp_neighbor"`), and the five Linux tables of an Ubuntu 24.04.5 host (`ip_interface` then from `ip address show`; the released `ip -brief address` form is covered by CLI captures of 2026-11-13), compared with independent CLI reads. A FortiGate with two FortiAP: the Wi-Fi REST reads and `wifi_triage`, and two FortiSwitch 224E-POE behind it. FortiOS routes and VLANs of a FortiGate 60F with FortiOS 7.6.8 build3744 and a FortiGate 80F with FortiOS 8.0.2 build0251 were read live; the fixes of their parsing are verified on the stored CLI captures, not on a new live run ([verified support](verified-support.md#live-verification-of-netops-108)). Admin `doctor --local` and full `doctor` passed on runtime 1.0.8 configured for a FortiGate 60F.

Live verification of NetOps 1.0.7 on 2026-11-08: development builds of the 1.0.7 source before the release candidate, read-only accounts only. A physical FortiGate 80F in active-passive HA mode (primary unit, single VDOM) with FortiOS 8.0.2 build0251: the reads of `triage_routing` and `triage_flow` (routes, policy routes, SD-WAN, ARP, policy lookup, sessions of a flow), the seven Wi-Fi reads for a read-only account, `wifi_triage` and the read-only Wi-Fi REST endpoints of `wifi_clients`, `wifi_aps_live` and `wifi_rogue`; the other HA member was not read. Four physical ExtremeXOS switches (X435-8P-4S and three X440G2-12p-10G4) with 33.7.1.6-patch1-11 (X435 booted the secondary image), and a GNS3 lab with IOSv 15.9(3)M12, IOSvL2 15.2(20200924), cEOS 4.36.1F and EXOS-VM 33.6.1.14: the catalogue templates available on that date, with gaps. Physical EXOS `ipv6_neighbor_address` was not run because no IPv6 neighbour was available. EXOS `vlan_detail` and `lag_summary`, and IOS `interfaces counters errors`, were captured on 2026-11-09/10. The anonymised outputs are the fixtures of the automated tests of `switch_read`, `locate_endpoint` and the triage tools ([verified support](verified-support.md#live-verification-of-netops-107)).

Live verification of NetOps 1.0.7 on 2026-11-09: earlier SSH captures in the same GNS3 lab, IOL XE 17.18.2, Nexus 9300v with NX-OS 9.3(12) and vJunos-switch 26.2R1.7 (read-only accounts; IOL XE `interfaces counters errors` was captured on 2026-11-09/10), and on the FortiGate 80F with FortiOS 8.0.2 build0251 the IP range syntax of the `sessions` and `flow` filters (filter set and cleared, no traffic test). Hardware Cisco, Arista and Juniper devices were not tested.

Later that day (14:10–14:20 UTC), direct HTTPS MCP calls measured 67 normalized tables on all seven GNS3 OS. The lab had no independent end host; IP/MAC endpoint runs returned transit evidence and `incomplete`, with seven-target runs reaching the 59.5-second limit. Later runs with lab end hosts on 2026-11-10/11 located them on the correct edge port and VLAN ([verified support](verified-support.md#release-candidate-acceptance-2026-11-10)). BGP on NX-OS and STP on vJunos were disabled. Historical fixture samples and these later feature states are distinguished in the [coverage notes](verified-support.md#helper-coverage-by-os-netops-108) and [verified support](verified-support.md#later-gns3-mcp-verification-2026-11-09).

Live verification of NetOps 1.0.6 on 2026-11-07: FortiGate 60F with FortiOS 7.6.8 build3744, standalone (Admin `firewall policy` create, update and undo of an accept policy and of a deny policy, with two `firewall address` objects created and deleted through Admin), a physical FortiGate 80F in active-passive HA mode (primary unit) with FortiOS 8.0.2 build0251, managing two FortiSwitch 224E-POE with 8.0.1 and FortiAP 231K and 23JK with 8.0.0 (Helper `system_status`, FortiSwitch status, `switch_dhcp_bindings` returning an empty binding table, MCLAG ICL, trunk and consistency status, and `wifi_access_points`, `wifi_ap_detail`, `wifi_clients` with no associated station and `wifi_ssid_mapping` under an administrator-bounded account; `wifi_client_detail` was not measured), and SNMPv3 `snmp_get` of the system name on a FortiGate 80F and on FortiADC-KVM 7.6.7, measured with development builds of the 1.0.6 source before the release candidate ([verified support](verified-support.md)).

Live verification of NetOps 1.0.5 on 2026-11-01: FortiGate 60F with FortiOS 7.6.8 build3744 (Admin `firewall policy` create, update and undo; Helper `switch_dhcp_bindings`), a physical FortiGate 80F active-passive HA pair with FortiOS 8.0.2 build0251 (Helper `switch_dhcp_bindings` with a client binding, FortiSwitch MCLAG status and the five Wi-Fi reads under an administrator-bounded account), FortiGate-VM64 with FortiOS 8.0.2 build0251 (Helper ping and sessions in a selected VDOM) and FortiADC-KVM 7.6.7 build0676, standalone (Helper `triage_slb` for a healthy, degraded and recovered pool with WAF deny events, and `tls_probe` with an enrolled certificate authority through a FortiADC virtual server; on 2026-10-31 Admin `pool-member`, disabling and re-enabling one member and refusing to disable the last healthy member), measured with development builds of the 1.0.5 source before the release candidate; the final 1.0.4 image was verified on 2026-10-28 ([verified support](verified-support.md)).

## Earlier MCP client verification

The signed checksum list for NetOps 1.0.15 covers the client and blind installation reports. The blind installations passed all eight checks on Debian 13 (amd64 and arm64) and Fedora 44 Server (amd64, SELinux enforcing), with rootful Docker Engine 29.10.1 and Compose 5.8.1.

**Tested for NetOps 1.0.15 (2026-12-01)**. Codex CLI 0.172.0 and Claude Code 2.1.333 used the release candidate image on Debian 13.7 with Docker Engine 29.10.1 and Compose 5.8.1.

| Client | Version | Platform | Result |
|---|---|---|---|
| Codex CLI | 0.172.0 | Linux (Debian 13.7, amd64) | PASS 99/99 |
| Claude Code | 2.1.333 | Linux (Debian 13.7, amd64) | PASS 99/99 |

The signed checksum list for NetOps 1.0.14 covered the client reports.

**Tested for NetOps 1.0.14 (2026-11-29)**: Codex CLI 0.172.0 and Claude Code 2.1.332, on a release candidate image, before the maintainer signed the release checksum list:

| Client | Version | Platform | Result |
|---|---|---|---|
| Codex CLI | 0.172.0 | Linux (Debian 13 VM, amd64) | PASS 99/99 |
| Claude Code | 2.1.332 | Linux (Debian 13 VM, amd64) | PASS 99/99 |

**Tested for NetOps 1.0.13 (2026-11-24)**: Codex CLI 0.172.0 and Claude Code 2.1.331, on the release candidate image, before the maintainer signed the release checksum list; the same image was published as the 1.0.13 image. The client reports are among the acceptance reports (`acceptance-*.json`) covered by the signed checksum list for NetOps 1.0.13; see the [release notes](../release/notes-1.0.13.md#post-release-update-2026-11-24):

| Client | Version | Platform | Result |
|---|---|---|---|
| Codex CLI | 0.172.0 | Linux (Debian 13 VM, amd64) | PASS 99/99 |
| Claude Code | 2.1.331 | Linux (Debian 13 VM, amd64) | PASS 99/99 |

Codex CLI 0.171.0 and Claude Code 2.1.330 passed the client acceptance of the NetOps 1.0.12 image on Linux (Debian 13 VM); the result is recorded in the [release notes](../release/notes-1.0.12.md#acceptance).

**Tested for NetOps 1.0.9 (2026-11-15)** against a local amd64 build of the 1.0.9 source at commit 243c14f, which differs from the final source only in tests, documentation and the evidence text of one Admin profile; the release image is checked again by the release acceptance:

| Client | Version | Platform | Model | Result |
|---|---|---|---|---|
| Codex CLI | 0.169.0 | Linux (Debian 13, amd64) | Client default (no model override) | PASS: Helper, Auditor and Admin roles, 9 calls matched in the audit, wrong token and missing CA rejected |
| Claude Code | 2.1.325 | Linux (Debian 13, amd64) | claude-haiku-4-5-20251001 | PASS: Helper, Auditor and Admin roles, 9 calls matched in the audit, wrong token and missing CA rejected |

**Tested for NetOps 1.0.8 (2026-11-13)** against pre-release builds of the 1.0.8 source; the release image is checked again by the release acceptance:

| Client | Version | Platform | Model | Result |
|---|---|---|---|---|
| Codex CLI | 0.168.0 | Linux (Debian 13, amd64) | Client default (no model override) | PASS: Helper, Auditor and Admin roles, 9 calls matched in the audit, wrong token and missing CA rejected |
| Claude Code | 2.1.323 | Linux (Ubuntu 24.04.5 LTS, amd64) | claude-haiku-4-5-20251001 | PASS: Helper, Auditor and Admin roles, 9 calls matched in the audit, wrong token and missing CA rejected |

**Tested for NetOps 1.0.7 (2026-11-12)** against the released image:

| Client | Version | Platform | Model | Result |
|---|---|---|---|---|
| Codex CLI | 0.167.2 | Linux (Debian 13, amd64) | Client default (no model override) | PASS 69/69 |
| Claude Code | 2.1.322 | Linux (Ubuntu 24.04.5 LTS, amd64) | claude-haiku-4-5-20251001 | PASS 2/2 |

In the 1.0.7–1.0.9 runs, each listed client called `helper_status` over MCP with the instance bearer token and CA; its successful request and response were matched in the audit. Negative checks verified rejection of a wrong token and a missing CA.

Open WebUI v0.12.3 was last tested with 1.0.1.
