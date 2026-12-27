# NetOps 1.0.29

Release date 2026-12-27

NetOps 1.0.29 moves Arista EOS and Juniper Junos to native vendor plugins and fixes defects reported in [#24](https://github.com/radek-cerny-soukr/netops/issues/24) and [#25](https://github.com/radek-cerny-soukr/netops/issues/25). Export your settings from a stopped NetOps 1.0.28 instance and import them into an empty 1.0.29 installation before its first start: follow the [upgrade steps](https://github.com/radek-cerny-soukr/netops/blob/v1.0.29/release/notes-1.0.29.md#upgrade).

These changes were verified live on virtual devices with development builds of this release:

- **Arista EOS**, cEOSLab 4.36.1F: Helper reads, snapshot history, the Auditor, an interface description change with undo, the refusal of a missing VLAN and recovery of an interrupted change. Live `topology` stayed `partial`: the VLAN and MLAG reads did not fit into its time limits, and no neighbor was running.
- **Juniper Junos**, vJunos-switch 26.2R1.7: the same scope as on Arista EOS. Live `topology` with all queries permitted was `complete` in 15 commands on a switch without Virtual Chassis and LACP. The switch had no LLDP neighbor.
- **Linux**, Debian 12.15 with systemd-networkd: an IPv4 address, a static route, an NTP server and a syslog host, each with undo, the refusal to remove an address that a route gateway needs, route history with metrics and the audit rule for update timers.
- **Scheduled backup:** a systemd timer started `netops capture --kind config` for cEOSLab 4.36.1F, once without a selection and once with an inventory group. Both backups were stored and read back, and both runs ended with exit 2, see [Limitations](#limitations).

## Service and commands

- **Scheduled backups.** `netops capture --kind config` works again without `--target`: it backs up the targets of the Helper inventory and lists those it skipped. Each backup receipt is checked before the backup counts.
- `netops capture --kind state` follows the selection to the last page instead of at most 64 pages. It reports `selection_changed` if the counts around its position change unexpectedly; a replacement that keeps the counts can go undetected. A capture with an uncertain result is never repeated; a confirmed refusal names its reason. [Refusals and uncertain results](https://github.com/radek-cerny-soukr/netops/blob/v1.0.29/components/netops-helper/docs/history.md#refusals-and-uncertain-results)
- When NetOps does not start, the error names the role that exited or timed out.
- Delegated Auditor profiles share the audit allocation of the read token, so their records no longer push out those of the owner and Admin.
- The offline script `scripts/health_diff.py` in the source archive compares two saved `triage_health` results from before and after a change. [Compare health](https://github.com/radek-cerny-soukr/netops/blob/v1.0.29/docs/health-diff.md)

## Helper

- FortiLink port history keeps untagged VLANs, and Linux route history keeps the metric and the state of each path. A change of them was invisible before.
- `history_changes` selects its window with microsecond precision. Each page repeats the limits of the whole selection and the number of omitted trend points; detailed coverage is on the first page. Each result fits within 1 MiB. `history_capture` reports a failed cleanup or storage measurement in `retention.ok`.
- Snapshot `topology` withholds older links when the store records a later capture attempt without a snapshot, instead of confirming them.
- Junos: LACP that the configuration does not need is an empty table in `topology` and in the history, and so is OSPF that is not running in the history. The history also stores BGP that is not configured on Cisco IOS, IOS XE and Arista EOS as an empty table, and BGP, OSPF, OSPFv3 and DHCP snooping that are turned off on NX-OS. Before, these reads were incomplete or failed.
- Live `topology` on Junos, Arista EOS, FortiADC and Ruckus Unleashed keeps the links it has read when the redundancy cannot be evaluated. On Junos ELS switches it reads its full plan, including Virtual Chassis. It no longer reports redundancy as missing on Linux, nor on vJunos-switch and a virtual Nexus 9000v that answer with a recognized reply that there is no Virtual Chassis or vPC. An unrecognized Virtual Chassis port or vPC keepalive error is still reported.
- Junos: `client_inventory` matches a logical unit in the MAC table (`ge-0/0/0.0`) with the LLDP neighbor or LACP member on its port (`ge-0/0/0`), so an uplink no longer looks like an edge port. A logical LAG port such as `ae0` is an uplink also without a LAG row.
- Fabric Engine history and live `topology` finish instead of failing with `policy_scope`, and MLT port ranges are recognized. FortiGate without VDOMs stores `port_vlan` in the history.
- Contradictory replies are reported as incomplete: a noncontiguous netmask or an unknown block in FortiOS DHCP reservations, and syslog settings, stations and device time on Ruckus ZoneFlex.

## Admin

- On Linux, Admin refuses an unusable gateway of a new route and the removal of the last address that connects the gateway of a NetOps route. It confirms the removal of an address or a route only from complete replies.
- On Junos, Admin can now delete and restore an empty BGP group when the operational display returns only the BGP license warning and the current configuration confirms the group has no neighbors and matches the plan.
- Admin checks every chrony `sourcedir` before an NTP change, compares NTP names without regard to case and refuses a host whose Debian release numbers contradict each other. [NTP servers](https://github.com/radek-cerny-soukr/netops/blob/v1.0.29/docs/admin-linux.md#ntp-servers)

## Auditor

- `audit_status` applies suppressions in the same way as `list_findings` and `findings_summary`, and all three count findings consistently.
- An unavailable rule catalog no longer prevents the Auditor from starting or running unrelated audits. Operations that need the catalog still fail, including the import of a FortiOS policy that names required rules.
- The Linux audit evaluates systemd-timesyncd and chrony sources, rsyslog forwarding, package list times and update timers more accurately. What it cannot prove is `not-evaluated`. [Linux audit](https://github.com/radek-cerny-soukr/netops/blob/v1.0.29/components/netops-auditor/docs/linux.md#rules)

All changes are in the [changelog](https://github.com/radek-cerny-soukr/netops/blob/v1.0.29/CHANGELOG.md).

## Upgrade

NetOps 1.0.29 refuses earlier state volumes. Only the transfer from 1.0.28 to 1.0.29 is supported; from an older version, [move to 1.0.28 first](https://github.com/radek-cerny-soukr/netops/blob/v1.0.29/docs/transfer.md#prepare-and-stop-the-source). Follow the [transfer procedure](https://github.com/radek-cerny-soukr/netops/blob/v1.0.29/docs/transfer.md).

- **Finish or return every open change on NetOps 1.0.28 before the upgrade.** Then stop it, resolve remaining safeguards and blocks on 1.0.28, and export its settings. The new instance cannot finish or undo a change of the old one.
- Import before the first start. After importing from 1.0.28 into 1.0.29, re-enroll every listed Admin device with `admin enroll`. The Admin profiles did not change, but the transfer does not carry enrollments. [Enrollment after an import](https://github.com/radek-cerny-soukr/netops/blob/v1.0.29/docs/admin-configuration.md#enrollment-after-an-import)
- Use the `compose.yaml` of this release. Its health check runs `netops health --probe`, which exits with 1 on failure. `netops health` keeps 0 and 2.
- If 1.0.28 wrote two NTP names on a Linux host that differ only in case, [remove one by hand](https://github.com/radek-cerny-soukr/netops/blob/v1.0.29/docs/admin-linux.md#objects-from-an-earlier-instance).
- Retain the source volume for its Admin journal and local audit records. If you use syslog, keep the receiver archive for the retention period.

After the upgrade:

- For FortiLink history that you kept separately, `history_changes` reports `scope_changed` whenever a `port_vlan` window mixes rows with and without a measured `untagged_vlans` list. The transfer carries no snapshots.
- If the last snapshot at or before the start of the window is an incomplete one of a function that is not configured, a comparison reports `no_baseline` when no complete snapshot precedes it, and `start_not_measured` when one does.
- When `linux.services.no-auto-updates` needs timer evidence and an older snapshot lists no `.timer` units, the rule is `not-evaluated` and the audit exits with 3. Collect a new snapshot.
- MCP clients that keep a copy of the schemas need the new ones of `config_backup` (`retry_after_seconds` at most 120), `history_capture` (`retention.ok`), `read_query_catalog` (limits of `query_prefix`) and `audit_status` (`stale_after_hours` as a finite JSON number greater than 0, not text or a boolean).
- `audit_status` and `auditor status` refuse `inf`, and UTC arguments with hour 24 or malformed seconds are refused.
- On Cisco NX-OS, `switch_read` answers BGP, OSPF, OSPFv3 and DHCP snooping reads with `not_applicable` instead of `unsupported` when the feature is turned off.
- Check `rate_limit.requests` of your targets, because a step larger than this limit is `source_limit` and is not retried. One Fabric Engine table read of the history or live `topology` needs seven free slots. The local FortiGate `port_vlan` step needs four without VDOMs and ten with VDOM context. The full live `topology` of a Junos ELS switch needs 15.
- In your own systemd unit for `netops capture`, remove or raise `TimeoutStartSec=20min`, because the run now covers the whole selection. Allow time for paging, continuations and waits.
- Check how you handle the exit codes of `netops capture`:
  - Targets named with `--target` that only the policy denies give exit 2, even if none was backed up. If another failure leaves the run without confirmed data, it exits 1.
  - Targets that an automatic run skips because of the policy still allow exit 0. If every match is skipped, the run exits 1 with `no_authorized_targets`.
  - `retention.ok: false` adds `retention_failed`: exit 2 with stored data, 1 without.

## Limitations

- FortiGate with VDOMs enabled does not store `port_vlan` rows in the history. The unit is `failed` with `vdom_membership_unverified`, the target and the capture page are `partial`.
- `netops capture --kind config` ends with exit 2 for every stored Arista EOS backup, because NetOps cannot confirm that the account sees the whole configuration. systemd then shows the service as failed although the backup is stored.
- Live `topology` reads at most ten commands per target, 11 on Junos without ELS, 15 on Junos ELS switches and 27 on Switch Engine. The full plan does not fit on Arista EOS, Cisco IOS, IOS XE and NX-OS, Fabric Engine and FortiOS; later reads such as VLANs, LAG and redundancy are then listed in `missing`.
- One `history_capture` call holds at most two table reads of a Fabric Engine switch, and `netops capture` continues with the rest. Live `topology` can run only one and also reports the redundancy as missing.
- Live `topology` reports the observed builds of the virtual Switch Engine (EXOS-VM) as incomplete, because `show version` omits the model and stacking stays unverified. [Topology](https://github.com/radek-cerny-soukr/netops/blob/v1.0.29/components/netops-helper/docs/topology.md)
- Only Linux records the route metric in the history. On Arista EOS, IPv6 routes stay incomplete in the history while IPv6 routing is not enabled.

## API clarification for NetOps 1.0.27

NetOps 1.0.27 added `system_support` to the values accepted by the `table`
argument of `switch_read`. All previous table names remain valid. On Linux,
enable the `system_support` query to read the operating system version,
network manager and Admin operations verified live on that exact system
build with that network manager. Run `admin doctor --device linux-host`
with your device alias to see all tested, untested and unsupported operations.

The 1.0.26 to 1.0.27 API declaration described the new behaviour but omitted
the expanded enumeration from the `switch_read` input schema changes.
Clients using the 1.0.28 schema already have this table.
