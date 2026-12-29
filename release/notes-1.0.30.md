# NetOps 1.0.30

Release date 2026-12-29

Cisco IOS, IOS XE and NX-OS now use the native Cisco plugin in Core. Route history can show a metric change even when the gateway stays the same. Live topology can collect more evidence per target. Linux audits now recognize forwarding rules disabled by a continued rsyslog comment.

**Install into an empty instance.** After importing from 1.0.29 into 1.0.30, re-enroll every listed Admin device with `admin enroll` before making changes. Review the SSH command allowed for Linux audits and the command quotas for live topology.

## Upgrade

For a new installation, follow the [quick start](https://github.com/radek-cerny-soukr/netops/blob/v1.0.30/docs/quickstart-1.0.md). Verify the signed checksums, use the supplied Compose file and pin the image from the manifest. Configure `.env`, initialize, start and check `version` and `health`.

NetOps 1.0.30 refuses earlier state volumes. The [transfer procedure](https://github.com/radek-cerny-soukr/netops/blob/v1.0.30/docs/transfer.md) accepts an export from 1.0.29 only.

1. Finish open Admin operations. Before stopping the source, record the output of `netops mode show` and, if Admin is configured, `netops admin approval-mode`. After stopping it, record `netops audit pending`. Recover interrupted changes and resolve blocks on 1.0.29. Run `export --check` and `export` with the source image. Keep the source state key separate from the export.
2. Use a new Compose project, empty volume and empty key directory. Skip `init`. Before the first start, run `import --check` and then `import`. Transfer configuration backup keys and archives separately.
3. Verify the endpoint, version, health, device reads and `instance_start` audit record. Compare security modes and Admin approval mode with the recorded values. Review exceptions and accepted firmware versions on the target. These settings stay on the source. Regenerate pending FortiOS previews.
4. Follow the [enrollment instructions](https://github.com/radek-cerny-soukr/netops/blob/v1.0.30/docs/transfer.md#enroll-admin-devices-again-by-hand). All 461 Admin profile fingerprints match, including the 209 Cisco profiles moved into Core. The transfer excludes enrollments and Admin refuses writes until enrollment succeeds.

Keep the stopped source, original image, release files, keys and volume for its Admin journal, history and local gateway audit. For syslog audit, retain the receiver archive as well. Before rolling back, stop the target and save its records with `netops audit export`. To [roll back](https://github.com/radek-cerny-soukr/netops/blob/v1.0.30/docs/quickstart-1.0.md#rollback) before the first change on the target, restart the unchanged source. The old instance cannot undo later changes or open the new volume.

## Cisco plugin and interfaces

The [interface declaration](https://github.com/radek-cerny-soukr/netops/blob/v1.0.30/release/acceptance/api-changes-1.0.29-1.0.30.json) records matching fingerprints for the compared MCP definitions and responses after excluding dynamic values. No schema change was declared. The additional route fields and the behavior changes below matter to clients that interpret results.

Before the subsequent fixes, the comparison with 1.0.29 covered 13,270 baseline scenarios across nine families, including 2,653 Cisco cases. It found no unexplained differences. Two exceptions covered an extra recording of an existing capture refusal and the FortiADC block described below. A separate comparison of 99,253 Cisco read fault cases found no differences.

All 24 Catalyst 9800 responses replayed successfully. The follow-up comparison explained 15 changed Cisco route results, 11 changes to topology command plans and 33 changed read cases on other platforms.

The internal Admin entry point `plugin_call` now accepts valid Cisco `Preview`, `Apply` and `Undo` requests with their own runtime and applies the same checks as `pin`. In 1.0.29 it refused them. All nine combinations of platform and request matched `pin` in the comparison. Malformed requests and requests without their own runtime still fail before service calls or writes. CLI and MCP keep their existing execution path and permissions. Refusal reasons, device blocks and retry limits of Cisco changes stay as in 1.0.29.

## Route reads and history

`switch_read` can return optional `preference`, `metric`, `best` and `selected` fields per IPv4 or IPv6 path. Missing evidence leaves the field out of the live record. Zero and `false` carry information.

- IOS, IOS XE and EOS report distance and metric. An IOS asterisk alone cannot identify the best path. NX-OS also reports `best` when its legend identifies the unicast marker.
- Switch Engine reports metric and whether the path is the active unicast route (`best`). Fabric Engine reports cost as metric, preference and best-path status from the route type.
- FortiOS reports distance as preference, metric and the entry's best-route flag independently of next-hop forwarding. Junos reports preference, metric and active status as `best` for the entry and `selected` for each next hop.
- IOS and IOS XE recognize IPv6 `receive via` and direct paths through `Null0` or `SR0` without a gateway, including direct and local `SR0` paths in whole tables. FortiOS accepts `VRF=default(0)` in connected IPv6 detail. On Switch Engine, `ssh_read` returns recognized routes for `route_table` and `ipv6_route_table`, including their virtual router variants. An IPv4 table without a matching route total is not reported as complete. In `switch_read`, a blank IPv4 or IPv6 route reply gives `unparsed` with incomplete coverage. This does not enable a whole-table IPv6 selector in `switch_read`.

New `route4` and `route6` snapshots on these platforms keep all four attributes with each next hop and interface. ECMP order and duplicate paths do not count as changes. If either endpoint uses the old pair format, `history_changes` compares only the pair throughout the window and lists omitted fields in `coverage.not_compared`. An older intermediate sample limits the date of a change to the whole window. History kept separately remains readable. The transfer excludes snapshots. See [Route attributes](https://github.com/radek-cerny-soukr/netops/blob/v1.0.30/components/netops-helper/docs/normalization.md#route-attributes) and [History](https://github.com/radek-cerny-soukr/netops/blob/v1.0.30/components/netops-helper/docs/history.md).

## Topology and VLAN checks

Live [topology](https://github.com/radek-cerny-soukr/netops/blob/v1.0.30/components/netops-helper/docs/topology.md) reserves whole steps including identity and scope checks. The command ceilings per target are 21 on IOS and NX-OS, 25 on IOS XE, 17 on EOS and FortiOS, 27 on Switch Engine, 28 on Fabric Engine, 15 on Junos ELS, 11 on other Junos and 10 elsewhere.

Allow enough unused `rate_limit.requests` quota for the plan. Other calls share the window. FortiLink switches share the FortiGate budget and VDOM checks can exhaust it. Each read has at most 10 s and each target 30 s, even with a longer call timeout. A `partial` graph keeps collected evidence. Check `missing` for timeouts, permission gaps and limits. A complete graph can have no neighbors. Empty LLDP data alone cannot establish that LLDP is disabled.

On Junos ELS, `netops check-intent` can check VLAN membership for a port or aggregate without a logical unit. It requires exactly one match in a complete table. Otherwise the result stays `incomplete`.

## Linux audit and Admin safeguards

- If you restrict SSH commands, replace the filtered `grep -rsHv` read with `env LC_ALL=C grep -rsHZ -e '' /etc/rsyslog.conf /etc/rsyslog.d`. The account needs read access and `grep -Z` support. Sudoers stays unchanged. Without this read, `linux.logging.no-remote` stays `not-evaluated`.
- The [Linux Auditor](https://github.com/radek-cerny-soukr/netops/blob/v1.0.30/components/netops-auditor/docs/linux.md#sources) reads blank lines and continued comments, masks comment text and URL credentials before storage, and no longer counts a commented forwarding action. A `foreach` without parentheses, or a backslash-continued line that ends inside an open object or expression, now leaves the rule `not-evaluated` unless earlier evidence proves forwarding. This also applies to stored snapshots. Collect a fresh snapshot because older filtered reads can make disabled forwarding appear active.
- FortiOS session clear refuses a missing target or a target for another table before dispatch. A confirmed FortiADC certificate import with an administrator mismatch refuses the upload and now blocks the device. Resolve the discrepancy before `admin unblock`. Preview skips this check.
- A missing Cisco collection or check module leaves the other vendors' audits available.
- Classic IOS, Switch Engine and Junos backups and Junos restore report `backup_transport_failed` when an SSH scan obtains no key. A key that differs from its pin gives `backup_identity_mismatch`. Both stop before authentication.

## Verification and limitations

The release records 155 measurements. Of these, 111 have limited support, 44 are not yet verified and none are fully verified. Auditor and Admin were measured only on Cisco IOS, IOS XE and NX-OS. All nine Fabric Engine measurements remain not yet verified. FortiADC, FortiSwitch, managed FortiExtender, Linux, Junos without ELS, Ruckus Unleashed and Ruckus ZoneFlex were not measured for this release. See [measurements by exact scope](https://github.com/radek-cerny-soukr/netops/blob/v1.0.30/release/support-details.md#measurements-by-exact-scope).

Development builds ran on virtual devices. The [dated results](https://github.com/radek-cerny-soukr/netops/blob/v1.0.30/docs/verified-support.md#device-checks-in-netops-1030) identify the firmware, evidence gaps and operations.

- **Reads, audit and Admin** on IOSv, IOL XE and Nexus 9000v covered an interface description change with enrollment, independent readback, undo, refusal of a fresh request with a wrong plan hash and recovery after interruption. Audit coverage varied by rule. On Nexus 9000v 9.3(12), apply took 57.42 s and undo 51.66 s on one disabled access port. This release makes no NX-OS speed change or timing guarantee.
- **Helper reads only** on IOSvL2, IOL-L2 XE, cEOSLab, EXOS-VM, virtual Fabric Engine, FortiGate-VM and vJunos-switch. Only vJunos-switch returned complete topology, with an empty LLDP table. The live checks preceded the IPv6 parser fixes for IOS, IOS XE and FortiOS and the Switch Engine changes to IPv4 table completeness and IPv6 SSH normalization.
- **Replay only** for Catalyst 9800, with 24 saved responses. The live series did not cover physical Catalyst or Nexus hardware, optics, power supplies, PoE, stacking, an active vPC pair or supervisor failure. Historical measurements apply to their original releases.
