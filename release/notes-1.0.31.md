# NetOps 1.0.31

Release date 2026-12-30

When a service is unreachable, Helper can now show how many addresses are free in each FortiGate DHCP range, find FortiADC sessions and persistence entries for one real server, and check the FortiSwitch port serving a FortiAP during Wi-Fi triage. All three diagnostics are read-only. Each call has a 55-second budget including cleanup.

## FortiGate DHCP capacity

Use `ssh_read` with `platform="fortinet"` and `query="dhcp_range_usage"`. Enable the query and both sources, `dhcp_reservations` and `dhcp_leases_all`. The login needs permission to list leases. The query reserves two reads.

Check `complete` and each range's `status` before using `free_dynamic` and `usage_percent`. Helper counts each unavailable address once, even when a lease and a reservation overlap. A denied lease list gives no estimate. [DHCP configuration and limits](https://github.com/radek-cerny-soukr/netops/blob/v1.0.31/docs/helper-configuration.md#fortigate-dhcp-range-usage)

## FortiADC sessions and persistence

For `fortios_diagnostics`, pass the enrolled virtual server in `address` and an empty `interface`. The `session_list` and `persistence_list` recipes accept an optional `real_server`. Helper matches the exact case-sensitive name locally before applying `count`. A match on the second row is visible even with `count=1`. Compare `loaded_records`, `matched_records` and `returned_records`.

Both recipes now share one deadline per call across connection waits, retries and filter cleanup, even without the new selector. Check `complete` and `cleanup` before treating an empty result as evidence of no matches. [Enrollment and selectors](https://github.com/radek-cerny-soukr/netops/blob/v1.0.31/docs/helper-configuration.md#fortiadc-sessions-and-persistence-by-real-server)

## FortiAP uplink

On FortiOS, `wifi_triage` checks the uplink when both `switch_lldp_port` and `managed_switch_port_stats` are enabled and both managed switch and port inventories are populated. Review existing enrollments. This combination automatically increases the reservation from 7 to 9 reads without REST and from 15 to 17 with REST. At the default 30 reads per minute, a second REST page must wait.

Look for `chain.switch_port.status="confirmed"` before using link speed or cumulative counters. An unknown port or timeout sets `complete=false`. A confirmed AP link can coexist with an RF concern or an unresolved client path. [Port verification and deadlines](https://github.com/radek-cerny-soukr/netops/blob/v1.0.31/docs/fortios-wifi-rest.md#managed-fortiap-uplink)

## Other changes

The seven built-in plugins now own the remaining vendor rules. This internal move preserves device commands, permissions and enrollment bindings. The [API comparison](https://github.com/radek-cerny-soukr/netops/blob/v1.0.31/release/acceptance/api-changes-1.0.30-1.0.31.json) lists the new catalogue entry, the optional diagnostic argument and the behavior changes separately.

- The Helper journal records the approved FortiOS `speedtest` recipe by name.
- Auditor rejects a Ruckus snapshot if its canonical UTF-8 encoding exceeds the existing byte limit.
- Gateway instructions explain delegated `audit_collect` access to enrolled devices matching the profile's allowed catalogue. Permissions stay the same.
- The Wi-Fi code comment now points to the measured firmware identities in the Fortinet plugin.
- Transfer tests now cover Cisco IOS, IOS XE and NX-OS across all three roles.

## Upgrade

**Use a clean installation.** NetOps 1.0.31 refuses earlier state volumes. For a new instance follow the [quick start](https://github.com/radek-cerny-soukr/netops/blob/v1.0.31/docs/quickstart-1.0.md). For an existing instance follow the [transfer procedure](https://github.com/radek-cerny-soukr/netops/blob/v1.0.31/docs/transfer.md).

1. Finish Admin operations, record security and approval modes, stop 1.0.30 and resolve any interruptions or blocks on the source. Run `export --check` and `export`. Keep the source state key separate from the export.
2. Use a new Compose project, empty volume and empty key directory. Skip `init`. Run `import --check` and `import` before first start. Move backup keys and archives separately.
3. Check version, health, device reads and the `instance_start` audit record. Review security modes, exceptions, accepted firmware and Admin approval mode. Generate fresh previews for pending changes.
4. After importing from 1.0.30 into 1.0.31, re-enroll every listed Admin device with `admin enroll` before making changes. Export excludes enrollments. With identical inputs, all 946 bindings and 461 profile fingerprints matched the previous release.

Keep the source image, release files, keys and volume with the Admin journal and local audit records. For syslog, retain the receiver archive too. For [rollback](https://github.com/radek-cerny-soukr/netops/blob/v1.0.31/docs/quickstart-1.0.md#rollback) before the first target change, stop the target, save its audit records and restart the unchanged source.

## Verification and limitations

The [development checks](https://github.com/radek-cerny-soukr/netops/blob/v1.0.31/docs/verified-support.md#device-checks-in-netops-1031) on 2026-12-29 covered ten DHCP ranges, a refused lease read, one FortiAP uplink confirmed with REST and ten FortiADC calls with verified cleanup. Two SSH-only Wi-Fi lookups could not identify the port. FortiADC used an existing SSH connection. The archived reports lack image digests and establish no release-image, Auditor or Admin qualification.

For release acceptance, verify the manifest and reports against the signed `netops-1.0.31-SHA256SUMS` list. See [release verification and acceptance](https://github.com/radek-cerny-soukr/netops/blob/v1.0.31/docs/testing-1.0.md#release-verification-and-acceptance).
