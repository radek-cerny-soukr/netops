# Admin configuration in NetOps 1.0

Configure the stopped instance using a private JSON file (mode 0600) outside the source checkout. Input requires `config` and `vault`. The optional `notification_topic` is required on the first notification setup: 8–64 ASCII letters, digits, underscores or hyphens. Never send this file, topic or credentials to MCP or logs.

The adapter validates input, fixes state/audit/topic/device-vault paths inside the Admin private directory and stores the topic in mode 0600. An arbitrary path does not import host files. Reconfiguration preserves the topic when omitted. Credentials remain separate from Helper and Auditor.

<a id="live-verification-required-for-admin-profiles"></a>

## Live verification of Admin profiles

**Admin does not block unverified firmware or functions (from NetOps 1.0.14).** Admin plans, checks and runs a change the same way whether or not its profile, operation or firmware was verified live: the same prechecks, return mechanism, independent readback, postcheck and undo. A firmware outside the tested versions of a profile and a profile without a live measurement are not refused (NetOps 1.0.13 refused such a profile with `profile_not_measured`). From NetOps 1.0.17 live results include the applicable [advisory firmware warnings](compatibility-boundaries.md#firmware-support-warnings). This documentation and [verified support](verified-support.md) record what was verified live (device model and firmware), what is covered by automated tests only, and the limits of each check. Running Admin on a device, firmware or function outside that scope is the responsibility of the person who approves the plan. The internal status stays readable: `firmware_support` in a plan, preview, result and status (`tested`, `untested` or `unknown`, with `tested_versions`) and `firmware_tested` in the start audit record; an untested status is part of `plan_sha256`. A technical limit (for example a safeguard without a REST inverse on FortiOS 8.0.1 and later, `safeguard_no_rest_inverse`) and every check that reads and recognizes device output keep their refusals.
[Fabric Engine](#fabric-engine) permits scoped writes on virtual 9.3.1.0 (5520-24T, build `FEGNS3.9.3.1.0.GA`).

The profiles below set a permanent state or object and have no live write, readback and return on record. They run like measured profiles; their command syntax and answer layout come from the vendor documentation and automated tests. The devices and versions in parentheses identify where each profile was reviewed. The one-shot action profiles with `measured: false` (EOS and Junos `inline-power`, IOS and IOS XE `poe-cycle` and IOS `port-bounce`) and their recorded refusals or confirmed actions are listed in [verified support](verified-support.md#admin-profiles-awaiting-live-verification). Eligible FortiOS profiles can also be exercised on [explicitly configured lab devices](#measure-a-fortios-profile-in-the-lab) to record evidence.

- FortiOS: `wireless-controller vap`.
- Cisco IOS and IOS XE (reviewed on IOSvL2 15.2(20200924:215240) and IOL-L2 XE 17.18.2): `inline-power` (permanent PoE mode) on both platforms.
- Juniper Junos (reviewed on vJunos-switch 26.2R1.7): `poe` (permanent PoE mode) and the SRX profiles `address-book-address`, `address-book-set`, `nat-destination-pool`, `nat-destination-rule`, `nat-source-rule`, `security-policy` and `security-zone`.

The 1.0.14 profiles on Cisco NX-OS, FortiADC, Ruckus Unleashed and ExtremeXOS have live measurements. The [Cisco port and VLAN settings profiles](#cisco-port-and-vlan-settings) added in 1.0.16 await live verification. The platform sections describe the behavior of the profiles without one. NetOps 1.0.14 measured EOS `mlag-peer` and ExtremeXOS `jumbo-frame-size`, `mlag-peer` and `ntp` (see [the measurements of 2026-11-25](#measured-on-2026-11-25)).

**Why some profiles have no live measurement.** Three profiles set the PoE state of a port permanently and have an undo: IOS and IOS XE `inline-power` (`power inline auto|never|static`) and Junos `poe` (`set poe interface IF disable`). Their command syntax and answer layout come from the vendor documentation; the lab has no PoE Catalyst and no Juniper EX with PoE, and its IOSvL2, IOL-L2 XE and vJunos-switch nodes have no PoE controller, so no live write could be read back. The seven Junos SRX profiles (address book, NAT and security policy and zone) follow the SRX hierarchy of the vendor documentation; the lab has no SRX or vSRX, and vJunos-switch only refuses the statements. Until a live write, readback and return on such hardware are documented, these ten profiles and the FortiOS `wireless-controller vap` are covered by automated tests only. For the measured model and firmware combinations, see [the 1.0.14 acceptance](verified-support.md#live-acceptance-of-admin-in-netops-1014).

### Measured on 2026-11-25

A development build of NetOps 1.0.14 measured four profiles live through Admin: preview, apply with the approved `plan_sha256`, readback by the separate check account, undo preview and undo, with the running configuration equal before and after (SHA-256). The profiles record these measurements in `measured_evidence`.

- ExtremeXOS VM 33.6.1.14, one switch of an MLAG pair: `jumbo-frame-size` set to 9000 and returned to the default 9216 (no jumbo-enabled port; the switch saves the line as `configure jumbo-frame-size size 9000`, and the check account, which may not read `show configuration`, reads the size from `show ports information`); `mlag-peer` created without an address next to the active pair peer and deleted by undo (the partner switch stayed unchanged); `ntp` enabled in VR-Default and disabled by undo, with the SNTP client disabled separately beforehand and enabled again afterwards. A peer with an address was refused before any write because no directly connected ISC VLAN was free (`exos_link_scope`).
- cEOSLab 4.36.1F, the second member of an MLAG pair with its management interface and SSH in their own VRF (SSH shut down in the default VRF), the MLAG domain shut down and its peer link down: `mlag-peer` removed the peer address and undo restored it. A peer address outside the subnet of the local interface makes EOS print a warning in the configuration session; Admin treats it as a failed change and returned it at once.

Other variants of these profiles (an EXOS peer address change, an EOS `local-interface` or `peer-link` change, a frame size with jumbo-enabled ports) are covered by automated tests only.

**EOS management in its own VRF.** cEOSLab 4.36.1F prints only the default VRF in `show management ssh`. Admin checks the default VRF and all VRFs named in the configuration, using `show management ssh vrf NAME` for any missing states. For a named VRF, exit status 1 and the exact response `% VRF NAME not found under SSH management at line 1` establish that SSH is disabled there. Admin refuses the change when a required state is missing or contradictory (`port_usage_unreadable`). When SSH runs both in the default VRF and in the management VRF and the NetOps host reaches the switch through a translated address outside the management subnet, Admin cannot tell which path the session uses and refuses changes of an SVI or MLAG peer in the default VRF (`port_usage_unreadable`); with SSH only in the management VRF it accepts them.

**Doctor.** With a known firmware, `operations` lists the profiled operations for the device. FortiOS webhook support can mark a table or individual operations refused when the REST inverse is unavailable. A configured VDOM limits the list to VDOM-scoped tables. FortiADC omits its certificate profile without an HTTPS pin. If doctor has no firmware value, both `operations` and `firmware_support` are empty. A one-shot action shows `(one-shot, without a safeguard)` and the NX-OS bounce shows `(with a safeguard)`. `firmware_support` of the report keeps the internal status per table. On a configured lab device, CLI `admin doctor` reports `lab-measurement: enabled` and marks the profiles without a measurement as `lab-measurement: enabled (CLI only)`. Fabric Engine reports its enabled operations and labels the other profile tables as `automated tests only`. Use a CLI profile preview to verify readiness for a particular request.

**Undo of an earlier change.** Undo runs through the same preview and apply checks as a new change; a change on a profile without a live measurement, for example one made by NetOps 1.0.12 on Junos `poe` or `security-zone` and kept in a restored journal, is undone through Admin like any other change (NetOps 1.0.13 refused it with `profile_not_measured`). To return a change by hand when Admin cannot (for example when its record is not in the journal):

1. Read the record with `admin status --change-id CHANGE_ID` (operator command, instance stopped). `plan.predicted.before` is the state before the change and `plan.inverse` holds the commands that returned it.
2. Read the current configuration of the object on the device (for example Helper `config_read`). Continue only if it still matches `plan.predicted.after`. If someone has changed it since, decide on the return from the current state, not from the record.
3. Apply the inverse on the device CLI under your usual change procedure. The safeguard of Admin does not protect this step. Save the configuration where the platform needs it.
4. Read the object again and compare it with `plan.predicted.before`. The journal record stays `confirmed`, because Admin did not make the return.

**Scope of a measured profile.** The `measured_evidence` of a profile names the device models and firmware of its live apply records; a preview does not repeat it (NetOps 1.0.13 printed `profile measured on firmware X`). The platform section names the variants exercised live. EOS ACLs on an SVI or in direction `out`, a named VRF for EOS DHCP and EXOS stack port keys are covered by automated tests.

For an enabled profile, `firmware_support.tested_versions` is by default the `versions` list of the profile. `tested` then means that the firmware is one of these versions. It does not mean that the requested operation itself ran live on that build. Which operations were measured on which build is recorded in `measured_evidence` (see below). For example, `firewall addrgrp` lists FortiOS 7.6.8 build3744. On that build NetOps 1.0.3 verified an address-group membership update with operator undo on 2026-10-27. On 2026-10-31 the enrollment probe verified safeguard rollback of a standalone address. Group member changes were also measured on 7.6.7 build3704 and 8.0.0 build0167. See [verified support](verified-support.md#fortios-bounds) for the FortiOS measurements.

Some operations have their own evaluation with their own list of tested builds, which then replaces the profile versions in `tested_versions`:

- FortiOS address objects of a type other than `ipmask`, and create, delete or comment changes of address groups, list 7.6.8 build3744.
- FortiOS policy options such as NAT and policy movement list 7.6.8 build3744. FortiOS 8.0.2 build0251 has live evidence for basic firewall policy operations, `ipmask` address writes and `firewall service custom`.
- The IP attributes of an EXOS VLAN, EXOS static routes and VRRP list ExtremeXOS 33.6.1.14.
- EXOS port actions and the clear operations list the builds of their own measurement.

When the operation-specific evaluation explicitly supplies no tested builds, `firmware_support` reports `untested` with an empty `tested_versions` list. Examples include a FortiOS policy with a VIP group as destination and a change to the `poe` field on an EOS interface. Operations using the profile default report its versions even if the operation itself has no live measurement. For example, an ExtremeXOS VLAN description change on 33.7.1.6 reports `tested` with the VLAN profile's versions. Unsupported safeguard paths continue to be refused with their specific reason codes. The [verified support](verified-support.md) page describes the device and firmware scope.

**The `measured` field of a profile.** From NetOps 1.0.14 every Admin profile (`netops_admin/profiles/*.json`) states `measured` as `true` or `false`; there is no default, and a profile without the field fails to load. A profile with `measured: false` has no `measured_evidence`; Admin runs it like a measured profile (the field only documents the verified scope and admits the [lab measurement](#measure-a-fortios-profile-in-the-lab)). A profile with `measured: true` lists its live measurements in `measured_evidence`, one record per device type, firmware and measurement, for example `{"platform": "cEOSLab", "version": "4.36.1F", "date": "2026-11-19", "operations": ["apply", "undo"]}`:

- `platform`: the device product type or virtual image the measurement ran on, never the name of a particular device. Some records predate the product type in the evidence: their profile text names only the OS. These records give the OS family (`FortiOS`, `ExtremeXOS`, `Cisco IOS XE`), and the type of the device is not recorded;
- `version`: the firmware, written as one of the `versions` of the profile or, on ExtremeXOS, the full build of such a version with its patch suffix (`33.7.1.6-patch1-11` belongs to the profile version `33.7.1.6`);
- `date`: the day of the measurement (`YYYY-MM-DD`; for several days the last one), `YYYY-MM` when the record holds only the month, or `null` when the date is not recorded in the profile. The whole value must be a real calendar date. NetOps 1.0.14 ships every record with a full day;
- `operations`: what ran live: `apply` (a confirmed write read back by the check account), `undo` (the return through Admin) and `rollback` (the return of an unconfirmed change by the safeguard of the device or by the compensation of Admin). At least one record has `apply`. A record may list `rollback` alone when only the return by the safeguard was measured on that build, for example the enrollment probe. A port bounce, a PoE cycle and a configuration save list `apply` only. Both port actions restore the initial state during the action. A save is returned only by another confirmed save.
- `neighbor_class`: optional `downstream_switch` on port action evidence. Include it when the measured action affected a classified downstream switch.

From NetOps 1.0.14 the text of `rollback_evidence`, which the preview returns, describes only the return mechanism (safeguard, inverse, readback and refusals) and carries no qualification status; where and when a return was measured is recorded in [Rollback measurements of Admin profiles](verified-support.md#rollback-measurements-of-admin-profiles). `measured_evidence` is the structured record of the measurement and does not widen the scope described under *Scope of a measured profile*.

### Measure a FortiOS profile in the lab

Use a separate lab Admin instance with the approved FortiOS device enrolled. In the private input to `configure admin`, add `config.lab_measurement`. Each entry repeats the verified `host_key_fingerprint` of an existing `config.devices` entry. Use the actual pin and its matching `host_key` in that device entry. Use `protected: true` to exclude a device from lab measurement only. Ordinary writes remain available under the usual Admin checks. Use the `protected` object form for per-table protections. Omit the map or set it to `{}` to disable measurement. When `netops configure admin` saves the configuration, it records `lab-measurement: enabled` or `lab-measurement: disabled` as `administrative` events. Disabling takes effect in the audit during the save, even if no device write follows. If the configuration was changed outside that command, the next operator CLI write command compares the configured aliases with the last recorded state in `state_dir` and records any transitions before proceeding. MCP, doctor and read-only CLI commands leave the lab measurement audit state alone. A lab operation that reaches the journal carries `lab_measurement: true` on its `change` and `result` events. A refusal before a journal record exists produces neither event.

```json
{
  "lab_measurement": {
    "firewall-a": "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
  }
}
```

The map marks single FortiOS profile requests and their undo through the operator CLI as lab measurements while `measured: false`; only such a lab operation records `measured_evidence`. MCP `admin_preview`, `admin_apply` and the undo tools, changesets, batches, schema transactions and one-shot operations plan the same request as an ordinary change without the lab mark. The approved plan hash of a lab plan binds the configured SSH pin, so it does not approve the ordinary plan (`plan_changed`) and the reverse. Enrollment, the separate check account, audit, opt-in, protection, impact and firmware checks apply. A missing profile or unsupported return mechanism prevents the write.

The state-directory lock covers reading and updating `lab-measurement.json` and durably appending its audit transitions. Admin releases that lock before executing the device operation. The checkpoint preserves an interrupted transition's ID so the next CLI write can finish it without duplicating its audit event.

A damaged `state_dir/lab-measurement.json` blocks both lab and ordinary operator CLI writes that use this configuration. Keep the damaged file and back up the checkpoint and the complete local Admin audit (`operations.jsonl` with Compose). With the instance stopped, run:

```bash
docker compose run -T --rm netops admin restore-lab-measurement-state
```

For a standalone installation, run `python -m netops_admin restore-lab-measurement-state --config /path/to/config.json` as the Admin account, with other operator commands stopped. The command reconstructs the checkpoint from recorded transitions and appends any transition needed to match the current configuration. It does not contact devices. If the audit was rotated or is incomplete, restore the corresponding complete audit from a verified backup before running the command. Deleting the checkpoint while measurement is enabled can lose the subsequent `disabled` event because ordinary commands interpret a missing checkpoint as an initial installation. If it was already deleted, run the restore command before the next write or reconfiguration.

Prepare the private `admin-private.json` in the lab Compose directory and put the approved request in `lab-change.json`. Give the container's Admin UID read permission on the request file. A local user outside all groups is one example.

```json
{
  "table": "user local",
  "op": "create",
  "key": "measure-user",
  "changes": {"type": "password", "passwd-ref": "LAB_USER_PASSWORD"},
  "reason": "Verify the profile in the lab",
  "user_request": "Create a temporary ungrouped user and verify undo",
  "request_id": "measure-user-0001"
}
```

Put the value for the vault reference in the private vault as an entry of kind `api-token`. To configure the instance and preview the request, run

```sh
umask 077
docker compose stop
docker compose run -T --rm netops configure admin < admin-private.json
docker compose run -T --rm netops admin doctor --device firewall-a
docker compose run -T --rm -v "$PWD/lab-change.json:/lab-change.json:ro" netops \
  admin preview --device firewall-a --request /lab-change.json > preview.json
```

If enrollment is required, reserve an unused probe subnet, run `docker compose run -T --rm netops admin enroll --device firewall-a --probe 192.0.2.252/30` with that subnet, and repeat the preview. Review the complete plan and require `result: ready` and `lab_measurement: true` before authorizing the hash. Use the same request in apply.

```sh
plan_sha=$(jq -er 'select(.result == "ready" and .lab_measurement) | .plan_sha256' preview.json) &&
docker compose run -T --rm -v "$PWD/lab-change.json:/lab-change.json:ro" netops \
  admin apply --device firewall-a --request /lab-change.json --expect-plan-sha256 "$plan_sha" > apply.json
```

Require `result: confirmed`. Verify the expected object state through the separate check account and keep the redacted result of that read. Preview the return and review its commands.

```sh
change_id=$(jq -er 'select(.result == "confirmed") | .change_id' apply.json) &&
docker compose run -T --rm netops admin undo --change-id "$change_id" \
  --reason 'Return the lab measurement to its original state' --preview > undo-preview.json
```

Use the approved undo hash while the device is still in measurement mode.

```sh
undo_sha=$(jq -er 'select(.result == "ready" and .lab_measurement) | .plan_sha256' undo-preview.json) &&
docker compose run -T --rm netops admin undo --change-id "$change_id" \
  --reason 'Return the lab measurement to its original state' --expect-plan-sha256 "$undo_sha" > undo.json
```

Inspect the structured result. Ordinary undo reports `confirmed`. Undo of a vault-backed create reports `removed` (the CLI returns 4 for this result). Verify restoration with the check account. The private operation journal and audit result event each hold a `measured_evidence` array for a verified apply or undo completed in the original invocation. Each record includes `change_id`, `device`, `plan_sha256` and `lab: true`. Extract the entries with `jq -s '[.[].measured_evidence[]]' apply.json undo.json`. A preview, refusal, unverified result or `admin recover` yields no record. For profiles that require automatic return, collect that evidence separately using their safeguard procedure.

After live acceptance, copy the verified records, including each `change_id`, to the profile's `measured_evidence`. List their actual builds in `versions`, describe the return mechanism in `rollback_evidence` and the exercised variants in [Rollback measurements of Admin profiles](verified-support.md#rollback-measurements-of-admin-profiles), and set `measured: true`. Re-enroll for the updated profile files. Disable lab measurement by removing the map from the private configuration, then load it with `configure admin` and restart the instance. The following write-capable operator CLI invocation records the disable event.

## Admin operational overview

The operations below summarize the scope that Admin runs. Operations without a live measurement run like the measured ones; see [live verification of Admin profiles](#live-verification-of-admin-profiles).

Admin is enabled by default (`init --disable-admin` omits its worker and MCP tools) and refuses device changes until it is configured and the device is enrolled. Supported change scope:

- **FortiOS:** firewall addresses, groups, policies, services, VIPs and IP pools, DHCP reservations, DNS, interfaces, managed switch ports, static routes and IPsec selectors. From 1.0.13, see [FortiOS operations added in 1.0.13](#fortios-operations-added-in-1013) for the additional DHCP, system DNS, syslog, service group, schedule and IPv6 profiles. Admin also supports targeted session clear, DHCP lease release, IPsec selector recovery and [FortiAP operations](#fortiap-operations). See [FortiSwitch ports through FortiLink](#fortiswitch-ports-through-fortilink) for port bounce and PoE cycle.
- **ExtremeXOS:** VLANs, ports, link settings, sharing, MLAG peers and port bindings, the global jumbo frame size, STP, routing, ACLs, management services (the NTP process state included), port bounce and PoE cycle, configuration save and scoped clears.
- **FortiADC:** pool members, real and virtual servers, certificate import and selected session, persistence and WAF blocked-IP clears.
- **Cisco IOS and IOS XE:** interfaces, VLANs, trunks, EtherChannel, routes, ACLs, DHCP, management settings, combined plans, port bounce, configuration save, and scoped counter, MAC, ARP and IPv6 neighbor clears. Successful IPv6 neighbor clears are covered by automated tests only. Admin refuses per-address IPv6 neighbor clears on both the IOL XE router and the IOL-L2 XE switch. On Catalyst 9800, Admin can disconnect one wireless client (automated tests only). The permanent PoE mode (`inline-power`) and a successful one-shot PoE cycle are covered by automated tests only.
- **Cisco NX-OS:** interfaces, VLANs, trunks, port channels, vPC domains, peer links and port IDs, routes, DHCP relay, ACLs, management settings, combined plans, port bounce, configuration save, and scoped counter, MAC, ARP and IPv6 neighbor clears. Successful IPv6 neighbor clears are covered by automated tests only.
- **Arista EOS:** interfaces, VLANs, trunks, port channels, MLAG IDs of port channels, the MLAG peer settings of an inactive domain, STP, routing, BGP neighbors and soft refresh, ACLs, DHCP, management settings, port bounce, configuration save and scoped clears. The `poe` field of an interface has no live measurement (`firmware_support` status `untested`). The one-shot PoE cycle (`inline-power`) has automated coverage for a successful cycle.
- **Juniper Junos:** interfaces, VLANs, IRB, LAG, RSTP, routing, BGP groups and neighbors, filters, DHCP, management settings, combined plans, port bounce, scoped counter, MAC, ARP and IPv6 neighbor clears, and BGP refresh. Successful IPv6 neighbor clears and BGP refreshes are covered by automated tests only. The permanent PoE (`poe`) and SRX security profiles and a successful one-shot PoE cycle (`inline-power`) are covered by automated tests only. See [Junos management, access and SRX maintenance](#junos-management-access-and-srx-maintenance) for the additional profiles and operational checks.
- **Ruckus Unleashed:** WLAN lifecycle, security, VLAN, isolation, limits and DHCP relay for enrolled WLANs.

Device safeguards include FortiOS automation, ExtremeXOS UPM, IOS and IOS XE revert timers, NX-OS scheduled checkpoints, EOS configuration sessions and Junos confirmed commits. FortiADC and Ruckus Admin return eligible changes with a verified compensating write or operator recovery. Changes require enrollment, protected-object checks, a journal, audit and readback. Ruckus can use one account for writes and checks. A blocked device requires operator review. Scoped clears require explicit confirmation and have no undo. Configuration saves, port bounces, PoE cycles and IPsec selector recovery have no undo either.

### Admin MCP tools and operator commands

| MCP tool | Behavior |
|---|---|
| `admin_doctor` | Readiness report without a device change; optional `local=true` checks local readiness only |
| `admin_preview` | The planning checks of apply without applying the change (a FortiOS session-clear preview temporarily sets and resets the diagnostic session filter): proposed commands, prediction and refusal reasons |
| `admin_apply` | Executes the approved change, combined plan, scoped clear or SRX redundancy-group failover. Results include `confirmed`, `reverted`, `rejected`, `unknown` and `revert-failed`. |
| `admin_undo_preview` | The planning checks of `admin undo` for a confirmed `change_id` without a device change: proposed inverse commands, prediction and refusal reasons |
| `admin_undo` / `admin_unblock_preview` / `admin_unblock` | Opt-in with `mcp_undo: true`. `admin_undo` takes the approved `plan_sha256` from `admin_undo_preview` as `expected_plan_sha256`. The read-only `admin_unblock_preview` returns `unblock_sha256`, which `admin_unblock` takes as `expected_unblock_sha256` after approval. |
| `admin_submit` | Accept a long operation and immediately return its `request_id` for polling |
| `admin_status` | The journal record by `change_id` or `request_id`, or the progress and response of a submitted operation by `request_id` |
| `admin_schema_preview` / `admin_schema_apply` | Schema transactions; not a supported workflow in 1.0 |

Operator commands run on the Admin host. Enrollment and status also run inside the live NetOps container with `docker compose exec`.

- `admin enroll` performs a real temporary probe change and lets the on-device safeguard return it (on FortiADC, the compensating delete of a disabled probe member); `admin doctor` then has to report `"ready": true`. With `admin doctor --local`, exit 0 means only local readiness; remote readiness remains unverified.
- `admin undo` returns a confirmed change as a new safeguarded operation with its own change ID.
- `admin recover` inspects and settles an interrupted or unknown operation using its saved safeguard and original state. An operation whose confirmation the run did not take as proven (step `confirm_unverified`, for example a Junos confirmation commit answered with a warning) is never reported `confirmed` by recover. When the device shows the change, the result is `unknown` and the device stays blocked. A change whose object got a new identity from the device (FortiOS policy UUID, warning `uuid_changed`) is confirmed by recover only with the identity the run checked before its confirmation. A journal record of an earlier version without that identity is `unknown`. For port bounces and PoE cycles, see [one-shot port action recovery](#one-shot-port-action-recovery).
- `admin status`, `admin notify-retry` and `admin unblock` (for a person who has inspected the record and the device).
- `admin poe-cycle` and `admin port-bounce` act on a single port. On FortiGate-managed FortiSwitch ports, both run as one-shot actions without a timed safeguard or undo.
- `admin certificate-import` previews or imports a new FortiADC certificate from private files.
- `admin exos-restore` verifies a saved ExtremeXOS configuration and selects it as the boot configuration; `admin exos-maintenance` reads the boot state, downloads an image into the inactive partition, selects the boot image and restarts. A restart and a boot image choice need a proven separate console ([ExtremeXOS maintenance](#extremexos-maintenance)).
- `admin backup` (FortiOS), `backup-exos`, `backup-ios`, `backup-xe`, `backup-nxos`, `backup-eos` and `backup-junos` preview a backup and, with the approved `plan_sha256`, export it encrypted with `NETOPS_BACKUP_KEY` into a private directory. `backup-unseal`, `backup-exos-unseal` and `backup-junos-unseal` authenticate a backup and extract it to a private file for a restore. `restore-junos` previews and restores a Junos backup with `load override` under `commit confirmed`.

By default, a person runs `admin undo` or `admin unblock` at the operator console. With `mcp_undo: true`, `admin_undo` and `admin_unblock` require the digest of their respective approved previews. `admin_unblock_preview` is read-only and supplies the unblock digest.

## Complete input example

The document is a template with the structure of the schema; every address, pin, public key, account, credential and notification endpoint/topic is a placeholder. Validation refuses it as shown, because `host_key` must be an OpenSSH public key whose SHA-256 equals `host_key_fingerprint`. Replace the placeholders using trusted device identity and reviewed permissions before `configure admin` and enrollment. Validation does not contact a device or send a notification.

```json
{
  "config": {
    "version": 1,
    "mcp_undo": false,
    "notify": {
      "server": "https://ntfy.example.invalid",
      "timeout_seconds": 10
    },
    "limits": {
      "changes_per_device_per_hour": 6,
      "changes_per_day": 40
    },
    "devices": {
      "firewall-a": {
        "platform": "fortios",
        "address": "192.0.2.10",
        "host_key_fingerprint": "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
        "host_key": "<verified OpenSSH public key: type and base64, required for Fortinet SSH>",
        "credential": "firewall-write",
        "check_credential": "firewall-check",
        "accounts": [
          "example-write",
          "example-check"
        ],
        "safeguard_seconds": 180,
        "confirm_margin_seconds": 45,
        "protected": {
          "firewall address": [
            "all",
            "none"
          ]
        }
      }
    }
  },
  "vault": {
    "version": 2,
    "credentials": {
      "firewall-write": {
        "kind": "password",
        "login": "example-write",
        "value": "replace-with-write-secret"
      },
      "firewall-check": {
        "kind": "password",
        "login": "example-check",
        "value": "replace-with-check-secret"
      }
    }
  },
  "notification_topic": "replace_with_private_topic"
}
```

```sh
docker compose stop
docker compose run -T --rm netops configure admin < admin-private.json
docker compose up -d --wait
```

Until this configuration is saved, the MCP Admin tools return `admin_not_configured`, whose hint means this `configure admin` command with the private JSON on standard input, and an offline command such as `admin status` refuses with `configuration: devices must be a non-empty object`, because init stores an Admin configuration without devices.

## Enroll the device and verify readiness

Configuration alone does not authorize changes. First verify the configured device host-key fingerprint through a trusted device console, the write/check account permissions and successful trusted-HTTPS notification delivery. Subscribe to the private notification topic before testing.

Enrollment with a timed rollback probe performs a real temporary device change and lets the on-device safeguard return it. FortiADC and Ruckus Unleashed return the probe by compensation in the same run (see [FortiADC pool member](#fortiadc-pool-member) and [Ruckus Unleashed](#ruckus-unleashed-wlan-and-dhcp-relay)). Linux runs its safeguard self-test with an empty change. ZoneFlex standalone records the AP identity and built-in account without writing. Reserve a genuinely unused subnet for the FortiOS probe; the documentation subnet below is only an example and must be reviewed for the target. Enrollment can take the full safeguard interval and verification time. Keep this operator command running until it reports a final outcome.

~~~sh
docker compose stop
docker compose run --rm netops admin enroll --device firewall-a --probe 192.0.2.252/30
docker compose run --rm netops admin doctor --device firewall-a
docker compose up -d --wait
~~~

Successful enrollment reports `"enrollment": "valid"` with `"result": "reverted"` and reason `"enrollment self-test"`: the probe must be gone, the safeguard absent and notification sent. Doctor then reports `"ready": true`. An exit code alone is insufficient; inspect the structured result. If enrollment is not valid or doctor is not ready, stop and resolve the reported cause before requesting a change. Re-enroll after changing the bound device configuration, firmware, account identities, profiles or notification settings. The enrollment is bound to the Admin profile hashes, so adding a profile or changing even its metadata (such as `measured_evidence`) can make Admin answer `enrollment_required`. After upgrading from 1.0.13 to 1.0.14, run `admin enroll` for each enrolled device before its next change. The upgrade from 1.0.14 to 1.0.15 keeps the same binding inputs. After upgrading from 1.0.15 to 1.0.16, run `admin enroll` for every enrolled device outside EOS before its next change. NetOps 1.0.16 adds 249 profile files. The general enrollment binding includes 226 of these. Fabric Engine binds its 23 profiles separately. NetOps also provides a [temporary exception for matching EOS enrollments](#eos-identity-and-snmpv3-credentials).

On an already configured instance, run `docker compose exec netops netops admin enroll --device firewall-a --probe 192.0.2.252/30` to re-enroll without restarting MCP. Use the same command with `--oneshot` in place of `--probe` for scopes that use separate one-shot enrollment. The device must be idle because the self-test holds the usual device lock. Verify readiness through `admin_doctor`. MCP reloads the private Admin configuration for each new operation and reports the active `opt_in` list in doctor. When replacing `config.json` in a running instance, publish the complete validated file atomically with its existing owner and permissions. An operation already underway keeps its original configuration. Preview and apply refuse a revoked table with `opt_in_required` before device access. An unreadable or invalid configuration prevents new operations. Changing `state_dir` requires a restart.

For FortiGate-managed FortiSwitch port bounce and PoE cycle, the scoped enrollment uses device reads and sends a test notification. Pin the controller's SSH host key, configure separate write and check accounts in the root VDOM and subscribe to the private notification topic. Set `address` to the fixed management IPv4 address from inventory. If configured, `check_address` must also be fixed. On an HA member, a configured `management-ip` on an SSH-enabled interface qualifies even if its primary address comes from DHCP. A custom write profile needs WiFi & Switch Controller read/write, `cli-config enable` and `cli-exec enable`.

~~~sh
docker compose stop
docker compose run -T --rm netops admin enroll --device firewall-a --oneshot
docker compose run -T --rm netops admin doctor --device firewall-a --oneshot
docker compose up -d --wait
~~~

Before resuming service, require `"enrollment": "valid"`, `"notification": "sent"` and `"ready": true` from the respective commands. The checks verify the pinned SSH logins, controller serial and build, root VDOM, management path, write permissions and audit readiness. If a check fails, resolve it before running an action. Each action requires an approved preview and its own port checks. Regular profile changes use regular enrollment and doctor. Starting a regular enrollment probe clears both existing certificates. Run the scoped enrollment after the regular enrollment when you need both. Repeat scoped enrollment after changes to its bound identity, firmware, profiles, accounts or configuration.

**ExtremeXOS with the default HTTP listener.** ExtremeXOS runs HTTP (TCP port 80) by default, and `show configuration` omits `enable web http` while it is at that default (measured on EXOS-VM 33.6.1.14 and on X435-8P-4S and X440G2-12p-10G4 33.7.1.6; `show configuration detail` and `show management` show it enabled). The audit gate of Admin applies this default only when the snapshot itself shows the whole `thttpd` module in the form the measured switches print: every module header is an exact line `# Module <name> configuration.` ending in LF, every module is a known ExtremeXOS module (from the measured and archived dumps of these three switch types), each header appears once and in the measured order, `thttpd` is directly followed by `twamp`, and the snapshot holds no CR or other control character. Then enrollment and changes proceed, and the audit reports the existing finding `exos.mgmt.http-enabled` (counted in `findings before`, not new). In NetOps 1.0.13 such a switch was refused instead with `mandatory rules not evaluated: exos.mgmt.http-enabled (http-listener-unproven)`. To remove the finding, turn HTTP off on the switch (`disable web http`, then `save configuration`; HTTPS stays as configured). The gate refuses with `mandatory rules not evaluated: exos.mgmt.http-enabled (http-listener-unproven)`, at enrollment and at the check of every later change, when the snapshot ends inside the `thttpd` module, when a module header is unknown, malformed, repeated or out of order, when another module than `twamp` follows `thttpd`, or when the snapshot has no `thttpd` module and no `enable web http`/`disable web http` line (every measured and archived whole dump prints the `thttpd` header; ExtremeXOS prints the header of an empty module too, such as `tftpd` or `twamp`). Read the device again; a switch model or release that prints other modules is refused until its module order is measured. A switch with `disable web http` in its configuration is evaluated from that line and does not depend on the module order.

Doctor also checks whether the write and check accounts have more rights than their role needs. Each account reads only its own entry with `show system admin "<login>"` and, for the check account, its own profile with `show system accprofile "<profile>"`; doctor keeps only the profile fields and never reports password, `ENC` or certificate lines. The checks `write account rights` and `check account rights` report `warning` for a FortiOS `super_admin` or `prof_admin` write account before 8.0.1 (on 8.0.1 and later the webhook safeguard needs `super_admin`), for a FortiOS check account with `super_admin`, `prof_admin`, a `read-write` group or `cli-config enable`, and for a FortiADC check account with `is-system-admin yes` or a `read-write` area; a FortiADC write account may be a system administrator, which the health precheck of a pool member status change (`diagnose server-load-balance vs_stat`) and `pool-member` need. The warning names the row of [Accounts and least privilege](../components/netops-helper/docs/read-only-accounts.md) that lists the rights of that role; the FortiADC row `Admin check` there is not measured, so for a FortiADC check account the warning rests only on the entry and profile the account reads. They report `cannot verify` with the reason or the exact device answer when the entry or the profile cannot be read, for example a wildcard, RADIUS, TACACS+ or VDOM administrator without a local profile (an entry that is not found), a check account without `cli-show` (`Unknown action 0`), a `custom` group, or a profile the account does not see; a refusal line that may hold a secret is reported without the rest of the line. Neither status changes `ready` or the exit code. Since 1.0.10 doctor runs the full report on FortiADC too (before, it refused with `platform 'fortiadc' has no plan and apply adapter` and listed only the credentials and the two rights checks); since 1.0.14 its `audit policy` check evaluates the eight FortiADC auditor rules on the full configuration export read with the write account (`ok` with the number of findings, or `refused` with `fortiadc_audit_unreadable`; see [FortiADC pool member](#fortiadc-pool-member)). The `warning` and `cannot verify` results are verified by tests against simulated devices; on real devices (FortiOS 7.6.8, FortiOS 8.0.2, FortiADC 7.6.7) only the result `ok` was verified.

## Preview and make one explicit change

Use the authenticated HTTPS MCP connection from the [quickstart](quickstart-1.0.md). The request below creates an address object only; it does not add a traffic policy. Use a new object name and a reviewed unused subnet on an isolated test device for the first operation. Replace `user_request` with the actual words of the person authorizing that change, and choose a unique `request_id` (8–64 supported characters).

Call `admin_preview` with these arguments:

~~~json
{
  "device": "firewall-a",
  "table": "firewall address",
  "op": "create",
  "key": "netops-example-address",
  "changes": {
    "subnet": "192.0.2.248/30"
  },
  "reason": "Verify an explicitly authorized address object",
  "user_request": "Create this test address object on firewall-a.",
  "request_id": "example-address-create-0001"
}
~~~

Preview reads the device and returns the proposed commands, prediction and refusal reasons without making a change. Continue only when `result` is `ready` and the person has reviewed the plan. Then call `admin_apply` with the same arguments and the approved preview's `plan_sha256` as `expected_plan_sha256`: every apply requires the approved `plan_sha256` (CLI `--expect-plan-sha256`), whatever the platform, table or operation, and also for a schema transaction (`admin_schema_apply`); without it apply is refused before the device is contacted (`plan_changed`, or the specific code an operation keeps, see [Operations that need the approved preview](#mcp-tools)). An undo has its own preview, and Fabric Engine undo requires approval of that preview hash, including in the CLI and for paired operations. The enrollment self-test manages its own probe. Apply plans again from a fresh snapshot and uses the independent check account; a configuration change also uses the device safeguard (a clear or save is a standalone operation without one); preview is not a stored executable plan. On FortiADC and Ruckus Unleashed, and for ExtremeXOS ACL policy files and the IOS and IOS XE VLAN database, there is no device safeguard: preview names the `return_mechanism`, apply returns an unverified change by compensation in the same run, and after a loss of the Admin process, the host or the management path nothing on the device returns it; run `admin recover` (see [FortiADC pool member](#fortiadc-pool-member)).

A completed change must report `result: confirmed`, successful notification and no blocking reason. Retain the returned `change_id` and read it through `admin_status` using `{"change_id": "CHANGE_ID_FROM_RESPONSE"}`. Inspect the actual object through the independent read-only account. Repeating an already used `request_id` returns its existing operation; it does not authorize another write. For an unknown or interrupted result, inspect status and the actual device before any operator recovery.

### Submit and track a long operation

`admin_doctor`, `admin_preview`, `admin_apply` and operator enrollment can spend up to 180 seconds reading a configuration, including the host-key check. Subsequent SSH queries have a default timeout of 60 seconds. Junos queries use 180 seconds, the explicit NX-OS impact check uses 300 seconds, and interactive logins use 30 seconds. To keep the client connection independent of the operation, call `admin_submit` with `request_id`, `tool` and an `arguments` object containing the normal arguments of that tool. For example, to start a readiness check:

~~~json
{"request_id": "readiness-20261201-01", "tool": "admin_doctor", "arguments": {"device": "firewall-a"}}
~~~

The initial response has `status: running` and `result: accepted`. Poll `admin_status` with `{"request_id": "readiness-20261201-01"}` from the same or a new connection. The CLI equivalent is `docker compose exec netops netops admin status --request-id readiness-20261201-01`. A running apply includes its change ID and journal steps as they become available. `status: finished` includes the requested tool's result in `response`. Keep the request ID before sending the operation so you can also look it up when the reply is lost. If the Admin process exits before saving its response, status reports the recorded apply result when available, or `status: interrupted` with any available journal details. See [interrupted or unknown operations](#interrupted-or-unknown-admin-operation) before recovery.

Pass the approved hash in `arguments` for any tool that requires it. For `admin_apply`, `admin_schema_apply` and `admin_fabric_engine_pair_apply`, `admin_submit` supplies its own `request_id` as the apply's business ID. If you also include it inside `arguments`, the two IDs must match. A submitted preview uses a separate outer ID for status and keeps the business ID in its inner arguments for the later apply. Matching preview IDs are refused with `submission_input_invalid`. Use a fresh outer ID for each other submitted operation. Repeating a submission with the same ID and arguments returns its status. For a direct apply already in the journal, submitting the matching request returns the journal status for that ID. A different request under the same ID gives `request_id_reused`. A busy server can refuse new IDs with `operation_running` before accepting them. It continues serving status for a submitted operation while that operation runs. If a submitted tool cannot return a response, status reports `status: finished` with `operation_failed`. Inspect the journal to determine the device outcome.

Direct calls such as `admin_apply` still wait for their result. For those calls, configure the client timeout for the full operation and inspect `admin_status` and the actual device after a disconnect. If a standalone `docker compose run` container shows `unhealthy` while a long command executes, judge the command by its final structured result. The service healthcheck expects a gateway that the standalone container lacks.

When MCP or CLI status finds a `finished` operation with `audit_delivery: pending`, it briefly takes the device lock to check delivery. An apply starting on that device at the same time can be refused with `another operation holds the device lock`. When you resubmit a matching direct apply whose journal still says `running` and whose device lock is free, the replay reports `status: interrupted` with `result: unknown`.

## Return the test change as an operator

Undo is an explicit operator action. The MCP tool `admin_undo` is listed but off by default (`mcp_undo_disabled`); since 1.0.12 the top-level `mcp_undo` setting enables it, and it runs an undo only with the `plan_sha256` of the `admin_undo_preview` the person approved. The MCP tool `admin_undo_preview` and the operator command `admin undo --preview` only show what the undo would do and change nothing on the device (see [MCP tools](#mcp-tools)). Use the actual change ID from the confirmed operation:

~~~sh
docker compose stop
docker compose run --rm netops admin undo --change-id CHANGE_ID_FROM_RESPONSE --reason "Remove the verified test object"
docker compose run --rm netops admin status --change-id CHANGE_ID_FROM_UNDO_RESPONSE
docker compose up -d --wait
~~~

Undo creates a new safeguarded operation with its own change ID. Require its confirmed result, notification and independent verification that the object returned to its original state. Keep both operation records and the gateway audit. Never delete the state volume to clear a refusal or an unknown operation.

## Interrupted or unknown Admin operation

Stopping or restarting NetOps does not prove that an in-flight change was cancelled. The on-device safeguard can continue after the container exits. Do not repeat an unknown write automatically or delete its journal to remove a refusal.

Retain the original business request_id and change_id. Inspect admin_status and the actual device through the independent read-only account. The gateway audit pending command identifies requests without a trustworthy completed response; a pending entry alone does not tell you whether the device changed.

For explicit operator recovery, stop the instance and use the original request ID and configured device alias:

~~~sh
docker compose stop
docker compose run --rm netops audit pending
docker compose run --rm netops admin status --request-id REQUEST_ID_FROM_ORIGINAL_ARGUMENTS
docker compose run --rm netops admin recover --device firewall-a
~~~

Recovery can inspect and settle the existing operation using its saved safeguard and original state. Inspect every returned settled record, notification result and the actual device; an exit code alone is insufficient. A still-running or blocked operation requires investigation before any new write. After the original operation is settled, start the instance with docker compose up -d --wait. A subsequent write requires a new explicit request and a new request_id.

Available operator recovery commands and flags can be inspected while the instance is stopped:

~~~sh
docker compose stop
docker compose run --rm netops admin --help
docker compose up -d --wait
~~~

Admin normally uses separate write and check accounts. Ruckus Unleashed and ZoneFlex standalone allow reuse in an independent readback session. See the [device account model](account-model.md) and [measured account profiles](../components/netops-helper/docs/read-only-accounts.md). The check account verifies device identity and readback independently. FortiOS expects the enrolled administrator inventory, with a separate visibility rule for devices that opt into [administrator trusted hosts](#fortios-administrator-trusted-hosts). ExtremeXOS also needs exact `firmware` and the explicit create/configure account fingerprint; implicit accounts are not proven.

## Blocked device or undelivered notification

Admin blocks a device when an operation ends with result `unknown` or `revert-failed`, or with a blocking reason: `administrator table`, `foreign change`, `not persisted`, `foreign change during save`, `saved configuration unverified`, `postcheck rejected`, `snapshot incomplete`, `snapshot scope unsupported`, `snapshot unreadable` or `snapshot firmware mismatch`. Every further preview, apply or enrollment for that device is then refused with `the device is blocked (REASON, operation CHANGE_ID); a person must investigate and unblock it`, and doctor reports the device state as refused. A finished operation whose notification is still `pending`, `failed` or `sending` also refuses new operations on its device: `the notification of operation CHANGE_ID was not delivered; run notify-retry, or a person unblocks the device after checking the notification channel`.

Since 1.0.12, with `mcp_undo` enabled ([MCP tools](#mcp-tools)), MCP can lift the block of an eligible profile operation that ended `unknown`, whatever its blocking reason, only after both accounts verify the planned state after, with no installed safeguard or unfinished operation and an unchanged administrator-account baseline. Pass the `unblock_sha256` of the latest `admin_unblock_preview` the person approved as `expected_unblock_sha256` of `admin_unblock`; the hash is accepted once. The operation stays `unknown`. Other results (such as `revert-failed`), schema transactions, profile batches, FortiOS administrator trusthost operations (their slots are verified only by `admin recover` with the local fingerprint key and both new administrator logins), a verified state before and a changed account baseline are refused with `unblock_operator_only`, an unfinished operation with `operation_unfinished`, and an unverified state or a remaining safeguard with `unblock_state_unverified`; they need the operator command below.

These operator commands run with the instance stopped, like `recover` above:

- `admin notify-retry --change-id CHANGE_ID` sends the notification of that finished operation again unless it was already sent; it needs a configured notification.
- `admin unblock --device firewall-a --reason "TEXT"` is for a person who has inspected the operation record and the actual device. It lifts the block, clears the stored administrator-account baseline of the device and marks its undelivered notifications as `waived`. The private Admin operation log records only the length of the reason, not its text. The command prints a JSON object with `device` and `unblocked`, which is `false` when there was nothing to lift or waive.

On FortiOS, a result `unknown` whose `steps` in `admin_status` end with `safeguard_kept` means that NetOps could prove neither that its timed safeguard fired nor that it was disarmed, so it left the safeguard on the device. The safeguard is three automation objects named after the first 12 characters of the change ID: the stitch `netops-sg-ID12-s`, the trigger `netops-sg-ID12-t` and the action `netops-sg-ID12-a`, where the action holds the inverse CLI script and the trigger is scheduled once at `safeguard.fire_at`. A stitch that fires late can still restore the previous object after you inspected it, so before `unblock` check for these objects through an administrator account (`show system automation-stitch netops-sg-ID12-s`, and likewise `automation-trigger` and `automation-action`) and remove them before you judge the object. Delete the stitch first, because it refers to the trigger and the action; on a device with VDOMs, run the commands inside `config global`:

~~~
config system automation-stitch
delete "netops-sg-ID12-s"
end
config system automation-trigger
delete "netops-sg-ID12-t"
end
config system automation-action
delete "netops-sg-ID12-a"
end
~~~

Then read the object again, compare it with the operation record and unblock the device only after that.

NetOps 1.0 reads no firing record from FortiOS. After an expired safeguard it waits until `safeguard.fire_at` plus 20 seconds, reads the configuration and ends with `unknown` and `safeguard_kept` when the object is not the previous one and the stitch `netops-sg-ID12-s` still exists. A once trigger stays configured after it has fired, so `safeguard_kept` does not mean that the stitch did not fire. The device itself shows whether it fired, through an administrator account:

~~~
diagnose test application autod 3
~~~

lists every stitch; for `netops-sg-ID12-s`, a stitch that fired shows `local hit` of at least 1, the time in `last trigger` and `next scheduled trigger:trigger expired`. The event log records each firing:

~~~
execute log filter reset
execute log filter category event
execute log filter field logid 0100046600
execute log display
~~~

Each firing is one line with `logid="0100046600"`, `logdesc="Automation stitch triggered"` and `stitch="netops-sg-ID12-s"`. Such a line proves that the stitch was triggered, not that its inverse script restored the object; compare the object as above either way. In a measurement of 21 once triggers, 10 on a FortiGate 80F with FortiOS 8.0.2 build0251 and 11 on a FortiGate 60F with FortiOS 7.6.7 build3704, each trigger fired between 0.1 and 5 seconds after its `trigger-datetime`, within the 20 seconds that NetOps waits.

Inside NetOps, the operator commands `apply`, `preview`, `doctor`, `enroll`, `status`, `recover`, `notify-retry`, `unblock` and `undo` receive `--config` with the private Admin configuration automatically; `admin enroll --help` and the other subcommand help pages still list `--config` as required, but the documented commands omit it. `plan`, `verify`, `schema-plan` and `schema-verify` are offline engine commands that take explicit file paths readable by the Admin UID, and `apply` and `preview` also need a `--request` file. NetOps 1.0 places Admin operator files only through `configure admin` (JSON on standard input), so these engine commands have no supported way to receive their input files and are not a supported operator workflow in NetOps 1.0; preview and apply changes with the MCP tools `admin_preview` and `admin_apply`.

## Webhook safeguard on FortiOS 8.0.1 and later

A Fortinet Technical Tip states that from FortiOS 8.0.1 build0185 the auto-script engine allows only `get` and `diagnose` commands, and on 8.0.2 build0251 the `cli-script` safeguard was observed to refuse every configuration line, so Admin does not use it to restore configuration from 8.0.1 ([verified support](verified-support.md#admin-safeguard-on-fortios-76-and-80)). On those builds Admin installs a webhook safeguard instead; the choice follows the snapshot firmware and needs no setting. The stitch calls the REST API of the same FortiGate with a temporary API user and sends the inverse request: `DELETE` for a create, `PUT` with the previous values for an update, `POST` with the previous object for a delete (for a policy, also the undo of a policy create, only when it was the last policy), and `PUT` with the validated position for a policy move. Runtime clears have no inverse and no timed safeguard. The full design is in the [webhook safeguard contract](fortios-webhook-safeguard-contract.md).

`admin doctor` reports these conditions, except the table and the request body, in its check `webhook safeguard` with the same texts; on firmware before 8.0.1 the check reports that the webhook is not used. Before any device write Admin refuses the request, naming the missing condition, unless:

- the device `address` in the Admin configuration is an IPv4 address, held by an interface in the snapshot (its `ip`, or the `management-ip` of an HA member, for example on an interface that takes its address by DHCP), and that interface has `https` in `allowaccess` (the webhook calls this address on the `admin-sport` of `system global`, read with `show system global` before the API user is created, 443 when the answer omits it; a port that cannot be read refuses the request);
- the write credential is a password credential, because `execute api-user generate-key` asks for the administrator password;
- the write account has the access profile `super_admin` (read from its `system admin` entry in the snapshot), because only `super_admin` may create the API user of the safeguard;
- no `system api-user` or `system accprofile` named `netops-sg-…` is left from an earlier operation;
- the table has a REST inverse and the request body fits 1023 bytes. Since 1.0.12 the REST inverses cover `firewall policy`, `firewall address`, `firewall addrgrp`, `firewall service custom`, `system dhcp server/reserved-address`, `system dns-database/dns-entry`, `vpn ipsec phase2-interface`, `firewall vip` and `firewall ippool`; `system interface`, `router static` and the FortiSwitch port tables have none and are refused with `safeguard_no_rest_inverse`, and a profile batch is refused, on these builds. The REST inverses of `system dhcp server/reserved-address` and `system dns-database/dns-entry` are implemented and covered by automated tests, but on FortiOS 8.0.2 only their REST paths were read; a live write through them is not verified.

On these builds the write account must therefore be a `super_admin` account; see [what to check](#write-account-for-the-webhook-safeguard-what-to-check). Schema transactions are not available on these builds.

The Auditor reports each of these objects left on a device as `fortios.mgmt.netops-safeguard-leftover` (severity high, remediation `admin recover`); during its own operation Admin ignores only its own safeguard. The safeguard is five objects named after the first 12 characters of the change ID: the access profile `netops-sg-ID12-p` (`fwgrp read-write`, everything else `none`; for a DNS entry `sysgrp read-write` and for a Phase 2 selector `vpngrp read-write` instead of `fwgrp`), the API user `netops-sg-ID12-u` (that profile, trusthost the device address /32), the action `netops-sg-ID12-a` (`webhook`), the trigger `netops-sg-ID12-t` and the stitch `netops-sg-ID12-s`. Admin removes all five after confirmation and after expiry and proves their absence by reading back. When firing is not proven (`safeguard_kept`), Admin still deletes the API user and the access profile, so the token is revoked (step `safeguard_token_revoked`, or `safeguard_token_revoke_unverified` when the readback does not prove it), and leaves the stitch, trigger and action for the investigation above. `admin recover` deletes the API user and the access profile as well.

Cleanup after a partial installation: when the device refuses or ends the installation part-way, Admin removes what it created in the same operation and ends `reverted` with `safeguard not verified`. When that removal is not proven by the readback, the operation ends `unknown` with `safeguard not verified`, blocks the device and leaves objects such as the access profile `netops-sg-ID12-p`; `admin doctor` then names them (`a safeguard of an earlier operation is still installed: netops-sg-ID12-p`). Stop the instance and run `admin recover --device firewall-a`: for the operation that blocks the device, if it ended this way before `change_start`, recover deletes the remaining `netops-sg-ID12-…` objects of its change ID, reads them back and appends the step `safeguard_removed` (`safeguard_removal_unverified` when an object is still found; run `admin recover` again after the cause is fixed). The result stays `unknown` and the device stays blocked; read the steps with `admin status`, then run `admin unblock`. No manual CLI is needed for this case.

If NetOps stops during the window and is not recovered, remove the objects through an administrator account, the stitch first; on a device with VDOMs inside `config global` (on FortiOS 8.0.2 `delete` of the API user asks `Please enter current administrator password:`; enter the password of the signed-in administrator):

~~~
config system automation-stitch
delete "netops-sg-ID12-s"
end
config system automation-trigger
delete "netops-sg-ID12-t"
end
config system automation-action
delete "netops-sg-ID12-a"
end
config system api-user
delete "netops-sg-ID12-u"
end
config system accprofile
delete "netops-sg-ID12-p"
end
~~~

Residual risk: FortiOS keeps the `Authorization` header of the automation action in clear text in the configuration while the safeguard exists, so configuration backups taken during the window hold the API token. FortiOS also writes the header into the event log when the action is created (log ID 0100044547); the token therefore reaches syslog and FortiAnalyzer when logs are forwarded. Deleting the action does not remove it from those logs; NetOps neither disables logging nor deletes logs. The token is limited: it is accepted only from the device's own management address (trusthost /32), it carries `fwgrp read-write` and nothing else (for a DNS entry `sysgrp`, for a Phase 2 selector `vpngrp`), and it is revoked when NetOps deletes the API user after confirmation, after expiry or in `admin recover`. `fwgrp read-write` is the whole firewall permission group, not one policy: whoever holds the token on the device itself can change any firewall object until it is revoked; the same holds for the system and VPN groups. If NetOps stops during the window, the token stays valid until `admin recover` or the manual cleanup above. NetOps never writes the token into the plan, the preview, the operation record, the Admin audit log, a notification or an error text, and Helper `config_read` hides the header value.

### Write account for the webhook safeguard: what to check

Measured on 2026-11-01 on FortiOS 8.0.2 build0251 (FortiGate 80F, active-passive HA). The device behaviour below is what the device answered; where it differs from a Fortinet document, the device is right.

- **Access profile `super_admin`.** Only `super_admin` may create the API user of the safeguard. Signed in with any other access profile, `config system api-user` answers `command parse error before 'api-user'` and `Command fail. Return code 1`; this stays so with `sysgrp read-write`, with every permission group `read-write` and with `cli-exec enable`. A restricted account also cannot create an access profile with more rights than its own: the safeguard profile (`fwgrp read-write`) is refused at its `next` with `object set operator error, -672 discard the setting` and `Command fail. Return code -672`. On FortiOS 8.0.1 and later the write account therefore needs the `super_admin` profile. `super_admin` has full rights on the device, so use a dedicated account for NetOps only, limit it with a trusted host /32 to the address the Admin host connects from, and keep its password only in the Admin credential store.

  1. An administrator with the `super_admin` profile creates or changes the account:

     ~~~
     config system admin
         edit "<write account>"
             set accprofile "super_admin"
             set trusthost1 <Admin host address> 255.255.255.255
             set password <password>
         next
     end
     ~~~

     `set password` is needed when the account is new (`edit` answers `new entry '<write account>' added`); leave it out for an existing account. On FortiOS 8.0.2 the device asks `Please enter current administrator password:` after `set password` and again after `next`; enter the password of the administrator who is signed in.
  2. Check it with `show system admin | grep "edit \|set accprofile\|set trusthost"`; under `edit "<write account>"` the answer lists `set trusthost1 <address> <mask>` and `set accprofile "super_admin"`.
  3. Run `admin doctor`. Until the account has `super_admin`, it reports the check `webhook safeguard` as `refused` with `the webhook safeguard needs the write account <login> with access profile super_admin on FortiOS 8.0.1 and later (only super_admin may create the API user of the safeguard); <login> has access profile <profile>`, and `admin preview`, `admin apply` and `admin enroll` refuse with the same text before any device write. When the device refuses a line while the safeguard is installed, the step `safeguard_not_verified` names the line, the object and the device answer, for example `safeguard installation failed (AccessError: line 13 (config system accprofile, edit "netops-sg-ID12-p") was refused by the device: object set operator error, -672 discard the setting | Command fail. Return code -672)`.
- **All administrators in `accounts`.** A `super_admin` write account sees every administrator of the device, so `accounts` in the device section must list all of them, as `show system admin | grep edit` lists them through a `super_admin` account. Otherwise the `admin doctor` check `administrator accounts` is `refused` and `admin preview`, `admin apply` and `admin enroll` refuse before any device write with a text that names the administrators the write account sees but `accounts` does not list (`not configured`) and the ones `accounts` lists but the device does not show (`not visible`), for example `the write account sees other administrators than the configured ones: not configured: admin, operator-1, netops-ro; not visible: netops-missing`. The built-in profile `super_admin` is not listed in `show system accprofile`; Admin accepts it without its profile text. Every other access profile of a visible administrator must be in the snapshot, otherwise the refusal names it: `an administrator access profile is not visible in the snapshot: <profile>`.
- **Password credential.** A write credential with an SSH key only is refused on 8.0.1 and later with `the webhook safeguard needs a password write credential: FortiOS asks for the administrator password when it generates the API key`, in the `admin doctor` check `webhook safeguard` and before any device write in `admin preview`, `admin apply` and `admin enroll`. Store a password credential for the write account. This is an accepted limitation of NetOps 1.0.5. FortiOS 7.6 with the `cli-script` safeguard is not affected.
- **What a restricted account sees.** A profile that is not `super_admin` does not list `super_admin` in `show system accprofile`, and in `system admin` and `system api-user` it lists only the entries its profile covers; the output does not say that anything is left out ([account model](account-model.md)). On 8.0.2 build0251 a read-only account listed in `show system accprofile` its own profile and one other read-only profile, but not the profiles with write rights, and in `show system admin` only itself (measured on 2026-11-02).
- **Password prompt for the API user.** On FortiOS 8.0.2 build0251 with a `super_admin` write account the device asks `Please enter current administrator password:` after the `next` that saves `system api-user "netops-sg-ID12-u"` and after `delete "netops-sg-ID12-u"`; the other lines of the installation and removal (access profile, trusthost entry, action, trigger, stitch) are answered with the prompt. Admin answers this prompt with the password of the write credential, and only when the device asks. Measured on 2026-11-02 without an answer: the device ends the SSH session about 9 seconds after the prompt, and the API user is saved all the same (`show system api-user netops-sg-ID12-u` lists it afterwards). A development build that did not answer it ended `admin enroll --probe` with `unknown` and `safeguard installation failed (AccessError: interactive session failed after 23 lines: the session to <address> ended before any of the 2 awaited pattern(s) matched, 86 byte(s) seen)` and left the access profile `netops-sg-ID12-p`.
- **Trigger readback.** `show system automation-trigger "<name>"` prints `set trigger-type scheduled` for the safeguard trigger on 8.0.2 build0251 and on 7.6.8 build3744, so Admin reads the trigger without `full-configuration`.

## Opt-in table `firewall policy`

`firewall policy` is off unless the device lists it: `"opt_in": ["firewall policy"]` in the device section (FortiOS only, `protected["system interface"]` must be non-empty). The change is bound into the enrollment, so run `admin enroll` again after changing `opt_in` and after upgrading.

For a delete or its undo, live planning reads whether the VDOM allows manual UUID assignment. Restoration keeps the original policy ID, attributes and order. If manual assignment is enabled, restoration also keeps the original UUID. Otherwise, FortiOS assigns the UUID, and the result reports a verified change in `warnings`.

| Warning | Fields |
| --- | --- |
| `uuid_changed` | `original_uuid` and `new_uuid` record the old and verified replacement UUID after undo or a timed return. |

- Without a position, `create` places the new policy after all existing policies. An `update` of `status` is accepted only alone. Since 1.0.12 `create` may also name a position and `status enable`, and `delete` and `move` exist ([Firewall policy: delete, order and staged creation](#firewall-policy-delete-order-and-staged-creation)). Apply of every policy change requires `expected_plan_sha256` (`fortios_policy_preview_required`), and a change of an active policy that affects traffic requires `endpoint_impact` naming the policy ID.
- `action deny` needs `logtraffic` in the same request: FortiOS 7.6.8 sets `logtraffic disable` with `action deny`, which the postcheck would find as a difference and the audit reports as `fortios.policy.logging-disabled`; send `logtraffic all`. `undo` of such an update brings `logtraffic` back as well.
- `update` of anything else uses the normal path; `undo` of a create deletes the policy, `undo` of an update restores the previous values (default values for attributes that were unset).
- The plan is refused when the policy id exceeds the limit, names an interface, address, service or schedule missing from the snapshot, touches the management path of a protected interface (also through `any`, zones or SD-WAN zones), or the inverse would not fit the safeguard script. Undo keeps the policy order: it is refused when the original order of the policies changed (`fortios_policy_order_changed`); policies appended later do not block it. With the webhook safeguard a recreation is one `POST` that appends the policy at the end, so there a delete, also the undo of a create, is refused when the policy is not the last one.
- The profile lists FortiOS 7.6.8 build3744 with the `cli-script` safeguard and 8.0.2 build0251 with the webhook safeguard ([Webhook safeguard on FortiOS 8.0.1 and later](#webhook-safeguard-on-fortios-801-and-later)) as tested builds. Since 1.0.12 another build, also 8.0.0 build0167 or 7.6.7 build3704, is not refused: the plan carries `firmware_support` with status `untested`. Delete, move, positions, an enabled create and the attributes added in 1.0.12 are tested on 7.6.8 build3744 only. The defaults of FortiOS 7.6.8 are `status enable`, `logtraffic utm` and `action deny`, and `unset status` returns `enable`; the id limit 4294967294 and the script limit 1023 come from the FortiOS 7.6.8 CLI Reference. On 8.0.2 build0251 with a `super_admin` write account the full `admin apply` path was measured on 2026-11-02 on a FortiGate 80F active-passive HA pair with the webhook safeguard: `admin enroll --probe` ended `reverted`; create, update and undo of a policy ended `confirmed`; loss of the check account after the change ended `reverted` for an update (`PUT`), a create (`DELETE`) and an undo of a create (`POST`), each after `trigger-datetime`; SIGKILL after `change_applied` followed by `admin recover` ended `reverted`; the precheck refused a policy on the protected interface. No `netops-sg-` object stayed, the HA pair was in sync and the configuration after cleanup equalled the configuration before. A policy that names a member of an aggregate interface (for example `a` or `b` of the FortiLink aggregate `fortilink`) passes the precheck, because the member is an interface in the snapshot, but the device refuses the line `set dstintf`; Admin then ends `reverted` with `change failed` (step `change_failed`, detail `AccessError after 4 lines`) and the configuration stays unchanged. Name the aggregate, a VLAN or a zone instead. Zone members were not measured; a policy line that the device refuses ends the same way, with the configuration unchanged.
- **Undo limits.** `admin undo` runs once per change, under the fixed request ID `undo-CHANGE_ID`, so repeating it never repeats the write. Repeating exactly the same undo request (same reason) returns the stored result of the first undo. An undo of the same change with a different request (another reason) is refused with exit code 3 (rejected, like every refused request) and the text `undo of this change has already been performed; after a reverted change remove the object with regular administration`; nothing is sent to the device. Development builds printed `request_id was already used for a different request`, which says nothing about the cause. When the undo ended `reverted` (the safeguard restored the object), the object is still there and cannot be undone again; remove such a policy with a new `delete` request or through the normal administration. A genuine reuse of a request ID by another request keeps the text `request_id was already used for a different request`. `admin undo --preview` (MCP `admin_undo_preview`) runs the planning checks of the undo, including the `delete` of an undo of a create, without a device change; the undo checks the current state again. MCP `admin_undo` and the CLI undo of a profile batch require the approved plan hash; for other CLI undo operations pass `--expect-plan-sha256` to bind the undo to the preview; after an undo has run, also one with the same reason, it refuses with `undo_already_done`.
- **Provisional profile.** The profile `firewall policy` is provisional. Create and undo of a policy were measured on FortiOS 7.6.8 build3744 and 8.0.2 build0251, and the cleanup was verified (configuration equal to the configuration before, HA pair in sync, `admin recover` found nothing). On 8.0.2 the run with the whole management path blocked was recorded only once, with NetOps reaching the device through a translated (DNAT) address, and its repeat was not completed.
- **What was measured and what was only tested.** Measured live: on FortiOS 8.0.2 build0251 (FortiGate 80F active-passive HA pair, 2026-11-02) the main path `admin apply` with confirmation and revert, the attacks that remove the check account (`PUT`, `DELETE` and `POST` inverses), SIGKILL after `change_applied` followed by `admin recover`, and the precheck refusal; on FortiOS 7.6.8 build3744 (FortiGate 60F, `cli-script` safeguard) enrollment, a create and its undo. Verified only by automated tests against a simulated device, not on a real device: recovery after a partial installation of the safeguard (status `finished` with result `unknown` and `safeguard not verified`) through `admin recover`. Treat this recovery as untested on hardware and read the steps of `admin status` and the device afterwards.
- When the check account loses the device after the change, the safeguard restores the previous policy at `trigger-datetime` and the result is `reverted`; after a crash of NetOps after `change_applied`, `admin recover` ends `reverted`; when the whole management path is lost after the change, the result is `unknown` and the device stays blocked until the `netops-sg-` objects are removed and `admin unblock` runs. The measurements are in [verified support](verified-support.md#fortios-bounds).
- A Fortinet Technical Tip states that from FortiOS 8.0.1 build0185 auto-script, which the safeguard's `cli-script` action runs, allows only information-gathering commands (get, diagnose), while the 8.0.2 Administration Guide still shows CLI script examples with configuration commands. On a FortiGate 80F with 8.0.2 build0251 the stitch fired, but every configuration line was refused with `Unknown action or command is unavailable in auto-script`, and the probe address was still present after `trigger-datetime`. This is an observed refusal on the measured build and the statement of the Technical Tip, not a measurement of every 8.0.x build, so Admin does not rely on the `cli-script` safeguard from 8.0.1; on these builds Admin uses the webhook safeguard ([Admin safeguard on FortiOS 7.6 and 8.0](verified-support.md#admin-safeguard-on-fortios-76-and-80), with the Fortinet sources).

## Opt-in table `firewall service custom` (measured end-to-end)

**Measured end-to-end on FortiOS 7.6.8 build3744 and 8.0.2 build0251 (2026-11-14).** The profile has `provisional: false`, `measured: true` and `exact_versions: true`; preview, apply and undo are available with the table enabled in `opt_in`.

`firewall service custom` holds custom TCP/UDP services, for example `TCP-8443` with `tcp-portrange 8443`. It is off unless the device lists it: `"opt_in": ["firewall service custom"]` in the device section (FortiOS only). The change is bound into the enrollment, so run `admin enroll` again after changing `opt_in`. Turning a policy on or off is not part of this table; it stays an `update` of `status` in [`firewall policy`](#opt-in-table-firewall-policy).

- Operations `create`, `update` and `delete`; `undo` of a create deletes the service, `undo` of a delete recreates it (with a new `uuid`), `undo` of an update restores the previous values. Attributes: `protocol` (`TCP/UDP/UDP-Lite/SCTP`, the default, `ICMP` or `IP`; set at create, never updated), `tcp-portrange`, `udp-portrange` (one range `low[-high][:low[-high]]` or, since 1.0.16, up to 16 ranges separated by single spaces such as `80 443`; ports 1–65535, low ≤ high), `icmptype` and `icmpcode` (0–255, protocol `ICMP`; a code needs a type), `protocol-number` (0–254, protocol `IP`; 0 means any protocol) and `comment` (at most 255 characters). A `TCP/UDP/UDP-Lite/SCTP` service needs `tcp-portrange` or `udp-portrange`; an attribute of another protocol is refused. See [Custom services with ICMP, IP and several port ranges](#custom-services-with-icmp-ip-and-several-port-ranges). Shared defaults measured on both builds (empty category/fqdn, helper auto, check-reset-range default, color and timers 0, fabric-object disable, iprange 0.0.0.0, unset UDP-Lite/SCTP ranges) are normalized; nondefault fixed values and unsupported attributes are refused. Missing and empty `comment` are equivalent; CLI `unset comment` and REST `PUT {"comment":""}` restore that default. `visibility` and `proxy` are not shared fixed defaults.
- A service referenced in the configuration (for example by the `service` of a policy or by a service group) cannot be deleted, and its port ranges cannot change; its `comment` can. The predefined FortiOS services (`ALL`, `ALL_TCP`, `ALL_UDP`, `ALL_ICMP`, `HTTP`, `HTTPS`, `SSH`, `DNS`, `PING` and the other predefined names) are protected keys; names listed in `protected["firewall service custom"]` are protected as well.
- On FortiOS 8.0.1 and later the webhook safeguard calls `api/v2/cmdb/firewall.service/custom[/<name>]` (`DELETE` for a create, `PUT` for an update, `POST` with `name` for a delete); the earlier tables keep their REST paths `firewall/policy`, `firewall/address` and `firewall/addrgrp`.
- **Measured on the two exact builds above** (2026-11-14, CLI/REST and end-to-end Admin measurements). Preview/apply/undo succeeded with cli-script on 7.6.8 and webhook on 8.0.2 HA; loss of the check account reverted create and update. Referenced service delete/port changes and protected HTTPS changes were refused before writes. Not measured: safeguard firing a POST inverse, SIGKILL with admin recover, loss of the whole management path for this table, and comment/port-range length limits.

## FortiOS operations added in 1.0.12

The enabled operations use the MCP tools `admin_preview` and `admin_apply` (operator undo: `admin undo`, preview: `admin_undo_preview`) unless stated otherwise. Each table lists its tested FortiOS builds; a build outside that list can proceed through the same checks. The plan reports `firmware_support.status: untested` when the firmware is outside the profile's tested versions. A live result adds `firmware_untested` when the observed identity is outside Core's verified firmware list for the platform. The one technical limit is the safeguard: from FortiOS 8.0.1 Admin returns a change through the [webhook safeguard](#webhook-safeguard-on-fortios-801-and-later), which needs a REST inverse. `system interface`, `router static`, `switch-controller managed-switch/ports` and profile batches have no webhook inverse and are refused on 8.0.1 and later before any write (`safeguard_no_rest_inverse` or `action_unsupported`). "Measured" below means a live run on a lab FortiGate-60F with FortiOS 7.6.8 build3744 (November 2026), compared with an independent CLI read of the check account; everything else is covered by automated tests only. For addresses, address groups, DHCP reservations, DNS entries, and policy move and staged creation, the live run sent the planned commands and inverses separately. Admin apply with undo ran for the creation and disablement of one A record, the creation and the deletion of a disabled policy, and all three steps of one batch of an address, a group and a policy; in a separate development run the device refused the policy step, and after the session closed the timed safeguard restored the changes made before the refusal. The other Admin apply and unattended safeguard-expiry scenarios of these tables are covered by automated tests only. The lease release and the other sections ran through Admin.

Tables that change the network path are off unless the device lists them in `opt_in`: `firewall policy`, `system interface`, `router static`, `vpn ipsec phase2-interface`, `ipsec-tunnel`, `firewall vip`, `firewall ippool` (and `firewall service custom`). `firewall policy`, `system interface` and `router static` need a non-empty `protected["system interface"]`; the IPsec and NAT tables accept `protected["system interface"]` or `protected["interface"]`. Re-enroll after changing `opt_in`.

`endpoint_impact` is an optional request field that must repeat the request key exactly; it records that the person accepted the interruption of clients. `expected_plan_sha256` (see [MCP tools](#mcp-tools)) binds the apply to the approved preview and is required for every apply. Where a row below names `endpoint_impact` as required, apply without it is refused before any write.

Flow of every change: `admin_preview` → approve its `plan_sha256` → `admin_apply` with `expected_plan_sha256` → readback by the check account → `admin undo` with the hash of `admin_undo_preview`. A clear, a recovery and a cycle have no undo.

| Operations | Write account | Check account |
|---|---|---|
| Profile tables, policy, NAT, IPsec, batch | before FortiOS 8.0.1 (7.6 and 8.0.0): the Admin write profile in [Accounts and least privilege](../components/netops-helper/docs/read-only-accounts.md); 8.0.1 and later: `super_admin` with a password credential (webhook) | a second login with the Helper read profile (never the write credential) |
| Runtime clears (`dhcp-lease`, `sessions`, `ipsec-tunnel`) | before FortiOS 8.0.1 (7.6 and 8.0.0): the Admin write profile; 8.0.1 and later: the same `super_admin` account as above (the clear installs no webhook, but runs only on an enrolled device, and the enrollment self-test uses the webhook); `cli-exec enable` for `dhcp-lease` | as above; `cli-exec enable` for `dhcp-lease` (`execute dhcp lease-list`) |
| FortiSwitch port configuration | Profile write account with `wifi read-write` | Independent check account |
| FortiSwitch port bounce and PoE cycle | One-shot enrollment with WiFi & Switch Controller read/write, `cli-config enable` and `cli-exec enable` for a custom profile | Independent check account with managed-switch read access |
| `admin backup` | an HTTPS login with `NETOPS_BACKUP_PASSWORD`, or an API token, allowed to export the global configuration (`scope=global`) without masked passwords | not used |

### Fortinet SSH sessions

A FortiOS or FortiADC device entry needs `host_key`, the verified OpenSSH public key (`<type> <base64>`) whose SHA-256 is `host_key_fingerprint`. Admin builds the known-hosts line from these two values and never scans the host key from the network; without `host_key` every operation stops with `host key check failed: missing Fortinet public host key; add host_key at enrollment`. During one operation (preview, apply, undo, enrollment, doctor or recover) Admin opens at most one SSH session per account, one for the write and one for the check account, and sends every command through it. A login that failed is not repeated in the same operation (`Fortinet SSH login already failed in this operation`). This was measured on the lab FortiGate-60F and on FortiADC-KVM 7.6.7 build0676: one session per operation and account, no host-key scan.

### FortiOS administrator password lockout

Under `config system global`, `admin-lockout-threshold` sets how many failed administrator password attempts trigger a lockout, and `admin-lockout-duration` sets how long it lasts in seconds. Fortinet also states that the time between the first and threshold-reaching failures must be shorter than the configured duration. The guide describes an administrator account lockout and leaves the counter's scope unspecified across usernames, source IP addresses and management protocols. [FortiOS 7.6 Administration Guide](https://docs.fortinet.com/document/fortigate/7.6.6/administration-guide/631730/setting-the-administrator-password-retries-and-lockout-time)

A FortiGate-60F running FortiOS 7.6.8 build3744 reported a threshold of `3` and a duration of `60` seconds in `get system global | grep admin-lockout`. The counter scope remains unverified on this build. Fortinet documents an SSH lockout event that identifies the source IP. [Fortinet SSH lockout event example](https://community.fortinet.com/fortigate-3/technical-tip-how-to-prevent-brute-force-attempts-to-a-fortigate-administrator-account-login-94441)

After a failed login, stop automated retries, check the device's administrator login events and correct the credentials or trusted-host settings before retrying. Allow the configured lockout interval to elapse and keep a verified out-of-band console path available before testing lockout or changing its settings.

### Private global backup

`admin backup` (operator command, not MCP) exports the global configuration of a FortiGate over HTTPS (`POST /api/v2/monitor/system/config/backup?scope=global`, `GET` after a `405` answer) and stores it encrypted (AES-256-GCM) in a private directory. Without `--confirm` it only prints the plan and its `plan_sha256`; with `--confirm PLAN_SHA256` it exports. Arguments: `--host`, `--port` (default 443), `--login` (or omit it and set `NETOPS_BACKUP_TOKEN` to an API token), `--tls-sha256` (SHA-256 of the device leaf certificate, checked before the credential is sent), `--directory` and `--keep` (1–365, default 7 per host and port). The environment of the command holds `NETOPS_BACKUP_KEY` (32 bytes in hexadecimal) and `NETOPS_BACKUP_PASSWORD` for `--login`. The directory must exist, belong to the user that runs Admin, have mode 0700 and lie outside any Git worktree. `admin backup-unseal --input FILE --output FILE` authenticates an archive with the same key and writes the native configuration file for a restore into a private directory.

The export is refused when it is masked (`FortinetPasswordMask`), incomplete, misses `system global`, `system interface`, `system admin` or `firewall address`, or misses sections that the newest archive readable with the current key holds; refusals use the `backup_*` codes and `plan_changed`. A VDOM export must end with its `vdom` block and hold `firewall address` in at least one VDOM. Admin checks the framing and the presence of sections; missing lines inside a section can escape that check. Nothing changes on the device and nothing is restored by Admin. Measured: an export with an account and `POST` (FortiGate-60F, 7.6.8 build3744); a token and the `GET` fallback are covered by automated tests only, and a restore was not run.

### FortiAP operations

Use `admin_preview` followed by `admin_apply` with its approved
`expected_plan_sha256`. Enroll the controller in the root VDOM and give the
check account the WiFi & Switch Controller and CLI permissions for the
scoped wireless-controller reads.

| Table | Request | Verification |
| --- | --- | --- |
| `wireless-controller wtp-profile` | `update`. The WTP profile is the key and the `endpoint_impact`. Set one `radio-N-vaps` field to the resulting ordered, space-separated VAP names, or use null when removing the final member. | Preview lists the affected APs and the current station MACs on the selected VAP and radio. Apply checks the configuration and polls the controller for the broadcast state on the connected APs. Undo restores the previous membership and order. |
| `wireless-controller wtp` | `update`. Use the serial of an existing AP record and supply `admin: enable`, a `name`, and the intended `wtp-profile`. For a connected AP, use its serial as `endpoint_impact`. | Read the AP record back. A profile change shows the configured VAP names and SSIDs before and after, and requires a profile for the same AP model. Undo restores the previous authorization, name and profile. Its preview names the AP as the impact target because the AP may have joined since authorization. |
| `wireless-client` | `clear`. Use one unicast MAC as both key and `endpoint_impact`, with empty changes. | Admin verifies the association before dispatch and its absence afterward. The client can reconnect. The clear has no undo. |

VAP membership changes apply to one radio in manual AP mode. An AP with its own
VAP assignment or disabled broadcasting is outside the impact of the change.
A band override requires a different verification path and Admin refuses the
change. The `wireless_impact` preview lists affected APs, including offline
ones. A change in the APs or their broadcast state requires a fresh preview.
Station MACs are informational and the journal retains the count. Protect a
profile, AP or VAP using its table name and object key in the device's
`protected` inventory. Changing an AP's profile checks both profiles for
protected VAPs. The two configuration profiles use the FortiOS webhook
safeguard on FortiOS 8.0.2 build0251. See [verified support](verified-support.md#fortios)
for the replay coverage. No live Admin measurement of these profiles is recorded.

Radio membership and client disconnect use a check account that can run
`diagnose wireless-controller wlac -c vap` and `diagnose wireless-controller wlac -c sta`.
Use a WiFi & Switch Controller access profile with diagnostic permission and
verify that the account can run both reads. Keep `cli-config` disabled on the
check account.

### FortiOS maintenance

Use `admin_fortios_maintenance` or `admin fortios-maintenance` for `status`, `ha-failover`, `ha-clear`, `ha-return`, `restart`, `restart-switch`, `restart-ap`, `firmware`, `firmware-switch-stage`, `firmware-switch`, `firmware-ap` and `verify`. Set `fortios_maintenance` on the FortiGate inventory entry with the desired `allow_failover`, `allow_restart` and `allow_firmware` flags. A pair needs reciprocal `ha_peer` entries with distinct addresses and verified host keys. Admin reads HA roles, health, synchronization and checksums from both sessions. FortiOS election settings govern the resulting roles.

Set `backup` to an absolute path owned by the account running Admin, with file mode 0600. The sibling `<backup>.json` records `device`, `backup_sha256`, `serial_sha256`, `version`, `build`, `configuration_checksum` and `captured_at` as a timezone-aware ISO 8601 timestamp. Capture the configuration checksum and identity when taking the backup. Firmware actions and a standalone FortiGate restart also need `console_evidence`, an absolute path with the same ownership and mode. It records `device`, `backup_sha256` and `verified_at` after testing the console. Both proofs are valid for 15 minutes. An HA firmware upgrade or primary restart requires verified SSH over each member's reserved interface. Managed-device restarts use controller SSH and require explicit endpoint impact approval.

With reserved management disabled on both members, `ha-failover`, `ha-clear`, `ha-return` and a restart of the secondary can use in-band SSH with `management_path_declared`. Before approval, verify that both members are reachable and in sync, that each has a working uplink for the cluster address, and that the cluster address gives you a working path to clear forced standby on the affected member. Admin still requires the two pinned member sessions and matching checksums. A secondary that can preempt the primary through its override priority requires reserved management for a restart. **Warning:** a failover can interrupt in-band management, and the cluster address can lead to a different member and host key. Verify member identity and cluster reachability after a role change before issuing another command.

With HA override disabled, Admin compares the HA age, age margin and priorities reported by both members before a secondary restart. When the returning member could become primary or the election readback is inconclusive, the preview includes the possible SSH interruption and change of host key at the cluster address. Confirming that preview's hash approves the reported impact. `verify` still needs fresh readback of both original member identities through the pinned inventory addresses.

For a preview, send `device`, `action` and a request with `request_id`, `reason`, `user_request` and `endpoint_impact`. Set `endpoint_impact` to the standalone alias, HA group name or managed-device serial. Set `serial` for FortiSwitch and FortiAP actions. A switch operation lists its ports and downstream switches. The currently powered PoE ports and observed AP attachments appear in `observed_impact` outside the approval digest. List any downstream switch serials explicitly in sorted order under `downstream`. If Admin cannot prove the path through a managed device, supply an operator declaration in `management_path_declared`. A detected path through the target remains a refusal. A standalone FortiGate action uses the declaration to record the independent management or console path during the interruption. Device-level protection blocks maintenance on the FortiGate or its HA peer. Interface protection blocks managed-device actions that affect the named interface, such as a switch restart that interrupts one of its ports or downstream switches.

Send the same request at least 20 seconds after preview, with the approved `expected_plan_sha256`. An early attempt with the matching hash retains the preview. For the CLI use `--request FILE --execute --confirm SHA256` on the action. After `restarting` or `switching`, call `verify` with the recorded `change_id` and plan hash. For the CLI use `verify --change-id ID --confirm SHA256`. The verification window is 15 minutes for restarts and HA transitions and 60 minutes for firmware upgrades. A managed restart requires a newer controller join for the same identity and build. A FortiGate restart needs a new uptime. Run `ha-clear` or `ha-return` on the forced member to remove forced standby. For `ha-return`, supply the former primary's inventory name as `return_to`. Admin confirms both flags are clear and reports that member's resulting role, including when a preceding `ha-clear` already cleared both flags. FortiOS elects the primary.

Firmware requests name the next `target_version` and integer `target_build`, `image`, `image_sha256`, `image_size_bytes`, `source` and, for TFTP or anonymous FTP, the IPv4 `server`. A FortiGate can also read a USB image. The operator verifies the SHA-256 of the file supplied to the device and approves `upgrade_path`, a list beginning with the running build followed by the target, using values such as `7.6.8-build3744`. Set `upgrade_path_verified` after checking the Upgrade Path Tool and release notes. Admin binds the operator-supplied digest in the preview, and FortiGate checks the signature of the image it receives. A simultaneous HA upgrade needs `allow_full_outage`. Managed upgrades also need `compatibility_verified`. Stage a switch image with `firmware-switch-stage` and an exact `image_id` before making a separate `firmware-switch` plan. A FortiAP upgrade temporarily enables the image download setting only for the target. Complete `verify` to restore it and read the original configuration checksum. If the operation is interrupted and cleanup is pending, check the target setting before further maintenance. When automatic image download is enabled, a FortiAP restart requires zero download progress, no staged controller image and no scheduled or active federated upgrade.

An unmeasured version or action reports `firmware_support.status: untested`. The table lists maintenance-specific reason codes.

| Reason code | Meaning |
|---|---|
| `fortios_maint_request_invalid` | Action or request fields are invalid. |
| `fortios_maint_unreadable`, `fortios_maint_read_timeout` | A scoped device read did not return usable evidence. |
| `fortios_maint_write_failed`, `fortios_maint_readback_mismatch` | The write or its effect is unverified. |
| `fortios_ha_not_ap_pair`, `fortios_ha_peer_not_enrolled` | The action needs a two-member, independently pinned A-P pair. |
| `fortios_ha_roles_disagree`, `fortios_ha_config_unsynced`, `fortios_ha_unhealthy`, `fortios_ha_version_mismatch` | Peer membership, role, synchronization, health or firmware checks failed. |
| `fortios_ha_failover_active`, `fortios_ha_interruptible_upgrade` | The current failover or upgrade mode prevents this plan. |
| `fortios_backup_unverified`, `fortios_console_unverified` | Backup or console evidence is missing, expired or out of date. |
| `fortios_cfg_save_not_automatic`, `fortios_admin_sessions`, `fortios_conserve_mode`, `fortios_boot_image_pending`, `fortios_disk_insufficient` | FortiGate save mode, administrator activity, memory or flash prevents the operation. |
| `fortios_image_no_change`, `fortios_downgrade_refused`, `fortios_upgrade_path_unverified` | The target is not an approved next firmware step. |
| `fortios_image_model_mismatch`, `fortios_image_not_staged`, `fortios_image_unsigned` | The image does not match the model and build, the controller lacks the staged image, or the image confirmation was refused. |
| `fortios_fsw_not_managed`, `fortios_fap_not_managed`, `fortios_auto_upgrade_pending`, `fortios_downstream_switch` | Managed-device connectivity, automatic upgrade or downstream impact prevents the operation. |
| `fortios_mgmt_path_lost`, `fortios_mgmt_path_through_target` | The management path could be disrupted. |

### FortiSwitch ports through FortiLink

Table `switch-controller managed-switch/ports`, `op` `update`, key `SERIAL:portN` (for example `S108ENTF00000000:port5`). Attributes: `description` (63 characters), `status` (`up` or `down`), `vlan` (native VLAN: the name of a VLAN interface on the FortiLink), `allowed-vlans` and `untagged-vlans` (lists of such names), `allowed-vlans-all` and `poe-status` (`enable` or `disable`). Apply requires `expected_plan_sha256`. The write account needs Read/Write for WiFi & Switch Controller in its access profile (`fortiswitch_write_permission_required`).

- Refused before any write (`port_protected`): a port in `protected["interface"]` (by name or key), a FortiLink, stacking, point-to-point or MCLAG ICL port, a trunk member, a port controlled by a port policy (VLAN change), and a port whose LLDP neighbor is a bridge or network device. Admin checks the link and the learned MACs, and checks power only for a `poe-status` change or a PoE cycle; an active port (link up, a learned MAC, or power delivered in those two cases) needs `endpoint_impact` (`endpoint_impact_required`). A port with link up also needs a readable LLDP answer, with or without `endpoint_impact`.
- VLAN changes: every VLAN that the change adds or removes must be an interface on the switch FortiLink with ID 1–4094, an untagged VLAN must also be allowed or native (`fortiswitch_vlan_invalid`), and a VLAN interface that is protected or carries administrative access is refused (`port_management_vlan`). A diagnostic that times out is `fortiswitch_read_timeout`.
- Undo restores the previous values. Measured: description, status, native VLAN and the allowed/untagged lists with one test VLAN (FortiGate-60F with a FortiSwitch 108E-series switch without PoE). `allowed-vlans-all` and `poe-status` are covered by automated tests only (`firmware_support` status `untested`); on the lab switch without PoE the device answered `-7622` and Admin refused with `poe_not_capable`.

**Managed-switch one-shot actions.** Use `admin_preview` and `admin_apply` with `device`, `reason`, `user_request`, `request_id`, `op: "update"`, key `SERIAL:portN`, and these table and changes pairs.

| Table | Changes | Device action |
|---|---|---|
| `port-bounce` | `{"status": "down"}` | Verifies that the current software admin and link states match the approved preview. Sets status down and waits up to 20 seconds for the check account to observe both software admin down and link down over FortiLink. Admin pauses for two seconds, sets status up, and waits up to 30 seconds for software admin up and the return of a previously up link. |
| `poe-cycle` | `{"poe-status": "disable"}` | Sends one `execute switch-controller switch-action poe reset SERIAL portN` and accepts its standard FortiOS confirmation if asked. Requires measurable power before the reset. For up to 10 seconds Admin samples power and, when a neighbor was present, LLDP. The interruption is verified by zero watts with zero current or lower current while `Searching`, or by the neighbor disappearing from the port's LLDP row. Admin then waits up to 30 seconds for measurable power to return. |

Use `admin_poe_status` with an enrolled controller as `device` and the full `SERIAL:portN` as `key`. The check account reads the live PoE state, watts and current. Admin audits the read with its target and outcome.

The operator commands `admin port-bounce` and `admin poe-cycle` take `--config`, `--device`, `--port SERIAL:portN`, `--reason`, `--user-request` and `--request-id`. Use `--preview` to inspect the firmware, target, sequence, timing and verification evidence. Apply uses `--expect-plan-sha256` (MCP `expected_plan_sha256`) from the approved preview. Supply `endpoint_impact` (CLI `--endpoint-impact`) equal to the key after accepting disruption on an active port. A PoE cycle protects management ports and trunk members. A powered FortiAP can be cycled even if it advertises router capability or MED Network. The FortiGate must identify one connected AP with reciprocal LLDP for that switch and port. Admin requests fresh AP status over encrypted CAPWAP and verifies the serial and base MAC against recent switch LLDP and one dynamic source entry for that MAC on the physical port. The approved plan binds the AP and port. A PoE preview is single-use and expires after ten minutes. Admin repeats the binding check in the write session immediately before sending the reset. Other neighbors advertising router capability or MED Network are protected, as are unverified bridges. A powered phone advertising bridge, telephone and a MED endpoint type can be cycled with impact approval.

For a bounce, Admin polls the target switch and port with `diagnose switch-controller switch-info port-stats SERIAL portN`. The `SW Admin` field reports the software admin state visible to the FortiLink controller. A shutdown observation establishes `SW Admin down` and link down. Physical hardware shutdown is outside the scope of this verification. The result and journal retain normalized samples in `samples.down` and `samples.after` within the cycle readback. Each sample has the elapsed milliseconds from the start of its phase, software admin state, link state and outcome (`accepted`, `not_matched`, `unreadable` or `late`). Unreadable values are null. After a phase timeout, `phase_failures` reports `unreadable` when every sample is unreadable and `not_observed` when the required state was never proved in the window. Generate a fresh preview after upgrading because the verification criteria are bound to its hash.

Live acceptance confirmed bounce on FortiSwitch 108E series with 7.4.9 through FortiGate-60F with FortiOS 7.6.8 build3744. It confirmed bounce and PoE cycle on FortiSwitch 224E-POE with 8.0.1 through FortiGate-80F with FortiOS 8.0.2 build0251. The 108E series verified the PoE capability refusal. The preview matches live evidence against the managed switch model and the controller build. They use no timed safeguard, REST inverse or undo (`undo_not_applicable`). Admin confirms only with both observations, unchanged configuration, independent check-account readback, the administrator account check and the audit postcheck. On `unknown`, inspect the reported port state and follow [one-shot port action recovery](#one-shot-port-action-recovery). If a bounce leaves the port down, an administrator can restore `set status up` from the device console and verify the port with the check account.

To protect selected FortiSwitch ports, set the FortiOS device entry's `audit_policy` to the absolute path of a version 1 JSON file.

```json
{
  "version": 1,
  "platform": "fortios",
  "protected_ports": ["S000000000000001:port3"]
}
```

Use the full FortiSwitch serial as shown by the controller and a port number from 1 to 999 without leading zeros. An invalid key, a bare name such as `port3` or `wan1`, or an explicitly empty list causes a configuration error. Both managed-switch one-shot actions compare the full serial and port without regard to case and reject a match with `port_protected`, even with `endpoint_impact`. Protect FortiGate interfaces in the device inventory under `protected["system interface"]`. The FortiOS management VLAN check uses inventory protections and the device configuration.

Protect a specific managed-switch port for these actions using its complete `SERIAL:portN` key in the inventory. The live evidence of these actions (FortiSwitch model and FortiOS firmware) is recorded in [verified support](verified-support.md); a preview does not report it.

### Interfaces, VLANs and static routes

Opt-in tables `system interface` (key: interface name, 15 characters) and `router static` (key: the route sequence number). `system interface` creates and deletes VLAN interfaces (`vdom` `root`, parent `interface`, `vlanid`, optional `ip`, `allowaccess` `ping`, `snmp` or `ping snmp` since 1.0.16; a new VLAN gets `role undefined`), and updates `alias`, `description`, `status` and `ip`. An update of only `alias`, `description` or `status` is also accepted on an interface with attributes outside the profile. `router static` creates, updates and deletes routes with `dst`, `device` (required), `gateway`, `distance`, `status`, `dynamic-gateway` and `comment`.

Refused before any write: an interface in `protected["system interface"]`, an interface built on it or carrying it, an interface with administrative access other than `ping` (`snmp` is accepted only on a VLAN of the profile, see [SNMP polling access of a VLAN interface](#snmp-polling-access-of-a-vlan-interface)), a VLAN on a protected parent, an address that overlaps another interface subnet, a default route (any route to 0.0.0.0/0, also one through another interface and also a route moved to it), a route through a protected interface or into the subnet of one or into the destination of a route that leaves through one (through the interface itself, an interface built on it, or an SD-WAN zone with a protected member; the destination of a route given as a firewall address with `dstaddr` is the subnet of that address, and while such a route on the management path names a destination Admin cannot resolve, for example a group, an FQDN or an Internet Service, every route change is refused; an Internet Service is any of `internet-service`, `internet-service-custom` and `internet-service-fortiguard` of FortiOS 7.6 and 8.0 and `internet-service-id` of older builds), every route change while an interface on the management path gets its IPv4 address dynamically (`mode dhcp` or `pppoe`: its subnet is not in the configuration and no read of Admin shows it, so a route into it cannot be checked), a route through an interface missing from the snapshot, and a delete of an object that is still referenced. Undo restores the previous object; the undo of a newly added `ip` or `gateway` (`unset`) is covered by automated tests only. Measured: alias, description and status with undo, create and delete of a VLAN with undo, create, disable and delete of a route with undo, and the refusals of the management path. `dynamic-gateway` was not measured through Admin.

### DHCP reservations, DNS entries and lease release

`system dhcp server/reserved-address` (create, update, delete): key `SERVER:ID` or `INTERFACE@MAC`, attributes `ip` and `mac` (required) and `description`. The DHCP server must exist, be enabled and of type regular, and the address must be usable in its subnet; a reservation of a server on a protected interface is refused. `endpoint_impact` naming the key and `expected_plan_sha256` are required. Tested builds: 7.6.8 build3744, 7.6.7 build3704 and 8.0.0 build0167.

`system dns-database/dns-entry` (create, update, delete): key `ZONE:ID` or `ZONE@HOSTNAME`, attributes `type` (`A` or `PTR`, not changed by update), `hostname` and `ip` (required), `ttl` and `status`. Only entries of an existing enabled primary zone; a PTR entry needs a host name with a domain; a duplicate of another entry is refused. `expected_plan_sha256` is required. Tested build: 7.6.8 build3744. On create, the `@` key takes the highest existing numeric ID plus one (1 in an empty table) and fills in the MAC or host name from the key; an update or delete needs exactly one match. Use the numeric key to change the MAC or host name of an existing entry.

**Lease release.** Table `dhcp-lease`, `op` `clear`, key one IPv4 address, empty `changes`, `endpoint_impact` naming the address and `expected_plan_sha256`. Admin reads `execute dhcp lease-list` with the check account, refuses an address without a lease (`clear_no_entry`), a lease on a protected interface (`clear_protected_target`), `all`, ranges and lists (`clear_invalid_target`), and sends `execute dhcp lease-clear ADDRESS`. Because the device answers with nothing either way, the result is proven only by the row leaving the list while the other leases stay; an incomplete list is `clear_readback_unreadable`. A released lease cannot be undone; the client requests a new one. The write account needs `execute`.

Measured: for a reservation and for A and PTR entries, the planned create, update and delete commands and their inverses, sent separately and read back by the check account as predicted (of these, only the A record named above ran through Admin, with apply and undo; the remaining `admin apply` scenarios and the unattended expiry of the timed safeguard of these tables are covered by automated tests only), and the release of one lease through Admin. Known limits: the device accepts `lease-clear` by address without a MAC condition, so another client can take the address between the check and the release (a window of seconds); the binding between `SERVER-ID` and the interface comes only from the section of the lease list.

### Addresses and address groups

`firewall address` (create, update, delete) accepts the types `ipmask` (`subnet`), `fqdn`, `iprange` (`start-ip`, `end-ip`), `mac` (`macaddr`), `geography` (`country`) and `interface-subnet` (`interface`; Admin derives the subnet from the static IPv4 address of the interface), each with `comment`; the type is set at create. `firewall addrgrp` creates, updates and deletes static groups with `member` and `comment`; a group must keep at least one member, must not contain itself and may name only visible objects. Changing the members of a group that an active policy uses needs `endpoint_impact` (`fortios_policy_impact_required`); a group used by a protected policy is refused. Measured: create, update, delete and undo of every address type and of groups, and the refusal to delete a referenced object. Only `ipmask` addresses are tested on 8.0.2 build0251; the other address types and the create, delete and comment changes of groups are tested on 7.6.8 build3744 only, and their webhook inverse is covered by automated tests only. Known limit: the undo of a deleted `interface-subnet` address after the interface address changed is refused.

### Firewall policy: delete, order and staged creation

These extend the opt-in table [`firewall policy`](#opt-in-table-firewall-policy). Apply of any policy change requires `expected_plan_sha256` (`fortios_policy_preview_required`), and a change of an active policy that affects traffic requires `endpoint_impact` naming the policy ID (`fortios_policy_impact_required`).

- `op` `move` with `changes` `{"before": "ID"}` or `{"after": "ID"}` moves a policy; `create` may name the same position. A create with `status enable` and a position is written disabled, moved and then enabled.
- `op` `delete` removes a policy. Undo recreates it at its original position. When the VDOM allows manual UUID assignment, the original UUID is kept; otherwise FortiOS assigns a new one and the result reports `uuid_changed`.
- The plan reads the whole policy order (`fortios_policy_order_unreadable` if incomplete) and refuses a position anchor that is missing, a new order that moves an enabled policy across a protected policy, and an undo after the original order of the policies changed (`fortios_policy_order_changed`). With the webhook safeguard an undo of a move is one REST request; a delete whose undo must recreate and reposition the policy is refused.

Measured: move and undo, delete and recreation at the original position with a new UUID, undo after more policies were appended, and staged creation before enabling. Known limit: undo identifies a policy by ID and attributes, not by UUID; a policy replaced by hand with the same ID and attributes is treated as the original.

### VIP, IP pools and policy NAT and security attributes

Opt-in tables `firewall vip` (create, update, delete; `extintf`, `extip`, `mappedip` required; `portforward` with `protocol`, `extport` and `mappedport` as single ports; `arp-reply`; `comment`) and `firewall ippool` (create, update, delete; `startip`, `endip` required; `associated-interface`, `arp-reply`, `comments`). Apply requires `expected_plan_sha256` (`fortios_nat_preview_required`); a change of an object with ARP reply enabled, other than its comment, requires `endpoint_impact` (`fortios_nat_impact_required`). Both tables refuse a protected interface binding (`fortios_nat_protected`). A VIP also refuses an external or mapped management address, including secondary addresses and addresses of interfaces with administrative access; an IP pool refuses a range that contains the primary IPv4 address of a protected interface.

`firewall policy` also accepts `inspection-mode` (`flow` or `proxy`; the undo unsets it back to `flow`), `nat`, `ippool` with `poolname`, `utm-status` with `ssl-ssh-profile`, `webfilter-profile`, `av-profile`, `ips-sensor`, `application-list` and `dnsfilter-profile`, `internet-service` with `internet-service-name`, `-group`, `-custom` and `-custom-group`, `groups`, `users`, `srcaddr6` and `dstaddr6`. The plan refuses policy NAT under central NAT, `ippool` without `nat` and `poolname`, UTM, NAT or users without `action accept`, a security profile without `utm-status enable`, an Internet Service policy with destination addresses or service, a missing referenced object, and a destination VIP that maps to a management address. These attributes are tested on 7.6.8 build3744 only. Measured: create, update and undo of a VIP, an IP pool and a policy with these attributes, the refusals, and one TCP flow through the port forward. A VIP group as destination is covered by automated tests only. The VIP and IP pool profiles are provisional.

### Related changes in one batch

Table `batch`, `op` `update`, key `batch`, `changes` a list of 2–32 steps, each with `table`, `op`, `key`, `changes` and optional `endpoint_impact`; the steps are addresses, address groups and at most one firewall policy, each object at most once. The preview plans each step against the predicted result of the previous ones and returns one `plan_sha256`; pass it to `admin_apply` as `expected_plan_sha256`. Steps are `create`, `update` or `delete` (no `move`). One cli-script safeguard holds the inverse of all steps (the escaped script at most 1023 UTF-8 bytes), and each step is checked again on the device just before it writes. When a step fails, Admin returns the steps already written. Undo: `admin undo --change-id ID --expect-plan-sha256 HASH` with the hash of `admin undo --preview`. Batches are refused on 8.0.1 and later. Measured: an address, a group and a policy in one batch with undo, and a failure in the middle that returned the earlier steps. Known limits (timing windows): the safeguard holds the inverses of all steps from the start, so when the Admin process is lost during a batch it also runs the inverses of steps that were never sent; and when the read of the safeguard is delayed past its fire time, a step can still write after the safeguard has fired, so that step is not returned by it.

### Targeted session clear

Table `sessions`, `op` `clear`, key `src:IPv4` or `dst:IPv4`, `changes` with the optional opposite address (`src` or `dst`), `sport`, `dport` and `proto` (6 or 17 when ports are named), `endpoint_impact` naming the key and `expected_plan_sha256` (`clear_preview_required`). Admin needs a single-VDOM device (`clear_scope_unverified` otherwise), an empty session filter at the start, and the same configuration checksum for both accounts. It sets `diagnose sys session filter` (VDOM 0, forwarded sessions only), lists the matching sessions with the check account, refuses an empty match (`clear_no_entry`) and a session that crosses a protected policy or interface (`clear_protected_target`), clears, resets the filter and verifies the reset (`fortios_clear_cleanup_unverified`). A read that times out is `fortios_clear_read_timeout`. Cleared sessions cannot be undone; clients open new sessions. Tested on FortiGate-60F 7.6.8 build3744. Measured: one session cleared while a control session stayed, filters reset, configuration checksum unchanged.

### IPsec Phase 2 and tunnel recovery

Opt-in table `vpn ipsec phase2-interface`, `op` `create` only (undo deletes it): key the Phase 2 name (35 characters), `phase1name`, `src-subnet`, `dst-subnet` and `proposal` required, `dhgrp`, `pfs`, `auto-negotiate` and `keylifeseconds`; `copy-from` names an existing IPv4 Phase 2 whose settings are copied. `endpoint_impact` naming the selector and `expected_plan_sha256` are required (`fortios_ipsec_impact_required`, `fortios_ipsec_preview_required`). The Phase 1 and its tunnel interface must exist; a protected selector, Phase 1 or tunnel interface, a tunnel interface with `ssh` or `https` access, a DH group without PFS and a duplicate selector pair are refused (`fortios_ipsec_protected`, `fortios_ipsec_target_invalid`).

Tunnel recovery: table `ipsec-tunnel`, `op` `clear`, key the Phase 2 name, `changes` `{"phase1name": "NAME"}` of a static Phase 1, `endpoint_impact` and `expected_plan_sha256`. Admin sends `diagnose vpn tunnel down` and `up` for a selector that is up (only `up` for one that is down) and verifies through the check account that the selector went down, or that its SAs were replaced, and that it came up again. It changes runtime state only and cannot be undone. Tested on 7.6.8 build3744. Measured: create, copy and undo of a Phase 2, recovery of a selector with a strongSwan peer that confirmed the new SA, and the refusals without hash or impact. Known limit: a management path that runs through the tunnel without local administrative access on the tunnel interface is not detected as protected; recovery still requires `endpoint_impact`.

Example of a reservation change (MCP `admin_preview` arguments; `admin_apply` takes the same and `expected_plan_sha256`):

```json
{"device": "firewall-a", "table": "system dhcp server/reserved-address", "op": "create",
 "key": "lan@00:00:5e:00:53:37", "changes": {"ip": "192.0.2.37", "description": "printer"},
 "endpoint_impact": "lan@00:00:5e:00:53:37", "reason": "fixed address for the printer",
 "user_request": "Reserve 192.0.2.37 for the printer.", "request_id": "fgt-dhcp-printer-0001"}
```

## FortiOS operations added in 1.0.16

### Custom services with ICMP, IP and several port ranges

`firewall service custom` creates services with protocol `ICMP` (`icmptype`, `icmpcode`) and `IP` (`protocol-number`) and with several port ranges per protocol, for example `{"tcp-portrange": "80 443", "udp-portrange": "53 123"}`. Admin writes each range quoted on its own (`set tcp-portrange "80" "443"`): FortiOS 7.6.8 keeps only the first range of one quoted value `"80 443"`. An ICMP service without a type or code shows `unset icmptype` and `unset icmpcode`; Admin reads these lines as the absent attributes. The protocol of an existing service is never changed (FortiOS refuses a change to `TCP/UDP/UDP-Lite/SCTP` while no range is set, return code -651); delete the service and create it again instead. The services of the earlier profile (one range, protocol `TCP/UDP/UDP-Lite/SCTP`) keep their measured builds.

Measured with the cli-script safeguard on FortiOS 7.6.8 build3744; other builds before 8.0.1 report the new forms as untested. From FortiOS 8.0.1 the webhook safeguard returns a change through the REST API, and its inverse of these forms is not verified: Admin refuses a create, update or delete of such a service before any write (`safeguard_no_rest_inverse`). This applies to FortiOS 8.0.1 and later, such as an 8.0.2 HA pair; FortiOS 8.0.0 still uses the cli-script safeguard and reports the new forms as untested.

### Subnet of an address used by policies

The `subnet` of a `firewall address` that is referenced only as a member of address groups and in `srcaddr` or `dstaddr` of firewall policies can change (the groups that hold it must be referenced the same way only). A firewall policy listed in `protected["firewall policy"]` that uses the address directly or through a group refuses the change. An enabled policy that uses it requires `endpoint_impact` naming the address, because the traffic the policy matches changes; the undo needs none. Any other reference keeps the subnet fixed, for example a VIP, a local-in policy, a static route, SD-WAN, an `exclude-member` of an address group, a proxy policy, a shaping policy or a security policy (`cannot change on a referenced object`), as do all other attributes except `comment`. A rename is a request of its own, see [Rename of a firewall address](#rename-of-a-firewall-address).

The protected policies are checked again for the undo: if a policy that uses the address was added to `protected["firewall policy"]` after the change, the undo is refused and the subnet must be returned by hand. Measured with the cli-script safeguard on FortiOS 7.6.8 build3744; other builds before 8.0.1 report the change as untested. From 8.0.1 the change is refused before any write (`safeguard_no_rest_inverse`).

### Rename of a firewall address

An `update` of `firewall address` whose only change is `name` renames the address: `{"table": "firewall address", "op": "update", "key": "srv-web", "changes": {"name": "srv-web-new"}}`. Admin writes `rename "srv-web" to "srv-web-new"` in `config firewall address`. FortiOS moves every `member` of an address group and every `srcaddr`/`dstaddr` of a firewall policy to the new name in the same step and keeps the uuid of the address; the plan predicts both. The readback of the check account finds the address under the new name with the same uuid and the old name absent, and compares the rest of the configuration with the references under the new name. The undo renames the address back (`rename "srv-web-new" to "srv-web"`) and is addressed by the change ID like every other undo.

Refused before any write:

- a name together with other changes, a name on `create` or `delete`, and a rename as a batch step;
- a new name that any object of the address name space already uses (an address, an address group, a VIP or VIP group) or that the configuration references; FortiOS answers -163 for a group name and asks to overwrite an existing address;
- a new name equal to the current one or differing from it only in letter case, a protected name and the reserved `netops-enroll-` names;
- an address that any other configuration references (a VIP, a local-in policy, a static route, SD-WAN, an `exclude-member`, a proxy, shaping or security policy), because the rename was measured only for group members and firewall policies; an address in a protected address group or used by a protected firewall policy;
- an address that holds configuration outside the profile.

A rename changes no matching of traffic: a request with `endpoint_impact` is refused. Measured with the cli-script safeguard on FortiOS 7.6.8 build3744; other builds before 8.0.1 report the rename as untested. From FortiOS 8.0.1 the rename is refused before any write (`safeguard_no_rest_inverse`), because its REST inverse is not verified.

### SNMP polling access of a VLAN interface

The `allowaccess` of a VLAN interface in the `system interface` profile accepts `ping`, `snmp` or `ping snmp`. Admin writes each access type quoted on its own. SNMP is accepted only on a VLAN the profile owns (a VLAN with role `undefined` whose parent is off the management path), and only for its create, its delete and a change of `allowaccess` alone. A `status`, `ip`, `alias` or `description` change of a VLAN with SNMP is refused, and any other interface with SNMP access, for example a physical port, stays a management interface that Admin never changes, as do interfaces with any other access type such as `https`. The role of an interface is described in [Role of a VLAN interface](#role-of-a-vlan-interface).

### Role of a VLAN interface

A VLAN is created with role `undefined`. An `update` of `role` changes the role of a VLAN (an interface with a parent `interface` and a `vlanid`) between `undefined`, `dmz` and `wan`; the role of a physical or other interface is never changed. FortiOS 7.6.8 drops `device-identification enable` when the role leaves `undefined`, so the plan predicts it, and the inverse returns the role in one edit (`set role "undefined"`) and `device-identification enable` with `unset device-user-identification` in a second edit. In the same edit as the role FortiOS drops `device-identification` again, and set alone it also shows `device-user-identification disable`; the two edits restore the show of the VLAN exactly (measured). `device-identification` is written only by such an undo; a request that changes it is refused.

Role `lan` is refused for every request, also a create: FortiOS creates the firewall address `<name> address` (type `interface-subnet`) for it, which no later role and no `unset role` removes and which blocks the delete of the VLAN (-23). An interface that already has role `lan` keeps it and accepts only changes of `alias`, `description` and `status`.

Since 1.0.16 a delete of a VLAN whose role is not `undefined` (`dmz` or `wan`, for example after a role change made by Admin or by hand, or `lan`) is refused before any write (`fortios_interface_role_delete_refused`): the inverse of a delete recreates a VLAN with role `undefined` only, so the VLAN would come back with another role and its undo would be refused. For `dmz` or `wan`, return the role to `undefined` using the undo of the role change or an `update` with `role` set to `undefined`, then preview the delete. Admin also refuses an update away from `lan`. Resolve the role and any referenced address object on the device before another Admin preview. Since the role is an attribute of the profile, a VLAN with role `dmz` or `wan` that Admin did not create also takes an `update` of `ip` or `allowaccess` within the profile, which 1.0.15 refused as outside the profile.

### SD-WAN members, rules and health-check servers

Opt-in tables below `config system sdwan`, keyed like the NTP servers below `system ntp` (`-:<id>`):

| Table | Key | Operations and attributes |
|---|---|---|
| `system sdwan/members` | `-:<seq-num>` (1–512) | `create`, `update`, `delete`; `interface` (create only), `zone` (create only, default `virtual-wan-link`), `gateway`, `priority`, `cost`, `status`, `comment` |
| `system sdwan/health-check` | `-:<name>` | `update` of `server` (one or two host names or addresses, written quoted); the other attributes of the health check are compared unchanged |
| `system sdwan/service` | `-:<id>` | `update` of `status` and `priority-members` (member seq-nums in order of preference); `name`, `dst`, `src` and the other listed attributes are compared unchanged |

Admin never changes the SD-WAN settings themselves (`status`, zones, neighbours, duplication): no profile exists for `system sdwan`. A member is created while the SD-WAN is disabled as well as enabled. Refused before any write:

- a member whose interface is on the management path: a protected interface or one built on it, an interface with administrative access other than `ping`, or a zone that holds such a member; also a rule whose `priority-members` name such a member;
- a new member on an interface that is already a member (FortiOS answers -15) or that other configuration uses (a route, a policy, a zone), or in a zone that does not exist;
- the delete of a member that a health check (`members`) or a rule (`priority-members`) names (FortiOS answers -23);
- the server of a health check that probes a member on the management path (same rule as for a member): every seq-num the health check names in `members` is checked, and `members 0` or no `members` while the SD-WAN is enabled counts as every member. A failing probe server drops the SLA, and with `update-static-route enable` (the default) FortiOS withdraws the static routes through the probed member, which on the management path would cut the access of Admin. A seq-num that names no member is refused as well;
- a health check with `system-dns enable` (it does not use its server) or an authentication `password` (twamp), and a rule or health check with nested or unlisted configuration;
- on an enabled SD-WAN: any member change, a server change of a health check that has members and a change of an enabled rule without `endpoint_impact` naming the key (the path of traffic changes); the undo needs none.

FortiOS omits the member attributes at their defaults (`zone virtual-wan-link`, `priority 1`, `cost 0`, `status enable`) and the empty members table; the inverse of a change from a default is an `unset`, which returns the show exactly (measured). The check account reads `show system sdwan`. Measured with the cli-script safeguard on FortiOS 7.6.8 build3744 on a FortiGate-60F whose SD-WAN was disabled, with a member on a test VLAN; the behaviour on an enabled SD-WAN with live traffic and the firing of the safeguard (rollback) were not measured; the refusal of a health check that probes a member on the management path is covered by automated tests only. From FortiOS 8.0.1 the tables are refused before any write (`safeguard_no_rest_inverse`).

### Status of a local user in use

An `update` of `status` of a `user local` password user is allowed also while the user is in use. Admin follows the user directly and through every `user group` that holds it (also nested groups) into `firewall policy` and `firewall proxy-policy` (`users`, `groups`), `vpn ipsec phase1-interface` (`usrgrp`) and the SSL VPN authentication rules (`vpn ssl settings`, `authentication-rule`). Refused before any write:

- a user that an administrator account uses or that a policy in `protected["firewall policy"]` uses (`fortios_admin_scope`), also with `endpoint_impact`;
- a user that any other table names in `users`, `groups`, `usrgrp`, `user-group`, `user-groups`, `auth-users` or `remote-group`, directly or through a group, or a group named by a Wi-Fi VAP's `usergroup` or a captive portal's `security-groups` (`fortios_reference_unknown`);
- a change while an enabled reference uses the user, without `endpoint_impact` naming the user (`fortios_policy_impact_required`); a disabled policy needs none, and neither does the undo.

The member change of a `user group` follows the same references. `disable` stops new logins of the user; FortiOS may keep sessions that are already authenticated. The password stays out of every update (`secret_change_unsupported`). On FortiOS 7.6.8 the encrypted password of a local user stays the same across reads and across a `set status` (measured), so the undo of its create keeps recognising the object. A local user with a password shows `passwd-time` (the time of the last password change); Admin treats it as a timestamp, not as a secret.

### SNMP agent

The opt-in singleton `system snmp sysinfo` (key `-`, list it in `opt_in` of the device) changes `status` (`enable`, `disable`; default `disable`) and the texts `description`, `contact-info` and `location` (up to 255 characters of letters, digits, space and `.,:;@()/_+#-`). FortiOS prints the texts quoted and omits them after `unset`, which is the inverse of a text set from the default (measured on FortiOS 7.6.8 build3744). The engine ID, its type and the trap thresholds are not in the profile: a request that names them is refused, because a new engine ID invalidates the localized keys of every SNMPv3 user. Turning the agent on or off while an SNMP community or SNMPv3 user is enabled needs `endpoint_impact` `"-"` (`endpoint_impact_required`): the agent then starts or stops answering every monitoring station that uses them. An `update` of `status` or `notify-hosts` of a `system snmp user` never carries a key; the readback of the keys checks only that an encrypted value is set.

### SNMPv2c communities

The opt-in `system snmp community` profile uses a numeric ID. Create requires `status: disable` and `name-ref` naming a vault token. Admin disables v1 queries and traps on create. FortiOS shows the community name in plain text to accounts that can read the SNMP configuration. Admin redacts that value and compares its HMAC against the vault value in the readback from both accounts.

Update accepts `status` and the types of existing IPv4 hosts, for example `hosts: "1=query 2=trap"`. List all existing host IDs in ascending text order. The profile keeps host addresses, masks, `ha-direct` and the query and trap v1 flags unchanged. Updating a community that is or will be enabled requires `endpoint_impact` naming its ID. Undo of a create deletes the disabled community after verifying the HMAC and the last confirmed state. Renaming or deleting an existing community would require its plaintext name in the rollback script, so Admin refuses those requests.

The audit gate blocks enabling a previously disabled community because it introduces `fortios.snmp.v1v2c-community`. Undo of a disable can restore the exact prior state and finding.

### URL filter entries

The opt-in nested table `webfilter urlfilter/entries` (list it in `opt_in` of the device; key `<table id>:<entry id>`, both numeric) creates and deletes entries of a URL filter table that a `webfilter profile` uses (`config web`, `urlfilter-table`): `url` (a host name, optionally with `*.` or `*` labels and a path; no user information and no query), `type` (`simple` or `wildcard`) and `action` (`exempt`, `allow` or `block`). FortiOS checks the entries in their order in the table and the first match decides; a new entry is appended at the end. An entry that was deleted and created again lands at the end as well, whatever its ID (measured on FortiOS 7.6.8 build3744), so Admin deletes only the last entry of a table and its undo appends it again only while the rest of the configuration is the one the delete was planned against. The check account reads the whole table (`show webfilter urlfilter <table id>`) and an entry that is not the last one is not confirmed. An `exempt` entry bypasses every check of FortiOS for the URL (the default `exempt` list: antivirus, web content, ActiveX/Java/cookie, DLP, FortiGuard category, range block and antiphishing); Admin does not write another list.

The preview reports `fortios_webfilter_shadowed` when an earlier enabled entry appears to cover the new entry. The warning leaves the new entry available for approval.

Refused before any write:

- a table that does not exist or that no web filter profile uses (`fortios_webfilter_unbound`), and the binding of a table to a profile;
- `regex` entries, the actions `monitor` and others, `status`, the `exempt` list, `move`, and an entry ID the table already holds;
- the delete of an entry that is not the last one, and the undo of a delete after the table or the rest changed (`fortios_webfilter_order`);
- an entry of a table whose profile a protected firewall policy uses, directly or through a `firewall profile-group` (`fortios_admin_scope`);
- a change while an enabled firewall or proxy policy uses the profile (`webfilter-profile` or `profile-group`), without `endpoint_impact` naming the key (`fortios_policy_impact_required`);
- a table, profile or profile group that any other place names in `urlfilter-table`, `webfilter-profile` or `profile-group` (`fortios_reference_unknown`).

### Access group of the write account

FortiOS 7.6 runs the timed `cli-script` safeguard without an access profile of its own. Admin checks that the access profile of the write account grants `sysgrp` read-write for the SNMP agent and communities, and `utmgrp` read-write for URL entries. The `super_admin` profile grants every group. A `read`, `none` or `custom` group, or a profile the snapshot does not hold, refuses the write (`fortios_write_permission_required`).

### Measurement status of the 1.0.16 additions

The URL entry order, the defaults of an entry, the text form of the SNMP agent and the stability of the encrypted local user password were measured on FortiGate-60F with FortiOS 7.6.8 build3744. Admin verified and undid the SNMP agent update, the creation and deletion of a final URL entry, and the status change of a local user in a user group. A separate live CLI test let a timed `cli-script` fire. The readback confirmed that it restored the SNMP agent description, the original type of a host in a disabled v2c community and the original ordered URL table. Automated Admin tests replay the v2c readback and cover keyed verification and undo.

An enabled `accept` policy with UTM and a web filter profile was read back from FortiOS 7.6.8. With that configuration as input, the offline planner refused the URL entry without `endpoint_impact` and produced a plan when `endpoint_impact` named the entry.

### Administrator access profiles and API accounts

Set `opt_in` to include `system accprofile` or `system api-user`, use a `super_admin` write account and a distinct `super_admin_readonly` check account, and approve the preview hash. The request must name the target in `endpoint_impact` (`endpoint_impact_required`). These profiles use the FortiOS CLI safeguard in single-VDOM mode. The access-profile operations cover the standard access groups of an unreferenced profile. If an administrator has `accprofile-override enable`, a RADIUS or TACACS server can assign a profile at login, so Admin refuses profile writes with `fortios_admin_scope`. The API account operations cover a named access profile, one IPv4 trusted host and an optional comment on an account without a key. FortiOS requires the write account's password credential for API account writes. Admin sends the password only when FortiOS asks for it.

On FortiGate-60F with FortiOS 7.6.8 build3744, `super_admin_readonly` could read the complete CLI inventories for `system admin` and `system accprofile`. The profile inventory omits the built-in profiles. Both `show system api-user` and `show full-configuration system api-user` returned zero entries for that profile while `super_admin` could see the configured API account.

Admin verifies the target from a new session of the write account and compares the administrator and access-profile inventories from the independent read-only session. The scoped ordinary `show system api-user` read distinguishes a configured key from the encrypted default field in `show full-configuration`. For an API account write Admin also requires a matching FortiOS memory event with `cfgpath="system.api-user"`, the expected operation, object and actor. The device's configuration checksum for the API account table must change. Undo requires the verified post-write checksum before sending any changes and must restore the checksum from before the original write. Undo is refused when its journal lacks that post-write checksum. The firmware tested grants the checksum command to `super_admin`. The read-only account verifies the events and has no access to the API account content or to a change outside the recorded event window. Enable memory logging of system configuration events before using the API account profile.

If an API account operation stops before the write, Admin removes its safeguard. When Admin cannot verify that removal completed before the scheduled inverse, the result is `unknown` (`fortios_api_safeguard_expiry_unverified`). Inspect the target API account and FortiOS configuration events before unblocking the device. A matching starting state can be the result of the inverse running.

For journals from the unreleased revision that did not record `api_after_checksum`, complete any needed undo before upgrading. After an upgrade, use the original approved plan and device configuration events to review the intended restoration, then approve a fresh preview for the required change. The current checksum cannot stand in for the missing historical checksum.

### FortiOS multi-VDOM profile writes

Set `"vdom": "office"` in the FortiOS device entry to enable one named VDOM for profile writes. Admin requires a single `Virtual domain configuration: multiple` record from `get system status` and the name in the live VDOM inventory. This check also works on FortiOS builds that omit `vdom-mode` from the global configuration export. To use `root` in multi-VDOM mode, set `"vdom": "root"` explicitly. The scope is bound to the preview hash, the stored plan and enrollment. Enroll the device again when changing the configured VDOM.

Supported tables are `firewall address`, `firewall addrgrp`, `firewall address6`, `firewall addrgrp6`, `firewall service custom`, `firewall service group`, `firewall schedule recurring`, `firewall schedule onetime`, `firewall policy`, `firewall vip`, `firewall ippool`, `router static`, `router static6`, `user local`, `user group`, `webfilter urlfilter` and `system dhcp server`. The existing URL entry, DHCP range and DHCP reservation profiles use the scope of their parent tables. A table's existing opt-in and protection requirements also apply.

Admin reads the selected VDOM for planning, writes the change there and verifies it in the same VDOM using the check account. It reads global administrator, profile, interface and automation tables for its checks. On firmware with the CLI-script safeguard, Admin installs the safeguard in global automation. The inverse opens the selected VDOM before restoring the configuration. The write account needs a global access profile with system read-write to install it. The check account needs to be able to enter the named VDOM through `config vdom` and read the managed tables. For offline planning with a multi-VDOM backup, pass the VDOM name to `admin plan --vdom`.

Wait for the Admin operation and its safeguard cleanup to finish before deleting its VDOM. A pending CLI-script inverse uses `config vdom` and `edit <name>`, which can recreate a VDOM deleted while the timer is armed.

`split-vdom`, `no-vdom` with a configured VDOM, an unverified VDOM or a table outside the allowlist result in `fortios_vdom_scope`. Multi-VDOM snapshots without an explicit VDOM are refused. Profile batches and schema workflow bindings use separate configuration paths. FortiOS 8.0.1 and later require a REST safeguard and report `safeguard_no_rest_inverse` for VDOM writes. Multi-VDOM profile writes are currently classified as `untested` in `firmware_support`. The CLI context and creation of a VDOM are described in the [Fortinet multi-VDOM guide](https://docs.fortinet.com/document/fortigate/7.0.7/administration-guide/575766/multi-vdom-configuration-examples).

Captured multi-VDOM inventory from FortiOS 7.6.8 build3744 provides the mode and scope evidence for automated replay. Replay covers the approved address change, independent verification, undo, scope refusal and the enrollment safeguard. A live Admin apply and undo in multi-VDOM mode has yet to be verified.

### Not available in 1.0.16

- The NTP profiles stay withheld (see [FortiOS NTP profile availability](#fortios-ntp-profile-availability)).
- Renaming a firewall address that anything but address groups (`member`) and firewall policies (`srcaddr`, `dstaddr`) references.
- An SD-WAN rule cannot be created or deleted, and the SD-WAN settings, zones and neighbours are not changed.
- Changing an administrator's assigned access profile and issuing or rotating REST API keys are outside these profiles.

## FortiOS operations added in 1.0.13

1.0.13 adds FortiOS tables without secrets through one shared table registry; each table appears in `admin doctor` when its profile is delivered with its live measurement, and a table without a live apply and undo is not shipped. The rules below hold for every table of this section, in addition to the [general rules](#fortios-operations-added-in-1012):

- Apply needs the approved preview's `plan_sha256` (`expected_plan_sha256`, operator command `admin apply --expect-plan-sha256`) for every table, including the single-section tables and `router static6`; without it the apply is refused before any write with `fortios_service_preview_required` (services) or `fortios_object_preview_required` (policy objects and IPv6). Undo keeps the stored plan as before.
- Undo checks the identity of the object before any write. For a table with UUIDs, undo of a create needs the UUID Admin read back after the create: an object of the same name with another UUID (deleted and created again outside Admin) is refused, and so is an earlier change without a recorded UUID. For a table without UUIDs, undo of a create compares the key and all stored object attributes, so a replacement created outside Admin with identical values is indistinguishable from the original. Undo of a delete creates the object again with its stored attributes (FortiOS assigns a new UUID) and is planned like any create, so it is refused when an object of that name exists again; a delete is refused when its name is also used in another table, because its undo could not be created.
- The preview of a create, update or delete also plans its undo and refuses a change whose undo could not be sent or would not restore the state before.
- `endpoint_impact`, where a table needs it, names the request key; a single-section table such as `system dns` has the key `-`. These tables are not accepted in `table=batch`.
- Attributes that can carry secrets or key material, and options outside the scope (TLS and DNS over TLS, dynamic DNS, DHCP options), are never managed: when any object or section the plan reads sets one, every change is refused with `fortios_service_scope`, which names the attributes but never their values. Since 1.0.14 the snapshot hash and the plan hash are computed over the redacted configuration (see [FortiOS redaction of configuration reads](#fortios-redaction-of-configuration-reads-1014)); the registry does not change that redaction.
- On FortiOS 8.0.1 and later ([webhook safeguard](#webhook-safeguard-on-fortios-801-and-later)) an operation of these tables is planned only when its REST inverse and the inverse of the opposite operation (create with delete, update with update) are verified and both fit the 1023-byte request body; otherwise, and always for single-section tables, the plan is refused before any write with `safeguard_no_rest_inverse`. `admin doctor` lists the remaining operations of such a table.
- Opt-in tables: `system dns` and `router static6` (`router static6` like `router static` also needs `protected["system interface"]`).

### Services: DHCP servers and ranges, DNS and syslog

`system dhcp server`, `system dhcp server/ip-range` (key `<server id>:<range id>`), `system dns` (opt-in, key `-`) and `log syslogd setting` (key `-`). The address ranges and reservations of a server are not part of its state; they stay part of the configuration Admin compares around the change.

- **DHCP server.** A new server is created with `status disable` (the request must name it, together with `interface`, `netmask` and `default-gateway`); enable it with a separate update. The interface must exist in the snapshot with a static IPv4 subnet and must not be, or be built on, a protected system interface. The gateway lies inside the served subnet. A server is deleted only when it is disabled and holds no address range and no reservation (`fortios_dhcp_server_in_use`). Enabling or disabling a server and every change of an enabled server need `endpoint_impact` naming the server ID (`fortios_service_impact_required`).
- **Address range.** A range lies inside the subnet of the interface and the netmask of its server and holds neither the network, broadcast, interface nor gateway address; it overlaps no other range on the same interface (of any server) and no VIP external address or IP pool (`fortios_dhcp_range_conflict`). A change of a range of an enabled server needs `endpoint_impact` naming the range key; the last range of an enabled server is not deleted (`fortios_dhcp_server_in_use`), except by the undo of the create of that range on a server that had no range before, which returns the server to that state. That undo runs only while the configuration outside the range, the other ranges included, equals the state before the create; a range left as the last one after another range was removed is never deleted, also not by undo. A new DHCP service on a VLAN therefore takes three steps: the server with `status disable`, its range, then `status enable` with `endpoint_impact`; undo them in the opposite order. The preview of a range change (also of its undo) reads `execute dhcp lease-list` with the check account once more and reports `dhcp_leases` with one line in `prechecks`: the current leases the server of the range gave inside the range (`in_range`), how many of them the changed range no longer holds (`outside_after`, all of them for a delete) and, for a new or moved range, the addresses of the new range the server has leased now (`already_leased_new`); the column `SERVER-ID` of the list binds a lease to its server, so an address that DHCP servers in separate VRFs both leased counts for each of them, while an address one server lists twice leaves its count unknown. Leases come and go, so the count is information for the approval only: it is not part of the plan or its `plan_sha256`, the apply does not read it, and a list the check account cannot read leaves the count unknown (`readable` false) without refusing the preview. The check account needs `cli-exec enable` for it, as for the lease release.
- **Excluded DHCP settings.** Dynamic DNS (`ddns-*`, including the TSIG key), DHCP options, VCI matching (`vci-*`), `tftp-server` and `filename` are never managed. When the target server, the parent server of a range or any other server on the same interface sets one, every change is refused with `fortios_service_scope` naming the attributes, including a change of `status` alone.
- **DNS.** `primary`, `secondary`, `ip6-primary`, `ip6-secondary`, `domain` (the search domain: one DNS name of at most 127 characters; it changes no DNS server and needs no `endpoint_impact`; the undo of a domain added where none was set unsets it, the undo of a replaced domain sets the earlier one again) and `protocol` (only `cleartext`). DNS over TLS or HTTPS is outside the scope: when the shown protocol is not `cleartext`, or `dns-over-tls`, `ssl-certificate`, `server-hostname`, `fqdn-*` or `source-ip` is set, every change is refused with `fortios_service_scope`, a change of `domain` alone too; switch DNS to cleartext outside Admin first (FortiOS then no longer shows `server-hostname`). The primary server is never emptied (`fortios_service_scope`); every change of a DNS server needs `endpoint_impact` `-`.
- **Syslog.** `status`, `server`, `facility`, `format`, `source-ip`, and since 1.0.16 `mode` (`udp` or `legacy-reliable`) together with `port`. FortiOS 7.6.8 asks to confirm a port other than the default of the mode (514 for `udp`, 601 for `legacy-reliable`) at the end of every change of the section, a facility change included, and sets the default port when the answer is not `y`; an Admin write does not answer the question, so while such a port is shown every change is refused with `fortios_service_scope`, and a change never leaves one. `mode` and `port` therefore change together to the default port of the new mode, for example `{"mode": "legacy-reliable", "port": 601}` and back `{"mode": "udp", "port": 514}`; Admin writes `set mode` before `set port`, which asks nothing in either direction, and Admin builds the undo and timed safeguard inverses in that order. The live test measured apply and undo of the mode and port pair. Any other port, such as 5514, is refused with `fortios_service_scope`. `set mode legacy-reliable` resets `format` to `default`, so a mode change is refused while `format` is not `default` before or after it; change the format in a separate request. A mode or port change of an enabled syslog moves its target and needs `endpoint_impact` `-`. Measured on FortiOS 7.6.8 build3744 (2026-12-02). Syslog over TLS (`certificate`, `enc-algorithm`, `ssl-min-proto-version`), `custom-field-name` and the interface binding (`interface`) are not managed; when any is set, every change is refused with `fortios_service_scope`. `source-ip` is an address of an unprotected interface of the snapshot. Syslog at all its defaults is missing from the whole `show`; Admin reads it as disabled and enables it from there. A disabled syslog keeps an earlier server hidden: `show`, `show full-configuration` and `get` print none of it, and the whole `show` then lists the empty section (measured on FortiOS 7.6.8, 2026-11-25). While the whole `show` lists the section of a disabled syslog, every change is refused with `fortios_service_scope`, because it would overwrite values its undo could not restore; a person removes them first (enable, `unset server`, disable). Syslog is enabled only together with a `server`. While syslog is disabled, FortiOS 7.6.8 neither shows nor accepts its other attributes and keeps their earlier values for the next enable, so disabling it must remove `server` (and any other attribute away from its default) in the same request; Admin writes the enable before and the disable after the other attributes. Disabling syslog, removing or changing the server of an enabled syslog needs `endpoint_impact` `-`. The audit gate refuses a change that leaves the device without any syslog target when it had one before (`fortios.logging.no-syslog-target`); only the undo of enabling syslog that returns exactly the approved state before it (the rest of the configuration unchanged) may leave the device without a syslog target again.
- Codes: `fortios_service_preview_required`, `fortios_service_impact_required`, `fortios_service_scope`, `fortios_service_readback_unreadable`, `fortios_dhcp_range_conflict`, `fortios_dhcp_server_in_use`.
- Verified live on FortiOS 7.6.8 build3744 on a FortiGate 60F ([verified support](verified-support.md#admin-profiles-awaiting-live-verification)). On FortiOS 8.0.1 and later every change of these tables is refused with `safeguard_no_rest_inverse` (no REST inverse is verified).

### Policy objects: service groups and schedules

`firewall service group`, `firewall schedule recurring` and `firewall schedule onetime` (create, update, delete; FortiOS 7.6.8 build3744). Keys are object names: a service group up to 79 characters, a schedule up to 31 (`^[A-Za-z0-9][A-Za-z0-9._-]*$`); the built-in schedules `always`, `none` and `default-darrp-optimize` are protected. Admin reads the whole object: an object that shows any attribute outside the profile (for example a colour or `fabric-object enable`) is refused by name. The UUID is volatile; after the undo of a delete FortiOS assigns a new one.

- **Service group**: `member` (required, list of existing custom services and service groups) and `comment`. A group never holds itself, directly or through another group. Member names with a space or a quote are not supported.
- **Recurring schedule**: `day` (required, weekday names `sunday` … `saturday`; FortiOS prints them in week order), `start` and `end` (`HH:MM`, default `00:00`).
- **One-time schedule**: `start` and `end` (required, `HH:MM YYYY/MM/DD`, end later than start; FortiOS itself accepts an end before the start, Admin refuses it before any write) and `expiration-days` (0–100, default 3).

A change that alters what an active firewall policy matches – an object the policy names, or a group or schedule group that holds it – needs `endpoint_impact` naming the object (`fortios_policy_impact_required`); a comment change does not. An object used by a protected policy is never changed; an object another object refers to is not deleted (`fortios_object_referenced`). Apply needs the approved preview's hash (`fortios_object_preview_required`).

On FortiOS 8.0.1 and later no REST inverse of these tables is verified: every operation is refused before any write with `safeguard_no_rest_inverse`.

### IPv6 addresses, address groups and static routes

`firewall address6`, `firewall addrgrp6` and the opt-in table `router static6` (create, update, delete; FortiOS 7.6.8 build3744). Keys are object names (`^[A-Za-z0-9][A-Za-z0-9._-]*$`; the built-in objects `all` and `none` are protected); a route is keyed by its sequence number.

- **IPv6 address** (`firewall address6`): an IPv6 prefix (`ip6`, the default type), an IPv6 range (`type iprange` with `start-ip` and `end-ip`) or an FQDN (`type fqdn` with `fqdn`), and `comment`. The type cannot be changed by an update. Admin refuses every create, update or delete that involves an address object at `::/0` (all IPv6 addresses), because FortiOS 7.6.8 asks for an interactive confirmation when it saves or restores such an object and an Admin write does not answer it. This includes the delete of an existing `::/0` object, since its undo could not recreate it.
- **IPv6 address group** (`firewall addrgrp6`): `member` (required, never empty; only `firewall address6` and `firewall addrgrp6` objects, never the group itself, directly or through another group) and `comment`.
- **Static route** (`router static6`): `dst`, `gateway`, `device`, `distance`, `status`, `blackhole` and `comment`. A route is refused (`fortios_route6_protected`) when it is the default route `::/0`, leaves through or leads into a protected interface (its `ip6-address` and its `ip6-extra-addr` prefixes, also through an interface built on it) or a route through one (also through an SD-WAN zone with a protected member, the same rules as for `router static`), has no device without being a blackhole route or a device or gateway as a blackhole route, or when Admin does not reach the device over IPv4 literals (`address` and `check_address`); an operation on the `::/0` default route, also an existing one, is refused. Another IPv6 route can be changed while the default route exists.

A change of an address or group membership can affect `srcaddr6` or `dstaddr6` in `firewall policy` and `srcaddr` or `dstaddr` in `firewall local-in-policy6`. Admin follows direct references and references through nested groups. An enabled rule requires `endpoint_impact` naming the changed object (`fortios_policy_impact_required`). Local-in rules default to enabled when `status` is omitted and to `any` when `intf` is omitted. A local-in rule on a protected interface, a zone or SD-WAN zone that includes the management path, or `any` blocks the change even when disabled (`fortios_local_in_protected`). Protected interfaces come from both inventory keys, `protected["system interface"]` and `protected["interface"]`. When the device has no protected interface, or names one the snapshot does not hold, the management path is unproven and every local-in rule that uses the object blocks the change with the same code. A rule that uses the object and contains an unsupported attribute, or a local-in table whose blocks cannot be read unambiguously, blocks the change with `fortios_local_in_unsupported`.

Admin validates the shape of every local-in IPv6 rule before checking its address references. The snapshot must
explicitly show the local-in IPv6 and IPv6 address group tables, even when empty. A missing or unreadable table, an
unsupported rule attribute or unreadable membership returns `fortios_local_in_unsupported`. A referenced rule whose
interface or zone membership cannot be established returns `fortios_local_in_protected`.

Undo reuses the original impact acknowledgement and does not ask for a new one, as for firewall policies: a local-in rule enabled after a change applied without `endpoint_impact` does not block its undo. Undo checks the current local-in rules again for references, unsupported attributes and the management path; a rule moved onto the management path, or changed to an unsupported form, after apply blocks undo. The way out is to return the rule to its previous interface or form and then repeat the undo. References from protected firewall policies and from other tables outside IPv6 policy matches and group membership also block address or membership changes. Comment-only edits remain available on otherwise eligible objects. Deleting a referenced object is refused (`fortios_object_referenced`). Apply requires the approved preview hash (`fortios_object_preview_required`).

On FortiOS 8.0.1 and later no REST inverse of these three tables is verified: every operation is refused before any write with `safeguard_no_rest_inverse`.

## FortiOS redaction of configuration reads (1.0.14)

Since 1.0.14 every FortiOS configuration read of Admin passes one input boundary before anything else sees it: the snapshot (`show`), every other `show` of the write or check account and its error channel (readback, `show system admin` of the account check, the privilege diagnosis), whatever separates its words (spaces, tabs) and also abbreviated (`sh`, `sho`), the live schema snapshot, every schema `show` including the VDOM inventory, and the files given to `plan`, `verify`, `schema-plan` and `schema-verify`. The boundary replaces every secret value, whatever its form on the device (plain or `ENC`), with `ENC <redacted-secret>` and a free text that names a secret with `<redacted-text>`; the form of the value (`enc` or `plain`) is kept apart from the text. Plans, hashes, previews, the journal, the audit log, CLI and MCP answers and error texts only hold this public text.

- **Secret attributes.** Admin hides every `ENC` value. Plain values are also hidden when the attribute name includes `password`, `passwd`, `secret`, `psk`, `token` or `key`, or equals `passphrase`, `auth-pwd` or `priv-pwd`. The explicit exceptions for plain values are `keepalive`, `key-id`, `key-type`, `keylife`, `keylife-type`, `keylifekbs`, `keylifeseconds`, `fortitoken-cloud-region`, `keyword`, `keyword-match`, `keyboard-layout` and `vnc-keyboard-layout`. Device attributes ending in `-ref` follow the same rules.
- **Section-specific values.** Admin hides community names in `system snmp community`, `switch-controller snmp-community`, `switch-controller managed-switch / snmp-community` and `wireless-controller snmp / community`. The last table can use either `name` or `community`. Admin hides `http-headers`, `headers`, `http-body`, `script` and every `uri` of `system automation-action`. It hides the full command text in `system auto-script / script`, `switch-controller custom-command / command` and `wireless-controller apcfg-profile / command-list / value`. It also hides `private-key`, `certificate` and `password` of `vpn certificate *` and any multiline value containing a PEM block.
- **URLs and free text.** Admin hides `uri`, `url` and `resource` values with userinfo in the authority, an `@` after the URL prefix (`scheme://` or `//`) and before the first whitespace, or a credential parameter in the query or in a semicolon-delimited path segment. Admin decodes the parameter name once and searches it case-insensitively for `token`, `key`, `secret`, `pass`, `pwd`, `auth`, `jwt` or `sig`. Admin deliberately fails closed by redacting the entire URL when a parameter name contains one of these substrings (for example, `monkey` or `keyword`) and refusing changes to it with `fortios_redacted_in_plan`. A `comment`, `comments` or `description` containing a secret word is redacted as text. The recognized comment headers are `#config-version=`, `#conf_file_ver=`, `#buildno=` and `#global_vdom=`.
- **Fail-closed.** Admin refuses malformed configuration syntax and secrets it cannot parse safely with `snapshot_secret_unredacted`. Examples include an unterminated quote, a continuation line, a non-plain attribute name, an `unset` with a value and a secret attribute without a value. An `ENC` marker must be followed by exactly one value. An `ENC` word inside a quoted opaque command is part of that command. A line outside a configuration block that contains `ENC` or a secret word also triggers the refusal. A known table followed by extra words or a `config` line containing an `ENC` marker also returns `snapshot_secret_unredacted`. A syntactically readable unknown table name returns `fortios_unknown_table`. The local `netops_admin.fortios_redact` logger can emit only the known namespace in a DEBUG message for a screened, unquoted table name of up to 64 characters. The name must be a single identifier within a known table or follow a known namespace without extra words. When DEBUG logging is enabled with a stderr handler, stderr carries the message and a service manager can capture that stream in its journal. CLI and MCP responses and audit records omit the table name and original lines.
- **Plans:** a FortiOS plan holds `snapshot_input` `redacted-v1` and `secret_digest`, the hash of keyed tags (HMAC-SHA256) of every secret of the read. `plan_sha256` binds both, also for a batch and its steps and for a schema transaction, so a secret that changes anywhere on the device between preview and apply ends with `plan_changed`, and a readback after the change compares the secrets too. The tag key is `secret-tag.key` in the Admin state directory: exactly 32 random raw bytes, a regular file of mode 0600 owned by the Admin account, never shown. The first FortiOS operation of 1.0.14 founds it under the lock `.secret-tag.lock` (published atomically, never over an existing key) and notes that in `secret-tag.founded` (a check value of the key, not the key). A missing key after that note, a key of another mode, size, type or owner, or another key than the noted one stops FortiOS operations with `state_unreadable`; the other adapters keep working. Restore the original `secret-tag.key` from the backup of the state directory (back it up with the state); a new key is never founded silently. Only the encrypted form of the values FortiOS shows differently on each `show`, and only on the model and firmware it was measured on (`sae-password` of `wireless-controller vap` on a FortiGate 60F with 7.6.8 build3744, named by the model, version and build of the `#config-version` header of the read or of the verified identity of a schema session; on any other model, also with the same build, on any other firmware, in a read of unknown identity and for a plain value it is bound, as is every encrypted value of `vpn certificate local`) and, when a plan is compared after its write, the objects of exactly its own safeguard (the five `netops-sg-<change>-a|t|s|u|p` objects of that change) stay out of `secret_digest`; an object that merely starts with `netops-sg-` is bound. A changed secret is reported as a changed rest (`rest_matches: false`).
- **Refused targets:** a plan whose target or any object nested in it holds a redacted value or a secret attribute of its section, or whose `changes` name a secret attribute (also by its section, such as the `name` of `system snmp community`), an `ENC` value or a free text with a secret word, is refused with `fortios_redacted_in_plan` before any command is built; a `*-ref` change passes only when the profile declares it as a vault reference (type `secret-ref`).
- **Internal checks:** the comparison of the own safeguard objects with the plan and the audit gate (prediction and postcheck of a profile plan, a batch, a live schema transaction and an audited clear) read the unredacted text in memory; their results are verdicts, finding identifiers and fixed texts, and their messages pass a scrub of every hidden value before the core redaction. The administrator fingerprint of the profile and of the schema path binds the tags of the administrator table.
- **Files:** `plan --snapshot` gives `secret_digest: null` (a file has no key), so its `plan_sha256` is never one a device preview issues. `verify --snapshot` and `schema-verify` compare the public text and report `"secrets": "not-compared"`. A FortiOS plan or schema plan written before 1.0.14 is refused offline with `fortios_legacy_plan_offline`.

**Upgrade from 1.0.13:**

1. Before the upgrade, finish open operations (`admin recover`). A FortiOS record of 1.0.13 stays readable: wherever Admin compares it with the device (recover, the settlement of an interrupted operation), it compares the old hashes over a raw read in the held session (`legacy_match`: the result is only match, mismatch or unreadable with the identity evidence of the object - its UUID and a changed UUID of a firewall policy - and unreadable counts as a mismatch). The undo of a single-object record of 1.0.13 starts only when `legacy_match` finds the whole state after that operation unchanged (any later change, also of a secret elsewhere, refuses it; a comparison that cannot run is refused with `fortios_legacy_plan_offline`). A live schema transaction of 1.0.13 cannot be compared after the upgrade (`fortios_legacy_plan_offline`) and must be recovered before it; its undo is refused the same way, as is the undo of a FortiOS profile batch of 1.0.13: return its objects with single profile requests. An unmarked plan of 1.0.14 or later is `state_unreadable`, never a plan of 1.0.13.
2. A preview taken with 1.0.13 is not approvable: apply with its `plan_sha256` ends with `plan_changed` (in a changeset `changeset_plan_changed`). Run a new preview and approve its hash.
3. The administrator baseline of a FortiGate (profile and schema devices) is upgraded by the first operation when the unredacted administrator table still gives the fingerprint of 1.0.13; otherwise the device is blocked as for any changed administrator table.
4. Run `admin enroll` for every FortiGate (the profiles and the account fingerprint changed), as for every upgrade that ships changed profiles.
5. Back up `secret-tag.key` and `secret-tag.founded` with the state directory; restore both together.

## FortiOS objects with a vault secret (1.0.14)

NetOps 1.0.14 registers four FortiOS tables for objects whose secret Admin writes from the vault, and the ordinary firewall `user group`: `vpn ipsec phase1-interface` (an IKEv2 PSK gateway: `interface`, `ike-version 2`, `remote-gw`, `proposal`, `dhgrp`, `peertype any`, `net-device disable`, `authmethod psk`, `comments`, secret `psksecret-ref`), `wireless-controller vap` (WPA2 and WPA3 personal; see below), `user local` (`type password`, `status`, secret `passwd-ref`), `system snmp user` (`status`, `security-level auth-priv`, `auth-proto sha256|sha512`, `priv-proto aes256`, `notify-hosts`, secrets `auth-pwd-ref` and `priv-pwd-ref`) and the firewall `user group` (`member`, `group-type firewall`, no secret). The `wireless-controller vap` profile remains `measured: false` pending live acceptance. Use the [lab measurement mode](#measure-a-fortios-profile-in-the-lab) for approved devices. SNMPv2c communities remain outside these profiles.

For `wireless-controller vap`, set `ssid`, `security`, and optionally `schedule`. Use `wpa2-only-personal` with `passphrase-ref`. `wpa3-sae` and `wpa3-sae-transition` use `sae-password-ref` (and `passphrase-ref` for the transition mode). No model and build has live verification that its SAE ciphertext is stable between reads; Admin does not refuse these modes for that. NetOps 1.0.13 had no VAP with a vault secret; development builds of 1.0.14 refused the WPA3-SAE modes with `fortios_sae_stability_unverified`, and the 1.0.14 release removed that refusal. The FortiGate 60F with 7.6.8 build3744 was observed to change SAE ciphertext between reads: on such a device the undo of the VAP compares the ciphertext with the created object and refuses a changed object, so the VAP may need a manual removal. [Fortinet WPA3 configuration for 7.6](https://docs.fortinet.com/document/fortiap/7.6.0/fortiwifi-and-fortiap-configuration-guide/233803/wpa3-security), [FortiOS 8.0 CLI reference](https://docs.fortinet.com/document/fortigate/8.0.0/cli-reference/304313044/config-wireless-controller-vap).

- **Vault reference:** a request names the vault entry (kind `api-token`, a name of `A`-`Z`, `0`-`9` and `_`), never the secret: `{"psksecret-ref": "VPN_PSK_BRANCH"}`. The preview and the apply read the entry once and bind only a keyed tag of its value (`plan_sha256`); a vault entry that changes between them ends with `plan_changed`. The value must be 0x21-0x7E without `"`, `\` and `?` within the length of the profile (a WPA2 passphrase also 64 hexadecimal digits), otherwise `secret_value_unsupported`; an entry that cannot be read is `secret_ref_unusable`. The commands of a preview show `"<vault-secret:NAME>"`; the value is put in only by the transport and only into the line `set <attribute> "<vault-secret:NAME>"` of the secret attribute that names its own entry, after every line of the write was checked: a placeholder (or a part of one, in any letter case) in any other line, a line that would still hold a placeholder or a `<redacted-...>` text after the value is put in, a value outside the profile, or a vault value in any line but the one of its own secret attribute refuses the whole write with `secret_ref_unusable` before anything is sent. A request whose non-secret attribute holds a placeholder or a part of one is refused already by the preview (`secret_ref_unusable`; a free text such as `comments` already by the redaction rule, `fortios_redacted_in_plan`). Every answer of the device is cleaned before Admin keeps it (also an echo wrapped over several lines or redrawn with CR, ANSI sequences or backspaces), and an error of the session (timeout, end of the connection while the line is echoed) names no part of the value.
- **Create (`secret-create`):** a secret is written only by the create, without a safeguard and without an inverse: the object is created inactive (a gateway without Phase 2, route or policy on its tunnel interface; a VAP that no WTP profile or WTP override names; a user outside every group; an SNMP user with `status disable`). Right before the write Admin reads the target and the interface FortiOS derives from a gateway or a VAP again (one of them present: `fortios_derived_object_conflict`, nothing written). `confirmed` means that both accounts read the managed attributes as planned and every secret stored encrypted, not that the value is the one of the vault (a live test proves it, for example an IKEv2 tunnel up). A failure after the start of the write removes nothing: `unknown`, the device is blocked; `admin recover` only reads (`rejected` `interrupted_before_mutation` when target and interface are missing and the rest is as before).
- **Update:** the other managed attributes change by the ordinary path with the safeguard and undo; their changes, inverse and expected state never hold the secret (`fortios_redacted_in_plan`). A change of the secret is `secret_change_unsupported`, a delete request `secret_object_delete_refused`. Each confirmed update and its undo record the new state as the identity of the object.
- **Undo of the create (`secret-remove`):** `admin_undo_preview` (or `admin undo --preview`) checks that the object keeps the identity of its create (the encrypted values FortiOS drew then and the last recorded state, otherwise `secret_object_changed`: the object can be removed only by hand), that it is inactive and that no attribute anywhere in the configuration names the object or its derived interface (`secret_object_active`, `fortios_derived_object_in_use`). The undo needs that `plan_sha256` also on the command line (`admin undo --expect-plan-sha256`, otherwise `secret_undo_hash_required`), checks everything again right before the delete and ends `removed` (object and interface gone, the rest as before), `not_removed` (the device refused the delete and nothing changed; the next attempt is `undo-<change_id>-2`, ...) or `unknown` (blocked). The same hash again returns the same attempt; after `removed` a new preview is `undo_already_done`.
- **Remaining window between the last read and the write (create and undo):** FortiOS has no conditional `edit` or `delete`: `edit "<name>"` is an upsert and `delete "<name>"` names the object only. Admin reads the whole configuration in the held write session after `change_start` (create) or before `removal_boundary` (undo) and, right before the write, reads the target (and its derived interface) once more in the same session with one short `show`; a target or interface that appeared then is `fortios_derived_object_conflict` (create), a target that is gone or holds other encrypted values is `secret_object_changed` (undo), nothing written. The window that stays is the time between that short read and the `edit` or `delete` line, about one exchange of lines in the held session plus the journal entry `change_start` (typically well under a second, longer on a slow or loaded device), and the reference scan is not repeated in it (it needs the whole configuration, read a few seconds before). Consequences, if another administrator acts exactly in that window: on a create, a gateway, VAP, user or SNMP user of the same name created then is overwritten by the `edit`, including its secret, without an inverse; the readback notices it only when the foreign object holds attributes outside the profile (`unknown`, blocked); when its managed attributes match, the create ends `confirmed` and Admin records that object as its own. On an undo, an object of the same name re-created then (another encrypted value) is deleted and the undo ends `removed`; a reference added then (a zone member, a Phase 2, a policy) stops the delete only when FortiOS refuses the delete of a referenced object itself (`not_removed`), otherwise the reference is left pointing to a deleted object. Do not let several administrators change these objects at the same time. Live acceptance of the remaining disabled profiles must verify the targeted reads this relies on.
- **Tag key and the identity tags:** the tags of the plan (`secret_tags`) and of the identity of a create are HMAC-SHA256 values of the secrets keyed with `secret-tag.key` of the Admin state directory, which lies next to the journal that holds the tags. Whoever can read the whole state directory has both and can test guesses of a weak secret (a short WPA2 passphrase or user password) offline against a tag. Keep the state directory readable only by the Admin account (mode 0700, as Admin creates it), keep its backups as secret as the vault, and use long random values in the vault; the tags are never shown in a preview, an answer or the audit.
- **FortiOS 8.0.1 and later:** none of these tables has a verified REST pair; every operation is refused with `safeguard_no_rest_inverse`.

### FortiOS profiles measured on 2026-11-28

On a FortiGate-60F with FortiOS 7.6.8 build3744, Admin verified hash-approved creation, independent readback and undo in lab measurement mode. The four profiles below carry evidence for this exact firmware build. Phase 1 readback accounts for the FortiOS default `transport auto`, and local-user readback accounts for the generated `passwd-time` field. The Phase 1 evidence covers the default transport.

| Profile | Live apply variant | Undo result | Operations without live evidence |
| --- | --- | --- | --- |
| `system snmp user` | Created a disabled SNMPv3 `auth-priv` user with SHA256 and AES256 | `removed` (CLI exit 4) | `update` |
| `user group` | Created an unreferenced firewall group with one existing member | `confirmed` (CLI exit 0) | `update`, standalone `delete` |
| `vpn ipsec phase1-interface` | Created a PSK IKEv2 gateway without Phase 2 using AES256-SHA256 and DH group 14 | `removed` (CLI exit 4) | `update`, other create variants |
| `user local` | Created a disabled password user outside all groups | `removed` (CLI exit 4) | `update`, other create variants |

## FortiOS NTP profile availability

Admin registers `system ntp` and `system ntp/ntpserver`. The matching JSON profiles are test fixtures under `components/netops-admin/tests/fixtures/fortios_ntp/`. A product request therefore reports `no profile for fortios table 'system ntp'` or `no profile for fortios table 'system ntp/ntpserver'`, naming the requested table. Since 1.0.16 the production reader `ntp_pending_observed` proves that the timed safeguard is still armed from the scheduler of the device (`diagnose test application autod 3`): exactly one block `stitch: <name> (scheduled)` with `local hit: 0`, its single action with `done: 0`, `next scheduled trigger` equal to the planned local fire time, and the stitch listed among the scheduled stitches. A fired one-shot shows `local hit: 1`, `done: 1` and `trigger expired`; any other answer, a missing, repeated or cut-off block included, proves nothing. Admin never changes the trigger of a safeguard, because a changed `trigger-datetime` was still listed with its old time (measured). A future trigger time, installed objects and an event log without a matching start entry alone still leave the safeguard state unknown. Measured on FortiOS 7.6.8 build3744: a clock step of 10 minutes past the fire time runs the one-shot within seconds, after which autod lists it as fired, so the reader no longer proves it armed and Admin settles the change instead of confirming it; the event log held no start entry (0100046600) for that run, and NTP stepped the clock back within about a minute. Since 1.0.16 the same scheduler answer also proves that the one-shot ran its action: `local hit: 1`, `next scheduled trigger:trigger expired`, a `last trigger` not before the planned fire time on the stitch and the same time on its single action with `done: 1`, and the stitch listed among the scheduled stitches. After such a run Admin still settles `reverted` only when both accounts read the configuration from before the change; it never writes in that path, so the spent safeguard objects stay on the device and the device stays blocked until a person removes them and runs `admin unblock`. No live Admin run of the NTP profiles is recorded. The profiles stay test fixtures in 1.0.16: Admin apply and undo, the operator cleanup after every fired safeguard and the server (`system ntp/ntpserver`) and `type` changes are not measured live. FortiOS 8.0.1 and later also need a verified REST inverse. Configuration readback verifies the configured settings. Operational synchronization with an NTP source is a separate device check.

The format of the NTP safeguard evidence (clock and event log) is verified on FortiOS 7.6.8 build3744 only. From NetOps 1.0.14 Admin does not refuse another build for that reason; a clock, time zone or event answer it does not recognize is still refused before any write.

Admin checks the FortiGate clock again after reading the safeguard, before confirmation. It applies the inverse for a clock step only while the expected configuration is verified and there is proof that the safeguard is still armed with enough time left. If the clock steps during removal, the result is `unknown` and the device is blocked. If recover proves the original configuration was restored and safeguard objects remain, inspect the device, resolve those objects, then run the operator command `admin unblock`.

## FortiOS administrator trusted hosts

The opt-in `system admin` profile was measured on FortiGate-60F with FortiOS 7.6.8 build3744 on 2026-11-28.
The trusthost slot behavior is verified live on that build only. From NetOps 1.0.14 Admin does not refuse another
build for that reason; the management-path, rescue-session and audit checks below apply on every build.
An IPv6 trusted-host update and its undo both returned `confirmed`. Independent readback from the rescue session
verified the new slot and the restored original slots. The rescue session used a separate ingress and source IP.
The recorded measurement covers apply and explicit undo.
The update names a managed administrator in `key` and accepts `trusted` for IPv4 and `ip6-trusted` for IPv6.
Each value is a list of at most ten distinct canonical CIDRs. To keep a family as it is, omit its field; changing
one family or the number of its slots is accepted while the other family stays as it was. An empty list would reset
the family to its device defaults, which leaves it unrestricted: the audit gate refuses that as a new
`fortios.mgmt.admin-no-trusthost` finding (a weakening of the access control), and the refusal says so. A family
returns to its default slots only through the undo of the trusthost update that replaced them, which restores
exactly the approved state before it. Apply requires the approved preview hash.

Admin refuses a CIDR list whose union covers an entire address family, even if each prefix is narrower.
`fortios_trusthost_unrestricted` reports a reset of a restricted family independently of the audit policy.

The device configuration enables the table with `"opt_in": ["system admin"]`. List the two NetOps administrator
logins in `accounts`. In `management_sources`, give each required management prefix under `ipv4` or `ipv6`.
The independent administrator is configured as `"rescue_admin": {"name": "<login>", "address": "<IP>", "credential":
"<vault item>"}`. The address is a separate, pinned management endpoint on the same device. The rescue credential
must log in as a separate `super_admin` outside `accounts`, with an ingress interface and source independent of both
managed sessions. Admin therefore holds the password of this `super_admin` account: it loads it from the credential
store for every trusthost preview and apply, logs in with it over SSH and runs only `get system status` in that
session, held while the write account lists the sessions; it never changes anything with it, and the account is
never in the write scope. Keep it in its own vault item, separate from the write and check credentials, and rotate it
like any other `super_admin` password.

On FortiOS 7.6.8, sign in as the proposed writer and run `show system admin | grep edit`. The
visible inventory must include both managed accounts and the configured rescue `super_admin`.
A global `super_admin` writer can see those accounts on a device with additional administrators.
With a custom writer profile, verify actual visibility and write permissions after assigning the
system administrator permission under `sysgrp-permission`. A missing required account stops the
operation. The preview lists the names of other visible administrators under `prechecks`.
Their entries, trusthost slots and mutable access profiles are included in the fingerprint checks.
The plan and its inverse edit only the managed account named by the request.
`get system admin list` independently proves the ingress and source of the active sessions.

Configure a rescue trusthost prefix that contains the source FortiOS reports for the rescue SSH
session. An unrestricted default family does not satisfy this check. Set the two managed
accounts' slots to admit their primary and backup SSH sources as well as the configured
`management_sources`. Use a rescue address on a different ingress interface and a different source
from the two normal managed sessions. An Admin host with an independent route to the rescue ingress
is recommended. Verify all three logins from the Admin host before enrolling. Two local addresses on
the same ingress interface cannot establish the independent path.

When Admin reports session proof in `reason_details` under `fortios_session_source_unknown` or a
`fortios_admin_scope` refusal about the distinct management path, the entries identify the write, check
and rescue roles. Each entry names the account and says whether the session was proved. For sessions
Admin attempted to verify, the entry explains the result. The `row_count` from `get system admin list`
is zero when no row matches and greater than one for an ambiguous match. For managed logins at the
rescue address, Admin filters by the session's local
address. `row_count` is null when the list could not be verified. Each matching row shows its ingress
and source IP without the SSH port when those fields can be read. The rescue entry compares its ingress,
source and local address with each proved primary session. A false value means the field is shared,
and null means the comparison could not be made. When a managed login at the rescue address fails,
look for that account's entry with `path: independent`.
After apply or undo verifies the fresh logins, the `trust_fresh_logins` step records the same session details
in the operation journal and audit.

Before applying, Admin checks that the effective slots of both managed accounts cover the configured prefixes and the
sources of both held SSH sessions. Both accounts must log in again and read the planned slots before Admin removes the
automatic return. Undo repeats these checks. The FortiOS 8.0.x profile remains unavailable.

Admin also opens a separate SSH connection for each managed account at the rescue address and checks the
FortiGate-reported ingress and source. Each account must cover its own source before the write and prove the
path again before confirmation. The connection proves the configured endpoint at the time of the check.

Use a verified exclusive write window through safeguard removal or recovery, including for writers outside this
Admin host. The local host-key lock serializes Admin instances on the same host. The pre-write fingerprint check
can detect changes already visible during safeguard installation.
FortiOS lacks a conditional write, so a change by another writer to the same slots between the last fingerprint check and the write can be overwritten without detection.

A trusthost operation that ends `unknown` blocks the device. MCP `admin_unblock_preview` and `admin_unblock` refuse
that block with `unblock_operator_only` before reading the device: only `admin recover` verifies the slots with the
local fingerprint key and both new administrator logins. When recover cannot prove a side, a person checks the slots
through the rescue administrator and lifts the block with the operator command `admin unblock`. That command also
removes the stored account and trusthost baseline; the next operation takes the accounts and slots it reads as the
new baseline, so verify them first.

For a finished `unknown` operation, verify the slots and both management paths through the rescue path before
running the operator unblock. Recovery only processes unfinished operations.

After upgrading FortiOS Admin from 1.0.13, the first apply migrates a matching legacy baseline and compatible
enrollment certificate automatically. The legacy certificate must bind the same device, build, accounts, profiles,
notification and export settings, and the device must have neither `management_sources` nor `rescue_admin` configured.
Without a compatible certificate, run `admin enroll` before applying changes. Enrollment binds the account fingerprint
and certifies the current configuration. Back up the shared 32-byte, mode 0600 `secret-tag.key` with the Admin state
so that account fingerprints and FortiOS redaction can use the same key after restoration.


## One-shot port protection policy

On EOS, Junos, IOS, IOS XE and NX-OS, a device's optional `audit_policy` points to an absolute path to a version 1 JSON file. Its `platform` matches the Admin device entry (`eos`, `junos`, `ios`, `iosxe` or `nxos`).

```json
{
  "version": 1,
  "platform": "nxos",
  "protected_ports": ["Ethernet1/4"],
  "management_vlans": [30, 99]
}
```

`protected_ports` accepts names and aliases recognized by the platform's port matcher. A logical unit or subinterface protects its whole port. EOS, IOS, IOS XE and NX-OS also accept a bounded range within the same module, such as `Eth1/3-5` on NX-OS. `management_vlans` accepts VLAN IDs from 1 to 4094 as numbers or numeric strings. Junos also accepts VLAN names, matched without regard to case. On EXOS, use VLAN names and numeric port keys such as `2:4`. The loader rejects invalid selectors and explicitly empty protection lists. Omit a protection field to leave it unspecified.

The prechecks reject one-shot actions on a listed port or a port carrying a management VLAN, including when `endpoint_impact` names that port. Preview and apply both enforce these checks. The Admin audit gate reports zero rules for these five platforms and `required_rules` must be empty if supplied.

## ExtremeXOS port admin state and PoE cycle

Permanent port and inline power changes were measured on X435-8P-4S and X440-G2-12p-10G4 on 33.7.1.6-patch1-11. The `ports` table also lists EXOS-VM 33.6.1.14 as tested. Live acceptance confirmed a one-shot bounce on an unused X440G2-12p-10G4 port with 33.7.1.6-patch1-11. Acceptance on ExtremeXOS VM 33.6.1.14 verified the MLAG refusal. On 2026-11-28, Admin confirmed a one-shot PoE cycle on X440G2-12p-10G4 with 33.7.1.6-patch1-11. Independent CLI readback observed 0 W and verified that power returned and the same Ruckus R610 reappeared in LLDP after 149.7 seconds.

**Port admin state.** The `ports` table has the attribute `admin-state` (`enabled` or `disabled`, default `enabled`). `admin preview`/`admin apply` (CLI and MCP `admin_preview`/`admin_apply`) with `{"table": "ports", "op": "update", "key": "8", "changes": {"admin-state": "disabled"}}` sends `disable ports 8`; `enabled` sends `enable ports 8`. The timed UPM safeguard holds the inverse after `configure cli mode persistent` (without it the switch restored the port, but `show configuration` kept `disable port 8`). The read-back is `show configuration` (a disabled port is the line `disable port 8` in module vlan) and, with the check account, `Admin state` of `show ports 8 information detail`; preview also shows the port and link state of `show ports 8 configuration no-refresh`. `admin undo` returns the previous state. A snapshot with `disable port N` was earlier a line outside the port object; it is now the `admin-state` of that port, also for display-string changes.

Before the admin state of a port is changed (disabled or enabled) Admin refuses, before any write (since 1.0.12 `port_uplink`, `port_lag_member`, `port_lldp_neighbor` and `port_learned_mac` apply only without `endpoint_impact`, and `port_uplink` also covers a port with an active link; see below):

| Code | Refused port |
|---|---|
| `port_protected` | listed in `protected["ports"]` of the device |
| `port_management_vlan` | member of a VLAN named in `management_vlans` of the device audit policy |
| `port_uplink` | carries tagged VLANs (a trunk is treated as an uplink) |
| `port_lag_member` | member of a link aggregation (`enable sharing`) |
| `port_lldp_neighbor` | has a neighbor in `show lldp neighbors` |
| `port_learned_mac` | has a learned address in `show fdb` |
| `port_usage_unreadable` | the LLDP or FDB answer is not recognised or incomplete (the FDB row count must match its `Total` line) |

Enabling a port gets the same checks and reads LLDP and FDB as disabling it does (since 1.0.10: enabling a disabled uplink or LAG member can bring back a loop); a display string change does not. The out-of-band management port is not a numbered port and cannot be named.

Since 1.0.12 a request with `endpoint_impact` naming the port accepts a trunk, a LAG member (the whole aggregation is the scope), an active link, an LLDP neighbor and learned MAC addresses. Admin then checks that the SSH session of Admin does not return through an affected port or VLAN (`port_management_interface` otherwise), and the plan reports `port_impact` with the tagged VLANs, the LAG ports, the link state, the LLDP ports and the ports with learned MAC addresses. Apply with `endpoint_impact` requires `expected_plan_sha256`. `port_protected` and `port_management_vlan` stay refusals; a protected port anywhere in the aggregation refuses the change.

**PoE cycle.** Use `admin poe-cycle --config /var/lib/netops/admin/config.json --device DEVICE --port PORT --reason REASON --user-request REQUEST --request-id ID --endpoint-impact PORT --preview`. Apply with `--expect-plan-sha256` and the approved preview hash. The MCP table is `poe-cycle` with `op` set to `update` and `changes` set to `{"admin-state": "disabled"}`. Admin verifies an attached device is drawing power, sends `disable inline-power ports PORT`, observes power off, holds for five seconds and sends `enable inline-power ports PORT`. The normal observation window for the return of power is 60 seconds. Apply uses the longer window in the [endpoint checks](#endpoint-checks-for-port-maintenance) for a downstream switch. `inline-power` continues to expose the permanent PoE setting and its undo.

**One-shot port checks.** For a PoE cycle or port bounce, Admin reads the port and link states from `show ports PORT no-refresh` (Port Summary) when `show ports PORT configuration no-refresh` omits the port row, as observed on 33.7.1.6-patch1-11. An unreadable port state or link state is refused with `port_usage_unreadable`.

Port bounce and PoE cycle on ExtremeXOS use the [endpoint checks for port maintenance](#endpoint-checks-for-port-maintenance). They can interrupt a single downstream switch with explicit consent for the port. The permanent `inline-power` setting has its own prechecks and undo.

Admin refuses protected or disabled ports, LAG members, ports that carry a management VLAN or the SSH return path, and ports that could carry MLAG traffic. See [one-shot port action recovery](#one-shot-port-action-recovery) for interrupted cycles, including journals created with the older UPM safeguard.

## Fabric Engine vIST and SMLT executor contract

Use `admin_fabric_engine_pair_preview` with `table`, `op`, `key`, an ordered
`peers` array of two objects containing `device` and `changes`, `request_id`,
`reason`, `user_request`, and `endpoint_impact` equal to `key`. Use the same
inputs and the approved `plan_sha256` as `expected_plan_sha256` in
`admin_fabric_engine_pair_apply`. Both peers need pinned enrollment,
independent out-of-band management, and trusted isolation declarations.
The version must support the paired operation. A long operation can run
through `admin_submit`, with status available by request ID.

For `virtual-ist` use `key: "global"`. Create takes `peer-ip`, `vlan`,
`peer-system-id` and `virtual-bmac` on each peer. Admin reads automatic
system IDs from `show isis` and configured IDs from running configuration.
It checks the two IDs against the opposite plans, both peer IPs against the
opposite SVIs and checks that both peers agree on the VLAN ID, I-SID and B-MAC. Update can change the peer IP
or VLAN. Delete and recreate the pair to change its system IDs or B-MAC.
Update and delete require an established vIST and no configured SMLT.
Creating, updating or deleting a vIST disables IS-IS on each peer in turn
during its write, which removes that peer's fabric adjacencies until IS-IS is
enabled again. If enabling fails or the session is lost, the peer can stay
without IS-IS until recovery or the reset safeguard runs. Keep the independent
console available. In the virtual 9.3.1.0 qualification the vIST stayed
`Down` over the direct inter-peer MLT and was established over a transit
path through a third switch.

For `smlt` use the same existing MLT ID as `key` and set `configured` to
`"yes"` or `"no"` on both peers. Keep static member ports administratively
shut down. Admin verifies that condition on both peers, checks for an
established vIST, and validates the target MLT and its VLAN bindings against
the isolation policy. The paired state reports `LOC & REM`. A memberless
pair can report `CURRENT=norm` with no programmed data path. Enabled bundles
with members require `CURRENT=smlt`.

Admin verifies both saved rollback baselines and schedules `reset -in` on
both peers before a configuration command. Each safeguard must leave at
least 120 seconds before its confirmation margin. Readback polling uses
the time remaining on both safeguards. Admin writes the first peer and
reads the second peer's original configuration before writing there.
`peer_pending` is allowed between writes while the two operational states
converge. Before sending `reset -cancel` on either peer, Admin requires
strict readback from both, including the original IS-IS adjacency set and
the predicted running configuration. On failure, Admin checks both peers,
rearms any confirmed peer, then tries the approved inverses under the owned
safeguards and verifies the original pair. The journal holds
both devices for recovery when a safeguard or readback cannot be verified.
`admin recover` from either peer can complete an interrupted cancellation
after strict readback of both peers. If the second peer rebooted and both
sessions read its baseline in running and startup with no timer, recovery
can guard and invert the first peer. Its last confirmation must still
match running configuration and it must have no timer. Recovery then
verifies both baselines before canceling the safeguard.

Use a separately approved `startup-config` save for each peer before
starting the next change or undo. Pass the original pair change ID to
`admin_undo_preview`, repeat `endpoint_impact`, and pass the new approved
hash to `admin_undo`. Undo uses the same safeguards and paired checks.
Each original pair change owns one journaled undo attempt. A reverted
attempt leaves its record available with the same change ID. Use a fresh
paired operation with a new request ID if another approved change is needed.
[Virtual lab qualification and hardware limits](verified-support.md#fabric-engine)

## ExtremeXOS operations added in 1.0.12

These tables use MCP `admin_preview`/`admin_apply` and operator `admin undo` like the port tables above. The tested firmware is EXOS-VM 33.6.1.14 (GNS3) and, where named, 33.7.1.6 (X440-G2-12p-10G4 with 33.7.1.6-patch1-11); other builds can proceed. The plan reports `firmware_support.status: untested` when the firmware is outside the profile's tested versions. A live result adds `firmware_untested` when the observed identity is outside Core's verified firmware list for the platform. "Measured" means a live run through Admin compared with an independent CLI read in November 2026; everything else is covered by automated tests only. Every change runs behind the timed UPM safeguard, and Admin saves the configuration after a confirmed change, unless stated otherwise (a [management service](#management-services) change stays in the running configuration). Apply requires `expected_plan_sha256` for the ACL, management service, link and DHCP tables, OSPF/BGP and every request with `endpoint_impact` (`plan_changed` otherwise); a standalone save without it is refused with `exos_save_preview_required`, a clear with `clear_preview_required`. Flow and undo are as for [FortiOS](#fortios-operations-added-in-1012); a save, a clear and a bounce have no undo.

| Operations | Write account | Check account |
|---|---|---|
| All tables | an account with the administrator (R/W) role | a second, user-level account (read only; it must also read `show configuration difference` for a save) |
| `acl-policy` | the same account over SFTP with the pinned host key | runs `check policy NAME access-list` |
| `admin backup-exos` | its own `--login` with SFTP read access (`--identity` or `NETOPS_BACKUP_PASSWORD`) | not used |

Example (MCP `admin_preview` arguments; `admin_apply` adds `expected_plan_sha256`):

```json
{"device": "sw-a", "table": "bootprelay", "op": "update", "key": "v20", "changes": {"server-ip": "192.0.2.10"},
 "reason": "DHCP relay for v20", "user_request": "Relay DHCP of v20 to 192.0.2.10.", "request_id": "exos-relay-v20-0001"}
```

### Ports, PoE and bounce

- `ports` also takes `description-string` (up to 255 characters of letters, digits, spaces and `._()/+-`); a key may be `slot:port` for a stack. Measured: a long description and its undo on X440 and EXOS-VM; stack keys are covered by automated tests only (no stack in the lab).
- `vlan-membership` takes `op` `update`, a port key (also `slot:port`) and the `tagged` (list of VLAN names) or `untagged` VLAN of the port. The check account reads the port membership back, and undo restores the previous membership. Stack port keys are covered by automated tests only. Since 1.0.16 `untagged` `null` makes the port a tagged-only trunk (the switch shows `Untagged None`); a port never ends without any VLAN, and a VLAN named `None` refuses such a plan. Since 1.0.16 new tagged VLANs are added before old tagged VLANs leave, so a trunk whose VLANs are all replaced keeps a VLAN at every step; only a VLAN that changes between native and tagged leaves the port before it returns in the other mode. The Auditor policy declares a tagged-only trunk with an empty `untagged` list in `port_vlans`; `port-native` then expects no native VLAN, so a return to a native VLAN needs the access form of the policy first. The VLANs of a link aggregation change through its master port (the switch refuses changes on another member: "Perform all configuration changes to load share master"); a member port is refused with the reason that names the master rule, a protected port anywhere in the group refuses the change (`port_protected`), the Auditor policy must give every member port an explicit `port_vlans` allowlist that allows the new state of the master (the allowlist of the master is no consent for a member), and the check account reads every member port, which must report the VLANs of the master. Measured on X440-G2 (33.7.1.6-patch1-11, December 2026): a tagged-only trunk on a port and on a LAG master, a tagged addition and a native change on the LAG master with undo.
- `inline-power` `update` of `admin-state` sets the PoE state of a port permanently, with undo (tested on 33.7.1.6). Measured on X440: disable, readback, undo, and the refusal `poe_not_capable` of a port without PoE.
- `port-bounce`: MCP table `port-bounce` or operator `admin port-bounce --port PORT`. Admin observes the disabled port and link, holds for five seconds, enables it and verifies that the original configuration and link state returned. An originally disconnected port only needs to return to the enabled state. The PoE cycle's topology protections apply to the bounce.

<a id="extremexos-virtual-routers"></a>For ExtremeXOS SSH management-path checks (also for a port behind a downstream switch), L3 prechecks, and services that use a VR, the check account reads `show virtual-router` and uses only the VRs it verifies:

- The VR listing: the command returns status 0 or 250 and shows the recognized table with nothing before it. After the table only the known legend lines and total lines may follow, and each total at most once. Every row needs a recognized name and type, names are unique regardless of case and VR-Default is listed. `Total VRs` must equal the number of rows. A reported `Total User VRs` must equal the user rows (type `U` or `D`). A reported `Total System VRs` must equal the system rows (type `S`), and the footer must then also report `Total User VRs`.
- The snapshot: the configuration snapshot has a complete VLAN module, and the listing includes every VR the snapshot creates with `create virtual-router`.
- An absent VR-Mgmt: Admin treats the absence as proven only when the listing above omits VR-Mgmt, the snapshot names neither `Mgmt` nor `VR-Mgmt`, and a separate `show vlan` from the same switch returns status 0 without a CLI error or paging prompt. That output must show the `Default` VLAN with tag 1 in VR-Default and must not mention VR-Mgmt. Its VLAN rows (a name, spaces or tabs, the tag and the rest of the same line; a cut row never joins the next line) must have unique names and match `Total number of VLAN(s)`, and none of them may be `Mgmt`. This permits in-band management on the X435-8P-4S.

Admin refuses the change before writing when any of these checks fails. A stopped listing or VLAN output, a missing or contradictory total, an unlisted snapshot VR and a configuration reference to `Mgmt` without VR-Mgmt are all refused. The SSH management-path and L3 checks refuse with `port_management_interface`, also for a port behind a downstream switch. Services refuse with `exos_service_readback_unreadable`, and with `exos_service_scope` when a requested VR is not listed. The route-based checks read the route tables of the verified VRs except VR-Control, including VR-Mgmt when present. Admin refuses if a required route table is unreadable or the SSH return path cannot be established.

### VLANs: ports, rename and IP interfaces

The `vlan` table (key the VLAN name; `Default` and `Mgmt` are protected) creates, updates and deletes VLANs with `tag`, `description`, `tagged-ports` and `untagged-ports` (lists of port numbers), `name` (rename: `configure vlan OLD name NEW`, undo renames back), `ipaddress`, `ipforwarding`, `ipv6-address` and `ipforwarding-ipv6`. One plan and one safeguard cover the VLAN and all its port changes; every named port must be reported by the switch. A name that ExtremeXOS reserves (for example `ipv6`) is refused (`vlan_name_reserved`), as is a name in use, an untagged port that is not in `Default`, a LAG port, a delete that does not name exactly the current ports, an IPv4 subnet that overlaps another VLAN, and a change of an IPv4 address that a static route uses as gateway or a VRRP instance needs. An IPv6 address can be set when the VLAN is created and replaced later; adding or removing one on an existing VLAN is refused, because the switch adds an automatic link-local address that the inverse cannot remove. Measured: create with ports, port changes, rename, delete and undo on X440 and EXOS-VM; IP interfaces with undo on EXOS-VM.

### Static routes and VRRP

- `iproute`: key `[vr:VR:]PREFIX/LENGTH` (VR-Default without the prefix), attribute `gateway`; create, update and delete with undo. `VR-Mgmt`, `VR-Control` and an IPv6 default route are refused. Measured on EXOS-VM 33.6.1.14: IPv4 create, gateway change, delete, IPv6 create, each with undo. An IPv4 default route and a user VR are covered by automated tests only.
- `vrrp`: key `VLAN:VRID`, `virtual-ip` (in the VLAN subnet), `priority` (default 100), `admin-state` (Admin enables the instance with `enable vrrp vlan V vrid N`, never globally). VRRP on a management VLAN of the audit policy is refused. Measured on EXOS-VM: create, update, disable, delete, each with undo.

Both tables and the IP attributes of `vlan` are tested on 33.6.1.14 only; another release is not refused (`firmware_support` status `untested`).

### Link aggregation, MLAG, STP and link parameters

| Table | Key | Attributes | Notes |
|---|---|---|---|
| `sharing` (create, update, delete) | master port | `members`, `algorithm` (`L2` or `L3_L4`) | LACP group in VLAN `Default`; Admin restores the `Default` membership that the switch does not return after a member leaves; a member of another LAG, an active port and a change that would discard a configured QoS scheduler are refused |
| `mlag-peer` (create, update, delete) | peer name | `peer-ip`, `vr` | needs one directly connected, unprotected ISC VLAN not used by another peer; refused while the peer has port bindings |
| `mlag-port` (create, update, delete) | port | `peer`, `mlag-id` | the peer must exist with an address; the ID must be unique |
| `stpd` (update) | domain | `priority` (multiple of 4096) | a domain whose VLANs include a protected or management VLAN is refused |
| `stpd-port` (update) | `DOMAIN:PORT` | `link-type`, `cost`, `edge-safeguard`, `bpdu-restrict` | edge safeguard and BPDU restrict need `link-type edge`; BPDU restrict needs edge safeguard |
| `port-link` (update) | port | `autonegotiation`, `speed`, `duplex`, `jumbo-frame` | forced mode needs both speed and duplex |
| `jumbo-frame-size` (update) | `global` | `size` (default 9216) | the preview names the impact on the whole switch; the check account reads the size in the `Jumbo Size` column of `show ports information` |
| `elrp` (create, update, delete) | VLAN | `ports`, `interval` | every port must be in the VLAN; the global ELRP client must be enabled |

An affected port must be in the port inventory and must not be protected, carry `Mgmt` or belong to an existing MLAG binding. Where the port activity checks apply, an LLDP neighbor, learned MAC addresses or a link that is not `Ready` refuse the request (`port_lldp_neighbor`, `port_learned_mac`, `port_uplink`); these tables do not accept `endpoint_impact`. The STP domain and the MLAG peer use their own scope checks; other refusals use `exos_link_scope`. Measured: LAG creation on X440 and EXOS-VM; member and algorithm changes with undo on X440; STP priority, cost, edge, edge safeguard and BPDU restrict, forced speed and duplex, jumbo on a port, and an ELRP session with undo on EXOS-VM or X440.

On ExtremeXOS VM 33.6.1.14 (2026-11-22), Admin created an MLAG binding on an unused port of an active pair. The check account confirmed the peer and ID, and undo removed the binding and restored the original running configuration SHA-256.

Apply and undo of `jumbo-frame-size` and `mlag-peer` change the running configuration. Admin takes a final snapshot and blocks the device with `unknown` if the snapshot is unreadable or differs from the approved state. Persistence requires the [separate configuration save](#save-the-configuration-explicitly).

### OSPF and BGP

All in VR-Default, tested on 33.6.1.14 (`exos_routing_scope` for requests outside the profile): `ospf` (update; key `ospf` or `ospfv3`, `admin-state`), `ospf-area` (create, delete; key `ospf:AREA` or `ospfv3:AREA`, `type normal`), `ospf-interface` (create, update, delete; key `ospf:VLAN` or `ospfv3:VLAN`, `area` required, `cost`, `passive`), `bgp` (update; key `VR-Default`, `local-as`, only while BGP is disabled and has no neighbor) and `bgp-neighbor` (create, update, delete; key the IPv4 address of a directly connected peer, `remote-as` required, `admin-state`, `import-policy` and `export-policy` naming existing policy files). A change of an existing BGP neighbor requires `endpoint_impact` naming it. A change is refused when the SSH return path of Admin is learned by the affected protocol. Measured on two EXOS-VM nodes: OSPF and OSPFv3 area, interface, cost, passive and process state, BGP neighbor, its state and policies, each with undo. Known limit: the approval and the undo bind the name of a BGP policy file, not its content.

On ExtremeXOS VM 33.6.1.14 (2026-11-22), Admin set the local AS while BGP was disabled and had no neighbors. The check account confirmed the AS and undo restored the unset value and the original running configuration SHA-256.

### Ingress ACLs

- `acl-policy` (key the policy name, create, update, delete): `policy-content` is the text of a `.pol` file made only of entries `entry NAME { if { MATCHES } then { permit|deny; [count NAME;] } }`, where the matches are `source-address` and `destination-address` (with a prefix length), `protocol` (`tcp`, `udp`, `icmp`), `source-port` and `destination-port`; anything else is refused (`exos_acl_policy_invalid`). Entry names must be unique and every statement ends with `;`; the file is printable ASCII of at most 8192 bytes. Admin transfers the file over SFTP with the pinned host key, runs `check policy NAME access-list` and refuses a change of a file that a client uses. A policy file has no on-switch timer: an unverified file change is returned by Admin in the same run (`return_mechanism` `pinned-sftp-compensation`), and after a loss of the Admin process by `admin recover`.
- `acl-attachment` (key `port:N` or `vlan:NAME`, `policy` required, create and delete): refused for `Default`, `Mgmt`, management or protected VLANs, tagged, aggregated, protected or unavailable ports, a protected policy, an overlap with another ingress ACL and a policy already attached elsewhere (`exos_acl_unsafe_scope`); an active target needs `endpoint_impact`, and the SSH management path must not use it. Unreadable answers are `exos_acl_unreadable`.

Measured: policy create, update and delete and port and VLAN attachments with undo on two EXOS-VM nodes and X440. No packet test of a client was run. Known limits: apart from the attachment to an active target, no ACL change asks for `endpoint_impact`; a refused preview without enrollment can return the text of the existing policy file; a staging file with the name that Admin derives from the operation is removed by the compensation even if someone else created it.

### DHCP relay and DHCP server

Both tables take only `op` `update`, which also adds or removes the service (`null` removes an attribute; a kept `dhcp-server` needs both range ends, and adding or removing its `lease-seconds` is refused with `exos_dhcp_inverse_unsupported`).

- `bootprelay` (key a VLAN in VR-Default, `server-ip`): one IPv4 relay target; the VLAN needs IPv4 forwarding, and a VR-wide relay target is refused.
- `dhcp-server` (key the VLAN): `range-start`, `range-end`, `default-gateway`, `primary-dns`, `secondary-dns`, `lease-seconds` and `ports`. The range must lie in the VLAN subnet without the VLAN address, the gateway in the subnet outside the range, and the ports must be standalone ports of the VLAN. A new server needs a VLAN without active ports, so that no other DHCP server can be present on it.

Both refuse a VLAN that already has the other service or a setting outside the profile (`exos_dhcp_conflict`), a protected VLAN or port, and an unreadable answer (`exos_dhcp_readback_unreadable`). A change of an existing configuration, the VLANs `Default` and `Mgmt`, a management VLAN of the audit policy and an active VLAN that may carry the SSH management path need `endpoint_impact` naming the VLAN. Tested on 33.6.1.14 and 33.7.1.6. Measured: relay and pool with undo on EXOS-VM and X440, refusals without hash and of a pool on a relay VLAN. Known limit: undo does not check whether the VLAN has meanwhile become a management VLAN.

### Management services

| Table | Key | Operations and attributes |
|---|---|---|
| `ntp-server` | `VR/ADDRESS` | create, delete |
| `ntp` | VR | update `admin-state`; enabling NTP is refused while the SNTP client is enabled (disable SNTP separately first) |
| `sntp-server` | `primary` or `secondary` | update `server` and `vr` of an existing slot |
| `syslog-target` | `VR/ADDRESS/UDP-PORT/localN` | create, update, delete; `enabled`, `severity` |
| `dns-server` | `VR/ADDRESS` | create, delete |
| `dns-suffix` | the domain | create, delete |
| `system-name` | `system-name` | update `sysname` |

`endpoint_impact` naming the key is required to remove the last NTP or DNS server of a VR, to disable or remove a syslog target, to disable NTP, and for every SNTP and system name change (`exos_service_impact_required`). Only the last DNS server or suffix can be deleted, because the switch appends restored entries. NTP cannot be enabled while the SNTP client is active. Tested on 33.6.1.14 and 33.7.1.6. Measured on EXOS-VM and X440: an NTP server in VR-Mgmt, a syslog target with a severity change and a DNS server in VR-Default, each with undo. The NTP enable preview was refused because SNTP was active. Admin does not save these changes; they stay in the running configuration until [an explicit save](#save-the-configuration-explicitly).

On ExtremeXOS VM 33.6.1.14 (2026-11-22), `dns-suffix`, `sntp-server`, and `system-name` passed hash-approved apply, readback by the check account and undo. Each undo restored the original running configuration SHA-256.

**Key-only tables.** `ntp-server`, `dns-server` and `dns-suffix` (and the IOS/IOS XE `dhcp-exclusion` and `dhcp-relay`) have no attributes: the object is its key. Their profile lists empty `attributes`, and the readback of the check account proves only that the key exists after a create and is gone after a delete (for `dns-suffix` the suffix row of `show dns-client`). The firmware a key-only profile lists is where its create and delete were measured, not a statement about other settings of the service.

### Port controls, VLAN tag, local-only VR and DHCP snooping

Added in 1.0.16. Like the [management services](#management-services) these changes stay in the running configuration until [an explicit save](#save-the-configuration-explicitly); every change runs behind the timed UPM safeguard, apply requires `expected_plan_sha256`, and undo returns the earlier state. The tested firmware is 33.7.1.6 (X440-G2-12p-10G4 with 33.7.1.6-patch1-11).

| Table | Key | Operations and attributes |
|---|---|---|
| `inline-power-port` | port | update `priority` (`low`, `high`, `critical`; default `low`) and `operator-limit` (3000-30000 mW; default 30000); `null` returns the default with `unconfigure inline-power` |
| `port-flood-limit` | port | update `broadcast`, `multicast`, `unknown-destmac` (1-262144 packets per second) and `qosprofile` (`qp1`-`qp8`); `null` writes `no-limit` or `qosprofile none` |
| `mirror` | mirror name | create, delete; `to-port` and `source-port` required, `direction` (`ingress`, `egress`, `ingress-and-egress`; default `ingress-and-egress`) |
| `vlan-tag` | VLAN name | update `tag` (2-4094) of an existing tagged VLAN in place |
| `virtual-router` | VR name | create, delete a user VR of type `local-only` |
| `vr-vlan` | VLAN name | create, delete a VLAN in a user local-only VR; `vr` required, `tag` optional |
| `dhcp-snooping` | VLAN name | create, update, delete `ports` with snooping and violation action `drop-packet` |
| `dhcp-trusted-port` | port | create, delete a port trusted for DHCP server answers |

- **PoE budget.** Every `inline-power-port` change needs `endpoint_impact` naming the port, because a lower limit or priority can switch off the powered device (`exos_port_control_impact_required`). The switch saves a value only while it differs from the default; the check account reads `show inline-power configuration ports N`. The permanent PoE on/off state stays in `inline-power`, the cycle in `poe-cycle`.
- **Mirror.** ExtremeXOS removes the monitor port from every VLAN when the mirror is created and does not put it back when the mirror is deleted. Admin therefore takes only a monitor port without VLAN membership, so create and delete are exact inverses; remove the port from its VLANs first. One mirror per switch, no LAG port, monitor and mirrored port must differ (`exos_port_control_scope`). Delete of an existing mirror is planned only when its undo could create it again under the same conditions: with a second mirror on the switch, a monitor port that is a VLAN member or a LAG port the delete is refused before any write. Delete sends `disable mirror` before `delete mirror`. The check account reads `show mirror`.
- **Flood limits and QoS profile.** A port of a VLAN that carries management (Mgmt, a protected VLAN or a VLAN with a switch address or DHCP client) needs `endpoint_impact` naming the port. The check account reads `show ports N information detail` (exit status 250 with a complete answer is accepted, as measured).
- **VLAN tag.** Only the `configure vlan NAME tag N` line changes; name, member ports, addresses and references stay, which the rest of the configuration digest verifies. Default, Mgmt, protected VLANs and VLANs with a switch address are refused; a tag in use is refused; a VLAN with member ports needs `endpoint_impact` naming the VLAN, because a tagged neighbor must carry the new tag (`exos_vlan_vr_impact_required`). The new tag changes the traffic of every member port, also where its membership line stays: a VLAN that a protected port carries, tagged or untagged, or any port of a link aggregation with such a member, is refused (`port_protected`); the `protected_ports` of the audit policy refuse it the same way.
- **Local-only VR.** The measured switch offers only `create virtual-router NAME local-only`, and a VLAN joins a user VR only when it is created there (`create vlan NAME vr VR`); ExtremeXOS has no command to move an existing VLAN. Admin does not move ports between VRs. A VR or VLAN that other lines still name (VLANs, ports, addresses) is not deleted (`exos_vlan_vr_scope`); return a VLAN before its VR.
- **DHCP snooping.** The ports must be members of the VLAN; Default, Mgmt, protected VLANs and VLANs with a switch address or DHCP client are refused, and every change of the snooping ports needs `endpoint_impact` naming the VLAN (`exos_access_impact_required`). The switch saves one line per port. A trusted port must be a VLAN member: a VLAN view of `show ip-security dhcp-snooping vlan NAME` lists only the trusted ports that belong to that VLAN, so the check account reads the port's VLAN from `show ports N information detail` first.
- Measured on X440-G2-12p-10G4 (33.7.1.6-patch1-11, December 2026): every table one by one with its undo, then all eight changes together and returned in reverse order; afterwards the running configuration was byte for byte the configuration before the test. A PoE priority and limit change kept the powered device delivering. Previews of a protected port, snooping on Default and a monitor port that is a VLAN member were refused.
- Unreadable or incomplete answers of the check account refuse with `exos_port_control_readback_unreadable`, `exos_vlan_vr_readback_unreadable` or `exos_access_readback_unreadable`; before the change nothing is written.


### Accounts, RADIUS and TACACS+ servers, SNMPv3 and MAC network login

Added in 1.0.16. The changes stay in the running configuration until [an explicit save](#save-the-configuration-explicitly); every change runs behind the timed UPM safeguard, apply requires `expected_plan_sha256`, and undo returns the earlier state. The tested firmware is 33.7.1.6 (X440-G2-12p-10G4 with 33.7.1.6-patch1-11).

| Table | Key | Operations and attributes |
|---|---|---|
| `account` | account name | create (`role` `admin` or `user`, `password-ref`), update = password rotation (`password-ref` new entry, `previous-password-ref` current entry), delete (`password-ref` current entry) |
| `radius-server` | `netlogin-primary`, `netlogin-secondary`, `mgmt-access-primary`, `mgmt-access-secondary` | create (`server`, `port`, `client-ip`, `vr` `VR-Default` or `VR-Mgmt`, `shared-secret-ref`); removed by the undo of its create |
| `tacacs-server` | `primary`, `secondary` | as `radius-server` |
| `snmpv3-user` | user name | create (`authentication` `sha`, `privacy` `aes-128`, `auth-password-ref`, `privacy-password-ref`); removed by the undo of its create, refused (`secret_object_delete_refused`) while a group or target-params of the configuration names the user (undo them first) |
| `snmpv3-group` | group name | create, delete (`user`, `sec-level` `priv` or `authnopriv`, `read-view-subtree` numeric OID): one group row, one access row and one MIB view of the same name |
| `snmpv3-target` | target name | create, delete (`address`, `port`, `vr`, `user`, `sec-level`): target-params and target-addr of the same name with tag `defaultNotify` |
| `netlogin-mac` | `mac` | create, delete (`vlan` an empty netlogin VLAN, `radius` `enabled`) |
| `netlogin-port` | port | create, delete MAC-based network login on the port; `endpoint_impact` required |
| `lldp-voice` | port | create, delete the LLDP-MED voice policy (`vlan` tagged on the port, `dscp` 0-63); `endpoint_impact` required |

- **Secrets from the vault.** A request names vault entries (kind `api-token`, `A`-`Z`, `0`-`9` and `_`), never a secret: `{"password-ref": "SVC_BACKUP_PW"}`. The plan holds the placeholder `<vault-secret:NAME>` as one word of the command line the table declares for that attribute, the references and keyed tags of the values (`exos_secret`); the preview and the apply read each entry once, so a vault entry that changes between them ends with `plan_changed`. A value must have the length of the profile and consist of `A`-`Z`, `a`-`z`, `0`-`9` and `_.,:;@%+=~^*!-` (no space, quote, backslash, `?`, `#` or `$`), otherwise `secret_value_unsupported`; two references of one change must hold different values. The transport puts the value into the line right before it is sent and removes it from every answer of the switch; plans, journals, audit records, previews and readbacks never hold it (`secret_ref_unusable` for a placeholder outside its declared word or an entry that cannot be read).
- **Encrypted values of the switch.** A rotation or delete of an account and the removal of a RADIUS or TACACS+ server replace a secret the switch already holds. Their timed safeguard writes it back as `show configuration` prints it (`encrypted "..."`): Admin reads it from the snapshot of the write account in the same operation, binds only a keyed tag of it in the plan and puts it only into the UPM profile on the switch, where `show configuration` already shows it. A different value at the write refuses the operation. A UPM profile keeps lines of at most 255 characters and the encrypted line of an SNMPv3 user is longer (measured), so the removal of an SNMPv3 user (the undo of its create) writes no secret back: like the FortiOS secret removal, a removal whose readback fails ends `unknown` and blocks the device instead of returning the user.
- **Accounts.** The device entry lists the accounts Admin may manage in `managed_accounts` (ExtremeXOS only; distinct names outside `accounts` and the default accounts `admin` and `user`; names are compared without letter case, so `NETOPS-RW` is the account `netops-rw`). They stay out of the account fingerprint of the enrollment, so their changes need no new enrollment; `accounts` keeps every other account and a change of `managed_accounts` needs a new enrollment. An account outside `managed_accounts`, an account of `accounts`, the default accounts `admin` and `user` and the logins of the write and check accounts are refused (`exos_account_protected`), in any letter case. The switch changes a password only with the current one (`configure account NAME password OLD NEW`), so a rotation names both entries and a delete names the current one; before the write a fresh SSH login of the account proves the current entry (`exos_account_login_failed`, nothing written). The check account cannot read `show accounts`, so the write account reads the account list; the confirmation needs fresh logins of the write account, the check account and of the created or rotated account with its new password. A refusal before the write (`exos_account_protected`, `exos_account_login_failed` of the precheck) writes nothing; a login that fails after the write leaves the change on the switch: Admin journals `aaa_login_failed` and begins rollback verification with the reason `new login unverified`. It leaves the safeguard to expire and reports whether the return was verified. The undo of a create deletes the account, the undo of a rotation rotates back, the undo of a delete recreates the account from the entry the delete proved.
- **RADIUS and TACACS+ servers.** Admin configures the server and its shared secret, never `enable radius mgmt-access` or `enable tacacs`. With management login over RADIUS or TACACS+ already enabled, a management server change needs `endpoint_impact` naming the key (`exos_aaa_impact_required`). A server with a secret is removed only by the undo of its create (`secret_object_delete_refused`). The check account reads `show radius` (exit status 250 with a complete answer is accepted, as measured) and `show tacacs`. The switch prints the shared secret there encrypted (`shared secret : #$<base64>`, measured on the X440-G2, never the plain value); Admin replaces that value with `<redacted-secret>` right after the read, before a parser or an error sees the answer, and keeps only the parsed server state, so neither the plain nor the encrypted secret reaches a preview, the journal, the audit or an error. New logins of the write and check accounts precede the confirmation; after a change of the management login path (a TACACS+ server or a RADIUS `mgmt-access` server) the write account reads `show accounts` before the write (precheck of the same operation, listed in the preview) and again after it: every account of `accounts` and the default accounts `admin` and `user` that was listed and enabled before the change must still be one enabled account (names compared without letter case; Admin holds no credential of most of them and does not log in as them; an account disabled already before the change, such as a disabled default account `user`, is reported as disabled before the change and does not block the confirmation; an account the switch did not list before the change is reported as not listed before the change). A failed new login, an account no longer enabled, or a missing or incomplete listing from the precheck of the same operation (never replaced by another check) refuses the confirmation after the write: Admin journals `aaa_login_failed` and begins rollback verification with the reason `new login unverified`. It leaves the safeguard to expire and reports whether the return was verified; a refusal before the write (`exos_aaa_impact_required`, `secret_object_delete_refused`, an unreadable listing) writes nothing. Admin verifies new logins for its write and check accounts and, for changes to the management login path, verifies that each protected account listed and enabled before the write is still listed once and enabled. Admin confirms automatically when all applicable checks pass. Verify operator logins separately from an independent management path.
- **SNMPv3.** A user is created with SHA authentication and AES-128 privacy; default SNMPv3 objects (`admin`, `initial`, `v1v2c_*`, `default*`) are refused. A group needs an existing user; a target needs an existing user and sends to `defaultNotify`. `show snmpv3 target-addr` prints no virtual router, so the check account compares address, port, user and level and the VR is verified in the running configuration.
- **MAC network login and voice VLAN.** `netlogin-mac` sets an empty, non-management netlogin VLAN, enables MAC-based login and RADIUS netlogin; enabling MAC login adds the default MAC list entry, which delete removes again. A netlogin port must be an untagged member of exactly one VLAN that carries no management; enabling it blocks every client of the port until RADIUS accepts its MAC (user name = MAC in upper case without separators), so it needs `endpoint_impact` naming the port. The RADIUS server is `radius-server` `netlogin-primary`. `show netlogin port N` of the check account also lists the clients and whether RADIUS accepted them. The voice VLAN is the LLDP-MED network policy of the port (`configure lldp ports N advertise vendor-specific med policy application voice vlan V dscp D`, after the MED capabilities TLV); the port must be a tagged member of V. 802.1X and dynamic VLAN assignment are not part of this table.
- Unreadable or incomplete answers refuse with `exos_aaa_readback_unreadable` or `exos_netlogin_readback_unreadable`; other refusals outside the profile with `exos_aaa_scope` or `exos_netlogin_scope`.

### Save the configuration explicitly

`op` `save`, `table` and `key` `startup-config`, empty `changes`, `expected_plan_sha256` required (`exos_save_preview_required`). The preview shows the selected configuration file and up to 100 lines of `show configuration difference` with credential lines redacted; the check account must read the same file and difference (`exos_save_check_denied`). Apply runs `save configuration` only when no other session is open (`exos_save_sessions`) and nothing changed since the preview (`plan_changed`), then verifies a clean prompt and an empty difference (`exos_save_diff_mismatch`). Saving also stores changes made by others that the preview showed. The previous saved configuration cannot be restored by Admin: a save cannot be undone. Measured on EXOS-VM and X440 with an empty difference (a nonempty difference only in the preview); saving a nonempty difference is covered by automated tests only.

### Targeted clear

`op` `clear`, `expected_plan_sha256` required (`clear_preview_required`): `port-counters` (key one port), `fdb` (one MAC address, `port:N` or `vlan:NAME`), `iparp` (one IPv4 address) and `neighbor-discovery` (one IPv6 address), with `changes` `{}` or `{"vr": "NAME"}` for an address. Admin sends one bounded command (`clear counters ports`, `clear fdb`, `clear iparp ADDRESS vr VR`, `clear neighbor-discovery cache ipv6 ADDRESS vr VR`) and refuses a scope without learned entries (`clear_no_entry`), an address with several entries (`clear_ambiguous_entry`), and a protected port, a system VR, a management or protected VLAN or a port with an LLDP neighbor (`clear_protected_target`). The readback accepts an entry that is gone or learned again; static entries stay. A clear cannot be undone (`undo_not_applicable`). Tested on 33.6.1.14. Measured on EXOS-VM under traffic: the counters of the port fell while a control port kept them, the cleared FDB and ARP entries were learned again, the ND entry was read back empty and learned again, static and protected targets were refused, and the configuration stayed unchanged.

### Private backup of a saved configuration

`admin backup-exos` (operator command) reads a saved configuration file (`--file`, for example `primary.cfg`) over SFTP after checking the host key against `--ssh-sha256`, and stores it encrypted like the [FortiOS backup](#private-global-backup) (`--host`, `--port`, `--login`, `--identity` with a private key file or `NETOPS_BACKUP_PASSWORD`, `--legacy-ssh`, `--directory`, `--keep`, `--confirm`; `NETOPS_BACKUP_KEY`). The file must be complete XML with the aaa, cfgmgr, devmgr and vlan modules (`backup_incomplete`). Without `--confirm` the command only returns the plan hash and does not contact the switch. `admin backup-exos-unseal --input FILE --output NAME.cfg` writes the native file to a local private directory for a restore. Nothing changes on the switch. The saved file names only the base release (`version="33.7.1.6"` on 33.7.1.6-patch1-11, measured on X440-G2), so `firmware_support` is `tested` only when the file names an exact tested build; `firmware_release` keeps a base release match (`base_release`, `base_release_tested`) apart from a verified build (`build`, `build_verified`). Measured on EXOS-VM and X440: the extracted bytes equal an independent SFTP copy; an upload of the restored file under an inactive name was measured separately on EXOS-VM, a boot from it was not run.

### ExtremeXOS maintenance

Two operator commands on a configured device (`--config`, `--device`) cover the restore of a saved configuration and the image maintenance. Both read with the write account and require the check account to read the same `show switch` (`exos_maintenance_check_denied`), print a preview with `plan_sha256` without a change and write only with `--confirm PLAN_SHA256` (`plan_changed` when the switch, the file or the request changed since). They have no Admin undo. The previews of `exos-restore` and `select-image` name the return (`return`: `use configuration` or `use image` with the file or partition selected before); `download` and `restart` have no direct return (`return: null` and `return_note`): a download overwrites the inactive partition, and the build it held (`plan.replaced`) comes back only by a new download of that image; a restart cannot be undone. A read that ends with an error is `exos_maintenance_unreadable`, a timeout `exos_maintenance_read_timeout`. Every write is recorded in the local audit as event `exos-maintenance` (`started`, then `confirmed`, `unknown` or `restarting`). An answer that cannot be verified is `unknown` (`exos_maintenance_write_failed`, `exos_maintenance_readback_mismatch`); `admin exos-maintenance --action status` reads the state at any time.

The state is read from the switch, never derived from a model or a lab image: `show switch` (`System Type`, `Image Selected`/`Image Booted`, `Primary ver`/`Secondary ver`, `Config Selected`/`Config Booted`, `Next Reboot`, `Boot Count`), `show version images` (version and image file of both partitions), `show version` (running build) and `ls` (saved files and the free space of the configuration file system). `pending_restart` lists `image` and/or `configuration` when the selected one differs from the booted one; after a confirmed write it is derived from the readback (`after`). When a write ends without a readback (`unknown`, `restarting`), `pending_restart` is `null` and `pending_restart_before` keeps the value read before the write.

The saved-versus-running comparison ignores exact moves of SSH public user key records when the device's SSH module comparison confirms them. Changes to key names, key data and user bindings still count. Admin masks key data in previews. The unsaved prompt marker remains a separate signal.

**Restore of a saved configuration.** `admin exos-restore --file NAME.cfg [--backup ARTIFACT] [--restart --console-verified-at TIME] [--confirm PLAN_SHA256]`:

1. Verification: the file must be listed by `ls` (`exos_restore_file_missing`). Admin reads it over pinned SFTP; it must be a complete native configuration (`exos_restore_file_invalid`) whose `platform` equals `System Type` (`exos_restore_model_mismatch`). With `--backup` (a `backup-exos` artifact, `NETOPS_BACKUP_KEY`) the file must equal the authenticated backup byte for byte (`exos_restore_backup_mismatch`). Admin does not upload configuration files: copy the file from `backup-exos-unseal` to the switch first.
2. Comparison: up to 100 lines of `show configuration difference NAME` (the running configuration against the file) with credential lines redacted, as in the save preview.
3. Boot choice: `use configuration NAME`; both accounts must read `Config Selected: NAME.cfg` with `Config Booted` unchanged. The running configuration does not change. The preview names the return (`use configuration` with the file selected before). An Admin save (`startup-config`) after this choice writes the running configuration into the newly selected file: select back first, or restart.
4. Restart (only with `--restart`): see below. The restarted switch runs the selected file. The restart preflight runs before the boot choice and again right before `reboot`. When it refuses at that second point (for example another administrator logged in meanwhile), the boot choice is already made: the result is `incomplete` with `boot_choice: confirmed`, `restart: refused` and the reason code, the audit records `restart` `refused`, and the command exits with 4 (not confirmed). Restart later with `admin exos-maintenance --action restart`, or return with the command in `return`.

**Image maintenance.** `admin exos-maintenance --action ACTION`:

- `status`: reads the state; no write.
- `download` (`--server`, `--image NAME.xos`, `--vr VR-Mgmt|VR-Default`, `--version`): `download image SERVER FILE vr VR PARTITION` into the partition that did not boot, answering `y` to the installation question. Refused when that partition already holds the version (`exos_maintenance_no_change`), the file system has less than 1 MiB free (`exos_maintenance_space`) or another session is open (`exos_maintenance_sessions`). `--version` is the exact build (`33.7.1.6-patch1-11`, or `33.7.1.6` for a release without a patch): a base release never matches a patch build, neither for `exos_maintenance_no_change` nor in the readback. The readback requires exactly that build in the target partition (`show switch` version and patch line and the branch of `show version images`), the booted partition unchanged and `Image Selected` unchanged; a download that changed the boot image choice is `unknown` (`exos_maintenance_readback_mismatch`), because that choice needs `select-image` with its own approval and console proof. The command follows the ExtremeXOS 33 command reference; a live download was not run.
- `select-image` (`--partition`): `use image PARTITION`; readback of `Image Selected`. The preview names the return (`use image` with the partition selected before).
- `restart`: Admin writes `y` after matching the reboot question and waits for the `Yes` echo. It then keeps the SSH session open for up to 240 seconds. The CLI reports elapsed time to stderr at the start of the wait and every 30 seconds. The restart session uses OpenSSH keepalives at 15-second intervals, with a limit of three unanswered probes. An EOF or a recognized disconnect in the wait window yields `restarting` (exit 4). This includes OpenSSH closing the session after unanswered keepalives or reporting `client_loop: send disconnect: Broken pipe` at EOF. A wait that expires with the session still open, another transport error, or a missing echo yields `unknown` (`exos_maintenance_write_failed`, exit 7). `reboot_answer_acknowledged` and `restart_sent` both record whether Admin saw the echo. After the switch comes back, run `admin exos-maintenance --action status` and compare `Boot Count` and `pending_restart` with the previous state to verify the reboot or before retrying. `exos-restore --restart` uses the same wait, results, and audit outcome, including when the selected configuration is already the requested file.

**Console proof.** A restart and a change of the boot image need `--console-verified-at YYYY-MM-DDTHH:MM:SSZ`, the UTC time when a separate console of this switch was last proven to answer, within the last 12 hours; otherwise the request is refused before any read (`exos_console_unverified`). The restart preflight refuses unsaved changes (`exos_maintenance_unsaved`), other sessions (`exos_maintenance_sessions`) and an already scheduled reboot (`exos_maintenance_reboot_scheduled`). Other sessions must be proven absent: only the complete `show session` table (column header, rule, exactly one own session marked `*`, nothing but session rows) counts; an empty, cut or unrecognised list is `exos_maintenance_unreadable` and stops a restart, `select-image` and a download. Profile changes never carry these commands: a plan with `reboot`, `use configuration`, `use image`, `download image`, `install image`, `rm`, `unconfigure switch` or `run failover` is refused (`exos_maintenance_command`).

Native SSH captures on X440-G2-12p-10G4 with ExtremeXOS 33.7.1.6-patch1-11 (2026-12-02) cover the boot and image state, configuration comparison and reboot confirmation dialog. Automated tests cover the Admin restore and restart workflows, including missing or stale console confirmation, unsaved changes and unexpected SSH outcomes.

#### SummitStack image and configuration consistency

Helper `ssh_read` exposes `stacking_detail` (`show stacking detail`), `stacking_ports` (`show stacking stack-ports`) and `stack_slot_detail` (`show slot detail`). Slot records can show the software version and build, the booted and selected image, and the selected configuration filename for each reporting slot. Admin `exos-maintenance --action status` reports the booted and selected image and configuration from the managed switch. Neither read compares the image or configuration across members. Matching selections alone cannot establish that members have the same image build or configuration contents.

Helper's stack reads are verified with replays of vendor examples. Live captures from standalone switches and EXOS-VM do not establish member consistency. The lab has no physical SummitStack and the fixtures contain no live multi-member output for per-slot `show version` and member configuration comparison (`show switch` or `show stacking configuration`). Physical verification is pending.

## Arista EOS interface description, admin state and access VLAN

Platform `eos`, measured only on cEOSLab 4.36.1F (GNS3 lab, 2026-11-15/16); the profiles list `4.36.1F` as the tested version. Since 1.0.12 another EOS release is not refused: preview, apply and status carry `firmware_support` with status `untested` ([MCP tools](#mcp-tools)). Tables (`update` only, CLI and MCP `admin_preview`/`admin_apply`/`admin_undo_preview`, operator `admin undo`):

| Table | Attribute | Device lines | Read-back of the check account |
|---|---|---|---|
| `interface` | `description` (at most 240 printable characters since 1.0.12, see [below](#arista-eos-vlans-ports-routing-services-and-operational-actions)) | `description TEXT` / `no description` | `show interfaces N description` |
| `interface` | `admin-state` (`enabled`/`disabled`) | `no shutdown` / `shutdown` | `show interfaces N status` (`disabled`) |
| `vlan-membership` | `access-vlan` (1–4094, default 1) | `switchport access vlan N` / `no switchport access vlan` | `show interfaces N switchport` (`Access Mode VLAN`) |

The key is the full interface name, for example `Ethernet10`. Example: `{"table": "interface", "op": "update", "key": "Ethernet10", "changes": {"description": "netops-test"}}`.

**Accounts and roles.** The write account must log in with privilege 15 (`aaa authorization exec default local` and `username <write> privilege 15 role network-admin`); Admin reads the running configuration with one SSH exec command and never sends `enable` or an enable secret. A write account that logs in with another privilege is refused (`write_account_privilege`). The check account (for example role `network-operator`, privilege 1) only reads `show interfaces N status|description|switchport`. Without command authorization any account reaches privilege 15 with `enable` when no enable secret is set, so the check account is then not really read-only; the measured lab therefore also has `aaa authorization commands all default local`, under which `network-operator` is refused `configure terminal` and `configure session` (`% Authorization denied`). The device entry needs `accounts` (the `username` lines of the running configuration); Set `audit_policy` to enable [port protection](#one-shot-port-protection-policy) for one-shot actions.

**Safeguard and return.** Before the change Admin commits an empty configuration session `netops-<12 hex>` with `commit timer` of `safeguard_seconds`; its checkpoint is the configuration before the change. The change then runs line by line through `configure terminal` in an interactive session (an SSH exec batch continues after an error, so it is never used for configuration). Confirmation is `configure session netops-<id> commit` followed by `no configure session netops-<id>`; `write memory` runs only after it, because during the pending timer it would save the unconfirmed state. When the timer expires, EOS returns the **whole** running configuration to the checkpoint of the session: a change of someone else made in the timer window is returned too. The session then disappears; while Admin waits for the timer of a running change it accepts the return only with the log lines `CONFIG_SESSION_COMMIT_TIMER_TIMEDOUT` and `CONFIG_SESSION_COMMIT_REVERTED` of that session (`show logging last 60 minutes`) and a snapshot equal to the state before. `admin recover` of an interrupted change is weaker: when the session is already gone and the running configuration equals the state before the change, it saves the configuration and records `reverted` without reading the log (for example after more than 60 minutes, when the log lines are out of the read window); such a `reverted` is proven by the configuration matching the state before, not by log events of the timer. While the timer is pending EOS refuses every other commit timer and the commit of other sessions. Behaviour of a pending timer across a reload was not measured.

Admin refuses, before any write:

| Code | Refused |
|---|---|
| `port_management_interface` | a `Management` interface |
| `port_unsupported_interface` | an interface that is not `EthernetN` (loopback, VLAN interface, port-channel) |
| `vlan_missing` | an access VLAN that is not in the running configuration or not in `show vlan id N` (EOS would create it silently) |
| `port_uplink` | for a change of the admin state (down **or** up): a trunk (`switchport mode trunk`, `switchport trunk ...`); for an access VLAN change: a port that is not `static access` (since 1.0.12 a change of the mode or of the trunk VLANs is planned and needs `endpoint_impact`, see [below](#arista-eos-vlans-ports-routing-services-and-operational-actions)) |
| `port_lag_member` | the same, a `channel-group` member |
| `port_routed` | the same, a routed port (`no switchport`) |
| `port_lldp_neighbor` | an admin state change (down or up) or an access VLAN change of a port with an LLDP neighbor, unless `endpoint_impact` names the port (since 1.0.12) |
| `port_learned_mac` | the same, a port with learned MAC addresses, unless `endpoint_impact` names the port (since 1.0.12) |
| `foreign_config_session` | an open (`pending`) configuration session or a pending commit timer of someone else |
| `config_session_unreadable` | EOS returned an unreadable configuration session list, state or timer reference |

An interface that is not in the running configuration is refused too (EOS would create it). Admin up gets the same checks as admin down, because enabling a disabled uplink or port-channel member can bring back a loop. A description change of a trunk port is allowed; the description alone gets none of these port checks. Unsaved changes of someone else (`show running-config diffs` not empty) and a leftover `netops-` session are refused. Enrollment (`admin enroll --device D --probe Ethernet10`) sets the description of the probe interface to `netops-enroll-<hex>` and lets the commit timer return it.

## Arista EOS VLANs, ports, routing, services and operational actions

Since 1.0.12 Admin changes the enabled EOS tables below through the path of the previous section: the same write account (privilege 15) and check account, the empty configuration session `netops-<12 hex>` with `commit timer` as the safeguard, the change line by line in `configure terminal` under the pending timer, the readback, the confirmation and `write memory`. OSPF, prefix lists and route maps are written inside the timer session itself. `admin undo` (MCP `admin_undo_preview`) returns a confirmed change as a new safeguarded operation. Enabled profiles list cEOSLab 4.36.1F as their tested version for the documented variants. A plan on another EOS release carries `firmware_support` with status `untested` (see [MCP tools](#mcp-tools)) and is not refused; [profiles without a live measurement](#live-verification-of-admin-profiles) run like the measured ones. Every live result below was measured on cEOSLab 4.36.1F in the GNS3 lab (one switch, and a pair of switches for MLAG, ACL and the clears). The lab has no EOS switch with PoE and no physical EOS hardware.

**`endpoint_impact`.** Several checks refuse a change of an object in use unless the request names the object again in `endpoint_impact` (MCP argument of `admin_preview` and `admin_apply`, the same value in both), after the person accepted that clients, phones or access points behind it lose traffic. The value must equal the key of the request. Without it the request is refused with `endpoint_impact_required`, or with the code of the finding (`port_lldp_neighbor`, `port_learned_mac`). On EOS it is needed for a disruptive port change (admin state, speed, MTU, PoE, VLAN membership) of a port with an LLDP neighbor or learned MAC addresses, for a mode change or a membership change of a port that is or becomes a trunk, even on an idle port, for a membership change of a port that is not in static access mode (`port_uplink` otherwise), for an ACL attachment on a connected port or on any SVI, for every DHCP pool request (the pool prefix), for a relay on an SVI that already has DHCP or relay or whose subnet overlaps a DHCP pool, and for every relay while the global `dhcp relay` block names a server, for a change of an existing BGP neighbor, NTP, syslog or DNS entry (and for a new NTP or DNS server in a VRF that already has one), and for every step of a batch on an active port or SVI.

**Approved preview.** Every apply on EOS - every table, including static routes and the other L3 tables, a save, a clear, a port bounce or PoE cycle and a batch - needs `expected_plan_sha256` (CLI `--expect-plan-sha256`) from the approved preview; without it the request is refused (`plan_changed`, for a save `eos_save_preview_required`, for a clear `clear_preview_required`) before the device is contacted.


### Tables

| Table | Key | Operations | Attributes and device lines |
|---|---|---|---|
| `interface` | `EthernetN` | update | `description` (at most 240 printable characters, diacritics included; `?`, control characters and leading or trailing spaces are refused), `admin-state`, `speed` (`auto`, `auto SPEED` or a forced speed such as `1g` or `100mfull`), `mtu` (68–65535, at most the Ethernet MTU of the port), `poe` (`enabled`/`disabled`: `no poe disabled`/`poe disabled`) |
| `vlan` | VLAN number 2–4094 | create, update, delete | `name` (1–32 ASCII letters, digits, `_`, `.`, `-`; `no name` restores `VLANnnnn`) |
| `vlan-membership` | `EthernetN` | update | `mode` (`access`, `trunk`, `trunk phone`), `access-vlan`, `allowed-vlans` (`all`, `none` or a list), `native-vlan`, `voice-vlan` (`switchport phone vlan`, only with `trunk phone`), `dot1x` (`dot1x pae authenticator` and `dot1x port-control auto`), `mab` (only with `dot1x`) |
| `port-channel` | `Port-ChannelN` | create, update, delete | `description` |
| `port-channel-member` | `EthernetN` | update | `group` and `mode` (`active`, `passive`, `on`), set together or both removed with `null` |
| `mlag-port` | `Port-ChannelN` | update | `mlag-id` |
| `mlag-peer` | `global` | update | `local-interface` (`VlanN`), `peer-address`, `peer-link` (`Port-ChannelN`); only an inactive or disabled MLAG domain. The peer address must be another usable host in the subnet of the local SVI, which must have one primary IPv4 address. Admin refuses a change if its inverse would restore an invalid peer address or a peer address without a local interface (`eos_l2_dependency`). When `Management0` and SSH use the default VRF, Admin treats every addressed default-VRF SVI as a potential management path (`port_management_vlan`). The [live verification](#measured-on-2026-11-25) used a dedicated management VRF. |
| `stp-port` | `EthernetN` or `Port-ChannelN` | update | `portfast` (`edge`, `normal`, `network`), `bpdu-guard` (`enable`, `disable`), `cost` |
| `stp-vlan` | VLAN number | update | `priority` (Rapid-PVST, `spanning-tree vlan-id N priority P`) |
| `l3-interface` | `VlanN` or `EthernetN` | create, update, delete for an SVI; update only for an existing Ethernet port | `description`, `mode` (Ethernet only: `routed` for `no switchport`), `admin-state`, `ipv4-address`, `ipv6-address` (prefix form), `vrf` (only on create) |
| `ip-routing` | VRF name | update | `ipv4`, `ipv6` (`ip routing [vrf]`, `ipv6 unicast-routing [vrf]`) |
| `static-route` | `[vrf:NAME:]PREFIX` (IPv4 or IPv6) | create, update, delete | `next-hop` (one IP next hop, required), `distance` |
| `vrrp` | `VlanN:GROUP` | create, update, delete | `virtual-ip` (IPv4, stored as `vrrp G ipv4`), `priority` (`priority-level`) |
| `varp` | `VlanN` | create, update, delete | `virtual-ip` (`ip virtual-router address`) |
| `varp-mac` | `global` | update | `mac-address` (`ip virtual-router mac-address`); refused while a virtual address uses it |
| `ospf-process` | process ID | create, delete | `router-id` (required) |
| `ospf-network` | `PROCESS:PREFIX` | create, update, delete | `area` |
| `ospf-interface` | `PROCESS:INTERFACE` | update | `passive`, `cost` |
| `ip-prefix-list` | name | create, update, delete | `rules` (`SEQ permit\|deny PREFIX`, comma-separated) |
| `route-map` | `NAME:SEQ` | create, update, delete | `action` (`permit`/`deny`, on create), `prefix-list` (one `match ip address prefix-list`) |
| `bgp-neighbor` | `LOCAL-AS:ADDRESS` | create, update, delete | `remote-as` (another AS than the local one), `route-map-in`, `route-map-out`; a directly connected IPv4 eBGP neighbor in the default VRF, with `ip routing` enabled |
| `ip-access-list` | `ipv4:NAME` or `ipv6:NAME` | create, update, delete | `rules`: numbered rules separated by commas, for example `10 deny tcp host 192.0.2.1 any eq 443, 30 permit ip any any`; an update changes only the named sequences |
| `interface-access-group` | `INTERFACE:ipv4\|ipv6:in\|out` (Ethernet or Vlan) | update | `acl` (the list name, `null` detaches it) |
| `dhcp-pool` | IPv4 prefix | create, update, delete | `range` (`FIRST LAST`), `default-gateway`, `lease-minutes`, `reservations` (`MAC=IPv4`, comma-separated); `dhcp server` subnet on one SVI of the default VRF |
| `dhcp-relay` | `VlanN:SERVER` | create, update, delete | `vrf` (`ip helper-address SERVER [vrf V]`) |
| `ntp-server` | `[VRF/]ADDRESS` | create, update, delete | `source` (`ntp server [vrf V] ADDRESS source IF`) |
| `syslog-host` | `[VRF/]ADDRESS` | create, delete | (`logging [vrf V] host ADDRESS`, UDP 514) |
| `dns-server` | `[VRF/]ADDRESS` | create, update, delete | `priority` (`ip name-server [vrf V] ADDRESS priority P`) |
| `system-services` | `system-services` | update | `domain-name` (`dns domain`), `facility` (`logging facility`), `trap` (`logging trap`) |
| `snmp-host` | `[VRF/]ADDRESS` | create, update, delete | `user` (an existing SNMPv3 user), `security` (`auth`, `priv`): `snmp-server host ADDRESS [vrf V] version 3 auth\|priv USER` |
| `snmp-traps` | `snmp-traps` | update | `traps` (`enabled`/`disabled`: `[no] snmp-server enable traps`; `null` restores the default) |
| `monitor-session` | session name | create, update, delete | `source` (`EthernetN`), `direction` (`rx`, `tx`, `both`), `destination` (`EthernetN`, an idle access port) |
| `storm-control` | `EthernetN` | update | `broadcast`, `multicast`, `unknown-unicast` (percent `0.01`–`100` or `pps N`) |
| `port-qos` | `EthernetN` | update | `trust` (`cos`, `dscp`, `disabled` for `no qos trust`), `cos` (0–7, default CoS) |
| `poe-port` | `EthernetN` | update | `priority` (`critical`, `high`, `medium`, `low`), `limit` (watts, written as `poe limit W.WW watts`) |
| `dhcp-snooping` | `dhcp-snooping` | update | `snooping` (`ip dhcp snooping`), `information-option`, `vlans` (VLAN list) |
| `vrf` | VRF name | create, update, delete | `description` (`vrf instance NAME`) |
| `uplink-port` | trunk or port-channel member `EthernetN`, or `Port-ChannelN` | update | `admin-state`, `description` |
| `startup-config` | `startup-config` | save | none, see below |

Complete `admin_preview` arguments, one example per group (`admin_apply` takes the same arguments and the `expected_plan_sha256` of the approved preview, see [MCP tools](#mcp-tools)):

~~~json
{"device": "eos-a", "table": "vlan-membership", "op": "update", "key": "Ethernet12", "changes": {"mode": "trunk", "allowed-vlans": "10,20", "native-vlan": 10}, "endpoint_impact": "Ethernet12", "reason": "uplink to the new access switch", "user_request": "Make Ethernet12 a trunk with VLANs 10 and 20.", "request_id": "eos-trunk-e12-0001"}
{"device": "eos-a", "table": "port-channel-member", "op": "update", "key": "Ethernet14", "changes": {"group": 14, "mode": "active"}, "reason": "second uplink", "user_request": "Add Ethernet14 to Port-Channel14 with LACP.", "request_id": "eos-lag-e14-0001"}
{"device": "eos-a", "table": "static-route", "op": "create", "key": "198.51.100.0/24", "changes": {"next-hop": "192.0.2.1"}, "reason": "lab network", "user_request": "Route 198.51.100.0/24 via 192.0.2.1.", "request_id": "eos-route-0001"}
{"device": "eos-a", "table": "ospf-network", "op": "create", "key": "1:192.0.2.0/24", "changes": {"area": "0.0.0.0"}, "reason": "lab network", "user_request": "Announce 192.0.2.0/24 in OSPF area 0.", "request_id": "eos-ospf-0001"}
{"device": "eos-a", "table": "ip-access-list", "op": "create", "key": "ipv4:NETOPS-IN", "changes": {"rules": "10 permit tcp any host 192.0.2.10 eq 443, 20 deny ip any any"}, "reason": "web only", "user_request": "Create the list NETOPS-IN.", "request_id": "eos-acl-0001"}
{"device": "eos-a", "table": "interface-access-group", "op": "update", "key": "Ethernet12:ipv4:in", "changes": {"acl": "NETOPS-IN"}, "endpoint_impact": "Ethernet12:ipv4:in", "reason": "web only", "user_request": "Apply NETOPS-IN inbound on Ethernet12.", "request_id": "eos-acl-bind-0001"}
{"device": "eos-a", "table": "dhcp-pool", "op": "create", "key": "192.0.2.0/24", "changes": {"range": "192.0.2.100 192.0.2.199", "default-gateway": "192.0.2.1"}, "endpoint_impact": "192.0.2.0/24", "reason": "lab clients", "user_request": "Serve DHCP on 192.0.2.0/24.", "request_id": "eos-dhcp-0001"}
{"device": "eos-a", "table": "ntp-server", "op": "create", "key": "192.0.2.123", "changes": {}, "reason": "time source", "user_request": "Add NTP server 192.0.2.123.", "request_id": "eos-ntp-0001"}
{"device": "eos-a", "table": "startup-config", "op": "save", "key": "startup-config", "changes": {}, "reason": "keep the reviewed changes", "user_request": "Save the running configuration.", "request_id": "eos-save-0001"}
{"device": "eos-a", "table": "ip-arp", "op": "clear", "key": "192.0.2.50", "changes": {}, "reason": "stale entry", "user_request": "Clear the ARP entry of 192.0.2.50.", "request_id": "eos-clear-0001"}
{"device": "eos-a", "table": "port-bounce", "op": "update", "key": "Ethernet12", "changes": {"admin-state": "disabled"}, "endpoint_impact": "Ethernet12", "reason": "stuck client", "user_request": "Bounce Ethernet12.", "request_id": "eos-bounce-0001"}
{"device": "eos-a", "table": "batch", "op": "update", "key": "batch", "changes": [{"table": "vlan", "op": "create", "key": "30", "changes": {"name": "VOICE"}}, {"table": "vlan-membership", "op": "update", "key": "Ethernet12", "changes": {"access-vlan": 30}, "endpoint_impact": "Ethernet12"}], "reason": "voice VLAN", "user_request": "Create VLAN 30 and move Ethernet12 to it.", "request_id": "eos-batch-0001"}
~~~

**Port and VLAN protections.** The checks of the previous section apply to the tables `interface` and `vlan-membership` and to the bounce and PoE cycle: management interfaces, interfaces other than `EthernetN`, port-channel members (`port_lag_member`), routed ports and trunk changes of the `interface` admin state (`port_uplink`) are refused; a description change alone gets none of the checks of a disruptive change. The LAG, STP, ACL and L3 tables have their own target checks (below). A VLAN that a change needs must exist (`vlan_missing`; a VLAN created by an earlier step of the same batch counts). A VLAN with a routed `VlanN` interface or with learned MAC addresses (`port_learned_mac`) is not deleted. A new speed must be listed in `show interfaces N hardware` and a new MTU must not exceed the Ethernet MTU of the port (`port_capability_unsupported`). On a switchport `mtu` is the IP MTU (measured: `show interfaces` keeps the Ethernet MTU 9214). A PoE change reads `show poe interface N` with the write account; a switch without PoE answers that the command is not supported, and the request is refused with `poe_not_capable`. Port-channel, MLAG and STP changes also refuse protected or management interfaces and an unreadable state (`eos_l2_readback_unreadable`, `eos_l2_read_timeout`), a channel or MLAG object other configuration still depends on (`eos_l2_dependency`), a member port that is connected (`port_lag_active`), a change of the MLAG peer settings while the domain is active or negotiating and a change that touches the peer link or its VLAN (`port_uplink`), and a VLAN priority while the switch runs MSTP (`eos_stp_mode`).

**Routing and first-hop redundancy.** Static routes, SVIs and routed ports refuse a target on the management path, a protected interface or VLAN, port-channel members and uplinks, and a VLAN that does not exist. OSPF, prefix lists, route maps and BGP refuse an interface or route on the path of the Admin SSH session (the switch reads the client address and the route to it), a protected or management VLAN, a configuration outside the profile (`eos_routing_unsupported`) and the change or removal of a prefix list or route map that a policy still uses (`eos_routing_policy_in_use`); unreadable state is `eos_routing_readback_unreadable` or `eos_routing_read_timeout`. OSPF covers OSPFv2 in the default VRF only; OSPFv3 is outside the profiles. The BGP profile refuses a neighbor that is not directly connected, a remote AS equal to the local one and a switch without `ip routing`.

**ACL.** The check account must be able to log in; the readback of the list compares the targeted `show ip access-lists NAME | json` (or `ipv6`) of the write account, because the JSON read needs privilege 15. EOS sorts the rules by sequence and shows well-known ports by name (`443` as `https`); Admin compares in that form. Refused: a change or delete of a list that is referenced outside a supported attachment or in another letter case (`eos_acl_in_use`), an attachment of a list that does not exist (`eos_acl_undefined`), the management interface or VLAN, an LLDP neighbor, a connected port without a single learned endpoint (`port_uplink`), rules outside the profile (`eos_acl_unsupported`), and unreadable answers (`eos_acl_readback_unreadable`, `eos_acl_read_timeout`).

**DHCP.** A pool is one IPv4 `dhcp server` subnet with one range, bound to one SVI of the default VRF (`dhcp server ipv4` on that SVI). A pool that overlaps another pool, a relay on the same SVI, a second VRF that already uses the DHCP server (`eos_dhcp_conflict`) and a protected or management SVI are refused; `dhcp_invalid_target`, `eos_dhcp_unsupported`, `eos_dhcp_readback_unreadable` and `eos_dhcp_read_timeout` cover the rest. Admin sees only the DHCP state of the switch: a separate DHCP server in the same VLAN is not detected. Every pool request needs `endpoint_impact` naming the pool prefix; a relay needs it when the SVI already has DHCP or relay, its subnet overlaps a pool, or the global `dhcp relay` block names a server.

**NTP, syslog, DNS.** NTP servers share one VRF on EOS; the `source` is set per server (`ntp source` does not exist on 4.36.1F) and its interface must exist in that VRF. `domain-name` is written as `dns domain`; a configuration that still uses the old `ip domain-name` is refused for a domain change (`eos_service_unsupported`). Unreadable state: `eos_service_readback_unreadable`, `eos_service_read_timeout`.

### EOS management, access and forwarding profiles

`snmp-host`, `snmp-traps`, `monitor-session`, `storm-control`, `port-qos`, `poe-port`, `dhcp-snooping`, `vrf` and `uplink-port` (1.0.16) use the same timed safeguard and scoped inverse as the other EOS profiles. Every change needs `endpoint_impact` naming the request key, except a new SNMP trap receiver and the VRF profile (`endpoint_impact_required`). The line forms follow the configuration that Arista AVD renders for EOS. See [verified support](verified-support.md#rollback-measurements-of-admin-profiles) for live cEOSLab measurements and their limits. PoE and DHCP snooping packet enforcement require a physical switch. A privilege-1 check account cannot read these settings, so the readback is a second read of `show running-config` by the write account. The check account reads back the VRF profile with `show vrf | json` and `uplink-port` with `show interfaces N status` and `description`.

- A trap receiver needs an existing SNMPv3 user (`eos_management_user_missing`). Use the SNMPv3 user profile to register the user before adding the receiver.
- A monitor session needs one source and one destination port. The destination must be an access port without a trunk, LAG membership or IP address (`port_uplink`). It must not be any source or destination of another session, including every source line of a session with several sources and the members of a mirrored Port-Channel (`port_in_use`); Admin recognizes one port per source or destination line, including source direction and the optional per-source IPv4 ACL (`source PORT [rx|tx|both] [ip access-group ACL]`). Lists, ranges, and unrecognized options refuse the change (`port_usage_unreadable`). [Arista EOS Data Transfer](https://www.arista.com/en/um-eos/eos-data-transfer#monitor-session-source-ip-access-group) The destination must have no LLDP neighbor (`port_lldp_neighbor`), learned MAC address (`port_learned_mac`) or management VLAN (`port_management_vlan`).
- `poe-port` reads `show poe interface N` before the write (`poe_not_capable` without PoE) and refuses a port with `poe disabled` (`poe_disabled`). DHCP snooping VLANs must exist (`vlan_missing`). Admin does not read whether the switch supports DHCP snooping before the write. This EOS syntax has no per-port trusted uplink statement.
- Deleting a VRF requires detaching its consumers and disabling its routing (`eos_forwarding_vrf_in_use`). The default `no ip routing vrf` line follows the VRF on cEOSLab. Use `l3-interface` to place an interface in a VRF and `ip-routing` to enable routing.
- `uplink-port` changes only trunks (`switchport mode trunk`), port-channel members and Port-Channels; other ports, also `dot1q-tunnel`, `trunk phone` and an access port with `switchport trunk` options, are refused (`port_unsupported_interface`). Before an admin down, Admin checks every VLAN the switched port (or its Port-Channel) carries. A VLAN on the SSH management path, a protected VLAN or a policy management VLAN refuses the change (`port_management_vlan`). For a routed Port-Channel (or its member) Admin reads `show ip route vrf VRF PEER | json` (IPv6: `show ipv6 route`) for every SSH peer of the write and the check account in the VRF of the Port-Channel: a peer in its subnet or a route that leaves through it refuses the change (`port_management_interface`); an unreadable route refuses it too (`eos_l2_readback_unreadable`). If the Port-Channel VRF has no route to a peer, Admin checks `show management ssh` and the named VRF status. It requires exactly one SSH-enabled VRF and a valid route to the peer through interfaces in that VRF. It refuses the change with the same code when the SSH VRF or the route cannot be verified.
- An undo skips only the new `endpoint_impact`. The live checks of the current impact (LLDP neighbor and learned MAC address of a mirror destination, the management path of a port it shuts down, PoE capability) run again; when the return would restore a risky state the undo is refused with the reason `the return needs manual intervention` and the code of the check.
- Unreadable readbacks: `eos_management_readback_unreadable`, `eos_access_readback_unreadable`.
- cEOSLab reports that `show storm-control` is unavailable on its hardware platform. Admin refuses the preview with `platform_unsupported`. On hardware EOS, use the storm-control profile on ports that support it. An unreadable probe returns `eos_l2_readback_unreadable` and a timeout returns `eos_l2_read_timeout`.

### EOS identity and SNMPv3 credentials

Every operation uses an approved `plan_sha256`. Changing or deleting an existing object requires `endpoint_impact` equal to its key. These identity and SNMPv3 operations are individual requests. Automated tests cover the identity and SNMPv3 Admin operations. cEOSLab 4.36.1F supplied the live session and operational SNMPv3 readbacks. Admin apply and undo for the built-in RADIUS group have automated tests; a direct measurement on that version with an unreachable RADIUS server showed fallback to local authentication on a fresh SSH login. Physical testing is pending.

| Table | Operations and fields |
| --- | --- |
| `local-account` | `create`, `update`, `delete`, keyed by username. Set `privilege` to `1` or `15`, `role` to an existing EOS role and `password-ref` to a vault slot. The writer, check account and built-in admin are protected. Remove the account's primary SSH key before deleting the account. |
| `account-ssh-key` | `create`, `update`, `delete`, keyed by local username. `public-key-ref` names a slot holding one SSH Ed25519 public key without its comment. The enrolled SSH accounts are protected. |
| `management-role` | `create`, `update`, `delete`, keyed by role name. `permit-command` is a `show` command expression for rule 10. EOS interprets the expression as a regular expression and can match longer commands. Built-in roles and roles currently assigned to users or AAA cannot be modified. |
| `management-aaa` | `update`, key `default`. Set `login-method` to `local` or `group NAME local`. For a remote target, configure at least one server in the named group or in the built-in `radius` or `tacacs+` group, and configure explicit local console authentication. `local` and `null` restore the default local order. EOS omits it from running-config. |
| `snmpv3-user` | `create`, `update`, `delete`, keyed by user name. Create and update need an existing `v3 priv` `group` and distinct `auth-pwd-ref` and `priv-pwd-ref` slots. Remove its configured trap receivers before deleting the user. |

Slots are Admin vault entries of kind `api-token`. The two SNMP slots hold separate 8–64 character values using letters, digits, underscores or hyphens. Drafts and journals contain references and keyed tags. The write transport resolves each slot when sending the scoped command. Admin reads `show snmp user | json` using both SSH accounts and checks the localized SHA‑256 and AES‑128 keys against the approved values in memory before confirming the EOS timer. The first user can materialize the local SNMP engine ID. Admin verifies that this generated ID agrees with the user and that any engine ID still present keeps its approved value. After removal of the final user, the device can omit its generated engine ID when no trap receivers remain. The CLI read proves that EOS installed the credentials. An end-to-end trap delivered to a receiver still needs an operational test. [Arista EOS SNMP commands](https://www.arista.com/en/um-eos/eos-snmp)

For identity changes, the timed session protects the original configuration while Admin verifies the writer and check accounts on new pinned SSH connections. An AAA change to a remote group also requires the switch to identify that group as the authentication method for each fresh Admin SSH session. Local fallback during verification triggers a return. Admin verifies the two enrolled accounts. The operator verifies their own account and keeps the out-of-band console available for recovery. A password change also tests a new login of the changed account. A primary-key change checks the stored public key against its slot. After confirmation, restore an earlier password or key via a new preview using its original vault slot. For SNMPv3, use a separately previewed update with the previous group and slots, or delete an unreferenced user created in error. [Arista EOS system administration](https://www.arista.com/en/um-eos/eos-administering-the-switch)

#### Recover an EOS enrollment issued by 1.0.15

On upgrade to 1.0.17, re-enroll any EOS device still using an enrollment issued by 1.0.15 before its next Admin change. This also applies when upgrading from 1.0.16. Until then, `admin doctor` reports the device as not ready and Admin refuses each write with `enrollment_required`. A write in 1.0.16 could add the current role definitions and account inventory to the baseline while keeping the enrollment issued by 1.0.15. Such a baseline contains the `eos_legacy_profiles` field.

When the live accounts, AAA settings and roles match that baseline, `admin enroll` does not block the device. After the verified self-test, Admin removes `eos_legacy_profiles` and sets `enrolled_accounts` in the stored account inventory to the current account digest. The other baseline fields stay unchanged. Admin then stores the new enrollment. If enrollment stops before that, the device stays without a valid enrollment; run `admin enroll` again.

Verify the configured account inventory, live accounts, AAA settings and role definitions on the device. Choose an unused interface for the enrollment probe. With the instance stopped, run these commands, using your device name and probe interface:

~~~sh
docker compose stop
docker compose run --rm netops admin enroll --device switch-a --probe Ethernet10
~~~

If the live accounts, AAA settings or roles differ from the stored baseline at preflight, `admin enroll` refuses before writing to the switch and leaves the previous certificate in place. If the check against the migrated baseline fails while completing the verified and reverted self-test, `admin enroll` returns `rejected` with `the administrator accounts changed since the last operation`. By that point Admin has removed the previous certificate, and it issues no replacement. In both cases Admin leaves the stored baseline in place and blocks the device with the reason `administrator table`. Investigate the discrepancy. Once you have verified and accepted the live state, clear the block and the stored baseline with `admin unblock`, then retry enrollment. The new enrollment stores a baseline of the live accounts:

~~~sh
docker compose run --rm netops admin unblock --device switch-a --reason 'Verified EOS accounts, AAA settings and roles'
docker compose run --rm netops admin enroll --device switch-a --probe Ethernet10
~~~

After enrollment reports `"enrollment": "valid"`, verify `"ready": true` with doctor, restart the instance and take a fresh preview before applying a change.

~~~sh
docker compose run --rm netops admin doctor --device switch-a
docker compose up -d --wait
~~~

### EOS restore, boot image and model qualification

EOS Admin profile and Helper `config_read` qualification covers virtual cEOSLab and replay fixtures only. Physical EOS verification is pending, including comparing the Admin and Helper reads before and after a change on the same physical model and firmware.

**Encrypted restore.** Use `config-restore` as both table and key, operation `update`, `endpoint_impact: "config-restore"` and changes `archive` (an absolute, private path to the encrypted backup on the Admin host) and `console-confirmed: "yes"`. Provide the same `NETOPS_BACKUP_KEY` used for the EOS backup. Keep an encrypted backup of the current configuration for a separate, approved return after confirmation. The archive must identify the enrolled writer's SSH address and port and the current EOS model and release. A saved running configuration and both pinned SSH logins are required. The account definitions, AAA, ACLs, management configuration, control-plane and interface access policies, both enrolled SSH addresses and their interface, VLAN, port and routing paths must agree with the backup. A translated address outside the switch configuration or inventory object exclusions cause the restore to be refused.

Admin reads the encrypted archive at preview and apply, binds the archive and both configuration digests to the approved `plan_sha256`, and transfers the unsealed configuration directly to the pending EOS session with `rollback clean-config` and `copy terminal: session-config`. It reads the candidate back before starting the timer. Confirmation requires an exact running configuration readback and fresh writer and check SSH logins while the timer is active. The operation saves startup only after confirmation and verifies an empty running/startup diff. A failed check aborts the session or lets its timer restore the preceding configuration. Use the console if the return or the save cannot be verified. Automated tests cover the complete restore. Native cEOSLab captures document the configuration-session readback format used in the replay. A physical test is pending. [Arista EOS configuration sessions](https://www.arista.com/en/um-eos/eos-configuration-sessions-overview)

**Boot image.** Use `boot-image` as both table and key, operation `update`, `endpoint_impact: "boot-image"` and changes `image`, `sha512` and `console-confirmed: "yes"`. Have a maintenance window and out-of-band console access. Admin checks both pinned SSH logins, a clean running/startup diff and two images on flash. It verifies the target against the published SHA-512 and records the digest of the return image. Apply requires the approved `plan_sha256`. It selects the image with `boot system flash:IMAGE`, reads back the selection and sends `reload now`. The two SSH accounts must then see the same switch, the target release and a later boot time. The running configuration must match the preflight and agree with startup. If the selection fails before reload, Admin verifies that the old selection remains or restores it. Use the retained image through the console if SSH after reload is unavailable. Use `admin_submit` and poll `admin_status` while the switch reboots. Verified on replay fixtures. cEOSLab has no flash boot image and exercises the missing-image refusal. A physical reload test is pending. Set the EOS device field `eos_boot_wait_seconds` to change the 900-second readback window. It accepts 60–1800 seconds. [Arista EOS switch booting commands](https://www.arista.com/en/um-eos/eos-switch-booting-commands)

### Save of the running configuration

A save (`table` and `key` `startup-config`, `op` `save`, `changes` `{}`, plus the common arguments shown in the examples above) copies the running configuration to the startup configuration (`copy running-config startup-config`). It saves every unsaved change, also one made by someone else, and **cannot be undone** (`undo_not_applicable`). Preview shows the unified diff of `show running-config diffs` with secrets masked; `plan_sha256` binds the running configuration and the full diff before masking. Apply needs that hash (`eos_save_preview_required`), reads both again, checks that no configuration session is open, sends exactly one copy and then requires an empty diff. The check account must be permitted to run `show running-config diffs`: its view must equal the view of the write account (`eos_save_diff_mismatch`); a check account without that right is refused with `eos_save_check_denied` before any write. An unreadable diff is `eos_save_diff_unreadable` or `eos_save_read_timeout`. Live on cEOSLab 4.36.1F the clean and the non-empty preview, the refusal of a privilege-1 check account (`eos_save_check_denied`) and, from 1.0.13, a successful save of one pending change were measured; that check account had privilege 15 and was limited to the `network-operator` role by command authorization (`aaa authorization commands all default local`), so it could read the diff but not configure. The comparison and the copy are separate device operations: a change of someone else in that interval can be saved before the final readback detects the mismatch; Admin then reports `unknown` and has no save undo. The reason is `foreign change during save` when the diff after the copy is empty but the running configuration differs from the approved one, and `save outcome unverified` when the diff is not empty or the final read fails.

### Port bounce and PoE cycle

Use `admin port-bounce` or `admin poe-cycle` with the device and full `EthernetN` name. In MCP, use `port-bounce` or `inline-power` with `op: update` and `changes: {"admin-state": "disabled"}`. Admin sends `shutdown` then `no shutdown`, or `poe disabled` then `no poe disabled`, with a five-second hold after checking the off state. The check account reads interface status and the write account reads PoE counters, which require Privileged EXEC. Bounce waits up to 30 seconds for a previously connected link. PoE waits up to 60 seconds for a previously powered device to draw power again. Live acceptance confirmed the bounce on cEOSLab 4.36.1F and verified the PoE capability refusal.

See [endpoint checks for port maintenance](#endpoint-checks-for-port-maintenance). EOS checks the allowed and native VLANs of a trunk and the access and phone VLANs in trunk phone mode. Aggregate members, MLAG ports and the management path are protected. Use the approved preview and [one-shot port action recovery](#one-shot-port-action-recovery).

### Targeted clear

`op` `clear` removes one operational entry; it changes no configuration and **cannot be undone** (`undo_not_applicable`). Apply needs the hash of the approved preview (`clear_preview_required` otherwise). The tables and the commands Admin sends (syntax of cEOSLab 4.36.1F):

| Table | Key and `changes` | Command |
|---|---|---|
| `port-counters` | `EthernetN`, `{}` | `clear counters EthernetN` |
| `mac-address-table` | one unicast MAC; `vlan` when the address is learned in several VLANs | `clear mac address-table dynamic vlan V address H.H.H` (the VLAN of the learned entry; EOS 4.36.1F has no `clear mac address-table dynamic address` without `vlan`) |
| `ip-arp` | one IPv4 address; optional `vrf` | `clear arp [vrf V] ADDRESS` |
| `ipv6-neighbor` | one IPv6 address; optional `vrf`, optional `interface` | `clear ipv6 neighbors [vrf V] INTERFACE ADDRESS` (the interface of the learned entry; EOS 4.36.1F has no form with the address alone, and without the address the command clears the whole table of the interface) |
| `bgp-refresh` | one IPv4 neighbor of the default VRF; `direction` `in` or `out` | `clear ip bgp ADDRESS soft in` or `soft out` (soft refresh, the session stays up) |

A command that would clear a whole table, `vrf` `all` and the VRF `management` are never sent (`clear_invalid_target`, `clear_protected_target`). The check account reads the target before and after (`show interfaces N`, and in JSON `show mac address-table address`, `show ip arp vrf`, `show ipv6 neighbors vrf`, `show ip bgp neighbors`). Refused before the clear: no learned dynamic entry (`clear_no_entry`, also when BGP does not run), several entries (`clear_ambiguous_entry`), and as `clear_protected_target` a protected interface or VLAN, an ARP or ND entry that is not on a VLAN interface, a management VLAN, and for counters and MAC addresses a trunk, a port with an LLDP neighbor, a port-channel or its member (so the counters of an uplink are not cleared); an unreadable read is `clear_readback_unreadable`. The result is `confirmed` only with proof: a new `Last clearing of ... counters` time; the MAC entry gone or learned again with a newer move time, while the entries of the address in other VLANs stay; the ARP or ND entry gone or younger than an untouched entry would be; for BGP the session still Established without a new transition and a higher route-refresh count (`in`), or for `out` a higher begin-of-refresh count or a higher UPDATE count with a transition to `SoftResetOut`. The running configuration must be unchanged. Without that proof the result is `unknown` and the device is blocked. Measured live on cEOSLab 4.36.1F: confirmed clears on two switches, with a third switch as the BGP peer, nine positive checks covering every table (each read a second port, entry or neighbor as unchanged) and 15 refusals.

### Related changes as one batch

A batch (`table` and `key` `batch`, `op` `update`, plus the common arguments shown in the examples above) takes as `changes` a list of 2–32 steps, each `{"table", "op", "key", "changes"}` with optional `endpoint_impact`; it is planned as one preview with one `plan_sha256` and one undo. Apply needs that hash. The steps run in order under the one commit timer; each step is checked again, written only while the own timer is pending with at least 15 s left, and read back by both accounts. When a step fails, the steps already written are returned in reverse order; when that return cannot be verified, the timer returns the configuration. The response lists each step and its result. The same object twice and the tables `ospf-process`, `ospf-network`, `ospf-interface`, `ip-prefix-list`, `route-map` and `bgp-neighbor` are refused in a batch. In a batch `endpoint_impact` is required for every step on an active port or SVI, also for a description alone (a single change needs it only for disruptive changes). Measured live on three cEOSLab 4.36.1F switches (VLAN, access membership and description; a failing second step returned the first).

### Encrypted backup

`admin backup-eos --host H --login L --ssh-host-key SHA256:... --directory DIR` (optional `--port`, `--keep`, default 7) without `--confirm` validates the target and the destination and returns a preview with `plan_sha256` without contacting the device. Repeated with `--confirm PLAN_SHA256`, it reads `NETOPS_BACKUP_KEY` and `NETOPS_BACKUP_PASSWORD` from the environment, reads the running configuration with one command of an account with privilege 15 and stores an encrypted backup in the private directory (outside a Git worktree), keeping `--keep` backups per target. `admin backup-unseal --platform eos --input FILE --output FILE` authenticates a backup and writes a private restore file. Admin does not restore an EOS backup. An empty or incomplete configuration is refused. Measured live: one backup and its readback on cEOSLab 4.36.1F.

### Verified live and limits

Live on cEOSLab 4.36.1F: VLAN create, rename and delete, trunk, native, phone VLAN, 802.1X and MAB, a 240-character description with diacritics; speed and MTU; port-channel, member modes and STP port settings; MLAG IDs on a pair (inactive on empty channels); static routes (IPv4, IPv6, VRF), SVIs, routed ports, VRF routing, VRRP and VARP; OSPF process, network, passive interface and cost; prefix lists and route maps; IPv4 and IPv6 ACLs on an Ethernet ingress; DHCP pools and relays; one NTP server, syslog host and DNS server; each with apply, readback by the check account and undo, and the listed refusals. From 1.0.13 also live: the Rapid-PVST bridge priority of a VLAN without ports, the global syslog facility and trap with the DNS domain (each with apply, readback by the check account and undo) and a successful save. Also live from 1.0.13: a directly connected eBGP neighbor with only `remote-as`, once under an existing BGP process and once with the process created by Admin (undo removed the neighbor, or the process it created), each with apply, readback by the check account and undo; EOS omits the route-map fields of a neighbor without route maps, and the readback treats them, the answer `BGP inactive` and an empty `vrfs` as no route map or no neighbor. Covered by automated tests only: BGP neighbor route maps, a positive change of the MLAG peer parameters, an ACL on an SVI or in direction `out`, a named VRF for DHCP, and every PoE path. The MLAG peer change was refused while management used the default VRF (`port_management_vlan`), and EOS warns about a local interface without an address. This stays so in 1.0.14 (fail-closed): an exception based on SSH sessions, subnets and routes in the configuration was tried and removed, because a route imported into the default VRF (`router general`) or any route or process Admin does not model can still send the answers over the SVI. A packet test on one switch of a two-node pair passed a permitted and dropped a denied IPv4 flow through an active ingress ACL on an Ethernet port, and both flows passed again after undo; an earlier test on an unconnected lab port was not conclusive. OSPFv3 is outside the supported profiles.

## Cisco IPv4 routing profiles

IOS, IOS XE and NX-OS accept the profiles below through `admin_preview`, `admin_apply` and `admin undo`. Each apply needs its own approved `expected_plan_sha256`. For changes on routed interfaces and to BGP advertisements, `endpoint_impact` repeats the request key. Use names as shown in the running configuration. Configure any required NX-OS features first. Admin uses the existing IOS revert timer or NX-OS scheduler safeguard and verifies the scoped configuration against a fresh snapshot. The check account needs the corresponding operational commands. The [live measurements](verified-support.md#rollback-measurements-of-admin-profiles) identify the platforms and operations exercised through Admin.

| Table | Key | Configuration scope |
|---|---|---|
| `ospf-process`, `eigrp-process` | `PROCESS` | `router-id`. An NX-OS EIGRP tag outside the numeric AS range also needs `autonomous-system`. Detach participating interfaces before changing a process. |
| `ospf-interface` | `PROCESS:INTERFACE` | `area`, `cost`, `passive` (set `enabled` or unset). Use dotted area notation on NX-OS. IOS and IOS XE refuse a port covered by a `network` statement in any OSPF process, including when removing an explicit binding. |
| `eigrp-interface` | `PROCESS:INTERFACE` | `enabled: enabled`, optional `passive: enabled`. Classic IOS and IOS XE select exactly one interface by its configured IPv4 address. NX-OS uses its interface-level instance binding. |
| `ip-prefix-list` | `NAME:SEQUENCE` | `action` (`permit` or `deny`) and a canonical IPv4 `prefix`. |
| `route-map` | `NAME:permit:SEQUENCE` or `NAME:deny:SEQUENCE` | Match an IPv4 `prefix-list` for routing policy or `access-list` for PBR. Optional `local-preference` for BGP or one connected IPv4 `next-hop` for PBR. |
| `bgp-neighbor` | `LOCAL-AS:IPV4-PEER` | Direct eBGP in the default VRF under an existing BGP process. `remote-as`, optional `route-map-in` and `route-map-out`. Supply `activate: enabled` when the router has an explicit IPv4 unicast family. NX-OS requires that family. |
| `bgp-network` | `LOCAL-AS:IPV4-PREFIX` | Create or delete a default-VRF IPv4 unicast network statement with `advertise: enabled` on create. IOS and IOS XE refuse a change if an existing maskless statement advertises the same prefix. BGP originates a route when the requisite matching route is present. |
| `policy-route-interface` | `INTERFACE` | Attach one existing `route-map` on a routed interface. Each supported permit clause needs one named IPv4 ACL and one IPv4 next hop. Each supported deny clause needs one named IPv4 ACL. |
| `hsrp`, `vrrp` | `INTERFACE:GROUP` | IPv4 virtual gateway, `virtual-ip`, optional `priority`, `preempt: enabled` and a paired `track` and `decrement`. VRRP on IOS and IOS XE also accepts `preempt: disabled`. For VRRP on those platforms, unsetting preemption restores the enabled default. NX-OS VRRP also requires `activate: enabled`. |
| `interface-track` | `ID` | Create or delete a line-protocol tracking object for `interface`. |
| `ip-sla`, `ip-sla-track` | `ID` | IOS and IOS XE. Create a scheduled IPv4 ICMP echo probe with `destination`, optional `frequency`, `schedule: enabled` and a reachability object with `sla`. |
| `tracked-static-route` | `IPV4-PREFIX:NEXT-HOP` | IOS and IOS XE. A nondefault static route via one connected IPv4 next hop with `distance` and an existing `track`. |

Build the prefix-list, then the route-map clause, then attach the policy to BGP. For PBR, create the ACL and route-map before attaching the map. Admin checks that the ACL in each clause exists when attaching or restoring the binding. Undo in reverse order. Admin refuses edits to a route-map or prefix-list with an existing consumer. Remove tracking consumers before undoing an associated tracking object or probe.

For a soft refresh, send `op: clear`, `table: bgp-neighbor-refresh`, one configured IPv4 neighbor as `key`, `changes: {"mode": "soft-in"}` and the same IPv4 address as `endpoint_impact`. The neighbor must be established, idle, directly connected and have negotiated route refresh.

The result `refresh-sent` records a higher sent counter with the same established session and configuration. It leaves completion unverified and the CLI returns exit code 4. Enhanced Route Refresh defines a separate End-of-RIB-Refresh (EoRR) marker that the peer sends after re-advertising its routes. Admin's counter readback does not measure that response for the requested peer and IPv4 unicast address family. [Cisco BGP Enhanced Route Refresh](https://www.cisco.com/c/en/us/td/docs/ios-xml/ios/iproute_bgp/configuration/xe-16/irg-xe-16-book/bgp-enhanced-route-refresh.pdf)

A soft refresh is a runtime operation without undo. To return a policy change, undo the policy attachment and preview a fresh soft refresh for the same peer.

For operational checks, use the Helper routing views `ospf_neighbors`, `ospf_interfaces` or `ospf_interface` where available, `eigrp_neighbors`, `eigrp_topology`, `bgp_summary`, `bgp_neighbor` on IOS and IOS XE or `bgp_neighbor_detail` on NX-OS, `route_maps` and `ip_policy`. For forwarding and failover use `hsrp_summary`, `hsrp_detail`, `vrrp_detail`, `object_tracking` and `ip_sla_statistics` where the platform exposes them.

## Cisco access-port authentication, management and SNMPv3

Use `admin_preview`, then pass the approved `plan_sha256` as `expected_plan_sha256` to `admin_apply`.
The reversible configuration profiles use the existing device safeguard and support `admin_undo_preview` and `admin_undo`.
The check credential needs permission to read the scoped running configuration and relevant operational commands.

Grant the check account access to the profile's reads. A successful SSH login alone does not establish that the account can read configuration. Cisco port and routing read refusals can include `reason_details[].command`, the command Admin attempted, without the device output. A timeout uses the corresponding `*_read_timeout` code.

| Profiles | IOS and IOS XE check reads | NX-OS check reads |
|---|---|---|
| `link-profile`, `routed-link-profile`, port-level guard, trust and discovery, `port-authentication` | `show running-config interface PORT`. Link profiles also read `show interfaces PORT`. | `show running-config interface PORT`. Link profiles also read `show interface PORT`. |
| `stp-vlan-priority`, `l2-vlan-security` | `show running-config \| include REGEX` for the hostname and managed VLAN statements. | `show running-config \| include "REGEX"` for the hostname and managed VLAN statements. |
| `management-ssh`, `management-vty` | `show running-config \| include REGEX` for SSH settings, or `show running-config \| section REGEX` for the selected VTY block. | `show running-config \| include "REGEX"` for SSH settings, or `show running-config \| section "REGEX"` for the VTY block. |
| `acl-network-object`, `acl-service-object` | `show object-group` for an IOS XE object group, or `show clock` when no operational object-group evidence is required. | `show object-group` for an NX-OS object group, or `show clock` when no operational object-group evidence is required. |
| `bfd-timers`, `bfd-ospf`, `igmp-snooping` | `show bfd neighbors` or `show ip igmp snooping vlan VID`, according to the profile. | `show bfd neighbors` or `show ip igmp snooping vlan VID`, according to the profile. |

An IOS privilege-1 account can return an invalid-autocommand response with exit status 0. An NX-OS `network-operator` account can refuse a scoped configuration read while allowing operational reads. Verify the actual command under the configured check account before relying on its readback.

| Platforms | Table and operation | Key | Changes |
|---|---|---|---|
| IOS, IOS XE | `port-authentication`, update | One physical access port | `port-security=enabled`, `maximum`, `violation=protect\|restrict`, or a port with `port-control=auto` and `dot1x=authenticator`, `mab=enabled`, or both. Use null to remove an override. |
| IOS, IOS XE | `port-reauthentication`, clear | One physical access port | Empty. Requires one authorized session. Admin confirms only when the same client has a new session ID and is authorized again. |
| IOS, IOS XE | `vty-session`, clear | One VTY number | Empty. Admin verifies the target again inside the issuing SSH session and checks that it disappeared. |
| IOS, IOS XE | `management-vty`, update | Exact configured VTY line or range, for example `0 4` | `idle-timeout` is minutes and seconds, with a minimum of `1 0` for a new setting. `login-list` selects an existing AAA list with local authentication or local fallback. The fresh login must use the changed VTY block. |
| NX-OS | `management-vty`, update | `vty` | `idle-timeout` is a single value in minutes, from 1 to 525600. |
| IOS, IOS XE, NX-OS | `management-ssh`, update | `global` | `login-attempts`. IOS and IOS XE also accept `login-timeout` in seconds. |
| IOS, IOS XE, NX-OS | `local-account`, create, update or delete | One local user | Create requires `password-ref` and IOS/IOS XE `privilege` (0–15) or NX-OS `role`. Update requires `password-ref` and can also change the privilege or role. Delete takes empty changes. |
| NX-OS | `management-role`, create, update or delete | One custom role | `permit-command` specifies one `show` command for rule 1. This profile manages unassigned roles with that single rule. Delete takes empty changes. |
| NX-OS | `management-aaa`, update | `default` | `login-method` accepts `local` or `group NAME` for an existing RADIUS or TACACS+ group. Remote authentication requires local fallback and an explicit local console policy. Null removes an explicit override and restores the NX-OS default. |
| IOS | `snmpv3-group`, create or delete | One group name | On create, `read-view` names an existing view. The group uses authPriv. |
| IOS XE | `snmp-view`, create, update or delete | One view name | `included` and `excluded` list numeric OIDs or MIB subtree names. On update each supplied list replaces its previous list. Null or an empty list clears that mode. |
| IOS XE | `snmpv3-group`, create, update or delete | One group name | `read-view` names an existing explicit view. Optional `write-view` and `notify-view` also name existing explicit views. Set either to null to clear it. `level` is `priv` (default), `auth` or `noauth`. |
| IOS, IOS XE, NX-OS | `snmpv3-host`, create or delete | One IPv4 address | On create, `user` names an existing authPriv trap user. Set NX-OS `use-vrf` to the VRF that reaches the receiver, for example `management`. IOS and IOS XE require another matching recipient to preserve the generated notification view. |
| IOS, IOS XE, NX-OS | `snmpv3-user`, create or delete | One user name | Create takes `group`, `auth-pwd-ref` and `priv-pwd-ref` for SHA and AES-128. Delete takes empty changes and requires the user to have no configured notification hosts. |

For authentication configuration on an active port and for both clear operations, set `endpoint_impact` to the exact key after the person accepts the interruption. The port check verifies access mode, management separation and discovery neighbors. Prepare the global 802.1X and RADIUS policy separately. IOS XE checks `authentication display config-mode` and requires legacy mode before writing IBNS settings. Set the IOS or IOS XE device field `reauth_readback_seconds` to change the 60-second default readback window. It accepts 5–120 seconds. Admin submits a clear once and reports `unknown` when authorization remains unverified. A clear has no undo.

Admin can replace an existing unlimited or subminute VTY timeout and restore it during undo. VTY, AAA and SSH changes require a fresh privileged login before Admin disarms the timed return. Local account, role and AAA policy changes also require a fresh check-account login. Admin tests the target account's password on a fresh SSH connection before confirming a create or update. Recovery after confirmation starts relies on the recorded successful target-account check and repeats the write-account and check-account logins. The write and check accounts are protected, and confirmed account operations advance the enrolled inventory. NX-OS local account updates and standalone deletes require SNMP/AAA synchronization disabled. With synchronization enabled, create and the undo of create also check whether an associated SNMP user can be added or removed safely. Restoring a deleted or rotated password after confirmation requires a new approved request with the corresponding vault slot. The SSH profiles cover login parameters.

When NX-OS uses `group NAME` as the default SSH login method, the Admin write and check identities must exist on the remote AAA server and retain their required permissions there. NX-OS uses `fallback error local` when remote authentication encounters an error such as server unreachability. An explicit rejection by a reachable AAA server denies the login, including after a confirmed change.

For SNMPv3 users, IOS and IOS XE require an existing authPriv group with an explicit read view for creation. NX-OS requires SNMP/AAA synchronization disabled for creation and deletion, and creation uses the `network-operator` role. Both SSH accounts verify the new state with `show snmp user`. Admin supports explicit preview and apply for deletion. Restoring an SNMP user uses a fresh create request with its two vault slots.

On IOS XE, preview every view or group operation and pass its `expected_plan_sha256` to apply. Admin compares the scoped running configuration with the operational state from `show snmp view` or `show snmp group`. When IOS XE displays a MIB label for a numeric OID, only the running configuration verifies the exact OID. Operational readback checks the number, modes and wildcard masks of those entries. Use the exact case of view and group names. A view needs at least one subtree. Delete takes empty changes. Undo uses the recorded prior entries, modes, bindings and security level.

If a group used by the Admin write or check account, or another protected SNMP user, refers to a view, set `endpoint_impact` to the view name after accepting the impact. For a group binding update that affects existing SNMP users, set `endpoint_impact` to the exact group name. Admin refuses group changes while an Admin or protected SNMP user is assigned to the group. Any SNMP user in the group blocks changing its security level or deleting the group.

Group edits cover one context-free SNMPv3 row. Admin preserves an IOS XE-generated `*tv.…` notification binding during apply and undo, including when IOS XE shows it only in `show snmp group`. A request that supplies `notify-view` on such a group returns `snmp_group_notify_generated`. Admin checks both accounts' operational readback before changes and uses the independent check account for confirmation.

For IOS XE SNMPv3 users, `show snmp user` shows the group and algorithms. It cannot verify authentication or privacy keys. An in-place key update returns `snmp_user_keys_unverifiable`. An IOS XE group move without key material clears the authentication and privacy protocols and returns `snmp_user_group_move_unsupported` in Admin. To rotate keys or move a user, detach its configured notification hosts and get approval for a delete preview and apply. Then get approval for a new create preview and apply with the destination authPriv group and both vault slots. Update the clients with the new credentials and reattach the notification hosts.

On NX-OS, Admin adds the trap recipient before setting `use-vrf`. It removes the VRF setting before deleting the recipient with the full `no snmp-server host` command. The model covers both sequences. CLI ordering, abbreviated deletion syntax and trap delivery through the selected VRF await live verification.

For the IOS and IOS XE local account profiles, `password-ref` must resolve to a 12–25 character Cisco token. Admin responds to the IOS deletion confirmation while the timed return still protects the change. The SNMP user inventory must reach the group field of every displayed entry before Admin accepts an absent user or an unused group.

## Cisco VRFs, ACL objects, edge routing and overlays

Submit each change through `admin_preview` and apply it with that preview's `expected_plan_sha256`. These profiles report `firmware_support.status` as `untested`, except the measured IOS XE `vrf` operations on 17.18.2. Apply dependencies in table order within a feature and undo them in reverse order. Admin verifies the SSH peer's route before writes and refuses changes that touch its interfaces or management VRF. For IPsec routes it also protects the recursively resolved SSH next hops. Active physical ports covered by the routed endpoint check block both apply and undo. Isolate those ports again before undo if they have since come up. Use `endpoint_impact` with the exact request key for interface changes, attached ACL objects, PAT, IPsec and overlay changes.

| Platform | Table | Key and changes |
|---|---|---|
| IOS, IOS XE, NX-OS | `vrf` | A VRF name. Optional `description`. IOS XE create requires `ipv4: enabled`. NX-OS accepts an optional `vni` on an isolated VRF. |
| IOS, IOS XE, NX-OS | `vrf-interface` | An existing standalone routed interface with one static primary IPv4 address. Update `vrf` to a defined VRF or set it to null for the default routing table. The membership command clears the IPv4 address. Admin reinstalls it in both directions and checks it against the operational interface view. |
| IOS, IOS XE, NX-OS | `acl-network-object` | An object-group name and comma-delimited IPv4 prefixes in lexical order. On NX-OS, prefix each member with its explicit sequence number and a colon and sort by sequence. |
| IOS, IOS XE, NX-OS | `acl-service-object` | An object-group name and comma-delimited `tcp/PORT` or `udp/PORT` members on IOS and IOS XE. NX-OS uses sequence-numbered port members such as `10:8443,20:9443`. |
| IOS, IOS XE | `nat-interface` | A standalone routed interface in the default routing table. Update `role` to `inside` or `outside`. Set it to null after detaching all NAT rules. |
| IOS, IOS XE | `nat-pat` | The name of an existing IPv4 ACL with its object groups in place. Create an overload rule with `outside-interface` after configuring the inside and outside NAT roles. Let translations expire before removing the mapping. |
| IOS, IOS XE | `ipsec-tunnel` | A Tunnel interface name. Create with `ipv4-address` (address and dotted mask), `ipsec: enabled`, `source-interface`, the directly connected IPv4 `peer` and an existing `ipsec-profile`. |
| IOS, IOS XE | `ipsec-tunnel-route` | A nondefault IPv4 prefix with `tunnel` naming an existing static IPsec VTI. |
| NX-OS | `vxlan-vlan-vni` | An existing VLAN with a routed SVI in a tenant VRF. Update `vni` or unset it after detaching the NVE member. |
| NX-OS | `vxlan-nve-member` | A mapped VNI. Create with `replicate: enabled` on an existing BGP-enabled `nve1`. |
| NX-OS | `vxlan-vrf-member` | A tenant VRF with an existing Layer 3 VNI. Assign the same VNI to its transit VLAN via `vn-segment`, bind the transit SVI to the VRF and enable `ip forward` before creating the member with `associate: enabled` on `nve1`. |
| NX-OS | `evpn-neighbor` | `AS:IPV4-PEER` in a BGP process with the global EVPN family. Create a dedicated neighbor with `remote-as`, `send-community: enabled` and an optional `update-source` loopback. |
| NX-OS | `evpn-address-family` | `AS:IPV4-PEER` for an existing neighbor with a remote AS. Create with `send-community: enabled` and leave its other address families in place. |

Use the full interface name as shown by running-config. Detach VRF and ACL object consumers before deleting their objects. For a network object in a VTY ACL, the changed members must leave the SSH session's endpoints outside their ranges. Admin checks both credentials through fresh sessions before confirming the change.

Enable `ipsec-tunnel` in the IOS or IOS XE device's `opt_in` list and name its protected interfaces under `protected.interface`. Provision the IKEv2 PSKs in the device keyring slot for the exact remote address before creating the VTI. The IKEv2 profile must select that peer with `match identity remote address` and an IPv4 address or mask covering the peer. The request names only the IPsec profile that references the IKEv2 profile. Plans, inverse commands and readback contain the profile name and public tunnel attributes. The presence of key material in the configured slot is checked without returning it. Use the actual peer to verify IKEv2 and IPsec negotiation.

On IOS 15.9(3)M12, routed GigabitEthernet NAT roles automatically add
`ip virtual-reassembly in`. Admin verifies that line with the role and
restores its original presence during Undo.
IOS may also keep the automatically created `NVI0` with an address shared by
the SSH interface. Admin verifies the configured interface and its CEF path
when this runtime alias appears in operational readback.

## Cisco forwarding and temporary diagnostics

These IOS, IOS XE and NX-OS profiles have fixture coverage. Preview each operation and pass its `plan_sha256` to apply. Use the exact request key as `endpoint_impact` for port, VLAN, binding and diagnostic changes. Admin refuses protected or ambiguous interfaces, VLANs and uplinks. IOS and IOS XE check IPv4 CEF routes for the established SSH sessions. NX-OS requires the current SSH session to use the `management` VRF through `mgmt0`. It also protects local interfaces and egress routes for other established inbound SSH and outbound TCP/49 TACACS+ sessions, including in the default VRF. Admin refuses the operation if it cannot verify their IPv4 paths and VRFs.

NX-OS reads both the netstack and kernel socket tables in its interactive SSH session with `show sockets connection tcp | no-more`. Paging is disabled for that command only.

| Table | Key | Scope |
|---|---|---|
| `qos-policy` | Policy name | Ingress MQC policing for the default class. `rate` is in bits per second. Disconnect all consumers before editing the policy. |
| `qos-interface` | Physical port | Attach an existing ingress `policy`. Delete the attachment to restore the prior inherited policy. |
| `qos-queue-policy`, `qos-queue-interface` | Policy name, physical port | Verify that the NX-OS destination port supports the four-queue layout with `c-out-q1` and `c-out-q-default` before attaching the policy. Assign `queue-1` and `default-queue` shares totaling 100. |
| `igmp-snooping` | VLAN ID | Set `snooping-disabled` to `enabled` for an explicit disable, or configure the local querier. On IOS and IOS XE set `querier` to `enabled` with an optional `querier-address`. On NX-OS set `querier-address`. Delete the override to restore inherited behaviour. |
| `static-arp` | IPv4 address | Set `mac` in Cisco dotted notation for one directly connected host on a physical routed interface in the default VRF. Admin refuses detected management peer addresses. |
| `static-mac` | `VLAN:MAC` | Bind one unicast MAC in Cisco dotted notation to one access `interface` in that VLAN. |
| `bfd-timers`, `bfd-ospf` | Physical routed port | Override `tx` and `rx` in milliseconds and set `multiplier`, or set `enabled` to `enabled` for an existing explicit IPv4 OSPF attachment. Delete the timer override to return to inherited timing. |
| `span-session` | `SESSION:DESTINATION` | Create one temporary local session with one `source`, `direction` set to `rx` or `tx`, and `destination-configured` set to `enabled`. On NX-OS also set `active` and `monitor-mode` to `enabled`. |

Use the device-level `isolated_diagnostic_ports` list to designate physical ports in an isolated test topology. Admin requires both SPAN ports and any active routed test link changed by these profiles to be designated. The SPAN destination must be a dedicated access port with an empty MAC table and no CDP or LLDP neighbor. Admin checks every existing SPAN source and destination against the running configuration before using the port. The device safeguard removes the verified temporary session at expiry. A successful session records `span_session_verified` followed by the normal safeguard return and reports `reverted`.

For `igmp-snooping` and `static-mac` on IOS and IOS XE, a Layer 2 port without an explicit switching mode can make the VLAN preflight refuse the operation. Common switch images default to dynamic mode. The check requires explicit access mode on participating access ports and explicit exclusion of the requested VLAN on trunks or negotiating ports.

For embedded packet capture on IOS XE, use `table` set to `packet-capture`, `op` set to `clear`, the designated isolated access port as both `key` and `endpoint_impact`, and one private or documentation IPv4 TCP or UDP flow. Set `changes.source`, `destination`, `protocol`, `source-port` and `destination-port`. Admin checks both endpoints against the SSH scope and checks the access VLAN. It requires readback of the ingress filter and the 10-second, 64-packet and 128-byte-per-packet limits before starting. The temporary PCAP has a generated name on device-local bootflash. On success Admin verifies its size, removes the file and capture point, and reports only the packet count and export size. After interruption, `admin recover` verifies the capture point against the stored plan and checks the generated PCAP when the journal records an export attempt. It can verify cleanup after unrelated configuration drift. The EPC command and readback variants have fixture coverage. The complete capture, export and cleanup sequence is unmeasured on a live IOS XE image. [Cisco Embedded Packet Capture command reference](https://www.cisco.com/c/en/us/td/docs/ios-xml/ios/epc/command/epc-cr-book/epc-cr-m1.html)

## Cisco checkpoints, boot and upgrades

Cisco IOS, IOS XE and NX-OS use separate approvals for configuration checkpoints, boot selection and upgrade preflight.
List `cisco-checkpoint`, `cisco-boot` and `cisco-upgrade` individually in the device's `opt_in` as needed.
Pass the approved `plan_sha256` to `admin_apply` for every checkpoint, boot or feature change.
Use standalone requests for these operations.

| Table | Request | Verification |
|---|---|---|
| `cisco-checkpoint` | `op: checkpoint`, key is a checkpoint name. Set `changes.operation` to `create`, `restore` or `delete`. IOS and IOS XE also require `changes.filesystem` set to `flash:`, `flash0:`, `bootflash:` or `unix:`, according to the device. Restore requires `changes.console: verified` and `changes.rollback-checkpoint` naming a separate checkpoint. Both restore and delete require `endpoint_impact` equal to the target checkpoint name. | The preview binds the running configuration digest, checkpoint contents when present and the NX-OS rollback patch. A restore confirms after the running configuration matches the target checkpoint. A delete confirms after its disappearance and checks that running configuration stayed the same. |
| `cisco-boot` | `op: update`, key and `endpoint_impact` are both `system`. Set `changes.image` to a local `.bin` path. NX-OS uses `bootflash:`. Use the upgrade preflight to validate the image checksum before approving boot selection. | Admin edits one boot image selector with its normal configuration safeguard. IOS lists with multiple boot entries, stack selectors or network boot URLs require manual handling. |
| `nxos-feature` | `op: update`, key is `lldp`, `scp-server` or `sftp-server`. Set `changes.enabled` to `enabled` or `disabled` and `endpoint_impact` to the feature name. | Admin compares `show feature` with running configuration and requires removal of explicit LLDP dependencies before disabling LLDP. |
| `cisco-upgrade` | In `admin_preview`, use `op: upgrade` and the local image path as both key and `endpoint_impact`. Supply `changes.console: verified` and the published image digest in `changes.checksum` (SHA-512 on IOS and IOS XE, SHA-256 on NX-OS). | The result is `preflight-only`. It includes a manual installation or reload plan after reading the local file listing, active version, boot state, checksum and, on IOS and IOS XE, the license state. Verify image compatibility and supported upgrade hops for the model and release. The Admin apply entry point refuses this operation. |

IOS and IOS XE create a named local copy of running configuration for Configuration Replace. This preserves existing
entries in the rolling Cisco archive. Use a filesystem that survives reboot when persistence matters. NX-OS uses the
named user checkpoint store and checks for free capacity. Restore changes the whole running configuration. First
create a separate checkpoint of the current running configuration using an approved `create` operation. On IOS and
IOS XE, use the same local filesystem as the target. Supply that checkpoint's name as `changes.rollback-checkpoint`.
Admin binds its name and digest to the plan and verifies the match again immediately before dispatch. The plan
records the native command for console recovery, including when a restore has an unknown outcome. Keep that
checkpoint until recovery is no longer needed. Saving to startup configuration is a separate operation.
[Cisco IOS XE configuration versioning](https://www.cisco.com/c/en/us/td/docs/routers/ios-xe/system-management/system-management/m_cm-config-versioning.html)
[Cisco NX-OS checkpoint and rollback](https://www.cisco.com/c/en/us/td/docs/dcn/nx-os/nexus9000/103x/configuration/system-management/cisco-nexus-9000-series-nx-os-system-management-configuration-guide-103x/m-configuring-rollback-10x.html)

For IOS and IOS XE bundle upgrades, preflight accepts an empty boot list or a single supported local selector
that agrees with the device's boot output. Run the selector replacement and readback steps first. Continue to
`write memory` and `reload` only if the running configuration shows exactly the requested selector.
[Cisco IOS XE image integrity](https://sec.cloudapps.cisco.com/security/center/resources/ios_xe_integrity_assurance.html)
[Cisco NX-OS software upgrade guide](https://www.cisco.com/c/en/us/td/docs/dcn/nx-os/nexus9000/104x/upgrade/cisco-nexus-9000-series-nx-os-software-upgrade-downgrade-guide-104x/m_upgrading_or_downgrading_the_cisco_nexus_9000_series_nx-os_software_101x.html)

For the optional NX-OS compatibility check, submit a separate `cisco-upgrade` preview with `changes.impact-check`
set to `run` in addition to the usual fields. **On some platforms or releases, this check can leave the installer
busy until reload, even after SSH disconnects.** The default preflight leaves this option unset. Admin checks
`show install all status` immediately before the impact command and requires a recognized idle state. It allows
up to 300 seconds for the command. A successful response must contain the complete module compatibility table
through the transition to the image-version table. Each reported module must have a bootable image and a
recognized install impact.

If the installer is already busy or the impact check times out, Admin returns `cisco_installer_busy`. After a
timeout it rereads the installer status and reports whether NX-OS still shows an active operation, shows an
idle installer, or returned no verifiable status. Check `show install all status` from the console before
retrying. For an operation that stays stuck, contact Cisco TAC and arrange a maintenance-window reload if needed.
See the [NX-OS command and recovery references](../components/netops-helper/docs/vendor-cli-references/cisco.md#nx-os-installer-status-and-impact).

## Autonomous Aironet and Catalyst 9800 profiles

The wireless commands are based on Cisco documentation and exercised in a configuration model. Live Aironet and
Catalyst 9800 measurements are pending. Apply an independently approved plan for each object.

| Platform and profile | Key and attributes |
|---|---|
| Autonomous IOS `ios-ap-ssid` | Key is the SSID. `vlan` changes the assigned VLAN and `broadcast` sets guest mode. An attached SSID must have an explicit target VLAN with matching radio and Ethernet bridge-group subinterfaces. Creating an open SSID requires `open-authentication: enabled`; existing security settings are preserved during VLAN and broadcast updates. |
| Autonomous IOS `ios-ap-radio-ssid` | Key is `RADIO:SSID`, for example `0:Guest`. Create with `attached: enabled` or delete the binding. The tagged radio and Ethernet bridge-group subinterfaces must already match. Use `endpoint_impact` for any radio binding or change to an attached SSID. |
| Catalyst 9800 `wlc-wlan` | Key is the WLAN profile name. Create disabled with a unique `id` above 16 and an `ssid`. Set `enabled` separately. Changing the SSID recreates a disabled, unbound WLAN with no settings outside this profile. |
| Catalyst 9800 `wlc-policy-profile`, `wlc-policy-wlan` | Use a policy profile name with `vlan` or `enabled`. For a WLAN association use `POLICY-TAG:WLAN` with `policy` pointing to an existing profile. |
| Catalyst 9800 `wlc-ap-tags` | Key is the AP Ethernet MAC in dotted notation. Create a static assignment or update its `policy-tag`, `site-tag` or `rf-tag` to an existing tag. Delete removes an assignment that contains only the managed tags. A changed tag may cause the AP to rejoin the controller. |
| Catalyst 9800 `wlc-rf-profile`, `wlc-rf-channel` | Use `BAND:PROFILE` with `width`, `min-power`, `max-power` or `enabled`. Bands are `24ghz` and `5ghz`. Use `BAND:PROFILE:CHANNEL` with `state` set to `allowed` or `excluded`. The live plan and readback use the profile's allowed-channel list, including default channels absent from running configuration. |

Catalyst 9800 updates and bindings use `endpoint_impact` equal to the profile key. The AP tag operation updates
only supplied tag fields. On RF profiles, the controller retains its regulatory channel constraints.
[Cisco autonomous Aironet SSIDs and VLANs](https://www.cisco.com/c/en/us/support/docs/wireless-mobility/service-set-identifier-ssid/210516-SSIDs-and-VLANs-configuration-on-Autonom.html)
[Cisco WLAN configuration](https://www.cisco.com/c/en/us/td/docs/wireless/controller/9800/config-guide/newconfigmodel/b_catalyst-9800-configuration-model/m_configuring-wlans.html)
[Cisco policy and RF profiles](https://www.cisco.com/c/en/us/td/docs/wireless/controller/9800/config-guide/newconfigmodel/b_catalyst-9800-configuration-model/m_configuring-profiles.html)
[Cisco Catalyst 9800 configuration model and AP tags](https://www.cisco.com/c/en/us/support/docs/wireless/catalyst-9800-series-wireless-controllers/213911-understand-catalyst-9800-wireless-contro.html)

## Cisco IOS and IOS XE interface description, admin state and access VLAN

Platforms `ios` (IOS 15.x) and `iosxe` (IOS XE 17.x), one adapter for both. Measured only in the GNS3 lab (2026-11-16) on four images; the profiles list these firmware strings as the tested versions. Since 1.0.12 another release is not refused because it is untested (preview, apply and status carry `firmware_support` with status `untested`, [MCP tools](#mcp-tools)); the configured `firmware` must still match the device (see **Device entry**):

| Platform | Image (lab node) | `firmware` | Tables |
|---|---|---|---|
| `ios` | IOSv `VIOS-ADVENTERPRISEK9-M` (router) | `15.9(3)M12` | `interface` |
| `ios` | IOSvL2 `vios_l2-ADVENTERPRISEK9-M`, experimental image (switch) | `15.2(20200924:215240)` | `interface`, `vlan-membership` |
| `iosxe` | IOL XE `X86_64BI_LINUX-ADVENTERPRISEK9-M` (router) | `17.18.2` | `interface` |
| `iosxe` | IOL-L2 XE `X86_64BI_LINUX_L2-ADVENTERPRISEK9-M` (switch) | `17.18.2` | `interface`, `vlan-membership` |

Tables (`update` only, CLI and MCP `admin_preview`/`admin_apply`/`admin_undo_preview`, operator `admin undo`):

| Table | Attribute | Device lines | Read-back of the check account |
|---|---|---|---|
| `interface` | `description` (text, at most 64 characters) | `description TEXT` / `no description` | `show interfaces description` (column Description) |
| `interface` | `admin-state` (`enabled`/`disabled`) | `no shutdown` / `shutdown` | `show interfaces description` (Status `admin down`) |
| `vlan-membership` | `access-vlan` (1–4094 without 1002–1005, default 1) | `switchport access vlan N` (the return to VLAN 1 is `switchport access vlan 1`) | `show interfaces N switchport` (`Access Mode VLAN`) |

The key is the full interface name, for example `GigabitEthernet0/2` or `Ethernet0/1`. Example: `{"table": "interface", "op": "update", "key": "GigabitEthernet0/2", "changes": {"description": "netops-test"}}`. The access VLAN is set only on the switch images (the router images have no `switchport`; on the IOS XE router it is refused with `port_routed`, on IOSv the profile has no measured version for it).

**Device entry.** `platform` `ios` or `iosxe`, `firmware` (required: the running configuration names only the release train, `version 15.9` or `version 17.18`; Admin compares the stated firmware with the software version parsed from the live `show version` before any write and refuses another release, or IOS XE configured as `ios` and the reverse), `accounts` (the `username` lines of the running configuration) and the `legacy_ssh` profile the device needs (measured: `rsa-sha1-dh14` for IOSv and IOSvL2, `rsa-sha1` for IOL XE and IOL-L2 XE, whose host keys are RSA). Set `audit_policy` to enable [port protection](#one-shot-port-protection-policy) for one-shot actions.

**Prerequisite on the device.** The configuration archive: `archive` / ` path flash:netops-archive` (IOL XE: ` path unix:netops-archive`) / ` maximum 14`. Without it `show archive` names no archive maximum and Admin refuses with `archive_not_configured`. The archive files `netops-archive-<timestamp>-N` rotate at the maximum; Admin never deletes them.

**Accounts and roles.** The write account must log in with privilege 15 (`username <write> privilege 15 secret ...`); Admin reads the running configuration with one SSH exec command and never sends `enable` or an enable secret (`write_account_privilege` otherwise). An SSH exec command of IOS has exit status 0 even when IOS refuses it (`Line has invalid autocommand "..."`) and takes one line only, so Admin treats that answer as a refusal and never uses exec for configuration. The check account (privilege 1) reads `show interfaces description` and `show interfaces N switchport`; on IOS privilege 1 it cannot read `show running-config`, `show archive` or `show logging` and is refused `configure terminal`, `configure confirm` and `write memory` (measured). The measured lab grants privilege 1 the command `show` (`privilege exec level 1 show`). `admin doctor` refuses a check account with privilege 15.

**Safeguard and return.** Before the change Admin sends `configure terminal revert timer N` and `end` in an interactive session; N is `safeguard_seconds` rounded up to whole minutes, at least 2 (2–15; the device has no finer granularity, see the minimum below). IOS saves the running configuration to a new archive file at once and starts an absolute timer when the configuration mode ends. The timer is Admin's own only with proof from its own session: the answer to its own request names the new archive (`Rollback Confirmed Change: Backing up current running config to <archive>`, not `%Rollback Confirmed Change is already activated on a config`), that archive is the new most recent one of `show archive`, and `show archive config rollback timer` then shows `Timer type: absolute timer`, `Timer value: N min` and `User:` the write account. Admin records the archive name, `Time configured` and the minutes as the identity of its safeguard (IOS gives the timer no name; `safeguard.name` `netops-<12 hex>` only names the operation in the journal and the audit log, and `safeguard.fire_at` reads `device revert timer`). A pending timer is its own only when the installation was proven this way and the timer still has the recorded time configured, minutes and user; the same account and a similar time are never enough.

**Refused or unverified installation.** When the device refuses the own request (`already activated`: another session, also of the same account, started a timer after the prechecks), the operation ends `rejected` (`rollback_timer_pending`, reason `safeguard refused by the device`) and nothing was changed. When the own session reported the archive but the timer could not be verified, the operation ends `unknown` (`safeguard not verified`) and the device is blocked. In neither case does Admin send `configure confirm`, `configure revert now` or `write memory`: a timer that is not proven its own is left to its owner or to its expiry, which returns only the empty change of the own request. `admin recover` does not confirm it either.

**Protection during the whole change.** Admin never reads the device clock (the measured IOSv clock was almost three hours behind UTC and drifted by 1.7 %; IOL XE shows CET while its log is in UTC). The time left on the own timer is counted on the monotonic clock of Admin from the moment before the timer was requested, shortened by 2 % for the drift of the device clock, so Admin's count never ends after the device's. Right before the change is written Admin reads `show archive config rollback timer` again: the own timer must still be pending and at least 40 s plus `confirm_margin_seconds` must be left (20 s for the write session and 20 s for the readback, see below). Otherwise nothing is written (step `change_not_written`) and the own timer, if still pending, is returned with `configure revert now` (else Admin waits until no own timer is pending); with the state before proven the result is `reverted` with reason `no time left to write`. During the write session every configuration line is sent only while at least 10 s are left; a line that is not sent ends the write as `change failed`. Before `configure confirm` at least `confirm_margin_seconds` must be left on the same count (`no time left to confirm` otherwise).

**Minimum timer of 2 minutes.** Measured maxima on the four lab images: `configure terminal revert timer` 5.8 s, interactive login 1.6 s (2.9 s with the IOSv banner), an SSH exec read 1.1 s, `show running-config` 6.1 s, a configuration line 1.0 s, `configure confirm` 0.2 s, `configure revert now` 11.0 s. Until the change is written Admin spends about 13 s (installation and three reads). A write session of at most five lines takes about 8 s (budget 20 s); the snapshot, the check account and the final snapshot take about 13 s (budget 20 s); then `confirm_margin_seconds` (15–45 s) must be left. One minute (58.8 s after the drift allowance) is shorter than even 13 + 20 + 20 + 15 = 68 s; two minutes (117.6 s) leave room for the default margin of 45 s (98 s). A device that answers far slower than measured makes Admin stop before the write or before a line, never write without the timer.

**Confirmation and return.** The change runs line by line through `configure terminal` (IOS accepts it while the timer is pending). Confirmation is `configure confirm`, sent only for the own timer; `write memory` runs only when no revert timer is pending, because during a pending timer it saves the unconfirmed state without a warning. When the write or the readback of a normal operation fails (a refused or unsent line, a postcheck or check-account failure or mismatch, too little time to confirm, a final check that differs, an unproven confirmation), Admin returns at once with `configure revert now` from its own session, only while its own timer is pending; the answer must name the own archive (`Rollback Confirmed Change: rolling to:<archive>`) and the timer must be gone afterwards (steps `revert_now_start`, `revert_now_done`). A fresh snapshot equal to the state before then gives `reverted` and `write memory`; another state gives `revert-failed`. Only when `configure revert now` cannot be sent or proven (step `revert_now_unverified`) Admin waits for the expiry. The enrollment self-test is left unconfirmed on purpose and returned by the expiry. `configure revert now` and the expiry replace the **whole** running configuration with the archive: a change of someone else made in the timer window is returned too. IOS XE returns at once, IOS within about 7 seconds after the expiry, during which `show archive config rollback timer` still shows the timer.

**Waiting and recover.** Ordinary expiry handling and `admin recover` of an interrupted operation decide by the state of the timer, never by the clock of the device: Admin reads `show archive config rollback timer` every 10 s (a failed read counts as still pending) until the own timer is no longer pending (`%No Rollback Confirmed Change pending` or a timer without the recorded identity), limited to 980 s on the monotonic clock of Admin (the longest timer of 15 minutes plus grace and slack; then `unknown`). `admin recover` leaves an interrupted operation to the expiry and does not send `configure revert now`. Admin accepts the return only when the timer is no longer pending and a fresh snapshot equals the state before; the log lines `%ARCHIVE_DIFF-5-ROLLBK_CNFMD_CHG_ROLLBACK_START: Start rolling to: <archive>` and `..._CONFIRM` are read as additional evidence only (state `fired`/`disarmed`), because IOL keeps a log buffer of 4096 bytes that a few SSH logins overwrite. Behaviour of a pending timer across a reload was not measured.

**Enrollment timer limit.** When an IOS or IOS XE enrollment waits for native rollback, Admin polls on its monotonic clock. This also applies if the probe fails and an immediate return cannot be verified. The limit runs from the timer request and uses the verified duration in whole minutes plus 60 seconds, up to 960 seconds. Polling, the last timer read, the grace period and verification of the rollback share this limit. After a late rollback, Admin shortens the grace period to allow time for readback. In the IOL-L2 XE 17.18.2 acceptance, the three-minute enrollment completed in 219.3 seconds. An own timer still active at the limit gives `unknown` with `revert_timer_still_active` and the configured time and zone, timer type, minutes and user reported by IOS. An unreadable final timer status or a different pending timer gives `unknown` with `revert_timer_read_failed`. For either result the device stays blocked. Inspect the timer and restore or verify the original configuration before running `admin unblock`. Enrollment becomes `valid` only after the verified duration has elapsed, the device reports no pending timer, and Admin verifies the original configuration.

**The timer belongs to the device.** Any privilege-15 session can confirm, extend (`configure revert timer N`) or start the return (`configure revert now`) of a pending timer, and a second `configure terminal revert timer` is refused with `%Rollback Confirmed Change is already activated on a config`. Admin therefore refuses any pending timer before the write (`rollback_timer_pending`; an own timer of an earlier operation is reported as a leftover safeguard) and sends `configure confirm` and `configure revert now` only for the timer whose installation its own session proved (see above), and only after `show archive config rollback timer` in the same interactive session, right before the command, still shows that timer (else the command is not sent). The check and the command are still not atomic: the timer is global and carries no owner, so another privilege-15 session that confirms the own timer, or starts a new one right after it expired, within that fraction of a second is not detected; nobody else should use `configure` on the device while an operation of Admin runs.

Admin refuses, before any write:

| Code | Refused |
|---|---|
| `archive_not_configured` | the configuration archive is not configured (`show archive`) |
| `rollback_timer_pending` | a pending revert timer of anyone (`show archive config rollback timer` is not `%No Rollback Confirmed Change pending`) |
| `port_management_interface` | the interface that carries the local address of an SSH session of the device (`show tcp brief` with `show ip interface brief`), or an interface in a VRF whose name contains `mgmt` or `management` |
| `port_management_vlan` | a switch port whose access VLAN is the VLAN of that management interface (an SVI `VlanN`), and an access VLAN change into it |
| `port_unsupported_interface` | an interface that is not a physical Ethernet port (subinterface, `Vlan`, `Loopback`, `Port-channel`, `Serial`) |
| `vlan_missing` | an access VLAN that `show vlan id N` does not know: IOS would create it, and a VLAN of the normal range lives in `vlan.dat`, which the rollback does not remove (measured with VLAN 333) |
| `vlan_reserved` | the access VLANs 1002–1005 |
| `port_uplink` | for a change of the admin state (down **or** up) or of the access VLAN: a trunk (`switchport mode trunk`, `switchport trunk ...`), a port that negotiates trunking, or a switch port whose `Administrative Mode` is not `static access` (since 1.0.12 a trunk change of `vlan-membership` is planned with `endpoint_impact`, see [below](#cisco-ios-and-ios-xe-switching-routing-services-and-operational-actions)) |
| `port_lag_member` | the same, a `channel-group` member |
| `port_routed` | the same, a routed switch port (`no switchport`); and an access VLAN on a router image |
| `port_ip_address` | the same, an interface that carries an IPv4 address itself or on a subinterface (on a router an addressed interface is in use) |
| `port_lldp_neighbor` | the same, a port with a neighbor in `show lldp neighbors` or `show cdp neighbors`, unless `endpoint_impact` names the port (since 1.0.12) |
| `port_learned_mac` | the same on a switch, a port with learned MAC addresses (`show mac address-table interface N`), unless `endpoint_impact` names the port (since 1.0.12) |
| `port_usage_unreadable` | an answer of these reads that is not recognised, or a management interface that cannot be identified |

An interface that is not in the running configuration is refused too (IOS answers `% Invalid input`). A description change of a trunk port is allowed; the description alone gets only the management checks. Unsaved changes of someone else (`show archive config differences nvram:startup-config system:running-config` names another difference than the permanent self-signed certificate `crypto pki certificate chain TP-self-signed-...` of IOS XE) are refused, because Admin saves the configuration after its change. Enrollment (`admin enroll --device D --probe GigabitEthernet0/2`) sets the description of the probe interface to `netops-enroll-<hex>` and lets the revert timer return it.

**End-to-end run.** On 2026-11-16 (02:08–03:12 UTC) a locally built image of the development source `3dd813e` passed the operator command line scenarios on all four lab nodes (IOSv Gi0/2, IOSvL2 Gi1/0, IOL XE Et0/2, IOL-L2 XE Et0/1; `safeguard_seconds` 120): `doctor`, enrollment self-test (`reverted` by the revert timer), description preview, apply with `--expect-plan-sha256`, undo preview and undo, `no shutdown` and `shutdown`, SIGKILL of the Admin process right after the change followed by `admin recover` (`reverted` after the timer expired), on both switches access VLAN 10 and its undo (`switchport access vlan 1`), all `confirmed` and read back by the separate privilege-1 check account; refusals without a write: VLAN 3999 (`vlan_missing`), VLAN 99 and the management port (`port_management_vlan`), the management interface of the routers (`port_management_interface`). The running configuration, the test ports, `show vlan brief`, startup = running and no pending timer were the same after the run as before. On IOL-L2 XE the management address was unreachable twice during the run for several minutes (once right after an admin up, once during reads only); Admin then recorded `unknown` (`check identity unavailable`, no confirmation) and blocked the device, the revert timer returned the port, and after the investigation and `admin unblock` the same admin up and down passed. The MCP tools were not called in this run; they use the same preview and apply path. Not measured: a pending timer across a reload, `configure terminal revert timer idle`, and other images or releases than the four above.

## Cisco IOS and IOS XE switching, routing, services and operational actions

Since 1.0.12 Admin changes the IOS and IOS XE tables below through the path of the previous section: privilege-15 write account, privilege-1 check account, `configure terminal revert timer` as the safeguard, the change line by line, readback, `configure confirm` and `write memory` (exceptions below). `admin undo` (MCP `admin_undo_preview`) returns a confirmed change. The tested versions are the four lab images of the previous section; each table lists the images it was measured on. Another release is not refused because it is untested: the plan carries `firmware_support` with status `untested` ([MCP tools](#mcp-tools)). The configured `firmware` must still equal the software version parsed from `show version`, and a device with unsaved changes of someone else is still refused (except for the IOS XE service changes and the save below).

**`endpoint_impact`.** A change of an object in use needs `endpoint_impact` naming the key of the request (MCP argument of `admin_preview` and `admin_apply`, the same value in both), after the person accepted that clients, phones or access points lose traffic. On IOS and IOS XE it is needed for an admin state or VLAN membership change of a port with an LLDP or CDP neighbor or with learned MAC addresses (otherwise `port_lldp_neighbor`, `port_learned_mac`), for every change of the port mode and every membership change of a port that is or becomes a trunk, also on an unused port (`endpoint_impact_required` otherwise), for a bounce of a connected port, for a permanent PoE setting on an uplink or on a port that is not static access (`port_uplink` otherwise), on IOS XE for a bounce or PoE change of an active port, for an existing subinterface whose parent is up/up, for an ACL change that reaches an interface that is up, for a change of an active DHCP pool or relay, for removing the last NTP, syslog or DNS target, and for every batch step on an active port. Management and port-channel protection cannot be waived.

**Approved preview.** Every apply on IOS and IOS XE - every table (interface, VLAN, static route, L3 interface, EtherChannel, ACL, DHCP, services and the others), a bounce, a PoE cycle, a save, a clear and a batch - needs `expected_plan_sha256` (CLI `--expect-plan-sha256`) from the approved preview; otherwise it is refused (`plan_changed`, for a save `ios_save_preview_required`, for a clear `clear_preview_required`) before the device is contacted. The permanent PoE mode profile has no live measurement.


### Tables

| Table | Key | Operations | Attributes | Measured on |
|---|---|---|---|---|
| `interface` | interface name | update | as in the previous section | all four images |
| `vlan` | VLAN number | create, update, delete | `name` (1–32 letters, digits, `_`, `-`) | IOSvL2, IOL-L2 XE |
| `vlan-membership` | interface name | update | `mode` (`access`, `trunk`, `dynamic auto`), `access-vlan`, `trunk-encapsulation` (`dot1q`, `negotiate`; trunk mode needs `dot1q` in the resulting configuration), `allowed-vlans` (`all`, `none` or a list), `native-vlan`, `voice-vlan` (number or `none`) | IOSvL2, IOL-L2 XE |
| `etherchannel-member` | physical port | create, update, delete | `channel-group` (1–255), `mode` (`active`, `passive`) | IOSvL2, IOL-L2 XE |
| `l3-interface` | `LoopbackN` or a physical Ethernet subinterface `IF.N`; on classic IOS also `VlanN` where the device supports SVIs | create, update, delete | `description`, `admin-state`, `ipv4-address`, `ipv6-address`, `encapsulation` (dot1Q VLAN, subinterface only, on create), `vrf` (on create) | IOSv, IOSvL2, IOL XE |
| `static-route` | `[vrf:NAME:]PREFIX` (IPv4 or IPv6) | create, update, delete | `next-hop` (required), `distance` | IOSv, IOSvL2, IOL XE |
| `ip-access-list` | `ipv4:NAME` or `ipv6:NAME` | create, update, delete | `rules` (numbered rules separated by commas; an update changes only the named sequences) | IOSv, IOL XE |
| `interface-access-group` | `INTERFACE:ipv4\|ipv6:in\|out` (Ethernet, subinterface or `VlanN`; on IOS XE also `Port-channelN`) | update | `acl` (`ip access-group` or `ipv6 traffic-filter`; `null` detaches it) | IOSv, IOL XE |
| `dhcp-pool` | pool name | create, update, delete | `network` (required), `default-router`, `dns-server` (up to 8 addresses each) | IOSv, IOL XE |
| `dhcp-reservation` | pool name | create, update, delete | `host` (`ADDRESS MASK`, required), `hardware-address` or `client-identifier` | IOSv, IOL XE |
| `dhcp-exclusion` | `ADDRESS` or `FIRST-LAST` | create, delete | (`ip dhcp excluded-address`) | IOSv, IOL XE |
| `dhcp-relay` | `INTERFACE:SERVER` | create, delete | (`ip helper-address SERVER`) | IOSv, IOL XE |
| `ntp-server` | IPv4 address | create, delete | (`ntp server`) | IOSv, IOL XE |
| `syslog-host` | IPv4 address | create, delete | (`logging host`) | IOSv, IOL XE |
| `static-host` | host name | create, update, delete | `address` (`ip host NAME ADDRESS`) | IOSv, IOL XE |
| `system-services` | `system-services` | update | `ntp-source`, `logging-source` (interface names), `trap` (`logging trap`), `timezone` (`NAME OFFSET [MINUTES]`, `clock timezone`), `domain-name`, `name-servers` (up to 6 addresses, ordered) | IOSv, IOL XE |
| `inline-power` | interface name | update | `mode` (`auto`, `never`, `static`), `max-milliwatts` (`power inline MODE [max N]`) | none, see below; **automated tests only** ([list](#live-verification-of-admin-profiles)) |
| `startup-config` | `startup-config` | save | none, see below | IOSv, IOL-L2 XE |

Complete `admin_preview` arguments, one example per group (`ios-a` is a router, `sw-a` a switch; `admin_apply` takes the same arguments and the `expected_plan_sha256` of the approved preview, see [MCP tools](#mcp-tools)):

~~~json
{"device": "sw-a", "table": "vlan-membership", "op": "update", "key": "GigabitEthernet0/3", "changes": {"mode": "trunk", "trunk-encapsulation": "dot1q", "allowed-vlans": "10,20"}, "endpoint_impact": "GigabitEthernet0/3", "reason": "uplink", "user_request": "Make Gi0/3 a trunk with VLANs 10 and 20.", "request_id": "ios-trunk-0001"}
{"device": "sw-a", "table": "etherchannel-member", "op": "create", "key": "GigabitEthernet1/1", "changes": {"channel-group": 3, "mode": "active"}, "reason": "second uplink", "user_request": "Add Gi1/1 to channel group 3 with LACP.", "request_id": "ios-lag-0001"}
{"device": "ios-a", "table": "static-route", "op": "create", "key": "198.51.100.0/24", "changes": {"next-hop": "192.0.2.1"}, "reason": "lab network", "user_request": "Route 198.51.100.0/24 via 192.0.2.1.", "request_id": "ios-route-0001"}
{"device": "ios-a", "table": "l3-interface", "op": "create", "key": "Loopback10", "changes": {"ipv4-address": "192.0.2.10/32"}, "reason": "router ID", "user_request": "Create Loopback10 with 192.0.2.10/32.", "request_id": "ios-lo10-0001"}
{"device": "ios-a", "table": "ip-access-list", "op": "create", "key": "ipv4:NETOPS-IN", "changes": {"rules": "10 permit tcp any host 192.0.2.10 eq 443, 20 deny ip any any"}, "reason": "web only", "user_request": "Create the list NETOPS-IN.", "request_id": "ios-acl-0001"}
{"device": "ios-a", "table": "dhcp-pool", "op": "create", "key": "LAB20", "changes": {"network": "192.0.2.0/24", "default-router": "192.0.2.1"}, "reason": "lab clients", "user_request": "Serve DHCP on 192.0.2.0/24.", "request_id": "ios-dhcp-0001"}
{"device": "ios-a", "table": "ntp-server", "op": "create", "key": "192.0.2.123", "changes": {}, "reason": "time source", "user_request": "Add NTP server 192.0.2.123.", "request_id": "ios-ntp-0001"}
{"device": "ios-a", "table": "startup-config", "op": "save", "key": "startup-config", "changes": {}, "reason": "keep the reviewed changes", "user_request": "Save the running configuration.", "request_id": "ios-save-0001"}
{"device": "sw-a", "table": "fdb", "op": "clear", "key": "0050.7966.6801", "changes": {}, "endpoint_impact": "0050.7966.6801", "reason": "moved host", "user_request": "Clear MAC 0050.7966.6801.", "request_id": "ios-clear-0001"}
{"device": "sw-a", "table": "port-bounce", "op": "update", "key": "GigabitEthernet0/2", "changes": {"admin-state": "disabled"}, "endpoint_impact": "GigabitEthernet0/2", "reason": "stuck client", "user_request": "Bounce Gi0/2.", "request_id": "ios-bounce-0001"}
{"device": "sw-a", "table": "batch", "op": "update", "key": "batch", "changes": [{"table": "vlan", "op": "create", "key": "30", "changes": {"name": "VOICE"}}, {"table": "vlan-membership", "op": "update", "key": "GigabitEthernet0/2", "changes": {"access-vlan": 30}, "endpoint_impact": "GigabitEthernet0/2"}], "reason": "voice VLAN", "user_request": "Create VLAN 30 and move Gi0/2 to it.", "request_id": "ios-batch-0001"}
~~~

**VLANs and ports.** A VLAN lives in `vlan.dat`, which the archive rollback does not return; Admin therefore returns an unverified VLAN create, rename or delete by compensation in the same run, and the preview names this return mechanism. After a loss of the Admin process or the management path run `admin recover`. VLANs 1 and 1002–1005, a VLAN of the management interface, a VLAN that a port, trunk or SVI names explicitly and a VLAN with learned MAC addresses are not deleted (a trunk with `allowed vlan all` does not count). An extended VLAN in a batch needs VTP transparent mode (`action_unsupported` otherwise). A trunk keeps its management VLAN; a new allowed, native, voice or access VLAN must exist (`vlan_missing`). An EtherChannel member must be a static access port in the VLAN of the channel: a free port in the default `dynamic auto` mode is refused with `port_uplink` (set `mode` `access` first), and a member in use is refused with `port_lag_active`. Removing the last member keeps the existing port-channel; only the undo of the operation that created it removes it.

**Routing and L3 interfaces.** A new SVI (classic IOS only) needs its VLAN; a route, SVI, loopback or subinterface on the management path, an overlapping address and an SVI whose VLAN has learned MAC addresses (`port_learned_mac`) are refused. `vrf` and `encapsulation` are set only on create. The delete of an SVI is refused when its values would not be valid for a create, so its undo can restore it.

**ACL.** Rules are compared as the device stores them. IOS 15.9 renumbers IPv4 ACL rules to 10, 20, 30 when the revert timer returns the configuration (measured); the preview says so when the list uses other numbers, such a return is reported as a difference and is not saved, while `admin undo` restores the numbers exactly. A list that is still referenced is not deleted (`ios_acl_in_use`), an attachment needs an existing list (`ios_acl_undefined`), the VTY `access-class` must keep the open SSH sessions permitted, and rules outside the profile are refused (`ios_acl_unsupported`); unreadable answers are `ios_acl_readback_unreadable` and `ios_acl_read_timeout`. A change of the list contents and of its attachment by someone else between the checks and the write is not detected.

**DHCP.** Pools, reservations, exclusions and relay addresses are separate objects. A relay or pool on the management interface, a protected interface and an active pool or relay without `endpoint_impact` are refused; unreadable answers are `ios_dhcp_readback_unreadable` and `ios_dhcp_read_timeout`.

**NTP, syslog, DNS.** Removing the last NTP server, syslog host or name server needs `endpoint_impact`; a source interface must exist and must not be the management interface or protected. On IOS XE these changes, and a batch that contains them, change only the running configuration: the operation ends with the step `running_configuration_only`, unsaved changes of someone else do not refuse it, and the save below stores it. On IOS they are saved like every other change. Unreadable answers: `ios_service_read_unreadable`, `ios_service_read_timeout`.

### Save of the running configuration

A save (`table` and `key` `startup-config`, `op` `save`, `changes` `{}`, plus the common arguments shown in the examples above) saves the running configuration with `write memory`, also every unsaved change of someone else, and **cannot be undone** (`undo_not_applicable`). The preview shows a diff that Admin builds from `show startup-config` and the running configuration, with secrets masked (EEM applets are shown as opaque, because they can hold any command and secret); its `plan_sha256` binds both configurations. Apply needs that hash (`ios_save_preview_required`), compares both snapshots again and verifies the saved state. Unreadable answers: `ios_save_diff_unreadable`, `ios_save_read_timeout`. The comparison and `write memory` are separate device operations: a change of someone else in that interval can be saved before the final readback detects the mismatch; Admin then reports `unknown` and has no save undo. Measured live: preview, refusal of a stale approval and a confirmed save on IOSv 15.9(3)M12 and IOL-L2 XE 17.18.2; preview on IOL XE 17.18.2.

### Port bounce, PoE mode and PoE cycle

The operator commands are `admin port-bounce` and `admin poe-cycle`. MCP accepts `port-bounce` or `poe-cycle` with `op: update`, `changes: {"admin-state": "disabled"}` and the full port name. Bounce sends `shutdown` then `no shutdown`. A PoE cycle sends `power inline never` then the original `power inline` mode and limit, using `power inline auto` if the original mode was implicit. Both actions hold for five seconds after observing the off state. Admin waits up to 20 seconds for a previously connected link or up to 30 seconds for PoE to return. Live acceptance confirmed the bounce on IOL-L2 XE 17.18.2 and verified the PoE capability refusal. On IOSvL2 15.2(20200924:215240), the native revert timer reverted the enrollment probe and Admin confirmed a bounce of an unused access port after a reload cleared one hung rollback. IOSv 15.9(3)M12 is a router without switchports. Admin verified `poe_not_capable` on an unused routed port. In the virtual lab, IOSv booted with an added adapter but did not load its stored RSA host key. The test inventory trusted a temporary in-memory key for that run.

See [endpoint checks for port maintenance](#endpoint-checks-for-port-maintenance). A numeric voice VLAN is checked as tagged. IOS and IOS XE protect EtherChannel members and management paths. The permanent `inline-power` profile has its own undo and no live measurement. See [one-shot port action recovery](#one-shot-port-action-recovery).

### Targeted clear

`op` `clear` removes one operational entry, changes no configuration and **cannot be undone** (`undo_not_applicable`). Apply needs the approved preview hash.

| Table | Key and `changes` | Command | Tested versions |
|---|---|---|---|
| `port-counters` | interface, `{}` | `clear counters IF` | IOSv 15.9(3)M12, IOS XE 17.18.2 |
| `fdb` | one dynamic MAC address, or `port:IF`; `{}` | `clear mac address-table dynamic address MAC` or `... interface IF` | IOSvL2 15.2(20200924:215240) |
| `iparp` | one IPv4 address; optional `vrf` | `clear arp-cache [vrf V] ADDRESS` | IOS XE 17.18.2 |
| `neighbor-discovery` | one IPv6 address; `vrf` or `interface` (exactly one) | `clear ipv6 neighbors vrf V ADDRESS` or `clear ipv6 neighbors IF ADDRESS` | none |
| `wireless-client` (IOS XE Catalyst 9800 only) | one client MAC, `{}`; `endpoint_impact` must name the MAC | `wireless client mac-address MAC deauthenticate` | IOS XE 17.3.5b, automated tests only |

An active IOS XE clear (counters of a port that is up, a learned dynamic entry) requires `endpoint_impact` set to the request key, also `port:IF`; the Catalyst 9800 deauthentication always requires it, and the IOL limits below still apply. The check account reads the entry before and after; the result is `confirmed` only with proof of the effect (a new `Last clearing` time, not one that only aged; the entry gone or learned again), otherwise `unknown`, which blocks the device; on IOS XE a complete readback that does not prove the effect, with the configuration unchanged, ends `unknown` (`clear readback mismatch`) without a block, because there is nothing to restore. Refused: a target outside the identified device (`clear_scope_unverified`), a protected or management interface or VLAN (`clear_protected_target`), an invalid target (`clear_invalid_target`), a command the device refuses (`clear_command_refused`) and unreadable or slow reads (`clear_readback_unreadable`, `clear_read_timeout`, `wireless_client_read_timeout`). Limits of the IOL lab images: the IOS XE IOL images have no verified per-address IPv6 neighbor clear, so `neighbor-discovery` is refused there before any command (`iosxe_iol_nd_clear_unsupported`); on IOL-L2 XE `clear mac address-table dynamic interface` was accepted but left the entry, so a `port:` MAC clear is refused there (`iosxe_iol_mac_port_clear_unsupported`; select the MAC address instead). Measured live: counters on IOSv and IOL XE, ARP on IOL XE, a MAC address on IOSvL2 and on IOL-L2 XE (by address; IOL-L2 XE is not listed as a tested version of `fdb`). The Catalyst 9800 deauthentication and the IPv6 neighbor clear are covered by automated tests only.

### Related changes as one batch

`table` `batch` (see [MCP tools](#mcp-tools)) runs 2–32 steps of the tables above in order under one revert timer, with one preview, one `plan_sha256` and one undo; each step is checked and read back, and when a later step fails the earlier steps are returned and the result names each step. `endpoint_impact` is needed for every step on an active port. Unreadable or slow reads of a batch are `ios_batch_read_unreadable` and `ios_batch_read_timeout`. Measured live on IOSv and IOSvL2, and on IOL XE and IOL-L2 XE 17.18.2: a confirmed batch with readback and undo, and a failing second step that returned the first.

### Exec banner after a return (classic IOS)

On classic IOS, when Admin has proved the return of its own archive (a return at once or by the timer, during an operation or the enrollment self-test) and the configuration that had a `banner exec` before has none afterwards, the result is `unknown` with the reason code `exec_banner_lost` and the device is blocked; enrollment then issues no valid enrollment. Admin writes nothing more in that case: restore the banner by hand, run `admin unblock`, then repeat the operation or the enrollment (the reason text says the same). In the lab the native timer, `configure revert now` and `configure replace` kept the banner; the loss was reproduced only by removing the banner by hand after the return (measured on IOSvL2).

### Encrypted backup

`admin backup-ios` (IOS) and `admin backup-xe` (IOS XE) take `--host`, `--login` (an account allowed to read the running configuration), `--ssh-sha256 SHA256:...`, `--directory` (private, outside a Git worktree), optional `--port`, `--legacy-ssh` (`rsa-sha1`, `rsa-sha1-dh14`) and `--keep` (default 7). Without `--confirm` they print a preview with `plan_sha256`; with `--confirm PLAN_SHA256` they read `NETOPS_BACKUP_KEY` and `NETOPS_BACKUP_PASSWORD` from the environment and store an encrypted backup. `admin backup-ios-status` and `admin backup-xe-status` (`--host`, `--directory`) authenticate and report the last backup; `admin backup-unseal --platform ios|xe --input FILE --output FILE` writes a private restore file. Admin does not restore an IOS backup.

## Cisco port and VLAN settings

IOS, IOS XE and NX-OS support seven `update` profiles for individual physical ports and VLANs. Use
`admin_preview`, review the commands and rollback evidence, then pass the preview's `plan_sha256` as
`expected_plan_sha256` to `admin_apply`. A CLI apply uses `--expect-plan-sha256`. Each change runs
under the IOS revert timer or the NX-OS scheduled checkpoint. `admin_undo_preview` shows the
commands that return the previous configured values.

| Profile | Key | Attributes |
| --- | --- | --- |
| `link-profile` | Physical Layer 2 access port | `speed` in Mbit/s as a string, `duplex` on IOS and IOS XE, and `mtu` in bytes |
| `routed-link-profile` | Physical routed port | Same link attributes, with the routed-mode and management-path checks |
| `l2-guard` | Physical Layer 2 access port | `edge` (`enabled` or `disabled`, subject to the NX-OS restrictions below), `bpdu-guard` (`enable` or `disable`), `stp-guard` (`root` or `loop`), UDLD settings, and `broadcast`, `multicast` and `unicast` storm percentages |
| `stp-vlan-priority` | Existing VLAN ID | Bridge `priority` from 0 to 61440 in steps of 4096 |
| `port-discovery` | Physical Layer 2 access port | `lldp-transmit`, `lldp-receive` and `cdp` (`enabled` or `disabled`) |
| `l2-trust` | Physical Layer 2 access port | `dhcp-snooping-trust`, `arp-inspection-trust` (`enabled`) |
| `l2-vlan-security` | Existing VLAN ID | `dhcp-snooping`, `arp-inspection` (`enabled`) |

Send only attributes you want to change. JSON `null` removes the selected override and returns
that field to the device default. For discovery, `enabled` also returns the port to its enabled
default. The discovery protocol must be running globally. Configure DHCP snooping globally
before selecting a VLAN, and establish DHCP bindings and the trusted DHCP server path before
enabling ARP inspection. Enabling or removing both VLAN protections orders the commands so
that DHCP snooping is present whenever ARP inspection is enabled. A single-VLAN update can
split a configured VLAN range while preserving settings on the other VLANs.

IOS and IOS XE accept one storm percentage or a space-separated rising and falling pair such
as `"10 8"`. NX-OS uses one percentage per traffic type. The IOS and IOS XE UDLD values are
`enable`, `disable` and `aggressive`. On NX-OS, `udld-aggressive` accepts `enabled` or `null`
when the UDLD feature is enabled. Admin refuses changes to per-port UDLD enablement and
changes that set or replace an explicit `edge=disabled` (normal port type). NX-OS can omit
these settings from running-config when they match defaults, which prevents verifying
both the change and its undo. STP VLAN priority on classic IOS requires a running per-VLAN spanning-tree instance. IOS XE and NX-OS can set the priority on an existing, unprotected VLAN before the instance is active when the targeted read explicitly identifies the inactive instance and its configuration can be verified.

Admin refuses protected interfaces, aggregate members, management VLANs and ports whose use
cannot be established. NX-OS requires the Admin connection through `mgmt0` in the management
VRF for these profiles. An active eligible port or a VLAN-wide change requires
`endpoint_impact` equal to the request key. Every port profile, including `l2-trust`, refuses
trunks and ports with a discovered LLDP or CDP neighbor. An access port must have at most
one learned MAC address and a connected one must have exactly one. A phone and a PC on
the same port with two learned MAC addresses across the data and voice VLANs are refused
because Admin cannot establish a single endpoint. On IOS and IOS XE, an active routed port
may carry in-band management traffic and is refused.

Speed and duplex depend on the capabilities reported by the interface. An explicit speed
of 1 Gbit/s or higher with half duplex is an invalid request. MTU uses the interface command
`mtu`. Preview refuses an ineligible port or an invalid request. On switches that only offer a
global MTU, such as the Catalyst 2960, preview may still succeed and the device refuses the
interface command during apply. The safeguard then returns the change. The profile only
issues interface commands for MTU, so global `system mtu` is outside its scope. An active
link that drops after a speed or duplex change is checked again for up to 12 seconds
while leaving the safeguard's confirmation margin available. If the link fails to return or reported MTU,
speed or duplex disagrees, the safeguard returns the change.
[Cisco Catalyst 2960 MTU command reference](https://www.cisco.com/c/en/us/td/docs/switches/lan/catalyst2960/software/release/15-0_2_se/command_reference/b_2960_15_0_2se_cr/cli3.html)

The separate check account needs the scoped interface configuration read
`show running-config interface PORT` and, for VLAN profiles, the filtered configuration
read shown in the device queries. On NX-OS the filter is one double-quoted regular
expression, including the spaces in the configuration prefixes.
[Cisco NX-OS CLI filtering](https://www.cisco.com/c/en/us/td/docs/switches/datacenter/nexus9000/sw/93x/fundamentals/configuration/guide/b-cisco-nexus-9000-series-nx-os-fundamentals-configuration-guide-93x/b-cisco-nexus-9000-nx-os-fundamentals-configuration-guide-93x_chapter_0110.html), [Cisco example of a quoted filter](https://www.cisco.com/c/en/us/td/docs/switches/datacenter/nexus9000/sw/92x/system-management/b-cisco-nexus-9000-series-nx-os-system-management-configuration-guide-92x.pdf#page=167)

Give the check account access to those reads through its
read-only authorization policy. Link profiles also use the operational `show interface PORT`
(NX-OS) or `show interfaces PORT` (IOS and IOS XE) to check negotiated settings and link state.
The write account's full snapshot verifies that configuration outside the selected object
matches the approved plan. These Cisco profiles have automated test coverage. Live
qualification depends on the platform and physical interface capabilities.

### NX-OS link, VLAN and management profile behavior

- On the Nexus 9000v, a Layer 2 port accepts MTU 1500 or the value of `system jumbomtu`. Preview reads the configured jumbo value when the request uses a different MTU. Routed Ethernet uses the separate `routed-link-profile`.
- NX-OS can configure per-VLAN spanning-tree priority before the VLAN has an operational spanning-tree instance. Admin still verifies the VLAN, its access membership, the trunk exclusions and the management path.
- Profiles that read running configuration through the check account require the `network-admin` role on the measured NX-OS release. `network-operator` has the operational reads used by the basic interface profiles.
- On the measured release, the default VTY idle timeout is 30 minutes and the default AAA login method is `local`. NX-OS omits these defaults from ordinary running configuration.
- When NX-OS synchronizes local and SNMP users, a created local account has a paired SNMP user. Admin checks both identities after creation and checks that both disappear on undo. Updates and standalone deletions of synchronized local users require disabling synchronization first.

## Cisco NX-OS interface description, admin state and access VLAN

Platform `nxos`, measured only on a Nexus 9000v (N9K-C9300v, virtual) with NX-OS 9.3(12) in the GNS3 lab (2026-11-16); the profiles list `9.3(12)` as the tested version. Since 1.0.12 another NX-OS release is not refused: preview, apply and status carry `firmware_support` with status `untested` ([MCP tools](#mcp-tools)). A physical Nexus 9000 is not verified. Tables (`update` only, CLI and MCP `admin_preview`/`admin_apply`/`admin_undo_preview`, operator `admin undo`):

| Table | Attribute | Device lines | Read-back of the check account |
|---|---|---|---|
| `interface` | `description` (text, at most 64 characters) | `description TEXT` / `no description` | `show interface description` (the row of the port) |
| `interface` | `admin-state` (`enabled`/`disabled`) | `no shutdown` / `shutdown` | `show interface N status` (`disabled`) |
| `vlan-membership` | `access-vlan` (1–4094, default 1) | `switchport access vlan N` / `no switchport access vlan` | `show interface N switchport` (`Access Mode VLAN`) |

The key is the full interface name, for example `Ethernet1/48`. Example: `{"table": "interface", "op": "update", "key": "Ethernet1/48", "changes": {"description": "netops-test"}}`.

**Accounts and roles.** The write account (measured with role `network-admin`) reads the running configuration with one SSH exec command (`show running-config`; NX-OS prints no closing `end`, so a snapshot without its header or without `interface mgmt0`, `line vty` and `boot nxos` is refused as cut off) and runs the change, the safeguard and the save in interactive sessions without `enable`. The check account (measured with role `network-operator`) is really read-only on NX-OS: it may not read `show running-config` or `show scheduler`, so Admin reads its state only from `show interface N status`, `show interface description` and `show interface N switchport`. The device entry needs `accounts` (the `username` lines of the running configuration) and the SSH profile `legacy_ssh: "rsa-sha1"` when the switch offers only an RSA host key with SHA-1 signatures (the lab node does). Set `audit_policy` to enable [port protection](#one-shot-port-protection-policy) for one-shot actions. A least-privilege custom role for the write account was not measured.

**Precondition `feature scheduler`.** NX-OS 9.3(12) has neither a commit timer nor an EEM timer event; the only timed return that runs without the Admin session is a one-time job of `feature scheduler`. The administrator of the switch enables it once (`configure terminal`, `feature scheduler`, `end`, `copy running-config startup-config`) and leaves it enabled. Admin never enables or disables it: every `no feature scheduler` creates a system checkpoint and evicts the oldest of the five system checkpoints (measured). Without it every change is refused with `scheduler_feature_disabled`, and `admin doctor` reports it in `device prechecks`.

**Safeguard and return.** Before the change Admin installs, in one interactive session: `checkpoint netops-<12 hex>`, the scheduler job `netops-<id>` with `rollback running-config checkpoint netops-<id> atomic`, the scheduler schedule `netops-<id>` with `job name netops-<id>` and `time start +M`, then `no checkpoint netops-<id>` and `checkpoint netops-<id>` again (the checkpoint now holds the job and the schedule, so the rollback never has to delete the running job; a job created after its checkpoint makes the rollback fail and blocks the scheduler until `no feature scheduler`, measured), and `copy running-config bootflash:netops-<id>-pred.cfg`. Admin verifies the job, the schedule, the checkpoint (`show diff rollback-patch running-config checkpoint netops-<id>` must be empty), the file and the lead of the schedule before it writes the change. The schedule has a granularity of one minute: `time start +M` starts at the next whole minute plus M−1 minutes, so the real delay is between M−1 and M minutes; Admin takes M = ceil(`safeguard_seconds` / 60) + 1. The change runs line by line through `configure terminal` (`configure session` offers neither `description`, `shutdown` nor `switchport` under an interface on 9.3(12)). Confirmation deletes the schedule, then the job, then the checkpoint and the file; `copy running-config startup-config` runs only after it, and `show running-config diff` must then be empty. The operation records `safeguard.fire_at` as `device scheduler job`; `safeguard.device_time` is the time of the job as the switch shows it (information only).

**Own objects only.** The name `netops-<id>` must be free of every checkpoint, job, schedule and file right before the installation; otherwise nothing is installed (a foreign object of that name is left alone, the operation ends `unknown` with `safeguard not verified` and the device is blocked). An object is Admin's own only when the line that creates it was answered without an error in Admin's own session: Admin notes that line by line in `safeguard.own` (and the phase of the installation in `safeguard.phase`) and the journal saves each note at once. Every removal (confirmation, cleanup after the run, an unverified or interrupted installation, `admin recover`) touches only own objects; the name derived from the change ID is never enough. Limit: NX-OS enters an existing scheduler job of the same name without a message (not measured otherwise), so a job created by someone else in the seconds between the name check and the own `scheduler job name` line cannot be told apart.

**Protection during the whole change.** Admin never reads the device clock. The job runs at least M−1 minutes after the switch took `time start +M`; Admin counts that on its monotonic clock from the moment before the installation started, 2 % shorter for the drift of the device clock, and never longer than the lead the switch itself shows (the time of the schedule less the creation time of the checkpoint, both in `show` output of the switch; a lead that does not fit `time start +M` is `safeguard not verified`). Right before the change is written the own schedule must still be pending (`show scheduler schedule name netops-<id>`) and at least 60 s plus `confirm_margin_seconds` must be left (20 s for the write session, 40 s for the readback); otherwise nothing is written (step `change_not_written`, reason `no time left to write`) and the safeguard is removed. Every configuration line is sent only while at least 15 s are left (a line that is not sent ends the write as `change failed`), and `confirm_margin_seconds` must be left before the confirmation. With the default margin of 45 s this needs `safeguard_seconds` of at least 180 (M = 4, 176 s of protection; the installation takes about 10–20 s of it).

**Return.** When the job runs, NX-OS rolls the **whole** running configuration back to the checkpoint about 3 s after the minute (measured 6–9 s): a change of someone else made in the window is returned too. A change that Admin itself finds unverified (failed write, failed read-back of the check account, prediction mismatch, too little time to confirm) is returned at once, without waiting for the minute of the job: `configure replace bootflash:netops-<id>-pred.cfg` (measured `Success`, the access VLAN included; steps `revert_now_start`, `revert_now_done`), sent only while at least 60 s of the protection are left and never while a rollback runs. Only when the snapshot then shows the object in its state before is the safeguard removed; otherwise (and with less than 60 s left, step `revert_now_skipped`) Admin waits for the job. Waiting and `admin recover` decide by the state of the scheduler, never by the device clock: Admin reads `show scheduler schedule name netops-<id>` every 10 s until the job has run to its end (the schedule shows an execution, `show rollback log verify` shows no running rollback, and `show scheduler logfile` or `show rollback log exec` names the job) or the schedule is gone, limited to 980 s on its monotonic clock (then `unknown`). It accepts the return only with a snapshot equal to the state before; when the object is still changed after the run (a line that arrived late, or a change of someone else after the return; step `expiry_not_returned`), the same `configure replace` of the own file is tried before the result is given up. Then it removes the job, the schedule (NX-OS refuses that for a while after the run; repeated every 20 s for up to 5 minutes while the switch answers `schedule in progress`), the checkpoint and the file. The enrollment self-test and `admin recover` of an interrupted change always wait for the job. `configure replace ... commit-timeout` is not used: its automatic return left a changed access VLAN in place and always reported `Failed` (measured). Behaviour of a pending job across a reload of the switch was not measured.

**Interrupted or unverified installation.** As long as the change was not sent (no step `change_start`), the safeguard is removed at once, by the operation itself (installation not verified) or by `admin recover` (step `installation_interrupted` with the phase): a pending own schedule first, so its job can no longer start, then the own job, checkpoint and file; the result is `reverted` with reason `safeguard not verified` or `interrupted`. This also covers the dangerous phase between `time start +M` and the second `checkpoint netops-<id>`, in which the job is armed while its checkpoint does not hold it yet: run in time, recover deletes the schedule and the job before the job starts. What Admin cannot do, and reports as `unknown` (reason `interrupted safeguard installation; manual cleanup needed`, the device blocked, the objects left in the step `safeguard_removal_unverified` and the manual procedure in `safeguard.manual_cleanup` of the operation, shown by `admin status`): remove an object whose creating line was sent but whose answer never reached Admin (it is not proven own), and recover a job of that phase that has already run, because it stays `schedule in progress` and only `no feature scheduler` removes it. Admin never sends `no feature scheduler`; that is a decision of the switch administrator (it creates a system checkpoint and evicts the oldest one), after which `feature scheduler` must be enabled again. The manual procedure, after checking that the objects are not someone else's: `configure terminal` / `no scheduler schedule name netops-<id>` / `no scheduler job name netops-<id>` / `end` / `no checkpoint netops-<id>` / `delete bootflash:netops-<id>-pred.cfg no-prompt` / `copy running-config startup-config`, then `admin unblock`.

Admin refuses, before any write:

| Code | Refused |
|---|---|
| `port_management_interface` | `mgmt0` (NX-OS would accept `description` and `shutdown` there) |
| `port_unsupported_interface` | an interface that is not `EthernetX/Y` (loopback, VLAN interface, port-channel) |
| `vlan_missing` | an access VLAN that is not in the running configuration or not in `show vlan id N` (NX-OS would accept it silently and leave the port `inactive`) |
| `vlan_reserved` | an access VLAN 3968–4094 (reserved on NX-OS) |
| `port_uplink` | for a change of the admin state (down **or** up) or of the access VLAN: a trunk (`switchport mode trunk`, `switchport trunk ...` or a port listed in `show interface trunk`) or a port whose operational mode is not `access` (since 1.0.12 a mode or trunk change of an idle port is planned with `endpoint_impact`, see [below](#cisco-nx-os-vlans-ports-port-channels-vpc-routing-acl-and-services)) |
| `port_lag_member` | the same, a `channel-group` member |
| `port_routed` | the same, a routed port (`no switchport`, or `Switchport: Disabled`) |
| `port_learned_mac` | an admin state change (down or up) or an access VLAN change of a port with learned MAC addresses (`show mac address-table interface N`), unless `endpoint_impact` names the port (since 1.0.12) |
| `port_lldp_neighbor` | the same, a port with an LLDP neighbor (only an addition: the measured uplink had no LLDP neighbor, so the trunk check carries the uplink protection) |
| `scheduler_feature_disabled` | `feature scheduler` is not enabled |
| `foreign_config_session` | an open configuration session (`show configuration session summary`) |
| `rollback_in_progress` | a rollback or configure replace that has started and not ended (`show rollback log verify`) |

An interface that is not in the running configuration is refused too. Unsaved changes (`show running-config diff` not empty; the return would roll them back) and any leftover `netops-` checkpoint, scheduler job or schedule or `bootflash:netops-*` file are refused. Admin up gets the same checks as admin down; a description change of a trunk port is allowed. Enrollment (`admin enroll --device D --probe Ethernet1/48`) sets the description of the probe interface to `netops-enroll-<hex>` and lets the scheduler job return it, so it takes up to M minutes plus the cleanup after the run (up to about 3 more minutes).

When apply or undo ends with `confirmed`, reason `not persisted` and CLI exit status 6, Admin has confirmed the running change and could not verify the save. Before lifting the block, compare the pinned running configuration with the intended state, require a successful empty `show running-config diff`, and verify that the operation's scheduler job, schedule, checkpoint and temporary bootflash file are absent. Review the change ID and reason in the blocked preview. Use `admin unblock --device D --reason 'Verified running, startup and safeguard cleanup'` after those checks. This operator command clears the account baseline. Repeat enrollment if the next preview reports `enrollment_required`.

## Cisco NX-OS VLANs, ports, port-channels, vPC, routing, ACL and services

Since 1.0.12 Admin changes the enabled NX-OS tables below through the path of the previous section: the `feature scheduler` safeguard (checkpoint, one-time job and schedule `netops-<id>`), the change line by line in `configure terminal`, the return at once with `configure replace` of the own file, readback by the `network-operator` check account, confirmation and `copy running-config startup-config`. `admin undo` (MCP `admin_undo_preview`) returns a confirmed change. Enabled profiles list NX-OS 9.3(12) as their tested version for the documented variants. For these profiles, a plan on another release carries `firmware_support` with status `untested` ([MCP tools](#mcp-tools)). Every live result below was measured on Nexus 9000v (N9K-C9300v) with NX-OS 9.3(12) in the GNS3 lab: one switch, and a vPC pair for the vPC, ACL, service and clear reads. A physical Nexus is not verified.

**`endpoint_impact`.** The request names its key again in `endpoint_impact` (MCP argument of `admin_preview` and `admin_apply`) after the person accepted that the endpoint behind the object loses traffic. On NX-OS it is needed for an admin state or VLAN membership change of a port with learned MAC addresses (otherwise `port_learned_mac`), for a change of the mode or of the trunk VLANs (otherwise `endpoint_impact_required`), for an ACL attachment on an interface in use, and for removing the last NTP, syslog or DNS target. For configuration changes, Admin refuses LLDP neighbors (`port_lldp_neighbor`), CDP neighbors (`port_cdp_neighbor`), connected trunks (`port_uplink`) and connected ports without exactly one identifiable dynamic MAC (`port_uplink`). Protected VLANs, port-channel members and the management port are protected for all port operations.

**Approved preview.** Every apply on NX-OS - every table, with or without `endpoint_impact`, a bounce, a save, a clear and a batch - needs `expected_plan_sha256` (CLI `--expect-plan-sha256`) from the approved preview; otherwise it is refused (`plan_changed`, for a save `nxos_save_preview_required`, for a clear `clear_preview_required`) before the device is contacted.

### Tables

| Table | Key | Operations | Attributes |
|---|---|---|---|
| `vlan` | VLAN number | create, update, delete | `name` (1–32 letters, digits, `_`, `-`; the default name `VLANnnnn` is set by removing the name) |
| `vlan-membership` | `EthernetX/Y` | update | `mode` (`access`, `trunk`), `access-vlan`, `native-vlan`, `allowed-vlans` (the complete set: `all`, `none` or a list) |
| `port-channel` | `port-channelN` | create, delete | `mode` (`access`, `trunk`; on create) |
| `port-channel-member` | `EthernetX/Y` | update | `group` (1–4096) and `mode` (`active`, `passive`), set or removed together; detach before changing the group |
| `vpc-domain` | domain number | create, update, delete | `source`, `destination`, `vrf` (IPv4 peer keepalive, all required) |
| `vpc-peer-link` | `port-channelN` | update | `peer-link` (`enabled`) |
| `vpc-port` | `port-channelN` | update | `vpc-id` |
| `l3-interface` | `VlanN`, `loopbackN` or `EthernetX/Y` | create, update, delete for an SVI or loopback; update only for an Ethernet port | `ipv4-address`, `ipv6-address` (prefix form), `admin-state`, `mode` (Ethernet only: `routed`, `switchport`), `vrf` (on create) |
| `static-route` | `[vrf:NAME:]PREFIX` (IPv4 or IPv6) | create, update, delete | `next-hop` (required), `distance` |
| `dhcp-relay` | `VlanN:SERVER` | create, update, delete | `vrf` (`ip dhcp relay address SERVER [use-vrf V]`; omit it for the default VRF) |
| `ip-access-list` | `ipv4:NAME` or `ipv6:NAME` | create, update, delete | `rules` (comma-separated entries with explicit sequence numbers: IP, TCP, UDP or ICMP with addresses and ports) |
| `interface-access-group` | `INTERFACE:ipv4\|ipv6:in\|out` (`EthernetX/Y` or `VlanN`) | update | `acl` (`null` detaches it) |
| `ntp-server` | address | create, update, delete | `vrf` (`ntp server ADDRESS use-vrf V`) |
| `ntp-source` | `global` | update | `source-interface` |
| `syslog-server` | address | create, update, delete | `severity` (0–7, default 5), `vrf` |
| `syslog-source` | `global` | update | `source-interface` (must carry an IP address) |
| `dns-server` | `[VRF/]ADDRESS` | create, update, delete | `vrf` (`use-vrf`) |
| `dns-domain` | VRF name | update | `domain`, `vrf` (`use-vrf`) |
| `port-bounce` | `EthernetX/Y` | update | `admin-state` `disabled` (an action, see below) |
| `startup-config` | `startup-config` | save | none, see below |

Complete `admin_preview` arguments, one example per group (`admin_apply` takes the same arguments and the `expected_plan_sha256` of the approved preview, see [MCP tools](#mcp-tools)):

~~~json
{"device": "nx-a", "table": "vlan-membership", "op": "update", "key": "Ethernet1/10", "changes": {"mode": "trunk", "allowed-vlans": "10,20", "native-vlan": 10}, "endpoint_impact": "Ethernet1/10", "reason": "uplink", "user_request": "Make Ethernet1/10 a trunk with VLANs 10 and 20.", "request_id": "nx-trunk-0001"}
{"device": "nx-a", "table": "port-channel", "op": "create", "key": "port-channel140", "changes": {"mode": "access"}, "reason": "new channel", "user_request": "Create port-channel140.", "request_id": "nx-po-0001"}
{"device": "nx-a", "table": "vpc-port", "op": "update", "key": "port-channel140", "changes": {"vpc-id": 140}, "reason": "dual-homed server", "user_request": "Make port-channel140 vPC 140.", "request_id": "nx-vpc-0001"}
{"device": "nx-a", "table": "static-route", "op": "create", "key": "198.51.100.0/24", "changes": {"next-hop": "192.0.2.1"}, "reason": "lab network", "user_request": "Route 198.51.100.0/24 via 192.0.2.1.", "request_id": "nx-route-0001"}
{"device": "nx-a", "table": "ip-access-list", "op": "create", "key": "ipv4:NETOPS-IN", "changes": {"rules": "10 permit tcp any host 192.0.2.10 eq 443, 20 deny ip any any"}, "reason": "web only", "user_request": "Create the list NETOPS-IN.", "request_id": "nx-acl-0001"}
{"device": "nx-a", "table": "dhcp-relay", "op": "create", "key": "Vlan20:192.0.2.67", "changes": {}, "reason": "central DHCP", "user_request": "Relay DHCP of VLAN 20 to 192.0.2.67.", "request_id": "nx-relay-0001"}
{"device": "nx-a", "table": "ntp-server", "op": "create", "key": "192.0.2.123", "changes": {}, "reason": "time source", "user_request": "Add NTP server 192.0.2.123.", "request_id": "nx-ntp-0001"}
{"device": "nx-a", "table": "startup-config", "op": "save", "key": "startup-config", "changes": {}, "reason": "keep the reviewed changes", "user_request": "Save the running configuration.", "request_id": "nx-save-0001"}
{"device": "nx-a", "table": "mac-address-table", "op": "clear", "key": "0050.7966.6801", "changes": {}, "reason": "moved host", "user_request": "Clear MAC 0050.7966.6801.", "request_id": "nx-clear-0001"}
{"device": "nx-a", "table": "port-bounce", "op": "update", "key": "Ethernet1/12", "changes": {"admin-state": "disabled"}, "endpoint_impact": "Ethernet1/12", "reason": "stuck client", "user_request": "Bounce Ethernet1/12.", "request_id": "nx-bounce-0001"}
{"device": "nx-a", "table": "batch", "op": "update", "key": "batch", "changes": [{"table": "vlan", "op": "create", "key": "30", "changes": {"name": "VOICE"}}, {"table": "vlan-membership", "op": "update", "key": "Ethernet1/12", "changes": {"access-vlan": 30}}], "reason": "new VLAN", "user_request": "Create VLAN 30 and move the idle port Ethernet1/12 to it.", "request_id": "nx-batch-0001"}
~~~

**VLANs, ports and channels.** A VLAN that a change needs must exist (`vlan_missing`; a VLAN created by an earlier step of the same batch counts), VLANs 3968–4094 are reserved (`vlan_reserved`) and a VLAN that the configuration still references is not deleted (`vlan_in_use`). A port whose VLAN has an addressed SVI is changed only when Admin reaches the switch out of band (management through `mgmt0`). A member change needs `feature lacp` and a vPC change `feature vpc` (`nxos_link_feature_disabled`). Port-channel and vPC changes touch only idle channels and members without a neighbor or MAC entry (`port_lag_active`) and refuse a configuration outside the profile (`nxos_channel_dependency`, `nxos_vpc_dependency`): a vPC domain only with an unused keepalive scope (a local source and a remote unicast destination in the named VRF, no other domain and no vPC channels), a vPC port only on a healthy topology, a peer link only with the keepalive `peer-alive` at the preview and the apply (the keepalive may fail later; the return does not need it). The idle check of the channel reads `show lldp neighbors`; with `feature lldp` disabled that read fails and the change is refused with `port_usage_unreadable` (enable `feature lldp`). Removing the last member keeps the empty port-channel; the undo of its create removes it.

**Routing, DHCP relay and ACL.** Routes, SVIs, loopbacks and routed ports refuse an address that overlaps a connected subnet and a change of a connected routed port. A relay address needs the DHCP feature and the relay agent (`dhcp_feature_disabled`). ACL changes refuse an egress attachment on a Layer 2 port, an attached list for delete (`nxos_acl_in_use`), an attachment of a missing list (`nxos_acl_undefined`), entries outside the profile (`nxos_acl_unsupported`), interfaces with an LLDP or CDP neighbor and the management path; unreadable answers are `nxos_acl_readback_unreadable` and `nxos_acl_read_timeout`.

**NTP, syslog, DNS.** The transport VRF is checked in the configuration; the check account confirms an NTP server with `show ntp peers`. A VRF that does not exist, an unconfigured source interface, a syslog source without an IP address, and a change whose undo would reorder the resolvers or overwrite options outside the profile are refused (`nxos_service_unsupported`); a protected source interface is `port_protected`. Unreadable answers: `nxos_service_readback_unreadable`, `nxos_service_read_timeout`.

### Save of the running configuration

A save (`table` and `key` `startup-config`, `op` `save`, `changes` `{}`, plus the common arguments shown in the examples above) runs `copy running-config startup-config`, saves every unsaved change, also one of someone else, and **cannot be undone** (`undo_not_applicable`). The preview shows `show running-config diff` with known common statements in clear text and every sensitive or unrecognised line as `[redacted]`; `plan_sha256` binds the whole raw diff. Apply needs that hash (`nxos_save_preview_required`), refuses an open configuration session (`foreign_config_session`) or a running rollback (`rollback_in_progress`), and verifies an empty diff afterwards. Unreadable answers: `nxos_save_diff_unreadable`, `nxos_save_read_timeout`. The comparison and the copy are separate device operations: a change of someone else in that interval can be saved before the final readback detects the mismatch; Admin then reports `unknown` and has no save undo. The reason is `running and startup still differ after save` when the diff after the copy is not empty, `foreign change during save` when it is empty but the running configuration differs from the approved one, and `save outcome unverified` when a final read fails. Measured live: a confirmed save, the refusal of a stale plan and the restore of the startup configuration on one switch; the preview on the pair.

### Port bounce

The operator command `admin port-bounce` (with `--config /var/lib/netops/admin/config.json`) and the MCP table `port-bounce` (`op` `update`, `changes` `{"admin-state": "disabled"}`, key `EthernetX/Y`) send `shutdown`, hold the port down for 5 s and send `no shutdown`, behind the scheduler safeguard; apply needs the approved preview hash. The port must be enabled (`port_disabled`) and pass the [endpoint checks for port maintenance](#endpoint-checks-for-port-maintenance). A connected access port without discovery neighbors needs exactly one identifiable dynamic MAC address (`port_uplink` otherwise) and `endpoint_impact`. An unqualified CDP neighbor gives `port_cdp_neighbor`. When a link that was up does not come up again, the operation is not confirmed: the safeguard settles it with the reason `link not up after the bounce`. A bounce has no undo; it **cannot be undone** (`undo_not_applicable`). Measured live on a free port (admin state up, down, up, read independently) and as the refusal of a protected port.

### Targeted clear

`op` `clear` removes one operational entry, changes no configuration and **cannot be undone** (`undo_not_applicable`). Apply needs the approved preview hash.

| Table | Key and `changes` | Command |
|---|---|---|
| `port-counters` | `EthernetX/Y`, `{}` | `clear counters interface EthernetX/Y` |
| `mac-address-table` | one dynamic MAC, or `interface:EthernetX/Y`; `{}` | `clear mac address-table dynamic address MAC` or `... dynamic interface EthernetX/Y` |
| `ip-arp` | one IPv4 address; `vrf` (default `default`) | `clear ip arp ADDRESS vrf V` |
| `ipv6-neighbor` | one IPv6 address; `vrf`, optional `interface` (Ethernet or Vlan) | `clear ipv6 neighbor ADDRESS [IF] vrf V` |

`vrf` `all` and `management` and every command that clears a whole table are never sent. The check account reads `show interface`, `show mac address-table address|interface`, `show ip arp` and `show ipv6 neighbor` before and after; `confirmed` needs proof of the effect (a new `Last clearing` time; the entry gone or learned again while the other entries stay), otherwise the result is `unknown`. Refused: uplinks, port-channels, the peer link, protected interfaces including SVIs (`clear_protected_target`), invalid or ambiguous targets (`clear_invalid_target`, `clear_ambiguous_entry`), no entry (`clear_no_entry`) and unreadable reads (`clear_readback_unreadable`). Measured live: counters, a MAC address, the MACs of a port and an ARP entry, each with the other entries kept, and the refusals. The lab has IPv6 disabled: the IPv6 neighbor clear was run live only as `clear_no_entry`, and its row layout comes from the Cisco Nexus 9000 documentation.

### Related changes as one batch

`table` `batch` (see [MCP tools](#mcp-tools)) runs 2–32 reversible steps (no bounce) in order behind one scheduler safeguard with one preview, one `plan_sha256` and one undo; each step is checked against the predicted state of the earlier steps and read back, a failing step returns the earlier ones, and the result names each step. Measured live on one switch and the pair: preview, confirmed batch, failing second step with its return, and undo.

### Encrypted backup

`admin backup-nxos --host H --login L --ssh-host-key SHA256:... --directory DIR` (an account that sees the full configuration; optional `--port`, `--keep`, default 7) prints a preview with `plan_sha256`; with `--confirm PLAN_SHA256` it reads `NETOPS_BACKUP_KEY` and `NETOPS_BACKUP_PASSWORD` and stores an encrypted backup in a private directory outside a Git worktree. `--status` checks the local retention with `NETOPS_BACKUP_KEY`. `admin backup-unseal --platform nxos --input FILE --output FILE` writes a private restore file. Admin does not restore an NX-OS backup.

### Verified live and limits

Live on NX-OS 9.3(12): VLAN create, rename and delete, access and trunk membership with native and allowed VLANs, an occupied access port with `endpoint_impact`; port-channel create, LACP membership and undo; on the pair a vPC ID on an empty port-channel with undo; from 1.0.13 a new unpaired vPC domain with its keepalive on a standalone switch, and on the second member of a pair without vPC roles the assignment and the removal of the peer-link on an idle trunk port-channel with `spanning-tree port type network` (the vPC summary of a domain without peer-link or vPC rows has no tables and no `vpc-end`; NX-OS sets the network port type with `vpc peer-link` and removes any port type with `no vpc peer-link`, so the removal writes `spanning-tree port type network` back and the channel keeps its configuration; a channel without that port type is refused with `nxos_vpc_dependency`; from 1.0.14 on the same pair member also an apply of the peer-link stopped right after its line was written, returned by the scheduler job of the safeguard while the peer keepalive was unreachable and settled by `admin recover` as `reverted`, and after a reload of the switch the first change, the same assignment, and its undo, both confirmed); static routes (IPv4 and IPv6, default and named VRF), SVIs and loopbacks; IPv4 and IPv6 ACLs and their attachments (Ethernet ingress, SVI ingress and egress); NTP, syslog and DNS with their sources; DHCP relay addresses on an SVI without and with `use-vrf`, and a free Ethernet port converted to a routed port with an IPv4 address; each with readback and undo. Before the DHCP feature was enabled, live also the refusal `dhcp_feature_disabled`. Covered by automated tests only: the IPv6 neighbor clear, and traffic through the ACLs.

## Juniper Junos interface description, admin state and access VLAN

Platform `junos`, measured only on vJunos-switch 26.2R1.7 (ELS, model ex9214; GNS3 lab, 2026-11-16); the profiles list `26.2R1.7` as the tested version. Since 1.0.12 another Junos release is not refused: preview, apply and status carry `firmware_support` with status `untested` ([MCP tools](#mcp-tools)). Physical EX switches, non-ELS Junos (`port-mode`) and routers (MX, SRX) are not measured; the SRX tables of 1.0.12 are covered by automated tests only ([below](#juniper-junos-vlans-ports-routing-filters-srx-dhcp-services-and-backup)). Tables (`update` only, CLI and MCP `admin_preview`/`admin_apply`/`admin_undo_preview`, operator `admin undo`):

| Table | Attribute | Device lines | Read-back of the check account |
|---|---|---|---|
| `interface` | `description` (since 1.0.12 up to 240 characters of UTF-8 text, see [below](#juniper-junos-vlans-ports-routing-filters-srx-dhcp-services-and-backup)) | `set interfaces IF description "TEXT"` / `delete interfaces IF description` | `show interfaces descriptions` |
| `interface` | `admin-state` (`enabled`/`disabled`) | `delete interfaces IF disable` / `set interfaces IF disable` | `show interfaces IF terse` (Admin `down`) |
| `vlan-membership` | `access-vlan` (a VLAN **name**, default `default`; since 1.0.12 also mode, trunk, native and voice VLAN, see [below](#juniper-junos-vlans-ports-routing-filters-srx-dhcp-services-and-backup)) | `delete interfaces IF unit 0 family ethernet-switching vlan members` and `set ... vlan members NAME` | `show ethernet-switching interface IF` (the one `untagged` VLAN) |

The key is the interface name, for example `ge-0/0/2`. Example: `{"table": "vlan-membership", "op": "update", "key": "ge-0/0/2", "changes": {"access-vlan": "D10"}}`. Admin always quotes the description (a text with a space is a syntax error without quotes, measured). `set ... vlan members` adds a member instead of replacing it (measured), so the old member is deleted first. An access VLAN change needs an access port (`unit 0 family ethernet-switching interface-mode access`); a port without it is refused with `port_not_access`, Admin does not create the switching family. A VLAN number in place of a name is not accepted (Junos accepts a numeric member that does not exist at commit time, measured).

**Device entry.** `safeguard_seconds` must be `600` and `confirm_margin_seconds` at least `240` (see the timing below); the entry needs `accounts` (the `set system login user` names of the configuration). Set `audit_policy` to enable [port protection](#one-shot-port-protection-policy) for one-shot actions.

**Accounts and roles.** The write account needs the login-class permissions `configure`, `view` and `view-configuration` (`show cli authorization`; otherwise `write_account_privilege`); it reads the configuration with one SSH exec command (`show configuration | display set`; for a class with the permission `secret` the answer holds the password hashes, and Admin keeps only hashes of the snapshot and the parsed object, never its text) and changes it only in an interactive session (an SSH exec batch answers with status 0 even for an error and continues after it, measured). The measured lab uses the existing class `super-user`. A narrower class was **not created and not verified**; the measurement proposes, as a recommendation for the administrator:

```
set system login class netops-admin permissions [ configure interface interface-control view view-configuration ]
set system login class netops-admin allow-configuration-regexps "interfaces (ge|xe|et|mge)-[0-9/]+ (description .*|disable|unit 0 family ethernet-switching vlan members .*)"
set system login user <write account> class netops-admin
```

Not verified: whether such a regular expression also covers the `delete` lines and the empty `commit confirmed` of the safeguard. The check account of the built-in class `read-only` reads only operational state (`show interfaces IF terse`, `show interfaces descriptions`, `show ethernet-switching interface IF`); it cannot read the configuration or the log and has no configuration mode (measured).

**Safeguard and return.** Junos has no session timer of its own besides `commit confirmed`, and every commit (also `commit check`) confirms a pending one (measured; `commit check` leaves no trace in the commit history or the log). Admin therefore works only in `configure exclusive` (`configure private` refuses `commit confirmed`, measured) and in this order:

Every interactive session starts with `set cli screen-width 1024`, a setting of that CLI session only (not of the configuration): the terminal of Admin has no width, Junos then uses 80 columns and redraws the prompt in the middle of the echo of a longer line, which a prompt reader takes for the end of the line (measured in the lab; the first enrollment attempt ended `reverted` with `change failed` because of it, before any change was committed).

1. Before any change it enters the shared configuration mode once and leaves it again: another user in configuration mode (`Users currently editing the configuration`) or an uncommitted change of someone else (`The configuration has been changed but not committed`) is refused with `foreign_config_session`; so is a pending `commit confirmed` of someone else (a `rollback pending` row whose comment does not start with `netops-` in `show system commit`).
2. Safeguard: `configure exclusive`, an empty candidate (`show | compare` must be empty), `commit confirmed 10 comment "netops-<12 hex>"`; Admin verifies its `rollback pending` row. The answer of that `show | compare` carries the banner `# commit confirmed will be rolled back in N minutes` whenever any commit confirmed is pending (measured): when it is there, a timer of someone else appeared after the prechecks and the safeguard commit is not sent (it would confirm that timer); the operation ends `rejected` (`foreign_config_session`, reason `safeguard refused by the device`) and nothing was changed.
3. Change: `configure exclusive`, an empty candidate, the `set`/`delete` lines, `show | compare` and `commit confirmed 10 comment "netops-change"`. This commit restarts the timer from itself (measured: the expiry then returns the change too); Admin reads the new commit row, which must be the write account's pending commit right above its own safeguard row, and records it as the new head of its timer. A commit that does not answer `commit complete` is a failed change (a refused VLAN name answers `error: configuration check-out failed`).
4. Readback of the write account (snapshot) and of the check account, then confirmation `commit comment "netops-<12 hex>-ok"`, sent only while the empty candidate still shows the banner of the pending timer (a plain commit during the automatic rollback makes it fail, measured); the `rollback pending` row must be gone and the newest row must be the own `-ok`. A Junos commit is the saved configuration, so nothing else is saved.


**Own timer only.** Junos gives a pending `commit confirmed` no owner, and every commit of any session confirms it, also of the same account. The timer is Admin's own only with proof from its own session: its install session answered `commit complete`, and right after it the newest row (record 0) of `show system commit` is its own comment `netops-<12 hex>` of the write account with `rollback pending`. Admin records that row (time, user, comment) as the safeguard and the later own `commit confirmed` of the change as the head. The confirmation, the immediate return and `admin recover` send a commit only while the newest row is exactly the recorded head with `rollback pending` above the recorded safeguard row; the same account, the prefix `netops-` or the comment alone are never enough, and a timer that is not proven Admin's own is left to its owner or to its expiry. An installation that is not proven (for example the commit history cannot be read right after the safeguard commit) ends `unknown` (`safeguard not verified`, the device is blocked); `admin recover` then sends nothing while a rollback is pending and clears the record once none is. Not covered: another privileged session that commits within the seconds between Admin's last read and its commit line (Junos has no identity of the owner of a timer); Admin then sees a foreign row in place of its head and does not confirm.

**Protection during the whole change.** Admin never reads the device clock for the safeguard. The timer counts whole minutes from its commit row (written at the end of the commit) and expired 0-60 s after them, so Admin counts 600 s less 2 % for the drift of the device clock on its monotonic clock from the moment before the safeguard was requested. Right before the change session Admin reads `show system commit` again: its own timer must still be pending, and at least 240 s (the change session with its commit; 126-235 s in the end-to-end lab run, commits 15-150 s) and at least 90 s (the readback) plus `confirm_margin_seconds` plus 15 s must be left (the change commit restarts the timer with the same uncertainty of its start, so the time left after the commit is about the time left before it). Otherwise nothing is written (step `change_not_written`, reason `no time left to write`). Every line of the change session up to its commit is sent only with at least 180 s left (a line that is not sent is a failed change). After the change commit the end of the timer moves by the device time between the safeguard row and the change row (both on the device clock, shortened for the drift), never past the answer of the session; before the confirmation `confirm_margin_seconds` must be left on that count (`no time left to confirm` otherwise).

**Immediate return.** When the write or the readback of a normal operation fails (a refused or unsent line, a postcheck or check-account failure or mismatch, too little time to write or to confirm, an unproven confirmation), Admin returns at once while its own timer is pending with at least 240 s left: when no own change commit exists yet, the configuration is that of the empty safeguard and the return is its confirmation; otherwise the inverse `set`/`delete` lines of the plan are committed with the plain `commit comment "netops-<12 hex>-revert"` (steps `revert_now_start`, `revert_now_done`), which ends the own timer and keeps the inverse; the `rollback pending` row must be gone and the newest row must be that own `-revert` row right above the head. The inverse is not committed with `commit confirmed`: the expiry of a timer returns the configuration before the newest `commit confirmed`, so an inverse under a timer that is then not confirmed (the process interrupted) brings the change back (measured live). A fresh snapshot then decides: equal to the state before is `reverted`; the planned object in its state before with other differences is `reverted` with the differences; an existing blocking reason is kept, otherwise the reason is `foreign change`; otherwise `revert-failed` with the differences; an unreadable snapshot is `unknown` (step `revert_unverified`). When the return cannot be sent or proven (step `revert_now_unverified`), the timer returns the change; a `-revert` row that went through unseen ends that wait as well, and the snapshot decides. When the read of `show system commit` right after the own change commit failed, or the connection failed when leaving the configuration mode after that commit, Admin reads it again before the return (limited on its monotonic clock to the time above the 240 s) and takes as its head only the single row right above its own safeguard row with the change comment `netops-change` of this operation, of the write account and with `rollback pending` (step `change_head_adopted`); anything else (a foreign commit, more rows, none) is not taken. When the own change commit cannot be proven after a failed read even then, the timer returns the change (up to 10 minutes). The inverse lines were chosen over `rollback N`: the inverse is measured (undo in the measurement and in the end-to-end lab run) and touches only the planned object, while the index N moves with every commit (`rollback 1` is wrong after a confirmation, measured) and a rollback during a pending timer was not measured. The enrollment self-test is left unconfirmed on purpose and returned by the expiry.

**Manual check after `unknown` or `revert-failed`.** Read `show system commit | no-more` and `show configuration interfaces <port> | display set` with the write account. A `rollback pending` row means a timer is still running: wait until it is gone (its expiry returns the state before the newest `commit confirmed`). Then compare the port with the `before` side of the operation record; this comparison always decides. Only an own plain `-revert` row (its row has no `commit confirmed`; written by 1.0.11) shows that the inverse is committed for good. The `-revert` of 1.0.10 was itself a `commit confirmed`: after its expiry its row stays without `rollback pending` although the change has come back (measured live). A `root via other` row above the own rows means the timer returned the configuration to the state before the newest `commit confirmed`. When the port still differs, set it back by hand in `configure exclusive` with the inverse lines of the plan and a plain `commit comment "..."`, and check it again; never commit while someone else's `rollback pending` row is shown, because the commit would confirm it.

When the change is not confirmed, Junos rolls the configuration back by itself: the measured timer counts whole minutes from the commit row (written at the end of the commit) and expired 0-60 s after them (7-9 s in the Admin runs), and the rollback is committed 55-273 s later as `root via other` (with the broadcast `Commit was not confirmed; automatic rollback complete`). **Waiting and `admin recover` decide by `show system commit` only, never by the clock of the device**: Admin reads it every 10 s (a failed read counts as still pending) and accepts the end of the timer only with that `root via other` row or the own plain `-revert` row of an immediate return above its own safeguard row and no `rollback pending` row; a fresh snapshot then decides (equal to the state before is `reverted`); the wait is limited to 1820 s on the monotonic clock of Admin (the longest timer plus 20 s grace plus 900 s for the minute granularity, the rollback commit and a change commit that restarted the timer: `admin recover` of a change interrupted right after its commit saw the proof 530 s after the expiry of the safeguard commit). `admin recover` sends no commit for an interrupted operation: while its own timer is pending, it waits for that end (the expiry, or an own plain `-revert` row that went through unseen); when the own `-ok`, the own plain `-revert` or a `root via other` row has already ended the timer, it does not wait and a fresh snapshot decides; a timer that ended without the own `-ok`, the own `-revert` or a `root via other` row (an automatic rollback still running, or a commit of someone else that confirmed it) is not taken as removed. The rollback returns the **whole** configuration to the state before the newest `commit confirmed` (measured live: after the empty safeguard, a change and an inverse each committed with `commit confirmed` and no confirmation, the expiry brought the change back; without the inverse commit it returned the state before the change). Admin's only `commit confirmed` after the empty safeguard is the change, so the rollback returns the state before the change commit, and a commit of someone else in the timer window is returned too; a `commit confirmed` of someone else above the change would make the expiry keep the change, which Admin then reports as `revert-failed`. A confirmation that started before the expiry won the measured race (`automatic rollback failed as other commit triggered during rollback`); Admin starts it only with `confirm_margin_seconds` left before the earliest expiry. A pending timer across a reload was not measured.

**Timing.** A commit took 15-150 s on the measured lab switch (load 15-26). With `commit confirmed 10`, after the change commit Admin needs about 60-90 s for the snapshot, the check account and the final snapshot, and keeps at least 240 s for the confirmation commit, so it ends before the earliest expiry; on a slower device the change is not written or the confirmation is skipped (`no time left to write`, `no time left to confirm`) and the change is returned at once or by the timer. SSH exec reads of a Junos device may take up to 180 s (more than 60 s was seen under load in the lab). A change that is returned by the timer took 16-21 minutes in total on the lab (enrollment included), a confirmed change 6-12 minutes. The device measured an SSH outage of about one hour (banner exchange timeout); Admin then reports the operation as `unknown` or refuses before any change, and `admin recover` settles it later.

Admin refuses, before any write:

| Code | Refused |
|---|---|
| `port_management_interface` | `fxp`, `em`, `me` and `vme` interfaces |
| `port_unsupported_interface` | an interface that is not a physical `ge-`, `xe-`, `et-` or `mge-` port (`irb`, `lo0`, `ae`) |
| `port_missing` | an interface that `show interfaces IF terse` does not know (Junos accepts its configuration without an error, measured) |
| `vlan_missing` | an access VLAN name that is not in the configuration or that `show vlans NAME` does not list (empty answer) |
| `port_not_access` | an access VLAN change of a port without `interface-mode access` |
| `port_uplink` | for a change of the admin state (down **or** up) or of the access VLAN: a trunk (`interface-mode trunk`); only for a change of the access VLAN (`vlan-membership`) also a port that `show ethernet-switching interface IF` does not show with exactly one untagged VLAN (an admin state change is not checked with that command; it has the trunk, LAG member, routed port, LLDP neighbor and learned MAC checks of this table); since 1.0.12 the trunk check applies to the `interface` table, while `vlan-membership` changes the mode and VLANs of a trunk ([below](#juniper-junos-vlans-ports-routing-filters-srx-dhcp-services-and-backup)) |
| `port_lag_member` | the same, an aggregated Ethernet member (`ether-options 802.3ad`) |
| `port_routed` | the same, a routed port (`family inet`, `inet6`, `mpls` or `iso`) |
| `port_lldp_neighbor` | an admin state change (down or up) or an access VLAN change of a port with an LLDP neighbor (since 1.0.12 a VLAN membership change is planned when `endpoint_impact` names the port) |
| `port_learned_mac` | the same, a port with learned MAC addresses (`show ethernet-switching table interface IF`), unless `endpoint_impact` names the port (since 1.0.12) |
| `foreign_config_session` | another user in configuration mode, an uncommitted change of someone else, or a pending `commit confirmed` of someone else (also one that appears between the prechecks and the safeguard commit: the operation then ends `rejected` with this code) |
| `write_account_privilege` | a write account without the permissions `configure`, `view` and `view-configuration` |

Configuration that reaches the port from elsewhere (an `interface-range` with the port or with a `member-range`, `groups` with interfaces, a `deactivate` statement of the port) is outside the profile and refused; since 1.0.12 a VLAN statement inherited from an `interface-range` or a configuration group that configures no other port is edited in its source (`inherited_shared` otherwise, see [below](#juniper-junos-vlans-ports-routing-filters-srx-dhcp-services-and-backup)). A leftover `netops-` commit confirmed is refused until it expires. Enrollment (`admin enroll --device D --probe ge-0/0/2`) sets the description of the probe interface to `netops-enroll-<hex>` and lets the timer return it.

## Juniper Junos VLANs, ports, routing, filters, SRX, DHCP, services and backup

Since 1.0.12 Admin changes the enabled Junos tables below through the path of the previous section: `configure exclusive`, the empty safeguard `commit confirmed 10`, the change committed with `commit confirmed 10`, readback by the `read-only` check account and the confirmation `commit comment "netops-<id>-ok"`; an unverified change is returned at once with the inverse lines and a plain commit, otherwise by the timer. A commit is the saved configuration, so nothing else is saved. `admin undo` (MCP `admin_undo_preview`) returns a confirmed change. Enabled profiles list vJunos-switch 26.2R1.7 as their tested version for the documented variants. A plan on another release carries `firmware_support` with status `untested` ([MCP tools](#mcp-tools)) and is not refused; [profiles without a live measurement](#live-verification-of-admin-profiles) run like the measured ones. Every live result below was measured on vJunos-switch 26.2R1.7 (ELS, model ex9214) in the GNS3 lab. The lab has no SRX, no PoE controller, no BGP licence and no physical EX switch.

**`endpoint_impact`.** The request names its key again in `endpoint_impact` (MCP argument of `admin_preview` and `admin_apply`) after the person accepted the interruption behind the object. On Junos it is needed for a port change with learned MAC addresses (`port_learned_mac`), for a VLAN membership change of a port with an LLDP neighbor, for an aggregate that carries LACP traffic, for the RSTP bridge priority (key `rstp`, `junos_rstp_impact_required`), for a default static route, for a policy change on an existing BGP group or neighbor, for a filter that is bound to an interface and for a binding change, for a DHCP pool, reservation or relay that serves clients, for a change of an existing SRX object, and for every batch step on an active target. Admin state, speed and MTU changes of a port with an LLDP neighbor, trunks, the only port with a link up, and a port carrying a VLAN whose IRB carries the management path cannot be waived.

**Approved preview.** Every apply on Junos - every table, with or without `endpoint_impact`, a clear, a bounce, a PoE cycle and a batch - needs `expected_plan_sha256` (CLI `--expect-plan-sha256`) from the approved preview; otherwise it is refused (`plan_changed`, for a clear `clear_preview_required`) before the device is contacted. The SRX profiles and the permanent PoE setting still require live verification.


### Tables

| Table | Key | Operations | Attributes |
|---|---|---|---|
| `interface` | port, for example `ge-0/0/2` | update | `description` (since 1.0.12 up to 240 characters of UTF-8 text, diacritics included; `"`, `\`, `?`, control characters and leading or trailing blanks are refused), `admin-state`, `speed` (`10m`, `100m`, `1g`, `10g`, `auto`), `auto-negotiation`, `mtu` (256–9192) |
| `vlan` | VLAN ID (1 is the protected VLAN `default`) | create, update, delete | `name` (required; a change is `rename vlans OLD to NEW`), `description` |
| `vlan-membership` | port | update | `mode` (`access`, `trunk`), `access-vlan` (name), `trunk-vlans` (JSON array of names), `native-vlan` (ID), `voice-vlan` (name; `set switch-options voip interface IF.0 vlan NAME`, LLDP-MED must already cover the port) |
| `lag` | `aeN` | create, update, delete | `members` (JSON array of at most 128 distinct physical ports without a unit, such as `["ge-0/0/6", "ge-0/0/7"]`), `lacp-mode` (`active` or `passive`, required on create) |
| `rstp` | `rstp` | update | `bridge-priority`, `bpdu-block-on-edge` |
| `rstp-interface` | port | update | `edge`, `cost` |
| `static-route` | IPv4 or IPv6 prefix | create, update, delete | `next-hop` (one address, required), `preference` |
| `irb` | `irb.N` | create, update, delete | `ipv4-address`, `ipv6-address`, `vlan` (`set vlans V l3-interface irb.N`) |
| `vrrp` | `irb.N:GROUP` | create, update, delete | `virtual-address` (required), `priority`, `preempt` |
| `ospf-interface`, `ospf3-interface` | logical interface, for example `irb.3920` | create, update, delete | `area` (required), `passive`, `metric` |
| `prefix-list` | name | create, update, delete | `prefixes` (space-separated, one address family) |
| `route-policy` | name | create, update, delete | `terms`: ordered `NAME:PREFIX-LIST:accept\|reject` (`-` for a term without a condition) |
| `bgp-group` | group name | create, update, delete | `type` (required), `peer-as`, `import`, `export` |
| `bgp-neighbor` | `GROUP@ADDRESS` | create, update, delete | `peer-as`, `import`, `export` |
| `firewall-filter` | `FILTER@inet` or `FILTER@inet6` | create, update, delete | `terms`: ordered `TERM,SOURCE-PREFIX\|-,COUNTER\|-,accept\|discard\|reject`, for example `t-src,192.0.2.0/24,c-src,accept t-rest,-,-,discard` |
| `filter-binding` | `IF.UNIT@inet\|inet6`, for example `irb.3921@inet` | create, update, delete | `input`, `output` (filter names) |
| `security-zone` | zone | create, update, delete | `interfaces`, `host-inbound-services` (SRX) |
| `address-book-address` | name | create, update, delete | `prefix` (global address book, SRX) |
| `address-book-set` | name | create, update, delete | `addresses` (SRX) |
| `security-policy` | `FROM@TO@POLICY` | create, update, delete | `source-addresses`, `destination-addresses`, `applications`, `action` (SRX) |
| `nat-source-rule` | `RULESET@RULE` | create, update, delete | `from-zone`, `to-zone`, `source-address`, `destination-address`, `translation` (`interface` or `off`) (SRX) |
| `nat-destination-pool` | name | create, update, delete | `address` (SRX) |
| `nat-destination-rule` | `RULESET@RULE` | create, update, delete | `from-zone`, `destination-address`, `pool` (SRX) |
| `dhcp-pool` | pool name | create, update, delete | `network` (`set access address-assignment pool P family inet network PREFIX`) |
| `dhcp-reservation` | `POOL@HOST` | create, update, delete | `hardware-address`, `ip-address` (both required) |
| `dhcp-relay-server` | server group | create, update, delete | `servers` |
| `dhcp-relay-group` | relay group | create, update, delete | `active-server-group`, `interface` (`irb.N`) |
| `ntp-server` | address | create, update, delete | `prefer` |
| `syslog-host` | address | create, update, delete | `severity` (all facilities), `severity-FACILITY` (one facility), `port`, `facility-override` |
| `system` | `system` | update | `host-name`, `domain-name`, `name-servers` (ordered), `ntp-source-address` |
| `poe` | port | update | `admin-state` (`set poe interface IF disable`, permanent) |

The table `poe` and the SRX tables `security-zone`, `address-book-address`, `address-book-set`, `security-policy`, `nat-source-rule`, `nat-destination-pool` and `nat-destination-rule` are **covered by automated tests only** ([list](#live-verification-of-admin-profiles)). The table above describes their scope.

`members` and `trunk-vlans` are JSON arrays; the other list attributes (for example prefixes, servers, SRX zone interfaces and addresses) are one space-separated string in the text format of their profile, for example `"ge-0/0/6.0 ge-0/0/7.0"` for zone interfaces. Objects with statements outside the profile (for example NTP servers with keys, syslog hosts with `source-address` or `match`, DHCP ranges or attributes, filter terms with other match conditions) are left untouched and their change is refused.

Complete `admin_preview` arguments for enabled operations (`admin_apply` takes the same arguments and the `expected_plan_sha256` of the approved preview, see [MCP tools](#mcp-tools)):

~~~json
{"device": "junos-a", "table": "vlan-membership", "op": "update", "key": "ge-0/0/4", "changes": {"mode": "trunk", "trunk-vlans": ["D10", "D20"], "access-vlan": null}, "endpoint_impact": "ge-0/0/4", "reason": "uplink", "user_request": "Make ge-0/0/4 a trunk with D10 and D20.", "request_id": "jun-trunk-0001"}
{"device": "junos-a", "table": "lag", "op": "create", "key": "ae1", "changes": {"members": ["ge-0/0/6", "ge-0/0/7"], "lacp-mode": "active"}, "reason": "server bond", "user_request": "Create ae1 from ge-0/0/6 and ge-0/0/7 with LACP.", "request_id": "jun-lag-0001"}
{"device": "junos-a", "table": "static-route", "op": "create", "key": "198.51.100.0/24", "changes": {"next-hop": "192.0.2.1"}, "reason": "lab network", "user_request": "Route 198.51.100.0/24 via 192.0.2.1.", "request_id": "jun-route-0001"}
{"device": "junos-a", "table": "prefix-list", "op": "create", "key": "PL-LAB", "changes": {"prefixes": "198.51.100.0/24 203.0.113.0/24"}, "reason": "routing policy", "user_request": "Create prefix list PL-LAB.", "request_id": "jun-pl-0001"}
{"device": "junos-a", "table": "firewall-filter", "op": "create", "key": "FL-LAB@inet", "changes": {"terms": "t-src,192.0.2.0/24,c-src,accept t-rest,-,-,discard"}, "reason": "lab filter", "user_request": "Create filter FL-LAB.", "request_id": "jun-filter-0001"}
{"device": "junos-a", "table": "dhcp-pool", "op": "create", "key": "POOL20", "changes": {"network": "192.0.2.0/24"}, "reason": "lab clients", "user_request": "Create DHCP pool POOL20.", "request_id": "jun-dhcp-0001"}
{"device": "junos-a", "table": "ntp-server", "op": "create", "key": "192.0.2.123", "changes": {}, "reason": "time source", "user_request": "Add NTP server 192.0.2.123.", "request_id": "jun-ntp-0001"}
{"device": "junos-a", "table": "arp", "op": "clear", "key": "192.0.2.50", "changes": {}, "reason": "stale entry", "user_request": "Clear the ARP entry of 192.0.2.50.", "request_id": "jun-clear-0001"}
{"device": "junos-a", "table": "port-bounce", "op": "update", "key": "ge-0/0/5", "changes": {"admin-state": "disabled"}, "endpoint_impact": "ge-0/0/5", "reason": "stuck client", "user_request": "Bounce ge-0/0/5.", "request_id": "jun-bounce-0001"}
{"device": "junos-a", "table": "batch", "op": "update", "key": "batch", "changes": [{"table": "vlan", "op": "create", "key": "30", "changes": {"name": "VOICE"}}, {"table": "vlan-membership", "op": "update", "key": "ge-0/0/5", "changes": {"access-vlan": "VOICE"}}], "reason": "new VLAN", "user_request": "Create VLAN 30 VOICE and move the idle access port ge-0/0/5 to it.", "request_id": "jun-batch-0001"}
~~~

The following SRX request illustrates the `address-book-address` operation (automated tests only; NetOps 1.0.13 refused it with `profile_not_measured`).

~~~json
{"device": "junos-a", "table": "address-book-address", "op": "create", "key": "web-net", "changes": {"prefix": "198.51.100.0/24"}, "reason": "SRX policy", "user_request": "Add web-net to the address book.", "request_id": "jun-srx-0001"}
~~~

**VLANs and membership.** A trunk names its tagged VLANs and removes `access-vlan` and `voice-vlan` (`null`) in the same request; back to access removes `trunk-vlans` and `native-vlan`. A VLAN that the configuration still references is not deleted (`vlan_in_use`), a missing VLAN is `vlan_missing`, and a name reserved by Junos is `vlan_name_reserved`. Since 1.0.12 a VLAN statement that the port inherits from an `interface-range` or an applied configuration group is edited in that source, when the source configures no other port; otherwise the change is refused with `inherited_shared`, naming the other ports. A statement configured in two sources, `apply-groups-except`, group conditions and other inheritance forms are refused.

**Ports, aggregates and RSTP.** Speed and MTU changes are checked by the check account in `show interfaces IF`; a combination outside the profile is `junos_link_configuration_unsupported`, a slow read `junos_link_read_timeout`. On vJunos the speed is not committed (virtual ports): its syntax is the measured completion list, its effect on a physical EX or QFX port comes from the Juniper documentation. A LAG member must be a free physical port (`port_lag_member`, `port_protected`, `port_management_interface`); a global `bpdu-block-on-edge` also respects ports protected as `IF.0`. For that global flag the configuration read by the write account verifies the flag and the check account verifies the operational RSTP state (Junos shows no value of the flag in operational output). The undo of a combined speed and admin-state change can fail its readback and is then returned by the safeguard.

**Routing, IRB and VRRP.** Routes and IRB addresses refuse a change on the management path or its return route (`junos_l3_management_path`; `junos_l3_management_unreadable` when it cannot be determined) and objects outside the profile (`junos_l3_scope`); unreadable reads are `junos_l3_read_unavailable` and `junos_l3_read_timeout`. VRRP is refused when the device has no operational VRRP (`junos_vrrp_unsupported`). OSPF, prefix lists, route policies and BGP refuse the management path (`junos_routing_management`), objects outside the profile (`junos_routing_scope`), and the removal of a policy or prefix list that is still used, also by a BGP group or neighbor (`junos_routing_dependency`); unreadable reads are `junos_routing_readback_unreadable` and `junos_routing_read_timeout`.

**Firewall filters.** A term change or a new order is written as `delete term` and a new term placed with `insert ... before`. A binding on `fxp`, `em`, `me`, `vme`, `lo0.0` or a protected interface is `port_protected`; a filter on the interface that carries the management session or its return route, also by changing a filter bound there, is `junos_filter_management`. Also refused: a filter still bound for delete (`junos_filter_dependency`) and terms outside the profile (`junos_filter_scope`); unreadable reads are `junos_filter_readback_unreadable` and `junos_filter_read_timeout`. Removing a binding deletes only `input` or `output`.

**SRX zones, address book, policies and NAT.** These tables follow the Juniper SRX documentation and are covered by automated tests only. They have **no live measurement** ([list](#live-verification-of-admin-profiles)). The rest of this paragraph describes their behavior. A device without `security` configuration (such as an EX switch or vJunos-switch) refuses them with `junos_srx_unsupported`. Refused: the management path and its ingress zone (`junos_srx_management`), objects outside the small profile model (`junos_srx_scope`), a referenced object (`junos_srx_dependency`) and unreadable reads (`junos_srx_readback_unreadable`, `junos_srx_read_timeout`). The undo of a NAT rule keeps its position.

**DHCP.** Admin checks a relay interface that does not exist, a network with host bits and the MAC spelling itself; Junos refuses the other errors at commit. A relay on a protected IRB is not removed or moved. Refused: objects outside the profile (`junos_dhcp_scope`), a pool or server group still used (`junos_dhcp_dependency`), unreadable reads (`junos_dhcp_readback_unreadable`, `junos_dhcp_read_timeout`).

**NTP, syslog, system.** Name servers are an ordered list: from the first difference on they are deleted and set again in the wanted order. A host name outside the attribute pattern refuses the `system` table, so the undo can always return the name read from the device.

### Junos management, access and SRX maintenance

Use `admin_preview` followed by `admin_apply` with its `expected_plan_sha256`. Configuration profiles use Junos confirmed commits and support undo. Admin first reads the scoped configuration and configured host name with the check account. The built-in Junos `read-only` class can hide configuration. If either read is denied or empty, the write account supplies that configuration. Admin still requires `show version` on the check account to report the configured host name. The check account also reads operational state where available, such as uplink administrative status. Admin redacts secret values in scoped AAA replies before passing them to the readback or diagnostic code.

| Table | Key and supported changes |
|---|---|
| `login-user` | One username listed in the device's `junos_managed_login_users`. Create, update the Ed25519 public key, or delete a `read-only` user. Create takes `class: "read-only"`, a unique numeric `uid` and `ssh-ed25519` as one OpenSSH public key without its comment. |
| `radius-server`, `tacplus-server` | IPv4 address of an existing server. Update `timeout` or restore the platform default with `null`. RADIUS also supports `retry`. Server secrets and authentication order stay in the device's AAA configuration. |
| `snmp-v3-user-group` | Existing local USM username. Assign it to an existing VACM group with `group`. |
| `snmp-v3-access` | VACM group. Configure a default-context USM privacy rule with an existing `read-view` and optional `notify-view`. |
| `snmp-v3-target` | Trap target name. Set IPv4 `address`, one existing notification `tag-list` tag and existing `target-parameters`. Provision USM authentication and privacy credentials separately. |
| `poe-settings` | A physical port with a PoE controller. Set `priority` to `high` or `low`, or set `maximum-power` in whole watts on a controller configured for static management. |
| `analyzer` | Analyzer name. Select one logical `input` for ingress mirroring and one dedicated logical `output` on a different physical port. Supply `endpoint_impact` with the analyzer name. |
| `storm-control-profile`, `storm-control-port` | Define a named `bandwidth-percentage` and optionally exclude multicast or unknown unicast with `ignore-multicast` or `ignore-unknown-unicast`. Bind an existing `profile` to a physical ELS switchport. Unbind before changing a shared profile. |
| `port-qos` | Physical port. Configure `shaping-rate` with a rate such as `100m`. |
| `dot1x-port` | Logical access interface, with an existing authenticator RADIUS profile. Set `supplicant` and optionally `reauthentication-interval`. |
| `dhcp-security-group` | `VLAN@GROUP`, with one explicit access `interface` in the VLAN and optional `trusted: "yes"`. Set `trusted` to `null` to restore access-port trust defaults. Supply the VLAN name alone as `endpoint_impact`. DHCP snooping can affect every client in that VLAN. |
| `uplink-admin-state` | Explicit trunk or aggregate. Set `admin-state` to `disabled` or `enabled`, with `endpoint_impact` naming the target. Review all traffic carried by the uplink. The preflight checks protected interfaces, aggregate members and VLANs and requires dedicated management. |
| `routing-instance` | Instance name. Create a `virtual-router` with one existing L3 `interface`. The instance has its own routing table. An existing `lo0.0` membership can be removed after the management and dependency checks pass. Adding, retaining or restoring that membership is refused. Protection of explicitly protected ports, management IRBs and protected VLANs covers both attachment and removal. Admin also refuses explicit route leaking and interfaces referenced by global routing configuration. |
| `ipsec-vpn` | Existing SRX route-based VPN. Change `establish-tunnels` (`immediately` or `on-traffic`) or `df-bit` (`clear`, `copy`, or `set`). The st0 attachment may be explicit or come from one applied group containing a single unconditional binding. Admin checks the effective binding on the device. More complex inheritance requires a separate change. Use an independent management path. |

List other local login accounts in `accounts`, including both Admin logins. A managed username may be absent or have one explicitly assigned UID and one Ed25519 key under the built-in read-only class. Changes to `junos_managed_login_users` require enrollment. Login users, AAA servers and SNMP objects require explicit impact for changes to existing targets. Port profiles require impact for active interfaces. Analyzer, 802.1X, uplink and routing-instance requests always name the profiled key. DHCP security requires approval for the entire VLAN on create, update and delete.

Remote `admin_doctor` includes `firmware_preflight` from `show version` and `show system storage` as seen by the check account. It reports the running model and release and approximate staging space when the device identifies the filesystem. Use the reported capacity with the package-specific requirements. A missing or unreadable staging filesystem reports `unverified`. [Juniper upgrade preparation](https://www.juniper.net/documentation/us/en/software/junos/junos-install-upgrade/topics/topic-map/prepare-sotware-install-and-upgrade.html)

#### Junos system authentication and maintenance

Enable the applicable tables in the device's `opt_in` list and re-enroll. Junos AAA apply and undo require both management connections to use dedicated management interfaces. Keep the affected table enabled in `opt_in` until undo is complete. Keep an operator console available during authentication or restart changes.

| Table | Request and verification |
| --- | --- |
| `authentication-order` | Use `op: "update"`, `key: "system"` and `endpoint_impact: "system"`. Set `methods` to the ordered space-separated methods, for example `"radius tacplus password"`. Each remote method needs a configured target. An explicit order includes `password`. Set `methods: null` to restore the implicit local-password policy. A preview shows the entire ordered replacement. Undo restores the previous order or implicit policy. |
| `radius-target` and `tacplus-target` | Use one IPv4 address as `key` and `endpoint_impact`. Create with `secret-ref` naming a product vault API-token entry. Optional `timeout` and RADIUS `retry` set the timing at creation. Use `radius-server` or `tacplus-server` for timing updates. Delete takes empty `changes` and supports the last target in its configured list when its supported settings can be recovered. An active method must retain a target. Admin refuses ambiguous, inherited or accounting-dependent settings. Undo of a create checks the target identity before removal. Undo of a delete restores the original device-encrypted setting from the private Admin journal. |
| `system-reboot` | Use `op: "reboot"`, `table: "system-reboot"`, `key: "system-reboot"`, `endpoint_impact: "system-reboot"` and `changes: {}` in a standalone request. The write account needs `maintenance` permission and access to read the shared candidate. Admin checks for one healthy routing engine, an empty unlocked candidate, no scheduled restart and no pending commit. Apply requires the preview hash and returns `restarting` after sending the reboot confirmation once. The reboot interrupts traffic and management and has no undo. |

Poll `admin_status` with the change or request ID, or run `docker compose exec netops netops admin status --change-id CHANGE_ID` (or `--request-id REQUEST_ID`). Each call attempts a bounded read. Admin confirms after both accounts see a new boot with the expected identity and version and the configuration hash matches. The default return window is 900 seconds from the journaled request time. Set the optional device field `junos_reboot_return_seconds` to an integer from 60 to 3600 for hardware that boots more slowly. A boot timestamp earlier than the device clock at dispatch can leave the result unverified after clock drift. For `unknown`, check the device through the independent console before trying again. [Juniper reboot command](https://www.juniper.net/documentation/us/en/software/junos/cli-reference/topics/ref/command/request-system-reboot.html)

The Junos timed commit protects authentication writes through scoped configuration readback and fresh logins that must preserve the login, class and permissions of both accounts. Preserve the private Admin state directory and its key for undo of target deletion. The encrypted undo envelope is kept in the private operation journal. Successful exchanges with an external AAA server require an external test. [Juniper authentication order](https://www.juniper.net/documentation/us/en/software/junos/user-access/topics/topic-map/junos-os-authentication-order.html)

**Software upgrade support.** Admin provides the read-only `firmware_preflight` in remote `admin_doctor` and the separate `system-reboot` operation, whose verification expects the same Junos version after restart. Admin has no managed upgrade operation, package staging or installation, or post-upgrade verification. Fixtures cover the preflight, standalone reboot checks and observation of a changed version with a later boot. On vJunos-switch 26.2R1.7, an approved Admin reboot returned `restarting`. A fresh Admin runtime confirmed the new boot, the same version and configuration hash, and both management identities. The lab lacks a second compatible Junos image for a live upgrade and a physical Junos switch for hardware verification.

For a manual software upgrade, record the current model, version, boot time and management logins. Create a verified configuration backup and retain the prior bootable image and console access. Select the vendor-approved package for the exact model and supported upgrade path, verify its published checksum, and compare the required staging capacity to `firmware_preflight`. Stage it using the model's documented procedure and validate the package and configuration before installing. After reboot, verify the expected new version, a later boot time, both management accounts and the configuration baseline. If the device fails these checks, use its documented console recovery procedure and the retained release and configuration. [Juniper software installation](https://www.juniper.net/documentation/us/en/software/junos/cli-reference/topics/ref/command/request-system-software-add.html)

On SRX, use `table: "chassis-cluster-failover"`, `op: "failover"`, the data redundancy-group ID as `key` and `endpoint_impact`, and `changes: {"node": 0}` or `{"node": 1}`. Both accounts must see the same group and use separate dedicated management endpoints. The group must have a healthy secondary and no manual override. Apply confirms when both accounts see the selected node become primary, the failover counter increment once and all checked links remain healthy across three reads. Treat an `unknown` result as requiring operator inspection before another attempt. The manual override can be cleared through an independent management path with `request chassis cluster failover reset redundancy-group GROUP`. [Juniper redundancy-group failover](https://www.juniper.net/documentation/us/en/software/junos/chassis-cluster-security-devices/topics/topic-map/security-chassis-cluster-redundancy-group-failover.html)

Hardware forwarding, PoE delivery, external AAA and SNMP exchanges, and physical non-ELS and SRX platforms require separate qualification. The access profiles select the ELS hierarchy and refuse legacy switching syntax. SRX checks use documented Juniper output and simulated transport. [Junos verification boundaries](verified-support.md#juniper-junos)

### Port bounce, PoE and PoE cycle

Use `admin port-bounce` or `admin poe-cycle`. The MCP tables are `port-bounce` and `inline-power`, with `op: update` and `changes: {"admin-state": "disabled"}`. Admin commits `set interfaces IF disable` or `set poe interface IF disable`, checks the off state and holds for five seconds. A second commit deletes that disable statement. Admin normally waits up to 30 seconds for a previously connected link or 60 seconds for a powered endpoint. See [endpoint checks for port maintenance](#endpoint-checks-for-port-maintenance). Junos checks inherited switchport configuration and protects aggregates, MC-LAG interchassis links and management paths through IRBs. The permanent `poe` table has no live measurement. Live acceptance confirmed the bounce on vJunos-switch 26.2R1.7 and verified the PoE capability refusal.

For the outage estimate, include the off-state read, the five-second hold, the return commit and link or endpoint startup. A Junos commit took 15–150 seconds in the lab. The port stays disabled until the return commit takes effect, so the outage can exceed the five-second hold by the full return commit time.

### Endpoint checks for port maintenance

For a port bounce or PoE cycle on ExtremeXOS, EOS, Junos, IOS and IOS XE, and a port bounce on NX-OS, an eligible discovery neighbor requires `endpoint_impact` naming the port, and a tagged port or trunk requires exactly one eligible endpoint.

Preview and doctor show no qualification notice for these actions (NetOps 1.0.13 printed `live verification` or `automated tests only`); a port action runs alike on every model and firmware. The models and builds with a recorded live apply are listed in [verified support](verified-support.md#live-acceptance-of-admin-in-netops-1014) and in the `measured_evidence` of the profile.

An LLDP neighbor with enabled WLAN AP or Telephone remains an endpoint when Bridge is also enabled. Station alone is an endpoint. Bridge alone or with Station qualifies as a `downstream_switch`. Admin refuses Router, DOCSIS Cable Device, Repeater, C-VLAN or S-VLAN Component, Two-Port MAC Relay, Other, and missing, unknown or unreadable capabilities.

On IOS, IOS XE and NX-OS, CDP can identify a phone, an access point with Trans-Bridge and a recognized AP platform, or a downstream switch with Switch, an explicit peer MAC and eligible capabilities. Router, repeater and ambiguous CDP switch identities are refused. Both protocols must qualify when present. LLDP and CDP count as one physical neighbor when a pair matches uniquely by peer MAC or by management address, remote port and system name together. Unpaired observations count separately.

A downstream switch qualifies on every platform with port actions: ExtremeXOS, EOS, Junos, IOS, IOS XE, NX-OS and a FortiSwitch through FortiLink (see below). The switch must be the sole physical discovery neighbor, including on untagged ports. Enter the exact port key in `endpoint_impact` (CLI `--endpoint-impact`). Without it, `endpoint_impact_required` explains that the outage affects all devices behind the switch. The protections of each platform that predate the downstream switch support apply unchanged: protected ports, management VLANs, the SSH management-path check of the platform (on ExtremeXOS over the [verified VR list](#extremexos-virtual-routers)), and LAG, MLAG or vPC restrictions. An ineligible neighbor normally gives `port_lldp_neighbor` on an access port, `port_cdp_neighbor` for NX-OS CDP, or `port_uplink` for the tagged-port restriction.

**What Admin does not check behind a downstream switch (from NetOps 1.0.14).** Admin does not check whether the selected port carries the default gateway or another default next hop of the switch, the path to an Admin SSH source (the write or the check session) beyond the SSH management-path check named above, or a spanning-tree root port. NetOps 1.0.14 development builds refused such ports with `port_stp_root`, `port_stp_unreadable`, `port_upstream_path` and `port_upstream_path_unreadable`; these checks are removed. A port action without a safeguard sends its on step over the same SSH session as its off step: when the off step cuts the Admin session or the uplink of the switch, the on step may not reach the device and the port stays down until a person restores it on the console ([recovery](#one-shot-port-action-recovery)). Choosing the port is the responsibility of the person who approves `endpoint_impact`.

| Code | Platforms | Condition |
|---|---|---|
| `port_safeguard_margin` | NX-OS | The timer cannot cover the 180-second switch return plus the write, hold, readback and confirmation reserves. |

On ExtremeXOS, EOS, Junos, IOS, IOS XE and NX-OS, preview shows the eligible neighbor's classified capabilities, chassis identifier and advertised System Name in `port_impact.neighbors`. For an eligible downstream switch, preview also shows its class and warns about the outage. The plan hash binds the identity and capabilities. CDP uses the peer MAC when available and can use Device ID for other endpoints. Apply rereads and classifies neighbors before writing.

After the on step, confirmation requires both the expected power or link state and the return of the approved downstream switch chassis on the same port. The check account reads the returned state, the port link and the discovery neighbors. The chassis counts only while the port link is up and only from an entry that is new after the on step, because a switch can keep the LLDP entry of a neighbor after the link is lost until its TTL expires (ExtremeXOS 33.7.1.6 on X435-8P-4S keeps it up to 120 seconds; NetOps 1.0.14 before this fix confirmed a PoE cycle from such an entry while the link was still down). On ExtremeXOS (`age N seconds` of `show lldp port N neighbors detailed`), EOS (`age N seconds`) and Junos (`Age: N secs`) the entry must be younger than the time since the wait after the on step started. IOS, IOS XE and NX-OS print the remaining hold time, not the age: there the wait must first read the port link down or the approved chassis absent; for a port bounce the off readback (admin down, link down) is that reading, after a PoE cycle a reading after the on step. A downstream switch that the port powers but that also has its own power supply keeps its link and its discovery entry through a PoE cycle (a switch that draws no power from the port is refused before the write with `poe_device_not_powered`): on IOS and IOS XE no reading shows the link down or the chassis absent, so such a PoE cycle always ends `unknown` (`action_up_failed`); use a port bounce for such a switch (NX-OS offers only the port bounce, whose off readback is the gap). An unreadable link, neighbor list or age confirms nothing. Partial boot output can be retried within the 180-second downstream-switch return window. For one-shot port actions without a timed safeguard, an unverified return at the end of the window results in `unknown` (`action_up_failed`) and Admin blocks the device. An NX-OS port bounce settles a failed return verification through its scheduler safeguard and reports the settlement outcome. No check is added before the write. A missing or different chassis prevents confirmation. After an interruption of a one-shot action, both `admin recover` and the restoration check of `admin_unblock_preview` and `admin_unblock` require the port link up and the approved chassis as the single neighbor. `admin recover` additionally requires that the journal holds the proven return (`neighbor_chassis` in the `on_observed` state, which only the wait above writes); it never accepts a fresh entry in its place. `admin_unblock_preview` and `admin_unblock` accept either that journaled return or a current reading that itself proves a fresh entry by the same rule: on ExtremeXOS, EOS and Junos every approved entry is younger than the time since the journaled `on_sent` step (counted in whole journal seconds, one second less). On IOS and IOS XE, which print no age, or without a journaled `on_sent`, `admin_unblock` has only the journaled return; without it the reading confirms nothing, the operation stays `unknown` and the device stays blocked. An NX-OS port bounce has no `on_sent` or `on_observed` step and uses the safeguarded recovery: `admin recover` requires the `neighbor_chassis` journaled in `cycle.after` and the approved chassis as the single current neighbor, and `admin_unblock_preview` and `admin_unblock` apply the standard profile checks without this LLDP check. A FortiSwitch through FortiLink reads no chassis: neither command checks LLDP at the return, and both use the PoE or port state criterion. Other endpoints, such as access points and phones, use the normal observation windows and the power or link criterion; their LLDP entry is not part of the confirmation.

A `measured_evidence` record with `"neighbor_class": "downstream_switch"` documents a live action behind a downstream switch; it does not change the preview.

**FortiSwitch through FortiLink.** The FortiLink LLDP summary available through FortiOS lists a device name and remote port ID. For a port bounce, a neighbor with the Bridge capability or the LLDP-MED type Network is treated as a downstream switch. An active port needs `endpoint_impact` naming the port key (`endpoint_impact_required`). The plan binds the observed device name and port ID (`cycle_state.downstream_switch`, part of `plan_sha256`, compared again before the write), and the preview warns that the outage affects all devices behind it. The bounce verifies the return by link state. A profile change of `switch-controller managed-switch/ports` on such a port is refused with `port_protected`. For PoE cycle eligibility and verification see [FortiSwitch ports through FortiLink](#fortiswitch-ports-through-fortilink).

### One-shot port action recovery

On EOS, IOS, IOS XE, ExtremeXOS and Junos, approve the preview hash before applying and name an active or powered port in `endpoint_impact` (CLI `--endpoint-impact`). The journal records the off and on commands and observations. `confirmed` requires both observations, an independent check-account read, matching configuration, accounts and audit postchecks. The actions have no timer or save step and return `undo_not_applicable` for undo. The [1.0.14 live Admin acceptance](verified-support.md#live-acceptance-of-admin-in-netops-1014) records confirmed actions and exercised refusals by product and firmware.

The same recovery rules apply to these platforms and to FortiGate-managed FortiSwitch ports. For an unfinished action, `admin recover` reads the device without writing to it. It can confirm the action if the journal proves both phases and the fresh restoration and post-operation checks pass. If the off or reset command may have reached the device and the evidence is incomplete, recover records `action_interrupted`. If it can establish that the command was never sent, it records a rejection.

All three one-shot reason codes below end with `unknown` and block further Admin changes to the managed device. For a FortiLink action, the block applies to the FortiGate device entry. Inspect the journal's port readback, which may have unreadable fields. Restore the port using the device console if needed. On Junos the disabling commit persists, so delete the disable statement and commit.

After verifying restoration, an operator can lift the block with `admin unblock`. With `mcp_undo: true`, `admin_unblock_preview` can also prepare an approved `admin_unblock` when it verifies port restoration, the expected configuration and check-account readback, the administrator-account baseline and that no safeguard remains. Lifting the block leaves the recorded result `unknown`. A new Admin change to repair configuration can run once the device is unblocked and the usual checks pass.

Journals that contain a pre-upgrade safeguard follow their original recovery path. NX-OS port bounce still uses its timed checkpoint safeguard and follows that platform's recovery path.

### Targeted clear

`op` `clear` removes one operational entry, changes no configuration, needs the approved preview hash and **cannot be undone** (`undo_not_applicable`). Commands (counters, MAC and ARP measured live on vJunos-switch 26.2R1.7; IPv6 neighbor and BGP only syntax and refusals):

| Table | Key and `changes` | Command |
|---|---|---|
| `port-counters` | physical port, `{}` | `clear interfaces statistics IF` |
| `fdb` | one MAC address, `{}` | `clear ethernet-switching table MAC` (positional; the keyword `address` is read as a MAC) |
| `arp` | one IPv4 address, `{}` | `clear arp hostname ADDRESS` |
| `neighbor-discovery` | one IPv6 address, `{}` | `clear ipv6 neighbors host ADDRESS` |
| `bgp-neighbor-refresh` | one peer address, `{"mode": "soft-inbound"}` or `{"mode": "soft"}` | `clear bgp neighbor ADDRESS soft-inbound` or `soft` |

The check account reads the target before and after; `confirmed` needs proof against the state before: counters with a new `Statistics last cleared` time, the same port and link state, and each traffic counter lower than before or at most 64 packets (64 × 1522 bytes); a MAC entry gone or learned again with a newer time; an ARP or IPv6 neighbor entry absent at readback; for `soft-inbound` an established peer with the Refresh capability, a higher count of sent Refresh messages and an unchanged flap count. Outbound `soft` needs an established peer with advertised prefixes (otherwise `clear_no_entry` before the command); it is sent, but its effect cannot be verified, so it ends `unknown`. Otherwise the result is `unknown`. Refused: protected and management interfaces, also logical interfaces and IRBs (`clear_protected_target`), invalid targets (`clear_invalid_target`), a missing port (`port_missing`), no entry (`clear_no_entry`; Junos does not clear a neighbor in the reachable state), several entries (`clear_ambiguous_entry`) and unreadable reads (`clear_readback_unreadable`). Measured live: counters, a MAC entry and an ARP entry, and the refusals; the IPv6 neighbor and BGP modes have syntax and refusal evidence only, and their readbacks are adapted from the Juniper CLI Reference and covered by automated tests only.

### Related changes as one batch

`table` `batch` (see [MCP tools](#mcp-tools)) puts 2–32 reversible steps into one candidate with one `show | compare` and one `commit confirmed`, with one preview, one `plan_sha256` and one undo. Every step is checked against the state the earlier steps predict; when the commit or the readback fails, the whole batch is returned. Measured live: preview, confirmed batch, a batch returned after a refused CLI line, and undo.

### Backup and restore

`admin backup-junos --host H --login L --ssh-sha256 SHA256:... --directory DIR` (optional `--port`, `--keep`, default 7, and `--rescue`) without `--confirm` validates the target and the destination and returns a preview with `plan_sha256` without contacting the device. With `--confirm PLAN_SHA256` it reads `NETOPS_BACKUP_KEY` and `NETOPS_BACKUP_PASSWORD`, reads `show configuration | no-more` (the hierarchical text that `load override` accepts; a `super-user` account sees the secrets, a `read-only` class gets `ACCESS-DENIED` sections and is refused) and stores the configuration sealed with AES-GCM in a private directory outside a Git worktree; the reply carries only names, counts and SHA-256 digests. With `--rescue` it first seals the previous rescue configuration in its own retention series when one exists, then runs `request system configuration rescue save` and checks the line count of the new rescue configuration. `admin backup-junos-unseal --input FILE --output FILE` writes a private `.conf` file.

`admin restore-junos --host H --login L --ssh-sha256 SHA256:... --input SEALED-BACKUP` (optional `--minutes` for the `commit confirmed` timer, 2–60, default 10) needs a login that can read the complete configuration and load and commit it in `configure exclusive`. It previews the restore without a write: it compares the normalized texts and returns the numbers of added and removed lines and `plan_sha256`, which binds the target, the backup and the current configuration. With `--confirm PLAN_SHA256` the current configuration must still have the planned digest and no `commit confirmed` may be pending (`foreign_config_session`); the current configuration is sealed first as the return artifact `undo_artifact` (restorable with the same command); then `load override terminal`, `commit confirmed MINUTES comment "netops-restore-<id>"`, a readback that must equal the backup, and `commit comment "netops-restore-<id>-ok"` while the own commit is still the newest pending one. A restore identical to the current configuration is a no-op (`confirmed`, `changed: false`). While its own commit is the newest pending one, Admin returns at once when the readback differs from the backup, when the comparison itself fails or when less than 45 s of the timer are left, by loading the saved current text with a plain `commit comment "netops-restore-<id>-revert"`. When the newest commit is no longer its own pending one, Admin sends nothing more. In both cases it reads the configuration again and ends `reverted` when it equals the saved one, otherwise `revert-failed`. When a read after the commit fails or the confirmation is not proven, the result is `unknown` with `commit_label`, `pending` (the last observed timer state, `null` when it is not proven), `rollback_minutes` and `undo_artifact`: do not rely on the device timer; inspect that commit, the pending state and the artifact. A backup of another target is refused (`backup_target_mismatch`), a refused restore is `backup_restore_refused`. Measured live: a restore of a test backup and its return, an immediate return after a readback mismatch, and the refusals of a read-only account.

### Verified live and limits

Live on vJunos-switch 26.2R1.7: VLAN create, rename and delete, trunk with native VLAN, voice VLAN, a 240-character description with diacritics, an inherited membership; MTU and a bounce; LAG membership and RSTP edge, cost and priority; IPv4 and IPv6 static routes, dual-stack IRB addresses and the VLAN binding, a VRRP group (virtual address, priority, preempt; no failover between two nodes); OSPF and OSPFv3 interfaces, prefix lists and route policies; firewall filters (inet and inet6, term order, input and output bindings); DHCP pools, reservations and relay; NTP, syslog, host name, domain and name servers; batches; backup and restore; clears of counters, a MAC and an ARP entry. The configuration changes were read back and the reversible ones undone; bounce and clear cannot be undone; the listed refusals were run too. Covered by automated tests only: every SRX table (vJunos-switch has no `security`, so live only the refusal `junos_srx_unsupported`), BGP refresh (live operational probes only), speed and auto-negotiation on a physical port, PoE, and the IPv6 neighbor clear.

On vJunos-switch 26.2R1.7 without a BGP license, a commit answers `warning: requires 'BGP' license` together with `commit complete`; Admin accepts exactly that warning (license name `BGP`) only in a completed commit, and any other warning, including one naming another license, or error still fails the change. The tolerance rests on these measurements (the commit completed and the check account read the change back; a later confirmation commit without a BGP change answered only `commit complete`); Juniper's vJunos-switch overview only says in general that license check messages can be ignored. Measured live with a local AS (`routing-options autonomous-system`) configured, in this order: an external group and its first neighbor created in one hash-bound batch were read back by the check account (`show bgp group` with the neighbor and the group's peer AS, `show bgp neighbor` with the group, routing instance `master` and state `Idle`) and confirmed; a second neighbor with its own peer AS was then added to that confirmed group, read back, confirmed and undone on its own; finally the batch was undone as one operation. For each of the two changes the configuration SHA-256 before its apply matched the one after its own undo (the second neighbor: the configuration with the batch group; the batch: the configuration before the batch). Known limits, both failing closed with `check identity unavailable` and an immediate return: the check account's `show bgp group` shows a group without neighbors only as the license warning, even with the local AS, so a new group needs its first neighbor in the same batch; and a group whose only neighbor sets another peer AS is shown with the neighbor's AS, so give the first neighbor the group's peer AS (or none). A `bgp-neighbor` on an existing group needs no batch.

## FortiADC pool member

On FortiADC, Admin supports real servers, real-server pool members and virtual-server status. These changes use MCP `admin_preview`, `admin_apply` (with `expected_plan_sha256`), `admin_undo_preview`, `admin_doctor` and `admin_status`, and the operator commands `preview`, `apply`, `undo`, `enroll`, `doctor`, `status` and `recover`. Each change is planned from a fresh snapshot, needs a valid enrollment, is read back by the separate check account and is recorded in the journal and the Admin operation log with its `request_id`. The profiles list FortiADC-KVM 7.6.7 build0676 as their tested build; another build can proceed with `firmware_support` status `untested` and, from 1.0.17, an advisory `firmware_untested` warning in live results, and an HA primary is accepted ([HA pair](#ha-pair)).

The table `load-balance pool/pool_member` uses the key `POOL:MEMBER`, the pool name and the number of the pool member entry, for example `example-pool:2`. The real server is selected at creation. An update can change `status` (`enable`, `disable` or `maintain`), `pool-member-service-port` (default 80), `pool-member-cookie` and `pool-member-weight` (default 1). The device spells the last three with underscores (`pool_member_service_port`, ...); Admin translates them. A member created without a cookie gets the cookie `rsN` from the device (N is the member number, measured on 7.6.7 build0676); Admin treats `rsN` on member N as that default, so do not send it explicitly.

- **Status** (`op: update`, `changes: {"status": "disable"}`): before any write, every virtual server that uses the pool must keep at least one enabled member whose health check is up (`diagnose server-load-balance vs_stat`, read with the write account); otherwise the request is refused with `no_healthy_member`. A virtual server that selects pools by content routing or schedule refuses the change only when it may select this pool or its pools cannot be read (since 1.0.12).
- **Add** (`op: create`, `real-server`, optional `pool-member-service-port`, and `status` `disable` or `maintain`): a new member is never created enabled; enable it with a separate update once its health check is up. Refused before any write when the member number is used, the real server is not configured, or the same real server with the same port is already a member.
- **Remove** (`op: delete`, empty `changes`): only a member with status `disable` or `maintain` and settings within the profile. The last member can be removed by undo of its creation when no virtual server uses the pool directly or through dynamic selection.

The table `load-balance real-server` supports creating a static backend and changing its IPv4 address or FQDN and status. A change that takes a backend out of service or invalidates its measured health must leave a healthy alternative for each affected active virtual server. The table `load-balance virtual-server` supports status updates for virtual servers with a statically verifiable pool. Preview reports the affected virtual server in `service_outage` when the request takes it out of service. The protections also cover related objects in the backend, pool and virtual-server configuration.

Preview example (MCP `admin_preview` arguments; `admin_apply` takes the same and `expected_plan_sha256`):

```json
{"device": "adc-a", "table": "load-balance pool/pool_member", "op": "update", "key": "POOL_WEB:2",
 "changes": {"status": "disable"}, "reason": "patching web2", "user_request": "take web2 out of the pool",
 "request_id": "adc-web2-off-0001"}
```

**Return of an unverified change (platform property, not a device safeguard).** FortiADC 7.6.7 offers Admin no on-device timed return: its CLI has no `automation-stitch`, scheduler or cron (all answer `Parsing error`, read on a standalone FortiADC-KVM 7.6.7 VM). The FortiADC documentation describes alert policies of type `schedule` with a CLI script action, which might serve as one; this was not measured, because measuring it needs device writes outside the approved test pool, so Admin does not use it and does not claim it. Admin therefore returns an unverified change itself, in the same run: when the write, the readback of the write account or the readback of the check account fails, it writes the inverse (the previous status, the delete of a new member, the create of a removed member from its read settings) and verifies the snapshot against the state before. The result is `reverted` when that holds, `revert-failed` or `unknown` (the device is blocked) otherwise; preview names this as `return_mechanism`, and the journal records `compensation_*` steps and a `safeguard` with `fire_at` `none`. **If the Admin process, the host or the management path is lost after the write, nothing on the device returns the change.** Run `admin recover`: it returns an interrupted change that was not confirmed in the same way. Enrollment uses the same mechanism: `admin enroll --device adc-a --probe POOL:MEMBER:REAL_SERVER:PORT` creates an unused member number disabled (a real server and a port that are not yet a member of that pool), lets the compensation remove it and verifies the pool before and the check account; it proves the write, readback and compensation path, not an on-device timer.

**Concurrent administration.** Admin reads `diagnose system ps` in its held write session before a change. The journal counts visible SSH terminals beyond its own write and check terminals, including another terminal using the same login. An unavailable or ambiguous list records `foreign_sessions_unreadable`. This source covers SSH terminals. For configuration writes, Admin binds the audited configuration outside the approved values to the preview and compares that scope again after the write. Fields whose ciphertext changes with each export are compared by presence. A change through SSH, GUI or API that persists in the export can trigger compensation. Admin restores only approved values, and an unverified or conflicting target is left for operator review. The write account inventory still needs to match the configured `accounts`, or the write and check logins when `accounts` is omitted.

**Configuration audit before and after a change.** Since 1.0.14 Admin evaluates the eight FortiADC auditor rules as on the other platforms, on the full configuration export of the device (`get system status`, then `show full-configuration`), validated by the Auditor's live FortiADC collector. The export is read with the write account in the SSH session of the operation; Admin logs in only when the operation has no session yet (preview, doctor) and never logs in a second time. One read is bounded to 180 s and 8 MiB for both commands, 30 s without output and 1024 pager continuations. Preview and apply read the export once before the change: a blocking (`high` or `medium`) finding is reported as before (`audit_findings_before`, `audit_coverage` with the state of each rule); there is no predicted text on FortiADC. A change that passes its postcheck reads the export once more and compares it with the audit before: a new blocking finding returns the change through the compensation (journal `audit_failed`, result `reverted` with reason `audit finding`, `audit_findings` names the rules), an export that cannot be read completely returns it with `audit unavailable` (`audit_failed` names a fixed class such as `truncated`, `pager`, `timeout`, `output-limit`, `command-refused`), an evaluation that is not complete returns it with `audit incomplete` (`audit_incomplete`), and a write session lost during the read leaves the return to `admin recover` (`audit_failed`, `compensation_recovery_pending`, result `unknown`). A successful audit is journaled as `audit_passed` (`8 rules, N findings before, none new; 1 not evaluated before and after: factory-provenance-unproven`). These two full reads belong to an ordinary change, an undo and the enrollment self-test; measured on FortiADC-KVM 7.6.7 build0676, one read took 44 to 48 s (about 234 KB), so such an operation takes about 90 to 95 s longer than before 1.0.14, and preview and doctor about 45 to 50 s longer. A clear (`slb-session`, `slb-persistence`, `waf-block-ip`) reads no full export: it changes runtime state only, and Admin compares the configuration by the local SHA-256 of its four-section snapshot with `ENC` values masked (rule `fortiadc.session-clear` `not-evaluated`), which is not a checksum of the device. `admin certificate-import` writes only `system certificate local`, which no audit rule reads at any severity. The scope tests enforce this exception for the import. The interface profile is the only profile that writes a table read by a `medium` or `high` rule. Its `allowaccess` allowlist excludes plaintext services, and the post-write audit still checks for new blocking findings. `admin recover` runs no audit: it returns the verified state before the change, and when it cannot prove that state the result stays `unknown`. An export that cannot be read completely, a failed login or a lost session of the write account refuses preview, apply before the write and doctor (`audit policy` `refused`) with `fortiadc_audit_unreadable`; `reason_details` names the class. The rules are evaluated completely only for a write account that is a system administrator (`is-system-admin yes`) in a single VDOM: an account with an access profile does not see the other administrators (`visibility:admin-rows-unverified`), and a second VDOM or a VDOM override is outside the scope; such an export refuses the change as an incomplete audit. A rule that stays not evaluated for a reason inherent to the export (`factory-provenance-unproven`, whose bindings may change outside Admin) does not refuse the change; preview names it in `audit_unevaluated`. The FortiADC audit change itself does not require a new enrollment. Use `admin recover` for an interrupted operation journaled before the audit change (step `audit_not_run`). Enrollment requirements for a full release upgrade depend on the other changes included in that upgrade.

The write login must be a FortiADC system administrator (`is-system-admin yes`), limited by a trusted host to the Admin host; a login without it is refused by the health precheck. The check login is a second, read-only login (the Helper read profile) with the trusted host of the Admin host; it reads the pool with `show load-balance pool POOL` and its identity with `get system status`. See [Accounts and least privilege](../components/netops-helper/docs/read-only-accounts.md).

**Retired operator commands.** Admin refuses `pool-member`, `pool-member-add` and `pool-member-remove` before contacting the device, including requests with a hash from an earlier preview. Submit changes on `load-balance pool/pool_member` through the audited profile workflow above. Use `admin_preview` and `admin_apply` in NetOps or `preview` and `apply` in the standalone Admin engine.

## FortiADC operations added in 1.0.12

The tested build of every FortiADC table and operation below is FortiADC-KVM 7.6.7 build0676; other builds can proceed and report `firmware_support` status `untested` with an advisory `firmware_untested` warning in live results. "Measured" means a live run through Admin on a lab FortiADC-KVM 7.6.7 build0676 (standalone) in November 2026, compared with an independent CLI read; everything else is covered by automated tests only. The return of an unverified change is the [compensation in the same run](#fortiadc-pool-member), not a device timer. Flow and undo are as for [FortiOS](#fortios-operations-added-in-1012); a clear and a certificate import have no undo.

| Operations | Write account | Check account |
|---|---|---|
| Pool members, real and virtual servers | system administrator (`is-system-admin yes`) | a second login with the Helper read profile |
| Clears | as above; its own interactive CLI login also reads the cleared tables in the preview and readback | as above, for the identity and configuration only |
| Certificate replacement | as above; a password credential when protected client SSL profiles or virtual servers must be resolved over HTTPS | as above |
| `admin certificate-import` | as above, with a password credential (pinned HTTPS) | as above, with a password credential (pinned HTTPS) |

### Real servers, virtual servers and pool member settings

These extend the tables of [FortiADC pool member](#fortiadc-pool-member):

- `load-balance real-server` (key the name): `create` with `type` `ip` and `ip`, or `type` `fqdn` and `fqdn`, and `status`; `update` of the address and `status`. Undo of a create deletes the real server and is refused while it is a pool member. A status or address change that takes the backend out of service needs, for every active virtual server whose pool uses it, another enabled member whose health check is up (`no_healthy_member`).
- `load-balance virtual-server` (key the name): `update` of `status` (`enable`, `disable` or `maintain`) for a virtual server with a static pool that has members. Taking a serving virtual server to `disable` or `maintain` is reported in `service_outage` and in the preview as a service outage; enabling it needs an enabled backend.
- `load-balance pool/pool_member`: an update can also change `pool-member-weight`, `pool-member-service-port` and `pool-member-cookie`; a port change of an active member needs a healthy alternative.
- A virtual server that selects pools by content routing or schedule no longer refuses every change: Admin reads the pools it may select (its stored pool from `vs_stat` and the content-routing and schedule-pool entries) and refuses only when one of them is affected or cannot be read.

Measured: maintain and disable of a virtual server with return to enable, a real-server status change while its members served two pools, a weight, port and cookie change with undo, create and removal of IPv4 and FQDN real servers, and an IPv4 address change with undo. Automated tests cover preview, apply, independent readback and undo of a change to an existing IPv4 or FQDN address. The FQDN change uses a measured listing with the new FQDN substituted for the post-write readback. A content-routing or schedule virtual server was not present in the lab; that path is covered by automated tests with measured outputs. Known limit: an undo writes `status enable` and the default cookie `rsN` explicitly where the device had omitted them; this was measured as an identical configuration hash on the lab build only.

### Health checks, pool rollout and management configuration

These profiles use the FortiADC compensating return and an independent configuration readback. Apply requires the approved preview hash. The additional `show` sections follow the table selected by the request.

| Table | Key and supported changes |
|---|---|
| `system health-check` | Check name. Create an HTTP, HTTPS or TCP check. Update its port or interval and, for HTTP(S), request path and expected HTTP status. `match-type: match_status` selects status matching for HTTP GET. |
| `load-balance pool` | Pool name. Create the pool or update `health-check-ctrl` and `health-check-list`. Configure the named health check first. |
| `load-balance virtual-server/rollout` | Virtual server name. Stage a disabled static IPv4 server with an interface, address, port, profile, method and existing pool with members. Update `load-balance-pool` to cut over an existing server. Use the existing virtual-server status profile to enable a staged server. |
| `system interface` | Interface name. Update administrative `status` and the configured services in `allowaccess`. |
| `system snmp user` | Existing SNMPv3 authPriv user name. Update `status` and retain the current authentication and privacy credentials. |
| `system snmp user/lifecycle` | Create or delete a SHA-256/AES authPriv polling user on UDP/161. Both operations take the `auth-pwd-ref` and `priv-pwd-ref` vault entry names and `endpoint_impact` equal to the user name. Create also takes `manager`, the IPv4 source address of Admin's SSH session. |
| `system dns`, `system time ntp` | Keys `dns` and `ntp`. Update `primary` and `secondary` IPv4 DNS servers, or the existing unauthenticated `ntpserver` in slot 1 with synchronization enabled. |
| `log setting global_remote` | Numeric target ID. Create or update the IPv4 syslog `server`, `port` and `status`. |
| `router static` | Numeric route ID. Create or delete a non-default IPv4 route with a `destination`, `gateway` and optional `distance`. |

Enable `system interface`, `router static`, `system dns` and `system snmp user/lifecycle` individually in the device's `opt_in`. The two path tables require a `protected["system interface"]` inventory. Re-enroll after changing the device entry.

On FortiADC-KVM 7.6.7 build0676, the interface commands `set alias` and `set description` are refused with `-284`. Deleting the last NTP server while synchronization is enabled is refused with `-56`. The Admin NTP profile updates the existing slot in place.

For a pool or check that serves traffic and for an active virtual-server cutover, set `endpoint_impact` to the request key. Admin checks the original healthy backend and verifies the selected pool and at least one enabled, healthy backend using `vs_stat` after the change. Adding or removing a static route and changing interface status or administrative access also require `endpoint_impact`. Admin protects the management interfaces and refuses routes that cover the observed SSH management sources. For DNS, NTP and syslog, confirm endpoint impact when removing or disabling a configured target. Set `endpoint_impact` when creating an enabled syslog target if undo will remove it.

The SNMPv3 lifecycle requires a live preview, an enabled SNMP agent and one authorized manager at `manager/32`. Every visible SSH session for the write login must have that source address. Use a dedicated write login if other sessions originate elsewhere. Before creating or restoring a user, Admin checks that the enrolled IPv4 interface permits SNMP and that the agent returns an SNMPv3 discovery report on UDP/161. The user name must fit the 32-byte USM limit. The two distinct vault entries must be of kind `api-token` and contain 8–64 characters of the Fortinet CLI-safe alphabet. Use separate SSH write and check accounts. Admin checks the scoped configuration with both accounts and requires an authenticated and encrypted `sysUpTime.0` reply before deletion and after creation or restoration. The target user must match the profile's security level, algorithms, port and single manager. Keys protected under either SNMP user table are refused. The lifecycle supports create, delete and their undo. In-place credential rotation is unsupported. The existing status profile can still manage other authPriv users.

Undo uses the approved undo preview hash. Undo of deletion restores the user with the original vault references. If the credential proof fails just after creation, the held operation can remove the user once a fresh export and the check account confirm the newly created target and the export confirms that the surrounding configuration still matches the approved scope. Recovery after an interrupted operation still requires the credential proof. Changed vault values report `secret_object_changed`. A negative credential proof reports `secret_readback_unverified`, and an internal probe failure reports `fortiadc_snmp_probe_failed`. An unverified return requires intervention. An Admin run on standalone FortiADC-KVM 7.6.7 build0676 confirmed creation and deletion with independent readback, proved the new credentials by authPriv polling, and verified compensation after a failed proof. Separate tests exercise SNMPv3 protocol behavior using a loopback agent and replay the workflow with fixtures. Physical verification is pending. [FortiADC 7.6.7 system CLI reference](https://docs.fortinet.com/document/fortiadc/7.6.7/cli-reference/404300/config-system)

A pool with a dynamic selector can be refused as `fortiadc_dynamic_pool`. A health-check reference outside the static pool profile is refused as `fortiadc_health_check_reference_unverified`. A route or interface requires an independently identifiable management path (`fortiadc_management_path_unverified`). A route that matches a current administrator source is refused as `fortiadc_management_path_protected`. The two profile listing failures are `fortiadc_profile_unreadable` and `fortiadc_profile_read_timeout`.

Admin rechecks that a create target is absent in the held write session before entering its `edit` block. The FortiADC CLI has no configuration lock. A concurrent writer can still create the same key between the absence check and `edit`. The scope fingerprint excludes the entire create target so it can accommodate the new object. The final validated export checks the approved target values or deletion, and the separate check account verifies the result.

Before applying an inverse, Admin rereads the target and checks relevant dependencies. For example, it checks newly added health-check references and whether static or dynamic routing uses a pool whose last member the inverse would remove. A concurrent writer can still change state between this reread and the inverse. If the reread cannot establish that the inverse is safe, Admin skips it and reports `unknown` with `compensation requires intervention`. After a failed write or failed readback, where there is no verified post-write target, Admin only writes the inverse if the reread matches the full planned state after the change. A partially applied change that matches neither planned state requires intervention.

The public scope fingerprint masks `ENC` ciphertext. Admin compares it separately using a local keyed fingerprint of the most recent matching preview for the device, available for ten minutes. A different fingerprint appears as `fortiadc.configuration-scope.enc/preview-changed` in `audit_coverage`. If the preview comparison is unavailable and the apply export contains ciphertext in scope, the entry is `fortiadc.configuration-scope.enc/preview-unavailable`. Ciphertext differences during the write are reported by field name. These entries are `not-evaluated` because FortiADC can emit new ciphertext for the same configured value.

With local GSLB auto-sync enabled, FortiADC creates or removes a same-key mirror of the staged virtual server under `DEFAULT_DNS_SERVER`. Admin checks the mirror's IPv4 address and default fields during the audit. The rest of the GSLB configuration stays in the scope comparison.

The session count covers SSH terminals and authenticated exec channels. Admin requires evidence of its own terminal sessions and excludes connections that are still authenticating. The available CLI session observations on the tested build cannot enumerate GUI or API sessions. The broader export checks observable changes from those channels and refuses ambiguous exports with duplicate configuration. The live measurements for these profiles used a standalone FortiADC-KVM. Physical verification is pending.

### Certificates

- **Replace the certificate of a group member.** Table `system certificate local_cert_group/group_member`, key `GROUP:MEMBER`, `op` `update`, `changes` `{"local-cert": "NAME"}`; undo restores the previous certificate. Apply requires `expected_plan_sha256` (`fortiadc_certificate_preview_required`). The device entry needs `fortiadc_https_sha256` (the SHA-256 pin of the HTTPS certificate) and, when not 443, `fortiadc_https_port` (`fortiadc_certificate_input_invalid` otherwise). Both certificates must be installed (`fortiadc_certificate_missing`). The check account reads the reference back over CLI. The built-in groups `LOCAL_CERT_GROUP` and `HTTP2_CERT_GROUP`, protected groups, certificates and members, and a group used by a client SSL profile or virtual server listed in `protected` are refused (`fortiadc_certificate_protected`). Enrollment can use `--probe certificate/GROUP:MEMBER:REPLACEMENT` with an existing test group member.
- **Import a new certificate.** Operator command `admin certificate-import --device D --name NAME --certificate FILE --key FILE` previews; repeating it with `--confirm PLAN_SHA256` uploads. The PEM certificate (chain allowed, without a private key) and the operator-owned private PEM key must match and be valid now. The upload uses HTTPS with the pinned certificate; the write and the check account log in with password credentials. A name that exists is refused (`fortiadc_certificate_exists`). The check account verifies the installed fingerprint; an unverified upload ends `unknown`, and `admin recover` verifies the fingerprint with both accounts. An import has no undo (`undo_not_applicable`); it only stages the certificate for a later replacement.

Measured: certificate inventory, two previews and imports with fingerprint readback, enrollment with a certificate probe, a replacement and its undo, and the refusal of a missing certificate. Known limit: the Helper certificate inventory reads at most about 48 kB (roughly 90 certificates); a larger listing is reported as incomplete, not truncated.

### HA pair

For configuration changes in a FortiADC HA pair, Admin writes only to the primary of a synchronized pair (`get system ha-status`): a secondary is refused (`fortiadc_ha_secondary`), a primary whose secondary is not verified in sync is refused (`fortiadc_ha_not_synchronized`), an unreadable or timed-out answer is refused (`fortiadc_ha_unreadable`, `fortiadc_ha_read_timeout`), and a role change during the operation stops it (`fortiadc_ha_role_changed`). Like every apply, an apply on a primary requires `expected_plan_sha256` and is refused without it before the device is contacted (`plan_changed`); after the postcheck, and again after a compensation, Admin requires the pair to report sync (with retries for about 5 s) before the check account reads back; otherwise the result is `unknown` and the device is blocked. A standalone device behaves as before. Only the standalone role was read and planned live; the HA paths are covered by automated tests with HA outputs published by Fortinet (7.4.4), because no FortiADC pair was available.

### Clear sessions, persistence and WAF blocks

`op` `clear`, key the virtual server name, `expected_plan_sha256` required (`clear_preview_required`):

| Table | `changes` | Device commands |
|---|---|---|
| `slb-session` | `{}` or `{"source-ip": "IPv4"}` | `diagnose server-load-balance session filter 'vs-name VS [source-ip IP]'`, `... clear l4`, `... filter clear` |
| `slb-persistence` | `{}` or `{"source-ip": "IPv4"}` | the same with `persistence` |
| `waf-block-ip` | `{"source-ip": "IPv4"}` (required) | `execute waf block-ip release vs-name VS ip IP` |

Session and persistence clears need a Layer 4 virtual server. The diagnostic filter is shared between logins: Admin requires an idle filter, verifies the selection immediately before the clear and resets only its own selection. Refused before any write: a virtual server that does not exist or a target that is not one name and one address (`clear_invalid_target`), a protected virtual server or source address, also any source of the selected entries (`clear_protected_target`), an empty scope (`clear_no_entry`), and an unreadable or changed listing (`clear_readback_unreadable`, `clear_scope_unverified`). A released WAF block can still be listed for some seconds; Admin reads again for up to 60 s and confirms only when the address and virtual server are gone. Cleared entries and released blocks cannot be undone. Measured: one WAF release, a session and a persistence clear, each with an untouched control client, and the refusals without hash. Known limits: a block that expires by itself while Admin waits is reported as released; after a loss of the SSH session between setting and resetting the filter, `admin recover` does not reset the diagnostic filter.

### FortiADC runtime counters and ARP

Use `admin_preview` and `admin_apply` (or `admin preview` and `admin apply`) with `op: "clear"`, `changes: {}` and `endpoint_impact` equal to `key`. Apply requires the approved `plan_sha256`. These operations have no Admin undo.

| Table | Key | Scope and readback |
|---|---|---|
| `tls-handshake-counters` | A virtual server name | `execute ssl-handshake-n-record-statistics clean virtual-server VS`. Read the client and reported backend counters with `show virtual-server VS` in the same CLI family. |
| `tls-session-counters` | A virtual server name | `execute ssl-client-side-session-statistics clean virtual-server VS`. Read session-cache and reuse counters with `show virtual-server VS` in the same CLI family. |
| `arp-flush` | One non-management interface | On FortiADC 7.6.7 build0676, `diagnose netlink neighbor delete IF IP` for each approved IPv4 neighbor. On other builds, the interface-scoped fallback uses `diagnose netlink neighbor flush IF` if the protection checks allow it. |

TLS actions reset statistics. The approval binds the virtual server, reset command and configuration fingerprint. Admin reads the current counters immediately before writing and returns `clear_no_entry` without a write when all cumulative counters are already zero. Confirmation requires a decrease in cumulative events such as handshakes, lookups or hits in every group with a nonzero baseline. If only cache occupancy or a derived statistic changes, or traffic obscures the decrease, the outcome is `unknown`.

Enroll protected interfaces, IPv4 addresses and MAC addresses in `protected`. Any enrolled protected IPv4 or MAC address prevents an interface-wide flush. When MAC protection is enrolled, Admin reads the neighbor table immediately before each individual delete and proceeds only when the IP still has the approved, unprotected MAC. Admin confirms only when the selected IPs are absent and every protected row seen before dispatch remains present at readback. FortiADC accepts interface and IP for deletion, so the IP-to-MAC mapping can still change between the last read and the delete.

A system-administrator SSH session performs these runtime reads. Admin compares the validated configuration export before and after, with `ENC` ciphertext masked, and journals the operational observations. FortiADC 7.6.7 offers scoped DoS reads via `execute dos get`. A request for `op: "clear"` and `table: "dos-counters"` returns `action_unsupported` before any device contact. [Fortinet TLS handshake reference](https://docs.fortinet.com/document/fortiadc/7.6.7/cli-reference/606888/execute-ssl-handshake-record-statistics), [TLS session reference](https://docs.fortinet.com/document/fortiadc/7.6.7/cli-reference/617840/execute-ssl-client-side-session-statistics), [neighbor reference](https://docs.fortinet.com/document/fortiadc/7.2.4/cli-reference/354318) and [DoS diagnostic reference](https://docs.fortinet.com/document/fortiadc/7.6.7/cli-reference/705032/execute-dos-get)

### FortiADC forced HA failover and removal of forced standby

Use `op: "execute"`, `table: "ha-failover"` or `"ha-return"`, and the local node's inventory alias for both `key` and `endpoint_impact`. Supply `changes` as `{"peer": "PEER_ALIAS", "maintenance-window": "approved"}`. Enroll each node as a separate FortiADC device with a pinned node-local address that remains accessible across role changes. The device locks cover both endpoints. Preview and apply require the two endpoints to agree on identities, supported HA mode, firmware, health of configuration synchronization and complementary roles. They check forced-standby status on both nodes. The supported modes are Active-Passive and Active-Active, with two initialized members.

Failover on the primary sends `execute ha force failover-standby set` and waits for the role change. A separately previewed and approved `ha-return` sends `execute ha force failover-standby unset` on the same node, which restores normal role election. Admin confirms removal when the local flag is unset and both nodes report `Config-Sync: In sync` with agreement on complementary roles and the configuration source. Either node can be primary after removal. The readback reports the role of each node separately. Disagreement during preflight yields `fortiadc_ha_action_unready`. Persistent disagreement after the write yields `unknown`. Admin `recover` never reissues a forced-standby command. HA verification uses the modeled pair. [Fortinet forced-standby reference](https://docs.fortinet.com/document/fortiadc/7.6.0/new-features/251331/new-and-enhanced-cli-commands-to-force-ha-nodes-into-standby-mode), [Fortinet force failover example](https://community.fortinet.com/fortiadc-7/technical-tip-how-to-force-high-availability-ha-failover-on-fortiadc-188742)

### FortiADC reboot and firmware upgrade planning

For `reboot` and `firmware-upgrade` use `op: "execute"` and the inventory alias for both `key` and `endpoint_impact`. Configure `fortiadc_maintenance` in the FortiADC device entry and re-enroll the device after changing the entry. `backup_file` is the absolute path of a current configuration backup kept off the appliance. Before writing the receipt, check that the backup can be used for recovery and verify a login prompt or authenticated session on the independent console. `console_check_file` is the absolute path of this operator attestation, with fields `device` (inventory alias), `backup_sha256` (SHA-256 of that file) and `verified_at` (Unix time in seconds of the console check). Use owner-only permissions for both files. Admin reads the nonempty backup, computes its SHA-256, and matches the digest and device to the receipt within its 15-minute validity window. The attestation supplies the evidence for console access and recoverability. Admin also checks live firmware, VM registration, standalone role and free space on the `/` and `/data` filesystems.

- **Reboot.** Use `changes: {}`. Apply sends `execute reboot` and answers the FortiADC confirmation prompt. Admin verifies a later boot time, the same pinned chassis and firmware, valid VM registration and the same configuration fingerprint. If SSH fails to return, sign in through the already verified console and troubleshoot or restore from the backup. For a licensed VM retain its existing identity, disk and network adapter identifiers. [Fortinet `execute reboot`](https://docs.fortinet.com/document/fortiadc/7.6.0/cli-reference/496268/execute-reboot)
- **Firmware.** Set `firmware_planning: true` inside `fortiadc_maintenance`. Pass `target-version` as the next `X.Y.Z buildNNNN` version, `image-sha256` as the verified lowercase digest, `image-size-bytes` as the actual size and `upgrade-path-verified: "yes"` after checking the release notes for the model and upgrade hop. Preview records the operator-supplied digest and checks that the build is newer and that `/data` has space at least equal to the stated image size. Verify the image bytes and any image-specific space requirement separately. The plan describes the manual operation and carries no device command. Apply refuses the upgrade with `action_unsupported`. Admin has no image staging, installation or post-upgrade verification. Fixtures cover the read-only plan and apply refusal. A live upgrade is unverified because the lab lacks a compatible target firmware image. Physical verification is pending. In a separate approved maintenance window, use the FortiADC firmware UI to install the verified image. Verify the resulting firmware, license, interfaces and traffic and keep the previous image and configuration backup available through the independent console. [Fortinet firmware update procedure](https://docs.fortinet.com/document/fortiadc/7.6.7/administration-guide/709009/updating-firmware)

## Ruckus Unleashed WLAN and DHCP relay

Platform `ruckus` (Unleashed), tested on an R610 with Ruckus Unleashed 200.15.6.212.27 (`firmware_support.tested_versions` names the exact version string); another release is not refused (`firmware_support` status `untested`). Admin logs in interactively (`Please login:`, `enable`) with the SSH host key checked against `host_key_fingerprint`. Both accounts need a password credential and the privileged CLI (`enable`); on Unleashed the check credential may be the write account. The device entry lists in `wlans` the names Admin may write; every other key is refused before the device is contacted (`wlan_not_selected`), and the names of DHCP relay entries must be listed there too. Apply requires `expected_plan_sha256` (`plan_changed`). Unleashed has no timed return: like FortiADC, Admin attempts to return an unverified change by writing the inverse in the same run when it can verify the state (`return_mechanism`), and after a loss of the Admin process `admin recover` attempts it. Admin runs no auditor rules on Unleashed. Enrollment: `admin enroll --device D --probe WLAN` creates the selected, not yet existing WLAN of that name disabled and removes it in the same run.

**Table `wlan`** (key the WLAN name, `create`, `update`, `delete`):

| Attributes | Rules |
|---|---|
| `ssid`, `description`, `vlan` (1–4094, default 1), `service` (`enabled` or `disabled`) | A new WLAN is created with `service disabled`, WPA2 and only these attributes; enable it with a separate update. An SSID that another WLAN uses is refused. Delete accepts only a disabled Standard Usage WLAN whose settings Admin can recreate, member only of `System Default` without a VLAN override (`wlan_delete_not_restorable`). |
| `authentication` (`open` or `dot1x`), `encryption` (`wpa2` or `wpa3`), `passphrase-ref`, `auth-server` | Authentication and encryption change together. `passphrase-ref` names a vault entry `WLAN_PSK_<NAME>` of kind `api-token` in the Admin vault. A personal request names `authentication` `open`, `encryption` and `passphrase-ref`, also when it only rotates the passphrase with the current encryption. The value (8–63 printable ASCII characters without a space, or 64 hexadecimal digits) is typed only by the transport and never appears in a plan, journal, audit or response (`wlan_passphrase_reference` when it cannot be resolved). An enterprise request names `dot1x`, `encryption` and `auth-server`, without `passphrase-ref`. |
| `max-clients`, `isolation-ap`, `l2acl`, `l3acl`, `rate-perssid-uplink`, `rate-perssid-downlink`, `rate-uplink`, `rate-downlink` | The per-client rates are whole Mbps and are set or removed together; a WLAN whose rates the device shows with fractions is outside the profile and refused. |

A change of a broadcasting WLAN that can affect its clients (SSID, VLAN, service, security, limits, ACLs) needs `endpoint_impact` naming the WLAN (`endpoint_impact_required`). Admin never learns an existing passphrase: a create (WPA2 by default), an undo that returns a personal mode and the recreation of a deleted WLAN type a newly generated passphrase, and the result says so; an undo to enterprise restores `auth-server`; set the real passphrase in the Unleashed web interface before enabling the WLAN. The undo of a passphrase rotation alone is refused, because the previous passphrase cannot be restored. Renaming a WLAN and a WLAN service schedule are not available (the CLI of the tested release offers no schedule).

**Table `dhcp-relay`** (key the entry name, `create`, `update`, `delete`): `first` (required), `second` (must differ) and `description`. The tested release does not save a change of an existing entry, so an update removes the entry and writes the complete new one in the same context. An entry is not changed while a WLAN has DHCP relay enabled; Admin does not bind a WLAN to a relay.

Measured on that R610 (Ruckus Unleashed 200.15.6.212.27) through the Admin engine with an independent CLI read: enrollment, create, SSID, VLAN, service, description and delete with undo; WPA3 with a vault passphrase (the device held the vault value) and undo to WPA2; enterprise authentication and back; ACLs, isolation, client and rate limits with undo to the identical block; relay entry create, update and delete with undo; the refusal of a WLAN that is not selected. Known limits: when the Admin process stops exactly between sending an inverse and recording it, recover can report the return without the note about the new passphrase; an interrupted passphrase-only rotation can stay `unknown`; a WLAN recreated by compensation gets its visible settings back with a new passphrase and ends `revert-failed`.

Example (MCP `admin_preview` arguments; `admin_apply` adds `expected_plan_sha256`):

```json
{"device": "unleashed-a", "table": "wlan", "op": "update", "key": "guest", "changes": {"vlan": 30},
 "endpoint_impact": "guest", "reason": "move guests to VLAN 30", "user_request": "Put the guest WLAN on VLAN 30.",
 "request_id": "ruckus-guest-vlan-0001"}
```

1.0.16 adds the WLAN, local user, SNMPv2, AAA and maintenance operations described below. AP description, WLAN groups, AP radio settings, client deauthentication, AP restart, secondary LAN port settings and management network settings remain outside these profiles.

### Ruckus Unleashed WLAN tuning, management access, monitoring and maintenance (1.0.16)

The profiles use the [RUCKUS Unleashed 200.15 CLI reference](https://docs.ruckusnetworks.com/prod/ruckus-docs/unleashed-200.15-commandref/$/ConfiguringMasterSettingsGUID-239528FF-5C26-4361-9AFB-62E4776CC6541en-US) and the CLI help on Unleashed 200.15. Include each writable object key in the device entry `wlans`. Apply requires the hash of the approved preview.

**Table `wlan-tuning`** (key a WLAN name, `update`): `band-balancing`, `load-balancing`, `ofdm-only` (`enabled`/`disabled`), `bss-minrate` (`disabled` or a rate in Mbps such as `2`, `5.5`, `12`) and `directed-threshold` (0–128). The lines are those of [config-wlan](https://docs.ruckusnetworks.com/prod/ruckus-docs/unleashed-200.15-commandref/$/ConfigureWLANCommandsGUID-B1A5C21A-D020-4E9F-A207-0C7D7C114D191en-US): [`band-balancing`](https://docs.ruckusnetworks.com/prod/ruckus-docs/unleashed-200.15-commandref/$/band-balancingGUID-1B811251-349F-48BE-A566-E448A7D3E2C01en-US), [`load-balancing`](https://docs.ruckusnetworks.com/prod/ruckus-docs/unleashed-200.15-commandref/$/load-balancingGUID-5F0968D9-F1B6-4A2A-BFD6-4D26EC2682D21en-US), [`bss-minrate`](https://docs.ruckusnetworks.com/prod/ruckus-docs/unleashed-200.15-commandref/$/bss-minrateGUID-CCFE31AF-2A6F-4F7B-8879-18ECBFD5F3C21en-US), [`ofdm-only`](https://docs.ruckusnetworks.com/prod/ruckus-docs/unleashed-200.15-commandref/$/ofdm-onlyGUID-7A8C8180-3490-4A6B-A665-C69E94BBA74A1en-US) and [`directed-threshold`](https://docs.ruckusnetworks.com/prod/ruckus-docs/unleashed-200.15-commandref/$/directed-thresholdGUID-AAA7A8DB-62A8-4A9D-B503-3F6F0531A2431en-US) with their `no` forms. The check account reads the WLAN listing. Use `endpoint_impact` naming the WLAN when its service is enabled or unknown. If the WLAN became active after the original change, supply the WLAN name to `admin_undo_preview` and repeat it for `admin_undo` with the approved hash. The operator CLI accepts `--endpoint-impact` for the same purpose. The profile has replay coverage.

**Table `wlan-roaming`** (key a WLAN name, `update`): `rrm-neigh-report` for 802.11k and `mcast-filter` accept `enabled` or `disabled`. Set `smart-roam` to `enabled:3` or `disabled:1`, for example. The number is the roam factor (1–10). Admin reads the factor in both states. Enabling can set a different factor. When the destination is disabled with a different factor, Admin first sets that factor while SmartRoam is enabled, then sends `no smart-roam`. Disabling with the same factor sends just `no smart-roam`. A factor change between two disabled states is refused. Stored plans for a SmartRoam change must bind the factor transition. This profile requires `endpoint_impact` naming the WLAN when it broadcasts or its service state is unknown. FT roaming remains outside these profiles.

**Single-radio reset:** not offered. The reference documents no command that resets one radio: [`restart-ap`](https://docs.ruckusnetworks.com/prod/ruckus-docs/unleashed-200.15-commandref/$/restart-apGUID-4C10C927-5F70-4119-83F1-35B04278660A1en-US) restarts the whole AP and the [radio 2.4/5 commands](https://docs.ruckusnetworks.com/prod/ruckus-docs/unleashed-200.15-commandref/$/Radio2.45GHzCommandsGUID-4EEDEFB0-5EE1-4AB1-A37B-E26B78C843CB1en-US) are persistent AP group settings. A request for table `radio-reset` is refused (`radio_reset_undocumented`).

**Table `snmpv2-agent`** (key `agent`, `update`): `status`, `contact`, `location` (single words) and the write-only `ro-community-ref`, written in [config-sys-snmpv2](https://docs.ruckusnetworks.com/prod/ruckus-docs/unleashed-200.15-commandref/$/snmpv2GUID-6DF4DFA7-77A2-4ED4-9B89-0466A9C0DC111en-US) (`system`, `snmpv2`, … `end`; [`no snmpv2`](https://docs.ruckusnetworks.com/prod/ruckus-docs/unleashed-200.15-commandref/$/nosnmpv2GUID-52D2C2F5-A916-496D-8A57-268B4D1E42341en-US) disables). Enabling needs `ro-community-ref`, a vault entry `SNMP_COMMUNITY_<NAME>` of kind `api-token` (8–32 letters, digits, `_`, `.`, `-`); the value is typed only by the transport and compared in memory with the check account's readback (`snmp_community_reference` when it does not resolve). Enabling also replaces the read-write community by a generated value that is never stored, so no earlier or default read-write community becomes reachable; set a read-write community in the web interface if you need one. The inverse of enabling is `no snmpv2`; it does not bring back the earlier communities (Admin never reads them), so after that return the agent is disabled and keeps the communities of the change – only the status, contact, location and every WLAN are as before. The inverse and the undo of disabling type the earlier contact (which enables the agent and keeps both communities); disabling an agent without a contact has no return and is refused in the prechecks before the device is written. The communities are redacted in the snapshot; their HMAC-SHA256 tag (the key of the Admin state directory, as for the FortiOS secret tags) is bound to the `plan_sha256`, so a community changed outside Admin between the preview and the apply is refused (`plan_changed`); a snapshot without the tag carries no SNMPv2 plan. The community of an enabled agent and an empty contact or location are not changed, because the inverse could not restore them. SNMPv3 agent writes are refused (`ruckus_operation_undocumented`).

**Table `snmp-trap`** (key `1`, `create`): `ip-addr` is the IPv4 receiver and `community-ref` names a vault entry `SNMP_COMMUNITY_<NAME>`. Both trap versions must be disabled and have an empty receiver list. Admin verifies the address and community against the check account readback. The community is used in memory. The controller's indexed delete acknowledges the command while leaving the target configured. Undo checks that slot 1 is the only receiver, verifies its address and community, and uses `no snmp-trap` to restore the empty configuration. Existing trap deployments, additional slots, and IPv6 receivers are outside this profile. Add the literal string `1` to the device entry's `wlans` list to authorize the receiver slot. Admin redacts `Trap Server Community` and binds the approved community to the plan with an HMAC-SHA256 tag. Adding the first receiver enables SNMPv2 trap notifications. Unleashed 200.15 starts with individual events disabled. Enable the desired scalar in `ruckusUnleashedEventTrapSwitchCmd` with an SNMP SET through a configured agent, and ensure the receiver accepts UDP port 162 from the controller. Check delivery by provoking the selected event and capturing its notification. The profile confirms receiver configuration by readback. [RUCKUS network management guide](https://docs.ruckusnetworks.com/prod/ruckus-docs/unleashed-200.15-onlinehelp/$/NetworkManagement_un_rbGUID-47CC98D2-4A33-48F5-80B0-E3FDCE298DBB3en-US)

**Table `local-user`** (key the lowercase alphanumeric login, `create`, `update`): `full-name` and `role` are single words. Create also needs `password-ref`, a vault entry `RUCKUS_USER_PASSWORD_<NAME>` containing 12–32 letters or digits. Admin reads back the user and assigned role. For a role that permits Unleashed administration, create verifies the password by logging in as the new user in a separate pinned SSH/CLI session without entering privileged mode. For a role such as Default that does not permit that login, `confirmed` covers the user fields and reports the password verification limit. User listings on the tested firmware mask the password and Admin redacts that field at the SSH boundary. Undo restores the previous full name and role or removes the created user. The removal can proceed without the vault reference. If a failed undo needs to recreate the user, Admin requires a successful login before deletion and binds that password to compensation with an HMAC tag. When the password or the recreated account cannot be verified, Admin reports `unknown`. The built-in administrator, its authentication mode, and both Admin transport accounts are protected (`ruckus_admin_access_protected`).

**Table `aaa-server`** (key the AAA server name, `update`): `ip-addr` and `port` of an existing RADIUS authentication or accounting server ([`aaa <name>`](https://docs.ruckusnetworks.com/prod/ruckus-docs/unleashed-200.15-commandref/$/aaaGUID-88DDEE51-2E5C-4B03-B2AB-8BA45EA0C3C52en-US), `ip-addr`, `port`, `end`); `type` is read only. The reference documents no `no aaa`, so Admin neither creates nor deletes a server, and the shared secret is not changed. Admin refuses every AAA change while the administrator login is not the local name and password ([`show admin`](https://docs.ruckusnetworks.com/prod/ruckus-docs/unleashed-200.15-commandref/$/showGUID-E214D9FD-0D7E-4E55-A471-2B5F6646A1441en-US) mode `Authenticate using the <name> name and password`). The answer to loading an existing AAA entry (`has been loaded`) has no example in the reference and is accepted by analogy with the measured WLAN and DHCP relay entries; a `has been created` answer is a refusal.

On 2026-12-02, live Admin tests on a Ruckus R610 running Unleashed 200.15.6.212 build 27 verified local user creation and undo, SNMPv2 trap receiver creation and undo, and WLAN roaming updates and undo. The profiles also have replay coverage. For `snmp-trap`, live testing verified trap receiver configuration and readback, while trap delivery remains unverified because Unleashed sends traps only on events that the lab could not safely trigger and the capture received zero trap datagrams. See the [fixture provenance](../components/netops-admin/tests/fixtures/ruckus_management_live/PROVENANCE.md).

After every write of `snmpv2-agent`, `snmp-trap`, `local-user` or `aaa-server` the write account logs in again in a new session before the change is confirmed; when that login or the check fails, Admin attempts compensation in the same run. It reports `unknown` if it cannot perform or verify the return. This protects against a change that cuts the access of Admin only while the return can still log in, which is why AAA changes need the local administrator login.

**Restore and upgrade: `admin ruckus-maintenance`** (operator command, not a profile; there is no inverse Admin could write):

```sh
admin ruckus-maintenance restore --config admin.json --device unleashed-a --scope policy --server 192.0.2.9 \
  --file approved.bak --backup ./approved.bak --current-backup ./current.bak
```

Set `PLAN_SHA256` to the approved restore preview's `plan_sha256`, then use the same inputs to execute the restore.

```sh
admin ruckus-maintenance restore --config admin.json --device unleashed-a --scope policy --server 192.0.2.9 \
  --file approved.bak --backup ./approved.bak --current-backup ./current.bak \
  --execute --confirm "$PLAN_SHA256"
```

For an upgrade, set `FIRMWARE_IMAGE` to the path of a local image whose filename includes the model and target version. Save the preview's nested `plan` object, including its hash, for verification after the web upgrade.

```sh
admin ruckus-maintenance upgrade --config admin.json --device unleashed-a --image "$FIRMWARE_IMAGE" \
  --target 200.15.6.212.30 --current-backup ./current.bak > upgrade-preview.json &&
jq -e '.plan' upgrade-preview.json > plan.json
```

After the web upgrade and reboot, verify the result using that saved plan.

```sh
admin ruckus-maintenance verify --config admin.json --device unleashed-a --plan plan.json --wait 900
```

The preflight reads the firmware, model and number of APs (`show sysinfo`) and the approved APs (`show ap all`) and checks that a backup of the current configuration exists (a non-empty local file; Unleashed 200.15 documents no CLI backup, take it in the web interface). A restore also needs the local copy of the backup file the host serves. The plan is bound by `plan_sha256` to that read and to the SHA-256 of the files. The restore ([`restore [all | failover | policy] <IP-ADDR> <FILE-NAME>`](https://docs.ruckusnetworks.com/prod/ruckus-docs/unleashed-200.15-commandref/$/restoreGUID-CFDBF9E6-96BB-4E66-9B32-54A8A7BDB99E1en-US) in the `debug` context) runs only with `--execute` and the `plan_sha256` of the preview recomputed from a new read (`ruckus_maintenance_opt_in_required`, `ruckus_maintenance_plan_changed`); `Invalid backup file` is `rejected` with nothing restored. `confirmed` needs proof of the restore: the transport reported the restore line as sent, the controller was observed down (the session ended after the restore line or a read failed), it answers again with an `Uptime` (`show sysinfo`) shorter than the time since the restore line plus 2 minutes, and every AP of the preflight is listed and counted again (Admin waits up to 15 minutes). The backup format is opaque. Admin verifies the input file digest, controller restart and AP return. The restored settings require separate verification against the intended configuration. A session that ends after `debug` (restore line not sent), an unknown answer, a controller that never went down or answers without a restart, or the deadline give `unknown` with the reason. The start and the outcome of every execution are written to the Admin audit before the device is contacted and after the outcome (`administrative` events `ruckus-restore started plan_sha256=<hash>` and `ruckus-restore <result> plan_sha256=<hash>` with an own change ID); an unwritable audit stops the restore. The upgrade plan binds the MAC address and model of every approved AP. Unapproved APs are excluded from the plan and return check. The single-image plan requires all approved APs to use the controller model. For mixed models, the vendor's web workflow stages a separate image for each model before reboot. Admin accepts one image per plan and declines mixed-model inventories. The image must be a non-empty local file whose name carries the model and the target version as exact tokens. The target must be newer on the same Unleashed release line. The plan records the image's SHA-256 and the approved AP inventory. Follow [Local Upgrade in the Unleashed web interface](https://docs.ruckusnetworks.com/prod/ruckus-docs/unleashed-200.15-onlinehelp/%24/LocalUpgrade_un_rbGUID-3C7844FE-E396-4155-BE07-07C88F17412E5en-US), wait for success on every AP, and reboot from that interface. `verify` requires the plan to bind the models of all approved APs, then checks the controller's target version and the return and model of the planned APs. The AP listing does not report individual firmware versions. The CLI's `apfw_upgrade` uses TFTP, which cannot bind the transferred file to the checked image. Admin refuses `--execute` with `ruckus_upgrade_image_unbound`. Upgrade planning and verification were tested with replay fixtures. A physical firmware upgrade has yet to be verified.

## Changesets

Use the same enrolled devices, independent check credentials, audit and notification configuration as for ordinary Admin writes. The changeset preview checks capacity for both the requested steps and their undo. The aggregate record and its previews live under `changesets/` in the Admin state directory.

Set `mcp_undo: true` to enable `admin_changeset_undo`. The CLI requires an approved undo preview digest and works with either value of `mcp_undo`. [Changeset commands and failure handling](admin-changeset/README.md)

## MCP tools

The HTTPS MCP endpoint lists fifteen base Admin tools. With the default configuration, `admin_undo_preview` shows what an undo would do and `admin undo` applies it through the operator CLI.

Set the top-level `config.mcp_undo` boolean to `true` to enable `admin_undo`, `admin_unblock_preview` and `admin_unblock`. It defaults to `false`, in which case those calls return `mcp_undo_disabled`. The operator commands `admin undo`, `admin recover` and `admin unblock` (instance stopped) work independently of this setting.

| Tool | Arguments | Current behavior |
|---|---|---|
| admin_doctor | `device`, optional `local` (default `false`) | Readiness report without a change: `ready`, and `checks` whose status is `ok`, `missing`, `refused`, `skipped`, `warning` or `cannot verify` (the last two leave `ready` unchanged); `operations` maps each table of the platform to its operations for the firmware of the parsed configuration snapshot (on IOS and IOS XE the configured `firmware` once the snapshot shows its release train; a failed or differing live `show version` makes `device prechecks` `refused` but does not empty the maps), without a qualification notice (also for a firmware outside the tested versions and a [profile without a live measurement](#live-verification-of-admin-profiles)), and `firmware_support` gives the comparison per table; both maps are empty when doctor has no firmware value, and tables without a JSON profile, such as the operational clears, are not listed |
| admin_preview | `device`, `table`, `op`, `key`, `changes`, `reason`, `user_request`, `request_id`, optional `endpoint_impact` | The planning checks of apply without applying the change (a FortiOS `sessions` clear preview temporarily sets the diagnostic session filter and verifies its reset; apply and undo check the current state and any required approval again before acting; a ready preview of a save records its approval ticket locally): `result` is `ready`, `rejected` with `reasons`, or `known-request` with the `change_id` of an earlier operation of the same `request_id`; `firmware_support` of a profile plan (absent when the request is refused before planning); `return_mechanism` for irreversible operations and for compensating returns (FortiADC, Ruckus Unleashed, ExtremeXOS ACL policy files and the IOS and IOS XE VLAN database) |
| admin_apply | as admin_preview and `expected_plan_sha256`, required for every apply (formally optional, so that a missing hash is a refusal with `plan_changed`, or with the specific code of the operation such as `clear_preview_required`, see **Operations that need the approved preview** below, and not a schema error) | One change behind the device safeguard or compensation (a clear or save is a standalone operation without a safeguard; on FortiADC and Ruckus Unleashed, which have none, and for ExtremeXOS ACL policy files and the IOS and IOS XE VLAN database, behind the compensating return in the same run, see [FortiADC pool member](#fortiadc-pool-member)); `result` is `confirmed`, `reverted`, `rejected`, `unknown` or `revert-failed`. With `expected_plan_sha256` (the `plan_sha256` of the approved `admin_preview`) a fresh plan that differs is `rejected` with `plan_changed` before any write |
| admin_undo_preview | `change_id`, `reason`, `endpoint_impact` for Ruckus WLAN tuning or roaming and [Fabric Engine impact approval](#fabric-engine) | The planning checks of the undo of a confirmed operation without a device change (with `mcp_undo` a ready preview records its approval ticket locally), as admin_preview plus `undo_of` and `request_id` (`undo-CHANGE_ID`); after an undo has run it is `rejected` with `undo_already_done` |
| admin_undo | `change_id`, `reason`, `expected_plan_sha256`, `endpoint_impact` as in the undo preview. Fabric Engine pairs require the exact paired object key in both calls | With `mcp_undo` enabled, applies the approved undo after checking the latest ready preview and freshly calculated plan. |
| admin_unblock_preview | `device` | With `mcp_undo` enabled, verifies that the operation with an unknown result reached its intended state and returns the approval hash when ready. |
| admin_unblock | `device`, `reason`, `expected_unblock_sha256` | With `mcp_undo` enabled, rechecks the approved preview and clears the journal block. It does not write to the device. |
| admin_submit | `request_id`, `tool`, `arguments` | Starts one of `admin_preview`, `admin_apply`, `admin_doctor`, `admin_schema_preview`, `admin_schema_apply`, `admin_fabric_engine_pair_preview`, `admin_fabric_engine_pair_apply`, `admin_undo_preview`, `admin_undo`, `admin_unblock_preview`, `admin_unblock` and, when served, the changeset tools with its ordinary arguments (call `admin_poe_status` and `admin_fortios_maintenance` directly) and returns the `request_id` at once; `admin_status` with that `request_id` returns progress or the final response, also after a disconnect. For `admin_apply`, `admin_schema_apply` and `admin_fabric_engine_pair_apply` the submission `request_id` is also the operation's `request_id`; previews and other tools need a different one. All approval and safety checks of the requested tool still apply; an invalid submission returns `submission_input_invalid`. |
| admin_status | `change_id` or `request_id` | The stored operation record; `unknown-operation` when nothing matches, also for a call with neither argument |
| admin_schema_preview | `device`, `operations`, `reason`, `user_request`, `request_id` | Checks of a schema transaction without a change. NetOps 1.0 has no supported provisioning path for the required schema library. |
| admin_schema_apply | as admin_schema_preview and `expected_plan_sha256`, required (the `plan_sha256` of the approved `admin_schema_preview` of the same request) | A schema transaction behind the device safeguard; without the hash it is refused with `plan_changed` before the device is contacted, and a fresh plan that differs is `rejected` with `plan_changed` before any write. NetOps 1.0 has no supported provisioning path for the required schema library. |
| admin_poe_status | `device`, `key` (`SERIAL:portN`) | Reads the live PoE status, watts and current of one FortiGate-managed switch port without a change |
| admin_fortios_maintenance | `device`, `action`, optional `request`, `expected_plan_sha256`, `change_id` | Reads FortiOS maintenance status or previews an opted-in HA failover, restart or firmware action; the write sends the same action and request with the approved `expected_plan_sha256`, and `verify` after the restart or switch takes `change_id` and `expected_plan_sha256` |
| admin_fabric_engine_pair_preview | `table` (`virtual-ist` or `smlt`), `op`, `key`, `peers` (two ordered objects with `device` and `changes`), `reason`, `user_request`, `request_id`, `endpoint_impact` equal to `key` | Plans one vIST or SMLT operation on two Fabric Engine peers without a change; one `plan_sha256` covers both peers ([pair contract](#fabric-engine-vist-and-smlt-executor-contract)) |
| admin_fabric_engine_pair_apply | as admin_fabric_engine_pair_preview and `expected_plan_sha256`, required | Applies the approved pair plan under a safeguard on both peers and verifies both before canceling them; undo uses `admin_undo_preview` and `admin_undo` |

`op` is `create`, `update`, `delete` or, for a FortiOS `firewall policy`, `move` (`changes` holds only `before` or `after` with the policy ID of the anchor); since 1.0.12 also `clear` (an irreversible operational clear limited to the documented target or scope; a port selector such as `port:IF` can clear several dynamic entries) and `save` (table and key `startup-config`, empty `changes`) on the platforms that offer them, see the sections of each platform. `endpoint_impact`, when given, must equal `key`: it records that the person accepted the interruption of the clients, phones or access points behind the object; the platform sections name the changes that need it. `key` has at most 128 characters and `table` at most 64. `changes` maps at most 16 attribute names (32 for a FortiOS `firewall policy`; a lowercase letter followed by up to 63 lowercase letters, digits or hyphens) to a string, an integer, a list of strings or `null` to remove the attribute; for `delete` it is empty. `reason` has at most 500 characters and `user_request` at most 4000. `request_id` has 8–64 letters, digits, `.`, `_`, `:` or `-`. A schema transaction has 1–32 `operations`, each an object with exactly `path`, `scope`, `owners`, `op` and `changes`; it requires a FortiOS device with a configured operator `schema` binding and is otherwise rejected with `schema transactions require a configured operator binding`. A binding names its schema library and rollback calibration by absolute file paths inside the container, and NetOps 1.0 has no supported way to place those files, so schema transactions are not a supported workflow in NetOps 1.0.

**Profile batch.** On NX-OS, EOS, Junos, IOS, IOS XE and FortiOS, `table` `batch` with `op` `update`, `key` `batch` and `changes` as a list of 2–32 steps (each an object with `table`, `op`, `key`, `changes` and optional `endpoint_impact`; `reason`, `user_request` and `request_id` are shared) is planned as one preview with one `plan_sha256`, applied under one safeguard and undone as one operation. Apply needs `expected_plan_sha256`. The steps are written one by one; when a step fails, Admin returns the steps already written and verifies the return, and when that return is not verified the safeguard settles the operation, which can end `unknown`. Junos puts all steps into one candidate and commits and verifies it as a whole. A FortiOS batch needs the CLI-script safeguard (not the webhook safeguard of 8.0.1 and later) and holds only address objects and at most one firewall policy. The response lists each step and its result (`operations`). The platform sections name the tables a batch refuses.

**Firmware outside the tested versions.** Since 1.0.12 a firmware that is not among the tested versions of a profile is not refused; an untested firmware alone does not gate the profile. Profile plans report `firmware_support` (in preview, apply and status; a request refused before planning has none), and doctor reports it per table for the firmware of its result (see `admin_doctor` above), with `status` `untested`, `device_version`, `tested_versions` and `message`. From 1.0.14 `message` is `null` for an untested firmware and for an operation without a live measurement (1.0.12 and 1.0.13 put a sentence there), preview `prechecks`, doctor `operations` and notifications carry no warning, and a profile without a live measurement is not refused either. From 1.0.17 live results include the applicable [advisory firmware warnings](compatibility-boundaries.md#firmware-support-warnings) outside the plan. Plans and records stored by 1.0.13 keep their message and are read back unchanged. An untested status is part of `plan_sha256`, so a plan approved on a tested firmware does not approve the same change after a firmware change. A firmware that cannot be read is `unknown` and keeps its technical refusal; technical limits keep their own reason codes. The firmware strings named in the platform sections are the tested versions, not a gate.

**Operations that need the approved preview.** Every apply needs `expected_plan_sha256` (operator command `--expect-plan-sha256`): every profile change on every platform and table, a profile batch, a port bounce or PoE cycle, an operational clear, a standalone save and a schema transaction (`admin_schema_apply`). Undo follows its own preview approval. Fabric Engine requires the approved undo hash on both MCP and the operator CLI, including for paired operations. The enrollment self-test manages its own probe. Without the hash the request is refused before the device is contacted with `plan_changed`, except where an operation keeps its specific code: `clear_preview_required` (a clear), `eos_save_preview_required`, `nxos_save_preview_required`, `ios_save_preview_required` (IOS and IOS XE) and `exos_save_preview_required` (a standalone save), `fortios_policy_preview_required`, `fortios_nat_preview_required`, `fortios_ipsec_preview_required`, `fortiadc_certificate_preview_required` and `cisco_port_preview_required` (Cisco port and VLAN settings). The flow: `admin_preview` returns `plan_sha256`; after the person approved the plan, call `admin_apply` with the same arguments and that hash as `expected_plan_sha256`. A standalone save accepts only the hash of the latest matching preview Admin issued for the device (at most 600 s old, presented once). To return a confirmed change, `admin_undo_preview` (`change_id`, `reason`) returns the `plan_sha256` of the undo; with `mcp_undo` enabled pass it to `admin_undo` as `expected_plan_sha256`, otherwise run the operator command `admin undo`.

**Binding apply to an approved preview.** `expected_plan_sha256` (MCP `admin_apply`, operator command `admin apply --expect-plan-sha256`) is 64 lowercase hexadecimal characters; any other value is `rejected`. Apply still plans again from a fresh snapshot; when the `plan_sha256` of that plan differs from the expected one, the change is refused before the operation is recorded and before any device write, with `reason_codes` `["plan_changed"]` and `reason_details` `[{"code": "plan_changed", "expected": ..., "actual": ...}]`; a refusal bound to an issued preview (a standalone save, the MCP undo) omits `actual`. The refusal counts toward the budget of rejected requests like every other refusal and creates no Admin operation record; the MCP request and response of `admin_apply` and the operator preflight record of `admin apply` are audited as for every call. The `plan_sha256` of a profile request covers the target - the device alias from the configuration, the platform and the firmware (no secrets; FortiOS and Arista EOS read the firmware from the fresh snapshot, Junos from its `set version` line (verified against the live `show version` before any write), ExtremeXOS, Cisco IOS and IOS XE use the configured version, which Admin verifies against the live `show version` before any write) - together with the commands, the inverse and the predicted object before and after, so a preview approved for one device or firmware never matches the same change on another device or after a firmware change. A plan also binds the state its operation requires, which for a batch, a clear, a save and several profiles includes configuration outside the target; for the other profiles a change elsewhere in the configuration does not break the binding. The reason of the refusal names these causes and asks for a new preview. Since 1.0.10 the target is part of the hash: a `plan_sha256` from an Admin 1.0.9 preview is refused with `plan_changed` after the upgrade (run a new preview); stored operation records of earlier versions keep their content-only hash and stay readable for verify, recovery and undo. The parameter is not part of the request identity: a repeated `request_id` with the same request and device returns the operation it started, whatever well-formed hash is sent. A malformed hash is still refused, a `request_id` reused with another request or device is refused with `request_id_reused`, and every request other than an undo (single change, batch, cycle, clear or schema transaction, on every platform) sent without the hash is refused with `plan_changed` (or the specific code listed above) before the earlier operation is looked up and before the device is contacted; a repeated `request_id` therefore also carries the hash. To check an operation that already started, use `admin_status` with its `request_id`. A schema transaction is bound the same way: its `plan_sha256` covers the request (operations, reason, user request and `request_id`), the snapshot and the schema binding, so `admin_schema_preview` returns the hash that `admin_schema_apply` of the same request with the same `request_id` computes while nothing changed; pass it as `expected_plan_sha256` (operator command `admin apply --expect-plan-sha256` with the transaction request).

## Safety and results

Safeguards last 60–900 seconds; the confirmation margin is at least 15 seconds and at most the safeguard interval minus 15 seconds. Protected objects and their references are refused. Existing per-device/hour, daily, rejection, command and journal limits remain enforced. The per-device `legacy_ssh` exception (`rsa-sha1` or `rsa-sha1-dh14`) retains normal host-key pinning.

Rejected operations, unknown outcomes and reverted/failed returns are MCP errors. Structured results, reasons, request/change IDs and device blocks are preserved. A successful status lookup may report a previously failed operation. A `change_id` or `request_id` that matches no operation is a failed lookup, not an operation with an unknown outcome, and says nothing about the device: the MCP tool `admin_status` returns `unknown-operation` with the reason `no operation matches` as an MCP error, and the operator command `admin status` prints `"result": "rejected"` with the same reason and exits with status 3. Both forms mean the same. Never automatically retry unknown writes: inspect the actual device and journal and use explicit recovery.

The mandatory gateway audit records HTTPS MCP requests before dispatch and responses before delivery. Offline Admin operator workflows run while the gateway is stopped. Before each workflow, a short process under the gateway UID durably records an operator-preflight event with an allowlisted workflow name; device aliases, reasons and other argument values are not copied into that event. The Admin engine then records the operation in its private operations.jsonl and change journal. The preflight event records intent to start, not successful completion; inspect the private operation record and actual device state for the outcome.

Missing or invalid gateway audit configuration, an unwritable audit, a failed durable write or a detected incomplete final local record refuses the workflow. Existing complete JSONL records are not revalidated by this preflight, and local audit does not prove freedom from privileged tampering. The diagnostic reports only the exception type. MCP calls are refused before dispatch when their gateway audit cannot be written. Admin checks its private operation log before device writes.

Optional legacy engine export-status files are not provisioned by the product and are absent from the example. No legacy exporter is required in the unified product. A result with no legacy exporter records independent Admin-log delivery as not configured, never acknowledged. If an operator configures a legacy export-status file, unreadable, stale or blocked status still refuses changes. Notifications use trusted HTTPS; redirects and failed TLS verification are refused.


Admin refusal responses include `reason_codes` alongside the existing text. `reason_codes` is an aggregate of categories for the refusal, not a list paired by index with `reasons`; several reasons may share one code. Every preview and apply refusal (and the ready preview, where it is empty) carries `reason_details`, and so does an operation that ends `rejected` after it was recorded (MCP result and CLI record: the enrollment notification could not be sent, the device clock could not be read, a PoE cycle found too little time left before its safeguard fires, or `recover` found it interrupted before any device change). `reason_details` contains structured data when available, for example: the `budget` (`rejected_hour`, `journal_records`, `device_hour` or `global_day`) of a budget refusal; `expected` and `actual` for a `plan_changed` plan mismatch, while every `plan_changed` refusal of an undo or save applied with the hash of its issued preview (also a fresh plan that no longer matches) and `unblock_changed` report `expected` alone and some `plan_changed` refusals have no detail; the `change_id` of the undo operation for `undo_already_done`; the `virtual_server` and `service_outage` `true` for a FortiADC `no_healthy_member` service-outage refusal; and `cycle_seconds`, `confirm_margin_seconds`, `available_seconds` and `required_safeguard_seconds` for `safeguard_margin_insufficient` before a bounce or PoE cycle is recorded. "Nothing was changed" in the table describes a refusal. The same code in a failed step of a profile batch (`batch_results`) or in a check after a write (step `postcheck_failed`) can follow a device change: inspect the overall result and the rollback status before any retry. These codes never authorize an automatic retry; unknown codes also require stopping automatic action.

| Code | Operator action |
| --- | --- |
| `device_blocked` | Investigate and unblock manually. |
| `request_id_reused` | Check the request identity; do not start a second operation. |
| `request_id_running` | The request ID is locked by another operation. Look it up with `admin_status`. |
| `operation_running` | The server is busy and did not accept the new submission. |
| `operation_interrupted` | A receipt exists without a recorded response. Inspect the journal before operator recovery. |
| `operation_failed` | The submitted tool could not return a response. Check the journal for the device outcome. |
| `submission_input_invalid` | Check the tool name, arguments and request IDs against the `admin_submit` contract. |
| `opt_in_required` | The table requires authorization in the device's Admin `opt_in` configuration before preview or apply. |
| `undo_already_done` | Inspect the existing undo operation before taking further action. |
| `undo_identity_mismatch` | Undo could not match the current object's identity to its creation record. For FortiOS, Admin compares the recorded UUID. For a Junos AAA target, Admin compares the keyed tag of the device-encrypted setting. Undo was refused before writing. |
| `mcp_undo_disabled` | Use the operator CLI or enable `mcp_undo` in the Admin configuration. |
| `unblock_operator_only` | Investigate the block and use the operator workflow. |
| `unblock_state_unverified` | Inspect the device and journal. The block remains in place. |
| `unblock_changed` | Run a new unblock preview and have its hash approved again. |
| `plan_changed` | The required preview hash was missing, the approval was no longer valid, or the current plan did not match the supplied confirmation, so Admin refused the operation before applying it. Run and approve a new preview for that operation, then supply its hash. |
| `cisco_port_preview_required` | An IOS, IOS XE or NX-OS port or VLAN settings apply needs the approved preview hash. Supply it as `expected_plan_sha256`. |
| `cisco_port_request_invalid` | The Cisco link profile refuses half duplex with an explicit speed of 1 Gbit/s or higher. Choose compatible link settings. |
| `capture_scope` | The IOS XE packet capture scope, bounds, operational readback or export could not be verified. Check the designated isolated access port and approved flow. If execution began, review the cleanup result before retrying. |
| `cisco_checkpoint_preflight` | The checkpoint operation failed an identity, capacity, protection or readback check. For a restore, verify that the separately named rollback checkpoint has the current running configuration. |
| `cisco_read_unreadable`, `cisco_read_timeout` | Admin could not read Cisco maintenance state. Verify login privileges and check the same command at the device console. |
| `cisco_upgrade_preview_only` | Cisco image upgrade is a manual operation. Review the command sequence from `admin_preview`. |
| `cisco_boot_scope`, `cisco_image_missing`, `cisco_image_checksum_mismatch` | The requested boot change requires a supported local selector and a regular local image file. The upgrade preflight also requires the published checksum to match. |
| `cisco_upgrade_impact_unverified` | NX-OS did not report a bootable image and recognized impact for each compatibility row. Inspect the complete impact output before installing the image. |
| `cisco_installer_busy` | The explicit NX-OS impact check found an active installer operation or timed out. Check the returned status readback and verify `show install all status` before retrying. If the operation remains stuck, contact Cisco TAC and arrange a maintenance-window reload if needed. |
| `enrollment_required` | Complete enrollment for this device and configuration. Use `admin enroll --oneshot` when only FortiSwitch port bounce and PoE cycle are needed. |
| `enrollment_identity_unverified` | The two FortiOS SSH logins must be distinct and see the same controller, firmware and root VDOM. Review the inventory entries and both account paths. |
| `enrollment_management_path_unverified` | Set the inventory management IPv4 address in `address` and, if used, `check_address`. Each must be configured on exactly one SSH-enabled interface. |
| `exos_vlan_state_unreadable` | The detailed VLAN answer and complete VLAN list could not establish the state of the exact requested name. Verify the name and the check account's read access. |
| `notification_pending` | Check delivery and operation status; the change may already be complete. |
| `operation_unfinished` | Inspect the operation and recover as appropriate. |
| `budget_exhausted` | Inspect the named budget and resolve its limit. |
| `state_unreadable` | Inspect and repair the journal before proceeding. |
| `notification_unavailable` | The enrollment notification could not be sent; nothing was changed. Check the notification channel. |
| `device_clock_unreadable` | The device clock could not be read; no safeguard was installed and nothing was changed. Check the device and the account. A PoE cycle reads the clock again after its safeguard is installed. If that read fails, the safeguard is removed again and inline power is not touched. |
| `interrupted_before_mutation` | `recover` found the operation interrupted before any device change; submit a new request if the change is still wanted. |
| `port_protected` | The port, interface, SVI, VLAN or object that the change touches is protected (on a FortiOS managed switch also a FortiLink, stacking or ISL port, or a port whose VLANs a port policy controls); nothing was changed. Choose an unprotected target or change it by hand after checking ([port admin state](#extremexos-port-admin-state-and-poe-cycle)). |
| `port_management_vlan` | Admin refused to touch a current or proposed management VLAN, or a protected interface or VLAN identified by the check; nothing was changed. Choose a target and VLAN outside the protected scope. |
| `port_uplink` | The port or interface is treated as an uplink (for example a trunk, an MLAG port-channel, or an active link without one identifiable access endpoint); nothing was changed. Choose an access port or change the uplink by hand after checking. |
| `port_lag_member` | The port is a member of a LAG or port-channel, or the EOS port-channel to be changed still has configured members; nothing was changed. Change the logical interface instead of a member port, or first remove the memberships that the reason names. |
| `port_lldp_neighbor`, `port_learned_mac` | The port, the parent port of an IOS subinterface, or a VLAN, SVI or Junos aggregate that the change touches has an LLDP neighbor (on IOS and IOS XE also a CDP neighbor), learned MAC addresses or live LACP traffic and is in use; nothing was changed. Choose an unused target, wait until the learned MAC entries have aged out, or set `endpoint_impact` where the reason asks for it; otherwise change it by hand after checking. |
| `port_usage_unreadable` | The LLDP, CDP, FDB, trunk or MAC-table answer of the switch, the EOS or NX-OS interface status or the IOS management interface was not recognised; nothing was changed. Check the switch and the account. |
| `port_missing`, `port_not_access` | The Junos interface does not exist on the switch, or it is not an access port for an access VLAN change; nothing was changed ([Junos](#juniper-junos-interface-description-admin-state-and-access-vlan)). |
| `inherited_shared` | The Junos VLAN membership is inherited from an interface range or configuration group that may configure multiple ports. Admin refuses the change before writing. |
| `poe_not_capable`, `poe_unsupported`, `poe_disabled`, `poe_state_unreadable` | The PoE cycle is not possible on this port or switch; nothing was changed. |
| `safeguard_margin_insufficient` | The safeguard of the switch leaves no time for a whole PoE cycle and its confirm margin; inline power was not touched. Raise `safeguard_seconds` of the device to `required_safeguard_seconds` from `reason_details` ([safeguard margin](#extremexos-port-admin-state-and-poe-cycle)). |
| `action_only_table` | The table is changed only by its own operation (`inline-power`: the operator command `admin poe-cycle`, see [PoE cycle](#extremexos-port-admin-state-and-poe-cycle)). |
| `action_unsupported` | The operation does not exist for this device platform. |
| `undo_not_applicable` | The operation has no undo (a PoE cycle leaves the configuration as before). |
| `clear_preview_required`, `exos_save_preview_required`, `eos_save_preview_required`, `nxos_save_preview_required`, `ios_save_preview_required`, `fortios_policy_preview_required`, `fortios_nat_preview_required`, `fortios_ipsec_preview_required`, `fortiadc_certificate_preview_required` | Admin refused the operation because the approved preview hash was missing. This applies to a clear, a save, a FortiOS firewall policy, NAT object or IPsec Phase 2 change, or a FortiADC certificate replacement. Run the preview, obtain approval and apply it with `expected_plan_sha256` (`admin apply --expect-plan-sha256` on the CLI). |
| `fortiadc_ha_preview_required` | Reserved code for the FortiADC HA guard. A standard FortiADC profile apply on a standalone device or HA primary without the approved preview hash returns `plan_changed` before any device contact. A certificate replacement uses `fortiadc_certificate_preview_required`. |
| `endpoint_impact_required` | The change or clear needs explicit acceptance of its impact on traffic or endpoints (for example a route, BGP neighbor, port, DHCP service, lease or client); nothing was changed. Review the impact, set `endpoint_impact` to the request key (also when the reason names an interface or another object), then run a new preview and apply with its hash where required. |
| `port_lag_active` | Admin refused a link change on an active EtherChannel member on IOS or IOS XE, a connected interface on EOS, or a non-idle NX-OS port-channel or port, including one with a neighbor or MAC entry; nothing was changed. Take the affected links out of service before requesting a new preview. |
| `port_cdp_neighbor` | The NX-OS port has a CDP neighbor; nothing was changed. Choose another port or change it by hand after checking. |
| `port_disabled` | A port bounce found the port administratively disabled (on ExtremeXOS also when the cycle started), or the NX-OS bounce request did not ask for `admin-state=disabled`; the port was not touched. Enable the port if it is disabled, and on NX-OS request the bounce with `admin-state=disabled`. |
| `poe_device_not_powered` | The port does not power a device now, so there is nothing to restart with a PoE cycle; inline power was not touched. Verify that the port is delivering power to the intended device before requesting a new cycle. |
| `port_capability_unsupported` | The EOS port does not list the requested speed, or its largest Ethernet MTU is smaller than the requested MTU; nothing was changed. Choose a value the port supports. |
| `vlan_name_reserved` | The VLAN name is reserved (an ExtremeXOS keyword, or `default`, `all` or `none` on Junos, in any letter case) or is the default name of the NX-OS VLAN; nothing was changed. Choose a non-reserved name; to restore the default NX-OS name, unset `name`. |
| `vlan_in_use` | The NX-OS VLAN still has port members, learned MAC addresses or configuration references, or the Junos VLAN is still used by configuration statements that a delete or rename would not move; nothing was changed. Remove the memberships or references, or wait until the learned MAC entries have aged out, then run a new preview. |
| `clear_invalid_target` | The clear target is not valid for this device (for example not exactly one interface, address or client, an interface or VRF that does not exist, or an EOS soft inbound BGP clear without route refresh); nothing was cleared. Correct the target. |
| `clear_no_entry` | No eligible entry or BGP refresh was available for the selected target (for example no learned entry, a Junos neighbor in the reachable state, or a BGP peer that is not established or lacks the needed capability); nothing was cleared. Check the stated prerequisite before requesting a new preview. |
| `clear_ambiguous_entry` | The selected address matches more than one entry, so the clear could remove entries that were not selected; nothing was cleared. Select a narrower target. |
| `clear_protected_target` | The clear scope includes a protected object or the management path; with `rejected` nothing was cleared, with `unknown` (FortiOS) the clear may already have run. Choose another target; after `unknown`, inspect the sessions and the diagnostic filter and resolve the block first. |
| `clear_scope_unverified` | The entries, filter or accounts seen by Admin do not prove the requested clear scope; with `rejected` nothing was cleared, with `unknown` the clear may already have run. Inspect the device (on FortiOS the sessions and the diagnostic filters of both accounts); after `unknown` resolve the block of the device first, then run a new preview. |
| `clear_readback_unreadable`, `clear_read_timeout`, `fortios_clear_read_timeout` | Admin could not read the clear target or its port, VLAN or management path completely, or the IOS operational read or the FortiOS scoped clear read timed out; with `rejected` nothing was cleared, with `unknown` (FortiOS) the clear may already have run and the device is blocked. Check the device, the check account and its load; after `unknown` also inspect the sessions and the diagnostic filters of both accounts and resolve the block first, then run a new preview. |
| `fortiadc_action_read_timeout`, `fortiadc_action_unreadable`, `fortiadc_maintenance_unreadable` | Admin could not complete the FortiADC preflight reads. Check the management SSH session and the required operational output. |
| `fortiadc_ha_action_unready` | The paired FortiADC endpoints do not meet the requirements for the requested standby transition. Confirm node-local access, role, sync and the peer standby flag. |
| `fortiadc_backup_unverified`, `fortiadc_console_unverified` | Admin could not validate the local backup or the recent independent console receipt. Verify the files and repeat the console check. |
| `fortiadc_license_unverified`, `fortiadc_disk_insufficient`, `fortiadc_maintenance_requires_standalone` | The device does not meet the FortiADC maintenance preflight requirements for licensing, disk space or standalone mode. |
| `clear_command_refused` | The IOS device refused to delete the selected IPv6 neighbor; the result is `rejected` and the entry was not deleted. Check the entry on the device. |
| `fortios_service_preview_required`, `fortios_object_preview_required` | A change of a FortiOS table added in 1.0.13 (services, or policy objects and IPv6) was applied without the approved preview's hash; nothing was changed. Run the preview, have it approved and apply with `expected_plan_sha256` ([FortiOS 1.0.13](#fortios-operations-added-in-1013)). |
| `fortios_service_impact_required` | The change removes the last DNS or syslog destination, turns a service off, or changes an active DHCP server or address range; nothing was changed. Name the key in `endpoint_impact` if the impact is accepted. |
| `fortios_service_scope` | The change touches a protected or unknown interface, or a DHCP server or a DNS or syslog section that the plan reads sets an attribute Admin does not manage (named in the reason, never with its value), or syslog over TLS or DNS over TLS/HTTPS is in use before or after the change; nothing was changed. Make the change by hand. |
| `fortios_service_readback_unreadable` | The check account answer for a DHCP range, DNS or syslog section was incomplete, refused or showed an attribute Admin does not manage; the change is not confirmed and the safeguard returns it. |
| `fortios_dhcp_range_conflict` | The DHCP address range lies outside the subnet of its interface, overlaps another range of the interface, or holds the interface, gateway, network, broadcast or a VIP address; nothing was changed. |
| `fortios_dhcp_server_in_use` | The DHCP server is enabled or still has address ranges or reservations, so it is not deleted; nothing was changed. Disable it and remove its ranges first. |
| `fortios_object_referenced` | Another object refers to the FortiOS object, so it is not deleted; nothing was changed. Remove the reference first. |
| `fortios_interface_role_delete_refused` | The FortiOS VLAN has a role other than `undefined`, and the inverse of its delete would recreate it with role `undefined`; nothing was changed. For `dmz` or `wan`, return its role to `undefined` before previewing deletion. For `lan`, resolve the role and any referenced address object on the device before another Admin preview ([Role of a VLAN interface](#role-of-a-vlan-interface)). |
| `fortios_route6_protected` | The IPv6 static route is the default route, touches the management path, has no valid shape, or Admin does not reach the device over IPv4 literals; nothing was changed, also for an undo. |
| `safeguard_no_rest_inverse` | The FortiOS webhook safeguard can return a change only through the REST API, and this table (or a firewall policy that would have to be recreated and moved in one request) has no REST inverse; nothing was changed. Use a device with the CLI-script safeguard or make the change by hand ([webhook safeguard](#webhook-safeguard-on-fortios-801-and-later)). |
| `safeguard_script_limit` | The inverse of the FortiOS change does not fit into the safeguard script; nothing was changed. Split the change into smaller requests. |
| `write_account_privilege` | The EOS, IOS or IOS XE write account does not log in with privilege 15, or the Junos write account lacks `configure`, `view` or `view-configuration`; nothing was changed. Configure `username ... privilege 15` (EOS also `aaa authorization exec default local`; [EOS](#arista-eos-interface-description-admin-state-and-access-vlan), [IOS](#cisco-ios-and-ios-xe-interface-description-admin-state-and-access-vlan)). |
| `archive_not_configured` | The IOS configuration archive that the revert timer needs is not configured; nothing was changed. Configure `archive` with `path` and `maximum` ([IOS](#cisco-ios-and-ios-xe-interface-description-admin-state-and-access-vlan)). |
| `rollback_timer_pending` | A revert timer (`configure terminal revert timer`) of someone is pending on the IOS device; nothing was changed. The timer is global: wait until it ends or ask its owner. |
| `revert_timer_still_active` | IOS or IOS XE enrollment timed out with its own timer still active. The result is `unknown` and includes the observed timer identity. Verify return and follow the operator unblock procedure. |
| `revert_timer_read_failed` | The last IOS or IOS XE timer read at the enrollment limit failed or returned an unrecognized answer. The result is `unknown`. Inspect the timer and configuration before following the operator unblock procedure. |
| `port_ip_address` | The IOS interface or one of its subinterfaces carries an IPv4 address; its admin state is not changed by Admin. |
| `vlan_reserved` | The access VLAN is reserved (1002–1005 on IOS and IOS XE, 3968–4094 on NX-OS); nothing was changed. |
| `foreign_config_session` | Someone else has an open EOS or NX-OS configuration session or a pending EOS commit timer, or on Junos is in configuration mode, holds an uncommitted change or a pending `commit confirmed`; nothing was changed. Wait until it ends or ask its owner. |
| `vlan_missing` | The access VLAN does not exist on the EOS, IOS, IOS XE or NX-OS switch (EOS and IOS would create it silently, NX-OS would accept it and leave the port inactive), or the Junos VLAN name is unknown; nothing was changed. |
| `port_management_interface`, `port_unsupported_interface`, `port_routed` | The EOS, IOS, IOS XE, NX-OS or Junos interface is a management interface, not an Ethernet port, or a routed port (on IOS also: an access VLAN on a router image); nothing was changed. |
| `scheduler_feature_disabled` | `feature scheduler` is not enabled on the NX-OS switch, which the timed return needs; nothing was changed. Its administrator enables it once and leaves it enabled ([NX-OS](#cisco-nx-os-interface-description-admin-state-and-access-vlan)). |
| `dhcp_feature_disabled` | Before managing NX-OS relay addresses, have the switch administrator enable the DHCP feature and relay agent. |
| `rollback_in_progress` | A rollback or configure replace is running on the NX-OS switch; nothing was changed. Wait until it ends. |
| `no_healthy_member` | The FortiADC change requires an enabled backend for the affected virtual server and, when required by the precheck, a passing health check. Bring a member up first. For a predicted loss of the last healthy member, `reason_details` identifies the `virtual_server` and marks `service_outage` as `true` ([FortiADC pool member](#fortiadc-pool-member)). |
| `backup_request_invalid` | Check the FortiOS backup request and its explicit confirmation. |
| `backup_credentials_unavailable` | Check the configured HTTPS backup credentials and encryption key. |
| `backup_identity_mismatch` | Verify the device TLS certificate fingerprint against the configured pin. |
| `backup_transport_failed`, `backup_refused` | Check reachability, enrolled TLS trust, and the read permission of the FortiOS backup account. |
| `backup_incomplete` | Investigate the incomplete FortiOS export before using it as a backup. |
| `backup_destination_unsafe`, `backup_storage_failed` | Check that the backup destination is private, outside Git worktrees, and writable by the operator. |
| `backup_invalid` | Check the integrity of existing archives and the configured encryption key before another backup. |
| `exos_acl_policy_invalid`, `eos_acl_unsupported`, `ios_acl_unsupported`, `nxos_acl_unsupported` | The ACL rules, the ExtremeXOS policy file or the attachment are outside the supported profile (for example an IOS or IOS XE interface without an address of the ACL family, or an outbound ACL on an NX-OS switchport); nothing was changed. Correct the unsupported rule or attachment. |
| `eos_acl_in_use`, `ios_acl_in_use`, `nxos_acl_in_use` | The EOS, IOS, IOS XE or NX-OS ACL is protected, referenced outside a supported attachment, or attached while it would be created, emptied or deleted; nothing was changed. Choose an unprotected ACL, or remove its other references or attachments before changing it. |
| `eos_acl_undefined`, `ios_acl_undefined`, `nxos_acl_undefined` | The attachment names no existing nonempty ACL of the same IP family (on IOS and IOS XE an extended ACL); nothing was changed. First configure a supported ACL of that family, then attach it. |
| `fortios_batch_read_timeout`, `fortios_policy_read_timeout`, `fortios_nat_read_timeout`, `fortios_ipsec_read_timeout`, `fortiswitch_read_timeout` | A FortiOS read (profile batch preflight, firewall policy, NAT or IPsec read of the check account, or managed switch diagnostic) timed out; a refusal with this code changed nothing. Check the load of the FortiGate and the managed switch, then run a new preview. |
| `fortios_batch_read_unreadable`, `fortios_nat_read_unreadable`, `fortios_policy_order_unreadable` | The FortiOS profile batch preflight, the NAT configuration or the complete firewall policy order could not be read, or the check account returned it incomplete or refused; a refusal with this code changed nothing. Check the device and the read permissions of both accounts. |
| `fortios_policy_impact_required` | Admin refused a traffic-affecting change to a currently or newly enabled firewall policy, or a member change of an address group used directly or through another group by an enabled policy; nothing was changed. Review the impact, set `endpoint_impact` to the policy ID or the group key, then run and approve a new preview. |
| `fortios_policy_order_changed` | The firewall policy order, the moved policy or its position anchor differs from the approved plan or from the order the undo needs, the check account sees another order or configuration, or the anchor is the policy being changed; a refusal with this code changed nothing. Inspect the order with both accounts, use an anchor other than the changed policy, and run a new preview. |
| `fortios_policy_internet_service_missing` | The firewall policy names an Internet Service that the FortiGate does not show; a refusal with this code changed nothing. Use an existing Internet Service name and run a new preview. |
| `fortios_nat_impact_required` | Changing an ARP-enabled VIP or IP pool (beyond its comment) can take over addresses on the network; nothing was changed. Review the impact, set `endpoint_impact` naming the object and run a new preview. |
| `fortios_nat_protected` | The VIP or IP pool touches a protected interface or a management address, a protected interface cannot be evaluated, or a firewall policy uses a destination VIP whose mapping cannot be verified, is an invalid range or maps to a management address; nothing was changed. Select a target whose interfaces are not protected and whose VIP mapping is valid and outside the management scope. |
| `fortios_ipsec_target_invalid` | The IPsec Phase 2 selector, its Phase 1, tunnel interface or copy source is not valid, DH groups are set without PFS, or the Phase 1 already has the same selector pair; nothing was changed. Correct the selector, its Phase 1 and tunnel interface, or the copy source as the reason states. |
| `fortios_ipsec_protected` | The selector or its tunnel interface is protected or allows SSH or HTTPS, or no protected management interface is visible; nothing was changed. Verify the protected management interface in the inventory and choose a non-protected target. |
| `fortios_ipsec_impact_required` | A Phase 2 change or an IPsec recovery can disrupt the tunnel, even one that is down, and needs `endpoint_impact` naming the selector; nothing was changed. Review the impact, set `endpoint_impact` to the selector and run a new preview. |
| `fortios_clear_cleanup_unverified` | Admin could not verify that the FortiOS diagnostic session filter was reset (at preview, before or after the clear, possibly together with another code); with `unknown` the sessions may already have been cleared and the device is blocked. Inspect the sessions and the filter (`diagnose sys session filter`), resolve any block after checking the device, then run a new preview. |
| `fortiswitch_vlan_invalid` | A VLAN of the managed switch port is not a VLAN interface of the switch FortiLink, or, with `allowed-vlans-all` disabled, an untagged VLAN is neither allowed nor native; nothing was changed. Select VLAN interfaces on the switch FortiLink and, unless all VLANs are allowed, make each untagged VLAN allowed or native. |
| `fortios_reference_unknown` | Admin refused a change of a local user, a user group or a URL filter entry because a table it does not judge names the object, a group that holds it, the web filter profile or the profile group (the reason names the place); nothing was changed. Change the object by hand or remove that reference first. |
| `fortios_webfilter_unbound` | The URL filter table does not exist or no web filter profile uses it; nothing was changed. Bind the table to a profile on the FortiGate first. |
| `fortios_webfilter_order` | Admin deletes only the last entry of a URL filter table, and returns a deleted entry only while the rest of the configuration is unchanged since the delete, because FortiOS checks the entries in order and appends a created entry at the end; nothing was changed. Reorder or return the entry by hand. |
| `fortios_webfilter_shadowed` | Preview warning. An earlier enabled entry may match the new entry's URL or pattern first. |
| `fortios_write_permission_required` | The access profile of the FortiOS write account does not grant the group of the table read-write (`sysgrp` for the SNMP agent, `utmgrp` for URL filter entries), or the profile is not readable; nothing was changed. Grant the group read-write to the write account. |
| `fortiswitch_write_permission_required` | The FortiOS write account lacks Read/Write access to WiFi & Switch Controller in its admin profile; nothing was changed. Grant that access. |
| `fortiadc_dynamic_pool` | An affected pool is selected by a dynamic virtual server. |
| `fortiadc_health_check_reference_unverified` | A health-check reference is outside the static pool profile. |
| `fortiadc_management_path_unverified` | Admin could not identify the management path or static route next hop. |
| `fortiadc_management_path_protected` | The static route covers a current SSH management source. |
| `fortiadc_profile_unreadable`, `fortiadc_profile_read_timeout` | A configuration listing was unreadable or timed out. |
| `fortiadc_ha_secondary`, `fortiadc_ha_unreadable`, `fortiadc_ha_read_timeout`, `fortiadc_ha_not_synchronized`, `fortiadc_ha_role_changed` | The FortiADC is the HA secondary, its local HA role could not be read, the primary has no verified synchronized secondary, or the role changed during the operation. Before the write, nothing was changed: target the synchronized primary and check HA. After a write on the primary the change is not returned in the same run: the result is `unknown`, the device is blocked, and you inspect both units and the HA synchronization before unblocking. |
| `fortiadc_certificate_input_invalid` | A certificate import lacks the configured FortiADC HTTPS pin (`fortiadc_https_sha256`), a valid name and approval, or a valid PEM certificate with its matching private key, or a certificate replacement lacks that HTTPS pin; nothing was changed. Configure the HTTPS pin, and for an import also supply valid certificate files, name and approval. |
| `fortiadc_certificate_exists` | A local certificate on the FortiADC already uses this name; nothing was imported. Choose another name. |
| `fortiadc_certificate_missing` | The current or the replacement certificate of the certificate group member is not installed on the FortiADC; nothing was changed. Import the certificate first. |
| `fortiadc_certificate_protected` | The certificate name, the built-in certificate group or an SSL profile or virtual server that uses the group is protected; nothing was changed. Select a certificate and group outside the protected scope, including the SSL profiles and virtual servers that use it. |
| `fortiadc_certificate_read_timeout`, `fortiadc_certificate_unreadable` | The FortiADC certificate preflight or readback timed out or was incomplete, or the check account did not confirm the current certificate reference; nothing was changed by a refusal with this code. Check the device and both accounts, then run a new preview. |
| `exos_acl_unsafe_scope` | The ExtremeXOS ACL target is not one physical port or one named VLAN, is protected, a management or default VLAN, tagged, aggregated or unavailable, or overlaps another ACL attachment; or the policy is protected, attached elsewhere, referenced, has a registered client, its file changed outside the operation, or the `.pol` file to attach does not exist; nothing was changed. Choose an unprotected untagged port or VLAN without another ACL, upload the `.pol` file before attaching it, and detach a policy with a client before changing its file, as the reason states. |
| `exos_acl_unreadable` | The ExtremeXOS policy file, its syntax check or the ACL attachment state could not be read or verified; a refusal with this code changed nothing. Check SFTP file and CLI read access before retrying. |
| `exos_dhcp_scope` | The ExtremeXOS DHCP server or relay change is outside the profile; nothing was changed. Correct or narrow the request as the reason states. |
| `exos_dhcp_conflict` | The change conflicts with VR-wide relay or another DHCP server or relay on the VLAN, or creates a server or adds server ports on an active VLAN; nothing was changed. Resolve the conflict, and use an inactive VLAN when creating a server or adding server ports. |
| `exos_dhcp_inverse_unsupported` | Adding or removing an explicit lease time would need a reset to the default lease, which also clears the existing pool; nothing was changed. Keep an explicit lease time. |
| `exos_dhcp_unsupported` | The switch did not accept the DHCP operational read command; nothing was changed. Verify that the switch supports this DHCP read command. |
| `exos_service_scope` | The ExtremeXOS NTP, SNTP, syslog, DNS or system-name change is outside the profile or cannot be returned in order; nothing was changed. Correct or narrow the request as the reason states. |
| `exos_service_impact_required` | The change can affect a management service (for example the last NTP server or DNS entry, syslog, NTP, SNTP or the system name); nothing was changed. Review the impact, set `endpoint_impact` to the service key and run a new preview. |
| `exos_port_control_scope`, `exos_vlan_vr_scope`, `exos_access_scope` | The ExtremeXOS PoE budget, mirror, flood limit, VLAN tag, local-only VR or DHCP snooping change is outside what Admin can change and return safely (for example a monitor port that is a VLAN member, a used tag, a VR still in use or a port outside the VLAN); nothing was changed. Correct the request as the reason states ([port controls](#port-controls-vlan-tag-local-only-vr-and-dhcp-snooping)). |
| `exos_port_control_impact_required`, `exos_vlan_vr_impact_required`, `exos_access_impact_required` | The change can cut power, flooding, tagged traffic or DHCP answers of connected devices; nothing was changed. Review the impact, set `endpoint_impact` to the port or VLAN and run a new preview. |
| `exos_port_control_readback_unreadable`, `exos_vlan_vr_readback_unreadable`, `exos_access_readback_unreadable` | The check account could not read the ExtremeXOS port control, VLAN/VR or DHCP snooping state completely; a refusal with this code before the change changed nothing. Check the account, its read access and the switch, then run a new preview. |
| `exos_aaa_scope`, `exos_netlogin_scope` | The ExtremeXOS account, RADIUS/TACACS+ server, SNMPv3, network login or voice VLAN change is outside what Admin can change and return safely (for example a default SNMPv3 object, a missing SNMPv3 user, a netlogin VLAN with ports or a port of a management VLAN); nothing was changed. Correct the request as the reason states ([accounts and AAA](#accounts-radius-and-tacacs-servers-snmpv3-and-mac-network-login)). |
| `exos_aaa_impact_required`, `exos_netlogin_impact_required` | The change can affect management logins or block clients of a port (management RADIUS or TACACS+ server with that login enabled, network login on a port, voice VLAN advertisement); nothing was changed. Review the impact, set `endpoint_impact` to the key and run a new preview. |
| `exos_aaa_readback_unreadable`, `exos_netlogin_readback_unreadable` | The account list, the AAA, SNMPv3, network login or LLDP state could not be read completely; a refusal with this code before the change changed nothing. Check both accounts and the switch, then run a new preview. |
| `exos_account_protected` | Refused before the write: the account is not in `managed_accounts`, is an account of the enrollment, a login of Admin or a default account `admin` or `user` (names compared without letter case); nothing was written. Name a managed account. |
| `exos_account_login_failed` | Refused before the write: a fresh SSH login of the account with the vault entry of its current password failed; nothing was written. Name the entry that holds the current password. A check that fails after the write (fresh logins, protected accounts in `show accounts` after a TACACS+ or RADIUS `mgmt-access` change) refuses the confirmation instead; the change was written. Admin journals `aaa_login_failed` and begins rollback verification with the reason `new login unverified`. It leaves the safeguard to expire and reports whether the return was verified. |
| `exos_link_scope` | The ExtremeXOS link, LAG, STP, MLAG, jumbo-frame or ELRP change is outside what Admin can change and return safely; nothing was changed. Choose a change supported by the profile. |
| `exos_routing_scope` | The ExtremeXOS OSPF or BGP change is outside what Admin can change and return safely; nothing was changed. Choose a change supported by the profile. |
| `exos_dhcp_readback_unreadable`, `exos_dhcp_read_timeout`, `exos_service_readback_unreadable`, `exos_service_read_timeout`, `exos_routing_readback_unreadable`, `exos_routing_read_timeout` | An ExtremeXOS DHCP, management-service or routing read was incomplete, unsupported or timed out; a refusal with this code changed nothing. Check the switch, the account and its load, then run a new preview. |
| `exos_save_sessions` | Other ExtremeXOS sessions are present or could not be read when the save started; nothing was saved. Wait until they end and run a new preview. |
| `exos_maintenance_unreadable`, `exos_maintenance_read_timeout` | A maintenance read of the ExtremeXOS switch failed, was incomplete or timed out (also an unverifiable `show session` list); the write was not sent. With `admin exos-restore --restart` after a confirmed boot choice the result is `incomplete` and the boot choice stays (`boot_choice`, `return`) ([ExtremeXOS maintenance](#extremexos-maintenance)). |
| `exos_maintenance_check_denied` | The check account reads another `show switch` boot state than the write account; the write was not sent. With `admin exos-restore --restart` after a confirmed boot choice the result is `incomplete` and the boot choice stays. |
| `exos_maintenance_request_invalid`, `exos_restore_request_invalid` | Check the action, file name, server, image, virtual router, version, partition and confirmation of the maintenance request. |
| `exos_maintenance_no_change` | The partition already holds that version or is already selected; nothing was changed. |
| `exos_maintenance_space` | The switch file system has too little free space for a download; nothing was changed. |
| `exos_maintenance_sessions`, `exos_maintenance_unsaved`, `exos_maintenance_reboot_scheduled` | Other sessions are open, the switch has unsaved changes or a reboot is scheduled; the refused write or restart was not sent. With `admin exos-restore --restart` the check repeats right before the restart: a refusal there is `incomplete` with `boot_choice: confirmed` and `restart: refused` (exit 4), the boot choice stays; restart later or return with the command in `return`. |
| `exos_console_unverified` | A restart or a boot image change needs the UTC time of a proven separate console within the last 12 hours (`--console-verified-at`); nothing was read or changed. |
| `exos_maintenance_write_failed`, `exos_maintenance_readback_mismatch` | The switch refused the maintenance line, restart acknowledgement or disconnect could not be verified, or the readback did not show the approved state. The result is `unknown`. For a restart, run `admin exos-maintenance --action status` and compare `Boot Count` before retrying. For a boot choice, use the return command in the preview if the readback calls for it. |
| `exos_maintenance_command` | A profile plan carried a boot choice, image, restart or file removal; these run only through `admin exos-restore` or `admin exos-maintenance`. |
| `exos_restore_file_missing`, `exos_restore_file_invalid`, `exos_restore_model_mismatch`, `exos_restore_backup_mismatch` | The saved file is not on the switch, is no complete native configuration, belongs to another model or differs from the sealed backup; nothing was changed. |
| `exos_save_check_denied`, `exos_save_diff_unreadable`, `exos_save_read_timeout` | The selected configuration file and its diff could not be read, or the check account could not confirm them independently; a refusal with this code saved nothing. Check both accounts and run a new preview. |
| `exos_save_diff_mismatch` | The ExtremeXOS save was sent, but the readback did not show the expected clean state; the result is `unknown` without top-level `reason_codes` (the code is in the journal step `postcheck_failed`), the device is blocked, and the saved configuration may already be overwritten. Inspect the selected configuration and its diff, then unblock. Admin has no undo for a save. |
| `eos_dhcp_unsupported` | Both EOS accounts were refused the DHCP server or relay read (`show dhcp server ipv4` or `show ip dhcp relay`), so the device does not provide that DHCP capability; nothing was changed. Check that the EOS release supports the DHCP server or relay that the reason names. |
| `eos_dhcp_conflict` | The DHCP pool conflicts with relay, another pool or a DHCP server section outside the original pool; nothing was changed. Resolve the conflicting configuration first. |
| `dhcp_invalid_target` | The EOS relay target is not a unicast IPv4 address on an existing VLAN and SVI with an IPv4 address or its VRF does not exist, or the DHCP pool key is not a canonical IPv4 prefix of exactly one existing SVI in the default VRF, or its range, gateway or reservations are not valid distinct hosts of the pool; nothing was changed. Correct the relay address, SVI or VRF, or the pool key, range, gateway or reservations named in the reason. |
| `eos_l2_dependency` | The EOS port-channel or MLAG change depends on a missing interface, subinterfaces or monitor references, an MLAG ID used on another port-channel, incomplete MLAG peer settings, an MLAG `local-interface` without one primary IPv4 address, an MLAG `peer-address` that is not another usable host in the subnet of that address, MLAG peer settings before the change that the undo could not restore without an EOS warning (for example a stored peer address outside the subnet or without a local interface), an incomplete group and mode pair, a different mode of existing members, or a bridge priority that is not a multiple of 4096; nothing was changed. Resolve the dependency, align the channel modes, or use a multiple of 4096, as the reason states. |
| `eos_stp_mode` | The EOS VLAN bridge priority needs spanning-tree mode Rapid-PVST, or spanning tree is disabled on the VLAN; nothing was changed. Verify Rapid-PVST mode and that spanning tree is enabled on the VLAN before requesting a priority change. |
| `eos_routing_unsupported` | The EOS routing change is outside the profile; nothing was changed. Choose a change supported by the profile. |
| `eos_routing_policy_in_use` | The route-map or prefix-list is protected or referenced by another object; nothing was changed. Choose an unprotected object, or remove its other references first. |
| `eos_service_unsupported` | The EOS management-service change is outside the profile; nothing was changed. Choose a change supported by the profile. |
| `eos_acl_readback_unreadable`, `eos_acl_read_timeout`, `eos_dhcp_readback_unreadable`, `eos_dhcp_read_timeout`, `eos_routing_readback_unreadable`, `eos_routing_read_timeout`, `eos_service_readback_unreadable`, `eos_service_read_timeout` | An EOS ACL, DHCP, routing or management-service read (including the SSH management path) was incomplete, unrecognised or timed out; a refusal with this code changed nothing. Check the switch, the account and its load, then run a new preview. |
| `eos_l2_readback_unreadable`, `eos_l2_read_timeout`, `eos_l3_readback_unreadable`, `eos_l3_read_timeout` | An EOS layer 2 or layer 3 read (including the profile batch preflight) was incomplete, ambiguous or timed out; a refusal with this code changed nothing. Check the switch, the account and its load, then run a new preview. |
| `eos_save_check_denied`, `eos_save_diff_mismatch`, `eos_save_diff_unreadable`, `eos_save_read_timeout`, `nxos_save_diff_unreadable`, `nxos_save_read_timeout` | The running/startup diff could not be read, timed out, or the independent check account may not run `show running-config diffs` or sees another diff; a refusal with this code saved nothing. Grant the check account that command (EOS) or check both accounts, then run a new preview. |
| `ios_acl_readback_unreadable`, `ios_acl_read_timeout`, `ios_batch_read_unreadable`, `ios_batch_read_timeout`, `ios_dhcp_readback_unreadable`, `ios_dhcp_read_timeout`, `ios_port_read_timeout`, `ios_service_read_unreadable`, `ios_service_read_timeout`, `wireless_client_read_timeout` | An IOS or IOS XE ACL, batch preflight, DHCP, port, service or Catalyst 9800 wireless-client read was refused, incomplete, unrecognised or timed out; a refusal with this code changed nothing. Check the device, the account and its load, then run a new preview. |
| `ios_save_diff_unreadable`, `ios_save_read_timeout` | The IOS running or startup configuration could not be read completely before the save; nothing was saved. Check the device and run a new preview. |
| `exec_banner_lost` | On classic IOS, Admin's own rollback returned the change or the enrollment self-test, but the `banner exec` that existed before is missing; Admin does not restore it, the result is `unknown`, the device is blocked and an enrollment does not succeed. Restore the banner by hand, unblock the device, then retry the operation or the enrollment. |
| `iosxe_iol_nd_clear_unsupported` | On IOS XE IOL and IOL-L2, Admin refuses a per-address IPv6 neighbor clear before sending a clear command. Use a scoped procedure appropriate to the device if a clear is needed. |
| `iosxe_iol_mac_port_clear_unsupported` | On IOS XE IOL-L2, Admin refuses a port-scoped MAC clear before sending the command. Select one MAC address instead. |
| `nxos_channel_dependency`, `nxos_vpc_dependency` | The NX-OS port-channel or vPC change depends on configuration or state that is missing, in use or incompatible (group and mode set together, an existing port-channel, members, VLAN settings, a vPC role, keepalive, topology health or peer-link prerequisites); nothing was changed. Correct the channel configuration or the vPC prerequisite that the reason names. |
| `nxos_link_feature_disabled` | `feature lacp` or `feature vpc` is disabled on the NX-OS switch; nothing was changed. Ask the switch administrator to enable that feature. |
| `nxos_service_unsupported` | The NX-OS management service has configuration outside the profile or cannot be restored in order, names a VRF or source interface that does not exist, lacks the DNS domain name for `use-vrf`, or names a syslog source interface without an IP address; nothing was changed. Correct the VRF, domain or source interface (for syslog one with an IP address), or choose a service change that preserves the restore order. |
| `nxos_acl_readback_unreadable`, `nxos_acl_read_timeout`, `nxos_service_readback_unreadable`, `nxos_service_read_timeout` | An NX-OS ACL or service read was not recognised, incomplete or timed out; a refusal with this code changed nothing. Check the switch, the account and its load, then run a new preview. |
| `nxos_l2_read_timeout` | An NX-OS port, VLAN or profile batch preflight read timed out; a refusal with this code changed nothing. Check the switch, the account and its load, then run a new preview. |
| `junos_l3_scope` | The Junos static route, IRB or VRRP change has an invalid value, address or prefix, an IRB without exactly one configured IPv4 address for VRRP, or inherited, inactive or protected configuration; nothing was changed. Correct the value or choose an object without the inherited, inactive or protected configuration named in the reason. |
| `junos_vrrp_unsupported` | Operational VRRP is unavailable on the Junos device; nothing was changed. Verify operational VRRP support on the target before retrying. |
| `junos_l3_management_path`, `junos_l3_management_unreadable` | The Junos layer 3 change can affect the management path, or the management path could not be determined; nothing was changed. Make the change by hand after checking. |
| `junos_l3_read_timeout`, `junos_l3_read_unavailable` | A Junos layer 3 operational read was incomplete, unavailable or timed out; a refusal with this code changed nothing. Check the device, the account and its load, then run a new preview. |
| `junos_link_configuration_unsupported` | The Junos LAG or RSTP configuration is inherited, inactive, protected or outside the profile, or the aggregate capacity changed or is needed elsewhere; nothing was changed. Resolve the stated dependency or choose a supported target. |
| `junos_rstp_impact_required` | A Junos bridge priority change was requested without `endpoint_impact` naming `rstp`; nothing was changed. Review its impact, set `endpoint_impact` to `rstp` and run a new preview. |
| `junos_routing_scope`, `junos_routing_dependency`, `junos_routing_management` | The Junos routing change involves inherited, inactive, protected or ambiguous configuration, depends on configuration that is missing or referenced elsewhere, or touches a protected BGP group or a management connection; nothing was changed. Correct the dependency or choose a supported object outside the management path. |
| `junos_filter_scope`, `junos_filter_dependency`, `junos_filter_management` | The Junos firewall filter is protected or has inherited, inactive or protected configuration, is referenced or bound elsewhere, its logical interface lacks the family, or it would apply to an interface or return path of the management session; nothing was changed. Correct the dependency or choose a supported object outside the management path. |
| `junos_srx_unsupported` | The device refused the `show security zones` query by which Admin recognises Junos SRX; nothing was changed. Verify that the target is Junos SRX and that it supports that query. |
| `junos_profile_scope`, `junos_non_els` | The Junos operation has an unsupported hierarchy, inheritance, dependency, port role or access style. Check the named prerequisite and run a new preview. |
| `junos_profile_readback_unreadable`, `junos_profile_read_timeout` | A scoped Junos configuration, platform or management read was incomplete or timed out. Check both accounts and the device before another preview. |
| `ssh_connection_refused` | A Junos, EOS, IOS or IOS XE SSH exec query or host-key probe detected a refused connection or a disconnect during SSH setup. Check SSH connection limits and service availability before repeating the operation. |
| `junos_reboot_scope` | The selected reboot scope is protected or the device reports a pending reboot, pending commit, or unhealthy or unsupported routing-engine scope. |
| `junos_reboot_readback_unverified` | The boot or management identity could not be verified. For an unknown outcome, inspect the device before retrying. |
| `junos_reboot_not_dispatched` | The device did not receive a reboot confirmation from Admin and both accounts saw the original boot. |
| `junos_srx_failover_scope` | The SRX failover request names an invalid or ineligible group or node, or a manual override already exists. Review the cluster roles and the proposed target before another preview. |
| `junos_srx_scope`, `junos_srx_dependency` | The zone, address book, policy or NAT change is outside the profile, or depends on objects that are missing, unsupported or in use (including a NAT rule position that can no longer be restored); nothing was changed. Resolve the dependency or narrow the request as the reason states. |
| `junos_srx_management` | The SRX change could affect the SSH management path (a self-traffic policy in a management zone, or a zone change that removes the session interface or its SSH service); nothing was changed. Choose a change that preserves the session path. |
| `junos_dhcp_scope`, `junos_dhcp_dependency` | The Junos DHCP pool, reservation, server group or relay change is outside the profile or depends on configuration that is missing or in use; nothing was changed. Narrow the request, or resolve the missing or in-use dependency before running a new preview. |
| `junos_link_read_timeout`, `junos_routing_readback_unreadable`, `junos_routing_read_timeout`, `junos_filter_readback_unreadable`, `junos_filter_read_timeout`, `junos_srx_readback_unreadable`, `junos_srx_read_timeout`, `junos_dhcp_readback_unreadable`, `junos_dhcp_read_timeout` | A Junos link, routing, firewall filter, SRX or DHCP read (or the management path) was incomplete, unrecognised or timed out; a refusal with this code changed nothing. Check the device, the account and its load, then run a new preview. |
| `backup_target_mismatch` | The Junos backup belongs to another target (host and port); nothing was restored. Use a backup of this device. |
| `backup_restore_refused` | Junos refused to load or commit the backup during a restore, or the restore could not be confirmed. `result` says what happened: `rejected` with `state` `unchanged` (or `unknown`), `reverted` (the previous configuration was loaded again), `revert-failed`, or `unknown` (a `commit confirmed` of the restore, named by `commit_label`, may still be pending). Inspect the commit history and the configuration before any further action. |
| `wlan_not_selected` | The Ruckus WLAN is not listed in the `wlans` of the device entry; nothing was changed. Add it there if Admin may change it. |
| `radio_reset_undocumented` | The Ruckus Unleashed CLI offers no reset of an individual radio. |
| `ruckus_operation_undocumented` | The Ruckus Unleashed operation has no verified syntax and readback. Make the change in the web interface. |
| `ruckus_admin_access_protected` | The request targets the built-in controller login, its authentication mode, or an account used by Admin. |
| `ruckus_user_password_reference` | The local user password vault entry could not be resolved or is outside the CLI password format. |
| `ruckus_user_password_readback_mismatch` | A separate SSH/CLI login did not verify the new user's password. |
| `ruckus_trap_scope_unreadable` | The listing does not prove a supported SNMPv2 receiver state with empty, disabled SNMPv3 traps. |
| `ruckus_trap_readback_mismatch` | The receiver address or community differs from the approved value. |
| `ruckus_smart_roam_unbound` | The stored plan does not bind the SmartRoam factor transition. Inspect the WLAN and prepare a new change to restore it. |
| `eos_identity_scope` | The EOS identity is protected, ambiguous or outside the supported account, role or login forms. |
| `eos_identity_login_unverified` | Fresh SSH access or the stored key for the changed account could not be verified. |
| `eos_snmp_user_unsupported` | The target user, group, dependency or operation is outside the EOS SNMPv3 profile. |
| `eos_snmp_user_unverified` | The configured and operational user state or the localized keys could not be verified. |
| `eos_maintenance_image_invalid` | Select a valid flash image and provide its lowercase published SHA-512. |
| `eos_maintenance_image_missing` | The requested image is absent from flash. |
| `eos_maintenance_no_return_image` | The running image on flash could not be established as the boot return. |
| `eos_maintenance_no_change` | The requested image is already selected. |
| `eos_maintenance_image_checksum` | EOS did not report the expected image checksum. |
| `eos_maintenance_flash_unreadable` | The flash listing or boot selection could not be read. |
| `eos_maintenance_readback_unverified` | The maintenance state or either SSH login could not be verified. For a reload with an unknown outcome, check the device from the console. |
| `eos_maintenance_read_timeout` | An EOS maintenance read timed out. |
| `eos_restore_input_invalid` | Select a private, valid EOS backup path and a configuration that the terminal transfer can carry. |
| `eos_restore_identity_mismatch` | The backup target, EOS model or release differs from the enrolled switch. |
| `eos_restore_accounts_differ` | The configuration and the backup must preserve the enrolled account inventory. |
| `eos_restore_management_path` | The backup must preserve access policy and every enrolled management path. |
| `eos_restore_readback_unverified` | The session, restored configuration or access could not be verified. Inspect the console if return is still pending. |
| `eos_restore_unsaved` | Save or discard the pending EOS configuration changes before proceeding. |
| `snmp_community_reference` | The SNMP community reference does not resolve in the vault to a usable community; nothing was changed. Check the vault entry. |
| `ruckus_maintenance_opt_in_required` | A Ruckus restore runs only with `--execute` and the `plan_sha256` of the preview; nothing was changed. |
| `ruckus_maintenance_plan_changed` | The Ruckus controller, its APs or the backup files changed since the preview, or the maintenance plan was edited; nothing was changed. Preview again. |
| `ruckus_maintenance_precheck` | A precondition of the Ruckus restore or upgrade failed (backups, AP inventory, scope, server, file or image); nothing was changed. |
| `ruckus_upgrade_image_unbound` | The Ruckus CLI upgrade uses TFTP. Use Local Upgrade in the web interface, then run `verify` with the approved plan. |
| `wlan_passphrase_reference` | The WLAN passphrase reference does not resolve in the vault to a valid passphrase; nothing was changed. Check the vault entry. |
| `wlan_delete_not_restorable` | Admin refused the deletion before changing the WLAN because it could not verify that the Ruckus WLAN can be recreated (disabled service, supported personal security, restorable settings, membership only in System Default without a group VLAN override). Adjust the WLAN or delete it by hand; after an undo of a deletion, set the intended passphrase before enabling the restored WLAN. |
| `fortios_local_in_unsupported` | An IPv6 `firewall local-in-policy6` rule that uses the IPv6 address or address group (directly or through a nested group) holds an attribute Admin does not model, or the rule cannot be read; nothing was changed. Change the rule by hand, or remove its use of the object first. |
| `fortios_local_in_protected` | An IPv6 local-in rule that uses the address or group applies to an interface, zone or SD-WAN member of the management path, or to `any`, also when the rule is disabled; nothing was changed. Change that rule by hand after checking. |
| `snapshot_secret_unredacted` | A FortiOS configuration read held a secret that Admin could not redact safely (an unterminated quote, a continuation line, or a secret attribute in a form Admin cannot read); the operation was refused and the read is never shown. Check the configuration of the device for that form. |
| `fortios_unknown_table` | Admin refused a FortiOS configuration read containing a table it does not recognize. The local debug log can show a short, unquoted table name that passed the sensitivity checks. CLI and MCP responses omit the table name and configuration. |
| `fortios_redacted_in_plan` | The target or the requested `changes` name an attribute or value that Admin treats as a secret; nothing was changed. A secret is written only through a vault reference (`*-ref`) where a profile offers one. |
| `fortios_legacy_plan_offline` | `verify --snapshot` received a FortiOS plan written before 1.0.14, which cannot be checked against a redacted snapshot; nothing was compared. Run a new preview; an operation recorded earlier is checked on the device by `admin recover` or the undo preview. |
| `secret_ref_unusable` | The vault reference of a secret attribute, including a Junos AAA target, names no usable item (missing, of another kind or unreadable). Store the secret in the vault and name that item. |
| `secret_value_unsupported` | The secret in the vault does not have the length or characters the profile allows (printable ASCII without `"`, `\` and `?`; a WPA2 passphrase has 8–63 such characters or 64 hexadecimal digits); nothing was changed and the value is never shown. Store another secret. |
| `secret_change_unsupported` | A secret is written only when its object is created; a change of the secret of an existing object is refused. Create a new object, or change the secret by hand. |
| `secret_object_delete_refused` | A delete request is refused for an object with a secret. To remove an object from a confirmed creation, use `admin_undo_preview` to check its identity and prepare the undo. The undo of an ExtremeXOS SNMPv3 user create is also refused while a group or target-params names the user; undo those first. |
| `snmp_vacm_preview_required` | Apply an IOS XE view or group operation with the hash from its approved preview. |
| `snmp_vacm_scope_unsupported` | The IOS XE view or group contains ambiguous or unsupported configuration, or the requested subtrees or bindings cannot be managed. |
| `snmp_vacm_readback_unverified` | The IOS XE SNMP reads were refused, incomplete, or disagreed with the scoped configuration or the other account. |
| `snmp_vacm_read_timeout` | An IOS XE SNMP read timed out. |
| `snmp_user_keys_unverifiable` | IOS XE key changes require separately approved delete and create operations. Operational readback omits the keys. |
| `snmp_user_group_move_unsupported` | IOS XE replaces the authentication and privacy settings on a direct group move. Use separately approved delete and create operations. |
| `snmp_group_in_use` | An SNMP user blocks removal of its group or an IOS XE security level change. Admin or protected users also block IOS XE group binding updates. |
| `snmp_group_notify_generated` | IOS XE owns the group's generated notification binding. Omit `notify-view` to preserve it during group updates. |
| `snmp_agent_disabled` | The IOS or IOS XE SNMP agent reports that it is disabled. Verify the agent before requesting an SNMP change. |
| `secret_readback_unverified` | After the creation of an object with a secret, the check account did not see the secret stored encrypted; the creation is not confirmed (`unknown`). Check the operation with `admin_status` and inspect the object and its dependencies on the device. Resolve any remaining object with the operator after verifying its state. Undo requires a confirmed creation and a verified object identity. For Junos AAA, the confirmed-commit return protects a failed target readback or a restore that differs from the original encrypted setting. |
| `fortios_derived_object_conflict` | An object with the name of the new object, or of the interface the device derives from it, already exists (also one that appeared after the preview); nothing was changed. Choose another name. |
| `fortios_derived_object_in_use` | The object or the interface derived from it is used by another object (a Phase 2, an IPsec tunnel, a route or a firewall policy; for a wireless VAP a WTP profile or a WTP override); nothing was changed. Remove that use first. |
| `secret_object_changed` | The object created with a secret no longer has the identity recorded at its creation (its encrypted secret or another attribute differs, or it was replaced); the undo was refused before any write. Inspect the object and remove it by hand if it is no longer the one Admin created. |
| `secret_object_active` | The object with a secret is enabled or used (a group member, an administrator, a firewall policy), also when that use appeared after the preview; nothing was removed. Take it out of use, then run a new undo preview. |
| `secret_undo_hash_required` | The undo of a creation with a secret needs the `plan_sha256` of its undo preview also on the operator command line (`admin undo --expect-plan-sha256`); nothing was removed. |
| `fortios_ntp_clock_skew` | The FortiGate clock differs from the clock of the Admin host by more than 10 seconds (both in UTC); nothing was changed. Correct the time first. When `admin recover` finds a clock step after the write of an NTP change, the operation stays `unknown` and `reason_details` names `safeguard_late_clock_step`; inspect the device and, when it is in order, run the operator command `admin unblock`; `admin_unblock_preview` refuses while safeguard objects remain on the device. |
| `fortios_ntp_clock_unreadable` | Admin could not verify the FortiGate clock from `get system status` and the time zone from `show full-configuration system global`. Check the device and the account. If the check fails after the safeguard is installed and before the write, Admin removes the safeguard and verifies the original state. An unverified removal or original state blocks the device. |
| `fortios_ntp_last_server` | The request deletes the last NTP server while the FortiGate uses `type custom`; nothing was changed. Switch to `type fortiguard` first, then delete the servers. |
| `fortios_admin_scope` | The administrator account is not one of the accounts of the device entry, the rescue administrator did not use a distinct management path, or the user group is used by an administrator or a protected firewall policy. In each case, nothing was changed. |
| `fortios_vdom_scope` | Admin could not verify the configured multi-VDOM scope, the write account cannot install the global safeguard, or the requested table or stored plan is outside the configured VDOM. |
| `fortios_api_safeguard_expiry_unverified` | Admin removed the API account safeguard but could not verify removal before the scheduled inverse. Inspect the target API account and configuration events before unblocking the device. |
| `fortios_session_source_unknown` | Admin could not verify the SSH source. For session-proof refusals with per-account evidence in `reason_details`, see [FortiOS administrator trusted hosts](#fortios-administrator-trusted-hosts). |
| `fortios_timezone_unknown` | Admin could not resolve the FortiGate time zone needed to verify the expiry of a new finite ban. The ban was not created. |
| `fortios_trusthost_cuts_management` | The trusted hosts after the change would not admit the sources of the Admin sessions or the `management_sources` of the device entry; nothing was changed. |
| `fortios_trusthost_unrestricted` | The request resets a restricted address family to its unrestricted defaults. Use the exact undo of the earlier update to restore those defaults. |
| `action_up_failed` | For an off/on action, the restoration command was not acknowledged or Admin could not verify port or power restoration. The result is `unknown`. Admin blocks further changes to the device and reports the port readback. Follow [one-shot port action recovery](#one-shot-port-action-recovery). |
| `action_effect_unverified` | Admin could not prove the action's full effect or verify the configuration, check account, administrator accounts or audit afterwards. For a FortiOS PoE reset, this also covers missing acknowledgement or unverified power restoration. The result is `unknown`. Admin blocks further changes to the device and reports the port readback. Follow [one-shot port action recovery](#one-shot-port-action-recovery). |
| `action_interrupted` | On recovery, the off or reset command may have reached the device and Admin could not confirm the action from the journal and fresh readback. The result is `unknown`. Admin blocks further changes to the device and reports the port readback. Follow [one-shot port action recovery](#one-shot-port-action-recovery). |
| `changeset_input_invalid` | The changeset is malformed (its ID, fields, number of steps, a step with its own `reason`, `user_request` or `request_id`, or two steps on one device); nothing was changed. Correct the changeset file or arguments. |
| `changeset_step_unsupported` | Saves, operational clears and executes, failovers, Junos reboots, Cisco checkpoints and upgrades, port bounces, PoE cycles, secret creates and removals, schema transactions and certificate imports require separate requests. |
| `changeset_step_not_returnable` | A step changes a table whose return is not an ordinary undo, or no opposite plan can be built for it; nothing was changed. Run that change on its own. |
| `changeset_step_foreign` | The operation found for a step was not started by this changeset run (another request under its `request_id`, another device, request or plan); the changeset stopped. Inspect that operation with `admin_status`; it is listed but never treated as a step. |
| `changeset_id_reused` | The changeset ID was already used with another input; nothing was changed. Use a new changeset ID. |
| `changeset_plan_changed` | The approved `changeset_sha256` or `changeset_undo_sha256` was missing, or the current changeset differs from the approved preview (`reason_details` names the first different step, `order`, `reason`, `selection` or `undetermined`); nothing was changed. Run and approve a new preview. |
| `changeset_preview_required` | No preview exists for this changeset ID; nothing was changed. Run the changeset preview first. |
| `changeset_preview_not_issued` | The MCP apply or undo found no valid approval of this server for the hash (the preview is older than 600 s, was used or replaced, the server restarted, or an operation of a device changed); nothing was changed. Run a new preview. |
| `changeset_running` | Another process is applying or returning this changeset now; nothing was changed. Wait for it and check `changeset status`; after that process ended without finishing, run `changeset undo --preview --interrupted`. |
| `changeset_not_found` | No changeset has this ID. |
| `changeset_target_changed` | The device of a step is no longer in the configuration or its pinned host key differs from the preview; the changeset stopped before that step. Check the device entry and run a new preview. |
| `undo_capacity_low` | The budgets or the journal leave no room to return the changeset once applied (twice its weight); the preview reports it. Raise the budget or settle the journal before applying. |
| `backup_identity_unavailable` | The Fabric Engine backup could not establish the device identity. Verify the pinned session and device identity before retrying. |
| `backup_privilege_unverified` | The Fabric Engine backup could not establish Privileged EXEC. Verify the backup account and its role. |
| `backup_startup_transfer_failed` | Pinned SFTP could not read the selected startup configuration file. Verify the SSH pin, startup file and read access. |
| `fabric_engine_audit_findings` | The Fabric Engine Auditor policy found a new blocking condition in the predicted or independently read configuration. Review the finding and check the operation status before requesting another preview. |
| `fabric_engine_audit_incomplete`, `fabric_engine_audit_unreadable` | Admin could not complete the Fabric Engine policy evaluation or read the required configuration. Check the policy and independent read access. If the operation is pending, inspect its journal and use `admin recover` before retrying. |
| `fabric_engine_check_unverified` | The independent Fabric Engine check could not verify the enrolled device identity, account roles or change readback. Verify the pinned check account and inspect the journal phase before taking further action. |
| `fabric_engine_console_unverified` | The approved Fabric Engine restore lacks recent proof of independent console access. Verify the console and use a current UTC timestamp for `--console-verified-at`. |
| `fabric_engine_foreign_timer` | A Fabric Engine reset timer is active outside the current operation. Resolve it with its owner before requesting another change or recovery. |
| `fabric_engine_interrupted_before_write` | Recovery verified that the interrupted Fabric Engine operation ended before writing configuration. Review the record and obtain a fresh preview before retrying. |
| `fabric_engine_recovery_required`, `fabric_engine_session_lost` | An unresolved Fabric Engine change or save remains, or the writer session was lost. Keep the device reserved and use `admin recover` to verify its state before another write. |
| `fabric_engine_vlan_members_unverified` | The Fabric Engine restore cannot establish that the VLAN has no members. Verify the membership with the check account before requesting the restore again. |
| `zoneflex_change_forbidden` | The ZoneFlex request names a setting Admin never writes on ZoneFlex: the management IP address or VLAN, SSH, remote management, the administrator account (`set login`), the country code, a factory reset, firmware or a reboot. Preview refuses it before contacting the AP. |
| `zoneflex_family_unsupported` | The ZoneFlex request names the generic interface family. Use the client WLAN access VLAN table for supported interface updates. Preview refuses it before contacting the AP. |
| `zoneflex_table_unsupported` | The request names no ZoneFlex family or operation that Admin supports. See the ZoneFlex standalone table for supported updates. |
| `zoneflex_value_invalid` | The ZoneFlex value is outside the accepted form, for example a device name with a space, quote or more than 32 characters. |
| `zoneflex_inverse_unrenderable` | The current ZoneFlex value cannot be written back exactly, so the change would have no exact inverse. Admin does not change it. |
| `zoneflex_no_change` | The ZoneFlex setting already has the requested value. |
| `zoneflex_command_too_long` | A ZoneFlex write or its inverse would be longer than the 1024 characters that the ZoneFlex session sends. Preview refuses it, so a return never needs a command the session cannot send. |
| `zoneflex_wlan_not_client` | The AP does not list the target as a client WLAN. |
| `zoneflex_channel_unavailable` | The AP does not list the requested or original manual channel as available. |
| `zoneflex_identity_unverified`, `zoneflex_write_account` | Admin could not read the AP model, version and serial number, or the session did not use the built-in `super` account required for ZoneFlex writes. |
| `zoneflex_identity_mismatch` | A ZoneFlex write or check session did not reach the AP of the plan: the inventory pin differs from the pin of the plan, or the AP announced another model or serial number. Admin wrote nothing on that AP. Before the first write the change is refused; after a write the change is returned through the AP of the plan, or, when the return or recover meets another AP, the device is blocked. Check the inventory entry and the AP, return the change by hand if needed and unblock the device. |
| `zoneflex_journal_mismatch` | `admin recover` found a ZoneFlex journal whose steps, values, identity or plan hash differ from the stored approved plan. Admin wrote nothing and blocks the device. Read the AP, restore the intended value manually and unblock it. |
| `zoneflex_read_unavailable` | Admin could not open the pinned ZoneFlex session or read a complete value before the write. Nothing was written. |
| `zoneflex_foreign_change` | The ZoneFlex value differs from the approved value before the write, or before an undo. Admin wrote nothing. Run a new preview. |
| `zoneflex_write_refused`, `zoneflex_write_unconfirmed`, `zoneflex_write_unanswered` | The AP refused the write, answered it without the expected confirmation, or the answer was lost. Admin read the actual value and returned the change. |
| `zoneflex_verify_failed`, `zoneflex_verify_unavailable` | The readback in the same session or in a new session did not show the new value, or could not be completed. Admin returned the change. |
| `zoneflex_confirmation_timeout` | Admin did not verify the change in a new session within `safeguard_seconds` from the first write. Admin returned the change. |
| `zoneflex_interrupted`, `zoneflex_interrupted_before_write` | The Admin process stopped during a ZoneFlex change. `admin recover` read the journal and the actual value and either returned the change or confirmed that nothing was written. |
| `zoneflex_foreign_state`, `zoneflex_inverse_refused`, `zoneflex_return_unverified` | During a return Admin found a value it did not write, the AP refused the inverse, or the return could not be verified. Admin writes nothing more and blocks the device. Read the AP, restore the intended value manually and unblock it. |
| `zoneflex_recovery_required` | The ZoneFlex return did not finish because the session was lost or the AP answered the inverse without a confirmation in two sessions. The operation stays running. Run `admin recover` when the AP is reachable again. When `admin recover` finds the stored plan itself unusable (its hash, AP identity or commands do not check), it writes nothing and blocks the device with this code; read the AP, restore the intended value manually and unblock it. |
| `plan_commands` | The plan exceeds the configured command limit. Reduce the scope of the request and preview it again. |
| `protected_device`, `protected_object` | The request targets a protected device or resource, or Admin cannot establish a full restore's impact on protected objects. Review the protection and choose an eligible operation. |
| `fortiadc_audit_unreadable` | The FortiADC configuration export for the auditor rules could not be read completely (an error answer, a cut-off or malformed export, a limit, or a lost session of the write account); preview, apply and doctor refuse with it before any write. After a write Admin returns the change through its compensation, or, when the session of the write account is lost, leaves it to `admin recover`. Check the device, the write account and its load. |
| `fortiadc_snmp_agent_unavailable` | The FortiADC SNMP agent is disabled, its status could not be read or its SNMPv3 discovery report did not arrive on UDP/161. |
| `fortiadc_snmp_interface_access` | A single enrolled IPv4 interface with explicit `allowaccess snmp` could not be identified. |
| `fortiadc_snmp_manager_source` | The visible SSH sources for the FortiADC write login could not be verified as the single requested manager. |
| `fortiadc_snmp_probe_failed` | The FortiADC SNMPv3 probe failed internally. The diagnostic includes only the exception type. |
| `unsaved_configuration` | Doctor found differences between the running and saved configurations during device prechecks. Review the differences with the operator who made them, then run doctor again after they are resolved. |
| `unspecified_refusal` | Read the existing reason and investigate. |
| `platform_unsupported` | The EOS platform reports that storm control is unavailable. Admin refuses the change before any write. IOS XE packet capture also uses this code when the scoped query is rejected as an invalid autocommand. |
| `eos_config_session_pending` | A configuration session named with the Admin prefix `netops-` is still listed in `show configuration sessions detail`, or its commit timer remains active. Check the owning operation and resolve the session before retrying. |
| `iosxe_iol_l2_mtu_unsupported` | Cisco IOL-L2 IOS XE 17.18.2 refuses a user-settable Ethernet switchport MTU. The measured switchport reported 1500 bytes. Admin refuses the per-port MTU change during preview. |
| `iosxe_iol_l2_storm_unsupported` | The Cisco IOL-L2 IOS XE 17.18.2 image rejects interface storm-control configuration. Admin refuses storm-control changes during preview. |
| `iosxe_iol_l2_auth_sessions_unsupported` | The Cisco IOL-L2 IOS XE 17.18.2 image does not provide operational 802.1X or MAB session reads. Admin refuses a session reset during preview. |
| `nxos_feature_disabled` | The NX-OS routing profile needs the feature named in the refusal. Enable the feature through the normal device administration procedure before requesting the change. |
| `mtu_value_unsupported` | The requested Layer 2 interface MTU differs from both 1500 and the configured NX-OS system jumbo MTU. Preview refuses the value before applying it. |
| `revert_timer_forced` | An IOS enrollment timer remained active past its deadline. Admin verified that it owned the timer, returned the probe and verified the starting configuration. Enrollment remains blocked pending operator review. |
| `enrollment_stale_own_timer` | A verified timer from a previous IOS enrollment is still active. Resolve the earlier operation before attempting enrollment. |


`admin doctor --device firewall-a --local` (or `admin_doctor` with `local: true`) performs only local checks, without contacting or changing the device. It may write locally for writability probes, audit or initialization. The response has `scope: local`, `local_ready`, `remote_readiness: unverified`, `ready: false`, `firmware: null` and empty `operations`. CLI exit 0 means local checks passed, not that remote readiness was verified. Run full doctor before relying on device readiness.

### FortiOS runtime actions

Use `admin_preview` and pass its approved `plan_sha256` as `expected_plan_sha256` to `admin_apply`. Runtime actions use a single-VDOM root session and verify the configuration checksum. They do not install a configuration safeguard.

| Table | `op` | `key` | `changes` |
| --- | --- | --- | --- |
| `banned-ip` | `create` | One source IPv4 or IPv6 address | `{"expiry-seconds": 600}` |
| `banned-ip` | `delete` | One banned IP address | `{}` |
| `arp` | `clear` | `interface@IPv4` or the interface name for an interface-wide flush | `{}` |
| `bgp-soft-reset` | `clear` | One Established IPv4 peer | `{"direction": "in"}` or `{"direction": "out"}` |
| `fortiguard-update` | `clear` | `fortiguard` | `{}` |

Read banned IPs with Helper's `banned_ip_list` query. On FortiOS 7.6.8 build3744, a write profile with `cli-diagnose enable` and `authgrp read-write` can add and delete bans when it also has the required scope and configuration read access. Set `expiry-seconds` to zero for an indefinite ban. Creating or restoring a ban checks the write session endpoints, administrator trusthosts and configured management sources. Deleting a ban can unblock a protected address. An undo that would restore a ban on a protected management address is refused with `clear_protected_target`. The delete preview explains this condition in `rollback_evidence`.

Use `admin_undo_preview` and `admin_undo` to remove the exact entry created by Admin or to restore a removed ban with its original cause and expiry. Finite expiry is restored to within the measured device time between reading its clock and acknowledging the command. The undo readback includes `expiry_drift_seconds`. Admin refuses a delete when the original cause or expiry cannot be restored.

Set `endpoint_impact` to the exact `key` for each `clear`. ARP protects dedicated management interfaces, active administrator session paths and endpoints, route gateways and configured protected interfaces. Individual ARP deletions also protect administrator trusthosts and configured management sources. Admin confirms removal when each original mapping is absent or replaced by a different MAC. A row relearned with the same MAC yields `unknown` when the original mapping cannot be distinguished from the new one.

A BGP soft reset requires a CLI acknowledgement and verifies that the same peer is Established afterward. That readback verifies peer continuity. FortiGuard requires at least one fresh successful attempt on a package with a valid contract and rejects confirmation when a fresh attempt fails on another package with a valid contract. The readback includes expired and unlicensed packages alongside the database versions, results and service availability. An unverified effect returns `unknown`. A `clear` has no Admin undo.

## Fabric Engine

Use `platform: "fabric_engine"`, the writer's exact firmware or build string,
the pinned SSH key and separate writer and checker credentials. The measured
virtual 9.3.1.0 image (5520-24T, build `FEGNS3.9.3.1.0.GA`) uses classic
security with an `rwa` writer and a separate read account. Physical 9.3.3.0
and SMLT client forwarding and failover with member ports remain unverified. Set `safeguard_seconds` to a whole number of minutes. The
`confirm_margin_seconds` reserve must cover the independent readback and timer
cancellation. `admin enroll --config FILE --device NAME --fabric-engine`
verifies identities and roles without changing device configuration.
`admin doctor` verifies enrollment, configuration reads and reset status.
An optional `audit_policy` file uses the Auditor platform key
`"fabric-engine"`. Admin checks the full predicted configuration before writes
and checks the independently read running configuration before canceling a
guarded reset. Unproven policy evidence blocks confirmation.

Use `admin backup-fabric-engine --config FILE --device NAME --directory DIR`
to seal running and startup under `NETOPS_BACKUP_KEY`. Add `--preview` for
read-only metadata. `admin backup-fabric-engine-inspect --input ARCHIVE`
shows a redacted projection. `admin backup-fabric-engine-unseal --input ARCHIVE
--output STAGING/CANDIDATE.cfg` writes a plaintext file in a separate private
directory. Stage the file under an unused `/intflash/` name over pinned SFTP.
Remove the local plaintext file after staging. The backup covers the two
configuration views. Device auxiliary files have separate recovery procedures.

Use `admin fabric-engine-restore --config FILE --device NAME --input ARCHIVE
--candidate /intflash/CANDIDATE.cfg` to compare the authenticated file with the
current running configuration. A `guarded-running` preview can return a single
standalone VLAN creation by deleting the empty VLAN. Before confirming, verify
the independent console and exclude other writers. Pass the approved hash as
`--confirm`, the UTC proof as `--console-verified-at`, and the operation
identity as `--request-id`, `--reason` and `--user-request`. Admin requires a
clean startup baseline and absent reset timer. It schedules a reset, applies
the inverse, compares the full running state with the sealed startup, checks
from the independent account and cancels its own timer.

For a complete startup file restore, add `--restart` to both the preview and
the confirmed request. **This restarts the switch and interrupts service and
management access.** Keep a recent independent console available throughout
the maintenance window. Admin selects the staged file as the primary boot
configuration, verifies that the original file remains the fallback, and
restarts the switch. The request remains pending until `admin recover` verifies
a new boot, the enrolled identity and accounts, both boot choices, the exact
startup file and the independently read running state. If the restart does
not return, use the console to select the original primary startup file and
restart from it. Run `admin recover` to verify the original state. A subsequent
guarded change requires the primary and fallback choices to point to the same
startup file. On virtual 9.3.1.0 the restart steps ran live: the in-guest
restart into the staged file did not return over SSH, and a hypervisor cold
start loaded the staged file before the restored state was verified. Hash
approval and journal transitions of restart restore are covered by automated
tests.

The `source` command merges commands into the running configuration. After an
operator-managed activation, `--verify` compares the active startup file and
running state while no timer is pending. [Vendor restart procedure](https://documentation.extremenetworks.com/Fabric%20Engine%20v9.3%20User%20Guide/content/documents/Switch_Operating_Systems/VOSS_and_Fabric_Engine/fabric_engine_user_guide/restarting_the_platform.shtml) [Vendor source procedure](https://documentation.extremenetworks.com/Fabric%20Engine%20v9.3%20User%20Guide/content/documents/Switch_Operating_Systems/VOSS_and_Fabric_Engine/fabric_engine_user_guide/sourcing_a_configuration.shtml)

To persist a confirmed running configuration, preview and approve a separate
`op: "save"` request with table and key `startup-config` and empty changes.
The Admin CLI and `admin_preview` / `admin_apply` expose this operation.
`admin_status` shows transaction phase. When a result is ambiguous, keep the
device reserved. On a fresh pinned session verify identity, timer, uptime, boot
choices and running and startup hashes. Let any active timer reach its approved
deadline and use `admin recover` to recheck. In one measured timer expiry on
virtual 9.3.1.0 the switch stayed unreachable over SSH until a separate cold
start. Before letting a timer expire, make sure an independent console and
power control are available. If restart or save cannot be
verified, reconcile the device through the separate console and record the
operator decision before releasing the journal block.

Live profile operations cover isolated VLAN creation and removal, system name,
SPBM LSDB traps and global IS-IS. Admin also supports paired vIST and SMLT
operations and scoped creation and undo of a local read-only account or SHA/AES
SNMPv3 user. `admin doctor` lists the available operations. See the
[Fabric Engine qualification](verified-support.md#fabric-engine) for the
evidence and firmware limits.

For a profile change, identify the isolated resources in the Fabric Engine
device's `fabric_engine_isolated` map. For example, an isolated VLAN needs its
ID under `vlan` and `vlan ID` under `interface`. Admin also checks configured
protections, relevant configuration, and the profile's operational readback.
Use `endpoint_impact` with the affected key when the profile requires impact
approval. For undo this is required for `isis`, `spbm`, `bgp-neighbor`,
`ospf-interface`, `ip-interface`, `static-route`, `snmp-host`, `ntp-server`,
`syslog-host` and the exact object key of each vIST or SMLT pair. Preview and
approve the plan hash before applying. Preview the inverse using
`admin_undo_preview` or `admin undo --preview` and approve its own hash.
With MCP undo disabled (the default), repeat the CLI undo with the same
`--change-id`, `--reason` and any required `--endpoint-impact`, replacing
`--preview` with `--expect-plan-sha256 "$UNDO_SHA256"`. A reverted or rejected attempt requires a fresh inverse preview
and approval before retrying. A guarded inverse needs a clean startup baseline. When the original
change alters running configuration, approve a separate save before undo and
another save if the restored configuration is to persist.

Before a change or undo disables IS-IS, Admin checks that `address` and the
effective `check_address` are IPv4 addresses within the enabled OOB
management subnet. An in-band IPv4 subnet covering either endpoint causes a
refusal. When enabling IS-IS with a fabric binding for the management VLAN,
Admin applies the same OOB address checks. The binding is allowed only when its
operational management interface is an unrouted Layer 2 interface without a
management I-SID. Other VLAN bindings are evaluated by their own profile
dependencies.

An explicit existing `system-name` must be representable by the inverse.
Admin accepts names of 1–20 characters that begin with an ASCII letter and
then contain letters, digits, underscores or hyphens. An explicit existing
name outside that format causes a refusal. A factory default can be restored
with the documented default command. The new name changes the ACLI prompt.

Local read-only accounts and SNMPv3 users use separate device state outside
the running and startup hashes. Both unsaved entries remained listed after
timer expiry and reboot on virtual 9.3.1.0. Admin uses an explicit inverse for
these workflows. Create accepts `role: "ro"` in classic security mode or
`security-level: "authPriv"` for SHA/AES USM. Designate an isolated name for
each profile. A previously existing entry causes a refusal, and a confirmed
create has a separately approved undo.

The account workflow uses process-wide credential inputs
`NETOPS_FABRIC_ENGINE_ACCOUNT_PASSWORD`,
`NETOPS_FABRIC_ENGINE_SNMP_AUTH_PASSWORD` and
`NETOPS_FABRIC_ENGINE_SNMP_PRIV_PASSWORD`. Those values last for the lifetime
of the Admin process. Use a short-lived process with fresh values for each
authorized request. Admin delivers the values through the hidden ACLI prompts
and excludes them from plans and the journal.

If login, readback or audit fails, or the write session is lost, Admin reconnects
to the enrolled target and removes the scoped entry using `no username` or
`no snmp-server user`. The writer reads the classic username table and a separate
SSH connection verifies the new read-only login or an explicit authentication
refusal after removal when the original password is available. If the
password is unavailable, the journal records that the SSH probe was skipped
and uses the targeted username table to verify absence. For SNMPv3, the
independent ACLI account verifies the USM table. Compensation can delete a
target matching the approved state even if other rows changed. Admin
checks the other rows after deletion. If their fingerprint differs and the
target's absence and configuration baseline are verified, Admin reports
`confirmed` for an explicit undo or `reverted` when compensating a failed
create. Both results include a warning and `fabric_engine_account_usm_changed`.
If the journal remains pending, `admin recover`
rechecks the same enrolled device and skips deletion when the target is
already absent.

| Fabric Engine reason code | Meaning |
|---|---|
| `fabric_engine_account_login_unverified` | SSH did not verify refusal of the supplied local account credential after removal. |
| `fabric_engine_account_recovery_unverified` | Account compensation could not be verified and remains pending. |
| `fabric_engine_account_still_present` | The targeted account or principal is still present after the inverse. |
| `fabric_engine_account_usm_changed` | The target principal is absent and other USM rows differ from the approved fingerprint. |
| `fabric_engine_management_unverified` | Admin could not verify the management interface readback or prove that both SSH endpoints are on OOB. |
| `fabric_engine_system_id_unverified` | The local IS-IS system ID could not be established from configuration or operational readback. |
| `fabric_engine_pair_failed` | An unexpected pair failure left the operation pending for recovery. |
| `fabric_engine_timer_unreadable` | The state of the reset countdown could not be established. |

SPBM changes temporarily disable IS-IS. Admin attempts to re-enable IS-IS
when the profile finishes, including after a command refusal. It retries
adjacency readback for up to 40 seconds while the reset timer has enough time remaining.
A failed re-enable leaves the transaction in recovery and triggers the
configured notification.

## Ruckus ZoneFlex standalone

Use `platform: "ruckus_zoneflex"` for a ZoneFlex AP with standalone (Solo) firmware, the pinned SSH host key
(`host_key_fingerprint` and `host_key`) and a vault password credential of the built-in `super` account. The AP has
one CLI account, so `check_credential` may name the write credential; the check reads use a new, independent
session. With the instance stopped, run
`docker compose run --rm netops admin enroll --device zoneflex-ap --zoneflex` with the enrolled device alias.
For direct engine invocation, use `python3 -m netops_admin enroll --config FILE --device NAME --zoneflex`.
Enrollment reads the AP identity (model, version, serial number) and records the `super` account as evidence.
An AP whose login banner names no serial number is refused (`zoneflex_identity_unverified`). Enrollment writes
nothing on the AP and reads no account list. `admin doctor` checks the
identity, the account, an independent check session and the enrollment.

Use `op: "update"` with one of these tables.

| Table | Key | Attributes |
| --- | --- | --- |
| `device-name` | `device-name` | `device-name` takes 1 to 32 ASCII letters, digits, dots, underscores or hyphens and starts with a letter or digit. |
| `wlan` | Client WLAN `wlan0`–`wlan15` listed by the AP | `ssid` takes 1 to 32 ASCII letters, digits, dots, underscores or hyphens. `state` takes `up` or `down`. |
| `wlan-vlan` | Client WLAN `wlan0`–`wlan15` listed by the AP | `vlan` takes 1–4094. The AP must report the WLAN as WAN access with one untagged VLAN. |
| `radio` | `wifi0` or `wifi1` | `channel` takes `auto` or a channel the AP reports as available. `txpower` takes `max`, `half`, `quarter`, `eighth`, `min` or a dB offset from 0 to −24. |
| `syslog` | `syslog` | `ip` takes an IPv4 address. Use `0.0.0.0` to clear the destination; the AP then shows `<not specified>`, which the preview predicts. `port` takes 1–65535. |
| `snmp` | `snmp` | `contact` and `location` take a single word of up to 255 ASCII letters, digits or `._:/@+-`. Admin reads only these fields from the response. |

Admin requires `endpoint_impact` matching the key for an active client WLAN, a radio change or clearing the
syslog destination. This also applies when previewing and applying undo. Radio verification polls while the AP
changes channels or power. When a radio write was not confirmed and the radio still shows the value before after
the polling, Admin writes the inverse anyway and verifies it, so a late transition of the radio cannot remain behind
a reported return. Undo restores the previous configured mode, including `auto` or `max`. A value that
cannot be written back exactly is refused before a write.

Admin reads the syslog destination `<not specified>` and a literal `0.0.0.0` as two different values. Both are
written back with `set syslog ip 0.0.0.0`. A return to `<not specified>` is verified only when the AP shows
`<not specified>`, and a return to a literal `0.0.0.0` only when it shows `0.0.0.0`; otherwise the return is not verified
(`zoneflex_return_unverified`). A request for `0.0.0.0` on an AP that shows either form is `zoneflex_no_change`.

Admin excludes recovery and service WLANs and refuses management IP and VLAN, SSH, remote management, administrator
account, country code, factory reset, firmware and reboot changes. Re-enroll the AP after its ZoneFlex profile files change.

The preview shows the AP identity (model, version, serial number) and the pinned `host_key_fingerprint`, the target
objects, the values before and after, the exact commands and their inverses. Its `plan_sha256` approves all of them,
and apply requires it. The AP quotes the device name, and Admin takes the quoted text exactly. An unquoted name
with whitespace at its start or end, a CR, a tab or a second line is ambiguous: the answer does not show whether the
whitespace belongs to the value, so Admin refuses the preview or the write with `zoneflex_read_unavailable` instead
of planning a return to another value. A value of another family is taken without trimming it; a value outside the
form of its attribute (for example with whitespace) is refused with `zoneflex_inverse_unrenderable`. Apply holds the journal lock of the device
and the host-key lock of the AP. Before the first write it stores the values before and the journal of the steps. It
then reads the value again and writes each step alone; a family with two changed attributes (for example `ssid`
and `state`, `channel` and `txpower`, `ip` and `port`, `contact` and `location`) has two steps. Every write and check session (apply, undo and recover)
first proves that it reached the AP of the plan: the session uses the pinned host key of the plan, and the model and
serial number that the AP announces at login equal those of the plan. Another AP gets no read and no write
(`zoneflex_identity_mismatch`). Admin reads each step back in the same session and finally in a new session. A
further step is written only while the window `safeguard_seconds` from the first write is open; otherwise the steps
already written are returned (`zoneflex_confirmation_timeout`). The change is confirmed only when the new-session
readback succeeds within that window. A refused, unanswered or unconfirmed write, a failed or incomplete readback, a lost session or a
missed deadline makes Admin read the actual value and write the inverses in reverse order. Admin verifies the return
in the same and in a new session. An inverse that the AP answers without `OK` is not taken as refused: Admin reads
the value in a new session and continues the return from it; when the answer stays unconfirmed, the operation stays
running for `admin recover`. After an interruption, `admin recover` reads the journal and the actual value before it
acts. It takes the commands and values from the stored plan, verified by its `plan_sha256`, and only the state of each
step from the journal; a journal that names other commands, values or another plan gets no write
(`zoneflex_journal_mismatch`). A value that Admin did not write, an inverse that the AP refuses, or a step whose
return was already verified and that no longer has its value before (for example a name set again by hand) is
reported as an incident and blocks the device. Admin does not overwrite such a value. Undo uses the same steps in reverse and the same checks. It
is refused when the value no longer matches the change.

The AP has no timed return, no configuration save and no configuration backup or restore. The compensating return
runs only while Admin runs and can reach the AP. If Admin stops or loses the management path before it can confirm or undo a write, the AP keeps the new value.
Use `admin recover` to finish the pending rollback once access is restored. If a change cuts the management path, Admin
cannot send the inverse over that path. Plan for local access to the AP before a change.

**Measurement state of ZoneFlex Admin.** The six profiles (`device-name`, `wlan`, `wlan-vlan`, `radio`, `syslog`,
`snmp`) were measured live with preview, apply and undo on a ZoneFlex 7055 with Solo 104.0.0.0.1347 on
2026-12-04 using a development build of NetOps 1.0.17. They have
`measured: true` and `firmware_support` of their plans is `tested` for that firmware. The measurement confirmed that a
`set` takes effect at once and is answered by its echo, `OK` and the prompt, that a refused `set` answers
`parameter error` (Admin treats it as a refusal), that a device name survives a reboot without a save, and that each
inverse restores the value before exactly. The firmware accepted names of 33 characters; the limit of 32 characters
in Admin is conservative. An unquoted name with a space keeps only its first word on the AP, so Admin accepts no
space in a name. The serial number used for the identity of each session comes from the login banner, as measured;
an AP whose banner names no serial number is refused. Other firmware versions are `untested`. The preview describes
only the compensating return that Admin runs; this section records its limits.
## Linux

Linux Admin uses a persistent on-host safeguard. Ubuntu supports netplan with systemd-networkd, systemd-timesyncd,
rsyslog, local users, SSH keys and the owned nftables table. The IPv4 address, VLAN and static route profiles
also support native systemd-networkd on Debian, ifupdown2 on Proxmox VE and owned NetworkManager VLAN keyfiles on
Fedora and RHEL-like systems (NetworkManager 1.48 or later). [Admin for Linux](admin-linux.md) describes the operation and enrollment requirements.
On Ubuntu 26.04.1 the live measurement covered the IPv4 address, VLAN and static route profiles, NTP server, syslog
host, local user creation, SSH key and the `inet netops` firewall rule. The update of a local user has offline coverage
only, although its Ubuntu family reports `tested`. The network profiles were also measured live with native
systemd-networkd on Debian 13.7; the IPv4 address safeguard (no confirmation, SIGKILL, restart) was measured live only
for `ip-address`. ifupdown2 and NetworkManager are verified offline only and report `untested`. The
[detailed evidence](admin-linux.md#admin-for-linux) lists each operation. A Linux host has no firmware
version, so Linux results carry no [firmware warning](compatibility-boundaries.md#firmware-support-warnings); the
OS release appears in `firmware_support` and in the top-level `firmware` field of enrollment and remote doctor.

| Reason code | Meaning |
|---|---|
| `linux_preview_required` | A Linux apply or undo was sent without the plan_sha256 of the approved preview. |
| `linux_request_invalid` | The table, operation, key or changes do not match a Linux profile. |
| `linux_family_unsupported` | The operation needs a supported OS and network family or an active service matching its profile; also an rsyslog service that does not start `rsyslogd` itself (its configuration file cannot be named). |
| `linux_mixed_ownership` | Admin could not prove exclusive ownership of the interface by the selected manager, or another netplan file also defines the NetOps VLAN to remove. |
| `linux_interface_not_netplan` | netplan does not define the interface, or defines it with a type other than ethernet, VLAN, bridge or bond. |
| `linux_interface_unknown` | The interface does not exist. |
| `linux_management_unknown` | The SSH session addresses or the route to the management client cannot be read. |
| `linux_management_interface` | The change touches the interface that carries the write or check SSH session, including a route through it. |
| `linux_definition_shared` | The netplan definition of the interface configures more interfaces (`match`, `set-name`), also when it started to do so after a NetOps route was created; the reason names the ID and its interfaces. |
| `linux_management_path` | The address or route would cover or take over the path to a management client. |
| `linux_default_route` | Admin never changes the default route. |
| `linux_gateway_unreachable` | The gateway of a new route is not in a connected subnet of its interface. |
| `linux_protected` | The inventory protects the interface or key. |
| `linux_object_exists` | The address, VLAN, route, NTP server or syslog host already exists. |
| `linux_not_owned` | The object to remove was not created by Admin (it is not in the NetOps drop-in). |
| `linux_vlan_in_use` | The VLAN to remove still has addresses or routes. |
| `linux_no_change` | The request leaves the drop-in unchanged. |
| `linux_dropin_foreign` | The NetOps drop-in holds content Admin would not write (edited outside Admin). |
| `linux_dropin_changed` | The NetOps drop-in differs from the state the journal recorded for the last Linux change. |
| `linux_object_changed` | The host no longer shows the state the change to undo left. |
| `linux_netplan_invalid`, `linux_rsyslog_invalid` | The configuration with the new drop-in (or without it, for a removal) failed `netplan generate` in a private root, or the new drop-in failed `rsyslogd -N1`; nothing was written. Netplan reports its exit status and the file and line when available. Rsyslog reports its exit status and any recognized error numbers. Raw validator output is withheld. |
| `linux_netplan_pending` | The netplan files have changes that are not applied (`netplan status --diff`, or generated networkd files that differ from the running ones, such as an MTU); a global `netplan apply` would activate them with the change. |
| `linux_networkd_pending` | A systemd-networkd `.network` or `.netdev` file or drop-in changed after networkd last loaded its files, or a file networkd uses for a link is gone; a global `networkctl reload` would activate that with the change. Load (`networkctl reload`) or revert it first. |
| `linux_guard_pending` | Another `netops-guard-*` safeguard or its saved state is present on the host. |
| `linux_guard_unverified` | The safeguard could not be staged or read back before the change. Admin stops before applying the requested change and attempts to remove the safeguard. Check for leftovers with remote `admin doctor`. |
| `linux_guard_expired`, `linux_guard_busy` | The write step found the safeguard no longer armed in this boot with the confirmation margin left, or could not take its lock. Admin stops before applying the requested change and attempts to remove the safeguard. Check for leftovers with remote `admin doctor`. |
| `linux_write_failed`, `linux_reload_failed`, `linux_verification_failed` | The write, the reload or the check-account verification failed and the safeguard ran at once. |
| `linux_confirm_late` | Too little time was left to confirm; the safeguard was left to expire. |
| `linux_guard_fired` | The safeguard ran before the confirmation took its lock; the outcome is the safeguard's return. |
| `linux_confirm_unverified` | The confirmation ran but its removal of the safeguard or the state after it was not proven. |
| `linux_revert_failed` | The safeguard reported a failed restore. |
| `linux_recovery_unverified` | The return of the state before the change was not proven. |
| `linux_recovery_required` | An interrupted Linux change waits for `admin recover`. |
| `linux_interrupted_before_write` | Admin stopped before the drop-in was written; recovery removed the safeguard. |
| `linux_session_lost` | The SSH session was lost after the change started; Admin waits for the safeguard and proves the return, or `admin recover` decides it. |
| `linux_read_failed`, `linux_read_incomplete`, `linux_read_timeout`, `linux_read_unavailable`, `linux_check_read_failed` | A read failed, was incomplete, timed out or the host was unreachable; the check account could not read the drop-in. |
| `linux_root_login`, `linux_write_account_rights`, `linux_check_account_rights`, `linux_check_account_privileged` | Enrollment refused the accounts: a root login, a write account without passwordless sudo, the same account twice, or a check account whose `sudo -l` lists commands outside the read-only allowlist for the family, that is in a group granting root (`sudo`, `admin`, `wheel`, `docker`, `lxd`, …), that may write a directory or file Admin manages (also through an ACL) or that cannot read the drop-in. |
| `linux_self_test_failed` | The enrollment safeguard did not expire and restore by itself. |
| `linux_ifupdown_source` | Admin could not prove that ifupdown2 reads its own file through exactly one include. |
| `linux_ifupdown_invalid` | The candidate ifupdown2 drop-in did not parse in isolation. |
| `linux_pve_protection` | Proxmox has pending changes, an unresolved cluster or bridge dependency, or a foreign hook on a target. |
| `linux_address_in_use` | Removing a primary IPv4 address could remove secondary addresses on the same interface. |

The network profiles also handle Debian 13.7 with native systemd-networkd and Proxmox VE 9 (on Debian 13) with ifupdown2.
Native ownership and the running management path must be unambiguous. Admin protects the default route and its
interfaces, Proxmox bridges and their ports, and corosync links. On these families, those interface protections also
use `linux_management_interface`. The expanded cases of `linux_family_unsupported` and `linux_mixed_ownership` are
described in [Admin for Linux](admin-linux.md#native-networking-on-debian-and-proxmox).

### Linux local accounts and firewall

See the [Linux account and firewall profiles](admin-linux.md#local-users-ssh-keys-and-firewall) for the read-only
account helper, the nftables boot include and the protection of the write and check SSH sessions.

| Reason code | Meaning |
|---|---|
| `linux_account_read_failed` | The targeted passwd or read-only account helper output is unavailable, incomplete or inconsistent between accounts. |
| `linux_account_home_exists` | The path to the new account's home already exists. |
| `linux_account_key_unavailable` | The staged public key is missing or does not match the NetOps block, or the file needs a final newline before a block can be appended. |
| `linux_nft_boot_unverified` | The enabled nftables service and its NetOps boot include could not be established. |
| `linux_nft_read_failed` | The check of `inet netops` failed and did not prove the table absent. |
| `linux_nft_foreign` | `inet netops` contains an unrecognized object or differs from the NetOps file. |
| `linux_nft_management` | A TCP drop overlaps a source address and destination port used by Admin SSH. |
| `linux_nft_invalid` | `nft -c -f` rejected the candidate transaction. |

### NetworkManager

| Reason code | Meaning |
|---|---|
| `linux_nm_connection_foreign` | The target has no active, journaled and owned NetworkManager VLAN profile, or its keyfile fails the ownership checks. |
| `linux_interface_not_nm` | NetworkManager does not control the active VLAN or its intended parent. |
| `linux_nm_invalid` | Offline nmcli validation rejected the keyfile or returned different settings. |
| `linux_nm_address_in_use` | Removing the address would leave a NetOps static route without a connected gateway. |

NetworkManager also uses `linux_mixed_ownership` when netplan definitions, active networkd or ifupdown definitions
are present. `linux_object_changed` also covers drift in the running VLAN or its keyfile before undo.
