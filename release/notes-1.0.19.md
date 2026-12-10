Release notes for NetOps 1.0.19. Device and firmware qualification applies to the operations and builds recorded in [verified support](../docs/verified-support.md#roles-by-platform).

## Changes in 1.0.19

### Security modes and the Admin gate

- `admin_gate` now defaults to `enforce`. In `enforce`, gated operations return `firmware_not_verified` on unknown firmware or on untested firmware whose exact observed build the operator has not accepted. The gate covers new profile changes, batches, schema changes, one-shot actions, scoped clears and maintenance, including the Fabric Engine pair tools. A firmware-refused preview has no `plan_sha256`. Apply checks firmware before the first write, and the approval hash binds the effective mode and gate basis.
- Operators can choose `warn` for the instance or for a device, clear a device exception or accept an exact observed build for an operation reporting `untested`. The mode audit records CLI changes and detects manual file edits. An MCP client can request `enforce` through the `X-NetOps-Admin-Gate` header or the `admin_gate` argument on supported Admin tools. Every MCP `tools/call` response, including JSON-RPC errors, carries `security_modes` with the effective mode and its source.
- Admin `enforce` treats a firmware build with live Admin evidence for the operation as tested, also when the profile names only the release (Switch Engine 33.7.1.6-patch1-11 and, by model, 33.7.1.6-patch1-32, Proxmox VE on Debian 13.8, FortiADC-KVM 7.6.7 build0676, IOSvL2 port bounce, vJunos-switch `radius-target`); profile files and enrollments are unchanged.
- Undo, recover, unblock, save, backup, enroll and doctor bypass the firmware gate. A restore bypasses it only for a backup of the same device and the same exact build (Switch Engine: only a file that Admin recorded at its `exos-save` or at the automatic save of a confirmed change, with the switch's System MAC and the running build). Doctor reports the decision for each table and for operations with their own firmware support. [Security modes](../docs/security/security-modes.md) · [MCP API change declaration](acceptance/api-changes-1.0.18-1.0.19.json)

### Port bounce and PoE cycle

- The `enforce` port check uses enabled discovery capabilities and refuses a downstream switch or router, missing or unreadable capabilities, or multiple neighbors. An eligible single access point or phone can pass on a tagged port, including on FortiSwitch through FortiLink. A port without a discovery neighbor needs untagged access mode and at most one learned MAC address. A LAG member, a routed port or a spanning-tree root port is refused when the platform reports it. Missing required facts and failed reads refuse the action.
- The management path must be elsewhere even for an identified access point, phone or station. An out-of-band management interface can establish that the path is elsewhere. The check runs at preview and again before the first write. On Junos, a confirmed path elsewhere supersedes the older single-link-up heuristic in `enforce`. In `warn`, the 1.0.18 endpoint rules and any required `endpoint_impact` consent apply.
- Use `docker compose exec netops netops admin port-bounce` or `docker compose exec netops netops admin poe-cycle` with the action arguments. The Compose commands use the configured Admin inventory by default. [Port check and reason codes](../docs/admin-configuration.md#port-check-before-a-one-shot-action-admin_gate-enforce-1019)
- Switch Engine `vlan-membership` and VLAN plans protect ports configured as protected, management VLANs and the egress VLAN of the Admin SSH path. Removing membership from a trunk, aggregation master or port with a Bridge LLDP neighbor requires `endpoint_impact`. Pure additions and removals from access ports without such a neighbor need no consent. VLAN plans accept the aggregation master and still refuse other members. [Ports, PoE and bounce](../docs/admin-configuration.md#ports-poe-and-bounce)

### Redaction

- Helper reads, device logs, FortiOS Admin public text and gateway redaction cover incoming webhook path tokens for Slack, Discord, Microsoft Teams and Telegram, plus PagerDuty integration keys and FortiToken Mobile activation codes. Log redaction covers `api_key`, `signature` and `secret` query values, including the seed in an `otpauth://` URI. Configuration masking of FortiToken seeds, `private-data-encryption-key`, SDN connector and cloud credentials, and FortiOS encrypted credential values after `ENC` is unchanged and now has regression tests.
- The new `credential-attribute` class masks the value of a credential-named attribute in FortiOS, FortiSwitch and FortiADC configuration `set` lines and in Junos display set. The other secret-class rules continue to mask secrets in JSON and logs; `credential-attribute` does not apply to those formats. FortiADC `mkey` and the header name in `set key "Authorization"`, and Junos `hash-key` and `enhanced-hash-key`, stay visible.
- Supported Helper log reads replace names from failed device-management logins with stable `user#xxxxxxxx` pseudonyms when the name is not a known account of the target. VPN, 802.1X, captive portal and firewall authentication are outside this rule. [Secret classes](../docs/security/secret-classes.md)
- FortiOS Helper `config_read` returns JSON-RPC `-32602` with category `redaction_profile_removed` for `redaction="minimal"`, which was an alias of `full` in 1.0.18. Use `redaction="full"` or omit the argument. [Redaction versions](../docs/security/redaction-versions.md)

### Switch Engine and Fabric Engine

- For Switch Engine 33.7.1.6-patch1-32 on the 4220-12P-4X and 5320-48T-8XE, results that identify the model with `show switch` omit the `firmware_untested` warning. Helper `config_read`, `config_diff`, `log_history` and Auditor collection report `tested`. The missing warning in an Admin preview does not qualify the operation for the firmware gate. [Switch Engine bounds](../docs/verified-support.md#switch-engine-bounds)
- Messages, CLI help and MCP descriptions use Switch Engine. The `firmware_support.platform` strings in new Helper and Admin results are `Switch Engine` and `Fabric Engine`. Configuration identifiers, device commands and records already stored keep their existing values. [MCP API change declaration](acceptance/api-changes-1.0.18-1.0.19.json)

### Installation documentation

- The quickstart gives pre-publication test kits a single download and verification path, with both signature checks. Copy examples keep the supplied `SOURCE`, and the HTTPS client setup explains the CA export line. The quickstart and kit guide describe `vulnerability_gate`. The kit guide also describes `source.commit`. [Quickstart step 5](../docs/quickstart-1.0.md#5-download-and-verify-the-release) · [Kit instructions](TESTING-KIT.md#step-5-of-the-quickstart-with-the-kit)

See the [changelog](../CHANGELOG.md#1019---2026-12-10).

## Upgrade

After upgrading to NetOps 1.0.19, `admin_gate` defaults to `enforce`: Admin refuses gated operations on unknown firmware and on untested firmware without an accepted build.

```sh
docker compose exec netops netops mode set --admin-gate warn --reason "Keep the 1.0.18 behavior after upgrade"
```

This command restores the 1.0.18 gate behavior for the instance. Use a device exception or accept an exact build to limit the scope. [Security modes](../docs/security/security-modes.md)

Back up the 1.0.18 instance, prepare a clean instance for the new version, restore the backup and verify it before switching service. Keep the 1.0.18 instance and its volume for rollback. Existing Admin enrollments remain valid when the enrollment inputs, device firmware and accounts stay the same. [Upgrade procedure](../docs/quickstart-1.0.md#upgrade-from-the-previous-release) · [Rollback](../docs/quickstart-1.0.md#rollback)

Finish open Admin operations before upgrading and obtain a fresh preview for any old approval. If the operation passes the firmware gate and newly masked values change the public text of an open FortiOS plan from 1.0.18, apply returns `plan_changed`. Recovery, verification and undo of a confirmed FortiOS operation from 1.0.18 can still compare with its original redaction, so the added masks alone do not prevent those operations. [Admin plan compatibility](../docs/security/redaction-versions.md#rules)

FortiOS and FortiADC Helper configuration backups and baselines from 1.0.18 stay readable and compare under the current masking rules. An unchanged configuration can still compare as `identical`. Retained FortiOS records from the former minimal profile remain readable and pageable. Restart an in-progress cached read at offset 0 after upgrading. The upgrade clears the page cache, and added masks or pseudonyms can change the hash of a fresh read. [Redaction versions](../docs/security/redaction-versions.md)

Review stored exports and client transcripts for previously returned credentials. Rotate or reissue any exposed webhook tokens, PagerDuty integration keys, FortiToken activation codes, Wi-Fi SAE credentials, API keys, signed URLs and TOTP seeds. Reset credentials if their password hashes were exposed. The appropriate rotation or reissue depends on the system that issued the credential. [Secret classes](../docs/security/secret-classes.md)

Update clients that send `redaction="minimal"` for FortiOS `config_read` or match the older `firmware_support.platform` strings. Send only `enforce` if you set the Admin gate in MCP. [MCP API change declaration](acceptance/api-changes-1.0.18-1.0.19.json)

## Known limitations

- The port check cannot distinguish a directly connected phone from a phone behind an unmanaged switch that forwards its discovery frames. Unreadable management paths, including an IPv6 SSH peer on EOS, can cause refusals. [Port check](../docs/admin-configuration.md#port-check-before-a-one-shot-action-admin_gate-enforce-1019)
- On the Switch Engine 4220-12P-4X and 5320-48T-8XE with 33.7.1.6-patch1-32, Helper `triage_health`, `network_overview` and backup pages retain untested firmware support, and `switch_read` still reports the warning. Admin profiles without live Admin evidence on that model and the backup, maintenance and restore tools also report `untested`; the 4220-12P-4X reports `tested` for `vlan`, `radius-server`, `tacacs-server` and `port-bounce`, the 5320-48T-8XE for `netlogin-port`, `sntp-server`, `virtual-router` and `vr-vlan`. Any other gated Admin profile change, maintenance action or restore that does not qualify for the restore bypass described above requires an accepted build in `enforce`. Backup bypasses the gate. [Switch Engine bounds](../docs/verified-support.md#switch-engine-bounds) · [Security modes](../docs/security/security-modes.md)
- Existing stored records may retain newly masked values on disk. A secret-only change in FortiOS or FortiADC is still invisible in a configuration diff. [Redaction versions](../docs/security/redaction-versions.md) · [Configuration captures](../docs/helper-configuration.md#optional-configuration-captures)
- FortiSwitch Auditor collection requires a FortiLink controller. Delegated `audit_collect` excludes FortiSwitch. An offline run uses the controller's configuration file without live operational state. [FortiSwitch Auditor](../components/netops-auditor/docs/fortiswitch.md)
- Existing platform limits for Switch Engine saves and reads, the FortiOS webhook safeguard, Linux Admin backends and ZoneFlex recovery still apply. [Platform limitations in 1.0.18](notes-1.0.18.md#known-limitations)
