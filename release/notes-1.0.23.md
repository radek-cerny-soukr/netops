# NetOps 1.0.23

Review the [upgrade steps](https://github.com/radek-cerny-soukr/netops/blob/v1.0.23/release/notes-1.0.23.md#upgrade) before installing 1.0.23. NetOps 1.0.23 refuses state volumes of earlier releases. Move an existing instance only by exporting a stopped 1.0.22 instance and importing it into an empty 1.0.23 instance, then re-enroll the Admin devices before making changes.

NetOps will gradually move to a modular monolith with a plugin system, with part of the code rewritten in each new version until all of it runs on the new platform; 1.0.23 does not contain any of it yet.

## Security

This release fixes three findings of GHSA-xqf7-5324-34w5.

- The gateway checks the owner token again right before it hands over a result, as it already did for the read token and Auditor delegations. If the owner token is rotated while the gateway records the result in the audit, the client receives `token_rotated` (401, or the last event of a progress stream) instead of the result. The audit keeps the real outcome of the operation in the `response` record and the withheld delivery in `response_withheld`. The operation is not retried.
- Auditor CLI writes control characters in values from a configuration or snapshot (escape sequences, carriage return, bell, C1 and bidirectional controls in object names, sections, evidence, descriptions and error messages) to its text output as visible escapes such as `\x1b`, so that they cannot change the terminal display. JSON output and stored data keep the original values.
- Helper limits queue time to 45 seconds or the shorter request timeout, and refuses a request that waited longer with `Role is busy; the request waited too long for capacity and was not executed; retry later`. Helper drops a queued request without running it if the wait expires or the gateway closes its connection to the worker. During dispatch, the gateway monitors HTTP client disconnects only for `network_overview`, `history_capture`, `topology` and `config_backup`. Multi-target reads count waiting time against their timeout. Admin and Auditor are unchanged.

## Admin

- Admin requires a current plan. It rejects plans created by earlier releases with `plan_changed`, even if the earlier plan uses the same snapshot format. Create a new preview and approve it. In the default `enforce` mode this includes [host approval](https://github.com/radek-cerny-soukr/netops/blob/v1.0.23/docs/admin-configuration.md#approval-of-mcp-changes-by-a-person). The `fortios_legacy_plan_offline` reason has been retired.
- Enrollments do not carry over. The import lists the Admin devices that need a new enrollment. Re-enroll each of them before making changes, including devices enrolled for a limited scope.
- A clean 1.0.23 instance has no earlier operations for `recover` or `unblock_preview`. Finish pending operations and clear blocks on the 1.0.22 instance before the export.

## Helper

- Helper 1.0.23 refuses FortiOS and FortiADC records from 1.0.17 and 1.0.18, including records of the former FortiOS `minimal` profile. Reads of such captures and backups return `config_snapshot_redaction_changed`. Comparisons against such baselines return `config_baseline_unavailable`. The stored files stay untouched. Take new captures with full redaction and approve a new baseline. Records from 1.0.19 through 1.0.22 with the current profile remain readable. See [Redaction versions](https://github.com/radek-cerny-soukr/netops/blob/v1.0.23/docs/security/redaction-versions.md).
- `extender_modem_status` returns `complete: false` when a `Modem N:` heading names a different modem than the requested `modem`. FortiOS 8.0 output is complete only with both SIM sections. Earlier output without the heading and SIM fields cannot be compared and stays complete. `extender_firmware` returns `complete: false` for an empty `sw_version` or `hw_version`. See [Helper tools](https://github.com/radek-cerny-soukr/netops/blob/v1.0.23/components/netops-helper/docs/tools.md).

## Auditor

Auditor no longer accepts `ruckus-audit-v1` Ruckus snapshot files. Collect a new snapshot with this release; `ruckus-audit-v2` snapshots are unaffected. See [Ruckus](https://github.com/radek-cerny-soukr/netops/blob/v1.0.23/components/netops-auditor/docs/ruckus.md).

## Gateway

`audit stats`, `tail`, `pending` and `export` validate each local record before merging. They skip a malformed record, keep reading the valid records after it and report the result as incomplete.

## Release verification

- GitHub Actions signs `netops-1.0.23-SHA256SUMS` with keyless Sigstore. Use the [Sigstore bundle](https://github.com/radek-cerny-soukr/netops/releases/download/v1.0.23/netops-1.0.23-SHA256SUMS.sigstore.json), the certificate identity of `.github/workflows/release.yml@refs/tags/v1.0.23` and issuer `https://token.actions.githubusercontent.com` in [step 5](https://github.com/radek-cerny-soukr/netops/blob/v1.0.23/docs/quickstart-1.0.md#5-download-and-verify-the-release).
- For host qualification and MCP client acceptance of this release, see the signed acceptance reports listed in the checksum list. Signing requires passing Codex CLI and Claude Code reports. The acceptance set includes an amd64 transfer from the pinned 1.0.22 release. See [Release verification and acceptance](https://github.com/radek-cerny-soukr/netops/blob/v1.0.23/docs/testing-1.0.md#release-verification-and-acceptance).
- The NetOps 1.0.21 device verification results apply to that release and to the documented firmware builds and operations. Live device verification of NetOps 1.0.23 is unconfirmed. See [Verified support](https://github.com/radek-cerny-soukr/netops/blob/v1.0.23/docs/verified-support.md).

## Clarifications to 1.0.22

- **Audit of catalog methods.** Since 1.0.22, for successful non-streamed HTTP 200 responses to `tools/list`, `prompts/list`, `resources/list` and `resources/templates/list`, the gateway audit stores only the SHA-256 digest and the size in bytes of the response payload. The other record metadata are kept.
- **Export.** The schema 1 export requires a stopped 1.0.22 instance with no unfinished changes, active rollback safeguards or device blocks. Resolve any blocks caused by `unknown` or `revert-failed` results first. Historical results remain in the source journal. AES-256-GCM protects the export with a key derived by HKDF-SHA256 from the source `state.key` and the purpose `netops-export-v1`. The key is not part of the export. The export carries configuration and access credentials: the instance CA with its key, including retired CAs, access tokens, Auditor delegations, and the role settings, inventories and device credentials. It carries no snapshots, findings history, undo of earlier changes, gateway audit, Admin journal or configuration backups with their keys.
- **Audit and delivery.** The gateway audits a request before it knows whether the response reaches the client. After an interrupted connection, check the result of a change before repeating it.

## Upgrade

NetOps 1.0.23 accepts existing state only through the [transfer](https://github.com/radek-cerny-soukr/netops/blob/v1.0.23/docs/transfer.md) from NetOps 1.0.22. Follow the [upgrade procedure](https://github.com/radek-cerny-soukr/netops/blob/v1.0.23/docs/quickstart-1.0.md#upgrade-from-the-previous-release).

- From 1.0.20 or earlier, configure a clean 1.0.22 instance from your original inputs. For 1.0.21, start a restored copy with 1.0.22 using the [1.0.22 upgrade notes](https://github.com/radek-cerny-soukr/netops/blob/v1.0.22/release/notes-1.0.22.md#upgrade). Keep the original volume.
- On 1.0.22, finish or resolve every change, rollback safeguard and block, including operations in the `unknown` and `revert-failed` states. Stop the instance, check readiness and export.
- Send the source `netops-key/state.key` separately from the export. Before its first start, import into an empty 1.0.23 project with its own `netops-key` directory. The target creates its own key. [Back it up](https://github.com/radek-cerny-soukr/netops/blob/v1.0.23/docs/quickstart-1.0.md#back-up-the-state-key) separately from the volume.
- After the first start, check the target version in the `instance_start` audit record, check all roles and re-enroll each listed Admin device.
- Transfer configuration backups from earlier releases and their keys [separately](https://github.com/radek-cerny-soukr/netops/blob/v1.0.23/docs/transfer.md#transfer-the-configuration-backup-keys-separately).
- Keep the 1.0.22 image, release files and source volume. The Admin journal and the local gateway audit of the source stay there; keep them for their full retention period. With syslog audit, delivered records are no longer on the volume: keep the receiver archive for the retention period too.
