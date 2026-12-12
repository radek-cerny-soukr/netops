# NetOps 1.0.22

Review the [upgrade steps](#upgrade) before starting 1.0.22. The first start creates a key outside the volume. By default, Admin requires one-time host approval for the [MCP apply operations listed below](#admin).

## Security

- **State encryption (F-15).** AES-256-GCM protects role vaults, including delegated Auditor credentials, current and retired CA keys and the owner and read token values. The gateway verifies owner and read tokens with salted SHA-256 hashes. Auditor delegation hashes use SHA-256 without a salt. `token show` requires the default root launch and the matching state key. The gateway and workers share a derived key. Private directories still separate roles. See [State encryption](../docs/architecture-1.0.md#state-encryption) for files that remain in plaintext.
- **Release verification (F-09, F-12).** GitHub Actions signs the checksum list with keyless Sigstore on the release tag. Use the certificate identity of `.github/workflows/release.yml@refs/tags/v1.0.22` and issuer `https://token.actions.githubusercontent.com` in [step 5](../docs/quickstart-1.0.md#5-download-and-verify-the-release). The list covers installation and MCP client acceptance reports, SBOMs and scan results. Use `gh attestation verify` for the listed assets and the image index.
- **Redaction (F-07).** Helper and gateway masking covers more CLI secret, SNMP community and service token forms in logs, including text containing Unicode formatting controls. Both `<REDACTED>` and `[REDACTED]` indicate removed values.

## Image

- Python 3.15.3 on Alpine 3.24, exact APK package versions and normalized candidate layer timestamps. Vulnerability checks compare claims about unavailable fixes with the versions in the scan (F-08, F-10). See [SBOM validation](SBOM-VALIDATION.md).
- Production omits the installed-image unit tests, pip, authlib, websockets, watchfiles, IDLE/Tk and unused library scripts (F-11). CI checks that the separate test image starts with the production layers in order. For local qualification, build the test stage from the [release source checkout](../docs/testing-1.0.md).
- The launcher uses isolated Python and the image selects SSH by absolute path. Health and gateway commands drop to UID 51000. Live Admin and Auditor commands switch to their role accounts after setup. Compose rotates service logs at 10 MB per file and retains three files (F-06, F-14, F-17, F-18).

## Admin

In the default `enforce` mode, one-time host approval is required for `admin_apply`, `admin_schema_apply`, `admin_fabric_engine_pair_apply`, writes through `admin_fortios_maintenance` and `admin_changeset_apply` (including submission through `admin_submit`). Only ready previews for these MCP apply operations include `approval.preview_id` and `approval.approve_command`. Review the preview and run `docker compose exec netops netops admin approve PREVIEW_ID` on the host within 60 minutes. Apply the same request and hash within 15 minutes of approval, subject to the operation's own deadlines. Missing approval returns `admin_approval_required` before device contact (F-04). In `off` mode, these previews omit both fields and apply still requires the plan or changeset hash but skips host approval. In either mode, the opt-in MCP undo and unblock operations use their own one-time preview tickets for confirmation. The CLI accepts Unicode reasons and lists damaged previews separately. See [Admin approval](../docs/admin-configuration.md#approval-of-mcp-changes-by-a-person).

## Gateway

- The gateway limits open connections to 256 overall and 64 per client address, with separate 10-second TLS and request head deadlines. The gateway reserves 32 connections for loopback, a specific `NETOPS_BIND_IP` (excluding `0.0.0.0` and `::`) and sources listed in `NETOPS_TRUSTED_SOURCES` in `.env`. Other sources together can hold at most 224 connections. The reserve guarantees neither TLS completion nor operation slots. Enter the source address the gateway sees after any proxy or NAT ([Gateway limits](../docs/architecture-1.0.md#gateway-limits)). Temporary descriptor exhaustion during certificate checks no longer stops the instance or calls for CA rotation (F-01, F-05).
- Of 16 operation slots, read and Auditor delegate tokens together may use eight. A full allocation returns HTTP 503 `server_busy` with `Retry-After: 1`. Requests over 64 KiB or with uncertain framing wait separately for owner and delegated callers before the slot check. A 10-second wait timeout returns the same 503 even with free slots. Receipt allows 10 seconds between parts and 60 seconds total. The message limit is 4 MiB (F-02). [Gateway limits](../docs/architecture-1.0.md#gateway-limits)
- **Audit budget (F-03).** Read token records have a fixed half of the local budget, even without a configured read token. Owner, Admin and all other records share the rest (128 MiB by default). For syslog, read token records can use at most half of the shared queue budget.
- HTTP 401 includes `WWW-Authenticate: Bearer`. The gateway omits `Server`, restricts TLS 1.2 to ECDHE AEAD suites and uses fixed JSON-RPC transport errors without echoing input (F-13, F-16).

## Export and import

NetOps 1.0.22 can [transfer settings to a new instance](../docs/transfer.md) using an encrypted schema 1 export. Clients keep their endpoint, CA and tokens. Import into an empty project before its first start and supply the source `netops-key/state.key` separately. The target creates its own key.

Keep the source volume for its audit records and Admin journal. The export excludes device configuration backups and their keys. [Transfer each backup key separately](../docs/transfer.md#transfer-the-configuration-backup-keys-separately) from its archives.

## Upgrade

NetOps 1.0.22 is the transition release. From 1.0.21, follow the [upgrade procedure](../docs/quickstart-1.0.md#upgrade-from-the-previous-release). The first start converts the restored state in place. Keep the original 1.0.21 image, files and volume for [rollback](../docs/quickstart-1.0.md#rollback).

Admin enrollments issued by 1.0.21 stay valid if the device configuration, administrator accounts, firmware, `notify` and the export status file stay the same.

For 1.0.20 or earlier, [install 1.0.22 from scratch](../docs/quickstart-1.0.md). To move from 1.0.22 to a later release, use [export and import](#export-and-import).

When upgrading from 1.0.21, take these precautions.

- Use the new `compose.yaml` and create `netops-key` beside it with mode 0700 before restoring. After the first start, [back up `netops-key/state.key`](../docs/quickstart-1.0.md#back-up-the-state-key) separately from the volume. A restore needs both. The CA and client tokens stay valid. Back up `NETOPS_BACKUP_KEY` and the file named by `NETOPS_FORTIADC_BACKUP_KEY_FILE` [separately](../docs/backup-format.md).
- For the [MCP apply operations listed above](#admin), repeat any pending 1.0.21 preview and obtain host approval in the default `enforce` mode. To retain hash-only approval for these operations, use `docker compose exec netops netops admin approval-mode off --reason "…"`. Admin audits mode changes and applies in this mode.
- For capture and intent timers, prepare private CA and token copies and any custom capture lock for UID 51000. Use `chown 51000:51000` inside the container on those copies and the dedicated lock directory. A retained configuration backup with limited visibility reports `incomplete` and exit 2. See [Timer](../components/netops-helper/docs/history.md#timer).
- Before backup, save required audit history and the output of `audit pending`. All 1.0.21 local segments count against the owner half. The first write can remove expired segments and the oldest history above that limit, including records used by `audit pending`.
