# NetOps 1.0.25

Release date 2026-12-22

Review the [upgrade steps](#upgrade) before installing 1.0.25. Export your settings from a stopped NetOps 1.0.24 instance and import them into an empty 1.0.25 installation before its first start.

## Platform names and support

- NetOps now reports FortiADC 7.6.8 build0711 as `tested` alongside 7.6.7 build0676 for connections and eleven Admin profiles. Live runs on build0711 covered identity, interfaces, server configuration reads, Auditor collection, and creation and undo of one `load-balance real-server` in Admin. The other ten Admin profiles have not been run live on this build.
- Switch Engine (EXOS), formerly ExtremeXOS, now appears as `exos` in Helper results and `read_query_catalog`. Auditor reports Fabric Engine as `fabric_engine`. Masking tables use the key `fabric_engine` instead of `voss`. Configuration, `ssh_read` and import still accept the old IDs as aliases. Export writes canonical platform IDs. Import accepts the documented aliases and rejects unknown IDs before writing any data. Use the alias `fabric-engine` only in Auditor inputs outside the inventory.
- The support matrix distinguishes Switch Engine and Fabric Engine on the same hardware with `<os>.<model>` keys. Verification of Switch Engine 33.7.1.6-patch1-32 on 5320 and 4220 dates to NetOps 1.0.18.

## Admin

- Admin, Helper and Auditor now reject conflicting `Content-Length` headers in FortiADC management replies. Admin also rejects them in FortiOS restore replies.
- The evidence in 29 `exos-*` profiles now names Switch Engine and EXOS-VM. Their fingerprints changed. The import summary identifies affected profiles and devices. These fingerprints invalidate Admin enrollments of every family except Fabric Engine, Ruckus ZoneFlex and Linux. Admin refuses changes with `enrollment_required` until you run `admin enroll` again.
- `admin_undo` and `admin_undo_preview` return `invalid_change_id` for malformed IDs and `unknown_change_id` for IDs absent from the instance journal.
- For preview and apply, including schema operations, omit `admin_gate` or send `enforce`. The published tool schemas no longer suggest a null default.

## Helper

- FortiADC `config_read` returns `-32602` with `data.reason` set to `object-not-found` only when the device confirms that the requested object does not exist.
- `netops capture --kind state` reports unfinished targets in `targets`, run problems in `issues` and the last confirmed page in `position`. Only complete snapshots start trends. If a later page fails, the result retains confirmed units. Exit status 2 indicates a partial result with stored data and 1 indicates that nothing was stored.
- Capture checks replies against the request (`invalid_response`), distinguishes refused pages (`page_refused`) from uncertain effects (`effect_unknown`) and requires a unique snapshot ID to confirm a backup (`unconfirmed_write`). State capture reports `page_limit` in `issues` and uses `target_missing` for a selected target absent from a complete result. A failed backup without an error code or reason gets `backup_failed`. State capture retries once for a short requested wait on `server_busy` or a busy configuration backup. Omit `--kinds` for defaults. Empty kinds or empty items are rejected before any call. `history_capture` rejects unknown kinds with the argument error before it reads the inventory.
- Conflicting port counters on Switch Engine, Arista EOS and Cisco IOS/IOS XE now produce a warning, a null counter and incomplete coverage. History records a partial snapshot without a counter baseline.
- FortiOS `extender_list` flags an unterminated quoted value as incomplete and preserves serial numbers from closed entries. History and client inventory reject seconds above 59 and format fractional timestamps before 1970 correctly with a four-digit year.
- `netops audit --lines` applies only to `audit tail` and accepts a whole number from 1 to 10000. Other actions refuse it with exit status 2.

## Auditor

- FortiOS REST collection now rejects conflicting `Content-Length` headers in error replies.
- FortiOS parsing accepts a leading UTF-8 byte order mark while preserving the original snapshot and digest.
- Updated Switch Engine references change the catalogue digest for new runs. Rule IDs, rule versions, findings and finding fingerprints stay the same.

## Release verification

Minor releases require the GitHub Actions reports, code review, transfer and an independent Debian amd64 installation. Major releases retain the full acceptance set. The live acceptance scenario checks the entire approval command, links the undo response to the original change and reports `restoration` as `service_confirmed` or `readback_confirmed`. The image pins `apk-tools` and `libapk` to the 3.0 series. See [release verification and acceptance](https://github.com/radek-cerny-soukr/netops/blob/v1.0.25/docs/testing-1.0.md#release-verification-and-acceptance).

## Documentation

`SECURITY.md` has an operator checklist, the rotation and revocation of each secret with what stays valid afterwards, and the scope and limits of the repository checks.

## Upgrade

NetOps 1.0.25 refuses earlier state volumes. When it refuses an older volume, its transfer instructions name 1.0.24 as the export image and 1.0.25 as the import target. Follow the [transfer procedure](https://github.com/radek-cerny-soukr/netops/blob/v1.0.25/docs/transfer.md).

- Finish open changes, resolve safeguards and blocks, stop NetOps 1.0.24 and export its settings.
- Import before the first start. After importing from 1.0.24 into 1.0.25, re-enroll every listed Admin device with `admin enroll`, including Fabric Engine, ZoneFlex and Linux devices.
- Retain the source volume for its Admin journal and local audit records. If you use syslog, keep the receiver archive for the retention period.
