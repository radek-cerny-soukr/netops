# NetOps 1.0.26

Release date 2026-12-22

Review the [upgrade steps](https://github.com/radek-cerny-soukr/netops/blob/v1.0.26/release/notes-1.0.26.md#upgrade) before installing 1.0.26. Export your settings from a stopped NetOps 1.0.25 instance and import them into an empty 1.0.26 installation before its first start.

## Admin

- Enabling a health check on a FortiADC pool (`load-balance pool`, `update`) no longer ends `reverted` with `foreign change`. FortiADC 7.6.8 build0711 then also prints two defaults, `health-check-relation AND` and `direct-route-mode disable`. Admin accepts exactly these values on the changed pool.
- **Device blocked by this defect:** NetOps 1.0.25 returned the pool to its previous state and blocked the device. Release it on 1.0.25 before the export, because the export refuses a blocked device. Stop the 1.0.25 instance, check the operation record and the pool, run `docker compose run --rm netops admin unblock --device NAME --reason "TEXT"`, and then export. [Interrupted or unknown Admin operation](https://github.com/radek-cerny-soukr/netops/blob/v1.0.26/docs/admin-configuration.md#interrupted-or-unknown-admin-operation)
- A Linux change on a host with two or more tolerated ifupdown2 warnings no longer ends as `linux_session_lost` after the write. Admin masks values quoted in these warnings as `<REDACTED>`, except an out-of-range number of `bridge-fd`.
- `netops admin approve --list` and `netops admin approve` now show the planned commands, the configuration difference, the backup, the way back and the warnings for Fabric Engine, Linux and FortiOS maintenance previews. Previously, they showed only the request. The approval hash is unchanged.
- The approval summary of a port bounce or PoE cycle shows both steps and the pause between them. A FortiOS PoE cycle remains a single command. The NX-OS `port-bounce` preview returns the complete `cycle_commands`.
- Linux Admin refuses its own netplan file with `linux_dropin_foreign` when the file contains an attribute that Admin does not write, such as a Wi-Fi password.

## Helper

- `netops capture --kinds default,<kind>` works again. In 1.0.25 the client refused the units of the default kinds with `invalid_response`.
- `netops capture --kind state` ends with `invalid_response` instead of `complete` when a reply omits a kind named in `--kinds` for a device whose status is not `failed`, or lists the same unit twice. A device with status `failed` may omit kinds; the result lists it as failed. Units confirmed by earlier replies are kept.

## Auditor

- Auditor reads the certificate inventory of FortiADC 7.6.8 build0711 and evaluates `fortiadc.tls.certificate-expiry` there when the access profile of its account grants `read` on all nine areas. A restricted profile stays unverified on this build.

## Platform support

- All eleven FortiADC Admin profiles have a live write, independent readback and undo on 7.6.8 build0711. Three profiles were measured with 1.0.25 and eight with development builds of 1.0.26. [Measurements by exact scope](https://github.com/radek-cerny-soukr/netops/blob/v1.0.26/release/support-details.md#measurements-by-exact-scope)

## Documentation

- The quickstart checks in steps 9 and 10 now fail when any command in a pipe fails, including `audit export`.
- The Admin reason code table describes all situations in which `fortios_admin_scope`, `fortios_service_readback_unreadable` and `fortios_session_source_unknown` are returned.
- **Correction to the 1.0.25 release notes:** the live acceptance scenario of 1.0.25 did not link the undo response to the original change and did not report `readback_confirmed`. It compared the configuration read before the change with the configuration read after the undo and reported `config_match`.

## Upgrade

NetOps 1.0.26 refuses earlier state volumes. When it refuses an older volume, its transfer instructions name 1.0.25 as the export image and 1.0.26 as the import target. Follow the [transfer procedure](https://github.com/radek-cerny-soukr/netops/blob/v1.0.26/docs/transfer.md).

- Finish open changes and stop NetOps 1.0.25. While it is stopped, resolve remaining safeguards and blocks on 1.0.25, then export its settings.
- Import before the first start. After importing from 1.0.25 into 1.0.26, re-enroll every listed Admin device with `admin enroll`, including Fabric Engine, ZoneFlex and Linux devices.
- Retain the source volume for its Admin journal and local audit records. If you use syslog, keep the receiver archive for the retention period.
