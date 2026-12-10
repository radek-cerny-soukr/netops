**After upgrading from 1.0.19, `disclosure` defaults to `strict`: configuration reads (and their diffs, backups and baselines), `ssh_read`, other read tools that quote device text, and Auditor evidence returned to the MCP client are projected with the 1.0.17 allowlists as the basis (per-platform `<UNVERIFIED:…>` markers, `[section withheld]` for Ruckus, Fabric Engine projection with `[redacted]` arguments). `ssh_read` queries outside `facts` are projected partially or masked whole: `config` queries keep what the platform grammar verifies, `log` queries keep record headers and the messages of selected events, and `opaque` queries are masked whole.**

Release notes for NetOps 1.0.20. The changes are listed in the [changelog](../CHANGELOG.md). What `strict` shows per platform and read is described in [Disclosure modes](../docs/security/disclosure-modes.md).

`strict` limits what goes to the MCP client and its language model; it does not encrypt anything, does not change how data are protected on disk and does not anonymise the output (`facts` reads keep network identifiers and some descriptions). 1.0.17 is the basis of the projection, not an upper bound or a promise of the same output: see the FortiOS differences below.

## Upgrade

Follow the [upgrade from the previous release](../docs/quickstart-1.0.md#upgrade-from-the-previous-release) in the quickstart and use its variables. Before the upgrade, [back up the state volume](../docs/quickstart-1.0.md#back-up-and-restore-state) and record the running version and the output of `mode show` of the 1.0.19 instance:

```sh
docker compose -f "$SOURCE_COMPOSE" -p "$SOURCE_PROJECT" exec -T netops netops mode show < /dev/null
```

Run the later commands of these notes in the directory of the 1.0.20 instance (`cd "$NEW_INSTANCE"`), where `.env` names the 1.0.20 project.

To keep the disclosure of 1.0.19 for the whole instance, set `standard` after the upgrade and before MCP clients use the instance again. The change is recorded in `security-modes.audit.jsonl`:

```sh
docker compose exec netops netops mode set --disclosure standard \
  --reason "keep 1.0.19 disclosure after upgrade"
```

To relax only the devices that need full text, set a device exception instead, for example for a platform without a strict allowlist (ZoneFlex, Linux configuration reads) or a FortiOS firmware far from the tested versions:

```sh
docker compose exec netops netops mode set --device NAME --disclosure standard --reason "No strict allowlist for this device"
```

After the upgrade, check `docker compose exec netops netops mode show`: it lists the readable Helper, Auditor and Admin inventory entries with their effective `disclosure` and strict coverage, and uses the configured Admin firmware where it is available. The MCP tool `admin_doctor(device=NAME)` checks one configured Admin target and can use its observed firmware. Then check from the MCP client you normally use a few representative Helper and Auditor answers (for example a configuration read, an `ssh_read` and `list_findings`) for the expected `security_modes.disclosure`, `strict_coverage` and content. [Security modes](../docs/security/security-modes.md#disclosure)

- `admin_gate` is unchanged.
- After the upgrade to 1.0.20, existing Admin enrollments remain valid when the enrollment inputs, device firmware and accounts stay the same. Baselines, retained reads, backups and Auditor runs and snapshots also stay valid: NetOps writes new records with the standard redaction, as 1.0.19 did, and projects them when it answers. Stored records keep the masking of the release that wrote them (records of 1.0.17 carry the 1.0.17 markers), and a backup taken in `strict` also has a small metadata file.
- Preview open Admin operations again: `plan_sha256` now binds the effective `disclosure` of the target, so an approval of a preview made by 1.0.19 returns `plan_changed`.
- Restart an in-progress paged read at offset 0 after a mode change. The projected text can have different offsets and its own content digest, and strict filtered configuration reads use a mode-specific filter digest.
- FortiOS and FortiADC configuration reads use the 1.0.17 field tables in `strict`. Unlike 1.0.17, `802.1-tlvs` and `802.3-tlvs` are visible (the 1.0.17 tables named a field that does not exist) and `activation-code` stays masked. [FortiOS and FortiADC](../docs/security/disclosure-modes.md#fortios-and-fortiadc)
- A Cisco `interface` or `vlan` section read in `strict` needs a new capture when its strict view is missing, because the section was captured in `standard` (also by 1.0.19), or when the view has been released. The read then fails with `configuration strict view expired; take a new capture at offset 0`. Other stored reads follow a mode change without a new capture.
- MCP clients can send `X-NetOps-Disclosure: strict` or the argument `disclosure: "strict"` to read a device in `strict` that the operator set to `standard`. `standard` and other values return `-32602`. [MCP API change declaration](acceptance/api-changes-1.0.19-1.0.20.json)

## Return to 1.0.19

NetOps 1.0.19 refuses state that 1.0.20 has started on, so an upgraded state volume cannot be downgraded. To return to 1.0.19, restart the preserved 1.0.19 project with its original state volume, as described in the quickstart [Rollback](../docs/quickstart-1.0.md#rollback). That instance has no `disclosure` settings and no records written by 1.0.20. MCP clients again receive the wider standard output of 1.0.19. Remove the header `X-NetOps-Disclosure` and the argument `disclosure` from the MCP clients that send them: NetOps 1.0.19 has neither.

NetOps 1.0.19 refuses a `security-modes.json` with the key `disclosure` and ignores the whole file: `admin_gate: warn`, device exceptions and accepted builds are lost, and Admin runs in `enforce` with `config_error`. `mode show` of 1.0.20 warns about such a file. Clearing every `disclosure` setting (the instance value and each device override) makes the modes file readable by 1.0.19; it does not roll back an upgraded state volume. Clear an explicit instance value (`disclosure_source: config` in `mode show`) and each stored device override:

```sh
docker compose exec netops netops mode set --clear-axis disclosure --reason "Return to the default"
docker compose exec netops netops mode set --device NAME --clear-axis disclosure --reason "Return to the instance setting"
```

After clearing, `mode show` reports `disclosure: strict` with `disclosure_source: default`, no device has a `disclosure` key and the warning about NetOps 1.0.19 is gone; `admin_gate`, its device exceptions and the accepted builds are unchanged.

A backup taken in `strict` leaves a small `<snapshot_id>.disclosure` file beside its record; the returned `snapshot_id` already starts with `cfg_`. The backup record itself keeps the 1.0.19 format. [Security modes](../docs/security/security-modes.md#return-to-1019)
