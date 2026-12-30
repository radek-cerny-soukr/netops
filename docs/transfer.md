# Transfer NetOps settings to a new instance

NetOps requires a **clean installation**. In-place upgrades are unsupported. Backward compatibility for MCP, the API, configuration and stored state is not guaranteed. To [transfer data](#prepare-and-stop-the-source), stop the immediately preceding version, export its data and import it into the empty new installation before its first start.

Export from **NetOps 1.0.30** and import the schema 1 file into an empty
**NetOps 1.0.31** installation. NetOps 1.0.31 refuses earlier state volumes.
Keep the verified release files for both versions.

The export carries the server name and port, audit settings, instance CA
(including any retired CAs), access tokens, delegation grants and the role
settings, inventories, credentials, Auditor suppressions and accepted findings.
The new instance issues a fresh server certificate under the same CA. Clients
can keep their CA, endpoint and tokens. Helper generates a new pseudonym root.

Security modes, exceptions, accepted firmware versions and the Admin approval
mode stay on the source. After transferring to NetOps 1.0.31, generate a new
preview for each pending FortiOS change and review it before approval.

**Anyone with both the export and the source `netops-key/state.key` can read
all the secrets in the export.** AES-256-GCM protects the file with a key
derived from the source state key by HKDF-SHA256 with a fresh salt and the
purpose `netops-export-v1`. The export does not contain `state.key`. Keep the
two files separate and use different transfer channels or media.

## Transfer from 1.0.30 to 1.0.31

NetOps 1.0.31 is a clean installation as well: an in-place upgrade of a 1.0.30
state volume is not supported and not tested. Transfer the data instead:

1. Stop NetOps 1.0.30 with its state intact and export it as described in
   [Prepare and stop the source](#prepare-and-stop-the-source) and
   [Export and copy the files](#export-and-copy-the-files).
2. Prepare an empty 1.0.31 installation and run the import with `--check`, then
   without it, before the first start as described in
   [Import before the first start](#import-before-the-first-start).
3. Read the import summary. It lists the Admin devices that wait for enrollment.
4. Start the target and [verify it](#start-and-verify-the-target): reads,
   identity and support status of each device, then enroll each listed Admin
   device again by hand.

Enrollment stays on the source. You can [roll back](quickstart-1.0.md#rollback) before the first change on the target.
Before rolling back, stop the target and save its records with `netops audit export`.
Restart the unchanged source with its original image, volume, key and release files. The source cannot undo changes made by the target.

### Platform IDs

The import maps every platform ID through the single platform table of the
release: an accepted alias becomes its canonical ID, for example `extreme_exos`
becomes `exos` and `voss` becomes `fabric_engine`. A value that is neither a
platform ID nor an alias of one, including an empty value, refuses the whole
import before anything is written; the refusal names the role, the record and
the field. The 1.0.30 schema allows no missing or empty platform value. These
fields are mapped:

| Role | Field | Canonical ID |
|---|---|---|
| Helper | `inventory.devices[].platform` | inventory platform, for example `exos` |
| Auditor | `inventory.devices[].platform`, also in each delegated profile | inventory platform, for example `fabric_engine` |
| Auditor | `catalog` | public Auditor ID: `fabric-engine` becomes `fabric_engine` |
| Admin | `config.devices[].platform` | Admin platform; it also selects the enrollment option |

Nothing else is a platform ID and nothing else is mapped: Auditor rule IDs
(`fabric-engine.*`) in suppressions and accepted findings, Admin profile names
(`exos-*`, `fabric-engine-*`), device names and every other value travel
unchanged. Exports since 1.0.25 write the canonical IDs.

### Enroll Admin devices again by hand

No enrollment travels with the export, so Admin refuses changes on every
imported device until it is enrolled on the new instance. The import summary
lists these devices. Nothing approves an enrollment automatically: review each
device, then run `netops admin enroll` with the option printed by the import.
Admin refuses its changes with `enrollment_required` until the enrollment
succeeds.

With identical inputs, all 946 enrollment bindings matched 1.0.30 and all
461 profile fingerprints stayed the same. The transfer excludes enrollments.
After importing into the clean 1.0.31 installation, re-enroll every imported
Admin device with `admin enroll`. In the [previous transfer
from 1.0.29 to 1.0.30](../release/notes-1.0.30.md#upgrade), all 461 Admin
profile fingerprints matched, including the 209 profiles moved to the Cisco plugin.

## Prepare and stop the source

1. For a transfer to NetOps 1.0.31, export from NetOps 1.0.30 only. From an older
   version, first move to 1.0.30:

   - **1.0.20 or earlier** — First configure a clean 1.0.22 instance from your
     original inputs, then [transfer to 1.0.23](../release/notes-1.0.23.md#upgrade).
   - **1.0.21** — Start a restored copy with 1.0.22 using its release
     instructions, then [transfer that copy to 1.0.23](../release/notes-1.0.23.md#upgrade). Keep the original volume.
   - **1.0.22** — [Transfer to 1.0.23](../release/notes-1.0.23.md#upgrade) first.
   - **1.0.23** — [Transfer to 1.0.24](../release/notes-1.0.24.md#upgrade) first.
   - **1.0.24** — [Transfer to 1.0.25](../release/notes-1.0.25.md#upgrade) first.
   - **1.0.25** — [Transfer to 1.0.26](../release/notes-1.0.26.md#upgrade) first.
   - **1.0.26** — [Transfer to 1.0.27](../release/notes-1.0.27.md#upgrade) first.
   - **1.0.27** — [Transfer to 1.0.28](../release/notes-1.0.28.md#upgrade) first.
   - **1.0.28** — [Transfer to 1.0.29](../release/notes-1.0.29.md#upgrade) first.
   - **1.0.29** — [Transfer to 1.0.30](../release/notes-1.0.30.md#upgrade) first.
   - **1.0.30** — Once you reach this version, stop it and export as described below.

2. The export commands below run on the 1.0.30 source and the import commands on
   the 1.0.31 target. Use the original Compose project name if the source uses
   an explicit one. Start the source with `docker compose up -d --wait` if
   needed.
3. Finish all Admin operations, wait for safeguards to clear and check that the
   audit receiver has received any queued records. Before stopping the source,
   record the output of `docker compose exec netops netops mode show`
   and, if Admin is configured,
   `docker compose exec netops netops admin approval-mode`.
4. In the source directory, stop NetOps:

   ```sh
   docker compose stop
   ```

   After stopping the source, record the output of
   `docker compose run --rm -T netops audit pending`. The gateway audit stays on the source.
   Then back up the state volume, and separately the directory `netops-key/`.
   With rootful Docker the key file belongs to root. Copy it as described in
   [Back up the state key](quickstart-1.0.md#back-up-the-state-key).
5. Check readiness:

   ```sh
   docker compose run --rm -T netops export --check < /dev/null
   ```

   If the check names an interrupted operation or a device block, including the
   states `unknown` and `revert-failed`, resolve it with the instance stopped: run
   `admin recover`, check the device and then run `admin unblock`. Review
   [Admin recovery](admin-configuration.md#interrupted-or-unknown-admin-operation)
   before using them.

The check reports the number of earlier changes you will no longer be able to
undo. That count alone does not prevent export. If the check refuses the
transfer, resolve every reported problem and repeat the check until it prints
`Ready to export`.
Keep the source stopped and unchanged from here on. Later edits will be missing
from the target.

## Export and copy the files

Use a fresh filename in a private directory. The shell opens the output file
even if the export fails. Continue only on exit status zero.

```sh
umask 077
docker compose run --rm -T netops export < /dev/null > netops.export &&
sha256sum netops.export
```

Record the SHA-256 printed on standard error and compare it with the file
digest. Keep standard error separate from the binary output. The digest helps
detect copying errors. Import authenticates the file.

- Copy `netops.export` to the new instance directory.
- Separately copy the **source** `netops-key/state.key` into a temporary
  private directory such as `$HOME/source-key/` on the target host. Use mode
  0700 for the directory and 0600 for the file. Keep this copy outside both
  the new state volume and the new `netops-key/`.

With rootful Docker the key file belongs to root. Copy it through the container,
from the source directory:

```sh
mkdir -m 700 "$HOME/source-key" &&
(umask 077; docker compose run --rm -T --entrypoint cat netops \
  /etc/netops-key/state.key < /dev/null > "$HOME/source-key/state.key")
```

Then move this directory to the target host over a private channel.

### Transfer the configuration backup keys separately

The export excludes both [configuration backup keys](backup-format.md) and
the archives they protect. Keep each key separate from its archives during
transfer. The new instance's `state.key` cannot open these backups.

- **Admin** — Copy the backup directory with its original filenames. Supply
  the original `NETOPS_BACKUP_KEY` (64 hex digits) through the private
  environment used by the backup and restore commands.
- **Helper** — If FortiADC history is enabled, check the container path in
  `NETOPS_FORTIADC_BACKUP_KEY_FILE`. The [documented location](helper-configuration.md)
  is `/var/lib/netops/helper/fortiadc-backup.key` inside the source
  `netops-state` volume. The operator provisions this file separately from
  `configure helper`. Exporting the inventory and vault leaves it behind.
  With the source stopped, use your private volume backup tooling to copy
  just the key file to secure storage. Preserve all 32 raw bytes. Do not
  encode them or append a newline. If you mounted the key separately,
  transfer the original file from that mount.

## Import before the first start

Prepare a new directory with the verified 1.0.31 `compose.yaml`, pinned image
and private `.env` as in the [quickstart](quickstart-1.0.md). Match the source
server name and external port. Import preserves both. Make any supported
configuration changes separately after the transfer.

**Choose an unused Compose project name and use it for every target command.**
The supplied file specifies `name: netops`, so changing directories alone can
reuse the source volume. The examples below use `netops-new`. Other guides write
their commands without `-p`. To use them in the target directory unchanged, add
the line `COMPOSE_PROJECT_NAME=netops-new` to the target `.env` and do not set
this variable in the shell, because the shell value wins. Start with an
empty state volume and an empty `netops-key/`. **Do not run `netops init`.**

```sh
mkdir -m 700 netops-key &&
docker compose -p netops-new pull --quiet &&
sha256sum netops.export
```

If the key directory already exists, confirm that it is empty before continuing.
Compare the digest with the source. Mount only the temporary source key
directory read-only and check the file first. Keep `z` on SELinux hosts
so Docker labels this dedicated directory for container access.

```sh
docker compose -p netops-new run --rm -T \
  -v "$HOME/source-key:/run/netops-source-key:ro,z" netops import \
  --source-key /run/netops-source-key/state.key --check < netops.export
```

The check writes neither state nor a key. Review the summary and SHA-256,
then repeat without `--check`.

```sh
docker compose -p netops-new run --rm -T \
  -v "$HOME/source-key:/run/netops-source-key:ro,z" netops import \
  --source-key /run/netops-source-key/state.key < netops.export
```

The export carries configuration and access credentials, including the
instance CA with its key, access tokens and Auditor delegations. It does not
carry snapshots, findings history, undo of earlier changes, the gateway audit
or the Admin journal. Configuration backups and their keys are not part of the
export. Transfer older backups separately from the instance export. Keep each
backup key separate from the archives it protects.

Save the list of Admin devices awaiting enrollment. Import seals the private
data with the target's own key. If interrupted during initialization, keep
the source and export intact. Retry in a fresh project with an empty volume
and key directory. Never remove the source volume to clear a target error.

**After import and before starting Helper**, install the FortiADC key at
the chosen path in the new volume or restore its private mount. Set the
file owner to UID and GID `51001:51001`, set mode `0600`, and set
`NETOPS_FORTIADC_BACKUP_KEY_FILE` in the target `.env` to the container
path. Verify the size and compare the files privately without printing
their contents. Keep the original encrypted records separately with their
target directories and filenames under `helper/config-history`. To read an
old backup, restore that record under the same target directory with matching
target settings and verify it using `config_read`.

## Start and verify the target

```sh
docker compose -p netops-new up -d --wait &&
docker compose -p netops-new ps
```

Back up the new `netops-key/` separately from the new volume. After the first
start, check the target version in the `instance_start` audit record. Verify client
access and audit delivery. **Return to the old instance only before the first
change on the new one.** Stop the target before restarting the source.
The new instance cannot undo changes made by the old instance.

- Before making changes, compare `docker compose -p netops-new exec netops netops mode show`
  and, if applicable, `docker compose -p netops-new exec netops netops admin approval-mode`
  with the source. The defaults are `strict` for disclosure and `enforce` for
  both the Admin firmware gate and host approval. Review any exceptions and
  accepted firmware versions before deciding which to reinstate.
- Verify Helper reads. Re-enroll each listed Admin device while it is idle.
  Follow the [enrollment instructions](admin-configuration.md) for the option
  printed by import. For FortiOS, replace the example subnet with an unused
  probe subnet and run
  `docker compose -p netops-new exec netops netops admin enroll --device firewall-a --probe 192.0.2.252/30`.
  If you also need the FortiSwitch one-shot scope, run enrollment separately
  with `--oneshot` in place of `--probe` and its value. Admin refuses changes
  until enrollment succeeds.
- Take fresh configuration snapshots and establish new Helper baselines.
  The old snapshots and Helper baselines stay on the source. Auditor imports
  accepted findings for the main and
  delegated profiles, without the original runs or findings history.
  Run a new Auditor collection for each device, for example
  `docker compose -p netops-new exec netops netops auditor collect --device firewall-a --json`.
  Verify the suppressions and accepted findings against the new results.

## Retain records and remove temporary copies

**Keep the old state volume for the full retention period of the gateway
audit (`gateway/audit/`) and the Admin journal (`admin/operations.jsonl` and
`admin/changes/`).** Import does not copy these records. Deleting the volume
destroys its copies. With syslog audit, delivered records are no longer in
`gateway/audit/`: keep the receiver archive for the retention period as well.
Keep the original key directory secure and separate for emergency access to
that volume. Do not run `docker compose down -v` on the
source.

After successful verification, remove the temporary source key copy and the
transfer copies of `netops.export` from both hosts and any transfer media.
Keep the original source key and the target's own key.
