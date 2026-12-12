# Transfer NetOps settings to a new instance

**NetOps 1.0.22 is the bridge release.** It writes and imports schema 1.
The release requirements for 1.0.23 and 1.0.24 include importing schema 1.
Keep your verified release files and use a target at least as new as the exporter.

The export carries the server name and port, audit settings, instance CA
(including any retired CAs), access tokens, delegation grants and the role
settings, inventories, credentials, Auditor suppressions and accepted findings.
The new instance issues a fresh server certificate under the same CA. Clients
can keep their CA, endpoint and tokens. Helper generates a new pseudonym root.

Security modes, exceptions, accepted firmware versions and the Admin approval
mode stay on the source.

**Anyone with both the export and the source `netops-key/state.key` can read
all the secrets in the export.** AES-256-GCM protects the file with a key
derived from the source state key by HKDF-SHA256 with a fresh salt and the
purpose `netops-export-v1`. The export does not contain `state.key`. Keep the
two files separate and use different transfer channels or media.

## Prepare and stop the source

1. Back up the state volume and keep a separate backup of its key directory
   if present. Choose the procedure for your source version.

   - **1.0.20 or earlier** — [Install 1.0.22 from scratch](quickstart-1.0.md)
     and configure it from your original inputs. There is no supported upgrade.
   - **1.0.21** — Follow the [quickstart upgrade procedure](quickstart-1.0.md#upgrade-from-the-previous-release).
     First start converts a restored copy in place in a new project with the
     new Compose file and an empty `netops-key/`. Keep the original for rollback.
   - **1.0.22 onward** — Use export and import for transfers to later releases.
     Follow the import instructions for the target release.

2. The commands below assume a 1.0.22 source and target. Start the source
   with `docker compose up -d --wait` if needed. Back up `netops-key/` separately.
   Record the output of `docker compose exec netops netops mode show` and, if
   Admin is configured, `docker compose exec netops netops admin approval-mode`.
3. Finish all Admin operations, wait for safeguards to clear and resolve every
   device block. Review [Admin recovery and enrollment](admin-configuration.md)
   before using `admin recover` or `admin unblock`. Check that the audit
   receiver has received any queued records.
4. In the source directory, stop NetOps and check readiness. Use the original
   Compose project name if the source uses an explicit one.

```sh
docker compose stop &&
docker compose run --rm -T netops export --check < /dev/null
```

The check reports the number of earlier changes you will no longer be able to
undo. That count alone does not prevent export. If the check refuses the
transfer, resolve every reported problem and repeat the stop and check.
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

Prepare a new directory with the verified 1.0.22 `compose.yaml`, pinned image
and private `.env` as in the [quickstart](quickstart-1.0.md). Match the source
server name and external port. Import preserves both. Make any supported
configuration changes separately after the transfer.

**Choose an unused Compose project name and use it for every target command.**
The supplied file specifies `name: netops`, so changing directories alone can
reuse the source volume. The examples below use `netops-new`. Start with an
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

Back up the new `netops-key/` separately from the new volume. Verify client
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
destroys its copies. Keep the original key directory secure and separate for
emergency access to that volume. Do not run `docker compose down -v` on the
source.

After successful verification, remove the temporary source key copy and the
transfer copies of `netops.export` from both hosts and any transfer media.
Keep the original source key and the target's own key.
