# Encrypted device configuration backups

Each new release must support authentication and restoration of encrypted
device configuration backups written by earlier releases starting with 1.0.22.
Keep the original file, filename and encryption key. Admin can extract the saved
configuration to a private file. Restoring it on a device still requires a supported workflow
and all applicable identity, firmware, completeness and authorization checks.

This release requirement excludes instance state, change journals, undo, snapshots and
history migration. Helper's encrypted FortiADC `config_backup` is a redacted
record. Helper 1.0.23 can read a 1.0.22 backup with `config_read` given its original target
directory, filename, matching target settings and key. It cannot restore
secrets or apply this record to a device.

## Keys and format in 1.0.22 and 1.0.23

Admin takes a 32-byte key as 64 hex digits in `NETOPS_BACKUP_KEY`. Helper reads
32 raw bytes from the private file named by `NETOPS_FORTIADC_BACKUP_KEY_FILE`.
Keep these keys separately from the archives. Neither depends on `state.key`.

Each file contains an authenticated prefix, a 12-byte nonce, AES-256-GCM
ciphertext and a 16-byte tag. The prefix is the associated data. It starts
with the ASCII identifier, a zero byte and a one-byte format version.

| Identifier | Version | Encrypted content |
| --- | --- | --- |
| `NETOPS-FORTIOS-BACKUP` | 2 | Global export |
| `NETOPS-IOS-BACKUP` | 2 | Endpoint and SSH fingerprint line, then running configuration |
| `NETOPS-IOS-XE-BACKUP`, `NETOPS-NXOS-BACKUP` | 1 | Running configuration |
| `NETOPS-EOS-BACKUP` | 1 | JSON metadata line and running configuration |
| `NETOPS-EXOS-BACKUP` | 1 | Saved XML configuration |
| `NETOPS-FABRIC-ENGINE-BACKUP` | 1 | JSON metadata line and available running and startup bytes |
| `NETOPS-JUNOS-BACKUP` | 1 | Hierarchical configuration, including the rescue variant |
| `NETOPS-FORTIADC-HISTORY` | 1 | Helper JSON record version 2 |

FortiOS v2 extends the prefix with a two-byte big-endian length and that
many bytes of JSON binding the serial number, model, firmware version and
build. This identity is visible and authenticated.

## Changing the format

Increment the affected format version for incompatible changes to the
envelope or payload. Keep readers for all versions written since 1.0.22.
Reject unknown versions and authentication failures before releasing any
configuration. Add a fixed synthetic archive and restore test for each new
version. Keep earlier fixtures unchanged.
