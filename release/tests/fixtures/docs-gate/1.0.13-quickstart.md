## Upgrade from the previous release

**Recommended procedure: install NetOps 1.0.13 cleanly in a new directory and restore into it the backup of NetOps 1.0.12, the immediately preceding release.** A skip over a release and a downgrade are not supported: the product refuses state of any other product version or state schema. An older instance is upgraded release by release with the guide of each release.

The procedure has three blocks and a check: back up the 1.0.12 instance (block B2), install 1.0.13 cleanly (download and verify, prepare), restore the backup into it (block R2) and verify. The 1.0.12 instance, its directory and its state volume stay unchanged for a [rollback](#rollback). The new instance keeps the server name, port, CA, token, role configuration, data and audit of the backup; MCP clients keep their configuration, token and CA file. No manual state migration is required. The syslog audit format is unchanged, so a receiver configured for 1.0.12 stays as it is.

No inventory or credential changes are required for existing targets. Keep the existing `host_key` (the OpenSSH public key matching `host_key_fingerprint`) for FortiOS and FortiADC devices in Helper and Admin and for FortiOS devices in Auditor. For the upgrade from 1.0.12 to 1.0.13, re-enroll every Admin device (`admin enroll`) before making changes with Admin. Password SSH authentication tries `password` and then keyboard-interactive; OTP/MFA and repeated password prompts are refused. Helper SSH connections to FortiOS and FortiADC start at least five seconds apart per target; this is automatic. A stored page of a paged `ssh_read` or `schema_read` does not survive the restart; restart such a read at offset 0. The [1.0.13 release notes](../release/notes-1.0.13.md#changes-in-1013) list the changes.

Run the blocks of this section in order in one shell; they use the variables that the following block sets. The variable blocks B1 under [Back up state](#back-up-state) and R1 under [Restore state](#restore-state) are not part of this sequence: they set `BACKUP_FILE` to another file. The backup block B2 and the restore and check blocks R2 and R3 are part of it.

Docker lists the project and the directory of every NetOps instance on the host, also stopped ones:

```sh
docker ps -a --filter label=com.docker.compose.service=netops --format '{{.Label "com.docker.compose.project"}} {{.Label "com.docker.compose.project.working_dir"}} {{.Status}}'
```

The line of the 1.0.12 instance gives `OLD_INSTANCE` (directory) and `SOURCE_PROJECT` (project) below; its `version` check in [Before the upgrade](#before-the-upgrade) must print `1.0.12`.

If the 1.0.12 instance is the one that the 1.0.12 quickstart installs, in `~/netops` with the default project `netops`, run the following block unchanged. Otherwise change only the values that apply:

- `OLD_INSTANCE`: the directory of the 1.0.12 instance, if it is not `~/netops`.
- `SOURCE_PROJECT`: the project name of the 1.0.12 instance, if it uses another one through `-p` or `COMPOSE_PROJECT_NAME`.
- `NEW_RELEASE` and `NEW_INSTANCE`: only if you want other directories than `~/netops-1.0.13-release` and `~/netops-1.0.13`; use absolute paths of directories that do not exist yet.
- `BACKUP_DIR`: only if you want the backup somewhere other than `~/netops-backup`; use another absolute path.
- `RESTORED_PROJECT`: only if `netops-1013` is already used by an existing project or volume; use another valid Compose project name that no existing project or volume uses, because the restore needs an empty volume. The listing above shows only projects with containers; `docker volume ls` lists the state volume `netops-1013_netops-state` also of a project without containers.

The 1.0.13 instance gets the new project `netops-1013` in the new directory `~/netops-1.0.13`; see [Explicit project names](#explicit-project-names). The following blocks use only these variables; where this section names `~/netops-1.0.13-release`, `~/netops-1.0.13` or `~/netops-backup`, or says that a command prints `netops-1013`, read your value instead. `umask 077` keeps the files that the following blocks create private, including `netops-ca.pem` in [Verify the upgrade](#verify-the-upgrade). In a new shell, run this block again before you continue:

```sh
umask 077
OLD_INSTANCE="$HOME/netops"
SOURCE_COMPOSE="$OLD_INSTANCE/compose.yaml"
SOURCE_PROJECT=netops
NEW_RELEASE="$HOME/netops-1.0.13-release"
NEW_INSTANCE="$HOME/netops-1.0.13"
RESTORED_COMPOSE="$NEW_INSTANCE/compose.yaml"
RESTORED_PROJECT=netops-1013
BACKUP_DIR="$HOME/netops-backup"
BACKUP_FILE="$BACKUP_DIR/netops-1.0.12-state.tar"
mkdir -p -m 700 "$BACKUP_DIR"
```

