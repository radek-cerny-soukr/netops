NetOps 1.0.15 is a maintenance release following NetOps 1.0.14. It updates installation documentation and release tooling. Product features and the MCP API are unchanged.

## Changes in 1.0.15

- Quickstart step 5 adds a shared preparation block and commands to copy files supplied with the release or pre-publication test kit into `~/netops`, verify the signature and check the checksums of the three installation files. [Quickstart step 5](../docs/quickstart-1.0.md#5-download-and-verify-the-release)
- The historical Python 3.14.10 vulnerability assessments specify their scope within NetOps 1.0.5 through 1.0.12.
- The release tooling recognizes `netops-client-acceptance/1` as the approved MCP client check set for 1.0.15. Each client acceptance report records the UTC date of its own run. The report gate requires a valid `YYYY-MM-DD` calendar date, and the release addendum displays the reported date.

See the [changelog](../CHANGELOG.md) and the [MCP API declaration](acceptance/api-changes-1.0.14-1.0.15.json).

## Upgrade

Upgrade from the immediately preceding release. Back up the 1.0.14 instance, install 1.0.15 cleanly in a new directory, restore the backup and verify the restored instance. Finish open Admin operations with `admin recover` before the backup and take a fresh preview for each change after the upgrade. For the upgrade from 1.0.14 to 1.0.15, no re-enrollment is required because the Admin enrollment binding inputs are unchanged. See the [upgrade procedure](../docs/quickstart-1.0.md#upgrade-from-the-previous-release).

## Known limitations

The [verified platform support](../docs/verified-support.md) and the [known limitations of NetOps 1.0.14](notes-1.0.14.md#known-limitations) describe the device scope and limitations that carry forward.

## Acceptance

Acceptance checks the candidate build, installation by following the quickstart with the pre-publication test kit, and upgrade from 1.0.14 using the [MCP API declaration](acceptance/api-changes-1.0.14-1.0.15.json). MCP client acceptance checks Codex CLI and Claude Code over HTTPS. The signed checksum list `netops-1.0.15-SHA256SUMS` covers the release acceptance reports (`acceptance-*.json`). See [release verification and acceptance](../docs/testing-1.0.md#release-verification-and-acceptance).
