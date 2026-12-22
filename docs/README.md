# NetOps documentation

## Installation and operation

- [Quickstart](quickstart-1.0.md) covers verified installation, HTTPS client setup and device enrollment.
- [Backup and restore](quickstart-1.0.md#back-up-and-restore-state) covers the state volume and recovery checks.
- [Upgrade and rollback](quickstart-1.0.md#upgrade-from-the-previous-release) covers moving an existing instance to the current release.

## Roles and tools

- [Helper configuration](helper-configuration.md) covers inventory, credentials, reads and snapshots.
- [Helper tools](../components/netops-helper/docs/tools.md) lists read, diagnostic and history operations.
- [Intent checks](helper-configuration.md#intent-check-netops-check-intent) covers plans, exit codes and notifications.
- [Auditor configuration](../components/netops-auditor/docs/configuration.md) covers collection profiles and stored findings.
- [Auditor collection channels](../components/netops-auditor/docs/channels.md) describes the supported collection paths.
- [Auditor tools](../components/netops-auditor/docs/tools.md) covers delegated collection, findings and FortiADC snapshots.
- [Admin configuration](admin-configuration.md) covers enrollment, safeguards, approval and undo.
- [Admin tools](admin-configuration.md#mcp-tools) lists the available MCP operations.

## Platforms and limits

- [Supported platforms](../README.md#supported-platforms) shows Helper, Auditor and Admin by platform with the tested firmware.
- [Verified platform support](verified-support.md) records host, firmware and operation-level qualification.
- [Compatibility boundaries](compatibility-boundaries.md) explains evidence levels and operational limits.

## Security

- [Security policy](../SECURITY.md) explains how to report vulnerabilities, what to do when a secret leaks and which release it applies to.
- [Architecture](architecture-1.0.md) covers role isolation, HTTPS trust, access tokens and audit.
- [Device accounts and roles](account-model.md) lists the permissions required for each role.
- [CIS Docker Benchmark mapping](security/cis-docker-benchmark.md) describes how the deployment maps to the benchmark.
- [Secret classes](security/secret-classes.md) defines what the standard redaction hides: only the values of a closed list of secret classes, never network information.
- [Redaction versions](security/redaction-versions.md) explains how snapshots, caches and plans name the redaction they were written with.
- [Security modes](security/security-modes.md) explains the operator settings `admin_gate` and `disclosure`, their audit and the MCP request header.
- [Disclosure modes](security/disclosure-modes.md) describes what the default `strict` mode shows per platform and read, compared with `standard`.

## Releases and verification

- [Release notes](../release/notes-1.0.24.md) describe NetOps 1.0.24.
- [Release verification](testing-1.0.md#release-verification-and-acceptance) explains what the signature covers.
- [Qualification](testing-1.0.md) explains how to test from a checkout of the release commit.
- [Changelog](../CHANGELOG.md) lists release changes.
- [Changelog archive](changelog-archive.md) preserves earlier changelog entries.
- [Release history](release-history.md) collects release summaries and dated verification records.

## Troubleshooting

- [Troubleshooting by symptom](troubleshooting-by-symptom.md) maps network symptoms to Helper calls and explains their limits.
- [Source checkout problems](testing-1.0.md#source-checkout-problems) covers build and test setup problems.
