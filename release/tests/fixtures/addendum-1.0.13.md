## Acceptance results

Generated from the signed acceptance reports of NetOps 1.0.13: the reports (`acceptance-*.json`) listed in `netops-1.0.13-acceptance-manifest.json` and covered by the signed checksum list `netops-1.0.13-SHA256SUMS`, assets of this release.

The acceptance ran on the release candidate image before the maintainer signed the release checksum list on 2026-11-24 (UTC). The published 1.0.13 image is that image: source commit `fa791af30eae5dd732cb26f54139f5e69499d3b7`, image index digest `sha256:d604f31c6d40df77ee6bc546209113f841cc75c1ed4466ec2e73721f2f546a20`.

These 1.0.13 reports precede the structured blind installation fields and the image probe reports that the acceptance of later releases records.

Overall result: PASS. All 26 reports passed.

### MCP clients

| Client | Version | Platform | Result | Checks passed |
|---|---|---|---|---|
| Codex CLI | 0.172.0 | Debian GNU/Linux 13 (trixie) amd64 | PASS | 99/99 |
| Claude Code | 2.1.331 | Debian GNU/Linux 13 (trixie) amd64 | PASS | 99/99 |

Each client ran the check set `netops-client-acceptance/1` against the image index digest above.

### Acceptance reports

| Report | Result | Checks passed | Detail |
|---|---|---|---|
| `acceptance-actions-amd64-blackbox.json` | PASS | 14/14 |  |
| `acceptance-actions-amd64-device.json` | PASS | 6/6 |  |
| `acceptance-actions-amd64-engine-admin.json` | PASS | 1/1 | 6165 passed |
| `acceptance-actions-amd64-engine-auditor.json` | PASS | 1/1 | 2642 passed |
| `acceptance-actions-amd64-engine-core.json` | PASS | 1/1 | 1618 passed |
| `acceptance-actions-amd64-engine-helper.json` | PASS | 1/1 | 12686 passed |
| `acceptance-actions-amd64-failclosed.json` | PASS | 1/1 |  |
| `acceptance-actions-amd64-redteam.json` | PASS | 10/10 |  |
| `acceptance-actions-amd64-syslog.json` | PASS | 2/2 |  |
| `acceptance-actions-amd64-token-output.json` | PASS | 1/1 |  |
| `acceptance-actions-arm64-blackbox.json` | PASS | 14/14 |  |
| `acceptance-actions-arm64-device.json` | PASS | 6/6 |  |
| `acceptance-actions-arm64-engine-admin.json` | PASS | 1/1 | 6165 passed |
| `acceptance-actions-arm64-engine-auditor.json` | PASS | 1/1 | 2642 passed |
| `acceptance-actions-arm64-engine-core.json` | PASS | 1/1 | 1618 passed |
| `acceptance-actions-arm64-engine-helper.json` | PASS | 1/1 | 12686 passed |
| `acceptance-actions-arm64-failclosed.json` | PASS | 1/1 |  |
| `acceptance-actions-arm64-redteam.json` | PASS | 10/10 |  |
| `acceptance-actions-arm64-syslog.json` | PASS | 2/2 |  |
| `acceptance-actions-arm64-token-output.json` | PASS | 1/1 |  |
| `acceptance-blind-install-debian-amd64.json` | PASS | 8/8 |  |
| `acceptance-blind-install-fedora-amd64.json` | PASS | 8/8 |  |
| `acceptance-blind-upgrade-amd64.json` | PASS | 6/6 | from 1.0.12 |
| `acceptance-claude-code-e2e.json` | PASS | 99/99 |  |
| `acceptance-code-review.json` | PASS | 2/2 |  |
| `acceptance-codex-cli-e2e.json` | PASS | 99/99 |  |

Signature scope recorded in the reports:

- `acceptance-blind-install-debian-amd64.json`: Offline TEST signature only; no release signature. Release signature verification not run because the release and its keyless signature are not published.
- `acceptance-blind-install-fedora-amd64.json`: Offline TEST signature only; no release signature. Release signature verification not run because the release and its keyless signature are not published.
