# NetOps release candidate testing kit

Every pre-publication testing kit carries these instructions as `TESTING-KIT.md`. The kit assembler fills in the candidate version from the source template in `release/TESTING-KIT.md`. The signed checksum list records the SHA-256 of the resulting file.

The kit tests a release candidate prior to the release signature. It is separate from the public release: it is signed with a TEST key, and its files must not be published or given to users as the release. Testers follow the quickstart of the candidate (`docs/quickstart-1.0.md`) and use these instructions only where the quickstart refers to the public GitHub release.

## Files of the kit

| File | Purpose |
|---|---|
| `TESTING-KIT.md` | These instructions. |
| `compose.yaml` | Compose file of the candidate, byte-identical to the release file. |
| `env.example` | Template of `.env`; `NETOPS_IMAGE` pins the candidate image index digest. |
| `netops-<VERSION>-manifest.json` | Release manifest of the candidate: `version`, the source commit `source.commit`, the image index digest `image.index_digest`, the digest of each platform `image.platforms.<arch>.digest` and the scan summary `vulnerability_gate`. |
| `netops-<VERSION>-linux-amd64.cdx.json`, `netops-<VERSION>-linux-arm64.cdx.json`, `netops-<VERSION>-linux-amd64-grype.json`, `netops-<VERSION>-linux-arm64-grype.json`, `netops-<VERSION>-linux-amd64-gate.json`, `netops-<VERSION>-linux-arm64-gate.json`, `netops-<VERSION>-vulnerability-assessments.json` | SBOMs, scan reports, gate reports and vulnerability assessments of the candidate, as on the release page. Not needed for the installation. |
| `acceptance-*.json`, `netops-<VERSION>-acceptance-manifest.json` | Acceptance reports and manifest, included when available during assembly. A kit issued before acceptance can contain no reports. |
| `netops-<VERSION>-SHA256SUMS` | Kit-specific checksum list covering the candidate assets, `TESTING-KIT.md` and every acceptance file included in the kit. Use the list and TEST bundle from the same kit. |
| `netops-<VERSION>-SHA256SUMS.test-sigstore.json` | TEST signature bundle of the checksum list. Its name differs from the release bundle `netops-<VERSION>-SHA256SUMS.sigstore.json`, which is created only when the release is signed. |
| `netops-test-signing.pub` | Public key of the TEST signature. It is not the release signing identity. |

A minor release requires the 12 GitHub Actions reports, `code-review`, `transfer-amd64` and `blind-install-debian-amd64`, while a major release also requires the four local engine regressions and both client reports. Both release types require all extensions declared in the candidate scope.

## Confirm the TEST public key

Use the copy of `netops-test-signing.pub` that you obtained directly from the release maintainer through a trusted channel. If you received the key with the kit, ask the maintainer for the SHA-256 of that file through a separate trusted channel. Run this command in the kit directory before checking the TEST signature:

```sh
sha256sum netops-test-signing.pub
```

Compare all 64 hexadecimal digits in the first field with the digest received through the separate channel. Stop if the values differ or if you cannot establish trust in the key. A digest sent with the kit travels through the same channel as the key.

## Step 5 of the quickstart with the kit

With a kit, this section replaces step 5 of the quickstart: confirm the TEST public key as above, copy the files, run verification 1, check the scan result and run verification 2. Continue with step 6 of the quickstart only for `pass` or `needs-assessment`. Record as `step5.rc` the exit code of verification 1. In the report, this path is `step5.branch` `files-handed` (the kit is handed to you, not downloaded), although it replaces the **Files handed to you** blocks of the quickstart.

Set `SOURCE` to the absolute path of the directory that holds the handed kit, for example `SOURCE="$HOME/netops-files"`, in the shell where you run the blocks. Then run this block to copy the files for this candidate into `~/netops`. The block does not set `SOURCE`; it stops with `Set SOURCE to the kit directory` when it is empty. If `~/netops` already holds `.env`, or a file of the kit is missing, the block stops before copying and names the reason. The copied files get the mode they had in `SOURCE`, limited by the umask; the instance directory (mode 700) keeps them private.

```sh
: "${SOURCE:?Set SOURCE to the kit directory}" &&
mkdir -p -m 700 "$HOME/netops" &&
(
  cd "$HOME/netops" || exit 1
  if test -e .env; then
    echo 'netops: ~/netops already holds .env; nothing copied' >&2
    exit 1
  fi
  chmod 700 . || exit 1
  for f in TESTING-KIT.md compose.yaml env.example netops-<VERSION>-manifest.json netops-<VERSION>-SHA256SUMS netops-<VERSION>-SHA256SUMS.test-sigstore.json netops-test-signing.pub; do
    test -f "$SOURCE/$f" || { echo "netops: $SOURCE/$f is missing; nothing copied" >&2; exit 1; }
  done
  for f in TESTING-KIT.md compose.yaml env.example netops-<VERSION>-manifest.json netops-<VERSION>-SHA256SUMS netops-<VERSION>-SHA256SUMS.test-sigstore.json netops-test-signing.pub; do
    cp "$SOURCE/$f" . || exit 1
  done
)
```

After the copy succeeds, run both verifications and record the results.

**1. Test signature (must pass).** Verify the TEST signature and the files of the kit:

```sh
cd ~/netops &&
cosign verify-blob --key netops-test-signing.pub --insecure-ignore-tlog=true \
  --bundle netops-<VERSION>-SHA256SUMS.test-sigstore.json netops-<VERSION>-SHA256SUMS &&
sha256sum -c --ignore-missing netops-<VERSION>-SHA256SUMS
```

Require `Verified OK` from cosign and an `OK` line from `sha256sum` for each of `compose.yaml`, `env.example`, `netops-<VERSION>-manifest.json` and `TESTING-KIT.md`. The block must exit with 0. The `--ignore-missing` option skips the files left in the kit directory. If a required line is missing or a command fails, stop before step 6 and report the output. cosign also prints `WARNING: Skipping tlog verification is an insecure practice…`; this warning is expected for the TEST signature of the kit, which has no transparency-log entry, and `Verified OK` decides the result.

The checksum list covers the candidate assets, `TESTING-KIT.md` and any acceptance files of the kit, but `~/netops` receives only the files needed for the installation, so verification 1 checks every file of the list that is present in `~/netops`, with `--ignore-missing`. The four files above are the required minimum; any further listed file that is present must also print `OK`. To check the complete kit as well (optional), use the same cosign command in the kit directory and then run `sha256sum -c netops-<VERSION>-SHA256SUMS` there, without `--ignore-missing`. Require an `OK` line for every listed file and for every acceptance report handed over with the kit. A kit issued before the acceptance contains no acceptance reports.

After verification 1, use only `source.commit` from the verified kit manifest for `candidate_commit` in your blind installation report (see [The report of a blind installation](#the-report-of-a-blind-installation)). `jq -r '.source.commit' netops-<VERSION>-manifest.json` prints the 40 hexadecimal digits of the commit. It is the commit the candidate was built from. `jq -r '.vulnerability_gate' netops-<VERSION>-manifest.json` prints the scan summary of the candidate: `pass` (no findings) or `needs-assessment` (findings remain; their written assessments are `netops-<VERSION>-vulnerability-assessments.json` of the kit, covered by the checksum list). If the result is `fail` or `unknown`, do not install the kit and report the value to the release maintainer. Still run verification 2 below to record `step5.release_rc`.

**2. Release signature (cannot pass before the release).** Run the release-signature command with the candidate filenames and the certificate identity and issuer of the release signing workflow, as in quickstart step 5.

```sh
cd ~/netops &&
cosign verify-blob --bundle netops-<VERSION>-SHA256SUMS.sigstore.json \
  --certificate-identity https://github.com/radek-cerny-soukr/netops/.github/workflows/release.yml@refs/tags/v<VERSION> \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com netops-<VERSION>-SHA256SUMS
```

Before publication, expect a nonzero exit code and a first error line that names the missing `netops-<VERSION>-SHA256SUMS.sigstore.json`. With cosign 3.1.4, the first error line is:

```text
Error: reading netops-<VERSION>-SHA256SUMS.sigstore.json: open netops-<VERSION>-SHA256SUMS.sigstore.json: no such file or directory
```

cosign then prints a second line, starting with `error during command execution:`, with the same cause. Record the exit code in the report (`step5.release_rc`) and the first error line in the private protocol. Keep the TEST bundle under its original name. After publication, the same command on the files of the GitHub release prints `Verified OK`.

## The report of a blind installation

Report every step as it happened, including failures. The report is a JSON file `acceptance-blind-install-<os>-<arch>.json` (for example `acceptance-blind-install-debian-amd64.json`). The report gate (`release/report_gate.py`) refuses a signed acceptance set whose blind installation report lacks a field below or contradicts itself. Values are exact outputs or exit codes, not summaries. Do not include host names, addresses, account names, paths or tokens.

Set `rehearsal` to `true` for a pre-candidate rehearsal and `false` for candidate acceptance, as required by the report gate for signed acceptance sets.

```json
{
  "schema": "netops-acceptance-blind-install/2",
  "candidate_commit": "<40 hex digits from source.commit in the verified kit manifest>",
  "candidate_image": "<image index digest sha256:...>",
  "version": "<VERSION>",
  "rehearsal": false,
  "protocol_sha256": "<SHA-256 of the private step-by-step protocol>",
  "host": {"os": "Debian GNU/Linux", "os_version": "13", "architecture": "amd64", "docker_mode": "rootful", "docker_version": "29.10.1"},
  "step3": {
    "branch": "docker-group",
    "rc": 0,
    "new_session": {
      "tty": {"rc": 0, "docker_group": true, "server_version": "29.10.1"},
      "no_tty": {"rc": 0, "docker_group": true, "server_version": "29.10.1"}
    }
  },
  "step5": {"branch": "files-handed", "signature": "test", "rc": 0, "release_rc": 1},
  "step6": {"branch": "same-host", "rc": 0},
  "compose": {"state": "running", "health": "healthy"},
  "healthz": {"http_code": 200, "body": {"status": "ok", "version": "<VERSION>"}},
  "digest_check": {"method": "manifest-descriptor", "expected": "<sha256:...>", "running": "<sha256:...>", "result": "MATCH"},
  "selftest": {"status": "NOT RUN", "passed": 0, "failed": 0, "tools_listed": 0, "tools_expected": 0},
  "checks": [
    {"check": "cosign-verify-blob", "status": "PASS", "rc": 0},
    {"check": "sha256sum-check", "status": "PASS", "rc": 0},
    {"check": "container-healthy", "status": "PASS", "rc": 0},
    {"check": "health-ready", "status": "PASS", "rc": 0},
    {"check": "version-is-candidate", "status": "PASS", "rc": 0},
    {"check": "unauthenticated-401", "status": "PASS", "rc": 0},
    {"check": "mcp-tools-list", "status": "PASS", "rc": 0},
    {"check": "audit-without-token", "status": "PASS", "rc": 0}
  ],
  "overall": "PASS",
  "signature_scope": "TEST signature of the kit; the release signature cannot be verified before publication."
}
```

| Field | What to record |
|---|---|
| `protocol_sha256` | SHA-256 of the private step-by-step protocol of this installation. |
| `host.os`, `host.os_version` | `NAME` and `VERSION_ID` from `/etc/os-release`. |
| `host.architecture` | `amd64` or `arm64`; must match the file name. |
| `host.docker_mode`, `host.docker_version` | `rootful` or `rootless`, and the output of `docker info --format '{{.ServerVersion}}'`. |
| `step3.branch` | The way of quickstart step 3 that was followed: `root`, `docker-group`, `administrator` (Docker set up by the host administrator) or `rootless`. `rootless` if and only if `host.docker_mode` is `rootless`. |
| `step3.rc` | Exit code of the commands of step 3 (for `docker-group`, of `usermod`). |
| `step3.new_session.tty`, `step3.new_session.no_tty` | The checks of step 3 (`id -nG`, `docker info --format '{{.ServerVersion}}'`) in a new login session with a terminal (a new login on the console or a new SSH connection with a terminal, in a script for example `ssh -tt -o ControlPath=none <host> '<command>'`) and in a new connection without a terminal (`ssh -T -o ControlPath=none <host> '<command>'`): exit code, whether `id -nG` lists `docker` (`docker_group`, required for the `docker-group` branch) and the printed Docker Engine version (`null` if none; the field is never left out). An exit code 0 with no printed version is a contradiction. |
| `step5.branch`, `step5.signature`, `step5.rc` | `files-handed` with the kit (`download` only for a published release), `test` for the TEST signature of the kit (`release` for a published release, downloaded or handed over), and the exit code of the verification block (verification 1 with the kit). A download is always verified with the release signature. |
| `step5.release_rc` | Only with the TEST signature: the exit code of verification 2, the release signature. It cannot be 0 with a testing kit. |
| `signature_scope` | Required with the TEST signature: one sentence that says that only the TEST signature was verified. It is published in the release addendum. |
| `step6.branch`, `step6.rc` | `same-host` or `other-machines`, and the exit code of the step 6 commands. |
| `compose.state`, `compose.health` | `State` and `Health` of the `netops` service from `docker compose ps --format json`, recorded separately from the other checks. |
| `healthz.http_code`, `healthz.body` | The HTTP code and the JSON body printed by the `/healthz` command of quickstart step 9. `ok` and `degraded` are HTTP 200, `failed` is HTTP 503. |
| `digest_check` | The block **Check the image that runs** of step 9: `manifest-descriptor` with the platform digest of the signed manifest and the running platform manifest, or `repo-digests` (the documented fallback) with the image index digest. `result` is `MATCH` only if both digests are equal. |
| `selftest` | Optional: the comparison of the optional `netops selftest` command of quickstart step 9 with that step. `netops selftest` prints no passed or failed counts, only the version and the number and names of the MCP tools of each role; the tester counts the comparisons. `passed` and `failed` are the numbers of the four comparisons that matched or differed: `version` equals the candidate version, and the tool counts of `helper`, `auditor` and `admin` equal the numbers of the image that step 9 states (`selftest` reports every role of the image, also with `init --disable-admin`). `tools_listed` is the number that the `tools/list` request of step 9 printed (`jq '.result.tools \| length'`), and `tools_expected` the number that step 9 states for the candidate, counting only the enabled roles (with all roles the sum of the three role counts). From 1.0.22 onward, `PASS` if and only if `failed` is 0, `passed` is 4 and `tools_listed` equals `tools_expected`, which is 66 with all roles or 47 with Admin disabled, for example `{"status": "PASS", "passed": 4, "failed": 0, "tools_listed": 66, "tools_expected": 66}` with all roles; otherwise `FAIL`. `NOT RUN` with zero counts when `netops selftest` was not run. |
| `checks` | Exactly the eight checks of the example, each once, as the release signing tool requires them. |
| `audit-without-token` | The check of the audit for the request without the token of quickstart step 9: that request printed `401`; afterwards `audit stats` reports `unauthenticated_rejections` as an object whose `counts.authentication_required` is at least 1 (the refused request is counted, never stored); and `audit export` does not contain the value of the token, checked without putting the token on a command line, for example in bash `docker compose run --rm -T netops audit export < /dev/null > audit-export.jsonl` exits with 0 and then `grep -cF -f <(printf '%s\n' "$NETOPS_TOKEN") audit-export.jsonl` prints `0` (a failed or empty export is not a pass: the export must exit with 0 and the file must contain the audit records). `audit-export.jsonl` holds the complete audit of the instance: keep it private, do not attach it to the report or the protocol, and delete it after the check (`rm audit-export.jsonl`). With no match, grep exits with 1: the expected `0` comes with exit code 1, which is not a failure of the check. In a script with `set -e` or `&&`, use `test "$(grep -cF -f <(printf '%s\n' "$NETOPS_TOKEN") audit-export.jsonl)" = 0`, which exits with 0 if and only if grep printed `0`. `PASS` with `rc` 0 if all three hold; record the exit code of `audit stats` as `rc`. |
| `overall` | `PASS` if and only if step 3 (`step3.rc`), the step 5 verification block (`step5.rc`) and step 6 exited with 0, both new sessions exited with 0 and printed the Docker version, `docker_group` is not `false` in either session, `/healthz` returned `ok` with HTTP 200 and the candidate version, Compose reported `running` and `healthy`, the digests match, every check passed and the self-test, if run, did not fail. `step5.release_rc` is not part of this rule; with a testing kit it is never 0. Otherwise `FAIL`. The release addendum shows this result; the number of passed checks is a separate column. |

## Expected results

| Check | Expected result with the kit |
|---|---|
| Test signature and checksums (step 5, verification 1) | `Verified OK`, exit code 0 and an `OK` line for each of `compose.yaml`, `env.example`, `netops-<VERSION>-manifest.json` and `TESTING-KIT.md` in `~/netops`. In the kit directory, the full checksum check also covers any included acceptance reports. |
| Release signature (step 5, verification 2) | Fails before publication: no release bundle in the kit. Recorded with its exit code; not a defect of the candidate. |
| Step 3 in new sessions | `docker info` prints the Engine version, with and without a terminal. For the `docker-group` branch, `id -nG` also lists `docker` in both sessions. |
| Compose | `running`, `healthy`. |
| Release signature in the report | `step5.release_rc` is not 0. |
| `/healthz` | HTTP 200 with `status` `ok` and the candidate version. |
| Running image digest | `MATCH`. |
| Audit without the token (`audit-without-token`) | The request without the token prints `401`, `audit stats` counts it in `unauthenticated_rejections.counts.authentication_required` and `audit export` does not contain the token. |
| Optional self-test | `version` and the tool counts of the three roles as quickstart step 9 states them; `tools/list` returns the number that step 9 states. |
