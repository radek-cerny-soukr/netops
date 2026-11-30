# NetOps release candidate testing kit

Every pre-publication testing kit carries these instructions as `TESTING-KIT.md`. Their source is `release/TESTING-KIT.md` in the source tree, written with placeholders for the version and the checksums; the kit assembler copies that file into the kit and fills in the candidate version and the SHA-256 values of the kit. The `TESTING-KIT.md` of a kit is that filled-in copy and needs no editing. A kit without this file is not a testing kit.

The kit tests a release candidate prior to the maintainer's release signature. It is separate from the public release: it is signed with a TEST key, and its files must not be published or given to users as the release. Testers follow the quickstart of the candidate (`docs/quickstart-1.0.md`) and use these instructions only where the quickstart refers to the public GitHub release.

## Files of the kit

| File | Purpose |
|---|---|
| `TESTING-KIT.md` | These instructions. |
| `compose.yaml` | Compose file of the candidate, byte-identical to the release file. |
| `env.example` | Template of `.env`; `NETOPS_IMAGE` pins the candidate image index digest. |
| `netops-<VERSION>-manifest.json` | Release manifest of the candidate: version, source commit, image index digest and the digest of each platform. |
| `netops-<VERSION>-linux-amd64.cdx.json`, `netops-<VERSION>-linux-arm64.cdx.json`, `netops-<VERSION>-linux-amd64-grype.json`, `netops-<VERSION>-linux-arm64-grype.json`, `netops-<VERSION>-linux-amd64-gate.json`, `netops-<VERSION>-linux-arm64-gate.json`, `netops-<VERSION>-vulnerability-assessments.json` | SBOMs, scan reports, gate reports and vulnerability assessments of the candidate, as on the release page. Not needed for the installation. |
| `netops-<VERSION>-SHA256SUMS` | Checksum list of the kit. It lists the 10 release files of the candidate above, not itself, `TESTING-KIT.md`, the TEST bundle or the TEST key; in the kit directory `sha256sum -c netops-<VERSION>-SHA256SUMS` prints 10 `OK` lines. The acceptance manifest and reports are added after the acceptance, so the published list is longer. |
| `netops-<VERSION>-SHA256SUMS.test-sigstore.json` | TEST signature bundle of the checksum list. Its name differs from the release bundle `netops-<VERSION>-SHA256SUMS.sigstore.json`, which is created only when the maintainer signs the release. |
| `netops-test-signing.pub` | Public key of the TEST signature. It is not the maintainer's identity. |

The kit holds these 14 files: the 11 release files of the candidate (the 10 listed files and the checksum list), `TESTING-KIT.md`, the TEST bundle and the TEST key.

SHA-256 of the kit files, for the record of the tester: `<SHA256>`.

## Step 5 of the quickstart with the kit

Copy the seven files that the quickstart names under **Pre-publication test kits** (`TESTING-KIT.md`, `compose.yaml`, `env.example`, the manifest, the checksum list, the TEST bundle and the TEST key) into `~/netops` (mode 700) as the quickstart describes under **Files handed to you**, without the download loop. Then run two verifications and record both results.

**1. Test signature (must pass).** Verify the TEST signature and the files of the kit:

```sh
cd ~/netops &&
cosign verify-blob --key netops-test-signing.pub --insecure-ignore-tlog=true \
  --bundle netops-<VERSION>-SHA256SUMS.test-sigstore.json netops-<VERSION>-SHA256SUMS &&
sha256sum -c --ignore-missing netops-<VERSION>-SHA256SUMS
```

Expected: cosign prints `Verified OK` (and a warning that the transparency log is not checked), `sha256sum` prints `OK` for `compose.yaml`, `env.example` and `netops-<VERSION>-manifest.json`, and the block exits with 0. These are the three installation files of the 10 listed files; `--ignore-missing` skips the other seven, which are not copied into `~/netops`. Any other result stops the test: do not continue with step 6 and report the output.

**2. Release signature (cannot pass before the release).** Run the `cosign verify-blob` command of quickstart step 5 unchanged, with the maintainer's certificate identity and issuer. Expected before publication: it fails, because the kit holds no release bundle (`netops-<VERSION>-SHA256SUMS.sigstore.json`), and a TEST signature never satisfies the maintainer's certificate identity. Record its exit code in the report (`step5.release_rc`) and the first line of the error in the private protocol. Do not rename the TEST bundle to the release name. After the release is published, the same command on the files of the GitHub release prints `Verified OK`; this check belongs to the verification of the published release, not to the kit.

## The report of a blind installation

Report every step as it happened, including failures. The report is a JSON file `acceptance-blind-install-<os>-<arch>.json` (for example `acceptance-blind-install-debian-amd64.json`). The report gate (`release/report_gate.py`) refuses a signed acceptance set whose blind installation report lacks a field below or contradicts itself. Values are exact outputs or exit codes, not summaries. Do not include host names, addresses, account names, paths or tokens.

```json
{
  "schema": "netops-acceptance-blind-install/2",
  "candidate_commit": "<40 hex digits of the source commit>",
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
| `step3.new_session.tty`, `step3.new_session.no_tty` | The checks of step 3 (`id -nG`, `docker info`) in a new login session with a terminal (a new login on the console or a new SSH connection with a terminal, in a script for example `ssh -tt <host> '<command>'`) and in a new connection without a terminal (`ssh <host> '<command>'`): exit code, whether `id -nG` lists `docker` (`docker_group`, required for the `docker-group` branch) and the printed Docker Engine version (`null` if none; the field is never left out). An exit code 0 with no printed version is a contradiction. |
| `step5.branch`, `step5.signature`, `step5.rc` | `files-handed` with the kit (`download` only for a published release), `test` for the TEST signature of the kit (`release` for a published release, downloaded or handed over), and the exit code of the verification block (verification 1 with the kit). A download is always verified with the release signature. |
| `step5.release_rc` | Only with the TEST signature: the exit code of verification 2, the release signature. It cannot be 0 with a testing kit. |
| `signature_scope` | Required with the TEST signature: one sentence that says that only the TEST signature was verified. It is published in the release addendum. |
| `step6.branch`, `step6.rc` | `same-host` or `other-machines`, and the exit code of the step 6 commands. |
| `compose.state`, `compose.health` | `State` and `Health` of the `netops` service from `docker compose ps --format json`, recorded separately from the other checks. |
| `healthz.http_code`, `healthz.body` | The HTTP code and the JSON body printed by the `/healthz` command of quickstart step 9. `ok` and `degraded` are HTTP 200, `failed` is HTTP 503. |
| `digest_check` | The block **Check the image that runs** of step 9: `manifest-descriptor` with the platform digest of the signed manifest and the running platform manifest, or `repo-digests` (the documented fallback) with the image index digest. `result` is `MATCH` only if both digests are equal. |
| `selftest` | Optional: the comparison of the optional `netops selftest` command of quickstart step 9 with that step. `netops selftest` prints no passed or failed counts, only the version and the number and names of the MCP tools of each role; the tester counts the comparisons. `passed` and `failed` are the numbers of the four comparisons that matched or differed: `version` equals the candidate version, and the tool counts of `helper`, `auditor` and `admin` equal the numbers of the image that step 9 states (`selftest` reports every role of the image, also with `init --disable-admin`). `tools_listed` is the number that the `tools/list` request of step 9 printed (`jq '.result.tools \| length'`), and `tools_expected` the number that step 9 states for the candidate, counting only the enabled roles (with all roles the sum of the three role counts). `PASS` if and only if no comparison failed, at least one passed and `tools_listed` equals `tools_expected`, for example `{"status": "PASS", "passed": 4, "failed": 0, "tools_listed": 60, "tools_expected": 60}` for 1.0.14 with all roles; otherwise `FAIL`. `NOT RUN` with zero counts when `netops selftest` was not run. |
| `checks` | Exactly the eight checks of the example, each once, as the release signing tool requires them. |
| `audit-without-token` | The check of the audit for the request without the token of quickstart step 9: that request printed `401`; afterwards `audit stats` reports `unauthenticated_rejections` as an object whose `counts.authentication_required` is at least 1 (the refused request is counted, never stored); and `audit export` does not contain the value of the token, checked without putting the token on a command line, for example in bash `docker compose run --rm -T netops audit export < /dev/null > audit-export.jsonl` exits with 0 and then `grep -cF -f <(printf '%s\n' "$NETOPS_TOKEN") audit-export.jsonl` prints `0` (a failed or empty export is not a pass: the export must exit with 0 and the file must contain the audit records). With no match, grep exits with 1: the expected `0` comes with exit code 1, which is not a failure of the check. In a script with `set -e` or `&&`, use `test "$(grep -cF -f <(printf '%s\n' "$NETOPS_TOKEN") audit-export.jsonl)" = 0`, which exits with 0 if and only if grep printed `0`. `PASS` with `rc` 0 if all three hold; record the exit code of `audit stats` as `rc`. |
| `overall` | `PASS` if and only if step 3 (`step3.rc`), the step 5 verification block (`step5.rc`) and step 6 exited with 0, both new sessions exited with 0 and printed the Docker version, `docker_group` is not `false` in either session, `/healthz` returned `ok` with HTTP 200 and the candidate version, Compose reported `running` and `healthy`, the digests match, every check passed and the self-test, if run, did not fail. `step5.release_rc` is not part of this rule; with a testing kit it is never 0. Otherwise `FAIL`. The release addendum shows this result; the number of passed checks is a separate column. |

## Expected results

| Check | Expected result with the kit |
|---|---|
| Test signature and checksums (step 5, verification 1) | `Verified OK`, `OK` for the three installation files in `~/netops`, exit code 0. In the kit directory, `sha256sum -c netops-<VERSION>-SHA256SUMS` prints 10 `OK` lines. |
| Release signature (step 5, verification 2) | Fails before publication: no release bundle in the kit. Recorded with its exit code; not a defect of the candidate. |
| Step 3 in new sessions | `docker info` prints the Engine version, with and without a terminal. For the `docker-group` branch, `id -nG` also lists `docker` in both sessions. |
| Compose | `running`, `healthy`. |
| Release signature in the report | `step5.release_rc` is not 0. |
| `/healthz` | HTTP 200 with `status` `ok` and the candidate version. |
| Running image digest | `MATCH`. |
| Audit without the token (`audit-without-token`) | The request without the token prints `401`, `audit stats` counts it in `unauthenticated_rejections.counts.authentication_required` and `audit export` does not contain the token. |
| Optional self-test | `version` and the tool counts of the three roles as quickstart step 9 states them; `tools/list` returns the number that step 9 states. |
