# Qualification of the single NetOps image

Build production once. The separate tester starts FROM that exact image digest, adds hash-locked test tools in its own environment and verifies active engine bytes against the installed wheel. Application files and production dependencies are not rebuilt or replaced.

Use the source commit recorded in the verified release manifest. Set `NETOPS_IMAGE` to its complete ghcr image reference with `@sha256:...` and `CANDIDATE_COMMIT` to its source commit. Run the commands from that source checkout. The Dockerfile-specific ignore file admits test sources without changing the production build context.

Device qualification records the model, firmware, account and operation exercised. Label fixture tests and replays separately from live checks against an independent device read. A virtual device can exercise protocol and configuration behavior. Physical PoE, DOM and forwarding each require measurement on the relevant hardware. See [verified platform support](verified-support.md#live-verification-of-netops-1012).

Reports must be written to persistent bind mounts: a tmpfs disappears when the container exits, so it cannot be recovered with docker cp afterwards. The qualification parent is private; only the individual mounted report directories permit the tester UID to write.

Paste the whole block into Bash 4.3 or later on Linux. Use a separate working directory for each qualification.

```bash
(
set -e
set +m
: "${NETOPS_IMAGE:?Set the verified complete image digest reference}"
: "${CANDIDATE_COMMIT:?Set the verified source commit}"
umask 077
mkdir -p qualification
chmod 0700 qualification
docker build --build-arg NETOPS_TEST_IMAGE="$NETOPS_IMAGE" -f release/engine-regression.Dockerfile -t netops-engine-tests .
roles=(core helper auditor admin-1 admin-2 admin-3 admin-4 admin-5 admin-6)
cpus=$(nproc)
mem_slots=$(awk '/^MemAvailable:/ {print int($2 / 2097152)}' /proc/meminfo)
slots=$((cpus / 2))
if (( mem_slots < slots )); then slots=$mem_slots; fi
if (( slots < 1 )); then slots=1; fi

prefix="netops-engine-$(< /proc/sys/kernel/random/uuid)"
names=()
for role in "${roles[@]}"; do
    : > "qualification/$role.exit"
done
interrupt() {
    trap '' INT TERM HUP
    # A worker may still be starting its container when the signal arrives.
    while (( ${#names[@]} )); do
        docker rm -f "${names[@]}" >/dev/null 2>&1 || :
        [ -n "$(jobs -pr)" ] || break
        sleep 0.2
    done
    wait
    exit 130
}
trap interrupt INT TERM HUP

run_role() {
    # Let the parent remove the container and wait for docker run to return.
    trap '' INT TERM HUP
    local role=$1 reports report status=0
    case "$role" in
        admin-*) reports=qualification/admin-shards; report="$role.json" ;;
        *) reports="qualification/$role"; report=engine-report.json ;;
    esac
    mkdir -p "$reports"
    chmod 0777 "$reports"
    docker run --rm --name "$prefix-$role" --network none --read-only --cap-drop ALL --security-opt no-new-privileges --memory 2g --cpus 2 --tmpfs /tmp:rw,nosuid,nodev,exec,size=512m,mode=1777 --tmpfs /pytmp:rw,nosuid,nodev,exec,size=2g,mode=1777 --mount "type=bind,source=$PWD/$reports,target=/reports" netops-engine-tests --role "$role" --candidate-commit "$CANDIDATE_COMMIT" --candidate-image "${NETOPS_IMAGE#*@}" --output "/reports/$report" > "qualification/$role.log" 2>&1 || status=$?
    printf '%s\n' "$status" > "qualification/$role.exit"
}

for role in "${roles[@]}"; do
    while (( $(jobs -pr | wc -l) >= slots )); do wait -n || :; done
    names+=("$prefix-$role")
    run_role "$role" &
done
wait
trap - INT TERM HUP
for role in "${roles[@]}"; do
    test "$(< "qualification/$role.exit")" = 0 || exit 1
done
mkdir -p qualification/admin
python3 -B release/merge_admin_reports.py qualification/admin-shards --candidate-commit "$CANDIDATE_COMMIT" --candidate-image "${NETOPS_IMAGE#*@}" --architecture amd64 --output-dir qualification/admin
)
```

The subshell runs up to nine roles in parallel. Each role writes its own log and exit status to `qualification/<role>.log` and `qualification/<role>.exit`. A failed role leaves the other roles running and prevents the Admin merge. A failed role, a missing variable or a failed merge returns a nonzero status without closing the interactive shell. Ctrl+C removes the test containers started by this run.

The Admin role runs as six shards (`--role admin-1` to `--role admin-6`). `release/merge_admin_reports.py` accepts only a directory that holds exactly `admin-1.json` to `admin-6.json`, checks each shard and writes `acceptance-engine-amd64-admin.json` with `admin_shards` for the signed checksum list of a `major` release. A report of `--role admin` has no `admin_shards` and is refused for a candidate.

The Admin suite needs more than 512 MiB in `/pytmp`. With a 512 MiB test tmpfs it ends with `ENOSPC` and the qualification fails, so the command above gives `/pytmp` 2 GiB. Pages written to a tmpfs count against the memory limit of the container (`--memory 2g`). After the build, the block allows one concurrent role per two CPUs reported by `nproc` and per 2 GiB of available memory (`MemAvailable` in `/proc/meminfo`). It uses the smaller count, rounded down, with a minimum of one. Allow up to 2 GiB per running role, including its tmpfs pages, plus memory for Docker and the build.

Preserve logs, exit codes and reports on every outcome. For a release candidate, the regression runs once outside GitHub Actions on an amd64 host, with `NETOPS_IMAGE` set to the exact candidate index digest, so the tester starts FROM the amd64 image of that index; the reports record the candidate commit and that digest. A report from another candidate, rebuild or architecture is not replacement evidence.

The engine regression runs only `components/<role>/tests`. The product contract tests in `tests/v1` (for example the FortiADC F1 contract `test_fortiadc_f1_contract.py`) form the installed-image unit test layer. The production image does not carry them: the stage `test` of the `Dockerfile` copies them as `/opt/netops/tests` into a test image built on top of the tested production image. Only the production image is published. CI checks the layer order. For the unit suite, `release/cumulative_regression.py` requires all production layers first in order and at least one additional layer. GitHub Actions runs the layer split by module into eight parallel shards (in every run, also a manual one, the redaction floor corpus and the window boundaries also into disjoint parts when the tested tree supports them, `SPLIT_MODULES` in `release/unit_shards.py`, so that all four processes of every shard stay busy), each shard in the test image: on amd64 in `ci.yml` (runner `ubuntu-24.04`, on every push and pull request, on the production image built from the tested commit) and on arm64 in the candidate workflow `candidate.yml` (runner `ubuntu-24.04-arm`, on the arm64 image that the candidate build pushed, pulled by its digest). For a candidate both runs test the candidate commit; the amd64 run does not use the pushed amd64 digest. Qualification outside GitHub Actions builds the test image from the source checkout of the release on the production image `$NETOPS_IMAGE` (the path `/opt/netops/tests` exists only in the test image, neither in the production image nor in a source checkout) and runs the whole layer in it with the following commands; both must exit with status 0:

```sh
docker build --target test --build-context "runtime=docker-image://$NETOPS_IMAGE" --iidfile qualification/test-image.iid .
docker run --rm --network none --read-only --tmpfs /tmp:rw,nosuid,nodev,noexec,size=64m --cap-drop ALL --security-opt no-new-privileges --user 51000:51000 --entrypoint python "$(cat qualification/test-image.iid)" -B -m unittest discover -s /opt/netops/tests -v > qualification/unit.log 2>&1
```

When running Helper modules in parallel outside `engine_regression.py`, use a separate `TMPDIR` for each process. Standalone target locks share the temporary directory and can cause `TargetBusy` across tests. Helper tests that start a fresh interpreter under a fixed deadline can reuse the parent’s bytecode via `tests/support/child_bytecode.py` and `-X pycache_prefix` without extending that deadline.

Run both test layers during qualification. A regression caught only by a `tests/v1` contract test is invisible in the engine reports. Only a `major` release requires the four local amd64 reports for signing (`engine-amd64-core`, `engine-amd64-helper`, `engine-amd64-auditor` and `engine-amd64-admin`). On arm64, coverage comes from the build selftest, the installed-image unit tests and the runtime acceptance checks in the candidate workflow.

Current root source gates verify the shared product metadata and Core dependency boundary; installed-image tests verify executable/runtime behavior. Run the root source gates in the git source checkout (they read the tracked file list): `python3 -B release/check_source.py` prints `source_gate=PASS` and exits 0, or names each violation, prints `source_gate=FAIL` and exits nonzero. There is no test-disposition exclusion mechanism. Any skipped or deselected test rejects the engine report, even if pytest exits successfully. Failures, errors and empty collections also reject it. A missing prerequisite must be supplied and the test executed. Test support fixtures are not installed or deployed. Fake SSH fixtures need executable test tmpfs; production tmpfs stays noexec.

The installed-image unit test layer runs in GitHub Actions once per architecture (amd64 in `ci.yml`, arm64 in `candidate.yml`) and the engine regression runs once on the amd64 candidate image outside GitHub Actions. Neither layer is repeated by hand on each operating system. The platform layer is the blind installation on Debian amd64 and the transfer from the pinned preceding release on amd64 (for 1.0.31 from 1.0.30); both are required for a `minor` and a `major` release. The blind installations on Fedora amd64 and Debian arm64 are optional: they are required only when the `scope` of the acceptance manifest selects them (`blind-install-fedora-amd64`, `blind-install-debian-arm64`), and a selected installation must pass. Before 1.0.24 the installations on Debian amd64 and Fedora amd64 were both required. An installation checks the signature and checksums, container health and readiness, the candidate version, the refusal without the token (401), the MCP tool list and the audit count of the refused call; the transfer exports from the pinned preceding release, imports into the candidate, starts it twice and checks the new Admin enrollment, the roles and the restore of an older backup (steps `source`, `export`, `import`, `start1`, `enroll`, `roles`, `restore`, `start2`, `artifacts`, `cleanup`). The measured hosts and Docker modes are listed in [verified support](verified-support.md#host-and-client-qualification-by-release). `release/acceptance/nonroot_operator.sh` and, on Fedora Server, `release/acceptance/selinux_negative.sh` are targeted checks, not separate signing rows. Public reports contain sanitized result summaries only; private raw evidence remains outside release assets.


The tester provides a synthetic root-owned 0600 file so the nonroot Helper permission-refusal test always has a real foreign-owner target. Test processes of the engine regression run as the user of the test image, UID 51999. The filesystem askpass and memory-observation failure cases exercise their explicit platform branches with module-local platform dependencies; they do not change the interpreter-wide platform or claim native macOS execution. POSIX sockets, processes and refusal/cleanup behavior are real.

The five deliberately failing sandbox cases are fixture inputs under each engine's tests/support/sandbox_violations.py. The driver explicitly runs every case in a child pytest and checks its JUnit report for the exact case names and expected safety refusals. They are executed negative inputs, not skipped normal tests. A missing case, unexpected failure, skip, setup error or missing refusal rejects the driver. The child JUnit report is written below the test temporary directory `/pytmp`, so the tmpfs of the command above discards it. When retained child reports are needed, use the following variant for that role instead of its original run command. It uses a private host directory in place of the test tmpfs; no second run is required:

```sh
role=core
umask 077
mkdir -p qualification
chmod 0700 qualification
mkdir -p "qualification/$role" "qualification/$role-pytmp"
chmod 0777 "qualification/$role" "qualification/$role-pytmp"
docker run --rm --network none --read-only --cap-drop ALL --security-opt no-new-privileges --memory 2g --cpus 2 --tmpfs /tmp:rw,nosuid,nodev,exec,size=512m,mode=1777 --mount "type=bind,source=$PWD/qualification/$role-pytmp,target=/pytmp" --mount "type=bind,source=$PWD/qualification/$role,target=/reports" netops-engine-tests --role "$role" --candidate-commit "$CANDIDATE_COMMIT" --candidate-image "${NETOPS_IMAGE#*@}" --output /reports/engine-report.json > "qualification/$role-detail.log" 2>&1
engine_user="$(docker image inspect -f '{{.Config.User}}' netops-engine-tests)"
docker run --rm --network none --read-only --user "$engine_user" --entrypoint sh -v "$PWD/qualification/$role-pytmp:/pytmp:ro" netops-engine-tests -c 'set -e; list=$(find /pytmp -name "*.xml"); test -n "$list"; find /pytmp -name "*.xml" -exec head -c 1 {} + > /dev/null; printf "%s\n" "$list"'
```

The retained files are owned by the account that runs the engine tests, the user of the test image (UID 51999, for every role in the commands above). The test directories below `/pytmp` are private to it, so the example reads them through a container running as the same account (`engine_user`) with a read-only mount, and opens every XML report it lists; another UID, such as 51000, cannot enter them. Read or copy the reports as that account rather than changing their ownership.


Source privacy checks hexadecimal and Unicode escapes in every supported text format, including malformed JSON. Excessive nesting fails closed. No path, directory or test file is exempt.

## Configuration failure boundaries

Configuration diagnostics classify a failure at its known source. An unclassified exception is an operational failure; it does not prove that the supplied JSON schema is wrong. Diagnostics never print an unknown exception message, JSON document, document key, credential reference or file path supplied in the input.

| Source reached by configure | Classification and public diagnostic |
|---|---|
| Declared container user, instance lock, state version and product version | Existing fixed operator-access or state-compatibility message. |
| Private-file type/link, owner, mode, size, concurrent change or length check in files.check_regular/read_private | A fixed operational marker on the same ValueError, preserving its existing type and text. |
| Parent audit-preflight refusal or unsupported internal workflow metadata | A fixed operational marker on the same ValueError. The audit refusal is identical for configure, offline Admin workflows and Auditor import-snapshot/import-policy. Other Auditor commands do not use this import preflight. |
| Reading stdin; bootstrap capabilities, UID/groups/environment; opening or closing state; temporary directory creation, publish, fsync, cleanup or output | If no narrower known marker is available, a fixed operational message instructs inspection of private state and audit. PermissionError has a fixed access/ownership message. No diagnostic claims that a failed write left the state unchanged. |
| JSON syntax | Fixed text with integer line and column only; no JSONDecodeError.msg or doc. |
| JSON decoding, duplicate keys, nonfinite constants, number or nesting limit | Fixed input reason, selected only within the input parser. Existing supported JSON encodings and accepted input values are preserved. |
| Size/envelope, notification input, syslog host/port and supplied public CA validation | Fixed typed input message. Invalid public CA bytes, missing BasicConstraints and invalid types identify ca_pem without echoing it. |
| Core vault/inventory, Helper/Auditor section and Admin configuration validation | Existing allowlisted field/reason metadata or the fixed Helper-section guidance. Device list positions are integers; aliases and credential names are not displayed. Only an explicit exception cause carries metadata through a wrapper. |
| Mixed loader codes read, regular, owner, private-mode, single-link and policy | Neutral prefix: Role configuration could not be loaded. These existing codes can represent input limits, invalid policy or storage faults; diagnostics do not invent a more specific cause. Library exception types, messages, validation and I/O remain unchanged. |
| Installed Auditor catalogue, structural runtime errors and other unclassified configure exceptions | Fixed operational fallback; no claim that the user's document is invalid. |
| Auditor policy import validation versus storage | Invalid policy content has a fixed input refusal. OSError from reading the staged policy follows the existing fixed private-storage refusal, preserving cleanup and create-only publication. Import refusals use the same no-automatic-retry suffix. |
| Saved Admin notification file absent | Fixed prerequisite: supply notification_topic for setup or restore the private notification file. Absence alone does not prove first setup. |
| Saved Admin notification file unreadable, unsafe or malformed | Fixed private-state diagnostic. It does not request a first setup or echo the stored contents. |

Tests exercise CLI output and unchanged role files, real private-file refusals, parser positives and negatives, neutral loader codes and untrusted markers. The CLI suite checks equal operational and audit diagnostics for configure, Admin workflows and Auditor imports. Maintainer QA also runs an image-level check with the actual default container UID and actual demoted gateway UID: denying audit storage must refuse all three role configurations, Admin doctor and an Auditor import before stdin or staging. A unit identity fixture or failed harness is not evidence for actual isolation.

Admin configure measures its existing serialized config bytes against the engine's CONFIG_MAX_BYTES before writing the same bytes. Exactly the existing byte limit remains accepted; one extra byte has a fixed config size diagnostic. Admin file reads keep a neutral loader reason and its parser uses the fixed config JSON reason.

The startup output check scans the exact token bytes in private initialization, startup and container-log captures. It rejects unreadable captures, invalid token files and empty captures. A container log may be empty only after successful log capture and an explicit allowance for that file; it is still scanned. The report records the number of allowed empty captures. This check does not detect tokens transformed by encoding or split across lines. Tokens are never passed as command arguments to the checker.

The platform runner records each suite and cleanup command exit status and validates every required report before returning success. Missing or extra reports, candidate binding mismatches, failed checks, inconsistent summaries and failed restart or cleanup commands make the run fail. The release type and the acceptance manifest’s `scope` determine the exact set of reports required for signing.

The release documentation is completed in this order: the candidate workflow builds the candidate while the description of its acceptance (placeholder `acceptance-X.Y.Z`) and the release date in the heading of its changelog section (placeholder `release-date`) are still open, and refuses every other placeholder (`release/placeholder_gate.py --candidate`). After the acceptance of the candidate digests, the acceptance as it was run and the release date are written into the documentation without a rebuild, in a later commit that changes only documentation; the release manifest, the acceptance reports and the signed checksum list keep the source commit and image digests of the candidate. The signing tool then checks the Markdown of that source checkout (`-SourceDir`) like `release/placeholder_gate.py` without `--candidate` and refuses to sign while any placeholder is open.

The red-team startup-stop check exercises the operator path on the same container and nonempty local audit: normal stop, start, restart followed immediately by stop, and restoration. It requires clean exit codes, preserved audit prefixes through restoration, instance_stop as the last stopped-state record and the same container, image, CA and token. This ordinary timing test complements separate controlled startup-barrier checks; it does not deterministically select the instant before the signal handler is installed.

The audit test of a maximum-cardinality record proves that the event loop keeps running while the record is redacted: redaction waits for a loop heartbeat and the test requires that it arrived. It does not require a minimum number of heartbeat samples. The number of samples within one record depends on the speed and load of the test host; a minimum of five samples at a 0.01 s interval failed in 14 of 32 runs on one host while the loop was not blocked. With redaction moved back onto the event loop the test fails in every run.

The Helper proxy contract test requires mode 0755 or 0775 of `netops_helper/proxy.py` in the tested tree and, in a git checkout, index mode 100755. The engine regression image copies the checkout without `.git`, so it prints `index_mode_check=skipped reason=not a git repository` and checks the file mode, which git set from the index at checkout. No 1.0 deliverable depends on this mode: the production image sets every application file to 0644 and loads the proxy as a module.

## Retained source and branch-coverage checks

The shared-product source gate checks tracked files from the sealed clean candidate checkout. It is not a scanner for untracked workstation files or a comparison of staged blobs with a dirty working tree. All public source and release assets still require their privacy checks.

The live privacy edge cases of the former mixed repository gate run in the current source-gate test module. The canonical candidate check measures all four suites directly with `NETOPS_REQUIRE_RUNTIME_TESTS=1 NETOPS_EXCEPT_COVERAGE=1 python3 -B tests/test_release_gate.py` without `--quick`. Its three independent except/else coverage controls remain in `tests/test_release_gate.py`. They require the hash-locked pytest and coverage tools in the separate QA environment, NETOPS_REQUIRE_RUNTIME_TESTS=1 and NETOPS_EXCEPT_COVERAGE=1. Missing prerequisites are errors. Before a release, run those controls and measure all four engines against the recorded module and component floors. Keep the raw component logs and JSON using scripts/except_branch_coverage.py --log-dir and --json; do not lower floors or use report-only to accept a release. A single serial pytest session per engine takes hours (Admin about 3.5 to 5 hours); `--jobs N` (or `NETOPS_EXCEPT_COVERAGE_JOBS=N`) runs the test modules of an engine in up to N concurrent pytest processes, each with its own short TMPDIR and HOME, combines their coverage data and lists the failed tests of all processes; modules with a fixed subprocess timeout run afterwards, one at a time. Measure the engines one at a time as separate steps, for example `scripts/except_branch_coverage.py netops-admin --jobs 6 --log-dir <dir> --json <file>`, rather than all four in one run. Measuring `netops-core` also runs the Helper and Admin suites; plugin results are reused only within one invocation. These controls are maintainer QA outside the release test layers; they are not a signing requirement.

The component measurement runs each engine suite under coverage with subprocess measurement. The data files of all test processes and the pytest temporary directories are written below `/tmp` and combined there, so the 512 MiB `/tmp` of the engine regression command is not enough: the measurement then fails with `sqlite3.OperationalError: database or disk is full`. Run the three controls from the engine regression image with an exec tmpfs of 8 GiB as `/tmp`. Pages written to a tmpfs count against the memory limit of the container, so the limit must exceed the tmpfs size:

```sh
docker run --rm --network none --read-only --cap-drop ALL --security-opt no-new-privileges --memory 10g --tmpfs /tmp:rw,nosuid,nodev,exec,size=8g,mode=1777 -e NETOPS_EXCEPT_COVERAGE=1 -w /repo --entrypoint /testenv/bin/python netops-engine-tests -B -m pytest -p no:cacheprovider tests/test_release_gate.py
```

Without a CPU limit the three controls take about 11 minutes on an amd64 workstation; limited to two CPUs (`--cpus 2`) they did not finish within 15 minutes.

For saved runs, keep the `.coverage.*` shards from successful full suites in `RAW/netops-core/`, `RAW/netops-helper/`, `RAW/netops-admin/` and `RAW/netops-auditor/`. Preserve the measured source paths. Helper and Admin must each measure their own package and limit Core measurement to `netops_core/plugins/`. The Auditor must also measure `netops_core` for `netops_core/ssh_collection.py`. Set `PYTHONPATH` to the measured source directories so that subprocesses of the tests are counted.

Assemble the shards before checking the recorded floors. The parent of `DIR` must exist, and `DIR` itself must not exist, even as an empty directory.

```sh
python3 -B scripts/assemble_except_coverage.py RAW DIR
NETOPS_EXCEPT_COVERAGE=1 python3 -B scripts/except_branch_coverage.py --check-coverage-dir DIR --json branches.json
```

Assembly requires shards from all four suites. It combines Core, Helper and Admin shards in `DIR/netops-core/` and preserves separate directories for the other three suites. Core plugin coverage includes both Helper and Admin. Omitting the Admin contribution from Core lowers Core plugin coverage and can fail the plugin floor.

The except-branch coverage check records each floor as a whole percentage, rounded down from the measured value, and fails only a result below it. Results such as 228 of 235 or 335 of 352 covered branches therefore pass. This tolerance is intended.

One product packages the root MIT LICENSE. The component source copies are checked during release review; no automated duplicate-copy mutation gate is claimed. Current workflow action references are reviewed for immutable SHA pins. Automated future-unpin mutations, a source Markdown link resolver and the historical parent-alias case remain follow-up QA work. The current source privacy gate does not resolve Markdown links or anchors. Release review checks the actual installation instructions and changed relative links and anchors; this is not a claim that every historical documentation resolver test is active.

## Source checkout problems

### Build behind TLS inspection

If a proxy or firewall decrypts TLS, the package downloads in `docker build` fail. The production `Dockerfile` stops in its first step with `TLS: server certificate not trusted` from `apk`, followed by `ERROR: Not continuing due to stale/unavailable repositories.`; a pip step prints `ERROR: Could not find a version that satisfies the requirement <package>==<version> (from versions: none)`. Both Dockerfiles accept a CA bundle that contains the inspection CA as the optional BuildKit secret `extra_ca`. On a Debian or Ubuntu host that trusts the inspection CA, pass the system bundle:

```sh
docker build --secret id=extra_ca,src=/etc/ssl/certs/ca-certificates.crt --build-arg SOURCE_DATE_EPOCH="$(git log -1 --format=%ct)" .
docker build --secret id=extra_ca,src=/etc/ssl/certs/ca-certificates.crt --build-arg NETOPS_TEST_IMAGE="$NETOPS_IMAGE" -f release/engine-regression.Dockerfile -t netops-engine-tests .
```

The bundle is appended to the image's own bundle in a temporary directory only while a download step runs; no image layer contains it. Without the secret both builds run the same commands as before. The wheel built with the secret is byte-identical to the wheel built without it from the same commit. Do not run two builds of the same Dockerfile at the same time, one with and one without the secret: BuildKit runs identical concurrent steps once and does not distinguish them by the secret, so one of the builds can fail with the download error above.

### Long paths in a Windows source checkout

Some test fixture paths are up to 256 characters long relative to the repository root, and some tests use absolute paths. On Windows, clone into a short root directory, for example `C:\src\netops`, with `git clone -c core.longpaths=true`. Whether long paths work also depends on the system long path setting.

### Seal refused in a checkout made under umask 0002

The seal of the private collector captures, `release/acceptance/process_profile_seal.py --directory … --age-dir …`, reads the recipient list `release/acceptance/process_profile_recipients.txt` and refuses it when the file is writable by group or others; it then prints `{"schema": "netops-process-profile-seal-status/1", "sealed": false, "reason": "seal-refused"}` and exits 1. git and tar create files according to the umask, so a checkout or an extracted source archive made under `umask 0002`, the default for user accounts on Ubuntu, has this file with mode 664. The release itself seals in the candidate workflow on the GitHub runner; a run of the seal from your own checkout needs the group and other write bits removed:

```sh
stat -c %a release/acceptance/process_profile_recipients.txt
chmod go-w release/acceptance/process_profile_recipients.txt
stat -c %a release/acceptance/process_profile_recipients.txt
```

The first `stat` prints `664` in such a checkout, the second `644`. Alternatively make the checkout under `umask 022`. The source tests of the seal copy the file into a private test directory, so they pass under either umask.

### Release tooling tests outside GitHub Actions

The root CI tooling job runs `python3 -B scripts/golden_meta.py --check` to verify fixture lengths and SHA-256 digests. It checks the configurations listed in `components/netops-admin/tests/golden_meta.py` under `golden/` and the captures under `fixtures/fabric_engine_exec/` in the same test directory. After intentional changes to these fixtures, run the script with `--write` and review the updated metadata.

For the backup archives in `components/netops-admin/tests/fixtures/backup-1.0.22/`, run `pytest components/netops-admin/tests/test_backup_format.py`. This test checks restoration of each original archive and rejection of an unknown version or a damaged authentication tag.

The CI workflow `ci.yml` runs the repository tests in `tests` and the tests in `release/tests`, `release/acceptance/tests` and `release/sign/tests` as one job per directory, except that `release/sign/tests` is split across two jobs, on the `ubuntu-24.04` runner with Python 3.15.3 and the locked SBOM validation tooling from `release/requirements-sbom.lock`. `release/tests/test_workflow_calls.py` executes the run block of the workflow step "Run the tests of this tooling directory" in `ci.yml` unchanged, so it needs what the runner provides to that block: Bash, `xargs -P`, `nproc` and `sed`. That step runs only on the `ubuntu-24.04` runner and is not changed for other hosts. `release/tests/test_compose_config.py` needs the Docker Compose CLI plugin (`docker compose version`), not a Docker daemon. Test shims that wrap a system command, such as the `mktemp` shim of `release/acceptance/tests/test_nonroot_operator.py`, call the command found on `PATH` and do not assume its location. The `transfer` job also runs the backup restore test `release/acceptance/tests/test_transfer_restore.py` in the installed product image as root; a skipped test fails the job.

## Release verification and acceptance

The [device checks](verified-support.md#device-checks-in-netops-1031) describe
individual Helper reads on a development build. For release acceptance, verify
the signed reports against the candidate image digests. The transfer test
covers Cisco IOS, IOS XE and NX-OS in Helper, Auditor and Admin. It checks
export and import into a clean installation. Admin devices need fresh
enrollment after import.

A release is the signed checksum list together with the assets it covers. From 1.0.22 the release signing workflow `.github/workflows/release.yml` signs the checksum list in GitHub Actions on the release tag (keyless Sigstore, identity of the workflow), after the acceptance and after it has checked the release files again; releases before 1.0.22 carry the maintainer's personal signature. A candidate branch, digest, build or CI run without that signature is not a release.

- **Signature:** verify the signed `netops-1.0.31-SHA256SUMS` with its Sigstore bundle `netops-1.0.31-SHA256SUMS.sigstore.json`, certificate identity `https://github.com/radek-cerny-soukr/netops/.github/workflows/release.yml@refs/tags/v1.0.31`, OIDC issuer `https://token.actions.githubusercontent.com` ([quickstart step 5](quickstart-1.0.md#5-download-and-verify-the-release)). Releases before 1.0.22: certificate identity `325383355+radek-cerny-soukr@users.noreply.github.com`, OIDC issuer `https://github.com/login/oauth`.
- **Build provenance:** from 1.0.22 GitHub Actions attests the build provenance of every asset in the signed checksum list (signer workflow `release.yml`, source ref of the release tag) and of the image index (signer workflow `candidate.yml`, source commit of the release manifest); `gh attestation verify` checks both, as [quickstart step 5](quickstart-1.0.md#5-download-and-verify-the-release) shows.
- **Covered assets:** `compose.yaml`, `env.example`, the release manifest (image index and per-architecture digests), the acceptance manifest, the per-architecture SBOMs, vulnerability scans and scan gate results, the vulnerability assessments and the acceptance reports (`acceptance-*.json`). The signed checksum list itself is the complete list of covered files.
- **Build once:** every release candidate is built once in GitHub Actions and the same digests are tested, accepted and published without a rebuild. The wheel inside the image is built with `SOURCE_DATE_EPOCH` set to the time of the source commit (`git log -1 --format=%ct`), so two builds of the same commit produce a byte-identical wheel; the Dockerfile refuses to build the wheel without it.
- **Building behind TLS inspection:** if a proxy or firewall decrypts TLS (for example FortiGate deep inspection), `docker build` stops at the first download: `apk` prints `TLS: server certificate not trusted` and `ERROR: Not continuing due to stale/unavailable repositories.`, and pip prints `ERROR: Could not find a version that satisfies the requirement <package>==<version> (from versions: none)`. Pass a CA bundle that contains the inspection CA as a BuildKit secret, for example the system bundle of a Debian or Ubuntu host that trusts that CA: `docker build --secret id=extra_ca,src=/etc/ssl/certs/ca-certificates.crt --build-arg SOURCE_DATE_EPOCH="$(git log -1 --format=%ct)" .` The file is added to the image's own bundle only while the download steps run and is not stored in any image layer. Without the secret the build runs the same commands as before, and with or without it the wheel is byte-identical. The tester image of [Qualification](testing-1.0.md) accepts the same secret; see [Source checkout problems](testing-1.0.md#source-checkout-problems).
- **Vulnerabilities.** Each architecture is scanned. A Critical finding marked `fixed` by Grype always blocks release. A fixable High finding also blocks release unless a written assessment documents an unreleased fix. For Alpine packages, the assessment must cover the affected architecture and the pinned Alpine branch's main index must confirm the fix is unavailable for that architecture. The gate fetches the index over HTTPS and records its timestamp and SHA-256. For other packages, the assessment must include evidence and a check date no more than 14 days old. Every other finding requires a written assessment (`netops-1.0.31-vulnerability-assessments.json`). The signed checksum list covers the scan results and vulnerability assessments for the released image. The digests of the latest release are rescanned daily against its assessments.
- **Acceptance of 1.0.31:** This `minor` release requires 15 reports (12 GitHub Actions reports, code review, transfer and blind installation on Debian amd64). A `major` release requires 21, adding both MCP client reports and the four local engine reports. Use [Acceptance before signing](../release/README.md#acceptance-before-signing) and the acceptance manifest’s `scope` to identify any additional reports. Verify the manifest and all required reports against the signed `netops-1.0.31-SHA256SUMS` list. See the [release notes](../release/notes-1.0.31.md) for the changes under test.
- **Acceptance of 1.0.30:** Verify the acceptance reports against the signed `netops-1.0.30-SHA256SUMS` list. See the [release notes](../release/notes-1.0.30.md).
- **Acceptance of 1.0.29:** Verify the acceptance reports against the signed `netops-1.0.29-SHA256SUMS` list. See the [release notes](../release/notes-1.0.29.md).
- **Acceptance of 1.0.28:** Verify the acceptance reports against the signed `netops-1.0.28-SHA256SUMS` list. See the [release notes](../release/notes-1.0.28.md).
- **Acceptance of 1.0.22:** The [release notes](../release/notes-1.0.22.md) describe the changes under test. The signed checksum list `netops-1.0.22-SHA256SUMS` covers the required acceptance reports (`acceptance-*.json`). Each MCP client report records its own UTC run date.
- **Acceptance of 1.0.21:** The [release notes](https://github.com/radek-cerny-soukr/netops/blob/v1.0.22/release/notes-1.0.21.md) describe the changes under test. The signed checksum list `netops-1.0.21-SHA256SUMS` covers the required acceptance reports (`acceptance-*.json`). Each MCP client report records its own UTC run date.
- **Acceptance of 1.0.20:** The [release notes](https://github.com/radek-cerny-soukr/netops/blob/v1.0.22/release/notes-1.0.20.md) describe the changes under test. The signed checksum list `netops-1.0.20-SHA256SUMS` covers the required acceptance reports (`acceptance-*.json`). Each MCP client report records its own UTC run date.
- **Acceptance of 1.0.19:** The [release notes](https://github.com/radek-cerny-soukr/netops/blob/v1.0.22/release/notes-1.0.19.md) describe the changes under test. The signed checksum list `netops-1.0.19-SHA256SUMS` covers the required acceptance reports (`acceptance-*.json`). Each MCP client report records its own UTC run date.
- **Acceptance of 1.0.18:** the [release notes](https://github.com/radek-cerny-soukr/netops/blob/v1.0.22/release/notes-1.0.18.md) describe the changes under test. The signed checksum list `netops-1.0.18-SHA256SUMS` covers the acceptance reports (`acceptance-*.json`). Each MCP client report records its own UTC run date.
- **Acceptance of 1.0.17:** the [release notes](https://github.com/radek-cerny-soukr/netops/blob/v1.0.22/release/notes-1.0.17.md) describe the changes under test. The signed checksum list `netops-1.0.17-SHA256SUMS` covers the acceptance reports (`acceptance-*.json`). Each MCP client report records its own UTC run date.
- **Acceptance of 1.0.16:** the [release notes](https://github.com/radek-cerny-soukr/netops/blob/v1.0.22/release/notes-1.0.16.md) describe the changes under test. The signed checksum list `netops-1.0.16-SHA256SUMS` covers the acceptance reports (`acceptance-*.json`). Each MCP client report records its own UTC run date.
- **Acceptance of 1.0.15:** the [release notes](https://github.com/radek-cerny-soukr/netops/blob/v1.0.22/release/notes-1.0.15.md#acceptance) describe the checks. The signed checksum list `netops-1.0.15-SHA256SUMS` covers the acceptance reports (`acceptance-*.json`). Each MCP client report records its own UTC run date.
- **Acceptance of 1.0.14:** its results are the acceptance reports (`acceptance-*.json`) covered by the signed checksum list `netops-1.0.14-SHA256SUMS`; the [release notes](https://github.com/radek-cerny-soukr/netops/blob/v1.0.22/release/notes-1.0.14.md#acceptance) describe the changes under test and the required checks, and the maintainer signs only a release whose required reports pass.
- **Acceptance of 1.0.13:** the acceptance ran on 2026-11-24 on the release candidate image, before the maintainer signed the release, and passed; the same image was published as the 1.0.13 image. It is proportional to the change, and the [release notes](https://github.com/radek-cerny-soukr/netops/blob/v1.0.22/release/notes-1.0.13.md#acceptance) describe the changes under test and the required checks. Codex CLI 0.172.0 and Claude Code 2.1.331 each passed the MCP client acceptance with 99/99 checks; the [post-release update of the release notes](https://github.com/radek-cerny-soukr/netops/blob/v1.0.22/release/notes-1.0.13.md#post-release-update-2026-11-24) records the result. The results are the acceptance reports (`acceptance-*.json`) covered by the signed checksum list of the 1.0.13 release. Releases up to and including 1.0.21, with their tags and assets, are no longer publicly available on GitHub, so these reports cannot be downloaded there; the maintainer signs only a release whose required reports pass. The acceptance of 1.0.12 is described in its [release notes](https://github.com/radek-cerny-soukr/netops/blob/v1.0.22/release/notes-1.0.12.md#acceptance).

Use the image digest from the release manifest and the configuration files covered by the same signed checksum list. Qualification from a source checkout is described in [Qualification](testing-1.0.md).
