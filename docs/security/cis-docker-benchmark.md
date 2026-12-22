# CIS Docker Benchmark map

NetOps maps the [CIS Docker Benchmark v1.6.0](https://www.cisecurity.org/benchmark/docker) to its container image and to the Compose deployment it ships. This is a self-assessment with evidence, not a certification.

Evidence sources:

- `docker-bench-security` v1.6.1 (commit `ba0b402ea56aafbb9a56f09cc13ee629160c58b6`, implements CIS Docker Benchmark v1.6.0), run by `release/acceptance/cis_bench.sh` against a NetOps instance started with the shipped `compose.yaml` on Debian 13 amd64 with Docker Engine 29.9.1 from the official Docker repository. The script runs it twice: once without filters (`cis-all`) and once limited to the image and runtime checks of the NetOps container (`-c container_images,container_runtime -i netops`, `cis-netops`). The filtered run is the evidence for sections 4 and 5.
- The release acceptance suites in `release/acceptance/` (`redteam.py`, `blackbox.py`, `failclosed.py`), run in GitHub Actions on both architectures for every candidate.

Sections 1 to 3 cover the host and the Docker daemon. They are the operator's responsibility and outside the image; the relevant recommendations are listed at the end. Sections 4 and 5 are mapped item by item.

## Section 4 — container images and build file

| Item | Result | Evidence or justification |
|---|---|---|
| 4.1 User for the container | PASS (justified) | The image and Compose start the container as UID 0 (`USER 0:0`, `user: "0:0"`). A short bootstrap prepares state permissions with a minimal capability set, then runs the gateway and the Helper, Auditor and Admin roles as UID/GID 51000–51003 with all capability sets empty and `NoNewPrivs` set (`redteam.py` `process-profile`). The health launcher switches to 51000:51000 before loading the CLI (see 5.4). |
| 4.2 Trusted base images | PASS (manual) | Official `python:3.15.3-alpine3.24` image pinned by digest in the `Dockerfile`. |
| 4.3 Unnecessary packages | PASS (manual) | Pinned Alpine packages include `openssh-client-common`, `openssh-client-default` and `openssh-keygen`; `pip`, the Python packages that the product never imports (`authlib`, `websockets`, `watchfiles`), IDLE/Tk and the command line scripts of the libraries are removed from the production image. The production image carries no tests: the `tests/v1` unit tests are in a separate test image (stage `test` of the `Dockerfile`, built on top of the tested production image and never published), in which CI and the candidate workflow run them with `python -m unittest`. Kept on purpose: busybox (`/bin/sh`), `rich` and `pygments` (fastmcp logs exceptions as rich tracebacks), and `apk-tools` and `ensurepip`, because the engine regression builds its tester from the exact production image. The SBOM lists every OS and Python package. |
| 4.4 Scanned and rebuilt | PASS (manual) | Every candidate is scanned on both architectures (Grype, `release/scan_gate.py`). A Critical finding marked `fixed` by Grype always blocks release. A fixable High finding also blocks release unless a written assessment documents an unreleased fix. For Alpine packages, the assessment must cover the affected architecture and the pinned Alpine branch's main index must confirm the fix is unavailable for that architecture. The gate fetches the index over HTTPS and records its timestamp and SHA-256. For other packages, the assessment must include evidence and a check date no more than 14 days old. Every finding, of any severity, needs a written non-exploitability assessment for its exact package version, shipped as `netops-X.Y.Z-vulnerability-assessments.json`; see [assessment fields](../../release/README.md). The digests of the latest release are rescanned daily against its assessments and the current repository records. |
| 4.5 Docker Content Trust | N/A | Docker Content Trust (Notary v1) is not used. Releases are pinned by image digest and the release workflow signs the checksum list covering the manifest that binds those digests; the documented verification step checks that signature. |
| 4.6 HEALTHCHECK in the image | PASS | `HEALTHCHECK` runs `netops health` (strict TLS to the gateway, readiness of every role and of the audit storage) and Compose declares the same check; `docker compose up --wait` reports the service healthy. |
| 4.7 Update instructions alone | PASS | The runtime and compiler use `apk add --no-cache` with exact package versions. There is no separate index update layer. |
| 4.8 setuid and setgid removed | PASS | The candidate workflow checks on both architectures the image filesystem (except `/proc`, `/sys`, `/dev`) as root for any regular file with a setuid or setgid bit (`redteam.py` `no-setuid-files`); a found or unreadable path fails the check. |
| 4.9 COPY instead of ADD | PASS | The `Dockerfile` uses `COPY` only. |
| 4.10 Secrets in the build file | PASS (manual) | No secret is used at build time; image history contains no token, password or key material. The state key is created outside the data volume. |
| 4.11 Verified packages | PASS (manual) | Alpine packages are signed by the distribution; Python packages are installed with `pip --require-hashes --only-binary=:all:` from one locked dependency set. |
| 4.12 Signed artifacts validated | release condition | A release is published only after the tagged release workflow has signed its checksum list with Sigstore; the installation guide verifies that signature and every file hash before use. |

## Section 5 — container runtime

| Item | Result | Evidence or justification |
|---|---|---|
| 5.1 Swarm mode | PASS | Not used. |
| 5.2 AppArmor profile | PASS | Docker's default profile applies on supported hosts with Docker as root where AppArmor is enabled. For rootless Docker the default profile applies only where the host allows rootless AppArmor; no further confinement is claimed. |
| 5.3 SELinux options | PASS | On SELinux hosts the container runs as `container_t` with per-container MCS categories when the Docker daemon has SELinux support enabled (`"selinux-enabled": true`; Docker Engine from the official repository leaves it off by default). Named-volume data can carry the shared label `container_file_t:s0`; process MCS categories do not establish private-volume isolation. An account authorized to control the owning Docker daemon can mount the state in another container, consistent with the trusted-runtime boundary in [SECURITY.md](../../SECURITY.md). |
| 5.4 Capabilities restricted | PASS | Compose drops all capabilities and grants only `CHOWN`, `DAC_OVERRIDE`, `FOWNER`, `SETUID`, `SETGID` and `SETPCAP` for setup and user changes. The gateway and workers run with empty capability sets. Ordinary gateway commands drop to UID 51000. Workflows spanning private directories have privileged setup. Auditor delegation validates input as the gateway, prepares profiles as the Auditor and publishes grants through a privileged coordinator at the root of the state volume. |
| 5.5 Privileged containers | PASS | Not privileged. |
| 5.6 Sensitive host directories | PASS | Compose mounts the named state volume and a dedicated host directory `./netops-key:/etc/netops-key:z` with a shared SELinux label. |
| 5.7 sshd in containers | PASS | No SSH server; `openssh-client` is used for device access. |
| 5.8 Privileged ports | PASS | The container listens on 8443. |
| 5.9 Only needed ports | PASS (justified) | Exactly one published port, the HTTPS MCP endpoint, bound to the address the operator sets in `NETOPS_BIND_IP`. The benchmark tool reports every open port for manual review. |
| 5.10 Host network namespace | PASS | Not shared. |
| 5.11 Memory limit | PASS | `mem_limit: 1g`. |
| 5.12 CPU limit | PASS | Compose sets `cpus: ${NETOPS_CPUS:-2}`; `NETOPS_CPUS` configures the limit, with a default of 2 CPUs. |
| 5.13 Read-only root filesystem | PASS | `read_only: true` with declared `tmpfs` mounts. |
| 5.14 Bound to a host interface | PASS | Compose refuses to start without `NETOPS_BIND_IP`; there is no implicit `0.0.0.0` binding. |
| 5.15 Restart policy `on-failure:5` | N/A (justified) | `restart: unless-stopped` so that the endpoint returns after a host reboot; an `on-failure` policy would leave it stopped. Configuration errors are rejected by `init` before the service starts. |
| 5.16–5.18 PID, IPC namespaces, host devices | PASS | Not shared; no devices. |
| 5.19 ulimits | INFO | Docker defaults; process count is limited by `pids_limit`. |
| 5.20 Mount propagation | PASS | Not shared. |
| 5.21 UTS namespace | PASS | Not shared. |
| 5.22 seccomp | PASS | Docker's default profile. |
| 5.23–5.24 `docker exec` options | N/A | Use `docker compose exec netops netops …` with the default user and without extra privileges. Live Admin (`enroll`, `status`, `approve`, `approval-mode`) and Auditor (`collect`, `run`, `status`) workflows require initial UID 0 for setup and run role code as 51003 and 51002 respectively. A non-root user override is refused for those workflows. |
| 5.25 cgroup usage | PASS | Default cgroup parent. |
| 5.26 Additional privileges | PASS | `no-new-privileges:true`. |
| 5.27 Health checked at runtime | PASS | Compose health check (see 4.6). |
| 5.28 Latest image | N/A | Releases are pinned by digest on purpose. |
| 5.29 PIDs cgroup limit | PASS | `pids_limit: 128`. |
| 5.30 Default bridge | PASS | Compose creates a project network. |
| 5.31 Host user namespace | PASS | Not shared. |
| 5.32 Docker socket | PASS | Never mounted. |

## Sections 1–3 — host and daemon (operator)

Compose rotates service output with the Docker `json-file` driver (`max-size: "10m"`, `max-file: "3"` per container). Configure local audit storage and TLS syslog retention separately.

The image cannot enforce these. Operators should follow their platform's hardening; items with a direct effect on NetOps: keep the host patched (1.1.x), audit the Docker daemon and its files (1.1.3–1.1.18), restrict inter-container traffic on the default bridge (2.2), enable user namespace remapping where supported (2.9), forward Docker logs centrally (2.13; NetOps' own audit should go to a TLS syslog receiver), set `no-new-privileges` as a daemon default (2.14), enable live restore (2.15) and disable the userland proxy (2.16). On Fedora and other SELinux hosts enable `"selinux-enabled": true` in `/etc/docker/daemon.json`.
