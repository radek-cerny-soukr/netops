# NetOps 1.0 quickstart

This guide describes NetOps 1.0.22. The GitHub download steps apply once the release is published. For candidate testing, see the [pre-publication test kit instructions](#5-download-and-verify-the-release).

Install NetOps on a Linux host with Docker Engine and Compose. Work through each step and its check before connecting MCP clients or enrolling devices. [System requirements](../README.md#minimum-requirements) · [Supported hosts](verified-support.md#installation-and-qualification-by-host)

| Step | What you do |
|---|---|
| [1](#1-install-docker-engine) | Install Docker Engine and the Compose plugin from Docker's repository |
| [2](#2-fedora-enable-selinux-support-in-docker) | Fedora only: enable SELinux support in Docker |
| [3](#3-give-your-account-access-to-docker) | Give your account access to Docker, or set up rootless Docker |
| [4](#4-install-curl-jq-and-cosign) | Install `curl`, `jq` and cosign |
| [5](#5-download-and-verify-the-release) | Download and verify the release files |
| [6](#6-configure-env) | Configure `.env`: bind address and server name |
| [7](#7-initialize-and-start) | Initialize and start |
| [8](#8-export-the-ca-and-the-token) | Export the CA and the token |
| [9](#9-check-the-instance-without-an-mcp-client) | Check the instance without an MCP client |
| [10](#10-connect-an-mcp-client) | Connect Claude Code, Codex or another MCP client |
| [11](#11-enroll-devices) | Enroll devices |

Steps 1 to 3 require host administration. If Docker access, `curl` and `jq` are already set up, step 4 covers installing cosign in your own account. Replace placeholders such as `<server-name>`. For handed files in step 5, set `SOURCE` to the absolute path where you put the files. [Operational limits](compatibility-boundaries.md#known-limitations) · [FortiOS audit permissions](../components/netops-auditor/docs/fortios.md#access-profile-for-collection)

## Resource limits

The host reaches `github.com` and `ghcr.io` for the release files and the image, MCP clients reach the published HTTPS port set in `.env`, and the host reaches the enrolled devices on the ports of their reads and operations (SSH, HTTPS, SNMP) and, with syslog audit, the syslog receiver (default TCP 6514).

The host minimum is 2 vCPUs, 2 GiB of RAM and 2 GiB of free disk ([minimum requirements](../README.md#minimum-requirements)). The container defaults suit that minimum. On a stronger host, you can raise the container limits in `.env`, as [step 6](#6-configure-env) describes. The gateway admits up to 16 concurrent requests independently of the CPU quota.

The read token and Auditor delegations share up to eight slots. If no eligible slot is available or a large request waits 10 seconds for its turn, HTTP 503 `server_busy` means the request did not run. Retry after one second. See [Gateway limits](architecture-1.0.md#gateway-limits) for large requests and connection limits.

To change the audit budget, pass `--audit-budget <bytes>` on the first `init`. The default is 256 MiB and the minimum is 16 MiB. A larger budget needs more disk and can retain more local audit history or queue more records for syslog delivery.

For qualification tests, allow up to 2 GiB for the running test container, including tmpfs pages, plus memory for Docker and the build. [Qualification tests](testing-1.0.md)

## 1. Install Docker Engine

NetOps is qualified with Docker Engine and the Compose plugin from Docker's own package repository, installed as below. The Docker packages of the distribution itself and `podman-docker` are not the qualified path; on a host that has them, remove them first as described in [Docker's installation guide](https://docs.docker.com/engine/install/).

Run scripts containing `apt-get` or `dnf` from a file, or add `< /dev/null` to each package-manager command if you send the script through standard input (for example with `ssh host bash -s < install.sh`). `debconf` can read standard input and consume later lines of a script sent this way.

Debian 13, Ubuntu and Raspberry Pi OS 64-bit. The block reads the distribution from `/etc/os-release`; Raspberry Pi OS 64-bit reports itself as `debian` and uses Docker's Debian repository:

```sh
sudo apt-get update
sudo apt-get install -y -o DPkg::Lock::Timeout=300 ca-certificates curl
sudo install -m 0755 -d /etc/apt/keyrings
sudo curl -fsSL "https://download.docker.com/linux/$(. /etc/os-release && echo "$ID")/gpg" -o /etc/apt/keyrings/docker.asc
sudo chmod a+r /etc/apt/keyrings/docker.asc
sudo tee /etc/apt/sources.list.d/docker.sources > /dev/null <<EOF
Types: deb
URIs: https://download.docker.com/linux/$(. /etc/os-release && echo "$ID")
Suites: $(. /etc/os-release && echo "${UBUNTU_CODENAME:-$VERSION_CODENAME}")
Components: stable
Architectures: $(dpkg --print-architecture)
Signed-By: /etc/apt/keyrings/docker.asc
EOF
sudo apt-get update
sudo apt-get install -y -o DPkg::Lock::Timeout=300 docker-ce docker-ce-cli docker-buildx-plugin docker-compose-plugin
sudo systemctl enable --now docker
```

`docker-ce` brings the container runtime package of Docker's repository as a dependency; `apt-get` also installs packages that `docker-ce` recommends, such as `docker-ce-rootless-extras` and `git`. `dpkg --print-architecture` must print `amd64` or `arm64`; a 32-bit Raspberry Pi OS (`armhf`) is not supported.

On a freshly installed Debian 13, `unattended-upgrades` can hold the dpkg lock for some minutes after the first boot. `-o DPkg::Lock::Timeout=300` makes every `apt-get install` of this guide wait up to 300 seconds for the lock instead of failing at once with `Could not get lock /var/lib/dpkg/lock-frontend`. Without a terminal (a script, or `ssh` without a terminal) `apt-get` prints `debconf` messages that start with `debconf: unable to initialize frontend` and say that `debconf` falls back to the `Noninteractive` frontend; they do not affect the installation. Between fallback messages, debconf may also print a Perl ReadLine error about a missing terminal. When the first `apt-get install` updates `ca-certificates`, Debian 13, Ubuntu 26.04 and Raspberry Pi OS can print `rehash: warning: skipping ca-certificates.crt, it does not contain exactly one certificate or CRL`; this message of the distribution also does not affect the installation.

Fedora Server 44:

```sh
sudo dnf -y install dnf-plugins-core
sudo dnf config-manager addrepo --from-repofile https://download.docker.com/linux/fedora/docker-ce.repo
sudo dnf -y install docker-ce docker-ce-cli docker-buildx-plugin docker-compose-plugin
sudo systemctl enable --now docker
```

`docker-ce` brings the container runtime package of Docker's repository as a dependency. `dnf` imports Docker's signing key during the installation; its fingerprint is `060A 61C5 1B55 8A7F 742B 77AA C52F EB6B 621E 9F35`. On a new Fedora installation the first `dnf` command of this step can also print `Importing OpenPGP key` for a file below `/etc/pki/rpm-gpg/` (`RPM-GPG-KEY-fedora-<release>-<architecture>`); that is the signing key of Fedora itself, which `dnf` imports from the installed system.

On Fedora 44 the installation can print SELinux policy messages such as `libsepol.context_from_record: type systemd_coredump_var_run_t is not defined`, `libsepol.context_from_string: could not create context structure`, `libsepol.sepol_context_to_sid: ...`, `invalid context system_u:object_r:systemd_coredump_var_run_t:s0` and `Failed to commit changes to booleans: Success` while the package scripts load their policy. DNF can also install the rootless extras package, update SELinux policy packages and print additional policy messages. These messages do not stop the installation; check the exit status of `dnf` and Docker's SELinux support in [step 2](#2-fedora-enable-selinux-support-in-docker).

Check on every host:

```sh
sudo docker version --format '{{.Server.Version}}'
sudo docker compose version
```

The first command prints the Docker Engine version and the second `Docker Compose version v...`. Both must succeed.

## 2. Fedora: enable SELinux support in Docker

Skip this step on Debian, Ubuntu and Raspberry Pi OS. For rootless Docker on Fedora, skip it as well; [step 3](#3-give-your-account-access-to-docker) configures SELinux for the rootless daemon.

Keep SELinux enforcing; `getenforce` prints `Enforcing`. Docker Engine from Docker's repository does not apply SELinux labels to containers until its daemon configuration enables them, and an enforcing host alone does not prove that it does. Enable it before NetOps runs for the first time:

```sh
if sudo test -e /etc/docker/daemon.json; then echo "daemon.json exists: add \"selinux-enabled\": true to it by hand"; else printf '{"selinux-enabled": true}\n' | sudo tee /etc/docker/daemon.json; fi
sudo systemctl restart docker
sudo docker info --format '{{json .SecurityOptions}}'
```

The last command must list `"name=selinux"`. If `/etc/docker/daemon.json` already existed, add `"selinux-enabled": true` to its JSON object without removing other settings, then run the last two commands again. Do not disable SELinux. The supplied Compose file uses a named data volume; any additional bind mounts need correct SELinux labels and Unix permissions.

## 3. Give your account access to Docker

Run every Docker command of this guide from the same account and Docker context. Choose one of the two ways.

**Docker as root (rootful).** Either work as root, or add your account to the `docker` group, which gives it root-equivalent access to the host:

```sh
sudo usermod -aG docker "$USER"
```

**Start a new login session after `usermod` succeeds.** Log out and log in again, open a fresh SSH connection, or run `sudo -iu "$USER"`. If access to the rootful Docker socket depends on the new group membership, Docker commands without `sudo` in a session started before the change can still fail with `permission denied while trying to connect to the Docker daemon socket`. Docker 29 can report `permission denied while trying to connect to the docker API at unix:///var/run/docker.sock`. In the new session, run these checks without `sudo`.

```sh
id -nG
docker info --format '{{.ServerVersion}}'
```

`id -nG` must list `docker`, and `docker info` must print the Docker Engine version. If `docker` is missing, start a fresh login session and repeat the checks. If it is still missing, check that `usermod` succeeded for the account you are logged in as, and use `id -nG "$(id -un)"` to check that account's group membership.

**Docker set up by the host administrator.** When someone else administers the host and has done steps 1 to 3 for your account, NetOps itself needs no sudo rights: check with the two commands above in a new login session and continue with step 4, which also says how to get `jq` and cosign without sudo.

**Without a terminal**, for example in a script or with `ssh <host> '<command>'`, run `usermod` in one SSH connection. After it succeeds, use a fresh connection for the checks and every later step. An `ssh` command that OpenSSH multiplexes over an open connection (`ControlMaster`, `ControlPersist`) keeps the groups of that connection. Close the shared connection first with `ssh -O exit <host>` or connect with `-o ControlPath=none`. Without a terminal, a `sudo` command that prompts for a password stops with `a terminal is required to read the password`.

**Rootless Docker.** Docker Engine in rootless mode is supported: the daemon runs as your account, without root. The rootless daemon replaces the system daemon for that account. Install its packages and stop the system daemon, as described in [Docker's rootless documentation](https://docs.docker.com/engine/security/rootless/):

On Debian, Ubuntu and Raspberry Pi OS:

```sh
sudo apt-get install -y -o DPkg::Lock::Timeout=300 uidmap docker-ce-rootless-extras
sudo systemctl disable --now docker.service docker.socket
sudo rm -f /var/run/docker.sock
```

On Fedora:

```sh
sudo dnf -y install docker-ce-rootless-extras policycoreutils-python-utils
sudo systemctl disable --now docker.service docker.socket
sudo rm -f /var/run/docker.sock
```

Log in as the account that will run NetOps directly, through SSH or the console, not with `su` or `sudo -i`: the rootless daemon is a systemd user service and needs that account's own login session.

On Fedora with SELinux enforcing, prepare the Docker data of that account before the first start of its daemon, that is before `dockerd-rootless-setuptool.sh install`. As that account:

```sh
mkdir -p ~/.local/share/docker ~/.config/docker
printf '{"selinux-enabled": true}\n' > ~/.config/docker/daemon.json
```

Then label the data like the system Docker data, still as that account:

```sh
sudo semanage fcontext -a -e /var/lib/docker "$HOME/.local/share/docker"
sudo restorecon -R "$HOME/.local/share/docker"
```

The shell expands `$HOME` before `sudo` runs, so both commands label the home directory of that account. If the account has no sudo rights, root runs them with `$HOME` replaced by the account's home directory, which `getent passwd <user> | cut -d: -f6` prints.

On every host, as the account that will run NetOps:

```sh
dockerd-rootless-setuptool.sh install
systemctl --user enable docker
sudo loginctl enable-linger "$USER"
```

Without `systemctl --user enable docker` and `loginctl enable-linger` the instance does not return after a host reboot; if the account has no sudo rights, run `loginctl enable-linger <user>` as root instead of the last command. The setup tool creates and selects the Docker context `rootless`; its advice about `PATH` and `DOCKER_HOST` and the daemon warning `No io.max/io.weight support` can be ignored when `docker context show` prints `rootless`. Check:

```sh
docker context show
docker info --format '{{json .SecurityOptions}}'
```

`docker context show` prints `rootless`, and the security options list `"name=rootless"` and, on Fedora, `"name=selinux"`. On Fedora, `ls -Zd ~/.local/share/docker/containerd/daemon/io.containerd.snapshotter.v1.overlayfs/snapshots` must show `container_file_t` once the daemon has started. Without the label every NetOps container fails with `exec /usr/local/bin/netops-start: permission denied`; with the label applied after the first daemon start, containers crash with exit code 139. To repair such an installation, stop the daemon (`systemctl --user stop docker`), run `sudo chcon -R -t container_file_t ~/.local/share/docker/containerd/daemon/io.containerd.snapshotter.v1.overlayfs/snapshots` and start the daemon again (`systemctl --user start docker`).

## 4. Install curl, jq and cosign

`curl` downloads the release, `jq` reads JSON output in later checks, and cosign verifies the release signature.

Run scripts containing `apt-get` or `dnf` from a file, or redirect those commands with `< /dev/null` when sending the script through standard input, as in [step 1](#1-install-docker-engine).

On Debian, Ubuntu and Raspberry Pi OS:

```sh
sudo apt-get install -y -o DPkg::Lock::Timeout=300 curl jq
```

As in [step 1](#1-install-docker-engine), on a freshly installed Debian 13 `unattended-upgrades` can still hold the dpkg lock after the first boot; this command and the cosign installation below then wait for the lock for up to 300 seconds (apt may print `Waiting for cache lock`), which is not a hang; they continue when they get the lock and fail if it is still held after 300 seconds, then run the command again.

On Fedora:

```sh
sudo dnf -y install curl jq
```

`curl` is usually installed on Fedora, `jq` depending on the edition; the command installs whatever is missing.

Every block of this step also runs unchanged without a terminal, in a script or over `ssh`, with sudo rights that need no password prompt as described in [step 3](#3-give-your-account-access-to-docker).

Verification needs cosign 2.5 or newer. Install the official Sigstore release of the 3.x series from [github.com/sigstore/cosign/releases](https://github.com/sigstore/cosign/releases); this guide was checked with v3.1.4, and a later 3.x release is used in the same way after changing `COSIGN_VERSION`. Distribution packages of cosign, such as `cosign` in Debian 13 and Ubuntu 26.04, print `devel` instead of a version in `cosign version`; use the official release so that you know which version runs. The release file `cosign_checksums.txt` holds the SHA-256 of every cosign package; `sha256sum` must print `OK` for the downloaded package before you install it.

Debian, Ubuntu and Raspberry Pi OS:

```sh
mkdir -p ~/cosign-install && cd ~/cosign-install &&
COSIGN_VERSION=3.1.4 &&
ARCH="$(dpkg --print-architecture)" &&
curl -fsSLO "https://github.com/sigstore/cosign/releases/download/v$COSIGN_VERSION/cosign_${COSIGN_VERSION}_$ARCH.deb" &&
curl -fsSLO "https://github.com/sigstore/cosign/releases/download/v$COSIGN_VERSION/cosign_checksums.txt" &&
sha256sum -c --ignore-missing cosign_checksums.txt &&
sudo apt-get install -y -o DPkg::Lock::Timeout=300 "./cosign_${COSIGN_VERSION}_$ARCH.deb" &&
cosign version &&
cd ~
```

`apt-get` can print a note that the download is performed unsandboxed as root because user `_apt` cannot read the file, and without a terminal the `debconf` messages described in [step 1](#1-install-docker-engine). Neither affects the installation. `sha256sum` prints the package name followed by `OK`, and `cosign version` prints the cosign logo and version details, among them `GitVersion:    v3.1.4`. The checksum shows that the package matches the file list of the cosign release.

Fedora:

```sh
mkdir -p ~/cosign-install && cd ~/cosign-install &&
COSIGN_VERSION=3.1.4 &&
ARCH="$(uname -m)" &&
curl -fsSLO "https://github.com/sigstore/cosign/releases/download/v$COSIGN_VERSION/cosign-$COSIGN_VERSION-1.$ARCH.rpm" &&
curl -fsSLO "https://github.com/sigstore/cosign/releases/download/v$COSIGN_VERSION/cosign_checksums.txt" &&
sha256sum -c --ignore-missing cosign_checksums.txt &&
sudo dnf -y install "./cosign-$COSIGN_VERSION-1.$ARCH.rpm" &&
cosign version &&
cd ~
```

On a default Fedora installation `dnf` may print `Warning: skipped OpenPGP checks for 1 package from repository: @commandline`: by default dnf does not check the signature of a package installed from a local file. The `sha256sum` check above verifies the package. `sha256sum` prints the package name followed by `OK`, and `cosign version` prints the cosign logo and version details, among them `GitVersion:    v3.1.4`. The checksum shows that the package matches the file list of the cosign release. To verify the cosign release signature as well, follow the section Verifying Cosign Releases of the [Sigstore installation documentation](https://docs.sigstore.dev/cosign/system_config/installation/). You can remove `~/cosign-install` afterwards.

**Without sudo.** Ask the administrator of the host to install `jq` with the command for your distribution above; the checks from step 9 on and the upgrade use it. Install cosign from the same official release as a program of your account:

```sh
mkdir -p ~/cosign-install ~/.local/bin && cd ~/cosign-install &&
COSIGN_VERSION=3.1.4 &&
case "$(uname -m)" in x86_64) ARCH=amd64 ;; aarch64) ARCH=arm64 ;; *) echo "unsupported architecture" >&2; false ;; esac &&
curl -fsSLO "https://github.com/sigstore/cosign/releases/download/v$COSIGN_VERSION/cosign-linux-$ARCH" &&
curl -fsSLO "https://github.com/sigstore/cosign/releases/download/v$COSIGN_VERSION/cosign_checksums.txt" &&
sha256sum -c --ignore-missing cosign_checksums.txt &&
install -m 0755 "cosign-linux-$ARCH" ~/.local/bin/cosign &&
~/.local/bin/cosign version &&
cd ~
```

`sha256sum` prints `cosign-linux-amd64: OK` or `cosign-linux-arm64: OK`, and `cosign version` prints the cosign logo and version details, among them `GitVersion:    v3.1.4`. Then run `command -v cosign`. When it prints nothing, in this shell or in a later one, run `export PATH="$HOME/.local/bin:$PATH"` in that shell before step 5, as for Claude Code in step 10.

If a download fails, the block stops before it installs anything, for example with `curl: (22) The requested URL returned error: 504`. The block is safe to run again: `mkdir -p` keeps the directory and `curl -O` overwrites a file of an earlier attempt. A server error (HTTP 5xx) usually means that GitHub is temporarily unavailable; wait a few minutes and run the block again. If the error persists, download the package and `cosign_checksums.txt` of the same version on another machine that can reach GitHub, for example in a browser from the [cosign release page](https://github.com/sigstore/cosign/releases), copy both files into `~/cosign-install` on the host and run the block without its two `curl` lines: `sha256sum` checks the copied package in the same way. The NetOps release files of [step 5](#5-download-and-verify-the-release) are also downloaded from GitHub and need the same access.

## 5. Download and verify the release

**Using a pre-publication test kit?** Follow **Step 5 of the quickstart with the kit** in the `TESTING-KIT.md` supplied with your kit. Skip the GitHub download and the **Files handed to you** blocks below: they expect the release bundle `netops-1.0.22-SHA256SUMS.sigstore.json`, which a kit does not contain; a kit carries the TEST bundle `netops-1.0.22-SHA256SUMS.test-sigstore.json` instead. The kit instructions use the candidate filenames and cover the whole step: confirm the TEST public key, set `SOURCE` and copy the kit files into `~/netops`, run verification 1 (the TEST signature and checksums, which must pass) and run verification 2 (the release signature, which cannot pass before publication). Then continue with step 6. The kit contains candidate assets, the TEST bundle and the TEST public key. Kits issued before acceptance contain no acceptance reports. See [the source kit instructions](../release/TESTING-KIT.md#step-5-of-the-quickstart-with-the-kit).

The block creates the private instance directory `~/netops` unless it exists and downloads `compose.yaml`, `env.example`, the release manifest `netops-1.0.22-manifest.json`, `netops-1.0.22-SHA256SUMS` and `netops-1.0.22-SHA256SUMS.sigstore.json` from the GitHub release. It uses the bundle to verify the release signature on the checksum list, then checks the three installation files against that list. Run every following command in `~/netops`. The block stops at the first failed command, so cosign never runs on an incomplete download, and it downloads nothing when `~/netops` already holds a `.env`, the configuration of an instance that [step 6](#6-configure-env) creates. The block sets the instance directory to mode 700, including an existing directory:

```sh
mkdir -p -m 700 ~/netops && cd ~/netops &&
if test -e .env; then echo 'netops: ~/netops already holds .env; nothing downloaded' >&2; false; fi &&
chmod 700 . &&
(
  for f in compose.yaml env.example netops-1.0.22-manifest.json netops-1.0.22-SHA256SUMS netops-1.0.22-SHA256SUMS.sigstore.json; do
    curl -fsSLO "https://github.com/radek-cerny-soukr/netops/releases/download/v1.0.22/$f" || exit 1
  done
) &&
cosign verify-blob --bundle netops-1.0.22-SHA256SUMS.sigstore.json \
  --certificate-identity https://github.com/radek-cerny-soukr/netops/.github/workflows/release.yml@refs/tags/v1.0.22 \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com netops-1.0.22-SHA256SUMS &&
sha256sum -c --ignore-missing netops-1.0.22-SHA256SUMS
```

Continue with step 6 only when both commands succeed: cosign prints `Verified OK`, and sha256sum prints an `OK` line for each of the three installation files `compose.yaml`, `env.example` and `netops-1.0.22-manifest.json`. cosign uses the bundle `netops-1.0.22-SHA256SUMS.sigstore.json` as the input for verifying the signature of `netops-1.0.22-SHA256SUMS`; the signature covers the checksum list, and the checksum list covers the files. `--ignore-missing` skips a listed file that is not in the directory without any message, so a missing `OK` line for one of the three files can mean a missing file, a file not listed in `netops-1.0.22-SHA256SUMS` or a failed check; in each case, do not continue. If a download or a check fails, do not continue with step 6. For a failed download, curl prints the cause and includes the status for HTTP errors, for example `curl: (22) The requested URL returned error: 504`. Once the cause is fixed, or after a few minutes for a temporary error of GitHub, run the same block again: it downloads all five files again and overwrites those of the failed attempt, so nothing needs to be removed first. A failed first attempt can leave an empty `~/netops` (mode 700); that does no harm, because the block uses it again, and nothing needs to be deleted. If the block stops with `netops: ~/netops already holds .env; nothing downloaded`, do not remove the directory, since it can hold an existing instance; check what it holds first. Skipping the check does not make the files verified.

**Who signs the release.** GitHub Actions signs the checksum list with the identity of the release signing workflow, without a personal key or account: the workflow `.github/workflows/release.yml` of `radek-cerny-soukr/netops` runs when the release tag `v1.0.22` is pushed after the acceptance, checks the release files again and signs them. The `--certificate-identity` above names that workflow on that tag, and `--certificate-oidc-issuer` names the token issuer of GitHub Actions; cosign refuses a signature by any other workflow, tag or account. Releases before 1.0.22 were signed by the maintainer's GitHub account; verify their checksum list with `--certificate-identity 325383355+radek-cerny-soukr@users.noreply.github.com --certificate-oidc-issuer https://github.com/login/oauth` instead.

**Files handed to you.** These blocks are for files of a published release; for a pre-publication test kit, follow `TESTING-KIT.md` as described at the start of this step. The official distribution is the GitHub release above. When the host cannot reach GitHub, or someone gives you the files, put them in a separate directory and set `SOURCE` to its absolute path in the shell where you run the blocks, for example `SOURCE="$HOME/netops-files"`. The blocks do not set `SOURCE`; they stop with `Set SOURCE to the directory of the handed files` when it is empty, and with the name of the first missing file before copying anything.

For release files, run this preparation block first to define `prepare_netops`. When the following block calls the function, it checks for `.env` in `~/netops`. If it finds one, the block stops before changing the directory mode or copying any files. Inspect that directory before proceeding.

```sh
prepare_netops() {
  : "${SOURCE:?Set SOURCE to the directory of the handed files}" &&
  mkdir -p -m 700 ~/netops && cd ~/netops &&
  if test -e .env; then echo 'netops: ~/netops already holds .env; nothing copied' >&2; false; fi &&
  chmod 700 .
}
```

Then run the following block in the same shell. It copies the five files with their original names and verifies the release signature and checksums:

```sh
prepare_netops &&
(
  for f in compose.yaml env.example netops-1.0.22-manifest.json netops-1.0.22-SHA256SUMS netops-1.0.22-SHA256SUMS.sigstore.json; do
    test -f "$SOURCE/$f" || { echo "netops: $SOURCE/$f is missing; nothing copied" >&2; exit 1; }
  done &&
  for f in compose.yaml env.example netops-1.0.22-manifest.json netops-1.0.22-SHA256SUMS netops-1.0.22-SHA256SUMS.sigstore.json; do
    cp "$SOURCE/$f" . || exit 1
  done
) &&
cosign verify-blob --bundle netops-1.0.22-SHA256SUMS.sigstore.json \
  --certificate-identity https://github.com/radek-cerny-soukr/netops/.github/workflows/release.yml@refs/tags/v1.0.22 \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com netops-1.0.22-SHA256SUMS &&
sha256sum -c --ignore-missing netops-1.0.22-SHA256SUMS
```

Continue to step 6 only when cosign prints `Verified OK` and sha256sum prints an `OK` line for each of `compose.yaml`, `env.example` and `netops-1.0.22-manifest.json`. A missing line or failed check means not to continue. The image is still pulled by its digest in step 7. The copied files get the mode they had in `SOURCE`, limited by the umask; the instance directory (mode 700) keeps them private.

**Pre-publication test kits.** As stated at the start of this step, a kit does not use the blocks above: follow **Step 5 of the quickstart with the kit** in `TESTING-KIT.md` instead, including verification 2.

Keep the TEST bundle under its original name. The public release check requires the certificate of the release signing workflow and a public transparency-log entry.

Files for which the release `cosign verify-blob` command, with the certificate identity and issuer above, does not print `Verified OK` are not a verified release, even when `sha256sum` prints `OK`. For a public installation, continue to step 6 only with release files that pass both release checks.

**Installation subset and uploaded release assets.** `netops-1.0.22-SHA256SUMS` lists the uploaded release assets except for the checksum list itself and its Sigstore bundle. The list covers `compose.yaml`, `env.example`, the release manifest, the SBOMs (`netops-1.0.22-linux-<arch>.cdx.json`), scan reports (`...-grype.json`) and gate reports (`...-gate.json`) for `amd64` and `arm64`, the vulnerability assessments `netops-1.0.22-vulnerability-assessments.json`, the acceptance manifest `netops-1.0.22-acceptance-manifest.json` and the acceptance reports (`acceptance-*.json`). For installation, the checksum check requires only the three installation files. To check additional listed assets, download them into `~/netops` and run `sha256sum -c --ignore-missing netops-1.0.22-SHA256SUMS` again with the verified list. Check for an `OK` line for each additional asset. To verify all uploaded release assets, download them from the release page, including the checksum list and its bundle. Run the `cosign verify-blob` command above and require `Verified OK`, then run `sha256sum -c netops-1.0.22-SHA256SUMS` without `--ignore-missing`. The checksum command must succeed and print `OK` for each listed asset. A missing listed file causes the check to fail.

**Build provenance (optional).** GitHub Actions also records signed build provenance: the release signing workflow for every asset listed in the signed checksum list, and the candidate workflow that built the image for the image index that `env.example` pins. The checks need the GitHub CLI `gh`, logged in with `gh auth login` to any GitHub account, and run in `~/netops` after the checks above:

```sh
gh attestation verify compose.yaml --repo radek-cerny-soukr/netops \
  --signer-workflow radek-cerny-soukr/netops/.github/workflows/release.yml --source-ref refs/tags/v1.0.22 &&
gh attestation verify "oci://$(sed -n 's/^NETOPS_IMAGE=//p' env.example)" --repo radek-cerny-soukr/netops \
  --signer-workflow radek-cerny-soukr/netops/.github/workflows/candidate.yml \
  --source-digest "$(jq -r .source.commit netops-1.0.22-manifest.json)"
```

Each command prints `Verification succeeded!`. The first binds `compose.yaml` to the release tag; any other asset of the checksum list is checked the same way. The second binds the image index to the source commit of the release manifest and to the build in GitHub Actions. These checks add to the cosign and checksum checks above and do not replace them. Releases before 1.0.22 have no provenance attestations.

The `env.example` of the release pins the image by the index digest recorded in the manifest; keep that digest pin. Use only the `env.example` of the release: the `env.example` in the source repository holds the placeholder `replace-me-with-signed-release-image-at-sha256-digest` instead of an image, and Compose stops at that line with `pull access denied for replace-me-with-signed-release-image-at-sha256-digest, repository does not exist or may require 'docker login'`. No registry login is needed for NetOps; download and verify the release files instead.

The manifest field `vulnerability_gate` summarizes the release scan. `needs-assessment` means that findings remain and require written assessments (`netops-1.0.22-vulnerability-assessments.json` on the same release page). It can include High or Critical findings marked fixed by the scanner when a matching, dated assessment demonstrates that the listed fixed versions have not been released. Publishing also requires the separate assessment-coverage check to pass. `pass` means no findings; a blocking or unknown gate result prevents release. Both `pass` and `needs-assessment` need no action for the installation: continue with step 6. To review the remaining findings, read their assessments in `netops-1.0.22-vulnerability-assessments.json`, which the checksum list covers. Files whose manifest shows `fail` or `unknown` are not a release; do not install them, and with a pre-publication test kit report the value to the release maintainer.

## 6. Configure .env

Create `.env` from the verified template. `umask 077` keeps the files you create from now on in this shell private. The block starts with `cd ~/netops`, so it also works in a new shell; when you continue in a new shell later, for example from a script file, run `cd ~/netops` and `umask 077` there first as well:

```sh
cd ~/netops
umask 077
cp env.example .env
```

- `NETOPS_IMAGE` (required). Keep the signed image digest supplied in the release template.
- `NETOPS_BIND_IP` (required). Set the explicit host address on which NetOps listens. No bind address is selected implicitly.
- `NETOPS_PORT` (required, example `8443`). Set the published HTTPS port on the host.
- `NETOPS_SERVER_NAME` (required). Set the DNS name that MCP clients use and that the certificate carries. NetOps refuses IP certificate names and unedited template placeholders.
- `NETOPS_CPUS` (default `2`). Set the container CPU quota. Raise it on a stronger host. On a one-CPU host, add `NETOPS_CPUS=1` to `.env` before the first Compose run (`printf 'NETOPS_CPUS=1\n' >> .env`); Docker refuses the default of 2 CPUs there.
- `NETOPS_MEMORY` (default `1g`). Set the container memory limit. Raise it on a stronger host.
- `NETOPS_FORTIADC_BACKUP_KEY_FILE` (default empty). Set the container path to a pre-provisioned key to enable encrypted history. [FortiADC history configuration](helper-configuration.md)
- `NETOPS_TRUSTED_SOURCES` (default empty). List trusted source addresses or CIDR networks of remote MCP clients, separated by commas, for example `192.0.2.10,198.51.100.0/24`. Connections from them may use 32 of the 256 gateway connections that other addresses cannot fill. The gateway automatically trusts loopback inside the container and a specific `NETOPS_BIND_IP`. Wildcard binds (`0.0.0.0` and `::`) add no trusted source. A local proxy can change the source address. Enter the address that the gateway sees ([Gateway limits](architecture-1.0.md#gateway-limits)).

The minimum is 2 vCPU, 2 GiB RAM and 2 GiB disk; on a stronger host, also choose a larger `--audit-budget` at `init` for a longer local audit history ([Resource limits](#resource-limits)). Choose one of the two cases.

**MCP client on the same host.** This is the simplest setup and the one to start with: NetOps listens only on the loopback address and the clients use the name `localhost`:

```sh
cd ~/netops
sed -i -e 's/^NETOPS_BIND_IP=.*/NETOPS_BIND_IP=127.0.0.1/' -e 's/^NETOPS_SERVER_NAME=.*/NETOPS_SERVER_NAME=localhost/' .env
cat .env
```

`cat .env` shows `NETOPS_BIND_IP=127.0.0.1`, `NETOPS_PORT=8443`, `NETOPS_SERVER_NAME=localhost` and the unchanged `NETOPS_IMAGE` line with its `@sha256:` digest. The MCP URL is then `https://localhost:8443/mcp`.

**MCP clients on other machines.** Edit `.env` with a text editor: set `NETOPS_BIND_IP` to the host address on the network that the clients use (`ip -brief address` lists the addresses of the host) and `NETOPS_SERVER_NAME` to a DNS name. Create a DNS record, or a hosts entry on every client, that maps that name to the bind address. The server name is fixed at init: a different name later needs a new instance, so choose it now. The instance CA permits the configured DNS subtree and excludes all IPv4/IPv6 names; this restriction is required for actual client compatibility and prevents trusting unrelated IP services.

The clients must reach `NETOPS_PORT` on the bind address. With Docker as root, Docker creates its own packet-filter rules for a published port: rules of ufw do not restrict it, and with firewalld Docker adds a policy that forwards traffic from any zone to it (see [Docker packet filtering and firewalls](https://docs.docker.com/engine/network/packet-filtering-firewalls/)); `NETOPS_BIND_IP` is then what limits exposure. With rootless Docker the port is opened by a process of your account and the host firewall applies to it; on Fedora Server, whose firewalld blocks it by default, open it with `sudo firewall-cmd --permanent --add-port=8443/tcp && sudo firewall-cmd --reload` (use your `NETOPS_PORT`). Whatever the firewall, the check in [step 9](#9-check-the-instance-without-an-mcp-client), run from a client machine, shows whether the port is reachable.

**Details.** An `init` refused because of these `.env` values, an `--audit-budget` below 16 MiB or a `--syslog-port` outside 1–65535 writes no NetOps state. An `init` refused later, at the audit choice (input ending at a prompt, local audit not accepted, a missing or invalid syslog host, an invalid port typed at the prompt), leaves empty `admin`, `auditor`, `gateway` and `helper` directories in the state volume and sets mode 0711 on its root. The `Invalid certificate DNS name` diagnostic is shared by `NETOPS_SERVER_NAME` and `--syslog-host` validation. A repeated `init` uses them normally; a restore needs an empty volume (see [Back up and restore state](#back-up-and-restore-state)). In both cases Compose has already created the project's named volume (`<project>_netops-state`) and network for the `run` command; they stay until you remove them with Docker. When Compose itself rejects the configuration before `init` runs, for example `invalid ip address` for an unedited `NETOPS_BIND_IP`, nothing is created. While `NETOPS_SERVER_NAME` differs from the name fixed at init the instance refuses to start. `NETOPS_BIND_IP` and `NETOPS_PORT` can change; apply them with `docker compose up -d`, which recreates the container (`restart` keeps the old port mapping).

Compose uses the stable project name `netops`; moving the directory does not change the state volume. Move the matching `netops-key` directory with `compose.yaml`. For multiple instances, give each instance its own directory with its own `.env` (a distinct `NETOPS_PORT`, and its own `NETOPS_SERVER_NAME` where needed) and use a different explicit `docker compose -p <instance>` on every command. A command without `-p` or `COMPOSE_PROJECT_NAME` addresses the project `netops`, whichever directory it runs in. Commands quoted in NetOps messages, such as `docker compose logs netops` or `docker compose run --rm netops audit recover`, are written without `-p`; for an additional instance add its `-p <instance>` to them as well. Never run two instances against one state volume.

## 7. Initialize and start

**Importing an existing instance?** Skip this step. Follow [Import before the first start](transfer.md#import-before-the-first-start) with an empty state volume and an empty `netops-key/` directory. Running `init` would prevent the import.

Before the first Compose command, create a private key directory beside `compose.yaml`. Both examples below do this for a new instance. For a retry, keep the existing directory and key. Use the default container user throughout. NetOps switches to the service account for ordinary gateway commands.

`init` creates `netops-key/state.key` (32 random bytes in base64, mode 0600, owned by root with rootful Docker). Compose mounts the directory at `/etc/netops-key` outside the state volume. NetOps uses this key to protect role credentials, the CA private key and stored tokens with AES-256-GCM.

`init` creates the instance CA, the token and the private state, and asks where the audit goes. NetOps records every MCP request and response in an audit before it acts; choose the target now:

- **TLS syslog receiver (recommended).** Prepare a dedicated receiver archive before init and the first start that filters RFC5424 APP-NAME exactly `netops` and preserves MSG bytes plus one LF. Keep other applications and older 1.0 full-record archives separate. Verify the actual TLS/template/storage behavior as the receiver service account, and ensure NetOps cannot change retained receiver data; see [Syslog audit receiver](#syslog-audit-receiver) and [syslog delivery](architecture-1.0.md#syslog-delivery).
- **Local audit.** NetOps keeps the audit in its state volume, in at most 256 MiB by default; you accept this explicitly because it consumes disk.

Download the image, run init, start the instance and show its state:

```sh
cd ~/netops &&
mkdir -p -m 700 netops-key &&
docker compose pull --quiet && docker compose run --rm netops init && docker compose up -d --wait && docker compose ps
```

Without a terminal, for example in a script or over `ssh` without a terminal, interactive `init` cannot ask its questions; use this block instead, which chooses local audit. For a TLS syslog receiver replace `--audit local --accept-local-audit` with `--audit syslog --syslog-host <host> [--syslog-port <port>]`. Run it from a script file, as [Commands in scripts](#commands-in-scripts) below explains:

```sh
cd ~/netops &&
mkdir -p -m 700 netops-key &&
docker compose pull --quiet < /dev/null && docker compose run --rm -T netops init --audit local --accept-local-audit < /dev/null && docker compose up -d --wait < /dev/null && docker compose ps < /dev/null
```

`docker compose pull --quiet` fetches the pinned image from `ghcr.io` before `init`, without a registry login. If GHCR reports `content descriptor ... from remote: not found`, wait about a minute and repeat the pull with the same image digest. With typical Compose settings, its status messages on standard error can include `Image <image> Pulling` or `Pulled`, `Container netops-netops-run-<id> Creating` or `Created`, or `Container netops-netops-1 Healthy`. Compose may redraw progress in a terminal or emit plain lines in a script. Verify that `docker compose up -d --wait` succeeds and that `docker compose ps` shows `netops` as `Up ... (healthy)`.

Interactive `init` asks in this order:

1. `TLS syslog receiver (recommended; leave blank to choose local audit):` — enter the DNS name of the receiver, or press Enter for local audit.
2. With a receiver: `TLS syslog port [6514]:` — press Enter for 6514 or enter the port.
3. Without a receiver: init prints the disk warning of local audit (`Local audit is discouraged but permitted. ...`) and asks `Type LOCAL to accept local audit:` — type `LOCAL` in capitals. Any other answer stops init.

`init` then prints the audit budget (`Audit budget: ...` for local audit, `Audit queue budget: ...` for syslog audit), the connection details (`MCP URL`, the `Authorization` header form, how to export the CA, the CA settings for Claude Code, Codex and other MCP clients, `No token value is included in this output.` and the expiry of the instance CA), then `State key: /etc/netops-key/state.key in the container, netops-key/state.key beside compose.yaml on the host. ...` and finally `No network device is enrolled. ...`. [Back up the key now](#back-up-the-state-key), separately from the volume. The CA export line reads `Export the public CA: docker compose run --rm -T netops ca > netops-ca.pem (add -p <instance> before run for an additional instance)`. The note in parentheses applies only to an additional instance with its own Compose project name ([Explicit project names](#explicit-project-names)), not to the instance in `~/netops`. `-T` makes the command work in a terminal and in a script. You need not run it, because [step 8](#8-export-the-ca-and-the-token) exports the CA in the form that also works in a script, `docker compose run --rm -T netops ca < /dev/null > netops-ca.pem`: `-T` runs NetOps without a terminal, so the file receives only the output of NetOps, and `< /dev/null` keeps Compose from reading the following lines of a script as input ([Commands in scripts](#commands-in-scripts)).

Without a terminal, choose the audit explicitly as in the second block: `init --audit syslog --syslog-host <host> [--syslog-port <port>]` or `init --audit local --accept-local-audit`. With local audit, the second block also prints the disk warning `Local audit is discouraged but permitted. ...` before the audit budget. Ending the input at an interactive prompt (EOF) stops init with `init needs an interactive terminal`.

Both audit inputs and outputs consume disk. Local audit reserves half of `--audit-budget` for read token records even when no read token is configured. Owner, Admin and all other records, including older segments, share the other half. The default 256 MiB gives each group 128 MiB. A segment rotates at 16 MiB or half the group's allowance, whichever is smaller. Each local write removes rotated segments in its group older than seven days and can remove newer ones, oldest first, to fit the group budget.

Syslog delivery runs in the background. The queue shares one budget across all records, with an additional cap of half the budget on read token records. While the receiver is slow or unavailable, requests can continue as long as their audit records fit in the local queue. A record that cannot fit triggers `audit_unavailable`. Older queued records stay in place. With local audit, measure usage with `netops audit stats`; on an instance initialized with syslog audit it shows only the local queue of records not yet delivered, so measure on the receiver. Size the deployment for its actual traffic. TLS delivery alone does not prove receiver persistence. Repeating init preserves CA, token and data. On an initialized instance it still checks `.env`, `--audit-budget` and `--syslog-port` as above and refuses a changed `NETOPS_SERVER_NAME`, but does not check `--syslog-host`, so an invalid value is accepted; otherwise it prints the connection details and `Already initialized; CA, token and data preserved.` and exits 0 without a warning: it does not apply `--audit`, `--accept-local-audit`, `--syslog-host`, `--syslog-port`, `--audit-budget` or `--disable-admin`. To move a local-audit instance to a syslog receiver, use `configure syslog` as described below; the audit budget and the Admin choice stay as chosen at the first init.

### Commands in scripts

Typed by hand in a terminal, the commands of this guide run as shown. In a script, or whenever standard input is not your terminal, add `-T` to `docker compose run` and `docker compose exec` and redirect every other `docker compose` command, such as `pull`, `up` and `ps`, with `< /dev/null` as well; keep intentional JSON or snapshot input redirections on commands that read those inputs. Run scripts from a file: when a shell script itself arrives through stdin, Compose run can consume its later lines even with `-T`. The CA export command that `init`, `connection` and `ca rotate` print already contains `-T`. When you copy a hint that NetOps prints into a script, add `-T` after `run --rm` if it is missing and `< /dev/null` at the end, for example `docker compose run --rm -T netops ca < /dev/null > netops-ca.pem`. Steps 3 and 4 say how they run without a terminal, step 7 has a separate block for it, and the blocks of step 8 and of the checks from step 9 on already use this form, so they run unchanged in a terminal and in a script.

## 8. Export the CA and the token

For encrypted state, `token show` (including `--scope read`) needs the default container user (root) and the matching `netops-key/state.key`. NetOps loads key material before switching to UID 51000. Each token record holds a salted SHA-256 hash for authentication and an encrypted value for display.

Export the public instance CA to `netops-ca.pem` and read the bearer token into the environment variable `NETOPS_TOKEN` of this shell. The token is the only credential an MCP client needs; `init` and the start output never print it, and `token show` is the command that does:

```sh
cd ~/netops &&
umask 077 &&
docker compose run --rm -T netops ca < /dev/null > netops-ca.pem &&
NETOPS_TOKEN="$(docker compose run --rm -T netops token show < /dev/null)" &&
export NETOPS_TOKEN &&
test -n "$NETOPS_TOKEN" && printf 'NETOPS_TOKEN is set (%s characters)\n' "${#NETOPS_TOKEN}" &&
docker compose run --rm -T netops connection < /dev/null
```

With typical Compose settings, any of the three `docker compose run` commands may emit status messages such as `Container netops-netops-run-<id> Creating` and `Container netops-netops-run-<id> Created`. These go to standard error in a terminal or script, while `netops-ca.pem` and `NETOPS_TOKEN` capture standard output. Keep standard error visible for NetOps diagnostics. On success, `printf` and `connection` provide the visible standard output.

The block is the same typed in a terminal and in a script. Run the complete block and check its exit status (`echo $?` prints `0`) before continuing; each command runs only after the preceding one succeeds. `printf` shows that the token is set without printing it: `NETOPS_TOKEN is set (64 characters)`. `connection` prints the same connection details as `init` in [step 7](#7-initialize-and-start): the MCP URL, for example `MCP URL: https://localhost:8443/mcp`, the `Authorization` header form, the `Export the public CA: ...` line, the CA settings for Claude Code, Codex and other MCP clients, `No token value is included in this output.` and the expiry of the instance CA, for example `Instance CA valid until <YYYY-MM-DD> (<days> days).`, followed by `Rotate it now: ...` within 30 days of the expiry. The command of the export line is the first `docker compose run` command of this block without `< /dev/null`; its note `(add -p <instance> before run for an additional instance)` does not apply to the instance in `~/netops`. The token lives only in this shell: in a new shell, repeat the block. Do not write the token into a command line or a client configuration file; the only exception is the private token file (mode 0600) that `netops check-intent --token-file` reads, see [Intent check](helper-configuration.md#intent-check-netops-check-intent).

`-T` runs the commands without a terminal in the container, so `netops-ca.pem` and `NETOPS_TOKEN` receive only the output of NetOps. With `umask 077` a new `netops-ca.pem` is created with mode 600; an existing file keeps its mode. It holds only the public instance CA certificate; an MCP client that runs under another local account needs read access to this file.

## 9. Check the instance without an MCP client

Use the default user for `docker compose exec`. The health launcher switches to UID 51000 before loading the command. Live Admin and Auditor commands prepare the required locks and audit records before switching to their role accounts.

These checks need no AI client and no client account, but `jq` from [step 4](#4-install-curl-jq-and-cosign) to read the JSON answers. Run them in the instance directory (`cd ~/netops`). The commands that use `$NETOPS_TOKEN` read the token from the shell of [step 8](#8-export-the-ca-and-the-token): run them in that shell or, in a script, in the same script file after the script block of step 8. In a new shell or in a separate script `$NETOPS_TOKEN` is empty: repeat the step 8 block there first.

```sh
cd ~/netops
docker compose exec -T netops netops health < /dev/null
docker compose exec -T netops netops version < /dev/null
```

`health` prints `ready` and `version` prints `1.0.22`. Set `NETOPS_URL` to the MCP URL printed by `connection`; for a client on the same host it is:

```sh
NETOPS_URL=https://localhost:8443/mcp
```

A request without the token must be refused with HTTP status 401:

```sh
curl -sS -o /dev/null -w '%{http_code}\n' --cacert netops-ca.pem \
  -H 'Content-Type: application/json' -H 'Accept: application/json, text/event-stream' \
  -X POST "$NETOPS_URL" -d '{"jsonrpc":"2.0","id":1,"method":"tools/list"}'
```

It prints `401`. The reply carries `WWW-Authenticate: Bearer`. The gateway sends no `Server` header. A request with the token must be accepted with HTTP status 200. The header is passed to curl through standard input, so the token does not appear on a command line:

```sh
printf 'Authorization: Bearer %s\n' "$NETOPS_TOKEN" |
  curl -sS -o /dev/null -w '%{http_code}\n' --cacert netops-ca.pem -H @- \
  -H 'Content-Type: application/json' -H 'Accept: application/json, text/event-stream' \
  -X POST "$NETOPS_URL" -d '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"curl-check","version":"1"}}}'
```

It prints `200`. If curl fails before it receives an HTTP response, it can print `000` along with an error. Check name resolution, firewall access to the port and the CA file. Run the same two requests from a client machine, with `netops-ca.pem` copied there, to check the network path of a remote client.

The tool list needs no MCP session. Request it with the token and count the tools:

```sh
printf 'Authorization: Bearer %s\n' "$NETOPS_TOKEN" |
  curl -sS --cacert netops-ca.pem -H @- \
  -H 'Content-Type: application/json' -H 'Accept: application/json, text/event-stream' \
  -X POST "$NETOPS_URL" -d '{"jsonrpc":"2.0","id":2,"method":"tools/list"}' |
  jq '.result.tools | length'
```

NetOps 1.0.22 prints `66`, with 39 Helper, 8 Auditor and 19 Admin tools. On an instance initialized with `init --disable-admin` it prints `47`.

Optionally, compare this count with the tool list of the image. `netops selftest` prints the version and, for each role, the number and the names of its MCP tools as one JSON object; it reads only the image, not the state or the token of the instance. This check is optional: the installation and the later steps do not depend on it.

```sh
docker compose exec -T netops netops selftest < /dev/null |
  jq -c '{version, tools: (.roles | map_values(.tools))}'
```

Compare `version` with the version in the signed manifest for the image you installed. NetOps 1.0.22 reports `{"admin":19,"auditor":8,"helper":39}` under `tools`. On an instance initialized with `init --disable-admin`, `selftest` still reports all roles included in the image, and the public `tools/list` counts only the enabled roles as described above. The release manifest `netops-1.0.22-manifest.json`, covered by the signed checksum list, records image digests and release file checksums.

Finally read the audit summary:

```sh
docker compose run --rm -T netops audit stats < /dev/null
```

It prints one JSON object on one line, with sorted keys and a space after each separator. With local audit, `records` counts the stored audit records, including the `initialize` and `tools/list` requests and their responses above; with syslog audit it counts only the records not yet delivered to the receiver. `unauthenticated_rejections` summarizes refused requests without a valid token: it is `null` until the first such request has been refused, and after the 401 check above it is an object whose `counts` include `authentication_required`. These unauthenticated rejections are counted without storing the requests. Besides the MCP requests and responses, `records` includes an `instance_start` record at each start. For each successful MCP request above, NetOps writes `connection_end` after it records the response in the audit and before it starts sending the response to the client. On a new local-audit instance started once and checked exactly as above, `records` is therefore `7`: `instance_start` and, for each of `initialize` and `tools/list`, the request, the response and `connection_end`.

List the audited requests with their time and method:

```sh
docker compose run --rm -T netops audit export < /dev/null |
  jq -r 'select(.direction == "request" and (.payload | type) == "object") | [.time, .payload.method] | @tsv'
```

With local audit it prints one line for `initialize` and one for `tools/list`. The filter in [First call and its audit record](#first-call-and-its-audit-record) lists only tool calls (`tools/call`).

The authenticated `GET /healthz` reads only local state, never contacts a device and rejects a query string with HTTP 400. It reports `status`, `version`, `uptime_s`, the `audit` block, `roles` and `admin_devices`; `admin_devices` is always `not_available` because the existing Admin interface cannot enumerate device states.

- The status is `failed` (HTTP 503) if the audit is unavailable or the syslog queue has reached its byte budget. An unwritable audit or an incomplete final record in the current local audit file makes the audit unavailable. After a gateway audit append fails, `audit.writable` stays `false` until a write succeeds in each group that failed. Recording the failed health check can clear a failure in the owner group. A read token failure keeps health at HTTP 503 until a read token audit write succeeds.
- Otherwise it is `degraded` (HTTP 200) if a role is `unavailable`, the oldest queued syslog record is more than 60 seconds old, or syslog delivery is currently failing. With none of these conditions it is `ok` (HTTP 200).
- `oldest_pending_s` is the age in seconds of the oldest record still waiting for syslog delivery (`0.0` in local mode or with an empty queue). `queue_pending` counts the queued records.
- `syslog_delivery_errors` counts failed delivery attempts since the gateway started. It is informational, is never reset and does not by itself change `status`.
- `roles` shows `running` or `unavailable` for each role; `admin` is `disabled` when `admin_enabled` is false, which does not degrade `status`.
- HTTP 200 checks create no audit records. The endpoint attempts to log query-string rejections and snapshots with status `failed` without storing the response body. Authentication rejections contribute to the rejection summary.

Derive the health URL from the real MCP URL, the `NETOPS_URL` set above (the URL that `connection` prints), not from `localhost`; a remote client uses the server name of its own connection. `-sS` hides the progress meter and keeps error messages:

```sh
printf 'Authorization: Bearer %s\n' "$NETOPS_TOKEN" |
  curl -sS --fail-with-body --cacert netops-ca.pem -H @- -w '\nHTTP %{http_code}\n' "${NETOPS_URL%/mcp}/healthz"
```

A healthy instance prints a JSON body on one line whose `status` is `ok`, followed by `HTTP 200`. On a new healthy instance with local audit and all roles enabled, the body holds `"status":"ok"`, `"version":"1.0.22"`, an `uptime_s` in seconds, the `audit` block with `"writable":true`, `"queue_pending":0`, `"oldest_pending_s":0.0` and `"syslog_delivery_errors":0`, `roles` with `"running"` for `helper`, `auditor` and `admin`, and `"admin_devices":"not_available"`. A `degraded` snapshot also returns HTTP 200. When curl receives an HTTP 503 response, `--fail-with-body` lets it print the body and exit with code 22. If curl fails before it receives an HTTP response, the write-out can print `HTTP 000` along with the error.

### Check the image that runs

The release manifest `netops-1.0.22-manifest.json` is covered by the signed checksum list. It records `image.index_digest`, the multi-architecture index that `NETOPS_IMAGE` pins, and the platform manifest digest for each architecture (`image.platforms.<arch>.digest`). The container runs the image for its selected platform. Docker 29 with the containerd image store reports the index or manifest digest as the image ID (`docker inspect --format '{{.Image}}'`), while the classic store reports the image configuration digest. Compare the selected platform manifest digest from Docker with the corresponding value in the verified release manifest.

```sh
cd ~/netops &&
case "$(uname -m)" in x86_64) ARCH=amd64 ;; aarch64) ARCH=arm64 ;; *) echo "unsupported architecture" >&2; false ;; esac &&
EXPECTED="$(jq -r --arg a "$ARCH" '.image.platforms[$a].digest' netops-1.0.22-manifest.json)" &&
CONTAINER="$(docker compose ps -q netops < /dev/null)" &&
RUNNING="$(docker container inspect --format '{{.ImageManifestDescriptor.digest}}' "$CONTAINER")" &&
printf 'release manifest: %s\nrunning image:    %s\n' "$EXPECTED" "$RUNNING" &&
test "$EXPECTED" = "$RUNNING" && echo MATCH
```

Both digests must be the same and the block prints `MATCH`. `ImageManifestDescriptor` is a field of the container, not of the image, so the block reads it with `docker container inspect`; `docker image inspect` has no such field. With the containerd image store of Docker 29 the container reports it. If your Docker does not report it (the command fails with `map has no entry for key "ImageManifestDescriptor"`), the check is not available this way; `docker image inspect --format '{{json .RepoDigests}}' "$(docker container inspect --format '{{.Image}}' "$(docker compose ps -q netops < /dev/null)")"` then still has to list the pinned index digest of `NETOPS_IMAGE`.

## 10. Connect an MCP client

Each client needs three things: the MCP URL printed by `connection`, the token in the environment variable `NETOPS_TOKEN` and the CA file `netops-ca.pem`. Claude Code reads the CA from `NODE_EXTRA_CA_CERTS`, Codex from `CODEX_CA_CERTIFICATE`. Sign in to each client with its own provider account; NetOps supplies no client credentials. Other MCP clients must enable normal CA/SAN verification. Never disable TLS verification. NetOps has a single MCP endpoint, served only over HTTPS: the MCP transport Streamable HTTP runs only over TLS, and unencrypted HTTP is not supported.

### Claude Code

To run Claude Code on the NetOps host, install it as described in the [official Claude Code setup](https://code.claude.com/docs/en/setup). Its native installer places `claude` in `~/.local/bin`; when the installer reports that this directory is not on `PATH`, run `export PATH="$HOME/.local/bin:$PATH"` and then `claude --version`. On a host without a browser, run `claude setup-token` on a machine with a browser and approve access there; it prints a long-lived token for a Pro, Max, Team or Enterprise plan, which you set as `CLAUDE_CODE_OAUTH_TOKEN` in the environment of the shell that starts `claude` on the host, without writing it to a file or a command line ([Claude Code authentication](https://code.claude.com/docs/en/authentication#generate-a-long-lived-token)).

From the instance directory, in the shell where `NETOPS_TOKEN` is exported ([step 8](#8-export-the-ca-and-the-token)), replace the URL with the one printed by `connection` (for a client on the same host `https://localhost:8443/mcp`):

~~~sh
export NODE_EXTRA_CA_CERTS="$PWD/netops-ca.pem"
claude mcp add-json -s user netops '{"type":"http","url":"https://<server-name>:<port>/mcp","headers":{"Authorization":"Bearer ${NETOPS_TOKEN}"}}'
claude mcp list
~~~

The configuration stores the reference `${NETOPS_TOKEN}`, not the token itself; Claude Code reads the value from the environment when it starts. `claude mcp list` exits with status 0 even when it cannot connect; read the status it prints for `netops`, which must be `✔ Connected`.

### Codex

For Codex, from the instance directory export the CA path in the environment used to start the client and configure the HTTP server as described in the [official MCP configuration](https://learn.chatgpt.com/docs/extend/mcp?surface=cli). Replace the URL with the one printed by connection; keep the token in the environment rather than the configuration file. The Codex CLI reads the TOML below from `~/.codex/config.toml`; `codex mcp list` then lists `netops` with its URL, `NETOPS_TOKEN` and `Bearer token`, and `codex mcp get netops` shows `enabled_tools: helper_status`:

~~~sh
export CODEX_CA_CERTIFICATE="$PWD/netops-ca.pem"
~~~

~~~toml
cli_auth_credentials_store = "file"

[mcp_servers.netops]
url = "https://<server-name>:<port>/mcp"
bearer_token_env_var = "NETOPS_TOKEN"
required = true
enabled_tools = ["helper_status"]

[mcp_servers.netops.tools.helper_status]
approval_mode = "approve"
~~~

`cli_auth_credentials_store = "file"` is a top-level key and must stay above the first table; it makes Codex keep its own provider sign-in, the credentials Codex uses for its model account, in `auth.json` in the Codex home directory rather than in an operating system credential store. It concerns only that sign-in: the NetOps token is a separate credential that Codex reads from `NETOPS_TOKEN` through `bearer_token_env_var`; it does not belong in `config.toml` or `auth.json`. `codex exec` runs with the approval policy `never` and cannot ask before a tool call, so `approval_mode = "approve"` allows `helper_status` without a prompt. `enabled_tools` lists the NetOps tools this configuration enables; add further tools, each with its own approval decision, when you need them. With `required = true`, `codex exec` stops with `required MCP servers failed to initialize` when it cannot reach or authenticate to NetOps, instead of continuing without its tools.

### First call and its audit record

Make the first call from the same shell, in the instance directory, with `NETOPS_TOKEN` and the client's CA variable exported as above. Both commands run without an interactive session, grant permission for `helper_status` explicitly and take no standard input:

~~~sh
claude -p 'Call the helper_status tool of the netops MCP server exactly once with no arguments. Then reply with only the word DONE.' --allowedTools mcp__netops__helper_status --model claude-haiku-4-5-20251001 < /dev/null
codex exec --strict-config --skip-git-repo-check --ephemeral --sandbox read-only --model gpt-6.1-sol 'Call the helper_status tool of the netops MCP server exactly once with no arguments. Then reply with only the word DONE.' < /dev/null
~~~

Claude Code names the tool `mcp__netops__helper_status`. Both commands name their model with `--model`, because the model decides how the client carries out the prompt. `codex exec` refuses to run outside a Git repository unless `--skip-git-repo-check` is given, appends piped standard input to the prompt, and with `--strict-config` refuses unknown fields in `config.toml` instead of ignoring them; `--ephemeral` does not persist session files, and `--sandbox read-only` selects the read-only sandbox for any shell command the model runs.

Exit status 0 and the reply `DONE` do not prove that the tool was called: a model can answer without calling it. The proof is in the audit, which records each call as a request record naming `helper_status` and a response record with the same `correlation`. List the tool calls with their time (UTC), tool name and whether a response was recorded:

```sh
docker compose run --rm -T netops audit export < /dev/null |
  jq -rs '(map(select(.direction == "response") | {(.correlation): true}) | add // {}) as $answered
    | .[] | select(.direction == "request" and (.payload | type) == "object" and .payload.method == "tools/call")
    | [.time, .payload.params.name, (if $answered[.correlation] then "response" else "no response" end)]
    | @tsv'
```

Each call of the client must appear as a line with `helper_status` and `response`. With syslog audit, delivered records leave the local queue; look for them at the receiver.

### Tools to try without a device

Each role answers without an enrolled device. To try another tool, replace `helper_status` in the prompt and in `--allowedTools` (for Codex in `enabled_tools`, with its own `approval_mode` table):

| Role | Tool | Arguments | Answer on a new instance |
|---|---|---|---|
| Helper | `helper_status` | none | The status of the Helper role, with no enrolled aliases yet |
| Helper | `read_query_catalog` | none | One page of the read-only queries, by default 25 (at most 100) and at most 48,000 bytes |
| Auditor | `list_rules` | none | The rules of the configured catalog. The default FortiOS catalog has 43 rules in NetOps 1.0.22. |
| Auditor | `rule_detail` | `rule_id`, an ID from `list_rules` | One rule with remediation, evidence fields and known false positives |
| Auditor | `audit_status` | none | No devices yet |
| Admin | `admin_status` | none | The error result `admin_not_configured` until Admin is configured |

Every other tool needs an enrolled device alias or a stored operation.

### Clients on other machines

A client on another machine, such as macOS or Windows, needs only the public `netops-ca.pem`, the token and a name resolution for the server name. Copy `netops-ca.pem` to the client. Give the token to the client through a channel you trust and set it as `NETOPS_TOKEN` in the environment of the shell that starts the client, without writing it to a file or a command line. Editing the hosts file needs administrator rights (`/etc/hosts` with `sudo` on macOS, `C:\Windows\System32\drivers\etc\hosts` from an elevated shell on Windows); without them use a DNS record. In Windows PowerShell 5.1 the Claude Code command above loses its inner quotes and fails with `Invalid configuration: : Invalid input`; use the stop-parsing form and avoid double quotes in `claude -p` prompts there:

~~~powershell
$env:NODE_EXTRA_CA_CERTS = "$PWD\netops-ca.pem"
claude --% mcp add-json -s user netops "{\"type\":\"http\",\"url\":\"https://<server-name>:<port>/mcp\",\"headers\":{\"Authorization\":\"Bearer ${NETOPS_TOKEN}\"}}"
claude mcp list
~~~

### Open WebUI

Open WebUI v0.12.3 (`ghcr.io/open-webui/open-webui@sha256:a537bbe1e6b428820f52ed4a029d7fff97062e24d5cf32c365fba36fd0542def`) was tested as an MCP client with the local models Laguna XS 2.1 Q4 and gpt-oss-120b MXFP4, served by llama.cpp `llama-server` with a 16,384-token context; with each model 10 of 10 calls used the correct tool and arguments, and Laguna XS once miscounted a result (26 instead of the 25 rules the FortiOS catalog then held). Add NetOps in the admin settings under Integrations, External Tool Servers, as a connection of type MCP (Streamable HTTP) with the URL `https://<server-name>:<port>/mcp` (HTTPS only; NetOps does not support unencrypted HTTP) and Auth Bearer with the NetOps token as the key. Open WebUI 0.12 and later trusts the instance CA through the environment variable `AIOHTTP_CLIENT_SESSION_TOOL_SERVER_SSL=/path/netops-ca.pem` (in 0.9.x the variable accepts only true or false). When Open WebUI runs in a container, the server name must resolve to the NetOps address inside it, through DNS or `--add-host <server-name>:<bind-ip>`; a NetOps instance bound to `127.0.0.1` is not reachable from inside another container, so bind it to a host address the container can reach. With all roles enabled it loaded 26 tools: 13 Helper, 7 Auditor and 6 Admin (the test predates `config_read` and `config_diff`). In the audit Open WebUI reports the `clientInfo` `mcp 0.1.0`, the default name of the Python MCP SDK. With a wrong token NetOps answers 401, but Open WebUI skips the server silently and the chat continues without NetOps tools; the UI shows only `Failed to connect to MCP server` and the connection check `400 Failed to create MCP client`, and the model may then invent a result. After changing the token, check the connection and look for a `tools/call` in the audit. The test predates catalogue pages: `read_query_catalog` then returned the whole catalogue, about 119 kB (about 23,000 tokens), which does not fit into a 16,384-token context. It now returns one page of at most 48,000 bytes, with `next_offset` for the next page and `catalog_sha256` to check that all pages come from the same catalogue, as described in [Query catalogue pages](helper-configuration.md#query-catalogue-pages).

## 11. Enroll devices

No device is implicitly enrolled. Start with `helper_status` and `read_query_catalog`; enrollment is an operator action.

Before enrollment, check that each device's address and SSH port are reachable from the host and from the running service: `nc -vz -w 5 <address> <port>` and `docker compose exec -T netops nc -vz -w 5 <address> <port>`. A timeout means the network path (routing, firewall policy, NAT) must be fixed first; a read through an unreachable path returns `transport_error`, not a credential or pin error.

Take each device's `host_key_fingerprint` from a known_hosts file you already trust, never from the first connection. For a non-default SSH port set `port` in the inventory and look the key up with the port in brackets, for example `ssh-keygen -l -F '[switch.example]:2222' -f ~/.ssh/known_hosts`; the entry must use the same name or address that the trusted file records. Prepare private JSON outside the source repository and protect it with mode 600. Helper input has exactly `inventory` and `vault`. Use the complete [Helper configuration example](helper-configuration.md), including its mandatory `helper` section; the generic [Core inventory](../components/netops-core/docs/inventory.md) example alone is not a Helper enrollment. Credentials follow [Core vault](../components/netops-core/docs/vault.md). Auditor accepts `tenant` and `catalog`, with an optional `inventory`/`vault` pair for collection through `netops configure auditor`; changing them preserves the finished store and restores the existing FortiOS/EXOS catalog selection. Admin input requires `config` and `vault`, following the [Admin configuration](admin-configuration.md). State and operation-audit paths are set inside the Admin's private directory; vault references point only to its private vault. Separate role credentials are intentional; the [device account model](account-model.md) lists the account each role needs.

Stop the instance before changing role configuration or running offline operator workflows:

```sh
cd ~/netops
docker compose stop
docker compose run -T --rm netops configure helper < helper-private.json
docker compose run -T --rm netops configure admin < admin-private.json
docker compose up -d --wait
```

For a first MCP change, wait for a ready `admin_preview`. By default a person reviews the stored preview and runs its `approval.approve_command` on the host before the client calls `admin_apply` with the same request and hash. See [Admin approval](admin-configuration.md#approval-of-mcp-changes-by-a-person).

### Optional FortiOS Wi-Fi REST enrollment

For live clients and RSSI/SNR, follow the [FortiGate administrator checklist](fortios-wifi-rest.md#create-access-on-fortigate)
before adding the token to the private Helper input. It covers HTTPS management
on the receiving interface, `helper.fortios_rest_port` (default 443, match `admin-sport`), source /32
trusthosts after NAT, root VDOM/HA limits, the separate `netops-api-ro` access
profile and API user, token generation and a verified DER SHA-256 pin or CA.
Keep the SSH read-only account. Enroll the token as `fortigate-wifi-api-ro` of
kind `api-token`, set `helper.fortios_rest_credential` and certificate trust,
and allow TCP egress for the selected REST port; then use the stopped-instance `configure helper` flow
above with the complete private input. No existing target requires this option.
Verify with `target_scope` (`fortios_wifi_rest_enrolled: true`) and the
[concrete MCP GET calls](fortios-wifi-rest.md#verify-access); the scope flag
alone does not contact FortiGate. The same guide covers rotation and revocation.

## Instance CA lifetime

Automatic server-leaf renewal does not replace the CA. The instance CA is valid for 730 days from init or its last rotation; `connection` shows its expiry date and the remaining whole days, so directly after init it prints 729 days. From 30 days before expiry `connection` and the gateway log warn, and from 14 days the healthcheck reports the instance unhealthy; without rotation the instance stops during its last seven days.

## Syslog audit receiver

Every record is sent as `netops-syslog-part/1` envelopes with its persistent record ID, zero-based part numbers, total and whole-record SHA256. Each message includes a 55-byte header and is at most 1618 bytes, within the enforced 2048-byte interoperability cap; the raw record limit remains 8 MiB including LF. The complete queued record stays until transport hand-over; an interrupted attempt can leave duplicate parts at the receiver. A successful delivery is a TLS transport result, not a receiver acknowledgement. For a receiver with a private CA use the existing stopped-instance `configure syslog < syslog-trust.json` flow; TLS verification stays enabled.

For SIEM deduplication use (`record_id`, `part`) in MSG rather than the whole line, because the RFC5424 header contains the send time, which can change on retry.

Keep an immutable dedicated NetOps MSG-only JSON-lines part archive, filtering RFC5424 APP-NAME exactly `netops`, with exact MSG bytes plus one LF, separate from other applications and older 1.0 full-record archives. Actual template/byte-preservation E2E checks on arm64 and amd64 verified default-limit rsyslog 8.2504 and 8.2512 with the gtls and the ossl driver and syslog-ng 4.12, each receiver running in a container. The [delivery format and receiver conditions](architecture-1.0.md#syslog-delivery) describe the boundary. Enlarging receiver limits to 9 MiB is not a substitute for this format. A receiver template must not prepend spaces, truncate or reserialize the MSG. The receiver must discard an incomplete frame left by a restart or a connection reset; a partial line stored before a record is complete makes the reconstruction of every record that completes only after that line fail with exit 2, and records completed earlier report `late_invalid` (exit 3); a full NetOps 1.0 message stored in the part archive by mistake has the same effect.

Store the parts with the template, filter and storage rules below. The [complete receiver configurations](architecture-1.0.md#syslog-delivery) add their unchanged one-way TLS settings.

rsyslog with the gtls driver:

~~~
template(name="netopsmsg" type="string" string="%msg%\n")
ruleset(name="netopsparts") {
  if $app-name == "netops" then {
    action(type="omfile" file="/var/log/netops-audit-parts.jsonl" template="netopsmsg" fileCreateMode="0640")
  }
}
~~~

rsyslog with the ossl driver:

~~~
template(name="netopsmsg" type="string" string="%msg%\n")
ruleset(name="netopsparts") {
  if $app-name == "netops" then {
    action(type="omfile" file="/var/log/netops-audit-parts.jsonl" template="netopsmsg" fileCreateMode="0640")
  }
}
~~~

syslog-ng:

~~~
filter f_netops { "${PROGRAM}" eq "netops"; };
destination d_netops_parts { file("/var/log/netops-audit-parts.jsonl" template("${MSG}\n") perm(0640)); };
log { source(s_tls6514); filter(f_netops); destination(d_netops_parts); };
~~~

A distribution setting that reduces repeated messages, such as `$RepeatedMsgReduction on` in the Ubuntu rsyslog configuration, can store consecutive identical retried parts only once; reconstruction does not need them, but its summary line must not be written to the part archive.

Reassemble one explicit record offline from a copy of its part archive into a new private output file. Copy the part archive to `~/netops-backup/receiver-parts.jsonl` first (create the private directory with `mkdir -p -m 700 ~/netops-backup`) and replace `<record-id>` with that record's 32-lowercase-hex ID:

~~~sh
(
  umask 077
  set -C
  docker compose run --rm -T netops audit reassemble --record-id <record-id> < "$HOME/netops-backup/receiver-parts.jsonl" > "$HOME/netops-backup/reassembled-record.json"
)
~~~

The command reads only stdin and emits the exact original record, including LF, after reading the entire archive successfully. It requires no instance state, token, vault or running service. Preserve the source archive unchanged. The first complete consistent SHA-valid selected set is frozen in receiver line order. Exact retries are idempotent; a later conflicting part or alternative set cannot replace those bytes. A unique foreign string ID is skipped before validating its remaining fields.

Exit 0 means clean output. Exit 3 means the output is the same frozen record and stderr contains compact ASCII JSONL warnings with schema `netops-syslog-reassembly-warning/1`, code `late_conflict` or `late_invalid`, and original `line_number`. Keep that diagnostic as tamper evidence and inspect the original archive; do not discard the valid output merely because later data conflicted. Before completion, invalid/unattributable rows or selected conflicts are errors. Exit 2 writes no record bytes on an argument, validation or input-read failure, including an input-read failure after warnings; a stdout write failure also ends with exit 2. Keep the diagnostic: `reassembly_validation_error line_N` identifies the original offending/completion line, `after_line_N` identifies missing/incomplete EOF, `reassembly_read_error after_line_N` counts consumed lines, and `reassembly_argument_error line_0` means an invalid explicit ID before reading. A wrong whole SHA fails immediately on completion, not at EOF. Never overwrite the original archive or normalize malformed rows. A stdout write failure can leave a partial new output file; inspect its status and preserve the archive.

## Switch from local audit to syslog

The audit target, budget (`init --audit-budget <bytes>`, default 256 MiB, at least 16 MiB) and seven-day local retention are chosen at init. `configure syslog` switches a local-audit instance to a TLS syslog receiver; earlier local segments then stay readable with `audit tail` and `audit export` but are neither forwarded nor rotated. No NetOps command removes them: the seven-day retention that ages them out runs only in local-audit mode, so after the switch they stop shrinking and their disk use sits beside, not inside, the running `--audit-budget`, which afterward enforces only the queue. Every `audit` read of that instance includes them together with the queue: `audit stats` counts the earlier segments plus the queued records, and an entry that `audit pending` lists from an earlier segment stays listed; settle it as described below. Record `audit stats` while the instance is still stopped directly after the switch, so the queue is empty: a later reading's `records` and `bytes` are the frozen archive plus whatever the queue holds then, so their difference from that first reading is the queue's size at the later reading; this holds only against that first reading of an empty queue; `mean_record_bytes` and `unauthenticated_rejections` are not additive and do not work this way. To keep these reads limited to the queue, choose syslog audit at the first init. There is no command that returns a syslog instance to local audit. Undelivered syslog records stay queued and are retried; the gateway log reports a failing receiver once and the healthcheck reports the instance unhealthy when the oldest queued record is older than five minutes.

## Day-to-day operation

To run the healthcheck by hand, use `docker compose exec netops netops health` on the running instance; it prints `ready`. The check connects to the gateway at 127.0.0.1:8443 inside the serving container and queries its role workers, so `docker compose run --rm netops health`, which starts a separate container without a gateway, cannot pass and ends with `netops: Operation failed; inspect private state and audit before retrying; operation failed without automatic retry`.

Admin is enabled by default and refuses device changes until configured. The existing Admin safeguards, explicit request IDs, limits and audit requirements remain. If an operation's result is unknown or its response audit fails, do not repeat a write automatically. Inspect the pending correlation and the actual device state first.

```sh
docker compose run --rm netops audit tail
docker compose run --rm netops audit pending
docker compose run --rm netops audit stats
```

`audit pending` lists every operation whose outcome the client may not know: requests without a recorded response, interrupted operations, responses withheld because the token changed, and Admin results `unknown` or `revert-failed`. With local audit these commands read the retained segments. On an instance initialized with syslog audit they read only the local queue of records not yet delivered (after `configure syslog`, also the earlier local segments, see above); a delivered record is removed from it, so look for unresolved correlations on the syslog receiver. While the instance is running, a command can fail when an audit file changes during the read; run it again, or stop the instance for a consistent read. Before deciding that recovery is needed, stop the instance and repeat the read.

A pending entry with the outcome `response withheld because the token changed; the operation may have completed; inspect status and the device` belongs to a request that was dispatched while the token was rotated: the client received `token_rotated` instead of the result, and the audit holds no response record for it. The entry stays in `audit pending` as long as its request record is retained; a restart does not remove it, `audit recover` only quarantines an incomplete final record, and no command marks an entry as resolved. To settle it, find the request with the same `correlation` in `audit export`, which shows its tool and arguments, then check the outcome: for an Admin tool read `admin_status` with the original `request_id` argument and inspect the actual device. The `request_id` field of `audit pending` is the JSON-RPC message ID, not that Admin argument.

Audit records are read in deterministic segment and queue order, which can differ from chronological event order if the system clock moves backward. Audit output is escaped for terminals. `audit export` writes JSONL for external processing. Audit times are in UTC. `audit` without an action (`audit show`) prints every retained record in the same form; `audit tail` prints the last 100 records, and `--lines N` changes that number (a larger N is limited to 10000 and 0 or a negative N shows no records; fewer records are shown when fewer are retained). `netops version` prints the product version, and `netops selftest` prints the version and the number and names of the MCP tools of each role as JSON (39 Helper, 8 Auditor and 19 Admin tools in this source tree; see the optional check in [step 9](#9-check-the-instance-without-an-mcp-client)). Redaction is explicit; audit is parsed protocol content rather than a raw byte transcript. Device output is sensitive even after credential redaction.

The `jq` filter in [First call and its audit record](#first-call-and-its-audit-record) lists each MCP tool call with its time, tool name and whether a response with the same `correlation` was recorded.

Restart or stop the instance:

```sh
docker compose restart
docker compose stop
```

To replace the token, run `docker compose run --rm netops token rotate`, then read the new token in the instance directory as in [step 8](#8-export-the-ca-and-the-token) and update every client. The new token is accepted immediately without a restart and the previous one is refused; a response to an operation that was running during the change is withheld and listed by `audit pending`. The rotation command itself is not written to the audit.

Rotate the instance CA before it expires, with the instance stopped, then replace the CA at every MCP client:

```sh
docker compose stop
docker compose run --rm netops ca rotate
docker compose run --rm -T netops ca < /dev/null > netops-ca.pem
docker compose up -d --wait
```

Rotation issues a new CA and server key under the same server name; the token and role data are unchanged and the previous CA and server pair, including the previous CA private key, stay in a private `retired-ca-*` directory of the state volume until the operator removes them. Clients that trust only the previous CA refuse the connection. Once every client trusts the new CA, remove the previous CA from the clients' trust stores and delete the `retired-ca-*` directory while the instance is stopped:

~~~sh
docker compose stop
docker compose run --rm --user 51000:51000 --entrypoint sh netops -c 'rm -r /var/lib/netops/gateway/retired-ca-*'
docker compose up -d --wait
~~~

This removal is a plain shell command, not a NetOps operator command: `--entrypoint sh` replaces the image entrypoint, and `--user 51000:51000` runs the shell as the gateway UID that owns `/var/lib/netops/gateway` and the mode-0700 `retired-ca-*` directory created by `ca rotate`. The rule in [Operator identity](#operator-identity-and-initial-admin-choice) not to add `--user` applies to initialization and protected operator actions, which refuse a non-root container user. Read-only `netops audit` commands can run as the gateway UID that owns their files.

A client that keeps trusting the previous CA stays exposed to its key. If rotation is interrupted, the instance refuses to start because the CA and server certificate files are missing or do not match; run `ca rotate` again.

Compose rotates the service output shown by `docker compose logs netops` at 10 MB per file and keeps up to three files. Configure audit retention independently through local storage or a TLS syslog receiver.

If a local audit write was interrupted, for example by power loss, the instance refuses to start and `docker compose logs netops` reports an incomplete final audit record; on a running instance the healthcheck reports it. `audit tail`, `pending`, `stats` and `export` skip the incomplete bytes, name the segment and exit with status 1 whenever they meet an incomplete or invalid record. The supplied `restart: unless-stopped` policy can leave Compose showing `Restarting`; `up --wait` then fails. Stop the instance before recovery as below:

```sh
docker compose stop
docker compose run --rm netops audit recover
docker compose up -d --wait
```

Recovery moves only the incomplete trailing bytes to a private `incomplete-*.partial` file in the audit directory and records the recovery in the audit; nothing is deleted, and nothing is changed when a complete record is invalid. Quarantine files are outside the audit budget and retention and stay until the operator removes them after review. An operation whose response was not recorded may still have completed: check `audit pending` and the actual device state before repeating any write.

NetOps keeps its state in private files and directories and does not correct a changed owner or mode of them itself; every start gives the volume root `/var/lib/netops` and `/run/netops` owner root and mode 0711 again, creates a missing role directory and gives an instance lock owned by root to the gateway user. Every start refuses a gateway configuration that cannot be read as a private file, with `Initialized private state cannot be read safely; initialize a new instance or use the matching release to inspect existing state`, an audit directory `gateway/audit` that exists but is not a directory owned by the gateway user with mode 0700, with `Unsafe audit directory ownership or permissions`, and a rejection summary `gateway/audit/rejections.json` that exists, also as a dangling symbolic link, but cannot be read or is invalid. The Auditor role, and with it the instance, refuses to start when `auditor/config.json` exists, also as a dangling symbolic link, but cannot be read; only a missing file selects the default tenant and catalog. NetOps 1.0.0 used the default tenant and catalog also for a dangling symbolic link. Operator commands refuse a state file that its owner cannot read: `ca`, `connection`, `token show` and the `audit` reads report `Private file permissions are required`, and `token rotate`, a repeated `init`, `configure`, `ca rotate`, `audit recover` and the `admin` and `auditor` commands report the message about the gateway configuration above; `connection` reports a CA file that it cannot read as missing or unreadable. [Refused first start](#refused-first-start) describes private files, who is affected and what to correct. A repeated `init` on an initialized instance does not prepare or check the state directories; every start does.

To move an existing instance to a new release, back it up and follow [Upgrade from the previous release](#upgrade-from-the-previous-release). Never use `docker compose down -v` as an update step.

### Read token

An optional second bearer token is limited to read tools. It lists and calls only the Helper read tools and the Auditor read tools that the instance token sees; Admin tools, `audit_collect` and any other tool are refused before they reach a role, and prompts, resources and resource templates are empty lists. Helper reads made with it keep their usual local effects, such as history and, with `approve_baseline`, the approved baseline. Create or replace it, print it, and remove it with:

```sh
docker compose run --rm netops token rotate --scope read
docker compose run --rm -T netops token show --scope read < /dev/null
docker compose run --rm netops token revoke --scope read
```

The read token has an encrypted record in the private file `gateway/token-read` and is accepted only on `/mcp`, not by `/healthz`. A new value is accepted and a replaced or revoked one is refused immediately, without a restart. `token rotate --scope read` refuses a value that matches the instance token or an Auditor delegate token and changes nothing, and `configure auditor-delegation` refuses a caller token equal to the read token. The audit records requests made with it with `caller_kind: read`, never the token value. The instance token and the Auditor delegate tokens keep their access, also after an upgrade from 1.0.21; `token show` and `token rotate` without `--scope read` act on the instance token as before; `token revoke` applies to the read token only and is refused without `--scope read`. When `gateway/token-read` cannot be read, for example after a restore with wrong permissions, only the read token is refused and the gateway log names the file; the instance token and the Auditor delegate tokens keep their access.

## Export and import

To move settings to a new instance, follow the [transfer guide](transfer.md). Stop the source, run `netops export --check` and resolve any issues before exporting. Send the encrypted export and the source `netops-key/state.key` through separate channels. Import creates a new state key for the target.

Keep the source volume for its audit records and Admin journal. The export excludes device configuration backups and their keys. [Transfer the backup keys separately](transfer.md#transfer-the-configuration-backup-keys-separately) from the archives they protect.

## Back up and restore state

Use the same release for a routine restore. For a [1.0.21 to 1.0.22 upgrade](#upgrade-from-the-previous-release), restore the backup into a clean 1.0.22 project. NetOps refuses to start with state from a newer release or from more than one release back. Skipping releases and downgrading are unsupported.

Stop the source instance before copying its complete named volume. A 1.0.22 archive contains device data and encrypted CA keys, role credentials and token records. It excludes the state key. **Losing that key makes the encrypted instance and its backups unusable.** A 1.0.21 archive contains plaintext credentials and needs no state key. Keep the archive and its source manifest together in a private directory outside source checkouts, plus the verified Compose file, .env and image digest separately. The manifest contains metadata and hashes, not file contents.

### Back up state

**Block B1: variables of a routine backup.** First set the source instance, its Compose project and the backup file. The values below fit an instance in `~/netops` with the default project `netops`, as this guide installs it; for another instance set `SOURCE_COMPOSE` to its `compose.yaml` and `SOURCE_PROJECT` to its actual project name. A backup file is never overwritten: for a later backup choose a new name in `BACKUP_FILE`.

~~~sh
SOURCE_COMPOSE="$HOME/netops/compose.yaml"
SOURCE_PROJECT=netops
BACKUP_DIR="$HOME/netops-backup"
BACKUP_FILE="$BACKUP_DIR/netops-state.tar"
mkdir -p -m 700 "$BACKUP_DIR"
~~~

**Block B2: backup.** Then run the backup block in the same shell. It records numeric owners, groups, permission modes and regular-file checksums while the source is stopped, before creating the archive:

~~~sh
STATE_MANIFEST='import hashlib
import json
import stat
from pathlib import Path

base = Path("/var/lib/netops")
rows = []
for path in [base, *sorted(base.rglob("*"))]:
    info = path.lstat()
    regular = stat.S_ISREG(info.st_mode)
    assert regular or stat.S_ISDIR(info.st_mode)
    assert not regular or info.st_nlink == 1
    digest = None
    if regular:
        with path.open("rb") as stream:
            digest = hashlib.file_digest(stream, "sha256").hexdigest()
    rows.append([path.relative_to(base).as_posix(), info.st_uid, info.st_gid,
                 stat.S_IMODE(info.st_mode), info.st_size if regular else None, digest])
print(json.dumps(rows, separators=(",", ":")))'
docker compose -f "$SOURCE_COMPOSE" -p "$SOURCE_PROJECT" stop &&
(
  umask 077
  set -C
  test ! -e "$BACKUP_FILE" &&
  test ! -e "$BACKUP_FILE.source-manifest.json" &&
  docker compose -f "$SOURCE_COMPOSE" -p "$SOURCE_PROJECT" run --rm -T --entrypoint python netops -B -c "$STATE_MANIFEST" < /dev/null > "$BACKUP_FILE.source-manifest.json" &&
  docker compose -f "$SOURCE_COMPOSE" -p "$SOURCE_PROJECT" run --rm -T --entrypoint tar netops -C /var/lib/netops -cpf - . < /dev/null > "$BACKUP_FILE"
)
~~~

The archive covers the whole volume, including the files `store.sqlite-wal` and `store.sqlite-shm` that can lie beside the Auditor store; they belong to the store, so never copy `store.sqlite` alone. The complete command must succeed before treating these files as a backup. A failed manifest or tar command can leave partial new files; do not restore them or overwrite an earlier backup. Investigate the failure and use a new backup filename for another attempt. After a routine backup, start the source instance again with `docker compose -f "$SOURCE_COMPOSE" -p "$SOURCE_PROJECT" up -d --wait`; during an upgrade keep it stopped.

### Back up the state key

For 1.0.22, run the following in the source instance directory after initialization or upgrade. Set `KEY_BACKUP_DIR` to an existing private directory on a separate medium. Use a new destination for each instance. Keep the matching key apart from the volume archive. The command refuses to overwrite an existing file.

~~~sh
(
  umask 077
  set -C
  docker compose run --rm -T --entrypoint cat netops /etc/netops-key/state.key < /dev/null > "${KEY_BACKUP_DIR:?}/state.key" &&
  test -s "$KEY_BACKUP_DIR/state.key"
)
~~~

Require a successful exit before relying on the copy. A failed command can leave an empty file. There is no state key to copy from a 1.0.21 source. Device backup keys are independent of this key. Keep them separately as described in [Encrypted device configuration backups](backup-format.md).

### Restore state

For a restore, prepare a separate instance directory with the verified image and release files of the release you restore into (the same release for a plain restore, the new release for an upgrade), the same server name and port, and its own .env. Use a different Compose project name so Docker creates a new state volume. An `init` run in the target project before can have left a skeleton in its volume (see above); restore needs an empty target and refuses any other. If the target volume is not empty, choose another new project name instead; do not remove an existing volume to make room for a restore. Keep the original stopped if it still exists and do not run init on the target. The original volume is not needed: the comparison uses the source manifest saved with the backup. Add the project name to the `.env` of the target as `COMPOSE_PROJECT_NAME`, for example with `printf 'COMPOSE_PROJECT_NAME=netops-restored\n' >> .env` in its directory. Compose reads it from the `.env` beside the `compose.yaml` it uses, so every `docker compose` command for that directory, including the commands without `-p` in this guide and those quoted in NetOps messages, addresses the restored instance; `-p` overrides it.

**Block R1: variables of a plain restore.** Set the variables in the shell used for recovery: `BACKUP_FILE` is the backup to restore, `RESTORED_COMPOSE` the `compose.yaml` of the prepared target directory and `RESTORED_PROJECT` the project name in its `.env`. Replace `<target-directory>` with the absolute path of that directory:

~~~sh
BACKUP_FILE="$HOME/netops-backup/netops-state.tar"
RESTORED_COMPOSE="<target-directory>/compose.yaml"
RESTORED_PROJECT=netops-restored
~~~

For a plain restore of encrypted state, set `KEY_BACKUP_DIR` to the separate key backup directory and install the matching key before R2.

~~~sh
cd "$(dirname "$RESTORED_COMPOSE")" &&
mkdir -m 700 netops-key &&
install -m 600 "${KEY_BACKUP_DIR:?}/state.key" netops-key/state.key
~~~

Without it, startup reports `The state key /etc/netops-key/state.key is missing, but this state is encrypted`. A different key gives `does not match this state`. NetOps never generates a replacement for encrypted state. For an upgrade from 1.0.21 skip this copy and use the empty key directory created in [Prepare the 1.0.22 instance](#prepare-the-1022-instance).

**Block R2: restore and start.** Then run the restore block in the same shell. The repeated manifest code is the same calculation as in the backup block. Extraction requires an empty target, and every following step, including start, depends on success of the previous step:

~~~sh
STATE_MANIFEST='import hashlib
import json
import stat
from pathlib import Path

base = Path("/var/lib/netops")
rows = []
for path in [base, *sorted(base.rglob("*"))]:
    info = path.lstat()
    regular = stat.S_ISREG(info.st_mode)
    assert regular or stat.S_ISDIR(info.st_mode)
    assert not regular or info.st_nlink == 1
    digest = None
    if regular:
        with path.open("rb") as stream:
            digest = hashlib.file_digest(stream, "sha256").hexdigest()
    rows.append([path.relative_to(base).as_posix(), info.st_uid, info.st_gid,
                 stat.S_IMODE(info.st_mode), info.st_size if regular else None, digest])
print(json.dumps(rows, separators=(",", ":")))'
test -r "$BACKUP_FILE" &&
test -r "$BACKUP_FILE.source-manifest.json" &&
docker compose -f "$RESTORED_COMPOSE" -p "$RESTORED_PROJECT" run --rm -T --entrypoint python netops -B -c 'from pathlib import Path; assert not any(Path("/var/lib/netops").iterdir())' < /dev/null &&
docker compose -f "$RESTORED_COMPOSE" -p "$RESTORED_PROJECT" run --rm -T --entrypoint tar netops -C /var/lib/netops -xpf - < "$BACKUP_FILE" &&
(
  umask 077
  docker compose -f "$RESTORED_COMPOSE" -p "$RESTORED_PROJECT" run --rm -T --entrypoint python netops -B -c "$STATE_MANIFEST" < /dev/null > "$BACKUP_FILE.restored-manifest.json"
) &&
cmp "$BACKUP_FILE.source-manifest.json" "$BACKUP_FILE.restored-manifest.json" &&
docker compose -f "$RESTORED_COMPOSE" -p "$RESTORED_PROJECT" up -d --wait
~~~

A missing backup or manifest, a nonempty target, failed extraction or any metadata/checksum difference stops the chain before startup. A nonempty target stops it at the emptiness check with a Python traceback that ends in `AssertionError`; that means the target state volume is not empty. Keep the restored manifest private beside the backup. When the host does not have the image of the restored instance yet, the first `docker compose run` of the block downloads it from `ghcr.io`, so the host needs access to `ghcr.io` and Compose prints the download progress before the emptiness check; the upgrade downloads the image earlier, in [Prepare the 1.0.22 instance](#prepare-the-1022-instance).

**Block R3: checks after the restore.** After start, run these checks in the same shell as the restore block, with the restored project. In a new shell, first set `RESTORED_COMPOSE` and `RESTORED_PROJECT` to the same values:

~~~sh
docker compose -f "$RESTORED_COMPOSE" -p "$RESTORED_PROJECT" ps &&
docker compose -f "$RESTORED_COMPOSE" -p "$RESTORED_PROJECT" exec -T netops netops health < /dev/null &&
docker compose -f "$RESTORED_COMPOSE" -p "$RESTORED_PROJECT" run --rm -T netops connection < /dev/null &&
docker compose -f "$RESTORED_COMPOSE" -p "$RESTORED_PROJECT" run --rm -T netops audit stats < /dev/null
~~~

All commands must exit successfully; the service must be healthy and connection must show the server name and port of the source instance (in the upgrade, the MCP URL noted before the backup). Check the local history reported by audit stats, or, for syslog audit, verify the retained history at the receiver: on an instance initialized with syslog audit, audit stats then describes only the undelivered local queue; an instance switched to syslog audit after init still counts its frozen local segments in that history (see above). Use the original public CA, token and existing MCP client configuration to repeat the role reads used before the backup, including Auditor findings when present. Health alone does not verify role data. Confirm the expected role configuration and data before removing the source or backup. The [upgrade from the previous release](#upgrade-from-the-previous-release) uses this restore with the files of the new release.

## Upgrade from the previous release

Upgrade from 1.0.20 or older is not supported; install 1.0.22 from scratch. 1.0.22 is the transition release: 1.0.21 upgrades to it in place, later releases are reached from it by export and import.

For a move from 1.0.22 to a later release, follow [Export and import](#export-and-import).

**Upgrading from 1.0.21.** NetOps 1.0.22 converts the 1.0.21 state in place on first start. Run this conversion on a restored copy so that you can roll back. Keep the original 1.0.21 image on the host along with its release files and state volume. Do not rely on downloading them again.

The procedure has three blocks and a check: back up the 1.0.21 instance (block B2), install 1.0.22 cleanly (download and verify, prepare), restore the backup into it (block R2) and verify. The 1.0.21 instance, its directory and its state volume stay unchanged for a [rollback](#rollback). The new instance keeps the server name, port, CA, token, role configuration, data and retained audit records of the backup; MCP clients keep their configuration, token and CA file. No manual state migration is required. The syslog audit format is unchanged, so a receiver configured for 1.0.21 stays as it is.

Before the backup, finish open Admin operations with 1.0.21 (`admin recover`). After the upgrade, run and approve a fresh preview for each pending change. Restart any paged read begun before the upgrade at offset 0.

A 1.0.21 preview has no stored approval. In the default `enforce` mode its MCP apply is refused with `admin_approval_required`. Have a person review the new preview and run `docker compose exec netops netops admin approve PREVIEW_ID` in the new instance directory. To retain hash-only approval, run `docker compose exec netops netops admin approval-mode off --reason "…"`. Admin audits the mode change and applies made with approval off.

**Before backup, preserve the audit history you need and record the output of `audit pending`.** All local segments from 1.0.21 count against the owner group's half of the budget (128 MiB by default). Even without a read token, the first write to this group can remove expired segments and the oldest owner history above that limit. `audit pending` can only reconstruct entries from retained records.

For container timers, give UID 51000 private CA and token copies and a readable inventory. On the first `capture` with the exact `--lock-file` path directly under `/var/lib/netops/gateway`, NetOps takes ownership of a root:root regular lock only if it is empty, singly linked and mode 0600 in the private gateway directory. For custom paths, stop the timer and use `chown 51000:51000` on the dedicated lock and its private directory inside the container. See [Timer](../components/netops-helper/docs/history.md#timer).

Admin enrollments issued by 1.0.21 stay valid after the upgrade to 1.0.22 if the device configuration, administrator accounts, firmware, `notify` and the export status file stay the same. Use the MCP tool `admin_doctor` on a running instance or the CLI command `admin doctor` while the instance is stopped to check device readiness. [Admin operator commands](admin-configuration.md#admin-mcp-tools-and-operator-commands)

After the upgrade, Admin needs no notification channel: a configured ntfy channel and the Discord webhook of `netops check-intent --notify` keep working, and an instance without `notify` records `notification` `not-required`. [1.0.22 upgrade notes](../release/notes-1.0.22.md#upgrade)

Run the blocks of this section in order in one shell; they use the variables that the following block sets. The variable blocks B1 under [Back up state](#back-up-state) and R1 under [Restore state](#restore-state) are not part of this sequence: they set `BACKUP_FILE` to another file. The backup block B2 and the restore and check blocks R2 and R3 are part of it.

Docker lists the project and the directory of every NetOps instance on the host, also stopped ones:

```sh
docker ps -a --filter label=com.docker.compose.service=netops --format '{{.Label "com.docker.compose.project"}} {{.Label "com.docker.compose.project.working_dir"}} {{.Status}}'
```

The line of the 1.0.21 instance gives `OLD_INSTANCE` (directory) and `SOURCE_PROJECT` (project) below; its `version` check in [Before the upgrade](#before-the-upgrade) must print `1.0.21`.

For a 1.0.21 installation in `~/netops` with the default project `netops`, run the block unchanged. For an instance upgraded to 1.0.21, the directory may be `~/netops-1.0.21` and the project `netops-1021`. Use the directory and project from the listing above.

- `OLD_INSTANCE`: the directory of the 1.0.21 instance, if it is not `~/netops`.
- `SOURCE_PROJECT`: the project name of the 1.0.21 instance, if it uses another one through `-p` or `COMPOSE_PROJECT_NAME`.
- `NEW_RELEASE` and `NEW_INSTANCE`: only if you want other directories than `~/netops-1.0.22-release` and `~/netops-1.0.22`; use absolute paths of directories that do not exist yet.
- `BACKUP_DIR`: only if you want the backup somewhere other than `~/netops-backup`; use another absolute path.
- `RESTORED_PROJECT`: only if `netops-1022` is already used by an existing project or volume; use another valid Compose project name that no existing project or volume uses, because the restore needs an empty volume. The listing above shows only projects with containers; `docker volume ls` lists the state volume `netops-1022_netops-state` also of a project without containers.

The 1.0.22 instance gets the new project `netops-1022` in the new directory `~/netops-1.0.22`; see [Explicit project names](#explicit-project-names). Compose prefers a `COMPOSE_PROJECT_NAME` or `NETOPS_IMAGE` exported in the shell over the line in `.env`, so the block removes both from this shell; the commands for the 1.0.21 instance name its project and file explicitly. The following blocks use only these variables; where this section names `~/netops-1.0.22-release`, `~/netops-1.0.22` or `~/netops-backup`, or says that a command prints `netops-1022`, read your value instead. `umask 077` keeps the files that the following blocks create private, including `netops-ca.pem` in [Verify the upgrade](#verify-the-upgrade). In a new shell, run this block again before you continue:

```sh
umask 077
unset COMPOSE_PROJECT_NAME NETOPS_IMAGE
OLD_INSTANCE="$HOME/netops"
SOURCE_COMPOSE="$OLD_INSTANCE/compose.yaml"
SOURCE_PROJECT=netops
NEW_RELEASE="$HOME/netops-1.0.22-release"
NEW_INSTANCE="$HOME/netops-1.0.22"
RESTORED_COMPOSE="$NEW_INSTANCE/compose.yaml"
RESTORED_PROJECT=netops-1022
BACKUP_DIR="$HOME/netops-backup"
BACKUP_FILE="$BACKUP_DIR/netops-1.0.21-state.tar"
mkdir -p -m 700 "$BACKUP_DIR"
```

### Before the upgrade

Check that the 1.0.21 instance runs NetOps 1.0.21 and is healthy. Record the output of `mode show` for the post-upgrade comparison.

```sh
docker compose -f "$SOURCE_COMPOSE" -p "$SOURCE_PROJECT" ps
docker compose -f "$SOURCE_COMPOSE" -p "$SOURCE_PROJECT" exec -T netops netops version < /dev/null
docker compose -f "$SOURCE_COMPOSE" -p "$SOURCE_PROJECT" exec -T netops netops health < /dev/null
docker compose -f "$SOURCE_COMPOSE" -p "$SOURCE_PROJECT" exec -T netops netops mode show < /dev/null
docker compose -f "$SOURCE_COMPOSE" -p "$SOURCE_PROJECT" run --rm -T netops connection < /dev/null
docker compose -f "$SOURCE_COMPOSE" -p "$SOURCE_PROJECT" run --rm -T netops audit pending < /dev/null
```

`version` prints `1.0.21` and `health` prints `ready`. If the instance reports an incomplete final audit record, run `audit recover` as described in [Day-to-day operation](#day-to-day-operation) with the previous release before the upgrade. Note the MCP URL that `connection` prints: the verification of the new instance compares it. Note the entries that `audit pending` lists (NetOps prints nothing when there are none, Compose may print `Container ... Creating` and `Container ... Created` lines on standard error, see [installation step 7](#7-initialize-and-start)). Some entries may disappear when local segments expire or the new budget takes effect. Before it converts the state, the first start of the new release makes the checks listed in [Refused first start](#refused-first-start).

Back up the instance: run block B2 of [Back up state](#back-up-state), the block labelled **Block B2: backup** that starts with `STATE_MANIFEST=` and whose last command ends with `tar netops -C /var/lib/netops -cpf - . < /dev/null > "$BACKUP_FILE"`, unchanged in this shell. It uses `SOURCE_COMPOSE`, `SOURCE_PROJECT` and `BACKUP_FILE` from the block at the start of the upgrade; do not run block B1, which sets the values of a routine backup, and do not run the restore block R2. The backup block stops the instance. Keep the 1.0.21 instance directory with its `compose.yaml` and `.env` and its state volume unchanged, do not start the 1.0.21 instance again and do not remove it until the upgraded instance is verified: it is the rollback. Keep the backup as well.

### Download and verify the new release

The block creates the new directory `~/netops-1.0.22-release` (`NEW_RELEASE`) unless it exists, downloads `compose.yaml`, `env.example`, `netops-1.0.22-manifest.json`, `netops-1.0.22-SHA256SUMS` and `netops-1.0.22-SHA256SUMS.sigstore.json` from the 1.0.22 GitHub release into it, not into the instance directory, and verifies them there in the same way as for a new installation. It stops at the first failed command:

```sh
mkdir -p -m 700 "$NEW_RELEASE" && cd "$NEW_RELEASE" &&
(
  for f in compose.yaml env.example netops-1.0.22-manifest.json netops-1.0.22-SHA256SUMS netops-1.0.22-SHA256SUMS.sigstore.json; do
    curl -fsSLO "https://github.com/radek-cerny-soukr/netops/releases/download/v1.0.22/$f" || exit 1
  done
) &&
cosign verify-blob --bundle netops-1.0.22-SHA256SUMS.sigstore.json \
  --certificate-identity https://github.com/radek-cerny-soukr/netops/.github/workflows/release.yml@refs/tags/v1.0.22 \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com netops-1.0.22-SHA256SUMS &&
sha256sum -c --ignore-missing netops-1.0.22-SHA256SUMS
```

All commands must succeed: cosign prints `Verified OK` and sha256sum prints `OK` for `compose.yaml`, `env.example` and `netops-1.0.22-manifest.json`. After a failed download or check, run the block again in the same shell: it downloads all five files again into the release directory and overwrites those of the failed attempt.

### Prepare the 1.0.22 instance

The block creates `~/netops-1.0.22` (`NEW_INSTANCE`), copies `compose.yaml` and `env.example` from the verified release directory into it and writes its `.env`. It takes the pinned `NETOPS_IMAGE` from the verified 1.0.22 `env.example`, copies `NETOPS_BIND_IP`, `NETOPS_PORT`, `NETOPS_SERVER_NAME` and any explicit `NETOPS_CPUS`, `NETOPS_MEMORY` or `NETOPS_FORTIADC_BACKUP_KEY_FILE` from the 1.0.21 `.env`, then sets `COMPOSE_PROJECT_NAME` to the new project's name. It reads the old instance's files and stops at the first failed command, including when the new directory already exists.

```sh
mkdir -m 700 "$NEW_INSTANCE" && cd "$NEW_INSTANCE" &&
cp "$NEW_RELEASE/compose.yaml" "$NEW_RELEASE/env.example" . &&
mkdir -m 700 netops-key &&
umask 077 &&
grep '^NETOPS_IMAGE=' env.example > .env &&
grep -E '^NETOPS_(BIND_IP|PORT|SERVER_NAME|CPUS|MEMORY|FORTIADC_BACKUP_KEY_FILE)=' "$OLD_INSTANCE/.env" >> .env &&
printf 'COMPOSE_PROJECT_NAME=%s\n' "$RESTORED_PROJECT" >> .env &&
cat .env
```

Check that `cat .env` shows the 1.0.22 image pin, the old bind address, port and server name, and `COMPOSE_PROJECT_NAME=netops-1022`. It should also show a line for each of `NETOPS_CPUS`, `NETOPS_MEMORY` and `NETOPS_FORTIADC_BACKUP_KEY_FILE` set explicitly in the old `.env`. If the 1.0.21 instance runs on a one-CPU host without a CPU limit line, add `NETOPS_CPUS=1` to the new `.env`. The next block writes the resolved Compose configuration to `$BACKUP_DIR/compose-config-1.0.22.json` and downloads the pinned image with `docker compose pull --quiet` before the restore.

```sh
cd "$NEW_INSTANCE" &&
grep '^NETOPS_IMAGE=' "$NEW_RELEASE/env.example" .env &&
docker compose config --format json < /dev/null > "$BACKUP_DIR/compose-config-1.0.22.json" &&
jq -r '.name, .services.netops.image' "$BACKUP_DIR/compose-config-1.0.22.json" &&
test "$(jq -r .name "$BACKUP_DIR/compose-config-1.0.22.json")" = "$RESTORED_PROJECT" &&
test "NETOPS_IMAGE=$(jq -r .services.netops.image "$BACKUP_DIR/compose-config-1.0.22.json")" = "$(grep '^NETOPS_IMAGE=' "$NEW_RELEASE/env.example")" &&
docker compose pull --quiet < /dev/null
```

- **Expected output.** The two `NETOPS_IMAGE` assignments match, `jq` prints `netops-1022` and the pinned image of the 1.0.22 `env.example`, and both `test` commands succeed. If a `test` fails, the resolved project or image differs from the expected value, for example because of a variable exported in the shell; run the variable block at the start of the upgrade again and repeat this block. Check that `docker compose pull --quiet` exits successfully. With typical Compose settings it may display status messages such as `Image <image> Pulling` or `Image <image> Pulled`.
- **If it fails.** Each command runs only after the preceding one succeeded, so a failure shows as a nonzero exit status and the message of Compose. Repeat the block after you fix the cause.
- **Compose configuration file.** The redirection `>` has already truncated `compose-config-1.0.22.json` in `$BACKUP_DIR` to 0 bytes, also over a good file of the same name from an earlier run of this block, so after a failure of `docker compose config` the file may be empty or partial (and may still parse); do not use it, whatever its size and whatever `jq` does with it.
- **Missing values.** If `docker compose config` fails with `Set NETOPS_BIND_IP`, `Set NETOPS_PORT` or `Set NETOPS_SERVER_NAME`, the `.env` of the 1.0.21 instance lacks that line; add it to the new `.env` with the value that the 1.0.21 instance uses.
- **Image download.** If GHCR reports `content descriptor ... from remote: not found`, wait about a minute and repeat the pull with the same image digest. For other pull failures, check access to `ghcr.io` and repeat the block when the cause is fixed. No registry login is needed; the 1.0.21 instance stays stopped and unchanged meanwhile.

Do not run `init` in the new instance.

### Restore and start the 1.0.22 instance

Use the new `compose.yaml` and the empty `netops-key` directory created above. The mount `./netops-key:/etc/netops-key:z` is required.

Restore the backup: run block R2 of [Restore state](#restore-state), the block labelled **Block R2: restore and start** that starts with `STATE_MANIFEST=` and ends with `up -d --wait`, unchanged in this shell, then block R3, the checks that follow it. They use `BACKUP_FILE`, `RESTORED_COMPOSE` and `RESTORED_PROJECT` from the block at the start of the upgrade; do not run block R1, which sets the values of a plain restore, and do not run the backup block B2. The restore block starts the instance as its last command, after the restored state matches the manifest of the backup.

Do not run `init` and do not run `docker compose down -v` at any point of the upgrade. The first start of the new release converts the restored state: it makes the checks in [Refused first start](#refused-first-start), the later ones under the instance lock after it reads the gateway configuration again, then changes the recorded product version from `1.0.21` to `1.0.22`. It creates `netops-key/state.key` and encrypts the role vaults (including delegated Auditor vaults), current and retired CA keys and token files. The log lists converted paths after `netops: encrypted the private state files of the previous release with the state key`. Clients retain their CA and tokens. [Back up the new key immediately](#back-up-the-state-key). Keep the untouched 1.0.21 volume for rollback. A process of the new release started while another process still runs on the same state, for example with `docker compose run` or `docker run`, is refused with `An existing instance is using this state; stop it before starting or upgrading` and changes nothing.

Until this first start, the restored state still belongs to 1.0.21. Operator commands of the new release that change state, including `init`, `token rotate`, `configure`, `ca rotate` and `audit recover`, refuse it with `State belongs to NetOps 1.0.21; start NetOps 1.0.22 to upgrade it before running this command. Do not reinitialize existing state` and change nothing; `connection`, `ca`, `token show` and the `audit` reads keep working. Run the start that this message asks for in the 1.0.22 instance directory, where `.env` names the 1.0.22 project, for example `cd "$NEW_INSTANCE" && docker compose up -d --wait`. An interrupted procedure can be completed by repeating its remaining steps.

### Verify the upgrade

Run these commands in the directory of the 1.0.22 instance, in a shell without an exported `COMPOSE_PROJECT_NAME` or `NETOPS_IMAGE` (the variable block at the start of the upgrade removes them). They need no `-p`: its `.env` names the project `netops-1022`, and every later command of this guide in that directory addresses the 1.0.22 instance in the same way:

```sh
cd "$NEW_INSTANCE"
docker compose exec -T netops netops version < /dev/null
docker compose exec -T netops netops health < /dev/null
docker compose exec -T netops netops mode show < /dev/null
docker compose run --rm -T netops connection < /dev/null
docker compose run --rm -T netops audit tail --lines 5 < /dev/null
docker compose run --rm -T netops audit pending < /dev/null
docker compose run --rm -T netops ca < /dev/null > netops-ca.pem
```

- **Expected output.** `version` prints `1.0.22`, `health` prints `ready` and `connection` prints the same MCP URL as the `connection` of the 1.0.21 instance that you noted before the backup. The hint `(add -p <instance> before run for an additional instance)` that `connection` prints does not apply in this directory: its `.env` names the project, so the commands need no `-p`.
- **Security modes.** The `disclosure`, `disclosure_source`, `admin_gate` and `admin_gate_source` fields of `mode show` match the recorded 1.0.21 output; an instance that never set a disclosure mode shows `"disclosure": "strict"` and `"disclosure_source": "default"`.
- **With local audit**, `audit tail` prints up to the last five audit records in read order, each as one line of JSON. The converting `instance_start` with the `upgrade` field is among them unless MCP clients that connected after the start have already added five newer records; then `audit export` holds it in the full history. An instance whose audit holds fewer records prints all of them. This shows that the audit of the new instance can be read.
- **With syslog audit** `audit tail` can print nothing: locally there is only the queue of records not yet delivered and, on an instance switched from local audit, its earlier local segments, while the delivered records are at the receiver, where you verify them.
- **CA file.** The upgrade keeps the instance CA, and the last command exports it into the 1.0.22 directory; point MCP clients that read `netops-ca.pem` from the old directory, for example through `NODE_EXTRA_CA_CERTS`, to `$NEW_INSTANCE/netops-ca.pem` before you remove the old directory.

The `instance_start` audit record of the converting start names both versions as `"upgrade": {"from": "1.0.21", "to": "1.0.22"}`; later starts have no `upgrade` field. With local audit, list the `instance_start` records with their time and content:

```sh
cd "$NEW_INSTANCE" &&
AUDIT_EXPORT="$BACKUP_DIR/netops-audit-export-$(date -u +%Y%m%dT%H%M%SZ).jsonl" &&
(
  umask 077
  set -C
  docker compose run --rm -T netops audit export < /dev/null > "$AUDIT_EXPORT"
) &&
jq -c 'select(.direction == "instance_start") | {time, payload}' "$AUDIT_EXPORT"
```

- **Expected output.** The line of the converting start contains `"upgrade":{"from":"1.0.21","to":"1.0.22"}`; the lines before it are earlier starts that the audit still retains. Retention and the audit budget can have removed older lines.
- **Export file.** The export file `netops-audit-export-<UTC time>.jsonl` stays in `$BACKUP_DIR`, and `$AUDIT_EXPORT` names it in the same shell; each run writes a new file named by its start time, and an existing file is never overwritten (`set -C`).
- **If it fails.** `jq` runs only after `audit export` succeeded: if the export fails or reports a faulty segment, the exit status is nonzero, the message of NetOps is printed and `jq` prints nothing. With a faulty segment (exit status 1) the file holds the readable records but not an incomplete final record or a record that is not valid JSON, so it is not complete; continue according to the message, for an incomplete final audit record see [Day-to-day operation](#day-to-day-operation).
- **With syslog audit**, `audit export` holds only the records not yet delivered (and, after a switch from local audit, the earlier local segments), so the line of the converting start is usually not there: look for the `instance_start` record with the `upgrade` field in the archive of the receiver instead.

The converting start writes this record only after every role is ready:

- **Pending upgrade file.** Before it converts the state, the converting start writes the private file `gateway/upgrade-pending.json` with both versions, and it removes that file only after the record is written.
- **Resumed record.** If the converting start stops before it writes the record, for example because a role refused to start (see [Refused first start](#refused-first-start)) or after an interruption, the next start does not convert again but writes the record once every role is ready, with `"upgrade": {"from": "1.0.21", "to": "1.0.22", "resumed": true}`, and `docker compose logs netops` of that start reports `netops: the converting first start from 1.0.21 stopped before its audit record; this start records the upgrade`. The time of that record is the time of the completing start, not of the conversion. A stop between that record and the removal of the file repeats the record with `"resumed": true` at the following start.
- **If it fails.** A start that finds the file for another version than the state refuses with `Pending upgrade record does not match the state; inspect private state and audit before retrying`; do not remove the file, restore the backup as described in [Rollback](#rollback). If no `instance_start` record since the upgrade has the `upgrade` field, that is a defect; report it.

With local audit, compare `audit pending` with your saved list and check missing entries against the backup. Removal of a segment does not resolve a pending operation. With syslog audit, look for delivered records at the receiver. Then make one call with each MCP client without changing its configuration, for example the first `helper_status` call above, and find its request and response: with local audit in `audit tail` or `audit export`, with syslog audit at the receiver.

### Explicit project names

The 1.0.21 instance keeps its project: `netops`, or the name it uses with `-p` or `COMPOSE_PROJECT_NAME`; it is `SOURCE_PROJECT` of the backup. The 1.0.22 instance uses the new project `netops-1022`, because the restore needs an empty volume, and its `.env` names it as `COMPOSE_PROJECT_NAME`. Compose reads that line from the `.env` beside the `compose.yaml` it uses, so every `docker compose` command for the 1.0.22 instance directory, also without `-p` and also the commands quoted in NetOps messages, addresses the 1.0.22 instance and its volume; `-p` overrides it, and so does a `COMPOSE_PROJECT_NAME` exported in the shell, which Compose prefers over `.env`. The shipped `compose.yaml` sets `name: netops`. Without `-p`, `COMPOSE_PROJECT_NAME` or a Compose file `name:`, Compose uses the project directory's basename.

### Several operators of one instance

Installations with the same project name on the same Docker daemon share a Compose project. With the shipped `name: netops` and no override, this can happen across directories or user accounts. A previous `compose.yaml` and `.env` still address the 1.0.21 instance if they resolve to its project name on the same daemon: `docker compose` there can start it again on its unchanged state and the same port, and its `token rotate` changes only the token of that state. All operators of one instance switch to the 1.0.22 instance directory, whose `.env` names its project, and coordinate the downtime. Keep the 1.0.21 instance stopped while 1.0.22 runs. An independent instance uses its own explicit `-p` project and its own port.

### Refused first start

Before the first start of the new release converts the state, it checks the state in the order of the list below and stops at the first check that fails. A refusal during these pre-conversion checks leaves the state version unchanged. The gateway configuration still records `1.0.21`, and `docker compose logs netops` reports the reason as `netops: <reason>; operation failed without automatic retry`. As for an incomplete audit record, the supplied restart policy can leave Compose showing `Restarting`, and `up --wait` then fails. The first start refuses:

- a gateway configuration `gateway/config.json` that is missing: `NetOps is not initialized; run docker compose run --rm netops init first`; that cannot be read as a private file of the gateway user or is not valid JSON or holds a duplicate key, NaN or Infinity: `Initialized private state cannot be read safely; initialize a new instance or use the matching release to inspect existing state`; or that records another state schema or a product version other than `1.0.21` and `1.0.22`: `Unsupported state schema; use the matching NetOps release and its verified recovery procedure` or `State belongs to another product version; automatic upgrade or downgrade is refused. Use the verified release procedure`. A container that runs as a user other than root and the gateway user, for example with a `--user` override, cannot read an existing gateway configuration and is refused here with the second message;
- what every start of NetOps 1.0 checks before it uses the state: a container that does not run as root but can read the gateway configuration, for example with `--user 51000`: `Initialization and the short start bootstrap require the declared container user and capabilities`; a state path `/var/lib/netops` that is a symbolic link to a directory: `State must be a real directory`; data in it other than the role directories `gateway`, `helper`, `auditor` and `admin`: `State contains data outside the NetOps 1.x layout; 0.x volumes are not migrated or modified`; a runtime directory `/run/netops` that is missing: `Operation failed; inspect private state and audit before retrying`, or that is not a real directory: `State and runtime must be real directories`; a role directory in `/var/lib/netops` that is not a directory owned by its role user with mode 0700, or in `/run/netops` with mode 0755: `Unsafe state directory ownership or permissions`. Before it checks the role directories, the start gives `/var/lib/netops` and `/run/netops` owner root and mode 0711, and it creates a missing role directory;
- an instance lock `gateway/instance.lock` that is not a single regular file, is owned by a user other than the gateway user or root, or has permissions for group or others, with the messages for files below; a missing lock is created and a lock owned by root is given to the gateway user. A lock that another process of the same state holds: `An existing instance is using this state; stop it before starting or upgrading`. Under the lock the start reads the gateway configuration again, with the messages of the first item;
- audit limits in the gateway configuration outside the supported range: `Invalid audit disk budget or retention`;
- an audit directory `gateway/audit` that exists but is not a directory owned by the gateway user with mode 0700, for example a directory with mode 0750 or 0755, or a symbolic link: `Unsafe audit directory ownership or permissions`;
- a rejection summary `gateway/audit/rejections.json` that exists, also as a dangling symbolic link, but is not a private file of the gateway user, is larger than 4096 bytes, is not valid JSON or is not a JSON object whose `counts` object holds `authentication_required` and `https_required`, with the messages for files and content below; and a rejection summary with a count that is not an integer from 0 to 9223372036854775807: `Invalid rejection summary`;
- with local audit, an audit segment `gateway/audit/*.jsonl` that is not a private file of the gateway user, with the messages for files below, or that ends with an incomplete final audit record: `Incomplete final audit record` followed by the advice to run `audit recover`;
- a `NETOPS_SERVER_NAME` whose IDNA form, compared without letter case, differs from that of the name the instance was initialized with (so neither a difference only in letter case nor the `xn--` form of the same name is refused, and names that the IDNA codec of Python maps to the same form, such as `ß` and `ss`, count as the same): `NETOPS_SERVER_NAME is <new name> but the instance CA and certificate are bound to <name>; restore the previous value: the server name is fixed at init and a different name needs a new instance`; a value that the IDNA codec of Python cannot encode is refused with the text of that error instead;
- CA and server certificate files `gateway/ca.pem`, `gateway/ca.key`, `gateway/server.pem` and `gateway/server.key` that are missing, are not private files of the gateway user, cannot be read or do not match: `Instance CA or server certificate files are missing or do not match, for example after an interrupted CA rotation` followed by the advice to run `ca rotate`; and, when the server certificate expires within 2 days, a CA that expires within 7 days: `Instance CA expires within 7 days and cannot renew the server certificate` followed by the same advice;
- an Auditor configuration `auditor/config.json` that exists, also as a dangling symbolic link, but is not a private file of the Auditor user, is larger than 4 MiB, is not valid JSON, is not a JSON object or does not hold text values for `tenant` and `catalog`, with the messages for files and content below;
- with Admin enabled, an Admin configuration `admin/config.json` that is missing, with `Operation failed; inspect private state and audit before retrying`, or that is not a private file of the Admin user, is larger than 4 MiB, is not valid JSON or is not a JSON object, with the messages for files and content below. With Admin disabled it is not read.

A private file is a single regular file, neither a symbolic link nor a file with further hard links, owned by the user of its role (gateway 51000, Auditor 51002, Admin 51003), readable by that user and without permissions for group or others; modes 0600 and 0400 are private. Unless the list names another message, a file that is not private is refused with `Unexpected file owner`, `Private file permissions are required` or `A single-link regular file is required`, a file above its size limit with `File exceeds its documented size limit`, a file that changes while it is read with `File changed during read` or `File length changed during read`, and a symbolic link or a file that cannot be opened for a reason other than being missing with `Operation failed; inspect private state and audit before retrying`, or with `NetOps could not access required files; check ownership and permissions` when access is denied. In the same way, unless the list names another message, content that the JSON parser refuses is reported with the message of the parser, and other invalid content with only an error type: a missing key such as `counts`, `tenant` or `catalog` with `KeyError`, a JSON value of the wrong type, for example a list instead of an object or a number instead of text, with `TypeError` and, for the Admin configuration, with `AttributeError`, and very deep nesting with `RecursionError`. A gateway configuration edited by hand is refused only where a check in the list cannot use a setting, in the same way, with the text of the error or only its error type, for example a removed `audit` setting or its `mode`, or a removed `server_name` or `admin_enabled` setting, with `KeyError`. A removed audit limit `budget_bytes`, `segment_bytes` or `retention_seconds` uses its default, and an audit limit is converted to an integer before the range check. These messages do not name the file; check the files and directories in the order of the list. A missing audit directory, a missing rejection summary and a missing Auditor configuration pass; the Auditor then uses the default tenant and catalog.

State that NetOps created passes the checks of files and directories in this list: NetOps writes these files with mode 0600 for the user of their role and creates the audit directory with mode 0700 for the gateway user. A refusal by one of these checks therefore points to a file or directory that was changed by hand, for example its owner, its mode or a symbolic link in its place, or to state restored with other owners or modes; NetOps does not correct them. NetOps 1.0.21 makes the checks of the gateway state in this list, from the audit limits to the CA and server certificate files, on every start, so they refuse state of a 1.0.21 instance that started and reported `ready` only when it was changed or restored with other owners or modes after that start. Stop the instance, give the file or directory from the list the owner and mode described here and start the new release again. Do not run `init`, and keep the backup until the upgraded instance is verified.

The first start checks the Auditor and the Admin configuration only as far as the list says: as a private file of the role user that holds a JSON object and, for the Auditor, text values for `tenant` and `catalog`. If either configuration fails these checks, NetOps stops before converting the state. Everything else that the roles need is checked only by the roles after the conversion, when they start or when they handle a call, for example the values of `tenant` and `catalog`, such as a value with a NUL character or an unknown catalog, the Auditor store `auditor/store.sqlite` and, when the Admin configuration lists devices, the complete Admin configuration. A first start that a role refuses when it starts has already converted the state to 1.0.22, and the instance does not start: `docker compose logs netops` reports `RuntimeError` for the gateway and, for the role, one of the messages above or only an error type such as `ConfigurationError`. Such a start writes no `instance_start` audit record: the converting start writes that record, with the `upgrade` field, only after every role is ready. After the correction the next start does not convert again; once every role is ready it writes the record with `"resumed": true` in the `upgrade` field, as [Verify the upgrade](#verify-the-upgrade) describes. Stop the instance, correct the configuration and start the instance again, or restore the backup as described in [Rollback](#rollback).

### Interrupted first start

Keep the same key directory throughout recovery. The version update precedes encryption. If encryption stopped partway through, the next start with the matching key converts the remaining plaintext files. Do not delete the key or try to start 1.0.21 against this volume.

After a power loss or a killed container during the first start of the new release, the gateway configuration is either still the previous one or completely converted. A private temporary file whose name starts with `.netops-` can remain in the state volume. It is not authoritative state and not a commit; NetOps neither reads nor removes it automatically. Start the instance again with the new release and verify it as above. If the configuration was still the previous one, that start converts it and, once every role is ready, records the `upgrade` field. If the version was already updated, that start skips the version change and checks for remaining files to encrypt. Once every role is ready it records the `upgrade` field with `"resumed": true`, as [Verify the upgrade](#verify-the-upgrade) describes. A first start that one of the checks in [Refused first start](#refused-first-start) refuses, for example because of an incomplete final audit record, a changed `NETOPS_SERVER_NAME`, missing, unreadable or mismatched CA and server certificate files, a CA that expires too soon to renew the server certificate, an audit directory or a state file with a changed owner or mode, or an unreadable Auditor or Admin configuration, is refused before the conversion: the gateway configuration still records `1.0.21`. Recover an incomplete final audit record with the release that the state belongs to: `audit recover` of the new release refuses state that is not yet converted, with the message above, and changes nothing.

### Rollback

A release refuses state that a newer release has started on. Setting `NETOPS_IMAGE` back to the previous digest is not a rollback: NetOps 1.0.21 then does not start, its log reports `State belongs to another product version; automatic upgrade or downgrade is refused. Use the verified release procedure`, and the state does not change. Do not edit the product version recorded in the state by hand; that is not a rollback either.

The way back is the 1.0.21 instance that the upgrade left unchanged. Its state is that of the backup and does not contain audit records written after it.

The blocks of this section use the variables `SOURCE_COMPOSE`, `SOURCE_PROJECT`, `RESTORED_COMPOSE`, `RESTORED_PROJECT` and `BACKUP_DIR` of the block at the start of [Upgrade from the previous release](#upgrade-from-the-previous-release). A rollback usually runs in a new shell, where they are empty; then run that block again first, with the values of your upgrade. It only sets the variables and `umask 077`; `mkdir -p` leaves the existing backup directory unchanged.

Keep the audit records written after the backup before the rollback: stop the 1.0.22 instance and, with its project and Compose file, write the export to a new private file:

```sh
docker compose -f "$RESTORED_COMPOSE" -p "$RESTORED_PROJECT" stop &&
(
  umask 077
  set -C
  docker compose -f "$RESTORED_COMPOSE" -p "$RESTORED_PROJECT" run --rm -T netops audit export < /dev/null > "$BACKUP_DIR/netops-audit-after-upgrade-$(date -u +%Y%m%dT%H%M%SZ).jsonl"
)
```

With local audit the export holds the complete retained audit history of the 1.0.22 instance: the records restored from the backup and the records written after it. With syslog audit, records already delivered are no longer in the export; keep the receiver archive, which holds them, together with the export, which holds only the records still queued and, after `configure syslog`, the earlier local segments. Keep the 1.0.22 instance stopped.

With syslog audit the receiver keeps its configuration and its part archive. The 1.0.21 instance sends the records of its queue again, also those that 1.0.22 already delivered; the persistent record ID identifies each repeated record.

Then start the 1.0.21 instance with its own Compose file and project and check it with the commands of [Before the upgrade](#before-the-upgrade):

```sh
docker compose -f "$SOURCE_COMPOSE" -p "$SOURCE_PROJECT" up -d --wait &&
docker compose -f "$SOURCE_COMPOSE" -p "$SOURCE_PROJECT" ps
```

Then check the 1.0.21 instance:

- **Version and connection.** The commands of [Before the upgrade](#before-the-upgrade) print `1.0.21` and `ready`, and `connection` prints the MCP URL that you noted before the backup.
- **State and audit.** The 1.0.21 instance resumes the state, CA and token kept for rollback and writes an `instance_start` without an `upgrade` field. With local audit, check the retained backup history and compare `audit pending` with the entries noted before the backup; retention and the audit budget still apply. With syslog audit, queued records can disappear locally after delivery, so verify them and this start in the receiver archive. The records written by 1.0.22 after the backup remain in the saved export and, with syslog audit, the receiver archive.
- **MCP clients.** If neither the token nor the CA was rotated after the backup, clients keep working with the same credentials and CA file; point a client that uses `$NEW_INSTANCE/netops-ca.pem` back to the `netops-ca.pem` of the 1.0.21 directory before you remove the 1.0.22 directory. Otherwise, before reconnecting to the rollback instance, load its token and export its CA using its own Compose file and project, then update every client. A CA file exported from the upgraded instance after CA rotation does not authenticate the rollback instance.
- **Role reads.** Repeat the role reads used before the backup, for example the first `helper_status` call, and find their request and response in the audit, before you remove the 1.0.22 instance.

Both instances use the same port: keep the 1.0.22 instance stopped and never run both at once. Remove the 1.0.22 instance and its volume with `docker compose -f "$RESTORED_COMPOSE" -p "$RESTORED_PROJECT" down -v` only after the rollback is verified and the export is kept. If the 1.0.21 instance or its volume was changed, restore the backup as described in [Back up and restore state](#back-up-and-restore-state) with the 1.0.21 release files instead.

## Auditor operator workflows

Configure a private Auditor tenant/catalog and optionally its own inventory/vault with the stopped instance. The smallest valid `auditor-private.json` is the one init writes:

~~~json
{"tenant": "default", "catalog": "fortios"}
~~~

`tenant` is your own label for this audit scope (a string without the U+001F character, which separates finding-fingerprint components) and `catalog` is `fortios`, `exos`, `fortiadc`, `fortiswitch`, `cisco-ios`, `cisco-nxos`, `arista-eos`, `juniper-junos`, `fabric-engine`, `ruckus` or `linux` (FortiADC is audited from a Helper export, see [FortiADC export and metadata](#fortiadc-export-and-metadata); FortiSwitch units are read through their FortiLink controller, see [FortiSwitch Auditor](../components/netops-auditor/docs/fortiswitch.md)). To collect from devices, add `inventory` and `vault` together, using the shared inventory/vault schemas linked above, including the device's auditor section. Auditor credentials remain separate from Helper and Admin. The following offline workflow evaluates a snapshot from stdin and stores its finished findings in the protected Auditor store; it does not contact a device. Exit codes for findings retain their existing meaning (a report with findings can return a nonzero code). `snapshot.cfg` is the FortiOS configuration text printed by `show`, which `collect` reads in one held SSH session without changing the console settings; for `--platform exos` it is the output of `show configuration`. The release contains no sample snapshot. A management rule that an operator policy requires is evaluated only when the snapshot contains its configuration section; see the [management-policy reference](../components/netops-auditor/docs/management-policy.md).

~~~sh
docker compose stop
docker compose run -T --rm netops configure auditor < auditor-private.json
docker compose run -T --rm netops auditor run --platform fortios --device example-device --config - --json < snapshot.cfg
docker compose run --rm netops auditor status --device example-device --json
docker compose up -d --wait
~~~

The configured tenant and the private persistent store are defaults for run, collect and status: for these three commands NetOps supplies `--tenant` and `--store` (and for collect `--inventory`) from the configuration, so the normal workflow does not pass them although `auditor run --help` lists them as required; an explicit value still overrides the default. With `--config -`, NetOps copies standard input to a private temporary file `/var/lib/netops/auditor/.snapshot-*` for the run and removes it afterwards; an error about the snapshot, such as a parse error, names that file. For an explicitly configured device, replace the offline run command with:

~~~sh
docker compose run --rm netops auditor collect --device example-device --json
~~~

For FortiOS the account enrolled for collection must be a `super_admin` administrator, which can write; restrict it with `trusthost` to the collector (reasons in the [account model](account-model.md#auditor)). Collection uses the Auditor's private inventory and vault and verifies device SSH host keys or HTTPS certificates. No credential is copied from another role. Finished findings are then read through the authenticated MCP endpoint. Changing tenant/catalog preserves the store; it changes which tenant/catalog the MCP reader selects. `run --sarif` prints the report as SARIF on standard output instead of text or `--json`. NetOps 1.0 places operator files in the container only through `configure` (JSON on standard input), `auditor import-snapshot`, `auditor import-policy` and `auditor run --config -`; a path such as `/dev/stdin` is refused under the Auditor UID with `Permission denied`. The engine options and commands that read other operator files inside the container, `--suppressions` of `run` and `collect`, `merge-sarif` and `schema-check` (see [measured schema rules](../components/netops-auditor/docs/cis-mapping.md#measured-schema-rules)), therefore have no supported way to receive their input files and are not a supported operator workflow in NetOps 1.0. NetOps supplies `--tenant` and `--store` for `run`, `collect` and `status`, and `--inventory` for `collect`. For a collection target with a credential reference, it also supplies the private Auditor `--vault` unless explicitly overridden. Other engine input options require their documented inputs. Operator workflows are refused while NetOps is running, with one exception described in [Collect while NetOps is running](#collect-while-netops-is-running).

Each finished finding has a state, defined in the [Auditor MCP tools](../components/netops-auditor/docs/tools.md#finding-states) reference. A finding stays `new` on every later run until it is accepted into the device baseline: add `--baseline-accept --accepted-by <name> --note <text>` to `run` or `collect`. That run accepts every finding it records and still reports them as `new`; later runs report them as `open-known`. A run that is not completely evaluated, for example when collection detects recognized truncation or a missing configured required_sections entry, is refused with `cannot accept a baseline from an unevaluated audit` and is not recorded.

### Auditor tools and catalogues

The Auditor evaluates configurations against a rule catalog and stores finished findings in a private store. NetOps 1.0.22 includes catalogs for FortiOS (43 rules), FortiSwitch (27), Switch Engine (27), FortiADC (9), Arista EOS (20), Cisco IOS/IOS XE (22 in a shared catalog), Cisco NX-OS (19), Juniper Junos (19), Fabric Engine (24), Ruckus (19) and Linux (28). Use `list_rules` to see the rules of the catalog selected on your instance.

Operator commands (the running instance also accepts `auditor run`, `collect` and `status` through `docker compose exec`):

- `auditor run` evaluates a configuration snapshot from standard input offline, without contacting a device; output as text, `--json` or `--sarif`.
- `auditor collect` reads the configuration from an explicitly configured device through one pinned channel (`ssh` or `fortios-rest`, with host-key or TLS fingerprint verification); the Auditor never changes a device, but on FortiOS it collects with a `super_admin` administrator, which can write (see [Known limitations](compatibility-boundaries.md#known-limitations)).
- `auditor import-snapshot` and `auditor import-policy` place reusable snapshots and operator management policies into private state.
- `--baseline-accept` accepts the findings of a run into the device baseline; later runs report them as `open-known`.

The Switch Engine SSH collector recognizes the end of the configuration on X435-8P-4S, X440G2-12p-10G4 and EXOS-VM (since 1.0.14) and on X670G2-48x-4q, 5320-48T-8XE and 4220-12P-4X (since 1.0.18). On a different model, `unknown-end-format` means the module defaults remain unproven. Check the coverage before interpreting a `not-evaluated` rule. FortiOS audits with `external_aaa_required` can use an LDAP endpoint linked to the administrator through a user group. [Verified Switch Engine scope](verified-support.md#switch-engine-bounds) · [FortiOS rules](../components/netops-auditor/docs/fortios.md)

The MCP tools read stored findings and catalogs. With a separate delegated token and a collection grant, `audit_collect` starts a read-only FortiOS, Fabric Engine, Linux, Ruckus Unleashed or Ruckus ZoneFlex SSH audit.

| Tool | Behavior |
|---|---|
| `audit_status` | Per device: `fresh`, `stale`, `never` or `incomplete`, finding counts per severity and state |
| `list_rules` | Rules of the configured catalog with ID, version, class, severity, title and references |
| `rule_detail` | One rule with remediation, evidence fields and known false positives |
| `list_findings` | Findings of the last run with state (`new`, `open-known`, `gone`, `not-evaluated`) and optional grouping by object |
| `finding_detail` | One finding with its baseline and suppression record |
| `compare` | `added`, `removed` and `kept` findings between two completely evaluated runs |
| `findings_summary` | Brief filtered findings across the devices of the tenant (rule, object, severity, state; no evidence), with counts before and after the filter |
| `schema_report` | Refused in 1.0 (no schema report manifest is configured) |
| `audit_collect` | For an authorized delegate, collect the enrolled FortiOS, Fabric Engine, Linux, Ruckus Unleashed or Ruckus ZoneFlex device into the profile store and return the committed run ID and coverage. [Configure delegation](../components/netops-auditor/docs/tools.md#delegated-ssh-collection) |

See [Auditor tools](../components/netops-auditor/docs/tools.md) · [Collection channels](../components/netops-auditor/docs/channels.md) · [Management policy](../components/netops-auditor/docs/management-policy.md)

### Collect while NetOps is running

`auditor collect`, `auditor run` and `auditor status` can also run inside the running instance, so one collection no longer stops Helper, Admin and the MCP endpoint:

~~~sh
docker compose exec netops netops auditor collect --device example-device --json
docker compose exec -T netops netops auditor run --platform fortios --device example-device --config - --json < snapshot.cfg
docker compose exec netops netops auditor status --device example-device --json
~~~

- **Supported path:** only `docker compose exec` into the running container. A `docker compose run` next to a running instance is still refused (`Another NetOps instance or operator workflow holds the state; ...`): NetOps recognizes the running instance by the holder of its existing instance lock, which must be the instance's own gateway process in the same container. If the kernel lock table also lists a lock on another file with the same inode number (another btrfs subvolume of the same file system), NetOps accepts the gateway only when it can confirm that only the gateway has the instance lock open; otherwise the command is refused. The check reads the descriptors of each lock holder in `/proc`; when it cannot (a holder in another PID namespace, missing permission, a process that has already exited) the holder is not confirmed, and `collect` is refused rather than guessed, so repeat it or stop the instance. Among several mounts at the same depth, the mount lookup for the lock file takes the last `mountinfo` line, the one mounted on top (an overmount). Keep the image default user; `--user` overrides are refused as before, and the command still drops to the Auditor UID with its private inventory, vault and store.
- **One instance Auditor write at a time.** These three commands take the private lock `auditor/store.lock`. A second concurrent command is refused with `Another Auditor write is running ...`. The tenant, catalog, inventory and vault of the instance Auditor are configured while stopped. Snapshot and policy imports also require the stopped instance. The [delegation configuration](../components/netops-auditor/docs/tools.md#delegated-ssh-collection) can update caller grants during a delegated collection through `docker compose exec`.
- **Consistent reads:** the store uses the SQLite write-ahead log (WAL). One MCP call reads in one read transaction one committed state, so it returns the previous or the new run, never a mix; a long MCP call does not hold up the COMMIT of a running `collect`, and the COMMIT does not hold up the call. Writers wait up to 15 seconds for each other instead of failing with `database is locked`. An older store in rollback-journal mode, for example one restored from a 1.0.10 backup of a store from 1.0.9 that no writer of 1.0.10 opened, is switched to WAL once, without changing its data, by the first writer open (`collect`, `run`, `status`); until then a COMMIT waits for a running MCP call, at most 15 seconds.
- **Audit:** `collect` and `run` (with the stopped or the running instance) write an operator preflight record (`"action": "operator-preflight"`, `"workflow": "collect"` or `"run"`) before any device contact; if it cannot be written the command is refused. After the command, a record with the same correlation (`"action": "operator-result"`) holds the exit code and the stored `run_id` (`null` when no run was stored); an interrupted command is recorded with `"completed": false`. If only the result record cannot be written, the command keeps its exit code and prints a warning. The gateway and the command write the audit directory under one interprocess lock in local and syslog mode, so neither process loses or duplicates a record during rotation, budget deletion or syslog delivery.
- **Resources:** the command shares the container limits with the running instance (`mem_limit` 1 GiB, 128 processes). A collected snapshot (at most 64 MiB) is kept in memory, not in `/tmp`; SSH/SFTP collection writes only small private key and host-key files to `/tmp` (64 MiB tmpfs), and `run --config -` stages its input in the private Auditor state, not in `/tmp`. Avoid collecting the largest snapshots during heavy Helper or Admin use.

### Private snapshot and policy files

Import reusable inputs while the instance is stopped. Importing an input does not run an audit or create finished findings; use run or collect to evaluate it. Contents travel only through stdin; imports run under the isolated Auditor UID and create mode-0600 files in its private state. Names contain 1–64 ASCII letters, digits, underscores or hyphens and start with a letter or digit. Existing names are refused; use a new name for changed input.

~~~sh
docker compose run -T --rm netops auditor import-snapshot --name example-device < snapshot.cfg
docker compose run -T --rm netops auditor import-policy --name example-policy --platform fortios < operator-policy.json
~~~

The commands print only their private destinations: /var/lib/netops/auditor/inputs/example-device.conf and /var/lib/netops/auditor/inputs/example-policy.policy.json. A snapshot must be UTF-8 and at most 64 MiB; import does not certify completeness. A policy must match the declared platform, pass the existing strict policy validation and be at most 256 KiB; it may be a management policy, a management policy with `audit_intent`, or only `audit_intent` (`--platform` fortios, exos, cisco-ios, cisco-nxos, arista-eos or juniper-junos), validated as for `--policy`. FortiOS and Switch Engine policy examples, the audit intent and every field are in the [management-policy reference](../components/netops-auditor/docs/management-policy.md). No bind mount or broader role permissions are needed.

For the file collection channel, set the Auditor inventory source to the printed snapshot path, retain its required_sections, and use the normal collect command. To apply the imported policy, add --policy /var/lib/netops/auditor/inputs/example-policy.policy.json to run or collect. Choose the policy before the device's first run or collect: a device already evaluated without it, or with another policy, is refused with `operator policy differs from this device history; use a separate store for the new policy`, and MCP reads only the configured store, not a separate one. Configure the inventory through configure auditor as above. Imports and finished results persist in the same named volume across restart. Changing a policy still requires a separate store as described in the management-policy reference; importing a new filename does not migrate existing history.


### FortiADC export and metadata

Use `auditor collect` for live FortiADC collection over pinned SSH. Setting the FortiADC inventory entry's `auditor.tls_fingerprint` also enables the certificate expiry check through management HTTPS. The default warning window is 30 days. [FortiADC certificate-expiry policy](../components/netops-auditor/docs/management-policy.md#fortiadc-certificate-expiry)

For offline configuration auditing, export the configuration through Helper and use `auditor run`. The measured product is FortiADC-KVM 7.6.7 build 0676. [Auditor tools reference](../components/netops-auditor/docs/tools.md#fortiadc-snapshots)

1. Select the catalog with the stopped instance, for example `{"tenant": "default", "catalog": "fortiadc"}` through `configure auditor` as above. The `list_rules` tool lists the FortiADC catalog.
2. With the instance running, read the export with the Helper tool `config_read`: `platform` `fortiadc`, `section` `all`, `include_all` `true`, `redaction` `full` and `include_defaults` `true` (the device command is `show full-configuration`). The target needs `config_access` `read` in its Helper section. Read the next pages with the same arguments plus the `snapshot_id` of the first page and `offset` set to `next_offset`, until `next_offset` is `null`. Join the `untrusted_device_output` values of the pages in order without changing a byte (no line-ending conversion, no added final line feed): the joined text has exactly `total_bytes` bytes and the SHA-256 `content_sha256`. Save the response of the first page (its `structuredContent`) without `untrusted_device_output` as a JSON file; this is the metadata.
3. Stop the instance and import both files through standard input. `import-snapshot` stores any UTF-8 file of at most 64 MiB under the given name with the suffix `.conf`; the metadata keeps its JSON content under that name. Linux and Ruckus snapshots are the exception: they are validated, and a Linux snapshot is stored masked like a collected one, a Ruckus snapshot as its normalized projection ([Linux](../components/netops-auditor/docs/linux.md#collection-import-and-mcp), [Ruckus](../components/netops-auditor/docs/ruckus.md)):

~~~sh
docker compose stop
docker compose run -T --rm netops auditor import-snapshot --name adc-export < adc-export.conf
docker compose run -T --rm netops auditor import-snapshot --name adc-export-meta < adc-export.meta.json
docker compose run --rm netops auditor run --platform fortiadc --device example-adc --json \
  --config /var/lib/netops/auditor/inputs/adc-export.conf \
  --snapshot-meta /var/lib/netops/auditor/inputs/adc-export-meta.conf
docker compose up -d --wait
~~~

`--config -` with the export on standard input works as well, but the metadata has no standard-input form; import it. A metadata file of another text is refused with `snapshot metadata belongs to another snapshot` (exit 2); export and metadata must come from the same `config_read` capture. `--sarif` replaces `--json` for SARIF output.

`run` exits 0 when the only gap is the inherent `factory-provenance-unproven` of `fortiadc.tls.factory-certificate`, and 3 when a required rule has an actionable gap, for example `visibility:networking` when the collector account has no `read` right for `networking`, `visibility:access-profile-unverified` when the Helper could not read the account's access profile, or `default-undocumented` when the export without defaults (`include_defaults` `false`, `show`) leaves a setting at its unprinted default. A complete result therefore needs the export with defaults and a collector account that sees every area: an access profile with `read` on all nine areas, or a system administrator (`is-system-admin yes`), whose rights FortiADC does not limit. `schema-fields-unverified` and `formats-not-verified` in `visibility_limitations` mean that some values are `<UNVERIFIED:...>` markers: a rule that reads such a value is `not-evaluated` with `redacted-or-unverified-value`, the other rules are evaluated. Exit 0 does not mean complete coverage: read `coverage` (`inherent_gaps`, `actionable_gaps`) and `evaluation_complete` in the JSON or SARIF report. `auditor status` reports the same device as `incomplete` (exit 1), as the [management-policy reference](../components/netops-auditor/docs/management-policy.md) explains.

### Operator identity and initial Admin choice

Run Docker commands as the host operator authorized to control Docker. Inside the image, initialization and operator workflows use the default container user for their short permission setup; role work then runs under its isolated UID. Do not add a --user override to these operator commands. A non-root container UID is refused before an operator write.

Admin is enabled on a new instance by default. To omit its worker and MCP tools, use `init --disable-admin` during the first initialization (the tool count of step 9 is then `47` instead of `66`); the offline `configure admin` and `admin` operator commands remain available and `admin doctor` still contacts the configured device, with the same audit selection as the normal init workflow. Repeating init preserves this initial choice and existing state; the flag is not a request to discard or recreate a configured volume.

Helper, Auditor and Admin configure workflows first record only the intended role and configure action through the gateway audit identity. No submitted configuration or credentials are copied into that intent event. Audit failure refuses installation of role inputs. The intent event alone does not certify successful validation or installation.

## Removing an instance

To stop and remove the serving container and its Compose network while retaining the named state volume:

~~~sh
docker compose down
~~~

Starting the same project with docker compose up -d --wait attaches that retained volume again. For permanent removal, first make and verify the backup you intend to retain, then run:

~~~sh
docker compose down -v
~~~

This removes the project's named state volume, including its configuration, CA and keys, token, role data and retained local audit. Restoration then requires both the backup and its state key. `down -v` leaves `netops-key` beside `compose.yaml`. Remove that directory only after retiring the instance and all its backups. With rootful Docker the generated key file belongs to root. Remove private operator input files, exported certificates and client configuration separately when they are no longer needed. For an additional instance, use its explicit -p project name on every command as described above.

To remove the NetOps image as well, run in the instance directory, before you delete `.env`:

~~~sh
docker image rm "$(sed -n 's/^NETOPS_IMAGE=//p' .env)"
~~~

Then remove the instance directory, `netops-ca.pem` copies on the clients and the client configuration: `claude mcp remove -s user netops` for Claude Code, and the `[mcp_servers.netops]` tables in `~/.codex/config.toml` for Codex. Docker itself, cosign and the client applications stay installed; remove them with the package manager when you no longer need them.
