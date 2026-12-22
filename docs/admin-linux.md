# Admin for Linux

Admin manages owned configuration files and an owned firewall table, makes scoped local-account changes and manages
owned SSH-key blocks. An on-host safeguard restores the saved configuration or account and key state if the change
goes unconfirmed. See the [local account limits](#local-users-ssh-keys-and-firewall) for home directory data. The first supported family is netplan rendered by systemd-networkd on Ubuntu, with
systemd-timesyncd and rsyslog drop-ins.

**Verification.** Every Linux profile is `measured: true`. On 2026-12-04 a development build of NetOps 1.0.17
verified the operations below live through the Admin CLI on two snapshot-backed virtual machines (KVM), each with one
management interface and a data
interface (a bridge with a dummy port) that the administrator configured:

- **Ubuntu 26.04.1** (netplan 1.2, systemd-networkd, rsyslog 8.2512 with its enforced AppArmor profile): IPv4
  address, VLAN and static route on the data interface, NTP server, syslog host, local user creation, SSH key and an
  `inet netops` accept rule. Each ran preview, apply with the approved `plan_sha256`, readback by the check account
  and an independent read, undo preview and undo. The NTP profile ran after systemd-timesyncd replaced the default
  chrony, and the account profiles ran with classic sudo instead of the default sudo-rs (see below).
- **Debian 13.7** with native systemd-networkd (the cloud image's netplan configuration was replaced by `.network`
  files for the measurement): IPv4 address (also on a new VLAN), VLAN and static route.
- **IPv4 address safeguard on both hosts:** an apply whose Admin was stopped after the write and never confirmed was returned by
  the timer after `safeguard_seconds` and reported as `reverted`; a SIGKILL of Admin after the write and reload ended
  as `reverted` through `admin recover`; a restart of the host inside the window was returned by the enabled timer
  `safeguard_seconds` after the boot; enrollment's empty self-test expired as `reverted`.
- **Refusals without a write on both hosts:** the management interface (from the inventory and, without it, from the
  SSH session), a route through or covering the management path, the default route, `root` and the Admin accounts.
  Ubuntu also refused a firewall rule dropping the Admin SSH port (`linux_nft_management`). Debian refused the
  firewall family as unsupported.

After each scenario the `ip -j` address, route and link state and the SHA-256 of files under `/etc` matched the
previous state, except for the shadow utilities' backup files (`/etc/passwd-` and similar) after local user changes.
Undo leaves those backup files alone. No `netops-guard-*` unit remained.

**What is verified live and what only offline.** The live runs used development builds of NetOps 1.0.17 on
virtual machines; the dates are those of the runs.

| Area | Ubuntu 26.04.1 (netplan, systemd-networkd) | Debian 13.7 (native systemd-networkd) | Date |
|---|---|---|---|
| IPv4 address: apply, undo, rollback | live | live | 2026-12-04 |
| VLAN, static route: apply, undo | live | live | 2026-12-04 |
| NTP server, syslog host | live | refused: unsupported family | 2026-12-04 |
| Local user (create), SSH key, `inet netops` firewall rule | live | refused: unsupported family | 2026-12-04 |
| IPv4 address safeguard after no confirmation, SIGKILL and restart | live | live | 2026-12-04 |
| Refusal of management interface and path, default route, root and Admin accounts | live | live | 2026-12-04 |
| Refusal of a firewall rule dropping the Admin SSH port | live | refused: unsupported firewall family | 2026-12-04 |
| Pending systemd-networkd edit (`linux_networkd_pending`), also a copy with an older modification time | – | live | 2026-12-04 |
| Update of a local user | offline only | unsupported account family | – |
| ifupdown2 (Proxmox VE) network configuration | offline only (simulated host) | offline only; IPv4 address apply and undo live on Proxmox VE 9.3.1 (Debian 13.8) | 2026-12-07 |
| NetworkManager network configuration | offline only (simulated host) | offline only | – |

Offline means tests on a simulated host with real command outputs. Runtime `firmware_support.status` describes the
profile family on the host. The Ubuntu 26.04.1 account family reports `tested` for `local-user update`, which was
verified only offline. Ubuntu 24.04.5 is covered offline and reports `untested`, as do ifupdown2 and NetworkManager. Debian refuses the account, NTP, syslog and
firewall families as unsupported. [Verified support](verified-support.md#roles-by-platform)

Automated tests replace only the SSH transport under Admin's device access: every command, including the
validation, staging, write, restore, confirmation and cleanup scripts, runs with `/bin/sh` on a simulated host whose
reads use real `ip -j`, `netplan`, `systemctl list-timers`, `sudo -l` and `rsyslogd -N1` outputs of Ubuntu 24.04.5
and outputs measured in the live run; they cover a lost SSH session, a safeguard that runs during the confirmation and
a restart between the steps of a confirmation. Other network managers and ambiguous ownership are refused.

**Data interfaces.** Admin adds addresses, routes and VLANs to netplan definitions of type ethernet, VLAN, bridge or
bond. A netplan `dummy-devices` definition is refused (`linux_interface_not_netplan`); a bridge with a dummy port is a
data interface that netplan and networkd keep up.

## Operations

| Table | Key | Changes | Own file | Check account reads |
|---|---|---|---|---|
| `ip-address` | `INTERFACE:ADDRESS/PREFIX` (IPv4) | none | `/etc/netplan/90-netops.yaml` | `ip -j addr show` |
| `vlan` | `PARENT.ID` (ID 1–4094, name up to 15 characters) | none | `/etc/netplan/90-netops.yaml` | `ip -j -d link show` (kind, ID and parent) |
| `static-route` | `DESTINATION/PREFIX` (IPv4) | `via`, `interface` on create | `/etc/netplan/90-netops.yaml` | `ip -j route show` |
| `ntp-server` | IPv4 address or host name | none | `/etc/systemd/timesyncd.conf.d/netops.conf` | `timedatectl show-timesync -p SystemNTPServers` |
| `syslog-host` | IPv4 address | `port` (514), `protocol` (`udp` or `tcp`) | `/etc/rsyslog.d/90-netops.conf` | `systemctl is-active rsyslog` and the forwarding line in the configuration the service loads (`rsyslogd -N1 -f FILE -o /dev/stdout`, where `FILE` is the `-f` option of the service's `ExecStart`, else `/etc/rsyslog.conf`; the drop-in must be included); forwarding delivery is not read |

Every table offers `create` and `delete`; undo is the inverse operation. The check account also reads the sha256 of
the own file. It proves an absent file only when it can search the nearest existing directory above it; the netplan
drop-in under a directory it cannot search (for example `/etc/netplan` with mode 0700) is read through its one sudo
entry, any other unreachable file is an unproven read. Removing the last NTP server or the last NetOps syslog host
needs `endpoint_impact` naming it. A syslog change is refused (`linux_read_incomplete`) when the `ExecStart` of
`rsyslog.service` cannot be resolved to one configuration file (several commands, variables or quoting), and
(`linux_family_unsupported`) when it does not start `rsyslogd` itself: a wrapper or a shell may pass its own `-f`
inside, so the file the service loads cannot be named. The plan names the file as `rsyslog_config`; a file other
than `/etc/rsyslog.conf` is part of the plan's `other_files_sha256`, so an edit of it after the preview refuses the
write (`plan_changed`).

The netplan drop-in is JSON (valid YAML flow style) after one comment line. netplan merges it with the
administrator's files: it adds addresses and routes to an existing definition (the definition named by
`netplan status`) and defines its own VLANs. Admin never edits the administrator's files. Content that Admin would not
render exactly is refused as `linux_dropin_foreign`; a drop-in that differs from the state the journal recorded is
refused as `linux_dropin_changed`.

A netplan definition is changed only when it configures one interface: a definition whose `match` or `set-name` covers
more interfaces is refused (`linux_definition_shared`, the reason names the ID and its interfaces), because a drop-in
under its ID would change all of them. This applies to every operation, also to the delete of a NetOps route whose
definition started to configure more interfaces after the route was created. The delete of a NetOps VLAN that another
netplan file also defines is refused (`linux_mixed_ownership`): that configuration still requires the link, which
Admin would otherwise delete after the reload.
`netplan apply` is global, so Admin refuses a netplan change while the netplan files have changes that are not applied
yet (`linux_netplan_pending`). Two reads decide it: `netplan status --diff` (configuration items the system lacks,
defined interfaces missing and static IPv4 addresses or routes the files no longer hold) and the networkd files
`netplan generate --root-dir` produces from a private copy of all netplan files, compared by name and SHA-256 with the
`10-netplan-*` files the running system uses in `/run/systemd/network`; the second also finds an edit that
`status --diff` does not compare, such as an MTU or a `match`. The reason names only the interfaces and generated file
names. IPv6 addresses and routes the system adds by itself are not counted. The plan carries the digest of the other
netplan files (`netplan_files_sha256`); an edit of them after the preview changes the plan, and the write step checks
the digest again under the safeguard lock before it writes and reloads.

**Limit: edits outside NetOps.** These checks compare files and states at the preview and again under the safeguard
lock right before the write; they do not stop another administrator or tool from editing the same configuration at the
same time, and the reload reads the files again from disk. Two cases are not detected: an edit made between the last
check of the write step and its reload (the lock orders the steps of NetOps, not other editors), and a netplan edit
that someone already rendered with a separate `netplan generate` without `netplan apply` (the generated files in
`/run/systemd/network` then match the edited netplan files, so neither read shows a difference, and the global
`netplan apply` of the change activates the edit; the return restores only the NetOps drop-in and leaves that edit
active). Do not edit the network configuration of a host while a NetOps change on it is previewed or applied, and
finish your own netplan changes with `netplan apply` (or revert them) before you request one.

## Native networking on Debian and Proxmox

The IPv4 address, VLAN and static route operations also work with native systemd-networkd on Debian 13.7 and
ifupdown2 on Proxmox VE 9 (Admin reports the Debian 13 point release it runs on; the profiles list no Proxmox
version). systemd-networkd was measured live on Debian 13.7 (see Verification). For ifupdown2, the IPv4 address
create and its undo were measured live on Proxmox VE 9.3.1 with Debian 13.8 on 2026-12-07. The other ifupdown2
operations were verified offline using tool outputs and a simulated transport. A Debian host whose network netplan owns (the
default of the Debian cloud images) has no Admin family: the native families refuse it (`linux_mixed_ownership`,
netplan configuration is also present) and the netplan family is limited to Ubuntu. Debian names its point release
only in `/etc/debian_version`; Admin reports that version (for example 13.7) when it belongs to `VERSION_ID`. MTU and
bridge membership changes are outside these profiles.

- **systemd-networkd** uses `networkctl list --json=short` to identify the active file. An existing interface
  needs a unique literal `Name=` match in its active `.network` file. Admin extends it with
  `/etc/systemd/network/<file>.network.d/50-netops-<interface>.conf`. Networkd loads the first matching
  `.network` file, so a separate matching file could replace existing settings. Each new VLAN has fixed
  `50-netops-<vlan>.netdev` and `50-netops-<vlan>.network` files plus a reference from the parent drop-in.
  Each fixed name identifies one interface and allows exact backup and hash verification. The safeguard protects
  all affected files together. Reload uses `networkctl reload` and reconfigures the affected interface. The VLAN's
  own `.network` file sets `IPv6AcceptRA=no`: without a static address networkd otherwise waits for a router
  advertisement and keeps the link `configuring`, and Admin would refuse every later change of it. A drop-in
  directory that a change created is removed with its last own file when it is empty (undo and safeguard).
  `networkctl reload` is global: it also activates every other `.network` or `.netdev` file or drop-in that changed
  since networkd last loaded its files, including one of the management interface, and the return restores only the
  NetOps files. Admin therefore refuses a networkd change (`linux_networkd_pending`, the reason names the files) when
  a `.network` or `.netdev` file or drop-in in `/etc`, `/run` or `/usr/lib/systemd/network` changed after the
  last load of networkd, or when a file networkd uses for a link (`NetworkFile`, `NetworkFileDropins` of
  `networkctl list --json=short`) is gone. A change is a later status change time (ctime) of the file: unlike the
  modification time it cannot be set back, so a copy that keeps an older modification time (`cp -p`, `mv`, an
  extracted archive) counts too, and so does a change of the owner or mode alone. The last load is the
  `StateChangeTimestamp` of `systemd-networkd.service` (read with `busctl`): networkd is `Type=notify-reload` and
  reports each reload, also `networkctl reload` without changed files, to systemd (measured on Debian 13.7 with
  systemd 257). Load the edits (`networkctl reload`) or revert them first; a revert that networkd has not loaded is
  itself a change to load. NetOps' own files are bound to the journal instead. Not detected: the removal of a file
  networkd does not use for a link.
- **ifupdown2** uses `/etc/network/interfaces.d/netops` after proving a direct `source` or `source-directory`
  include with the installed parser. It checks the running configuration with `ifquery -a -c`, parses the candidate
  separately and runs
  `ifreload -a -s` under the safeguard before reloading. ifupdown2 exits with status 1 for a warning as well, for
  example `warning: vmbr0: bridge-fd: value of out range "0"` for the `bridge-fd 0` a default Proxmox VE installation
  writes. ifupdown2 also reports invalid attribute values as warnings, so the preview runs the same check on the
  installed configuration and only the warnings it reports there pass: they are part of the plan (`reload`,
  `restore_reload` and `prechecks`), so a change of them before the apply is `plan_changed`. These warnings do not
  stop the reload or the safeguard return; Admin records the warnings of the write as the `linux_reload_warnings`
  step in the change journal and the operation log, one step for each warning. A value quoted in a warning is shown
  only for an out-of-range number of `bridge-fd`; any other value is `<REDACTED>`. The plan hash still covers the
  exact warnings. A warning that the change adds, an `error:` line or any other
  output stops the reload; an error in the installed configuration refuses the preview with
  `linux_ifupdown_invalid`. The reload restricts `ifreload -a` to the affected
  interfaces. Routes use ifupdown2 hooks, with explicit removal of an owned route when its hook is removed.
  Proxmox bridges and their ports, corosync links, pending Proxmox configuration and foreign hooks are protected.

For both families each account reads its `$SSH_CONNECTION` and `ss` in the same command (Admin opens one SSH
connection per command), looks up each management path with `ip route get` and protects default-route interfaces.
The check account reads the native file hashes directly and checks the live address, VLAN or route. It needs no sudo
entry: an account without one cannot list its rights itself (`sudo -n -l` answers "a password is required"), so the
write account proves the absence with root's `sudo -n -l -U CHECK-LOGIN` ("User … is not allowed to run sudo"). Removing an active native object requires `endpoint_impact`. A networkd
VLAN is deleted after the reload only when no other `.netdev` file defines its name; otherwise the step fails and the
safeguard returns the change.

## NetworkManager operations

On Fedora and RHEL-like systems with active NetworkManager 1.48 or later, use the same `create` and `delete` requests
for `vlan`, `ip-address` (IPv4) and `static-route` (IPv4). The minimum version comes from the offline mode of `nmcli`
(`nmcli --offline`, NetworkManager 1.48) that renders and validates every keyfile; with an older NetworkManager (for
example RHEL 9.0 to 9.4) every operation is refused as `linux_nm_invalid`. The offline verification used Fedora 43
with NetworkManager 1.54.3. NetworkManager operations were verified only offline, so their `firmware_support.status` is never `tested` (`untested`, or `unknown` when the OS version is not read) on any host; the profiles list no Fedora version. VLAN creation requires an active NetworkManager connection
on the parent. NetOps creates a root-owned keyfile with mode 0600 at
`/etc/NetworkManager/system-connections/netops-PARENT.ID.nmconnection`. The new VLAN starts without IP addresses.

Add IPv4 addresses and routes to that active VLAN using its NetOps-owned connection. An owned connection is
identified by the UUID, filename, and digest recorded in the Admin journal. A connection created by an administrator
is refused with `linux_nm_connection_foreign`. The VLAN must be empty before deletion. A route gateway must remain
in a connected subnet of the VLAN. Supply `endpoint_impact` with the request key to remove a live address or route.
Other network managers are grounds for refusal (`linux_mixed_ownership`) when networkd is active or definitions
from netplan or ifupdown are found. As in the native families, the protection of the management interfaces and of the
default route interfaces extends over `master` and `link` in `ip -d link`: a port of a bridge or bond that carries the
management path, and a VLAN parent joined to it, are refused (`linux_management_interface`).

Admin generates a new VLAN with `nmcli --offline connection add`. For an edit, `nmcli --offline connection modify`
validates and renders the journaled keyfile in memory. The approved preview includes the candidate file and its
digest. When applying the change, Admin writes the planned file under the safeguard, reloads NetworkManager's
connection files and activates the owned UUID. After deletion, Admin reloads the files and removes the remaining
VLAN link if its parent and tag match. The check account reads the digest, NetworkManager profile and kernel VLAN,
addresses and routes. Undo restores the original file bytes or absence through the same safeguard and requires the
keyfile and running VLAN to match the approved change.

The persistent timer restores the keyfile and reloads the VLAN after a reboot or after the controller loses its
session. The safeguard uses the saved keyfile for recovery because a NetworkManager checkpoint is held by the running
daemon. Deleting a running VLAN requires `endpoint_impact` naming it.

## Safeguard

1. Admin reads the host fresh, plans the new drop-in and validates it before installing or removing the managed configuration.
   For netplan, Admin runs `netplan generate --root-dir ROOT`, where `ROOT` is a temporary directory with a private copy
   of all netplan files, as the write account without root rights; when the change removes the drop-in, the copy leaves
   out the managed file and the rest is validated. For a non-empty replacement syslog drop-in, Admin
   runs `rsyslogd -N1 -f CANDIDATE`, where `CANDIDATE` is the path to the temporary copy of the proposed drop-in.
   The syslog candidate is written to a hidden temporary
   directory under `/etc/rsyslog.d` (removed at once), because the enforced AppArmor profile of rsyslogd on Ubuntu
   26.04 lets it read configuration only there and in `/etc/rsyslog.conf`. Netplan reports its exit status and the file and line when available.
   Rsyslog reports its exit status and any recognized error numbers. Admin withholds raw validator output.
2. It saves the current owned files (or their absence), their SHA-256 digests, the boot ID and the deadline in
   `/var/lib/netops-admin/<change>/` and enables `netops-guard-<change>.service` and `.timer` in
   `/etc/systemd/system` (`OnActiveSec` = `safeguard_seconds`, no `OnBootSec`).
3. It reads the safeguard back before the change: one timer row with its next elapse inside the window and beyond the
   confirmation margin (`systemctl list-timers --output=json`), the timer enabled for the next boot, the saved state
   and the restore script.
4. One exec writes the owned files and reloads the family (`netplan generate` and `netplan apply`, a restart of
   systemd-timesyncd, or `rsyslogd -N1` and a restart of rsyslog). The same exec applies account operations through
   the helper (it writes no file for them: the account and key state of the plan is only the helper's input and the
   journal's record, never the content of `/etc/passwd` or `authorized_keys`), nftables through its own batch, and native networking or NetworkManager through the commands above.
   A VLAN that remains after the reload is deleted with
   `ip link delete` after the reload. Before it writes, the same exec checks under the safeguard lock that the
   safeguard is armed in this boot, has neither run nor been confirmed and leaves at least `confirm_margin_seconds`;
   otherwise nothing is written (`linux_guard_expired`). It also checks that the other files the reload of the family
   reads still have the digest of the plan (`netplan_files_sha256`, or `other_files_sha256` for networkd, ifupdown2,
   NetworkManager connection files, timesyncd and rsyslog); otherwise nothing is written (`plan_changed`). The reload
   runs under `timeout` (120 s, then SIGKILL) without the lock descriptor, so a hanging reload ends as a failed reload
   and frees the lock long before the safeguard stops waiting for it (240 s); the safeguard's own reload has the same
   limit inside the `TimeoutStartSec` of its service.
5. The check account verifies the object and the SHA-256 digests of the owned files or the account state. The confirmation then takes the lock, writes
   its marker and only then removes the units and the saved state: `confirmed`.
6. A failed write, reload or verification runs the safeguard at once and the check account proves the return:
   `reverted`. The safeguard restores the saved drop-in, reloads the family and deletes a VLAN the change created
   (`ip link delete`; `netplan apply` alone does not remove a virtual interface that left the configuration). It keeps
   the lock until its units are removed. The return ends with a cleanup under the same lock that removes units a
   safeguard stopped or restarted after its status left (also a timer that is still loaded) and then the saved state;
   `reverted` needs that cleanup to succeed and fresh reads without a timer or saved state of the change, otherwise
   the result is `unknown`. Before the cleanup removes the safeguard's status with the saved state, Admin records in
   its journal that the status was a successful restore and that the check account read the state before the change
   (step `linux_restored`). When the session is lost or Admin stops after the cleanup, `admin recover` therefore
   reports `reverted` from fresh reads without a timer or saved state and with the state before the change; without
   that record, missing saved state proves nothing and the result is `unknown`.
7. A lost SSH session (for example a reload that cuts the management path) leaves the change to the safeguard: Admin
   polls until the deadline and the grace time and proves the return with fresh sessions. A killed Admin and a
   restart inside the window end in the same restore without Admin; after a restart the enabled timer fires
   `safeguard_seconds` after the boot.

**One lock, one outcome.** The write step, the safeguard and the confirmation take the same lock
(`/var/lib/netops-admin/guard.lock`, `flock`). A safeguard that fires while Admin writes or confirms waits for the
lock; a confirmation that comes while the safeguard runs waits for its end and reports its return. The safeguard never
restores after the confirmation marker, and the confirmation refuses after the safeguard's status. `admin recover`
decides an interrupted change from these markers: a confirmation marker finishes the confirmation, a status is the
return, and without either the safeguard is run (its service, or its restore script when its units are gone), because
Admin cannot vouch for a confirmation it did not start. A restore that failed is `revert-failed`, an unproven state
`unknown`; both block the device. `admin_unblock_preview` has no Linux read; after checking the host a person lifts
the block with the operator command `admin unblock`.

`OnBootSec` is not used: systemd evaluates an `OnBootSec` point that has already passed when the timer starts, so on a
running host it could fire the safeguard at once or leave only seconds. Transient `systemd-run` timers do not survive
a restart, and `atd` is not part of a default installation, so the safeguard uses persistent units. `netplan try` is
not used: it needs a terminal and is bound to the SSH session.

## What Admin never changes

- the interface, addresses or routes of the write and check SSH sessions (from `$SSH_CONNECTION` and
  `ip -j route get <client>`), an address whose prefix covers a management client, the default route and any route
  covering a management client;
- interfaces in `protected.interface` of the inventory and interfaces without an exclusive owner in the selected
  family (`linux_mixed_ownership`);
- `sshd`, PAM, sudoers, packages, the kernel, the boot loader, the host name, the resolver, reboots and `/etc/pve`.
  Firewall changes are limited to `inet netops`. Account changes cover only the properties and key blocks documented below.

## Accounts and enrollment

The write account (for example `netops-admin`) is effectively root: it needs passwordless sudo, so treat it like a
FortiOS `super_admin`. Restrict its SSH key to the Admin host (`from="ADDRESS"`) and validate the sudoers drop-in with
`visudo -cf` before installing it:

```text
netops-admin ALL=(root) NOPASSWD: ALL
netops-check ALL=(root) NOPASSWD: /usr/bin/sha256sum /etc/netplan/90-netops.yaml
```

The check account is unprivileged. Enrollment and `admin doctor` refuse root logins, privileged groups and sudo
entries outside the read allowlist, and a check account that may write anything Admin manages or whose state decides a
return, in every family: every file and directory below `/etc/netplan`, `/etc/rsyslog.d`,
`/etc/systemd/timesyncd.conf.d`, `/etc/systemd/network`, `/etc/network`, `/etc/NetworkManager/system-connections`,
`/etc/nftables.d`, `/etc/netops-admin`, `/etc/sudoers.d` and `/var/lib/netops-admin`, and the paths `/etc`,
`/etc/systemd`, `/etc/systemd/system` and its `netops-guard-*` units, the own drop-ins, `/etc/nftables.conf`,
`/etc/rsyslog.conf`, `/etc/systemd/timesyncd.conf`, `/etc/passwd`, `/etc/shadow`, `/etc/group`, `/etc/gshadow`,
`/etc/sudoers`, the account helper and its directory, `/var/lib`, `/home` and the `.ssh` and `authorized_keys` of
the homes (its own home excepted). The check uses `find -writable`, which applies ACLs;
`linux_check_account_privileged` names up to five paths. A file in a directory the check account may search but not
list is checked only when the list above names it. Netplan requires the fixed SHA-256 rule above. The native networking families
can read their managed files directly. NetworkManager uses the following sudoers rule to read the digest of a single
VLAN keyfile.

```text
netops-check ALL=(root) NOPASSWD: /usr/bin/sha256sum ^/etc/NetworkManager/system-connections/netops-[A-Za-z0-9][A-Za-z0-9_-]*[.][1-9][0-9]*[.]nmconnection$
```

Add the device entry to `config.devices` in the complete Admin input. This example shows the value of
`config.devices`. Set the address, trusted OpenSSH fingerprint and vault references to the enrolled values.

```json
{
  "linux-host": {
    "platform": "linux", "address": "192.0.2.15",
    "host_key_fingerprint": "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
    "vault": "/etc/netops/admin-vault.json", "credential": "linux-write", "check_credential": "linux-check",
    "safeguard_seconds": 180, "protected": {"interface": ["eth0"]}
  }
}
```

`admin enroll --config FILE --device linux-host --linux` checks both accounts, records the baseline (users with a login
UID, members of the `sudo` and `admin` groups, `wheel` on Fedora and RHEL-like systems, and the sha256 of the sudoers files; names and digests only) and runs
the self-test: a safeguard with an empty change that must expire by itself and end as `reverted` (about one minute).
The enrollment is bound to the device entry, both logins and the distribution release (`ID` and `VERSION_ID` of
`/etc/os-release`); `admin doctor` reports the release and the leftover safeguards.

## Local users, SSH keys and firewall

These Ubuntu profiles were measured live on Ubuntu 26.04.1 (creation and undo; see Verification). Offline fixtures and
isolated containers exercise the account and nftables command formats.

**sudo-rs.** Ubuntu 26.04 uses sudo-rs (0.2.13) by default. It rejects the regular expression of the `verify` rule
below ("regular expressions are not supported"), so its `visudo -cf` fails. Without that rule the account profiles
are refused without a write (`linux_account_read_failed`); the netplan, NTP, syslog and firewall rules have fixed
arguments and work with sudo-rs. For the account profiles select classic sudo
(`update-alternatives --set sudo /usr/bin/sudo.ws`) before installing the drop-in, and validate it with its
`visudo -cf`.

**NTP on Ubuntu 26.04.** The default NTP client is chrony; the NTP profile is refused (`linux_family_unsupported`)
until systemd-timesyncd replaces it.

| Table | Key | Operations and changes |
|---|---|---|
| `local-user` | local login | `create`, `update`; optional `shell` and `locked` (`locked` or `unlocked`) |
| `ssh-key` | `LOGIN:ID` | `create`, `delete`; public key selected by `ID` |
| `firewall-rule` | rule ID | `create` with `source`, `destination`, `protocol`, `port`, `verdict`; `delete` without attributes |

A new local user has an empty `/home/LOGIN`, the `users` primary group, a disabled password and `/bin/bash` by
default. Creation requires the Ubuntu default `CREATE_MAIL_SPOOL=no`. The lock sets the account expiry, which Ubuntu's default SSH PAM configuration enforces even for public key
logins. Existing password fields stay on the host. Admin protects root, UIDs below 1000, both actual Admin SSH
logins and the standard Auditor login names. Put any additional protected or custom Auditor logins in the device's
`protected.local-user` list. Account updates, undo of account creation and key removal need `endpoint_impact` equal
to the operation's key. Undo of a create deletes an empty home and the login. A home containing data is preserved
and the login is expired (a login of the user, for example, leaves `.cache` behind). When the account was created
`locked` (already expired) and its home holds data, the undo has nothing to change and is refused as
`linux_no_change` with that reason; the account stays as it is. The undo of a key creation also
removes the `.ssh` directory and `authorized_keys` file that the creation made when nothing else is in them. A changed identity or a changed `authorized_keys` digest makes an approved undo stale.

The host helper requires Python 3. Before using either account profile, install `linux_account_host.py` from the Admin package as the root-owned
executable `/usr/local/libexec/netops-linux-account` (mode `0755`). Grant the check account only the `verify`
subcommand in addition to the base sudo rule. The helper checks names and local account ownership; for the write
account it emits metadata and fingerprints, and for the check account `verify` answers only `match` or `differs` for
the SHA-256 of the state Admin expects (the account and, for a key, its block's fingerprint, the digest of the other
lines and which of `.ssh` and `authorized_keys` exist). The check account therefore never reads whether a home holds
data, the password field or the other `authorized_keys` lines of an account; an earlier `inspect` rule of the check
account must be replaced by the `verify` rule below, otherwise enrollment refuses the sudo entries. Stage a public Ed25519 key for each ID in the root-owned directory
`/etc/netops-admin/keys` as `ID.pub`. Keep that file available while undo may need it. Each key occupies one
`# netops-ID begin` / `# netops-ID end` block in the account's `.ssh/authorized_keys`. The check account reads
`getent passwd LOGIN` and the `verify` answer for the expected state. Key material stays on the host. Removing a key
block needs no staged file: after a rotation or the removal of `ID.pub` the old block can still be revoked (the
safeguard keeps the removed line for its return). The undo of such a removal needs `ID.pub` with the removed
fingerprint again; a different key is refused as `linux_object_changed`, a missing file as
`linux_account_key_unavailable`.

```text
netops-check ALL=(root) NOPASSWD: /usr/local/libexec/netops-linux-account ^verify [a-z_][a-z0-9_-]* (-|[a-z][a-z0-9_-]*) [0-9a-f]{64}$
netops-check ALL=(root) NOPASSWD: /usr/sbin/nft -j list table inet netops
```

Use `visudo -cf` before activating the drop-in. The helper also enforces argument lengths and the writer uses its write subcommands.

The firewall uses one input chain in `inet netops` with an `accept` policy and rules in ascending ID order. Every
rule names same-family IPv4 or IPv6 source and destination selectors, TCP or UDP, one destination port, and `accept`
or `drop`. Drop creation and rule deletion need `endpoint_impact` naming the rule. A TCP drop that overlaps either
Admin SSH peer source and server port is refused. Admin reads the complete table using `nft -j list table inet netops`
and its drop-in digest via the check account. It checks the entire replacement batch with `nft -c -f` before staging
the safeguard. The apply and restore batches replace only `inet netops` atomically, including removal of the last rule.

For persistence, enable Ubuntu's `nftables.service` with its standard `/usr/sbin/nft -f /etc/nftables.conf`
start command and add the top-level line `include "/etc/nftables.d/*.nft"` to `/etc/nftables.conf`. The service
then loads `/etc/nftables.d/netops.nft` at boot when present. The administrator owns the main service and its
configuration. Admin applies its own batch directly during a change and when the safeguard restores the prior state.
