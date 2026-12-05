# Linux Admin fixtures (netplan family)

Real outputs captured on 2026-12-03 on an Ubuntu 24.04.5 LTS test host (kernel 6.8, iproute2 6.1.0,
netplan 1.1.2-8ubuntu1~24.04.3, systemd 255.4-1ubuntu8.19). Nothing on the host network was changed.

| File | Origin |
|---|---|
| `ip-j-addr-show.json`, `ip-j-d-link-show.json`, `ip-j-route-show.json`, `ip-j-route-get-*.json` | real; a throwaway network namespace (`sudo unshare -n`) with documentation addresses only: dummy `eth1` (192.0.2.10/24, 192.0.2.20/24), dummy `eth2` (203.0.113.9/24), VLAN `eth1.100` id 100 (198.51.100.5/24), default route via 203.0.113.1 (static, metric 100), 198.51.100.128/25 via 192.0.2.1; `ip -j route get 203.0.113.50` and `ip -j route get 198.51.100.130`. MAC addresses were set to locally administered values before the capture. Derived values for the source privacy gate (the structure and the key sets are unchanged): the MAC addresses are shown as documentation MACs `00:00:5e:00:53:0x`, the IPv6 link-local addresses as `2001:db8::` addresses, and the routed prefix and the probed address (a benchmark prefix in the capture) as 198.51.100.128/25 and 198.51.100.130. |
| `systemctl-list-timers-*.json`, `systemctl-list-timers-armed.txt`, `systemctl-show-timer.txt` | real; a user unit pair `netops-guard-f1.service`/`.timer` (`OnActiveSec=180`, `OnBootSec=60`, `AccuracySec=1s`, `WantedBy=timers.target`) in the test account's user manager: list before enable (`[]`), after `enable --now` (one row; systemd 255 prints `left` equal to `next`, so only `next` is used), text form, `systemctl show`; then disabled and removed (`[]` again, `is-enabled` printed `not-found` with exit status 4). The host had been up for days: `next` equals the enable time + 180 s, so in the user manager the passed `OnBootSec` point did not fire at once. In the system manager it does (next row). |
| (no file; `task-evidence`, 2026-12-04) | real systemd 255.4-1ubuntu8.19 as PID 1 in a disposable `ubuntu:24.04` container on the same test host: a fresh timer with `OnActiveSec=600` and `OnBootSec=60`, enabled 76 s after the start (in a container the `OnBootSec` base is the start of the manager), ran its service at once (`LastTriggerUSec` = enable time); a timer with only `OnActiveSec` did not. An enabled `OnActiveSec=90` timer, restarted with its container inside the window, was armed again for start + 90 s. Admin therefore uses `OnActiveSec` only. |
| `netplan-get-merged.yaml` | real `netplan get --root-dir` of a private root with an administrator file (`eth1` 192.0.2.10/24, route 198.51.100.0/24) and a NetOps drop-in in JSON flow form after a comment line (`eth1` 192.0.2.20/24, route 203.0.113.0/24, VLAN `eth1.100`): the drop-in is accepted, mappings merge and addresses and routes are appended. `netplan generate --root-dir` rendered `Address=` twice and a `VLAN=` line; a duplicate address in two files is rendered once. |
| `netplan-generate-invalid.txt` | real stderr of `netplan generate --root-dir` (unprivileged) for a VLAN whose parent is not defined, exit status 1; the unprivileged generate cannot reload systemd and says so on stderr with exit status 0 when the files are valid. |
| `netplan-status.json` | derived: the key structure of a real `netplan status --all --format json` (netplan-global-state, per interface `index`, `adminstate`, `operstate`, `type`, `backend` and `id` only for netplan interfaces, `macaddress`, `addresses`, `routes`), values replaced by documentation addresses; `docker0` stands for an interface netplan does not own (no `backend`/`id`; its private address shown as 198.51.100.193/26). |
| `rsyslogd-N1-valid.txt`, `rsyslogd-N1-invalid.txt` | real (in the invalid output the host of the error reference URL is shown as `www.example.com`, the path `/e/NNNN` is real); rsyslogd 8.2312.0 from the Ubuntu 24.04 archive in a disposable `ubuntu:24.04` container: `rsyslogd -N1 -f` of a one-line `omfwd` drop-in (exit 0) and of the same line with protocol `xdp` (exit 1). |
| `rsyslogd-N1-apparmor-denied.txt` | real (the host of the error reference URL is shown as `www.example.com`, the path `/e/NNNN` is real); rsyslogd 8.2512.0 of Ubuntu 26.04.1 with its enforced AppArmor profile, run as root: `rsyslogd -N1 -f` of a one-line `omfwd` drop-in written by `mktemp` under `/tmp` (exit 1, the kernel logged an AppArmor `DENIED` open of the file). The fake host substitutes its own path for the temporary name. |
| `sudo-l-check-restricted.txt`, `sudo-l-check-extra.txt` | real `LC_ALL=C sudo -n -l` of an account `netops-check` with the one sudoers entry `NOPASSWD: /usr/bin/sha256sum /etc/netplan/90-netops.yaml`, and with an added `(root) /usr/bin/systemctl` entry (password required), sudo 1.9.15 in the same disposable container; the host name is replaced by `host`. |
| `sudo-l-check-all.txt` | derived from the real form above: the entry of a member of the `sudo` group (`(ALL : ALL) ALL`). |
| `netplan-status-diff.json` | derived: the key structure of a real `sudo netplan status --diff-only --format json` (netplan 1.1.2) on the test host (per interface `index`, `name`, `id`, `system_state`, `netplan_state` with `missing_addresses` as strings and `missing_routes` as objects with `family`, `to`, `via`, `from`, `metric`, `table`, `type`; `missing_interfaces_system` with `type`; `missing_interfaces_netplan` with `type` and `index`), values replaced by documentation addresses. The real host showed a DHCPv6 address and an RA route as system-only items (IPv6, family 10), no DHCPv4 items, and a VLAN defined in a netplan file but not applied (`missing_interfaces_system`). |
| (no file; `task-evidence`) | real error output of `netplan generate --root-dir` 1.1.2 for a semantic error: `PATH:LINE:COLUMN: Error in network definition: MESSAGE`, then the source line and a caret; the message and the source line carry the values of the file (a canary value was printed in both). `rsyslogd -N1 -o /dev/stdout` of rsyslogd 8.2312.0 (unprivileged) prints `##### BEGIN CONFIG: FILE (put on stack)` before each included file; with the `$IncludeConfig` line of `/etc/rsyslog.conf` commented out the drop-in is absent. |
| `timedatectl-show-timesync-empty.txt`, `os-release` | real `timedatectl show-timesync -p SystemNTPServers` without configured servers and `/etc/os-release` of Ubuntu 24.04.5. |

`tests/fake_linux.py` renders the reads of its simulated host in these formats; `test_linux_admin.py` checks the
key sets of the rendered reads against these files and parses the real files directly.

## Native Linux managers

`networkctl-list.json` retains the fields used for ownership detection from
`networkctl list --json=short` (systemd 257.13, Debian 13). `ifquery.json` and
`ifquery-check.txt` come from `ifquery -a -o json` and `ifquery -a -c`
(ifupdown2 3.0.0-1.3, Debian 13). The container used dummy and VLAN interfaces
with documentation addresses. The filtered networkctl fixture omits unrelated
fields such as hardware addresses, DNS and routes.
The public fixtures normalize synthetic routes and addresses to documentation
ranges, normalize MAC addresses, and omit upstream diagnostic URLs.
`nft-list-netops.json` and `nft-list-absent.txt` were captured from `nft -j list table inet netops` in an isolated Ubuntu 24.04 container (nftables 1.0.9). The first capture has one IPv4 and one IPv6 rule using documentation addresses. The second is stderr from the same command with the table absent.

`getent-passwd-daemon.txt` is the `getent passwd daemon` capture from the Ubuntu 24.04 account-helper container.

## NetworkManager

`networkmanager/devices.txt`, `networkmanager/connections.txt`, `networkmanager/vlan.nmconnection` and
`networkmanager/ipv6-routes.json` are excerpts from a disposable Fedora 43 container with
NetworkManager 1.54.3-3.fc43 and iproute 6.14.0. NetworkManager ran in an isolated network namespace using a
dummy parent and VLAN 42. The files retain the synthetic connection names, addresses and UUIDs. The fake
host adapts these formats to the test's interface names and adds simulated state. The test substitutes the
product UUID for the synthetic UUID when checking the keyfile against the ownership rules.

Commands were `nmcli -t -f DEVICE,STATE,CONNECTION device`,
`nmcli -t -f NAME,UUID,TYPE,DEVICE,FILENAME connection show`, `nmcli --offline connection modify` and
`ip -6 -j route show table all`. See the [nmcli manual](https://github.com/NetworkManager/NetworkManager/blob/1.54.3/man/nmcli.xml).

## Simulated forms added in the delta fixes of a review

These forms are rendered by `fake_linux.py`, not stored as fixtures:

- `systemctl list-timers --all --output=json` lists a loaded timer without a next elapse with `next` and `left`
  `null` (derived: `--all` shows loaded inactive timers, systemd 255
  [systemctl(1)](https://github.com/systemd/systemd/blob/v255/man/systemctl.xml));
  an elapsed guard timer stays loaded until its unit file is removed and systemd reloaded.
- `systemctl show -p ExecStart --value` of the rsyslog unit is derived from the systemd 255 property format
  (`{ path=… ; argv[]=… ; … }`) and the `ExecStart=/usr/sbin/rsyslogd -n -iNONE` of the Ubuntu 24.04 rsyslog
  package; it was not captured on a running host.
- `netplan generate` writes one networkd file per definition named `10-netplan-ID` (extension `network`, and
  `netdev` for a VLAN); the names were measured with the netplan package of Ubuntu 24.04 (a validation with the
  real tools, which also showed a file with the extension `link` for an MTU), the content is a derived
  rendering of the merged definition.
- The C-locale absence message of `sudo -n /usr/bin/sha256sum PATH` names the program as invoked
  (`/usr/bin/sha256sum: PATH: No such file or directory`), measured on Ubuntu 24.04 coreutils 9.4 in the same
  validation.

## Forms measured in the live run (2026-12-04)

Captured on Ubuntu 26.04.1 and Debian 13.7 lab virtual machines; the fake host renders them, they are not stored
as fixtures except `rsyslogd-N1-apparmor-denied.txt` (table above):

- Debian 13.7, sudo 1.9.16p2: `LC_ALL=C sudo -n -l` and `sudo -n true` of an account without any sudo entry exit
  with status 1 and print `sudo: a password is required`; root's `LC_ALL=C sudo -n -l -U LOGIN` exits with status 0
  and prints `User LOGIN is not allowed to run sudo on HOST.` (the fake prints the host name `debian-host`). The
  listing of an entry that needs a password (`(ALL) ALL`) is derived from the form of `sudo -l`.
- Debian 13.7: `netplan` is `/usr/sbin/netplan`, outside the PATH of an account; a command without sudo exits with
  status 127 (`sh: 1: netplan: not found`). `/etc/debian_version` holds the point release (`13.7`) while
  `/etc/os-release` has `VERSION_ID="13"`.
- Debian 13.7, systemd 257: a VLAN whose `.network` file has an empty `[Network]` section and no static address
  stays `configuring` in `networkctl list --json=short` (no router advertisement on the link); with
  `IPv6AcceptRA=no` it is `configured`.
- Each SSH exec of Admin is its own connection with its own client port: `ss -Htn state established` run in a
  later exec does not list the connection that printed `$SSH_CONNECTION`.


## Simulated forms added in the last review round

Rendered by `fake_linux.py` and `fake_linux_l3.py`, not stored as fixtures, all derived (not captured on a host):

- `busctl get-property org.freedesktop.systemd1 /org/freedesktop/systemd1/unit/systemd_2dnetworkd_2eservice
  org.freedesktop.systemd1.Unit StateChangeTimestamp` prints the D-Bus type and the value, `t MICROSECONDS`
  ([busctl(1)](https://github.com/systemd/systemd/blob/v257/man/busctl.xml),
  [org.freedesktop.systemd1(5)](https://github.com/systemd/systemd/blob/v257/man/org.freedesktop.systemd1.xml));
  the fake sets it at each simulated networkd load. That `systemd-networkd.service` is `Type=notify-reload` and that
  `systemd-networkd` contains `RELOADING=1` was read on a lab host with systemd 255 (Ubuntu 24.04), read only.
- `stat -c %.6Z -- FILE` prints the status change time (ctime) with six decimals (GNU coreutils
  [stat](https://www.gnu.org/software/coreutils/manual/html_node/stat-invocation.html)); the fake prints `st_ctime`
  of the simulated file. The other format, `%.6Y`, prints the modification time.
- `find TREE... -writable -print` lists every path below the trees the account may write, like the single-path form
  with `-maxdepth 0` (GNU findutils [find](https://www.gnu.org/software/findutils/manual/html_node/find_html/));
  the fake answers from the paths a test grants.
- A `systemctl show -p ExecStart --value rsyslog.service` of a unit that starts a wrapper (`path=` and `argv[0]`
  name another program) in the property format above.
- `netops-linux-account verify NAME KEY SHA256` prints `match` or `differs`, the output of the helper in
  `linux_account_host.py`.
- `ip -j -d link show` names the bridge or bond of a port in the key `master` (iproute2 prints the `master` of a
  link; the captured `ip-j-d-link-show.json` has no port, so this key is derived).


## systemd-networkd load time and file times (measured 2026-12-04, Debian 13.7, systemd 257.13)

- `networkd-files-ctime-restored-copy` (no suffix: the source gate would read the literal systemd-networkd
  file names as domains): the complete output of the systemd-networkd file read of Admin
  (`NETWORKD_FILES` in `linux_network_io.py`, run with sudo) after a `.network` file was edited, loaded with
  `networkctl reload` and then returned with `cp -p` of the older copy without a reload. The status change time of
  that file is later than the load time; its modification time (`1796364079.514407`, `stat -c %.6Y`) is older.
- `StateChangeTimestamp` of `systemd-networkd.service` (`Type=notify-reload`) moved forward with every
  `networkctl reload`, also without any changed file, and stayed unchanged by an edit alone (`systemctl show` and
  `busctl get-property`, read before and after each step).
