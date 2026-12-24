# Outputs of the supported Linux systems

Measured on test virtual machines on 2026-12-22 (Debian) and 2026-12-23 (Fedora, Raspberry Pi OS). Addresses, MAC addresses and names of
management files were replaced by documentation values. IPv6 link-local addresses are shown as `2001:db8::` addresses.

| Directory | System | Origin |
|---|---|---|
| `debian-12.15` | Debian 12.15, systemd 252.39, native systemd-networkd, the netplan package 0.106 installed without a YAML file | real, read as an unprivileged account |
| `debian-13.8` | Debian 13.8, systemd 257.13, netplan 1.1.2 with systemd-networkd | real, read as an unprivileged account |
| `debian-13.8-routes` | Debian 13.8, kernel 6.12.122, iproute2 6.15.0 | real, from a separate network namespace on 2026-12-23 with dummy interfaces: a second uplink in table 100, a VRF (table 10) with two interfaces, WireGuard in table 51820, `unreachable` default routes and an IPv6 default route added with `proto ra` |
| `fedora-45` | Fedora 45 Server, NetworkManager 1.58.1 | real, `nmcli --offline`, unprivileged, nothing was written to the host |
| `fedora-44` | Fedora 44 Server, NetworkManager 1.56.0 | real, `nmcli --offline`, unprivileged, nothing was written to the host |
| `rpios13` | Raspberry Pi OS 13 (Debian 13.7), network-manager 1.52.1-1+rpt4, netplan 1.1.2, set up by cloud-init | real, read as an unprivileged account, nothing was written to the host |
| `ubuntu-24.04-docker` | Ubuntu 24.04.5, iproute2 6.1.0, Docker 29.10.1 with running containers | real, read as an unprivileged account on 2026-12-23, only the rows of the first interface, its VLAN, one bridge and two of its container ports; names replaced, `altnames`, `parentbus` and `parentdev` omitted |

Files:

- `networkctl-list`: `networkctl list --json=short`, reduced to the keys that name the interface, its state and its
  files. systemd 252 has no key `NetworkFileDropins`; systemd 257 prints it, also as an empty list. The file has no
  extension, because the source gate reads the names of its files in a JSON file as domains.
- `ip-j-d-link-show.json`, `ip-j-addr-show.json`, `ip-j-route-show.json`: `ip -j -d link show`, `ip -j addr show` and
  `ip -j route show`; `info_data` and `info_slave_data` of the links are omitted.
- `ip-4-j-route-show-table-all.json`, `ip-6-j-route-show-table-all.json`: `ip -4 -j route show table all` and
  `ip -6 -j route show table all`.
- `netplan-status.json`: `/usr/sbin/netplan status --all --format json`. The bare name `netplan` exits with 127 there,
  because `/usr/sbin` is outside the PATH of an account.
- `os-release`, `debian_version`: `/etc/os-release` and `/etc/debian_version`.
- `vlan-add.nmconnection`: `nmcli --offline connection add type vlan con-name netops-lab0.100 ifname lab0.100
  connection.uuid UUID vlan.parent lab0 vlan.id 100 ipv4.method disabled ipv6.method disabled`, UUID as Admin derives it
  from `lab0.100`.
- `vlan-modify.nmconnection`: that file through `nmcli --offline connection modify` with one address and one route.
- `connections`: the row of the management profile in `nmcli -t -f NAME,UUID,TYPE,DEVICE,FILENAME connection show`. A
  host without a netplan file has the profile `Wired connection 1` in the same directory (seen on another host; the
  simulated row is derived from the measured one).
- `systemd-network`: `find /etc/systemd/network -printf '%y %p %l\n'` of the unchanged image, sorted. The two links to
  `/dev/null` mask link files of the distribution; `find -writable` follows them.
- `netplan-files`: the output of the script Admin lists the netplan files with. The listing of `/etc/netplan` was the
  same before and after `nmcli --offline`.

`fake_linux_network.py` and `fake_networkmanager.py` give the interfaces of the simulated hosts the keys of these files.

Measured on Debian 12.15 (systemd 252) and simulated only as far as the tests need it: `systemd-networkd.service` is
`Type=notify`. `networkctl reload` does not change `StateChangeTimestamp` of the unit; a restart does. A drop-in that
networkd loaded and that was then removed is in no output (`networkctl list`, `networkctl status`, the state file of the
link).

Measured on Raspberry Pi OS 13: after the keyfile of a VLAN was removed and `nmcli connection reload` ran, the interface
was already gone at the first check in one attempt and still present in another, where its parent was deleted before the
next check. That it disappears by itself later was not measured: the removals 2 and 5 seconds after the reload are only
simulated. `dpkg --compare-versions` orders 1.42.4-1 and 1.52.1-1+rpt3 before
1.52.1-1+rpt4, and 1.52.1-1+rpt5 after it. The keyfiles are the same byte for byte as those of Fedora 45.
