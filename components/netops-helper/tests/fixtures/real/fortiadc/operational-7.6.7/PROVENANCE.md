# FortiADC operational reads

Captured on standalone FortiADC-KVM 7.6.7 build 0676 through pinned interactive SSH on 2026-12-01. The fixture anonymizer replaced addresses, MACs and administrator usernames. Prompts, command echoes and terminal control bytes were removed.

| Fixture | Command and capture |
| --- | --- |
| `nd-empty.out`, `nd-populated.out`, `nd-refused.out` | `diagnose netlink neighbor6 list` as system administrator without a peer, with one on-link IPv6 peer, and as a read-only account that received a CLI refusal. |
| `interfaces.out` | `get system interface` as a read-only account with interface visibility. Projection retains the section headings and IP fields. |
| `ping-options-auto.out`, `ping-options-source.out`, `ping.out` | `execute ping-option view-settings` before and after selecting the primary IPv4 source, then `execute ping` to an enrolled local address. Restoring the original source produced the original settings. |
| `traceroute-deadline.out` | `diagnose system traceroute -i <interface> -s <source> <destination>` interrupted after one second. The partial hop and interrupt echo are retained. |
| `traceroute-complete.out` | On 2026-12-02 standalone FortiADC-KVM ran `diagnose system traceroute -s <source> <destination>` against a reachable on-link test peer. SSH exited successfully within two seconds. The fixture retains the numbered destination hop and anonymizes its address. |
| `admin-sessions-single.out`, `admin-sessions-double.out`, `admin-sessions-refused.out` | `diagnose system ps` as system administrator before and during a second SSH login and as the read-only account, which received a CLI refusal. The process projection retains the header and SSH daemon rows only. |
The empty traffic-group detail response was captured on standalone FortiADC-KVM
7.6.7 build 0676 through a pinned terminal. The populated fixture adapts the
FortiADC CLI example with documentation addresses and generic group names.
[Fortinet detail output](https://docs.fortinet.com/document/fortiadc/7.6.4/cli-reference/593476/get-system-traffic-group-status)
