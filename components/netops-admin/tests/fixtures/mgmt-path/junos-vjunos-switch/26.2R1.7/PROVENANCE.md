# vJunos-switch 26.2R1.7: management path and spanning-tree role (port check, 1.0.19)

Captured on 2026-12-09 on the lab vJunos-switch 26.2R1.7 (ex9214, ELS) with the write account (class super-user),
one SSH session per step, commands read by the Junos CLI from standard input. The answers are copied without the
prompt and the CLI echo. Anonymised: the management network as 192.0.2.0/24, the VLAN `D20` network as
198.51.100.0/24, the bridge and gateway MAC addresses as 00:00:5e:00:53:xx and the host name as host01; the column
alignment of the text answers moved by the longer replacements. The lab neighbor (shown as `00:00:5e:00:53:aN`)
is a frame generator on the QEMU UDP link of the port (LLDP, an ARP reply and RSTP BPDUs);
the switch learned it like any neighbor.

| File | Command | State of the switch |
|---|---|---|
| `show-system-connections__fxp0-session.txt` | `show system connections \| match "Local Address\|ESTABLISHED" \| no-more` | the SSH session of the capture over fxp0; the internal 128.0.0.x sockets of the routing engine removed |
| `show-route-active-path-table-json__direct-fxp0.json` | `show route <peer> active-path table inet.0 \| display json` | the SSH peer in the fxp0 network (Direct, via only) |
| `show-route-active-path-table-json__static-fxp0.json` | `show route 203.0.113.9 active-path table inet.0 \| display json` | the static default route (to and via) |
| `show-route-active-path-table-json__no-instance.json` | `show route 203.0.113.9 active-path table mgmt_junos.inet.0 \| display json` | no management instance: the answer has no route table |
| `show-route-active-path-json__direct-irb.json` | `show route <ip> active-path \| display json` | a host in the network of irb.20 (Direct via irb.20) |
| `show-arp-no-resolve-hostname__irb-peer.txt`, `…-json__irb-peer.json` | `show arp no-resolve hostname <ip> [\| display json]` | an IRB entry: interface `irb.20 [ge-0/0/1.0]` |
| `show-arp-no-resolve-hostname-json__fxp0-peer.json` | the same for the fxp0 peer | interface `fxp0.0` |
| `show-arp-no-resolve-hostname-json__no-entry.json` | the same for an unknown address | `<ip> (<ip>) -- no entry` |
| `show-ethernet-switching-table-vlan-name__one-mac.txt`, `…-json__one-mac.json` | `show ethernet-switching table vlan-name D20 [\| display json]` | one learned MAC on ge-0/0/1.0 |
| `show-ethernet-switching-table-vlan-name-json__missing-vlan.json` | `show ethernet-switching table vlan-name NOPE \| display json` | a VLAN that does not exist: an empty root |
| `show-spanning-tree-interface-json__disabled.json` | `show spanning-tree interface \| display json` | no spanning tree configured |
| `show-spanning-tree-interface__root-ge-0-0-5.txt`, `…-json__root-ge-0-0-5.json` | `show spanning-tree interface [\| display json]` | RSTP on all interfaces; a superior bridge (priority 4096) on ge-0/0/5, which is the ROOT port |
| `show-lldp-neighbors-interface__lab-ap.txt` | `show lldp neighbors interface ge-0/0/1 \| no-more` | the lab neighbor with enabled Bridge and WLAN Access Point |
| `show-ipv6-neighbors__irb-peer.txt`, `show-ipv6-neighbors-interface-json__irb-peer.json` | `show ipv6 neighbors [interface irb.20 \| display json]` | an IPv6 address of the documentation prefix 2001:db8:20::/64 on irb.20 (temporary); the lab neighbor sent a neighbor solicitation and answered those of the switch: entry `irb.20 [ge-0/0/1.0]`, state stale |
| `show-ipv6-neighbors-interface-json__no-entry.json` | `show ipv6 neighbors interface irb.10 \| display json` | no IPv6 neighbor on irb.10: a root without entries |
| `show-route-active-path-table-inet6-json__direct-irb.json` | `show route 2001:db8:20::99 active-path table inet6.0 \| display json` | Direct via irb.20 |
| `show-route-active-path-table-inet6-json__static-irb.json` | `show route 2001:db8:99::1 active-path table inet6.0 \| display json` | a temporary static route (to and via irb.20) |

The IPv6 captures (2026-12-09, review r2) use documentation addresses and the documentation MAC 00:00:5e:00:53:b6 on
the lab itself, so they are not rewritten. On 26.2R1.7 `show ipv6 neighbors` accepts `interface`, but refuses an
address and the `hostname` option of the CLI reference ("error: syntax error, expecting <command>").

## Derived scenarios of the port check rule g (1.0.19, `test_junos_port_guard.py`)

FakeJunos (`fake_junos.py`) builds its answers to the management path reads from the captures above; the tests set
only its state:

| Test | Derivation |
|---|---|
| `test_s8_access_point_on_the_management_path_is_refused_without_a_write` | `in_band`: the session peer in the network of irb.10 (VLAN `D10`), its ARP entry `irb.10 [<port>.0]` and its MAC in `D10` learned on the port of the access point (the captured layouts of `show-arp-no-resolve-hostname-json__irb-peer.json` and `show-ethernet-switching-table-vlan-name-json__one-mac.json` with the port, VLAN and addresses of the test); the access point is the LLDP detail of `oneshot_endpoints/junos-lldp-ap.out`, on a trunk `oneshot_endpoints/junos-trunk.out` with `members AP-GUEST` replaced by `members D10` |
| `test_s8_access_point_with_a_failed_management_path_reading_is_refused` | the route read answered with `error: permission denied` |
| `test_access_point_in_a_vlan_with_an_irb_is_released_by_elsewhere`, `…_keeps_the_protected_management_vlan`, `…_keeps_the_coarse_check_for_a_separate_check_address` (review r2, finding 2) | the access point on an access port in `D10` while the static default route of the fake configuration points to `198.51.100.1` on irb.10; the session itself stays on the captured fxp0 path (`show-route-active-path-table-json__direct-fxp0.json` layout) |
