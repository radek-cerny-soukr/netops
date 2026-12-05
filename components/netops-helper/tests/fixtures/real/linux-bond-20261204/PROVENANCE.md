# Linux bonds over dummy members

Captured on 2026-12-04 on a Debian 13 lab VM (kernel 6.12.111 cloud, iproute2 6.15.0) over pinned SSH.
The VM was rolled back to its clean snapshot after the capture.

The bonds were created temporarily from dummy links; the management port `ens18` was not changed:

```sh
ip link add bond7 type bond mode active-backup miimon 100
ip link add bdum0 type dummy; ip link add bdum1 type dummy
ip link set bdum0 master bond7; ip link set bdum1 master bond7
ip link set bond7 up; ip addr add 192.0.2.10/24 dev bond7
ip link add bond8 type bond mode 802.3ad miimon 100
ip link add bdum2 type dummy; ip link set bdum2 master bond8; ip link set bond8 up
ip link set bdum1 down
ip link add bond9 type bond mode balance-rr
```

| File | Command |
|---|---|
| `ip-s-d-j-link-show.json` | `ip -s -d -j link show` (catalogue query `overview_link_statistics`) |
| `ip-j-d-link.json` | `ip -j -d link` |
| `ip-j-addr.json` | `ip -j addr` |
| `ip-brief-link.txt` | `ip -brief link` (catalogue query `links`) |
| `ip-details-link-show-dev-<name>.txt` | `ip -details link show dev <name>` (catalogue query `interface_link`) |
| `ip-d-link.txt` | `ip -d link` (manual comparison) |

`bond7` is active-backup with the active member `bdum0` and the down backup member `bdum1`
(MII status down, one link failure). `bond8` is 802.3ad with one member `bdum2`, and `bond9`
is a balance-rr bond without members. Every command exited with status 0 (`rc.txt`).

`tests/support/anonymize_fixture.py --check --keep 192.0.2.10` replaced the MAC addresses,
including the permanent member addresses, the management IPv4 address and the IPv6 link-local
addresses. The MAC-derived alternate name of `ens18` was replaced by hand with the one of its
documentation MAC (`enx00005e005301`), because the anonymizer does not recognize that form. The members of a bond share the bond's MAC address. Trailing spaces were removed
from the text files. Negative tests edit copies of these answers in memory and say so.

## Derived fixture: VLAN over a bond and a bond in a bridge

`ip-s-d-j-link-show-vlan-bridge.json` is **derived, not captured**. It is `ip-s-d-j-link-show.json` with
three in-place edits: an added VLAN link `bond7.100` (`info_kind` vlan, `link` = `bond7`), an added bridge
`br0`, and `bond8` enslaved to `br0` (`master` = `br0`, `info_slave_kind` = `bridge`, bridge port data).
The shapes follow the iproute2 JSON output of the same capture; no live read of these two shapes was made.
Used by `tests/test_linux_bond.py` to show that a bridge master is not taken for bond membership.
