# Ubuntu 24.04, Linux 6.8.0-147-generic, iproute2 6.1.0

Read-only CLI capture on 2026-11-27.

| File | Command |
|---|---|
| `links.out` | `ip -brief link` |
| `fdb.out` | `bridge fdb show` |
| `neighbors.out` | `ip neigh show` |
| `routes.out` | `ip route show` |

The fixture anonymizer mapped the IPv4 and unicast MAC addresses. The SSH wrapper masked the local address, which is represented by 192.0.2.2 in both routes. The interface name and the host-specific suffix of the solicited-node multicast MAC were also replaced. The forwarding database has three permanent multicast entries and no learned client port.

The forwarding database was captured with `bridge fdb show`. `commands.json` names the catalogue command
`/usr/sbin/bridge fdb show`, which runs the same program by its path; `captured_command` keeps the recorded one.
