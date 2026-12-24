# Linux links, multipath routes and VXLAN FDB

Captured on 2026-11-25 on a Debian 13 lab VM (kernel 6.12, iproute2 6.15.0) over pinned SSH.

`host-*` files are read-only reads of the VM's own network namespace: `ip -brief link`
and `ip -s -d -j link show`. `eth0` is a physical port without a master, `docker0` an empty
bridge, and `sit0` the fallback device that the `sit` module creates when it loads.

`ns-*` files come from a separate network namespace created with `unshare -rn`, using
documentation addresses only:

```sh
ip link add dummy0 type dummy; ip link add dummy1 type dummy
ip link set dummy0 up; ip link set dummy1 up
ip addr add 192.0.2.2/24 dev dummy0; ip addr add 198.51.100.2/24 dev dummy1
ip route add default proto static metric 100 nexthop via 192.0.2.1 dev dummy0 weight 1 nexthop via 198.51.100.1 dev dummy1 weight 2
ip route add 203.0.113.0/24 nexthop via 192.0.2.1 dev dummy0 nexthop via 198.51.100.1 dev dummy1
ip link add lanbr0 type bridge; ip link set lanbr0 up
ip link add lanbr1 type bridge; ip link set lanbr1 up
ip link add dummy2 type dummy; ip link set dummy2 master lanbr1; ip link set dummy2 nomaster; ip link del dummy2
ip link add vxlan42 type vxlan id 42 dstport 4789 dev dummy0; ip link set vxlan42 master lanbr0
bridge fdb append 00:00:00:00:00:00 dev vxlan42 dst 192.0.2.7 self permanent
bridge fdb append 00:00:00:00:00:00 dev vxlan42 dst 198.51.100.7 self permanent
ip route show > ns-ip-route-show.txt
bridge fdb show > ns-bridge-fdb-show.txt
ip -brief link > ns-ip-brief-link.txt
ip -s -d -j link show > ns-ip-s-d-j-link-show.json
ip -s -j link show > ns-ip-s-j-link-show.json
```

`lanbr1` is an empty bridge whose carrier stays off after its only port left. Every command
exited with status 0. `tests/support/anonymize_fixture.py --check` replaced the MAC
addresses (`--keep` for the documentation IPv4 addresses); the MAC-derived alternate name
of `eth0` uses its documentation MAC. For the source privacy gate, the broadcast address became `00:00:5e:00:53:ff`, and the
IPv4 and IPv6 multicast group addresses and the bridge group address became distinct addresses
of the documentation multicast range `01:00:5e:90:10:xx`. Trailing spaces were removed. Negative tests edit
copies of these answers in memory and say so.

The multipath replay also derives headers with an expanded `nhid` and paths with
`via inet6` from this same route capture. These forms follow the
[Linux nexthop compatibility mode](https://github.com/torvalds/linux/blob/v6.12/Documentation/networking/ip-sysctl.rst#L1975-L1985)
and the [iproute2 next-hop printer](https://github.com/iproute2/iproute2/blob/v6.15.0/ip/iproute.c#L673-L697).

The forwarding database was captured with `bridge fdb show`. `commands.json` names the catalogue command
`/usr/sbin/bridge fdb show`, which runs the same program by its path; `captured_command` keeps the recorded one.
