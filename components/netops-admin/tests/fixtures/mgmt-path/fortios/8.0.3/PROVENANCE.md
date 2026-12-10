# FortiOS 8.0.3 management path over an IPsec tunnel (port check, NetOps 1.0.19)

Real output of the primary of a FortiGate-80F active-passive HA pair with FortiOS v8.0.3 build0253 (GA.F), read on
2026-12-09 in one SSH session of a `super_admin` account. The administrators reach the FortiGate over a site-to-site
IPsec tunnel; the route back to their subnet is learned by BGP and its next hop is a static /32 into the tunnel.
Only `get` commands were run; nothing was changed.

Anonymized with `components/netops-helper/tests/support/anonymize_fixture.py` (all four files in one mapping, in the
order of the table; the mapping was not kept): the IPv4 addresses (RFC 5737), the login of the reading account
(then set to `netops-rw`, the login of the other FortiOS fixtures, padding kept). The tunnel interface name became
`VPN-T1` (same length). The connected subnet of the FortiLink interface, which the mapping had put into the /24 of the
next hop with a host address, is written `192.0.2.128/25`. The `admin` row is an HTTPS session of another account.
Column layout, blank lines and every other word are unchanged.

| File | Command |
|---|---|
| `fg80f__get-system-admin-list.txt` | `get system admin list` (ingress of both sessions: the tunnel `VPN-T1`) |
| `fg80f__route-details-bgp-recursive-tunnel.txt` | `get router info routing-table details <session peer>`: BGP, `* vrf default(0) <next hop> priority 1 (recursive via VPN-T1 tunnel <peer>)` |
| `fg80f__route-details-fortilink.txt` | the same for an address of the FortiLink subnet: `* is directly connected, fortilink` |
| `fg80f__route-details-static-tunnel.txt` | the same for the BGP next hop: static, `* via VPN-T1 tunnel <peer> vrf default(0), tun_id` |
| `fg80f__show-vpn-ipsec-phase1-interface.txt` | `show vpn ipsec phase1-interface` (three tunnels; `VPN-T1` bound to `LTE-OP1`) |
| `fg80f__route-details-remote-gateway.txt` | `get router info routing-table details <remote-gw of VPN-T1>`: the default route over `LTE-OP1` and `LTE-OP2` |
| `fg80f__show-system-interface-lte-op1.txt` | `show system interface LTE-OP1` (a FortiExtender WAN, `type fext-wan`) |

Used by `test_fortios_port_guard.py` (section "management path over an IPsec tunnel"): the session row replaces the
captured 7.6.9 session row of the simulated lab, the route answers answer the route reads.

## Tunnel underlay (added 2026-12-09, task fos-vpn-r2)

The three files above were read in a second session of the same `super_admin` account on 2026-12-09 (16:03 UTC).
Lines that hold a secret were filtered on the runner before the text left it; FortiOS 8.0.3 prints the pre-shared
key of every tunnel as `set psksecret *` (checked in a third session), which the file keeps. Anonymized by hand with the mapping of the files
above: the tunnels `HUB-O2`/`HUB-O1`/`HUB-O3` became `VPN-T1`/`VPN-T2`/`VPN-T3`, their `localid` values `SITE-O1..3`,
the remote gateways and the next hops of the default route addresses of 203.0.113.0/24, the FortiExtender serial
numbers in the interface description `FXE11FTQ00000001/2`, and the free-text comments of the tunnels were shortened to
neutral English text. The tunnel ID `203.0.113.253` that FortiOS prints after `tunnel` in a route is not the remote
gateway of the phase1-interface. Every other word, the order and the layout are unchanged.

Used by `test_fortios_port_guard.py` (section "management path over an IPsec tunnel"): the real tunnel on an
independent WAN passes; derived variants move its WAN onto a FortiLink VLAN of the simulated lab.
