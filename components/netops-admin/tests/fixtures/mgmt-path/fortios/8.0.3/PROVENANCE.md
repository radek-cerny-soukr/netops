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
| `fg80f__show-vpn-ipsec-phase1-interface.txt` | `show vpn ipsec phase1-interface` (three tunnels; `VPN-T1` bound to `WAN-XX1`) |
| `fg80f__route-details-remote-gateway.txt` | `get router info routing-table details <remote-gw of VPN-T1>`: the default route over `WAN-XX1` and `WAN-XX2` |
| `fg80f__show-system-interface-wan-xx1.txt` | `show system interface WAN-XX1` (a FortiExtender WAN, `type fext-wan`) |

Used by `test_fortios_port_guard.py` (section "management path over an IPsec tunnel"): the session row replaces the
captured 7.6.9 session row of the simulated lab, the route answers answer the route reads.

## Tunnel underlay (added 2026-12-09)

The three files above were read in a second session of the same `super_admin` account on 2026-12-09 (16:03 UTC).
Lines that hold a secret were filtered on the runner before the text left it; FortiOS 8.0.3 prints the pre-shared
key of every tunnel as `set psksecret *` (checked in a third session), which the file keeps. Anonymized by hand with the mapping of the files
above: the tunnel names and their `localid` values were replaced with neutral names,
the remote gateways and the next hops of the default route addresses of 203.0.113.0/24, the FortiExtender serial
numbers in the interface description `FXE11FTQ00000001/2`, and the free-text comments of the tunnels were shortened to
neutral English text. The tunnel ID `203.0.113.253` that FortiOS prints after `tunnel` in a route is not the remote
gateway of the phase1-interface. Every other word, the order and the layout are unchanged.

Used by `test_fortios_port_guard.py` (section "management path over an IPsec tunnel"): the real tunnel on an
independent WAN passes; derived variants move its WAN onto a FortiLink VLAN of the simulated lab.

## FortiExtender of a WAN on the management path (added 2026-12-25, NetOps 1.0.28)

Real output of the same HA pair (FortiOS v8.0.3 build0253, two FortiExtender 101F with 8.0.1 build058, two FortiSwitch
324G with 8.0.2 build0107), read on 2026-12-25 in two SSH sessions of a read-only account. Only `get`, `show` and
`diagnose switch-controller switch-info` commands were run; nothing was changed. Both FortiExtenders are plugged
directly into the FortiGate (`wan2` and `internal4`).

Anonymized by hand with the names of the files above: the serial numbers of the FortiExtenders `FXE11FTQ00000001/2`,
the FortiExtender WANs `WAN-XX1/2`, the profile name, the free-text descriptions, the IPv4 addresses (RFC 5737), the
MAC addresses (`00:00:5e:00:53:xx`, RFC 7042) and the names of the VLAN interfaces `servers` and `mgmt-lab`. The MAC
and IPv4 address of each FortiExtender agree between its `sys-info` and the ARP table as on the device. The
link-local address of the HA peer on the heartbeat interface `internal5` is `192.0.2.2`. Lines that hold
a password were filtered before the text was stored; every other word, the order and the layout are unchanged.

| File | Command |
|---|---|
| `fg80f__show-extension-controller-extender.txt` | `show extension-controller extender` (`set id` = serial number, `config wan-extension` names the `fext-wan` interface) |
| `fg80f__get-extender-sys-info-fex1.txt`, `-fex2.txt` | `get extender sys-info <serial number>` (`ip_address` and `ext_mac` of the FortiExtender) |
| `fg80f__get-system-arp.txt` | `get system arp` (both FortiExtenders on the FortiGate ports they are plugged into) |

In the same session neither FortiSwitch listed a FortiExtender: no row with `ext_mac` in `mac-table`, no FortiExtender
in `lldp neighbors-summary`. A FortiExtender behind a FortiSwitch was not available. The tests that place it there are
**DERIVED** from these answers (`extender_behind` in `test_fortios_port_guard.py`): the ARP row of the FortiExtender
moves from `wan2` to a FortiLink VLAN and its MAC address gets a row in the captured layout of the switch MAC table.
