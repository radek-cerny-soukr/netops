# IOS and IOS XE port check captures (admin_gate enforce, NetOps 1.0.19)

Real answers of the GNS3 lab nodes, read on 2026-12-09 with the privilege-15 write account of Admin over SSH (one
interactive session per node and step, `terminal length 0`), split per command (`commands.json` names the command of
each file). Read-only: no configuration was changed.

| Directory | Node | Image |
|---|---|---|
| `iosvl2-15.2/` | IOSvL2 switch | `vios_l2-ADVENTERPRISEK9-M`, Experimental Version 15.2(20200924:215240) |
| `iol-l2-xe-17.18.2/` | IOL-L2 XE switch | `X86_64BI_LINUX_L2-ADVENTERPRISEK9-M`, Version 17.18.2 |

Anonymized consistently over both directories: the management subnet as 203.0.113.0/24 (SVI `Vlan99`, default gateway
203.0.113.1, `ip route 0.0.0.0 0.0.0.0 203.0.113.1`), the SSH client as 198.51.100.36, the other lab subnets inside 192.0.2.0/24 and 198.51.100.0/24 (the classful
header line of the private network in the full IOSvL2 routing table stays as printed), every MAC address as
`0000.5e00.53xx` (the same real address keeps the same value in all files), host names as `switch-*` / `router-*`,
serial numbers and two port descriptions. No capability, column, spacing or message
was edited. An empty file is an empty answer (`show ip arp <address>` without an entry).

What the captures show (used by `test_ios_port_guard.py`):

- `show tcp brief`: the established SSH session, local address on `Vlan99`.
- `show ip route <peer>` answers `% Network not in table` for an address that only the static default route covers, on
  both images; `show ip route 0.0.0.0` then names the gateway without an interface (`* 203.0.113.1`), and
  `show ip route 203.0.113.1` the connected route `directly connected, via Vlan99`.
- `show ip route vrf Mgmt-vrf <peer>` without that VRF: `% IP routing table vrf Mgmt-vrf does not exist`; `show ip arp
  vrf ...` is refused (`% Invalid input`, IOSvL2 first prints `Translating "vrf"`).
- `show mac address-table address <mac> vlan <n>`: the uplink port (`Gi0/0`, `Et0/0`), a port-channel (`Po7`), and the
  header without rows for an address that is not learned.
- `show spanning-tree root`: the `Root Port` column, empty on the root bridge of a VLAN; `Et0/0`/`Gi0/0` (VLAN 99) and
  `Po7` (VLAN 976, IOL-L2 XE).
- LLDP/CDP: IOS and IOS XE switches report only `R` enabled (`B,R` supported); a Switch Engine VM without the
  capabilities TLV; an NX-OS switch `Router Switch CVTA phone port` in CDP.

The answer `No spanning tree instance exists.` (IOL XE 17.18.2) and `No spanning tree instances exist.` (IOSv
15.9(3)M12) is read from the existing real captures `components/netops-helper/tests/fixtures/real/cisco_xe/iolxe_17.18.2/stp_tree.txt`
and `.../cisco_ios/router-path/iosv/stp`; `% Subnet not in table` from `.../cisco_ios/iosvl2_15.2.20200924/route_lookup.txt`.
Not captured (the lab nodes have no out-of-band port): a route whose egress is an out-of-band port in `Mgmt-vrf`; the
tests derive it from the captured layout and say so.

`iosvl2-15.2-no-ip-routing/`: the IOSvL2 node above, read on 2026-12-09 with the same account during a temporary
`no ip routing` (the node keeps `ip default-gateway 203.0.113.1`; the change ran under `configure terminal revert timer`
and was rolled back with `configure revert now`, the routing table was compared afterwards). Same anonymization
(the local client 203.0.113.53 keeps `0000.5e00.5305` of `iosvl2-15.2/show_ip_arp.out`). Without `ip routing` every
`show ip route <address>`, also `0.0.0.0`, the gateway and an address of the own subnet, answers `Default gateway is
203.0.113.1` with an empty host table. The ARP table is flushed by `no ip routing`; `show ip arp 203.0.113.53` was read in
a second identical session after a `ping` to the client, as an Admin client in the subnet keeps its entry while its
session runs. IOL-L2 XE 17.18.2 dropped its SSH sessions (management through the lab NAT) after `no ip routing` in two
attempts, so its routing-less answers were not read; the timer restored it both times.

## Derived scenarios of the port check rule g (1.0.19, `test_ios_port_guard.py`)

No new file; the tests change the captured answers in memory:

| Test | Derivation |
|---|---|
| `test_access_point_on_the_management_path_is_refused` | the captured `show mac address-table address <gateway MAC> vlan 99` with the uplink port (`Gi0/0` IOSvL2, `Et0/0` IOL-L2 XE) replaced by the port of the access point (`Gi1/3`, `Gi1/0/4`) |
| `test_access_point_reads_the_management_path_in_enforce_only` (trunk) | the trunk switchport answer of `oneshot_endpoints/{ios,iosxe}-trunk.out` and `switchport mode trunk` in the fake configuration; the access point is `oneshot_endpoints/{ios,iosxe}-lldp-ap.out` |
| `test_access_point_with_a_failed_management_path_reading_is_refused` | `show ip route <peer>` answered with the captured answer of another command (`show ip arp vrf Mgmt-vrf <gateway>`), an answer that the route parser does not recognise |
