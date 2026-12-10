# Management path and port facts – Arista cEOSLab 4.36.1F

Captured 2026-12-09 on a lab cEOSLab node (`show version`: `4.36.1F-48405728.4361F`, engineering build) over one SSH
connection of the Admin write account (role network-admin), one exec channel per command, read-only `show` commands.
The answers are byte-for-byte except for the anonymisation below.

Anonymisation (consistent across files): the SSH peer of the session is `192.0.2.36`, the management network
`203.0.113.0/24` (gateway `.1`), the in-band network `198.51.100.0/24` and the OSPF
loopback `192.0.2.201/32`; MAC addresses `0000.5e00.53xx` (documentation range); neighbor host names `hostNN`.

| File | What it shows |
|---|---|
| `show-users-detail-json.json` | the SSH session of the write account (`vtys.*.remoteAddress`, `service` `sshd`) |
| `show-management-ssh.txt` | SSH enabled only in the default VRF |
| `show-ip-route-vrf-default-192.0.2.36-json__default-via-management0.json` | the route to the SSH peer: static default via `Management0` (out of band, the lab path of Admin) |
| `show-ip-route-vrf-default-192.0.2.201-json__ospf-via-vlan10.json` | an OSPF route via the SVI `Vlan10` with `nexthopAddr` |
| `show-ip-route-vrf-default-192.0.2.201__text.txt` | the same route as text |
| `show-ip-route-vrf-default-198.51.100.2-json__connected-vlan10.json` | a connected route: the via has only `interface` (no `nexthopAddr`) |
| `show-ip-route-vrf-NOSUCH-198.51.100.2-json__error-rc1.json` | an unknown VRF: exit status 1 and `{"errors": [...]}` |
| `show-ip-arp-vrf-default-*-json*.json` | ARP entries: `hwAddress` dotted, `interface` `"Vlan10, Ethernet1"` (SVI, port hint) or `"Management0"`; a missing entry is an empty `ipV4Neighbors` list with exit status 0; an unknown VRF exit status 1 and `errors` |
| `show-mac-address-table-address-*-vlan-*-json*.json` | the FDB entry of one MAC in one VLAN (`unicastTable.tableEntries[].interface`, `macAddress` with colons); a port-channel entry names `Port-Channel104`; a MAC not learned is an empty list with exit status 0. The command accepts the dotted and the colon form of the address (both captured with the same answer). |
| `show-spanning-tree-interface-Ethernet1-json.json`, `...-Ethernet10-json.json` | the role per instance (`spanningTreeInstances.MST0.role` `designated`; the captured switch is the MST0 root bridge, so no port has the role `root`: the tests derive that answer) |
| `show-spanning-tree-interface-Ethernet14-json__lag-member.json` | a LAG member: an empty `spanningTreeInstances` |
| `show-spanning-tree-root-json__this-switch-is-root.json` | the root bridge without a root port field (why Admin reads the role per interface instead) |
| `show-port-channel-104-json.json`, `show-running-config-interfaces-Ethernet14__channel-group.txt` | the members of `Port-Channel104` (`channel-group 104 mode active`) |
| `show-lldp-neighbors.txt` | the neighbor list (Ma0 with seven neighbors of the out-of-band network) |
| `show-lldp-neighbors-ethernet-1-detail__enabled-router.txt` | an IOSvL2 neighbor: system capabilities `Bridge, Router`, enabled `Router` |
| `show-lldp-neighbors-ethernet-2-detail__no-capabilities.txt` | an EXOS-VM neighbor without the system capabilities TLV |
| `show-lldp-neighbors-ethernet-10-detail__none.txt` | a port without a neighbor |
| `show-mac-address-table-interface-Ethernet10__empty.txt`, `show-interfaces-Ethernet10-switchport.txt` | the empty access port of the live test |

Not observed in the lab: a `root` role (the node is the root bridge), a route through a port-channel or a routed
Ethernet port, a VRF other than default with SSH. `show port-channel summary` is not an EOS command (`% Invalid
input`). The Arista EOS User Manual 4.36.1F could not be downloaded (the vendor site answers automated clients with a
JavaScript challenge); the key names above are taken from these captures, not from the manual.

## Derived scenarios of the port check rule g (1.0.19, `test_eos_port_guard.py`)

No new file; the tests change the captured answers above in memory:

| Test | Derivation |
|---|---|
| `test_access_point_on_the_management_path_is_refused_without_a_write` | the captured FDB answer of the next hop (`GATEWAY`, `SAME_VLAN`) with `"interface": "Ethernet1"` replaced by the port of the access point (`on_port`); the access point is the LLDP detail of `oneshot_endpoints/eos-lldp-ap.out`, on a trunk with `oneshot_endpoints/eos-trunk.out` |
| `test_access_point_with_the_management_path_over_another_port_is_allowed`, `test_access_point_reads_the_management_path_in_enforce_only` | the captured answers unchanged (next hop on Ethernet1, or the Management0 route of the session); only the port of the access point is set |
| `test_access_point_with_a_failed_management_path_reading_is_refused` | `FAILURES`: an `AccessError` instead of the answer (exit status 1), and the text `% Invalid input at line 1` in place of the FDB JSON |
