# NX-OS 9.3(12) management path and spanning-tree root captures

Outputs of the reads of the Admin port check before a one-shot action (`port_guard`, `admin_gate` `enforce`,
NetOps 1.0.19) on a Nexus 9000v (N9K-C9300v) with NX-OS 9.3(12).

Measured on 2026-12-09 UTC over pinned SSH by a `network-operator` account of the lab node (ssh exec, one session per
step, no change on the device):

- `show-spanning-tree-root__no-instance.txt`: `show spanning-tree root` (also `| json`) on a switch whose VLANs have
  no active port prints zero bytes.
- `show-ip-route-peer-vrf-management__default-static.txt`: `show ip route PEER vrf management`, the SSH peer is
  reached through the static default route (recursive, no interface).
- `show-ip-route-gateway-vrf-management__attached-am-mgmt0.txt`: `show ip route GATEWAY vrf management`, the
  attached adjacency route of the next hop through `mgmt0`.
- `show-ip-arp-gateway-vrf-management__mgmt0.txt`: `show ip arp GATEWAY vrf management`.
- `show-ip-arp-vrf-default__no-entry.txt`: `show ip arp ADDRESS vrf default` without an entry.
- `show-ip-arp-vrf-default__svi.txt`: `show ip arp ADDRESS vrf default`, an entry on an SVI (the HSRP virtual
  address of the switch itself, age `-`).
- `show-ip-route-vrf-default__attached-hsrp-svi.txt`: `show ip route ADDRESS vrf default` for that address.
- `show-mac-address-table-address-vlan__gateway-mac.txt`: `show mac address-table address MAC vlan VLAN` with the
  gateway MAC of the switch (`sup-eth1(R)`).
- `show-mac-address-table-address-vlan__no-entry.txt`: the same command for a MAC address without an entry.
- `show-sockets-connection-tcp-foreign__management.txt`: `show sockets connection tcp foreign PEER`, the SSH
  session in the context `management`.

Copied from the anonymized Helper captures of the same switch model and version
(`components/netops-helper/tests/fixtures/real/cisco_nxos/nexus9300v_9.3.12/`, see `index.json` there for the
commands, read by `netops-ro`): `show-spanning-tree-root__root-port.txt` (`stp_root.txt`, root port `Ethernet1/1` in
VLANs 10 and 20), `show-ip-route__attached-am-svi.txt` (`route_lookup.txt`), `show-ip-route__ospf-svi.txt`
(`route_lookup_ospf.txt`), `show-ip-route__static-recursive.txt` (`route_lookup_static.txt`),
`show-ip-route__not-found.txt` (`route_lookup_none.txt`), `show-ip-arp__svi-table.txt` (`arp_table.txt`).

Anonymization of the own captures: the SSH peer is `192.0.2.36`, the management network `198.51.100.0/24` (the
same addresses as `nxos_nxos_routing_admin/ssh-sockets-management.txt` and the `mgmt0` address of
`nxos_9_3_12/show-running-config__baseline.txt`), the MAC address of the management gateway `0000.5e00.5321`;
the HSRP virtual MAC address `0000.0c07.ac5d` (derived from the group number by the protocol) and the documentation
address `192.0.2.1` of the lab SVI stay. Trailing spaces are removed; the columns shift by at most one character
where an address became shorter (the parsers split on white space).

The syntax follows the Cisco Nexus 9000 Series NX-OS Command Reference (Show Commands), Release 9.3(x),
chapter "All Show Commands": `show ip arp` (p. 1039), `show ip route` (p. 1338), `show mac address-table`
(p. 1910), `show sockets connection` (p. 2569), `show spanning-tree root` (p. 2609, the root port of every tree in
`root_port_if_index`), `show users` (p. 3095).

## Derived scenarios of the port check rule g (1.0.19, `test_nxos_port_guard.py`)

No new file; the tests build the answers from the captures above in memory:

| Test | Derivation |
|---|---|
| `test_access_point_with_an_in_band_svi_session_on_the_port_is_refused_without_a_write`, `test_access_point_on_the_management_path_is_refused` | `svi_session`: `show users` of `nxos_9_3_12/show-users.txt` and `show sockets` of `show-sockets-connection-tcp-foreign__management.txt` with the peer `192.0.2.3` and VRF `default`; the route `show-ip-route__attached-am-svi.txt`; the ARP answer from the single-entry layout with the row of `192.0.2.3` from `show-ip-arp__svi-table.txt`; the FDB answer of `show-mac-address-table-address-vlan__no-entry.txt` with the VLAN 10 row of `0000.5e00.5302` from `nxos_9_3_12/show-mac-address-table__baseline.txt`, its port `Eth1/1` replaced by the port of the access point `Eth1/48` |
| `test_access_point_with_an_in_band_svi_session_elsewhere_is_allowed_in_enforce`, `test_access_point_keeps_the_coarse_svi_check_for_a_separate_check_address` | the same session with the FDB row on `Eth1/1` (as captured) |
| `test_access_point_reads_the_management_path_in_enforce_only`, `test_access_point_keeps_the_protected_management_vlan_in_enforce` | the captured mgmt0 routes unchanged; the access point is `oneshot_endpoints/nxos-lldp-ap.out` on the access port in VLAN 20 (`nxos-status-access.out`) or on the trunk (`nxos-status-trunk.out`, `nxos-trunk.out`, allowed VLANs 20,30), VLAN 20 has the SVI `Vlan20` of the baseline configuration |
| `test_access_point_with_a_failed_management_path_reading_is_refused` | `show ip route <peer> vrf management` answered with `% Permission denied for the role` or an empty answer |
| `test_spanning_tree_root_port_is_refused_in_enforce` | `show-spanning-tree-root__root-port.txt` with `Ethernet1/1` replaced by the tested port |
