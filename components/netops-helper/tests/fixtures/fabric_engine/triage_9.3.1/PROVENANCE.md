# Fabric Engine diagnostic captures

Live ACLI replies from two virtual Fabric Engine nodes (5520-24T, 9.3.1.0, image FEGNS3.9.3.1.0.GA), read on 2026-12-24 UTC
under a read-only account through pinned interactive SSH. A space advanced each pager.

| Directory | Content |
|---|---|
| `node_a`, `node_b` | device health and port 1/1 (auto-sense, member of the automatic MLT 512) |
| `routing_a`, `routing_b` | routing with one OSPF neighbor and one eBGP peer in the GlobalRouter and one OSPF neighbor in VRF `red`; the `*_routed` entries read the routed port 1/2 |
| `routing_empty_a` | the same routing queries before any routing protocol was configured |
| `routing_isis` | routes, IP interfaces and ARP entries with one IS-IS route of Fabric Connect (IP Shortcuts), read on 2026-12-25 UTC; the /32 loopback addresses and the system name of the other node were replaced by values of the same length |
| `refused` | commands the switch refused, each reply in its own text file |

`index.json` maps a capture to its command, exit status, line count, pager pages and text; `captured_from` names the source. ACLI has no exit status: `rc` is 1
when the reply matches the refusal pattern of the product transport, otherwise 0. The refused replies carry no `text` in the
manifest, so that a replay does not take them for successful reads.

The `khi_*`, `sys_info*` and `clock` entries were read in User EXEC, the others in Privileged EXEC after `enable` under the
same read-only account. The commands are documented for User EXEC in the vendor reference for release 9.3:
[show khi performance](https://documentation.extremenetworks.com/Fabric%20Engine%20v9.3%20Command%20References/Switch_Operating_Systems/VOSS_and_Fabric_Engine/fabric_engine_cli_commands_reference/User_EXEC/show_khi_performance.shtml),
[show khi resource-scaling](https://documentation.extremenetworks.com/Fabric%20Engine%20v9.3%20Command%20References/Switch_Operating_Systems/VOSS_and_Fabric_Engine/fabric_engine_cli_commands_reference/User_EXEC/show_khi_resource_scaling.shtml),
[show sys-info](https://documentation.extremenetworks.com/Fabric%20Engine%20v9.3%20Command%20References/Switch_Operating_Systems/VOSS_and_Fabric_Engine/fabric_engine_cli_commands_reference/User_EXEC/show_sys_info.shtml).

The virtual node reports temperatures of 0 without sensor names, fans at 0 rpm, simulated power supplies, no transceivers and
no PoE. `log_messages` was read but is not stored. The GlobalRouter cannot be selected with `vrf`, see `refused/routing_empty_a`.

Anonymized with `tests/support/anonymize_fixture.py --check` with one mapping for all files. The /30 subnets keep their
relations inside the documentation ranges. The VRF name was replaced by a neutral name of the same length.
The IS-IS multicast address in the forwarding table was replaced by a documentation multicast
address. Counters, interface names, VLAN tags, versions and times are as printed.
