# M1 transport inputs

The M1 test reuses the measured FortiOS 7.6.8 layouts in `fortios_7_6_8_net`, `fortios_7_6_8_switch_ports`, `fortios_7_6_8_switch_vlans`, `fortios_7_6_8_firewall_commit` and `fortios_a1`. It applies the proposed port6 state, identifiers and VLAN to those layouts. The ExtremeXOS fake reuses the measured VLAN operational output and membership renderer from `exos_switch_rest`, with the two isolated port memberships installed as fixture state.

These combinations are simulated. The repository tests exercise profile rendering, inverse planning, the checks and result sequencing in Admin, and the operation journal. The live recipe separately requires evidence of cabling, reservation, independent management and reachability from the isolated client.

The review cases alter the VDOM and parent of simulated VLAN interfaces, and the port's allowed list, wildcard and description. The port fields reuse the existing managed-switch layout. The EXOS uplink simulator models an active link using the existing port configuration layout. The transport exceptions are injected by the simulator.
