# Discovery and trunk fixtures

The neighbor names, capabilities, VLANs and interfaces in these fixtures are
synthetic. Their CLI layouts follow the anonymized captures already in
`components/netops-helper/tests/fixtures/real/`.

- EOS LLDP follows `arista_eos/ceos_4.36.1F/lldp_neighbors_detail.txt`.
- Junos LLDP follows `juniper_junos_els/vjunosswitch_26.2R1.7/lldp_neighbors_interface.txt`.
- IOS and IOS XE LLDP follow `cisco_ios/iosvl2_15.2.20200924_router_ports/lldp_neighbor_interface_gi02.out`
  and `cisco_ios_xe/qualification-1.0.14/iol-l2-xe-lldp.out`. CDP follows
  `cisco_xe/xe-ports/iol-xe-switch/admin/cdp_neighbor_interface_active.out`.
- NX-OS LLDP follows `cisco_ios_xe/qualification-1.0.14/nxos-lldp.out`. CDP follows
  `cisco_nxos/nexus9300v_9.3.12/cdp_neighbors.txt`.
- Trunk switchport and status replies follow the captured layouts used by
  `fake_eos.py`, `test_ios_xe_port_maintenance.py` and `fake_nxos.py`.
  The Junos trunk fixture supplies the port's `display set` configuration to the
  fake transport.
