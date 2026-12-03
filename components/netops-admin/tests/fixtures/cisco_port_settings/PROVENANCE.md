# Cisco port and VLAN settings test inputs

The fake transport reuses the measured snapshots, switchport state, port status, DHCP-independent
MAC tables, and management-session answers of `fake_ios.py` and `fake_nxos.py`.
The scoped IOS configuration wrapper is derived from the independently measured
[`ios_xe_switchports/access-voice.conf`](../ios_xe_switchports/access-voice.conf).
The scoped NX-OS wrapper is derived from the captured running configuration header and the
documented [interface-specific read](https://www.cisco.com/c/en/us/td/docs/dcn/nx-os/nexus9000/104x/configuration/interfaces/cisco-nexus-9000-nx-os-interfaces-configuration-guide-104x/m_configuring_layer_2_interfaces_9x.html).

The speed and MTU scenarios derive interface details from
[`ios_ios_targeted_clear/counters-before.out`](../ios_ios_targeted_clear/counters-before.out),
[`ios_xe_targeted_clear/xe-counters-before.out`](../ios_xe_targeted_clear/xe-counters-before.out)
and [`nxos_nxos_targeted_clear/nexus9300v__show-interface-eth1-48.txt`](../nxos_nxos_targeted_clear/nexus9300v__show-interface-eth1-48.txt).
The fake substitutes the affected MTU, speed and link-state fields. The capabilities answer is
derived from the [Catalyst 9300 interface command reference](https://www.cisco.com/c/en/us/td/docs/switches/lan/catalyst9300/software/release/17-13/command_reference/b_1713_9300_cr/interface_and_hardware_commands.html).
The fake writes the documented CLI forms without using the product's planner, renderer or prediction.

- [IOS XE per-port MTU](https://www.cisco.com/c/en/us/td/docs/switches/lan/catalyst9300/software/release/17-13/configuration_guide/int_hw/b_1713_int_and_hw_9300_cg/configuring_per_port_mtu.html)
- [IOS VLAN spanning-tree commands](https://www.cisco.com/c/en/us/td/docs/ios-xml/ios/lanswitch/command/lsw-cr-book/lsw-s2.html)
- [NX-OS link parameters and UDLD](https://www.cisco.com/c/en/us/td/docs/dcn/nx-os/nexus9000/105x/configuration/interfaces/cisco-nexus-9000-series-nx-os-interfaces-configuration-guide-release-105x/m_configuring_basic_interface_parameters_93x.html)
- [NX-OS DHCP snooping](https://www.cisco.com/c/en/us/td/docs/switches/datacenter/nexus9000/sw/93x/security/configuration/guide/b-cisco-nexus-9000-nx-os-security-configuration-guide-93x/b-cisco-nexus-9000-nx-os-security-configuration-guide-93x_chapter_01110.html)
- [NX-OS dynamic ARP inspection](https://www.cisco.com/c/en/us/td/docs/dcn/nx-os/nexus9000/103x/configuration/security/cisco-nexus-9000-nx-os-security-configuration-guide-103x/m-configuring-dai.html)

The scoped read refusals were captured over SSH with the check account on IOL XE
and Nexus 9000v NX-OS 9.3(12). IOS XE returned status 0 and an invalid
autocommand diagnostic for the interface config query. NX-OS returned status
30 and a role denial for the scoped running configuration query. Leading blank
lines and carriage returns were removed.

- `nxos-vlan-901.txt` and `nxos-vlan-no-stp-instance.txt` use scoped native outputs from a Nexus 9000v running 9.3(12). The VLAN name was replaced. The two outputs show a configured access VLAN with no operational spanning-tree instance.
