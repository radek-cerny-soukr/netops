# Cisco forwarding fixtures

The tests use the base snapshots already used by the IOS, IOS XE and NX-OS Admin tests. They add isolated physical ports, a VLAN and an OSPF attachment with documentation addresses. These added stanzas and the independent command replay are synthetic. The replay uses the routing mode interpreter and extends it with MQC, VLAN, SPAN and capture lifecycle rules. It omits the enabled IGMP snooping default and the NX-OS default BFD interval override from the running configuration.

The SPAN parser tests use `ios-span.out`, `xe-span.out` and `nxos-span.out` from the [Helper operational fixtures](../../../../netops-helper/tests/fixtures/docs/cisco/operational/PROVENANCE.md). The added second source and unknown line are deliberate test mutations. The targeted check-account layouts and IOS CEF and NX-OS management routes in the Admin tests are derived. The NX-OS socket test extends the [management SSH lab fixture](../nxos_nxos_routing_admin/ssh-sockets-management.txt) with synthetic default-VRF SSH and TACACS+ sessions, using the [Cisco netstack and kernel layouts](https://developer.cisco.com/docs/cisco-nexus-9000-series-nx-api-cli-reference/latest/socket-commands/).

`nxos-sockets-pager.txt` records the pager marker observed on Nexus 9000v 9.3(12) in an interactive SSH session after `show sockets connection tcp`. The partial socket rows were omitted. Using `| no-more` returned the complete table without changing terminal settings.

The EPC tests use a synthetic capture point and local bootflash model. The setup readback tests cover the documented physical interface spacing, `packet-len` spelling and missing capture message. The full command and readback sequence is unmeasured on a live image. [Catalyst EPC setup and cleanup examples](https://www.cisco.com/c/en/us/td/docs/switches/lan/c9000/mgmt/management-configuration-guide/embedded-packet-capture.html)

- [IOS SPAN](https://www.cisco.com/c/en/us/td/docs/switches/lan/catalyst2960x/software/15-2_3_e/consolidated_guide/b_1523e_consolidated_2960x_cg/m_nm_span_cg.html)
- [NX-OS 9.3 SPAN](https://www.cisco.com/c/en/us/td/docs/switches/datacenter/nexus9000/sw/93x/system-management/b-cisco-nexus-9000-series-nx-os-system-management-configuration-guide-93x/b-cisco-nexus-9000-series-nx-os-system-management-configuration-guide-93x_chapter_011011.html)
- [IOS XE embedded packet capture](https://www.cisco.com/c/en/us/td/docs/ios-xml/ios/epc/command/epc-cr-book/epc-cr-m1.html)
- [NX-OS BFD default and OSPF binding](https://www.cisco.com/c/en/us/td/docs/dcn/nx-os/nexus9000/105x/configuration/interfaces/cisco-nexus-9000-series-nx-os-interfaces-configuration-guide-release-105x/m_configuring_bidirectional_forwarding_detection_93x.html)
- [NX-OS 9.3 queue allocation](https://www.cisco.com/c/en/us/td/docs/switches/datacenter/nexus9000/sw/93x/qos/configuration/guide/b-cisco-nexus-9000-nx-os-quality-of-service-configuration-guide-93x/b-cisco-nexus-9000-nx-os-quality-of-service-configuration-guide-93x_chapter_01000.html)
- [NX-OS 9.3 IGMP snooping](https://www.cisco.com/c/en/us/td/docs/switches/datacenter/nexus9000/sw/93x/multicast/b-cisco-nexus-9000-series-nx-os-multicast-routing-configuration-guide-93x/b-cisco-nexus-9000-series-nx-os-multicast-routing-configuration-guide-93x_chapter_0110.html)

- `nxos-sockets-interactive.txt` comes from `show sockets connection tcp | no-more` on a Nexus 9000v running 9.3(12). The management addresses were replaced with documentation addresses. The regression adds the terminal's echoed command and trailing prompt anchor to replay the SSH session framing.

- `nxos-policing-default-burst.conf` comes from scoped running configuration on a Nexus 9000v running 9.3(12). The policy name was replaced. The CLI write omitted the burst and the device serialized `bc 200 ms`.
