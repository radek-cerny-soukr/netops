# Client inventory replay sources

`test_clients.py` reuses anonymized device captures from the existing fixture sets:

- EXOS-VM 33.6.1.14 `show fdb`, `show lldp neighbors detailed` and X435 33.7.1.6 `show iparp`, `show sharing`. See the [EXOS-VM capture index](../real/exos/exosvm_33.6.1.14/index.json). Derived variants remove or substitute learned MACs and change capture times.
- cEOS 4.36.1F `show mac address-table`, `show port-channel dense`, `show lldp neighbors detail` and `show version`. The two VLAN entries use the logical port and member printed by the measured LAG table.
- FortiGate 60F 7.6.8 [DHCP lease captures](../real/fortinet/fortigate60f_7.6.8_dhcp_dns/README.md) and 80F 8.0.2 [device inventory captures](../real/fortinet/fortigate80f_8.0.2_build0251/firewall_inventory_20261117/README.md). The user-device variant adds a synthetic private attribute to exercise data minimization.
- Ruckus R610 Unleashed [wireless inventory](../ruckus_wireless_inventory/PROVENANCE.md). The second PTY replay replaces the original AP MAC with another documentation address to model roaming.
- FortiAP via the anonymized FortiOS 8.0.2 monitor and device-identity captures used by `test_wifi_rest.py`.

`fortigate60f-user-devices.txt` contains three blocks from a read-only `diagnose user device list` on the lab FortiGate 60F (FortiOS 7.6.8 build3744), 2026-11-27 UTC. The capture contained 14 blocks. The fixture preserves the generation fields, scan flag, ages and IPv4/IPv6 layout. It replaces MAC and IP addresses, interface names, attribute payloads and source labels. It drops prompt framing and attributes outside the fixture's allowlist.
