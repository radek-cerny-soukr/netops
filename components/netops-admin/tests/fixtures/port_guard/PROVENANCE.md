# Port check fixtures (admin_gate enforce, NetOps 1.0.19)

Real discovery output, copied unchanged from the anonymized captures that the repository already holds. The tests of
`test_port_guard.py` read the capability values of these files; no capability value was edited.

| File | Source in the repository | Device and read |
|---|---|---|
| `exos-x440g2-a__lldp-detail.txt` | `components/netops-helper/tests/fixtures/real/exos/x440g2-12p-10g4_33.7.1.6_2/captures_20261110_final/lldp_neighbors_detail.txt` | Switch Engine 33.7.1.6 X440G2, `show lldp neighbors detailed`: port 2 a bridge (`Bridge` / `Bridge`), port 3 an access point (`Bridge, WLAN AP, Router` / `Bridge, WLAN AP`), port 11 an IP phone (`Bridge, Telephone` / `Bridge, Telephone`, MED Endpoint Class III), ports 13 and 15 a Switch Engine neighbor without the system capabilities TLV |
| `exos-x440g2-b__lldp-detail.txt` | `.../x440g2-12p-10g4_33.7.1.6_3/captures_20261110_final/lldp_neighbors_detail.txt` | the second X440G2: port 1 a FortiGate (`Bridge, Router` / `Router`, MED Network Connectivity), ports 3, 13 and 15 without the TLV |
| `exosvm__lldp-detail.txt` | `.../real/exos/exosvm_33.6.1.14/lldp_neighbors_detail.txt` | EXOS VM 33.6.1.14: port 1 a cEOS switch (`Bridge, Router` / `Bridge, Router`) |
| `iosv__lldp-detail.txt`, `iosv__cdp-detail.txt` | `.../real/cisco_ios/iosv_15.9.3M12/lldp_neighbors.txt`, `cdp_neighbors.txt` | IOSv 15.9(3)M12: `show lldp neighbors detail` (`B,R` / `R`, `B,R` / `B,R`, `not advertised`) and `show cdp neighbors detail` (an NX-OS switch `Router Switch CVTA phone port`) |
| `iosvl2__lldp-detail.txt` | `.../real/cisco_ios/iosvl2_15.2.20200924/lldp_neighbors.txt` | IOSvL2 15.2: switches with enabled `R` and `B,R` |
| `vjunos__lldp-detail.txt` | `.../real/juniper_junos_els/vjunosswitch_26.2R1.7/lldp_neighbors_detail.txt` | vJunos-switch 26.2R1.7: a cEOS neighbor, enabled `Bridge Router` |
| `fortiswitch-fg80f__lldp-detail.txt`, `fortiswitch-fg80f__lldp-summary.txt` | `components/netops-auditor/tests/fixtures/fortiswitch/fg80f-ha-8.0.3/live-ro/lldp_neighbors_detail_serial3.txt`, `.../good/ro/053-diagnose_switch_controller_switch_info_lldp_neighbors_summary_serial3.txt` | FortiSwitch through a FortiGate 80F 8.0.3: the detail (`BR` / `R` FortiGate, `BRWS` / `BW` FortiAP, `BR` / `BR` FortiSwitch) and the summary, whose Capability column shows the supported codes (`BRWS` for the FortiAP) |
| `fabric-engine-vm__lldp-neighbor.txt` | the `show lldp neighbor` text of `components/netops-helper/tests/fixtures/fabric_engine/vm-9.3.1.json` | Fabric Engine VM 9.3.1.0: `SysCap : Br / Br` with the legend `R= Repeater`, `r= Router` |

The measurement of 2026-12-08 (Switch Engine 33.7.1.6, Fabric Engine 9.3.3.0) reported further values whose raw output
is not part of the repository: a Proxmox host with lldpd (`Bridge, WLAN AP, Router, Station Only` / `Bridge`), a
TP-Link L2+ switch (`Bridge, Router` / `Bridge, Router`), an access point on Fabric Engine (detail `Bridge(4), WLAN
Access Point(8), Router(16)` / `Bridge(4), WLAN Access Point(8)`, short `BWr` / `BW`) and the same switch on Fabric
Engine (detail `Bridge(4), Router(16)`, short `Br / Br`). The tests quote these values as strings and name them as
measured values, not as captures.
