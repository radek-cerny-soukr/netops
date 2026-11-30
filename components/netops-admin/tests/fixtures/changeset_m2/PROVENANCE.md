# M2 transport inputs

The M2 test composes four existing simulators behind one Admin runtime. No new device capture is added.

| Step | Simulator | Measured source | State installed by the test |
| --- | --- | --- | --- |
| 1 · ExtremeXOS | `G43Exos` (`test_exos_switch_rest.py`) | `exos_switch_rest` VLAN table and port membership renderer | `D20` (tag 20) tagged on port 12, no untagged VLAN |
| 2 · IOS XE | `VlanTransport` (`test_ios_xe_switchports.py`) on IOL-L2 17.18.2 | `ios_c45/iolxe-l2` running-config, `ios_xe_switchports` VLAN table, created VLAN row and trunk `switchport` answer, `ios_ios_port_ownership/switch-vtp.txt` | `Ethernet3/3` static dot1q trunk, explicit allowed 20, native 1 |
| 3 · EOS | `BatchEos` (`test_eos_eos_port_ownership.py`) on cEOS 4.36.1F | `eos_4_36_1F` running-config and session behaviour | `Ethernet13` static trunk, explicit allowed 20, native 1 |
| 4 · Junos | `BatchJunos` (`test_junos_junos_interface_recovery.py`) on vJunos-switch 26.2R1.7 | `junos_26_2R1_7` reconstructed configuration, `show vlans` layout and commit behaviour | `ge-0/0/9.0` trunk with the explicit member `D20` only |

Derived answers, not measured on the protocol 36 nodes:

- `show vtp status` reuses the measured IOSvL2 answer with the operating mode replaced by `Transparent`. Protocol 36 records VTP Transparent version 1 on the IOS XE simulator. An IOS batch accepts an extended VLAN only in that mode.
- In VTP Transparent mode the IOS XE simulator renders an extended VLAN as a `vlan` stanza in running-config. It also adds the VLAN to the measured `show vlan brief` layout and the `show vlan id` set.
- The IOS XE and EOS simulators keep the measured order of switchport lines: on IOS XE encapsulation, allowed list and mode; on EOS allowed list before mode. The base simulators append a changed line at the end. A shared return then failed on a line-order digest that a real device does not produce.
- The Junos `show vlans` answer is rendered from the configuration in the measured layout of the base simulator.

These combinations are simulated. The tests exercise profile rendering, batch order, inverse planning, collision and baseline checks, changeset sequencing and the operation journal. The live recipe still needs evidence of port identity, absence of a peer, reservation and independent management.

The review cases derive the extra trunk members, link state, LAG members, Junos inheritance and native configuration from these same simulator inputs. The EOS case preserves the documented `switchport trunk native vlan tag` statement from running configuration and uses the simulator's existing numeric PVID readback layout. Readback loss is injected after the simulated write.
