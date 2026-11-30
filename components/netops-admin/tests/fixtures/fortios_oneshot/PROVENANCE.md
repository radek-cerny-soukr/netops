# Managed FortiSwitch one-shot action fixtures

Captured over pinned SSH on 2026-11-25 using read-only access through two FortiGate models.

| Files | Model and build | Read |
|---|---|---|
| `fg60-version`, `fg80-version` | FortiGate-60F 7.6.8 build3744, FortiGate-80F 8.0.2 build0251 | `get system status` (version record only) |
| `fg60-port`, `fg80-active-port`, `fg80-spare-port` | S108E-series, 224E-POE | `diagnose switch-controller switch-info port-stats SERIAL portN` |
| `fg60-no-poe`, `fg80-powered`, `fg80-searching` | S108E-series and two 224E-POE switches | `diagnose switch-controller switch-info poe detail SERIAL portN` |
| `*-trunk`, `*-mac`, `fg80-poe-lldp` | S108E-series and 224E-POE | `diagnose switch-controller switch-info` with `trunk status`, `mac-table` or `lldp neighbors-summary` and the switch serial |
| `*-config` | All three switches | `show switch-controller managed-switch SERIAL` (switch and physical port hierarchy, status and PoE state only) |

Device and endpoint identities, port partner identifiers and MAC addresses were replaced. CLI echoes and trailing whitespace were removed. Port names, link and admin states, power values, trunk membership and the AP's LLDP capabilities were preserved. The 8.0.2 zero-power and delivering samples came from different ports on separate switches. The simulation rekeys the zero-power sample to the test port and replays both samples to represent a reset. It models an eligible endpoint by removing the bridge capability for the positive case and checks refusal with the captured capability intact. The simulation changes the admin state in the captured status to represent a bounce.

The `bounce-*.out` files derive from the anonymized 8.0.2 `fg80-spare-port.txt` and
`fg80-active-port.txt` captures. The disconnected port uses the port 24 identifier and
the observed up/up/down header. The replay changes the software admin or link field
to model a transition. It changes the port identifier or removes the footer to model
unusable answers. The transition samples are simulated.

`show-system-interface-ipv6-management.txt` combines the VLAN stanza shape of `host01` in
`../fortios_7_6_8_net/show-system-interface__baseline.txt` with the nested IPv6 block and
anonymized address from `../fortios_a3/show-system-interface-wan1-ipv6-excerpt.txt`. Both
source fixtures are FortiOS 7.6.8 `show system interface` output. The derived stanza uses
a test VLAN name and enables HTTPS and SSH over IPv6.
