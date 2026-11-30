# FortiGate managed and client reads, 2026-11-27

The captures use read-only CLI queries. The Helper fixture anonymizer replaced
addresses, serials and names. The files omit terminal echoes and framing.
The AP transcript retains the AP header, identity, address, state and the
radio fields used by the regression test.

| File | Device and firmware | Command | Observed output |
|---|---|---|---|
| `ap-status.out` | FortiGate 80F, 8.0.2 build0251 | `get wireless-controller wtp-status` | One connected FortiAP 231K 8.0.1 build0085 and two disconnected records without a CAPWAP endpoint or radio telemetry |
| `dhcp-leases.out` | FortiGate 80F, 8.0.2 build0251 | `execute dhcp lease-list internal` | One lease with the wider Hostname and VCI columns |
| `switch-mac.out` | FortiSwitch 108E series, 7.4.9 build0946, through FortiGate 60F 7.6.8 build3744 | `diagnose switch-controller switch-info mac-table <switch>` | Five learned and static MAC entries across access ports and the trunk |
| `switch-port.out` | Same FortiSwitch and FortiGate builds | `diagnose switch-controller switch-info port-stats <switch>` | Eleven port blocks with state, speed and counters |
