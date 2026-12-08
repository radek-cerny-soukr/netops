# FortiSwitch 224E-POE, FortiSwitchOS 8.0.2 build0107, 2026-12-07

Captured on 2026-12-07 through the Helper `ssh_read` query `managed_switch_port_stats` with the read-only account, on a FortiGate 80F with FortiOS 8.0.3 build0253 that manages the switch over FortiLink. The answer was complete (644 bytes, one page) and is stored byte for byte as returned. The shared `tests/support/anonymize_fixture.py` replaced the switch serial and the port MAC address; nothing else was changed.

| File | Command | Observed output |
|---|---|---|
| `port-stats-port3.out` | `diagnose switch-controller switch-info port-stats <switch> port3` | One port block whose header names the hardware port: `Port(port3, hwport 3) is HW Admin up, SW Admin up, line protocol is up` |

FortiSwitchOS 8.0.2 build0107 prints `, hwport N` in every port-stats header, also when the command lists all ports. Earlier releases print `Port(port3)`.
