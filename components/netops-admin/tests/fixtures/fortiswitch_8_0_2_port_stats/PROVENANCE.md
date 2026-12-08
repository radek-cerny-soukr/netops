# FortiSwitch 224E-POE, FortiSwitchOS 8.0.2 build0107, 2026-12-07

Captured on 2026-12-07 with the read-only account on a FortiGate 80F with FortiOS 8.0.3 build0253 that manages the switch over FortiLink. The shared Helper anonymizer (`components/netops-helper/tests/support/anonymize_fixture.py`) replaced the switch serial and the port MAC address; the masked serial matches the other managed-switch fixtures. The file is otherwise the complete answer as returned.

- `port3.txt` is the output of `diagnose switch-controller switch-info port-stats <serial> port3`. FortiSwitchOS 8.0.2 build0107 names the hardware port in the header: `Port(port3, hwport 3)`.
- The Admin tests rename the port to the port of the fake managed switch (`port5, hwport 5`); every other line is the capture.
