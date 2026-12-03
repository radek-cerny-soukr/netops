FortiGate 80F FortiOS 8.0.2 build0251, FortiSwitch 224E-POE FortiSwitchOS 8.0.1,
and FortiAP 231K FortiAP 8.0.1 build0085. These excerpts were captured through the
controller's CLI with the AP connected. Identifiers and addresses are substituted.

- `controller.txt` retains identity, control-channel and endpoint fields from
  `diagnose wireless-controller wlac -c wtp <serial>`.
- `ap.txt` retains status fields and command framing from
  `diagnose wireless-controller wlac wtpcmd <ip> <port> r&s fap-get-status`.
  [FortiAP shell command](https://docs.fortinet.com/document/fortiap/8.0.0/fortiwifi-and-fortiap-configuration-guide/909000/fortiap-shell-command)
- `lldp.txt` retains the chassis and receive-time prefix from
  `diagnose switch-controller switch-info lldp neighbors-detail <switch> <port>`.
- `fdb.txt` retains the AP's source entry from
  `diagnose switch-controller switch-info mac-table <switch>`. Other entries
  were omitted and the displayed count was adjusted.
  [FortiOS switch-controller diagnostics](https://docs.fortinet.com/document/fortigate/7.6.2/cli-reference/218433386/diagnose-switch-controller)

Negative cases derive conflicting or stale samples from these excerpts.
