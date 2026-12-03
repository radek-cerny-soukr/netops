# EOS E21 profile fixtures

Running-config lines in the form that Arista AVD renders for EOS (github.com/aristanetworks/avd,
python-avd/pyavd/_eos_cli_config_gen/j2templates/eos: snmp-server.j2, vrfs.j2, monitor-sessions.j2,
ethernet-interfaces.j2, ip-dhcp-snooping.j2; Apache License 2.0). They are documentation-derived, not
measured on a device: the live capture on cEOSLab 4.36.1F is a follow-up scenario (RESULT of the task). Secret
fields of the SNMPv3 user line are replaced by `<REDIGOVANO>`; the addresses are documentation addresses.

`show-version__dcs-7050sx3.txt` and `show-version__ccs-720xp.txt` follow the layout of the measured
`eos_4_36_1F/show-version.txt` with the model and image lines of physical switches named in the Arista EOS
documentation (model names and an EOS release only); they qualify the parser and the support report, not a device.

`eos-vrf-implicit-routing.txt` contains the live scoped response of cEOSLab 4.36.1F on 2026-12-02 after applying `vrf instance`. EOS emitted the `no ip routing vrf` line without a separate Admin command. The probe name was replaced and the capture was passed through `anonymize_fixture.py`.

`show-storm-control__unavailable.txt` is the response to `show storm-control` over SSH exec on cEOSLab 4.36.1F on 2026-12-02 (exit status 1). The command echo is omitted.
