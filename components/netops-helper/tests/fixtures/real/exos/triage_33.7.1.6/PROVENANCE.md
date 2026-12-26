# Switch Engine diagnostic captures from hardware

Live replies from a physical X440G2-12p-10G4 on ExtremeXOS 33.7.1.6 patch1-11, read on 2026-12-24 UTC under a read-only
account, one pinned OpenSSH exec request per command. `hw_x440g2/index.json` maps a capture to its command, the exit status the switch
returned, its line count and time; the text is in `<capture>.txt`.

Port 1 is the copper uplink, port 11 delivers PoE and port 13 is an SFP+ port without a transceiver. OSPF and BGP are not
configured, LACP has no group and the spanning tree domain `s0` is disabled. `peer_mlag` holds `show mlag peer`.

Anonymized with `tests/support/anonymize_fixture.py` in one run with the Fabric Engine captures of the same day. VLAN names,
port display strings, the test domain, the time server and the configuration file name were replaced by neutral text of the same length.
The all-zero bridge identifier was kept. In `lldp_interface_details` the neighbor padded its system name with dots over five
wrapped lines; the capture holds the name on one line instead. Counters, readings and times are as printed.
