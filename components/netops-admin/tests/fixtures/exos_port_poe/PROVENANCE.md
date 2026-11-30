# Provenance

`x435__lldp-hp-bridge.out` is an anonymized live ExtremeXOS X435 LLDP detail capture of an HP OfficeConnect 1820 attached to port 3 on 2026-11-28. Column positions are preserved.

`x435__lldp-return-summary.out` and `x435__lldp-age-series.out` are anonymized live ExtremeXOS X435-8P-4S (33.7.1.6-patch1-11) reads of port 3 from the PoE cycle acceptance of 2026-11-28. The summary is `show lldp neighbors` at 15:23:07 UTC after the HP OfficeConnect 1820 had returned. The age series alternates `show lldp port 3 neighbors` and `show ports 3 no-refresh` from 15:21:17 to 15:22:09 UTC: with the link `E R` the LLDP entry of the switch stayed and aged 60 to 100 seconds without a new frame (TTL 120), and after the link came up `E A` its age dropped to 7 seconds. Chassis and port MACs, the system names, the management address and the port display string were replaced with lab values; columns, ages, TTL and link states are unchanged. `test_lldp_return_freshness.py` replays them.
