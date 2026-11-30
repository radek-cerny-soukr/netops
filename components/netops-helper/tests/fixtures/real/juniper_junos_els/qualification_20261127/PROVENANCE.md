# Juniper vJunos-switch ELS read-only captures

Collected 2026-11-27 on Junos 26.2R1.7 with a read-only account.
Anonymized with `tests/support/anonymize_fixture.py` using a shared address map
for all three outputs and replacing configured VLAN names.

| Fixture | CLI command |
|---|---|
| `bgp_summary.out` | `show bgp summary \| no-more` |
| `arp_table.out` | `show arp no-resolve \| no-more` |
| `mac_table.out` | `show ethernet-switching table \| no-more` |

`bgp_summary_established.out` is a separate read-only SSH capture of
`show bgp summary | no-more` on the same build. The IPv4 peer is established
with zero prefixes and the CLI also reports the missing BGP license. Addresses
were anonymized with `tests/support/anonymize_fixture.py`.
