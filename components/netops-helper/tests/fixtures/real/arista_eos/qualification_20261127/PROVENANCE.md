# Arista cEOSLab read-only captures

Collected 2026-11-27 on EOS 4.36.1F-48405728.4361F with a read-only account.
Anonymized with `tests/support/anonymize_fixture.py` using a shared address map
for all three outputs.

| Fixture | CLI command |
|---|---|
| `bgp_summary.out` | `show ip bgp summary` |
| `arp_table.out` | `show ip arp` |
| `mac_table.out` | `show mac address-table` |

`bgp_summary_established.out` is a separate read-only SSH capture of
`show ip bgp summary` on the same build with an established IPv4 peer and zero
prefixes. It includes the `PfxAdv` column. Addresses were anonymized with
`tests/support/anonymize_fixture.py`.
