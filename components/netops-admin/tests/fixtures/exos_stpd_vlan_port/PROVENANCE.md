# Switch Engine STPD port membership

Read-only captures from X440-G2-12p-10G4 running ExtremeXOS 33.7.1.6-patch1-11, 2026-12-10. The switch had one explicit 802.1D member in the selected domain. Device identifiers were anonymized with `tests/support/anonymize_fixture.py` from NetOps Helper. The STPD and VLAN names are `host01` and `host02`.

| File | Device command |
|---|---|
| `configuration-stp.txt` | `show configuration stp` |
| `domain.txt` | `show stpd DOMAIN` |
| `ports.txt` | `show stpd DOMAIN ports` |
| `port-detail.txt` | `show stpd DOMAIN ports PORT detail` |
| `summary.txt` | `show stpd` |

The tests reuse the existing Helper capture of an empty STPD on the same model and build. The fake transport adapts the domain identity and uses captured rows to exercise changes in membership and malformed readbacks.
