# Switch Engine MLAG one-shot fixtures

Captured over SSH on a lab EXOS-VM switch running 33.6.1.14 on 2026-12-09.
`show mlag ports` and `show mlag peer` use the independent read-only account.
`show configuration` uses the Admin write account and retains only the VLAN
membership, LAG and MLAG configuration relevant to these tests.

Names and addresses were anonymized together with
`components/netops-helper/tests/support/anonymize_fixture.py`. The captures
show an MLAG binding on LAG port 5, the ISC VLAN on tagged port 3 and the
alternate path VLAN on untagged port 4. Port 11 is untagged in Default.
