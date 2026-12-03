The scoped user stanza was captured via `show system snmp user` on
standalone FortiADC-KVM 7.6.7 build 0676. The fixture anonymizer supplies a generic username and a documentation
address. Both ciphertexts are replaced with fixture
markers. The tests take the interface and SNMP sections directly from the
[measured full export](../../../../../tests/v1/fixtures/fortiadc_7_6_7_full_export.conf)
of the same firmware. The target user name and manager address are aligned
with the scoped fixture and the redacted credential tokens are represented
as synthetic `ENC` markers. The measured full export includes `status`,
`priv-proto` and `queryport` and the host has only `ip`.

The loopback responder uses the same PySNMP setup as the
[Helper loopback responder](../../../../netops-helper/tests/test_snmp_table.py).
