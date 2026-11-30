# FortiOS 7.6.8 build3744 `get system status` (lab FortiGate-60F)

`system-status.txt` is the answer of `get system status` from the anonymized capture
`components/netops-helper/tests/fixtures/real/fortios/fg60f_7.6.8_ipsec_ipsec_status_20261118/01-system-status.out`
(read-only account, one SSH exec channel, anonymized by `tests/support/anonymize_fixture.py --check` of the Helper:
serial number and host name replaced). Edits for the Admin test: the leading prompt `FortiGate-60F $ ` of the first
line and the trailing prompt line removed, as `access.DeviceAccess.check_query` returns an answer. The test moves
only the `System time:` line, which `exec_fortios.clock` reads.
