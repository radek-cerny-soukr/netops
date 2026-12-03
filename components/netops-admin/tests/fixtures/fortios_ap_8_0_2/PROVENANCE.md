# FortiOS 8.0.2 wireless-controller and PoE captures

FortiGate-80F HA, firmware 8.0.2 build0251, and managed FortiSwitch
224E-POE, firmware 8.0.1. Captured 2026-12-02 and anonymized with
`components/netops-helper/tests/support/anonymize_fixture.py`.

- `wtp.conf` and `wtp-profiles.conf` are the targeted CLI configuration reads. The WTP UUIDs are placeholders.
- `wtp-status.txt` projects the device's WTP headers, VDOM, WTP ID and connection state.
  A subsequent capture after naming an AP showed its name in the heading and
  the serial in `wtp-id`. Replay changes the heading to exercise that format.
- `bss.txt`, `station.txt`, and `station-empty.txt` are the unfiltered VAP inventory, station list before disconnect and station list immediately after disconnect.
- `poe-off.txt` and `poe-on.txt` are port detail samples during and after a managed PoE cycle.
- Tests derive alternate states by changing selected fields in these captures.
- The omitted WTP `admin` attribute in replay represents the documented default
  `enable`. The captured authorized WTPs explicitly show the value.
  [FortiOS CLI reference](https://docs.fortinet.com/document/fortigate/8.0.0/cli-reference/221793529/config-wireless-controller-wtp)
