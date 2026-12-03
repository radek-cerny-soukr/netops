# Bounded FortiOS iperf client

FortiGate 60F, FortiOS 7.6.8 build 3744, captured on 2026-12-02 with an
administrative SSH account. The selected WAN had a directly connected
route to a private iperf3 receiver. The receiver's independent report
confirmed one TCP stream, a 1 Mbit/s target and a three-second duration.
The FortiGate configuration checksum, WAN bandwidth fields and working
diagnostic options matched before and after the test.

The captures contain the source address line from `diagnose ip address list`,
the route lookup, the initial `diagnose traffictest show` and the reply to
`diagnose traffictest run -c <server> -B <source> -p 52017 -t 3 -b 1M`.
Prompts and trailing padding were removed and the files were anonymized
together with `tests/support/anonymize_fixture.py --check`.

[Fortinet CLI reference for diagnose traffictest](https://docs.fortinet.com/document/fortigate/7.6.7/cli-reference/265675816/diagnose-traffictest)
