# ExtremeXOS diagnostic captures

Live replies from two EXOS-VM switches (33.6.1.14), read on 2026-12-24 UTC under a read-only account over pinned SSH, one
exec request per command. `index.json` holds the command, SSH exit status and line count of each `<key>.txt`
(`mlag_peer` names its file `peer_mlag.txt` in the manifest).

| Directory | Content |
|---|---|
| `node_a`, `node_b` | device health and port 4 |
| `routing_a`, `routing_b` | one OSPF neighbor and one eBGP peer; `routing_a` uses an OSPF route, `routing_b` uses BGP routes |
| `routing_empty_a` | the same queries before OSPF and BGP were configured |

Exit status 250 accompanies complete replies (`show vlan detail`, `show port 4 information detail`, `show sharing`) as well as
empty tables and refusals; the text decides. The virtual platform refuses `show stacking` and
`show ports 4 qosmonitor congestion no-refresh`, and port 4 is neither a LACP member nor in STP domain `s0`.

Anonymized with `tests/support/anonymize_fixture.py --check` with one mapping for all files; the column after the destination
in the IPv4 route tables was realigned to the printed width. The /30 subnets keep their relations but lie inside the range of
`V-CLIENTS` (192.0.2.0/24), which was a separate network on the device. The link-local prefix entry `fe80::12%V-KEEP/64` was
printed without a host part. The factory NTP server name was replaced. VLAN and MLAG peer names were replaced by neutral names of the same length.
