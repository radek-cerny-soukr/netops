# ExtremeXOS routing neighbor captures

The captures come from two EXOS-VM switches running ExtremeXOS 33.6.1.14 on
2026-11-25 UTC. An isolated VLAN carried point-to-point OSPF and OSPFv3 and IPv4
eBGP. The populated captures contain one adjacency or peer in each direction.
The same router ID appears in the IPv4 and IPv6 OSPF tables. The initial state
provided empty captures. The disconnected test link provided an enabled BGP
peer in Idle state.

The transport returned a newline with exit 250 for the empty OSPF table.
OSPFv3 returned its headers with exit 0. BGP returned its headers and zero
peer statistics with exit 0.

`tests/support/anonymize_fixture.py --check` remapped IPv4 addresses and the VLAN
name consistently across all captures. Trailing whitespace was removed after
anonymization, preserving the measured single newline in the empty OSPF response. The firmware identity used for replay comes from the separately
captured EXOS-VM `switch_routing_exos_20261117/vm/version.out`.

| Transcript | SSH command | Exit status | Anonymized SHA-256 |
|---|---|---:|---|
| `bgp-before-1.out` | `show bgp neighbor` | 0 | `ccee212ab42014f9b5fb63120cdb345dcf26a9540e77259245cf780dfeffc1d2` |
| `bgp-isolated-1.out` | `show bgp neighbor` | 0 | `401af4aaa921de549fbfaa838b49b195faa7eaa59c39b5633ca10ed84ae5af3d` |
| `bgp-populated-1.out` | `show bgp neighbor` | 0 | `767f05f2e1c131136b73f3490769b9e39621e4bc4c5bf6d272dec9d833643ec6` |
| `bgp-populated-2.out` | `show bgp neighbor` | 0 | `0b08854e0016328e54a73f637f6597decfa3a2ab3948c509698e97f507bbd05c` |
| `ospf-before-1.out` | `show ospf neighbor` | 250 | `01ba4719c80b6fe911b091a7c05124b64eeece964e09c058ef8f9805daca546b` |
| `ospf-populated-1.out` | `show ospf neighbor` | 0 | `737b7e0d4a7d148d954e1703dc9c2e84106fc67985e09e726351fc586e60cc69` |
| `ospf-populated-2.out` | `show ospf neighbor` | 0 | `a376dcfbc95cf3b96e627a067ec43eec7e8e1ec1d72ecaff6b45b95a8bb8303e` |
| `ospfv3-before-1.out` | `show ospfv3 neighbor` | 0 | `3eb7cf6a544d993906dcd9689eba6bc190d3cd620f1fff353a75851b0527cf12` |
| `ospfv3-populated-1.out` | `show ospfv3 neighbor` | 0 | `3dc3597e315e6e4becb45eb87b88fb28ec1135d67ee8ef037337d9df14505627` |
| `ospfv3-populated-2.out` | `show ospfv3 neighbor` | 0 | `b89a0b400c63d932eef51d0785e1832f370a75c995631726b93f6045aa27c26b` |
