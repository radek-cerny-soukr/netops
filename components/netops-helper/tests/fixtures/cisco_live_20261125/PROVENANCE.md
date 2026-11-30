# cisco_live_20261125 – live Cisco reads of 2026-11-25

`captures.json` holds real device output under the key `platform/query/scenario`, with the exact catalogue command and its exit status. Every read used the read-only account over pinned OpenSSH, one exec channel per command.

| Key | Origin |
|---|---|
| `cisco_nxos/vpc_status/nexus9300v_9.3.12_feature_off`, `cisco_nxos/vpc_peer_keepalive/…`, `cisco_nxos/vpc_role/…`, `cisco_nxos/vpc_member_consistency/…` | Nexus 9000v (N9K-C9300v) NX-OS 9.3(12) with the vPC feature disabled (`show feature` lists `vpc` disabled). Each command answers `Syntax error while parsing '<command>'` and `Cmd exec error.` with exit status 16. No identifiers; unchanged. |
| `cisco_nxos/lldp_neighbors/nexus9300v_9.3.12_live` | The same switch, `show lldp neighbors detail`: one neighbour on `mgmt0` with `Management Address:` and `Management Address IPV6:`. |
| `cisco_ios/lldp_neighbors/iosv_15.9.3M12_live` | IOSv 15.9(3)M12, `show lldp neighbors detail`: nine neighbour blocks without a management address, with `IP:` only, and two with `IP:` and `IPV6:`. Line ends normalized to LF. |

Both LLDP outputs passed `tests/support/anonymize_fixture.py --check` (host names, chassis MACs, addresses and one port description; the mapping is kept outside the repository). The tool writes IPv6 addresses in lower case. The two IOSv `IPV6:` values were set back to upper case, as the device printed them (`2001:DB8:…`); the NX-OS value is lower case on the device.
