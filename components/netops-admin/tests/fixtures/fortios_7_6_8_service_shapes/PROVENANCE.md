# FortiOS 7.6.8 custom service shapes, 2026-12-01 (UTC)

FortiGate-60F 7.6.8 build3744, one held SSH session of a super_admin lab account. Test services were created,
shown, changed and deleted in the same session; the number of custom services was the same before and after
(`show firewall service custom | grep -c edit`).

| File | Source |
|---|---|
| `multi-each-quoted.txt` | `set tcp-portrange "80" "443"`, then `show firewall service custom <name>` |
| `multi-one-quoted.txt` | `set tcp-portrange "80 443"` (one quoted value): FortiOS keeps only the first range |
| `multi-tcp-udp.txt` | `set tcp-portrange 8080 8443:1024-2048`, `set udp-portrange 53 123` |
| `icmp.txt` | `set protocol ICMP`, `set icmptype 8`, `set icmpcode 0` |
| `icmp-code-unset.txt` | the same service after `unset icmpcode` (show prints `unset icmpcode`) |
| `icmp-empty.txt` | `set protocol ICMP` only (show prints `unset icmptype` and `unset icmpcode`) |
| `ip.txt` | `set protocol IP`, `set protocol-number 47` |
| `ip-any.txt` | `set protocol IP` only (protocol-number 0 is omitted) |
| `protocol-change-refused.txt` | `set protocol TCP/UDP/UDP-Lite/SCTP` on the IP service without port ranges: `next` answers -651 |
| `ip-after-refused-protocol.txt` | show of the IP service after the refused change (unchanged) |

Prompts were removed and the service names replaced by neutral names. The files were then written by
`components/netops-helper/tests/support/anonymize_fixture.py --check --out` (rc 0), which replaced the node part of each
uuid (it may carry a MAC address of the device) by a documentation MAC.

Check of 2026-12-02 (review r2, item 10): each uuid has the FortiOS time-based layout (version nibble 5, the time
fields of sequential creations differ only in the first group); the node part is the documentation MAC
`00-00-5E-00-53-xx` (RFC 7042), so no MAC of the device remains, and the time fields only repeat the capture date
stated above. No file and no line of this note holds an IP address, a host name or a serial number of the device.
