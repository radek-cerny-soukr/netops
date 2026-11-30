# ExtremeXOS read-only captures, 2026-11-27

| Files | Firmware | Command | SSH exit |
|---|---|---|---|
| `exos-vm-nd.out` | EXOS-VM 33.6.1.14 | `show neighbor-discovery cache ipv6` | 0 |
| `exos-vm-nd-populated.out` | EXOS-VM 33.6.1.14 | `show neighbor-discovery cache ipv6` after an IPv6 ping | 0 |
| `exos-vm-dhcp-active.out` | EXOS-VM 33.6.1.14 | `show dhcp-server vlan <enrolled-vlan>` with an assigned lease | 0 |
| `exos-vm-vlan-ipv6.out` | EXOS-VM 33.6.1.14 | `show vlan detail`, one VLAN excerpt with IPv6 enabled | 250 |
| `exos-vm-peer-sharing.out` | EXOS-VM 33.6.1.14 | `show sharing`, LACP group with blank current master | 250 |
| `x440g2-nd.out` | X440G2 33.7.1.6-patch1-11 | `show neighbor-discovery cache ipv6` | 0 |
| `exos-vm-edp.out` | EXOS-VM 33.6.1.14 | `show edp ports all` | 250 |
| `x440g2-edp.out` | X440G2 33.7.1.6-patch1-11 | `show edp ports all` | 250 |
| `exos-vm-fdb.out` | EXOS-VM 33.6.1.14 | `show fdb` | 0 |
| `x440g2-fdb.out` | X440G2 33.7.1.6-patch1-11 | `show fdb` | 0 |

Captured via SSH exec using read-only credentials. The fixture anonymizer replaced device names
and MAC addresses. The populated ND capture also replaces the VLAN name in the link-local scope
suffix. The earlier ND captures have an explicit zero-entry footer. The EDP outputs contain three and two advertisements,
respectively. The topology replay asserts that they remain one-sided when the peers are outside
the enrolled selection.

The VLAN names in forwarding tables were replaced with numbered placeholders. The VM table
has 12 entries for 9 MAC addresses. The physical switch table has 35 entries for 31 MAC addresses.
