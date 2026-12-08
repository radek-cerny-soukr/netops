# FortiOS 8.0.3: management address taken by DHCP

Captured on 2026-12-05 19:17 UTC on the FortiGate 80F HA primary, FortiOS 8.0.3 build0253,
in one SSH session of the super_admin test account. Strict
ED25519 pin, read only, no configuration or console change. SSH framing (prompt) removed.

| Fixture | Command |
| --- | --- |
| `interface_wan1.txt` | `show system interface wan1` |
| `diagnose_ip_address_list.txt` | `diagnose ip address list` |

wan1 takes its address by DHCP: its configuration shows `set mode dhcp` and the HA `management-ip`
of this member, no `set ip`. The address Admin manages the pair through (the DHCP lease) appears
only in `diagnose ip address list`, on the same interface as the management-ip.

Anonymization: the DHCP address 192.0.2.206, the management-ip 192.0.2.204; every other address
outside 127.0.0.0/8 (the link-local 169.254.0.0/16 ones included) is mapped one to one, in order, to 198.51.100.1
and up. The lab interface names are replaced one to one: `vlan10` to `vlan17` for the eight VLAN interfaces,
`wwan1` and `wwan2` for the two LTE interfaces, `tunnel1` to `tunnel3` for the three hub tunnels. Masks, indexes,
row order and every other line are unchanged.
