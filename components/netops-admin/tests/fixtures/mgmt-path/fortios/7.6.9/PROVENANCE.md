# FortiOS management path fixtures (port check, NetOps 1.0.19)

Real output of a FortiGate-60F with FortiOS 7.6.9 build3752 and its managed FortiSwitch 108E with FortiSwitchOS
7.4.9 build0946 (FortiLink), read on 2026-12-09 in one SSH session of a `super_admin` account. Only `get`,
`diagnose switch-controller switch-info` and targeted `show` commands were run; nothing was changed.

Anonymized: the switch serial (`S108ENTQ00000001`), the MAC addresses (`00:00:5e:00:53:xx`, RFC 7042), the IPv4
addresses (RFC 5737: the FortiLink VLAN `_default` in `192.0.2.0/24`, the FortiLink interface in `198.51.100.0/24`, the
WAN side in `203.0.113.0/24`, split into `/25` and `/26` so the subnets stay apart, which changes the prefix length of
one route entry) and the login of the session (`netops-rw`). Where an address column was padded, the padding keeps
the column width. The interface names, the column layout and every capability value are unchanged.

| File | Command |
|---|---|
| `fg60f__get-system-admin-list.txt` | `get system admin list` (the session row of the reading account, ingress `wan1`) |
| `fg60f__route-details-wan-static-connected.txt` | `get router info routing-table details <host>`: a static /32 `directly connected, wan2` |
| `fg60f__route-details-wan-gateway.txt` | the same for a host behind a gateway: `* vrf 0 <gateway>, via wan1` |
| `fg60f__route-details-fortilink.txt` | the same for the FortiLink subnet: `* is directly connected, fortilink` |
| `fg60f__route-details-fortilink-vlan.txt` | the same for the subnet of the FortiLink VLAN `_default` |
| `fg60f__get-system-arp.txt` | `get system arp` |
| `fg60f__show-system-interface-fortilink.txt`, `fg60f__show-system-interface-default.txt` | `show system interface fortilink` / `_default` (`set fortilink enable`; `set interface "fortilink"`, `set vlanid 1`) |
| `fg60f__managed-switch-port2-grep.txt` | `show switch-controller managed-switch <sn> \| grep -A 12 'edit "port2"'` (port2 untagged in `_default`, port3 with `quarantine` allowed and untagged) |
| `fsw108e__lldp-neighbors-summary.txt` | `diagnose switch-controller switch-info lldp neighbors-summary <sn>` (port1 the FortiGate, `BR` = supported capabilities) |
| `fsw108e__lldp-neighbors-detail.txt` | `diagnose switch-controller switch-info lldp neighbors-detail <sn>` (port1: System `BR`, Enabled `R`) |
| `fsw108e__lldp-neighbors-detail-port2.txt` | the same for `port2`, a port with link up and no LLDP neighbor |
| `fsw108e__mac-table.txt` | `diagnose switch-controller switch-info mac-table <sn>` |
| `fsw108e__trunk-status.txt` | `diagnose switch-controller switch-info trunk status <sn>` (the FortiLink trunk on port1) |
| `fsw108e__stp.txt` | `diagnose switch-controller switch-info stp <sn>` (the switch is the root bridge; port2 `DESIGNATED FORWARDING`) |
| `fsw108e__port-stats-port2.txt` | `diagnose switch-controller switch-info port-stats <sn> port2` |

The tests derive the other topologies (the session peer on a FortiLink VLAN, its MAC address learned on the port, a
root port, a read refused) from these answers by adding or changing single rows in the same format; each derived row
is written out in the test.

## Derived scenarios of the port check rule g (1.0.19, `test_fortios_port_guard.py`, `test_port_guard.py`)

| Test | Derivation |
|---|---|
| `test_s8_endpoint_is_allowed_after_the_management_path_read`, `test_s8_endpoint_on_the_management_path_is_refused_with_and_without_consent` (phone) | the real FortiAP neighbor block of `port_guard/fortiswitch-fg80f__lldp-detail.txt` moved to port2 with `Enabled Capabilities: BT` (Bridge, Telephone) and the summary row `lab-phone … BT`; the port gets `set allowed-vlans "voice"` and an LLDP profile with the network policy of VLAN `voice` (written out as `VOICE_PORT` and `VOICE_PROFILE` in the test) |
| `test_s8_endpoint_on_the_management_path_is_refused_with_and_without_consent`, `test_s8_access_point_with_the_session_through_another_port_is_allowed` | `session_from`: the captured session row with the ingress `_default` and the test peer; `learn`: one ARP row of the peer on `_default` and one MAC table row on port2 (on the access point) or port3 (another port) in the captured layouts |
| `test_s8_access_point_with_a_failed_management_path_read_is_refused` | the route read answered with `command parse error before 'details'` / `Command fail. Return code -61`; or no ARP row of the peer |
| `test_port_guard.py` `lab_management_path` | the captured FortiLink interface blocks inserted into the configuration of the fake FortiGate and the captured WAN route answer for every route read (unchanged answers, combined); `show vpn ipsec phase1-interface` answered with an empty section, as `LabSwitch.phase1_section` of `test_fortios_port_guard.py` (a synthetic answer that models a FortiGate without an IPsec tunnel) |
