# ExtremeXOS port admin state and PoE outputs

Raw command outputs captured on physical hardware for the port admin state and the PoE cycle of
netops-admin: X435-8P-4S (prefix `x435__`, test port 8, port 9 without PoE) and X440-G2-12p-10G4
(prefix `x440__`, test port 10, port 13 without PoE), both ExtremeXOS 33.7.1.6-patch1-11, write account
with R/W role. The number in the file name is the step of the measurement; `pre` is before the change,
`dis` after `disable ports N` / `disable inline-power ports N`, `en` after the enable.

The files went through `components/netops-helper/tests/support/anonymize_fixture.py --check`: MAC
addresses are in the documentation range 00:00:5e:00:53:xx and LLDP system names are `hostNN`. Port
numbers, states, column layout and error texts are unchanged. The mapping file was not kept.

| File | Command |
|---|---|
| `*02-show-fdb.out` | `show fdb` |
| `*03-lldp.out` | `show lldp neighbors` |
| `*20-p-cfg-pre.out`, `x435__31-p-cfg-dis.out` | `show ports N configuration no-refresh` |
| `x435__21-p-info-pre.out`, `x435__32-p-info-dis.out` | `show ports N information detail` |
| `*23-ip-info-pre.out`, `x435__51-ip-info-dis.out` | `show inline-power info ports N` (51: about 1 s after disable, still searching) |
| `*25-ip-info-detail-pre.out`, `*52-ip-detail-dis.out` | `show inline-power info detail ports N` |
| `x435__57-ip-detail-en.out` | `show inline-power info detail ports 8` about 1 s after `enable inline-power ports 8` (configured enabled, state still disabled) |
| `x435__A6-ip-detail-post.out` | the same after the measurement, power on again (configured enabled, searching) |
| `x435__59-ip-info-reset.out` | the same, during `reset inline-power ports N` (configured enabled, state disabled) |
| `x440__84-ip-detail-now.out` | the same, after a UPM safeguard without `configure cli mode persistent` (configured disabled, state searching) |
| `*27-ip-nopoe.out` | `show inline-power info ports N` on a port without PoE |
| `*60-ip-disable-nopoe.out` | `disable inline-power ports N` on a port without PoE |
| `x440__11c-ip-info.out` | `show inline-power info ports 1-16` (ports without PoE are left out) |
| `x435__11-ip-info-all.out` | `show inline-power info ports all` (refused) |
| `x435__47-disable-bad.out` | `disable ports 99` (refused) |
| `*36-cfgvlan-dis.out`, `x435__44-cfgvlan-en.out` | `show configuration vlan` with and without `disable port N` |

The `x440__lldp-detail-*.out` fixtures model `show lldp port 3 neighbors detailed` using already anonymised
`show lldp neighbors detailed` captures under `components/netops-helper/tests/fixtures/real/exos/`.
The Ruckus R610 AP and the bridge are from `x440g2-12p-10g4_33.7.1.6_2/lldp_neighbors_detail.txt`.
The bridge with routing enabled is from `exosvm_33.6.1.14/lldp_neighbors_detail.txt`. Each fixture retains
one port block, renumbered to port 3 where needed. Unrelated trailing TLVs were omitted from the bridge fixtures.

Added in 1.0.10 (verification): `x435__57-ip-detail-en.out` and `x435__A6-ip-detail-post.out` are byte-for-byte copies of
two captures of a private measurement record; their sha256 equals the entries of its operation log
(`ab9ce680…`, `1bf43a75…`). They hold no MAC address, address or system name, so they needed no anonymisation.

Added in 1.0.12 (verification, B02): `x440__441-ip-nopoe-exec.stdout/.stderr` and `x435__441-ip-nopoe-exec.stdout/.stderr`
are the write-account answer of `show inline-power info ports 13` (X440) and `ports 9` (X435) as `DeviceAccess.query_status`
returned it live in the engine image on 2026-11-17 (exit status 250, stdout after `prompt.cleaned`, stderr = the OpenSSH
post-quantum key exchange warning). They hold no address, MAC or system name.

The `x440__33-7-p-cfg-missing-row.out` and `x440__33-7-p-summary-with-display.out` fixtures reproduce the
output of `show ports 3 configuration no-refresh` and `show ports 3 no-refresh` from the X440-G2 on
ExtremeXOS 33.7.1.6-patch1-11, captured on 2026-11-27. The
`x440__33-7-p-summary-no-display.out` fixture uses the measured blank Display and Ready row layout from
`../exos_switch_vlan_admin/x440/ports.txt` with a single row for port 3.

`x435__lldp-hp-bridge.out` and `x435__port3-link.out` replay the port 3 reads
listed in the 2026-11-28 X435 PoE precheck capture. The replies are from the
accompanying `x435-step2-pd.log` (08:58:22–23 UTC). Chassis/port MACs, the
management IP, system name and interface description were replaced with lab
values. The LLDP-enabled capability `Bridge`, port number and link state are
from the capture.

The four X435 management-path answers (`x435__sessions.out`, `x435__virtual-routers.out`,
`x435__route-VR-Default.out` and `x435__route-VR-Mgmt.out`) come from the
2026-11-28 X435-8P-4S capture on ExtremeXOS 33.7.1.6-patch1-11.
The session login and IP addresses were replaced with sample values, with spacing
adjusted to retain column positions. The command statuses were 0, 250, 0 and 254,
respectively. The fake transport derives the X435 client ARP row from the X440
ARP fixture because the X435 management-path capture has no ARP output.

The `x440__virtual-routers.out` and `vm__virtual-routers.out` answers come from
the 2026-11-17 Helper switch-routing captures for X440-G2 33.7.1.6 and EXOS-VM
33.6.1.14, respectively.
