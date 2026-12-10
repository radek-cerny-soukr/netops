# Switch Engine management path and port facts (admin_gate enforce, NetOps 1.0.19)

Real output of the lab X440-G2-12p-10G4 on Switch Engine 33.7.1.6-patch1-11, read on 2026-12-09 in one interactive
read-only CLI session (no configuration change). The files keep the answer only: the echoed command, the trailing
prompt and the pager control sequences of the interactive session are removed. Anonymised: the private IPv4 addresses
of the lab → `192.0.2.N` (the last octet kept, so the columns shift by three characters as in the other X440 fixtures), every MAC
address, the MAC part of the bridge identifiers and the MSTP region name → `00:00:5e:00:53:40`–`53` with one mapping
across all files, the login name → `user01`, the VLAN name of VLAN 3995 → `poe-test`. The MSTP digest is the default
digest of an empty MST configuration and is kept.

| File | Command | What the tests read |
|---|---|---|
| `x440g2-33.7.1.6__show-stpd.txt` | `show stpd` | the summary row of the CIST `s0`; the switch is the root bridge, `Rt Port` is `-------` |
| `x440g2-33.7.1.6__show-stpd-s0-ports.txt` | `show stpd s0 ports` | the port roles (flag 2) of the same moment; the empty access port 5 and port 11 (VLAN 3995 only) are not members of `s0` |
| `x440g2-33.7.1.6__show-iparp-vr-VR-Default.txt` | `show iparp vr VR-Default` | the `Port` column of all 13 ARP entries |
| `x440g2-33.7.1.6__show-fdb.txt` | `show fdb` | the complete forwarding database of the same moment: every ARP entry above names the port on which the FDB learned its MAC address |
| `x440g2-33.7.1.6__show-iproute-vr-VR-Default.txt` | `show iproute vr VR-Default` | the direct route of the SSH client (origin `d`) and the BOOTP default route |
| `x440g2-33.7.1.6__show-session.txt` | `show session` | the own SSH session (`*`) and its client address |

Command reference: Switch Engine v33.7.1 Command References (9041142-00 Rev AC, September 2026), `show stpd`
pp. 3424–3426 (the `Rt Port` column is the root port of the domain), `show stpd ports` pp. 3428–3431, `show iparp`
p. 2867, `show fdb` p. 2800, `show iproute` p. 2879, `show session` p. 3358.

## Derived scenarios of the port check rule g (1.0.19, `test_exos_port_guard.py`)

| Test | Derivation |
|---|---|
| `test_access_point_on_the_management_path_is_refused` | the simulated X440 of `test_exos_oneshot_endpoints.py` (`Port3Switch`, the access point LLDP detail of `exos_port_poe/x440__lldp-detail-ap.out` on port 3) with the SSH client learned on port 3 (`ssh_client_port = "3"`) and VLAN `DATA` removed; tagged with `TAGGED_VLANS` |
| `test_access_point_with_the_management_path_elsewhere_is_allowed` | the same switch with the SSH client on its default port |
| `test_failed_fdb_reading_is_a_failed_port_fact_in_enforce` | `show fdb` answered with an `AccessError` (exit status 1), or with `x440g2-33.7.1.6__show-fdb.txt` cut before its `Total:` line (a truncated answer) |
