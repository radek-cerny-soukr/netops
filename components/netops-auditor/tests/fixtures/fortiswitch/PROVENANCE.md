# FortiSwitch (FortiLink) fixture provenance

Live captures from two lab FortiGate controllers with managed FortiSwitch units, taken on 2026-12-05
over SSH. Each directory below holds one interactive SSH session: every file is the answer to one
command, in session order, from the echoed command line to the next prompt. The bytes are the
terminal stream (CR LF line ends, the echo-wrap artefact `" \b"` inside long echoed commands, the
`--More--` text that FortiSwitch relays inside some `diagnose` answers on FortiOS 8.0.3). Only the
redaction listed below changed them. `00-login.txt` is the first prompt after login.

| Directory | Controller | Managed switches |
|---|---|---|
| `fg60f-7.6.9/` | FortiGate 60F, FortiOS v7.6.9 build3752 (GA.M), standalone, VDOMs disabled | 1 × FortiSwitch 108E, FortiSwitchOS v7.4.9 build0946 (no PoE hardware) |
| `fg80f-ha-8.0.3/` | FortiGate 80F active-passive HA pair, FortiOS v8.0.3 build0253 (GA.F), VDOMs disabled | 2 × FortiSwitch 224E-POE, FortiSwitchOS v8.0.2 build0107, joined by an auto ICL |

## Sessions and accounts

| Sub-directory | Account profile | Notes |
|---|---|---|
| `<state>/ro-sa/` | `super_admin_readonly` (prompt `$`) | intended Auditor account; `diagnose switch-controller …` answers `Unknown action 0`, `execute switch-controller get-conn-status` answers `Command fail. Return code -61` |
| `<state>/sa/` | `super_admin` (prompt `#`) | all steps answered |
| `good/ro/` | custom read-only profile of the Helper (prompt `$`) | `diagnose` answered, `execute … get-conn-status` rejected with `-61` |
| `fg60f-7.6.9/probe/ro-sa/` | `super_admin_readonly` | `?` help listings of the `switch-controller` tables (the line is erased with backspaces afterwards) |
| `fg80f-ha-8.0.3/ha-secondary/{sa,ro-sa}/` | as above, logged in directly to the HA **secondary** | same configuration as the primary; operational answers empty or `Authorized/Down`/`Idle` |

All `show full-configuration …` answers of one state are identical under `ro-sa`, `ro` and `sa`
(apart from the prompt), so the read-only profiles see the `switch-controller` tables completely.

## States

- `good/`: the configuration as found (vendor defaults on unused ports).
- `bad/`: captured right after these changes, made only on unused ports and new test objects and
  removed again afterwards (the full configuration was compared before and after):
  - `switch-controller snmp-community` entry 1 with a test community name, host `0.0.0.0 0.0.0.0`
    (v1/v2c query and trap enabled by default);
  - `switch-controller snmp-user` test user, `queries enable`, `security-level auth-no-priv`
    (FortiOS 7.6.9 prints the key as `ENC …`, FortiOS 8.0.3 prints `set auth-pwd *`);
  - `switch-controller security-policy local-access` test profile with `http` in `mgmt-allowaccess`
    and `internal-allowaccess`, assigned as the switch `access-profile`;
  - `switch-controller custom-command` test command (enters one unused port and leaves it without
    a change) assigned in the switch `config custom-command`;
  - one unused port per switch: `dhcp-snooping trusted` (108E port7, 224E-POE port10),
    `edge-port enable`, `stp-bpdu-guard disabled` and `lldp-profile "default-auto-isl"` (all three
    already the defaults); 108E port6 `status up` (it is `down` in `good/`); 224E-POE port10
    `status up` and `poe-status enable` (defaults) and `poe-pre-standard-detection enable`.

## Redaction

Redacted on the capture host with `components/netops-helper/tests/support/anonymize_fixture.py`
(one mapping per controller, in sorted file order) after a pre-pass; the mapping was not kept.

- Serial numbers (controller, HA peer, switches, and the FortiLink trunk names derived from a
  controller serial): letters become `S`, digits count up, the length is kept
  (`S000SSSS00000002` is the 108E, `S000SSSS00000003`/`…04` are the two 224E-POE units).
  File names use `serial<N>` for the same switch. A host name that equals a serial gets the serial
  pseudonym; the model-default host name `FortiGate-60F` is kept.
- MAC addresses (also the bare-hex bridge IDs and the auto ISL trunk name) → `00:00:5e:00:53:NN`;
  IPv4 → RFC 5737 ranges; IPv6 → `2001:db8::/32`; other host names → `hostNN`.
- `ENC …` values → `ENC <enc-redacted>`; SNMP community names → `"<community-redacted>"`;
  `set description`/`set alias` values → `"desc-redacted"`; the HA group name → `ha-group01`;
  a site prefix of VLAN names → `site-`.
- Derived: `004-show_full_configuration_system_interface_fortilink_only.txt` keeps only the
  `fortilink` interface and the interfaces whose `set interface` is `fortilink`; the other
  interfaces of that answer were removed. All other files are complete answers.

`SHA256SUMS` lists the SHA-256 of every redacted file in this directory tree.

## Corrections after the redaction review

Artefacts of the redaction (not of the devices) corrected on 2026-12-05; no other byte changed:

- `fg60f-7.6.9/*/001-get_system_status.txt` (all six sessions): the controller serial pseudonym
  `SSS00SSS0001SSSS` (the input was partly masked before the pass) is now `SSS00SSS00000001`, the
  same shape as every other serial pseudonym (letters `S`, digits counting up).
- `*/004-show_full_configuration_system_interface_fortilink_only.txt` (60F, five sessions): the
  padding space that the length-keeping replacement inserted in `set ip 192.0.2.1  255.255.255.0`
  is removed; FortiOS separates address and mask by one space. The padded address column of
  `006-execute_switch_controller_get_conn_status.txt` is unchanged: FortiOS prints that column with
  a fixed width of 16 (an empty address on the HA secondary is 16 blanks as well), so its bytes
  already have the device's shape.
- `*/004-…` (both controllers, all ten sessions): the interfaces that the mapping had put into
  one documentation /24 (`quarantine`, `rspan`, `nac_segment` and the site VLANs) now have
  separate /28 subnets of `203.0.113.0/24` (`.1`, `.17`, `.33`, … with `255.255.255.240`), as
  FortiOS requires without `allow-subnet-overlap`. The addresses occur in no other file.
- `fg60f-7.6.9/*/004-…`: the IPv6 prefix list entry `2001:db8:1::0/64` is printed as FortiOS
  prints it, `2001:db8:1::/64`.

## Live LLDP answers (`live-ro/`)

`diagnose switch-controller switch-info lldp neighbors-detail <serial>` became an Auditor step after the
sessions above were captured. `<controller>/live-ro/` holds its answer and the `neighbors-summary` answer
of the same collection, read live on 2026-12-06 by `auditor collect` (one SSH session per switch) with the
read-only account with CLI diagnose: `fg60f-7.6.9/live-ro/` for the 108E (`serial2`) and
`fg80f-ha-8.0.3/live-ro/` for both 224E-POE units (`serial3`, `serial4`) through the HA primary. Each file
is the answer as the collector received it from the session: the echoed command removed, LF line ends,
ending with the closing prompt.

Redaction: the serial numbers got the pseudonyms of the sessions above (switches `S000SSSS0000000N`,
controllers and HA members `SSS00SSS0000000N`); the model-default host names (`FortiGate-60F`,
`FortiAP-<model>`) stay. MAC addresses, IPv4 and IPv6 addresses and the other host names went through
`components/netops-helper/tests/support/anonymize_fixture.py` (one mapping per controller, not kept); the
site prefix of VLAN names became `site-`. The hex dumps of the organizationally specific TLVs carry a
serial number or a MAC address as ASCII: each dump was decoded, the real value replaced by its pseudonym
byte for byte and the dump rendered again in the device layout (the renderer reproduced every original
line first). The FortiGate 60F advertised no management address to the 108E; the FortiAP, the second
224E-POE and a Linux host advertised theirs on the 224E-POE ports.

The replayed sessions answer the `neighbors-detail` step with derived bytes (`session()` in
`test_fortiswitch_contract.py`): under `super_admin_readonly` the session's own `neighbors-summary`
refusal (`Unknown action 0`) under the `neighbors-detail` echo; otherwise the live answer of the same
switch between the `neighbors-detail` echo and the session's closing prompt, with CR LF line ends. The
`bad` sessions take the same live answer: the test objects of that state did not touch LLDP. The HA
secondary sessions leave the step unanswered.

### Two LLDP neighbours on one port (`live-ro/lldp_neighbors_summary_serial3_two_neighbors.txt`)

The `neighbors-summary` answer of the first 224E-POE (`serial3`) read on 2026-12-09 through the HA primary
(FortiOS v8.0.3 build0253, FortiSwitchOS v8.0.2 build0107) by the Helper `ssh_read` query `managed_switch_lldp`:
the device text of that answer, LF line ends, without echo and prompt (the test frames it with the echo and the
closing prompt of the captured session, as for `neighbors-detail` above). `port16` lists two neighbours, a Linux
host with a bridge (`BRWS`) and a virtual machine behind it that advertises no capability. Since the captures above
the second FortiGate of the HA pair moved from `port23` to `port24`.

Redaction: `anonymize_fixture.py` with the switch and controller serials and both host names given explicitly
(mapping not kept); the serial pseudonyms were then set to those of the sessions above (`S000SSSS00000003`,
`S000SSSS00000004`, `SSS00SSS00000001`, `SSS00SSS00000002`). The model-default name `FortiAP-23JK` stays.

## Derived fixtures (`derived/`)

Not device output: each file is made from the named captured file by the stated change only, for
completeness classes that the lab did not produce. Tests that use them say so.

| File | Source | Change | Class |
|---|---|---|---|
| `fg60f-7.6.9/managed_switch_serial2_cut.txt` | `good/ro/047-…` | stream ends before `edit "port6"` (no `end`, no prompt) | truncated |
| `fg60f-7.6.9/custom_command_unframed.txt` | `good/ro/010-…` | the `config … end` frame removed, echo and prompt kept | truncated (no frame) |
| `fg60f-7.6.9/switch_log_return_160.txt` | `good/ro/040-…` echo, `good/ro/008-…` answer | the `-160` answer of a node without a sub-table under an allowlisted step | command-rejected, not permission-denied |
| `fg60f-7.6.9/snmp_community_lf.txt` | `bad/sa/030-…` | CR LF and CR CR LF replaced by LF | same as the source |
| `fg60f-7.6.9/stp_serial2_0_guard_flags.txt` | `good/ro/051-…` | flags `BG`, `LP`, `RG` appended on port6, port7, port8 (not triggered live) | complete |
| `fg60f-7.6.9/managed_switch_serial2_overrides.txt` | `good/ro/047-…` | `override-snmp-community enable`, `switch-log` `local-override enable`; the `override-snmp-user` line and the `storm-control` block removed (enabled branches were not set live) | complete; effective values unresolved |
| `fg80f-ha-8.0.3/managed_switch_serial3_foreign.txt` | echo of `good/ro/047-…`, answer of `good/ro/058-…` | the record of the other switch answered to the step of serial3 | truncated (foreign serial) |
| `fg80f-ha-8.0.3/status_serial3_foreign.txt` | echo of `good/ro/050-…`, answer of `good/ro/061-…` | as above for `diagnose … status` | truncated (foreign serial) |
| `fg80f-ha-8.0.3/status_serial3_cut_at_relay.txt` | `good/ro/050-…` | stream ends right after the relayed `--More-- ` (before the erase) | truncated (the marker alone is undecided, see below); the full source is complete |
| `fg60f-7.6.9/managed_switch_empty_table.txt` | echo of `good/ro/047-…` | the answer is an empty `config switch-controller managed-switch` / `end` frame | complete, switch not managed |
| `fg60f-7.6.9/managed_switch_serial2_no_sn.txt` | `good/ro/047-…` | the `set sn` line of the record removed | complete; `sn` field absent |
| `fg60f-7.6.9/stp_serial2_0_no_legend.txt` | `good/ro/051-…` | the three-line flag legend after the table removed (prompt kept) | unrecognized-output (end of table unproven) |
| `fg60f-7.6.9/port_stats_serial2_cut_block.txt` | `good/ro/052-…` | the last line (`0 fragments, …`) of the last port block removed (prompt kept) | unrecognized-output (block cut) |
| `fg60f-7.6.9/switch_log_disabled_no_severity.txt` | `good/sa/040-…` | `set status disable` and no `set severity` line | complete; severity not needed |
| `fg60f-7.6.9/remote_log_enabled_no_server.txt` | `good/sa/026-…` | `syslogd` `set status enable`, no server or severity printed | complete; server and severity absent |
| `fg80f-ha-8.0.3/lldp_serial3_row_after_blank.txt` | `good/ro/053-…` | a blank line inserted before the `port28` row | unrecognized-output (row after the end of the table) |
| `fg80f-ha-8.0.3/lldp_serial3_unparsed_row.txt` | `good/ro/053-…` | the status of `port17` printed as `Dn` | unrecognized-output (row does not parse) |
| `fg80f-ha-8.0.3/status_mode_secondary_under_primary_prompt.txt` | `good/sa/001-…` | `Current HA mode: a-p, secondary` under the `(Primary)` prompt | complete; HA role signals conflict |

Replays in `test_fortiswitch_collect.py` additionally split captured answers into reads at chosen
byte offsets (the relayed `--More-- ` marker and its erase in separate reads, with a pause longer
than the session's quiet interval) and insert marker secrets into copies of the captured answers at
run time; those copies are not stored. Since the revision of the collection contract a stream that ends at a
`--More--` marker without the prompt is `truncated`: only the collector's idle limit with the marker
still last proves a pager, and the collector never answers the marker.
