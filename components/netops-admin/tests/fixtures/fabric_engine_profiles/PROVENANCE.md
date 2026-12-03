# Fabric Engine Admin test data

The CLI rows in `rows.json` come from scoped observations of Fabric Engine VM
build FEGNS3.9.3.1.0.GA on 2026-12-02. The writer used classic mode and entered
Privileged EXEC before reading `show running-config | no-more`. The chosen
objects were disposable examples. Credentials, device identifiers, surrounding
configuration and the device prompt were omitted.

Tests combine selected rows with synthetic configuration framing. These
projections exercise planning and verification with a known record set. They
are distinct from the full on-device output. The negative management projection
substitutes an unrecognized selector in the observed management VLAN context.

Configuration comparisons in the live test included other running configuration
commands and startup read through the configured boot file. The raw dumps stayed
in process memory.

`port-state-up.txt` is the scoped `show interfaces gigabitethernet state`
response for the isolated spare port, with the time banner and trailing padding
removed. The fixture used for the shutdown readback substitutes the measured
`down down` state. `account-present.txt` projects `show cli username` for the
temporary read-only account, with an example account name.

`system-name.txt` projects `show sys-info | include SysName` after a name
change. For configuration readbacks the tests use the observed `prompt "NAME"`
form for an explicit name and omit it for the observed factory name
`5520-24T-FabricEngine`. Tests for the equivalent `snmp-server name` config
row use a derived projection. `snmp-users.txt` projects `show snmp-server user | no-more`, with
engine IDs and the unrelated identity replaced. `snmp-host.txt` projects
the three target-table sections of `show snmp-server host | no-more`.
The generated target identifier was replaced consistently in every section.
Tests derive the absent state by removing the selected records and adjusting
the reported count where present. The protocol columns and default target
parameters are from the same Fabric Engine VM build.

`spbm-instance.txt` projects the SPBM instance and count from
`show isis spbm | no-more` after enabling the LSDB trap. The nickname is an
example. The disabled fixture is derived by substituting the measured cell.
`isis-adjacencies.txt` is the complete adjacency table from the same
9.3.1.0 virtual lab after removing the time banner and replacing the peer
name and system ID. Empty, missing, and degraded readbacks are derived by
changing the rows and summary in that table.

`bgp-summary.txt` projects the IPv4 neighbor from `show ip bgp summary`
with its complete neighbor count. The absent case removes its single row
and the disabled case substitutes the observed Idle state.

`vist-absent.txt` and `vist-up.txt` are the ACLI `show virtual-ist | no-more`
results before vIST creation and after both manually configured IS-IS peers
converged on Fabric Engine 9.3.1.0 in the virtual lab. `smlt-standalone.txt`
and `smlt-paired.txt` are `show mlt 63 | no-more` for the same existing
empty MLT before conversion and after the peers report `LOC & REM`.
Command timing banners and trailing padding were removed. The configuration
wrapped around these outcomes in the tests is a derived projection of the
observed ACLI lines. The alternate peer IP and populated MLT in the tests
are derived cases.

On 2026-12-03, both virtual peers also reported `ADMIN=norm`, `CURRENT=norm`,
`WHERE=LOC & REM` and `NONE` for the memberless MLT while vIST was configured.
The test reproduces this row by replacing `LOCAL` in `smlt-standalone.txt`.

The pending vIST test combines the captured table with its observed `down`
row and empty negotiated-session table. In the captured `smlt-paired.txt`,
`ADMIN` is `smlt`, `CURRENT` is `norm`, `WHERE` is `LOC & REM` and the
programmed data path is `NONE`. This is the verified pairing for a memberless
MLT when the vIST is up. Pending fixtures replace `WHERE` with `LOCAL`. A separate
operational SMLT test derives `CURRENT=smlt`, the operational value shown in
the vendor's CLI example. [Fabric Engine 9.3 User Guide](https://documentation.extremenetworks.com/Fabric%20Engine%20v9.3%20User%20Guide/fe_9.3_ug_revacdev/content/documents/Switch_Operating_Systems/VOSS_and_Fabric_Engine/fabric_engine_user_guide/vspcommonviewingallportsconfiguredforsmlt.shtml)
