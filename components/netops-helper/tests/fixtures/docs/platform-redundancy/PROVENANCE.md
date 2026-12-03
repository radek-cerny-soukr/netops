# Platform redundancy output sources

- `exos-stacking-detail.out` and `exos-stack-ports.out` are from the
  [ExtremeXOS 30.4 user guide](https://documentation.extremenetworks.com/exos_30.4/GUID-16D53DC2-46AC-4E61-837D-EB4E2E1F7247.shtml).
  The detail example contains a single selected node. The fixed all-node command repeats the same block.
  MAC addresses were substituted and the command prompts removed.
- `exos-slot-detail.out` is the first block of the all-slot example in the
  [ExtremeXOS 22.5 command reference](https://documentation.extremenetworks.com/exos_commands_22.5/GUID-DFA267A2-C724-4E67-B4B2-78A41D75020E.shtml).
  The serial number and MAC were substituted.
- `eos-supervisor.out` and `eos-replication.out` are from the
  [EOS user manual](https://www.arista.com/assets/data/pdf/user-manual/EOS-User-Manual.pdf#page=155).
  The supervisor example reports RPR. The installed model determines whether SSO can operate.
- `eos-modules.out` is a fixed-width rendering of selected supervisor and fabric rows from the
  [EOS 4.17.2F user manual](https://www.arista.com/assets/data/docs/Manuals/EOS-4.17.2F-Manual.pdf#page=106).
  MAC addresses and serial numbers were substituted.
- `junos-switchover.out` is the backup Routing Engine with switchover status Not Ready from the
  [Junos CLI Explorer](https://www.juniper.net/documentation/us/en/software/junos/cli-reference/topics/ref/command/show-system-switchover.html).
- `junos-mcae.out` is the EX Series consistency-check failure from the
  [Junos CLI Explorer](https://www.juniper.net/documentation/us/en/software/junos/cli-reference/topics/ref/command/show-intefaces-mc-ae-qfx-series.html).
  The peer address was substituted.
- `junos-iccp.out` is the QFX Series example from the
  [Junos ICCP CLI reference](https://www.juniper.net/documentation/us/en/software/junos/cli-reference/topics/ref/command/show-iccp-qfx-series.html).
  The peer address was substituted.

The regression tests derive a paged slot capture by repeating the documented
slot block with distinct slot numbers and a multibyte description. They also
derive a down-link and unassigned-slot stack-port example using the
[stack-ports field definitions](https://documentation.extremenetworks.com/exos_commands_30.2/GUID-FE308677-04E2-46BC-811E-F7FAC87700ED.shtml)
and the [Daisy-Chain topology spelling](https://documentation.extremenetworks.com/exos_32.3/GUID-EE32651C-9333-4E2D-BBDA-1A5D966B6177.shtml).
The ICCP regression adds the backup liveness field shown in the
[Juniper MC-LAG examples](https://www.juniper.net/documentation/us/en/software/junos/mc-lag/topics/topic-map/examples-mc-lag.html)
and a synthetic list of joined group IDs.
