# Switch Engine outputs for Admin

| File | Command | Source |
|---|---|---|
| `5320__virtual-router.out` | `show virtual-router` | 5320-48T-8XE, Switch Engine 33.7.1.6-patch1-32, read-only interactive session of 2026-12-05 (21:34 UTC) |

The interactive session paged the answer once; the pager line (`Press <SPACE> to continue or <Q> to quit:`) and the
terminal erase sequence that followed it were removed, so the file is the answer as the exec channel prints it.
Everything else is byte for byte, including the trailing blanks of the header and of the rows. The table holds no
address, MAC address, host name or account; the sysName of the prompt is not part of the file.

The column `Flags` is 11 characters wide on this build (`--------S46`, `bopri-ORS46`); the ExtremeXOS fixtures of
`exos_port_poe` (X435, X440, EXOS-VM, 33.6-33.7.1.6-patch1-11) print 12 (`--------S-46`).
