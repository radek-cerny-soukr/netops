# FortiSwitch 324G collected through FortiLink

Live capture on 2026-12-24 by `auditor collect` of NetOps 1.0.27 through the primary of a FortiGate 80F HA pair (FortiOS
8.0.3 build0253). Two FortiSwitch-324G (no PoE hardware), FortiSwitchOS 8.0.2 build0107, joined as an MCLAG pair. Account: the
custom read-only profile of the Helper with CLI diagnose. No configuration was changed.

`good/ro/` holds the terminal stream of each step from the echoed command to the next prompt (CR LF line ends, the
`--More--` text that FortiSwitch relays). Files 001 to 020 are the session of the first switch (`serial5`); 021 to 026 are the
switch-specific steps of a second session, 19 seconds later, of the second switch (`serial6`), whose shared steps are not
stored again. `index.json` names the command, `rc` (0: no refusal; an interactive session has no exit status) and the line count.

Changes to the bytes: the echo-wrap artefact (`" \b"`) is removed from the first line; `015-…system_interface.txt` keeps only
`fortilink` and the interfaces on it; descriptions and aliases are `"desc-redacted"`; `ENC` values are masked. Serial numbers
(also inside the hex dumps of LLDP TLVs, which were rendered again), names, MAC, IPv4 and IPv6 addresses are pseudonyms as in the
PROVENANCE of the parent directory. `SHA256SUMS` lists every captured file.
