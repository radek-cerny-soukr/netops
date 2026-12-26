# Answers of one interactive session and of exec channels

Recorded 2026-12-26 on IOL XE 17.18.2 (`iosxe.json`), NX-OS 9.3(12) on Nexus 9000v (`nxos.json`) and cEOS 4.36.1F
(`eos.json`): the same read-only command first in an interactive session after `terminal length 0` and
`terminal width 0`, `511` or `32767`, then as an SSH exec command. `session` holds the bytes from the echo to the next
prompt, `stdout` and `status` the exec answer. Host names, descriptions, addresses, the image path and the account name
are replaced; replacements are the same on both sides. Nothing else is changed.
