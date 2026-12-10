# Provenance – cisco_nxos

- Device: Cisco Nexus 9000v (virtual), NX-OS 9.3(12), lab node.
- Captured: 2026-12-08 (device clock UTC).
- Commands: `ssh -o PubkeyAuthentication=no -o PreferredAuthentications=keyboard-interactive,password -o NumberOfPasswordPrompts=1 -l <user> <host>` with a made-up wrong password, once for the non-existent account `netops-nouser-1019`, once for the existing account `netops-check`; then `show logging logfile` over a normal login of `netops-ro`.
- Anonymised with `tests/support/anonymize_fixture.py` (host name, IP). Test accounts kept.
- Cases: (a) non-existent account, (b) existing account with wrong password – both present. (c) successful SSH login is NOT written to the logfile at all (see RESULT of the task); no sample.
- Unrelated kernel lines are kept as surrounding context.
