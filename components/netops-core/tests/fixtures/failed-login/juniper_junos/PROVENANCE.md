# Provenance – failed-login / juniper_junos

- Device type: Juniper vJunos-switch (virtual EX-style switch), Junos 26.2R1.7.
- Captured: 2026-12-09 (log timestamps `Dec  8 23:57` – `Dec  9 00:00` UTC, device clock).
- Scenarios (SSH, keyboard-interactive/password, one attempt each):
  - (a) non-existent account `netops-nouser-1019`, wrong password -> `SSHD_LOGIN_FAILED` + `Failed password`
  - (b) existing account `netops-ro`, wrong password -> same lines with `netops-ro`
  - (c) successful login of `netops-ro` -> `Accepted keyboard-interactive/pam`
- Log read with an administrative account (the read-only account is denied `show log`):
  `show log messages | match "sshd|SSHD_LOGIN|UI_LOGIN|Invalid user|Accepted|Failed" | no-more`
  (syntax per Juniper CLI reference, `show log` + pipe `match`/`no-more`).
- File `messages.log`: login lines plus surrounding lines of the filtered output, passed through
  `components/netops-helper/tests/support/anonymize_fixture.py` (`--name <hostname> --keep` test
  accounts, `--check`). Host name -> `host01`, client address -> documentation range 192.0.2.0/24.
  The tool widens spaces after replaced tokens (e.g. `192.0.2.1     port`); kept as produced.
- Note: Junos logs the same `Failed password` / `SSHD_LOGIN_FAILED` text for a non-existent and for
  an existing account; the line itself does not reveal whether the account exists.
