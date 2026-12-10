# cisco_ios failed-login fixture

- Device: Cisco IOSv, IOS 15.9(3)M12 (lab virtual router).
- Captured: 2026-12-08, SSH to the management line (port 22).
- Source: excerpt of `show logging` (buffer), 15 lines: the login lines plus surrounding messages.
- Logging enabled beforehand with `login on-failure log` and `login on-success log` (global config; syntax per Cisco IOS Login Enhancements (Login Block), Security Configuration Guide, steps 6 and 7). Without them the device logs no login events.
- Cases (one attempt each, wrong password `wrong-1019`):
  - (a) non-existent account `netops-nouser-1019`: `ssh -o PubkeyAuthentication=no -o PreferredAuthentications=keyboard-interactive,password -o NumberOfPasswordPrompts=1 -l netops-nouser-1019 <device>`
  - (b) existing account `netops-check`, wrong password: same command with `-l netops-check`
  - (c) successful login of `netops-ro`; other success/logout lines are the capture sessions of the admin account.
- Observations: each failed attempt produces TWO `LOGIN_FAILED` lines (password and keyboard-interactive method). The user name in the message is truncated to 15 characters (`netops-nouser-1`). The line says nothing about whether the account exists (same text for (a) and (b)).
- Anonymised with `components/netops-helper/tests/support/anonymize_fixture.py --check` (source address mapped to documentation space); the user names are test accounts and were kept. The mapping stays outside the repository.
