# Arista EOS – failed and successful SSH login (sshd/PAM)

`var-log-secure.txt` is an excerpt of `/var/log/secure` from Arista cEOSLab
(EOS 4.36.1F engineering build, containerised lab device), recorded 2026-12-08.

Three SSH logins (one attempt each, password `wrong-1019` for the failures):

1. non-existent account `netops-nouser-1019` – wrong password;
2. existing account `netops-check` – wrong password;
3. successful login of `netops-ro`, followed by a second successful login.

Read with an administrator session: `bash sudo awk '/<time window>/' /var/log/secure`.
`show logging` (the EOS syslog buffer) holds none of these lines with the default
configuration (`logging buffered 32 debugging`, `logging level default debugging`);
the device configuration was not changed.

Anonymised with `tests/support/anonymize_fixture.py` (`--name <device> --keep` for the three test
accounts, `--check`). The host name became `host01`, the client address a documentation address
(the tool widens the spaces after it). Process ids, ports and times are as recorded. The account
names are test accounts, not real people.
