# Provenance: cisco_xe_login.txt

- Device: Cisco IOS XE (IOL, release 17.18.2), virtual lab node (GNS3).
- Captured: 2026-12-08/09 (device time ~23:48–23:49 UTC, 00:48 CET).
- Commands: `login on-failure log` (added to the lab device for this capture; `login on-success log` was already present), then
  - (a) one SSH attempt as non-existent account `netops-nouser-1019`, password `wrong-1019` (invented);
  - (b) one SSH attempt as existing account `netops-check`, wrong password `wrong-1019`;
  - (c) normal SSH login as `netops-ro`, then `show logging` (as an admin session) for the excerpt.
- Excerpt: 14 lines from `show logging` (the login lines plus surrounding SSH/logout lines).
- Anonymised with `components/netops-helper/tests/support/anonymize_fixture.py` (IPs to RFC 5737, host names removed). The user names above are test accounts and were kept.
- One SSH client attempt produces two `LOGIN_FAILED` lines (two auth methods: keyboard-interactive and password).
