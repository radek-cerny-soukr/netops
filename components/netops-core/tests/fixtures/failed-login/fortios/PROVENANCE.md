# FortiOS failed-login log fixture

`fortios-failed-login.log` is real output of `execute log display` from a
FortiGate FG-60F running FortiOS 7.6.9, captured 2026-12-09 (device local time
+0100). Memory logging had to be enabled first (`config log memory setting` /
`set status enable`), because the device had no other local log.

Cases (one attempt each, SSH, password authentication):

- (a) nonexistent account `netops-nouser-1019` -> `reason="name_invalid"`,
  message "... because of invalid user name".
- (b) existing account `netops-test-ro`, wrong password -> `reason="passwd_invalid"`,
  message "... because of invalid password".
- (c) successful login of `netops-test-ro` (line 2) and its logout (line 1).

Lines 5-6 are neighbouring events of an administrative session (user replaced
by `user01`). Commands used to read: `execute log filter device memory`,
`execute log filter category event`, `execute log filter field subtype system`,
`execute log filter view-lines 50`, `execute log display`. Only the log lines
were kept (the `N:` prefix is the CLI numbering).

Anonymised with `netops-helper/tests/support/anonymize_fixture.py`
(`--user ai-login --keep` for the three test accounts): addresses are mapped to
RFC 5737 space and the tool re-aligns columns, so spacing after `srcip=` differs
from the device. The test account names are kept.
