# ExtremeXOS maintenance fixtures

Measured on X440-G2-12p-10G4 with ExtremeXOS 33.7.1.6-patch1-11 over SSH exec on 2026-12-02 (read-only commands
`show switch`, `show version`, `show version images`, `ls`, `show session`, `show configuration difference NAME`).

Anonymised: system name, location, MAC address (documentation prefix 00:00:5E:00:53), serial number, client address
(192.0.2.0/24), login name and the names of saved files. Spacing and line structure are unchanged.
Files with a `derived__` prefix are derived from these by the tests and say so in their test.

`x440__reboot-dialogue.out` (bytes, read with `read_bytes`): the interactive SSH session of `reboot` answered `y`
on the same switch, 2026-12-02 (lab restart).  The switch echoes the answer as `Yes`, prints nothing else and keeps
the session open until it goes down; the client saw the end of the session only 136 s later.  The same restart sent
by a client that closed the session 0.6 s after the login (right after writing `y`) left the switch running.
