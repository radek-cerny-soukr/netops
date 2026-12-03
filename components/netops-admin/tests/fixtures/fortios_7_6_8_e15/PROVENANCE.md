# FortiOS 7.6.8 E15 (SNMP agent, local user status, URL filter entries), 2026-12-02 (UTC)

FortiGate-60F 7.6.8 build3744 (lab), one held SSH session (the session driver, key login of the super_admin lab
account, one command at a time), 06:00–06:03 UTC. The session created the URL filter table 915 `E15-urls` and the
local user `E15-user1` (password type, a throwaway value that was never shown), changed `system snmp sysinfo` and
returned everything: at the end `show user local` listed only `guest`, `show webfilter urlfilter` and
`show system snmp sysinfo` were empty sections as before.

| File | Source |
|---|---|
| `urlfilter-created.txt` | `show webfilter urlfilter` before (empty section) and `show webfilter urlfilter 915` after three entries were created in the order 1, 2, 3 (show omits `type simple`, `action exempt` and `status enable`) |
| `urlfilter-full.txt` | `show full-configuration webfilter urlfilter 915`: the defaults of an entry (`action exempt` with `exempt av web-content activex-java-cookie dlp fortiguard range-block antiphish all`, `antiphish-action block`, `status enable`) |
| `urlfilter-delete-edit-order.txt` | `delete 2` and `edit 2` with the same attributes in one block put entry 2 at the end; the same for entry 1: the table order follows the creation, not the entry ID |
| `sysinfo-set-unset.txt` | `show system snmp sysinfo` at the defaults (empty section), after `set description`/`contact-info`/`location` (quoted) and after `unset` of the three (empty section again) |
| `user-local-enc-stability.txt` | `show user local E15-user1` twice, after `set status enable` (show omits the default) and after `set status disable`; the `passwd` line is left out and named by its ciphertext: the same ciphertext in all four reads (the ciphertext of a local user password does not change with an unrelated `set` on 7.6.8) |

Written by `components/netops-helper/tests/support/anonymize_fixture.py --check --out` (rc 0); the command lines of the
driver are written as `FortiGate-60F # <command>`, a block of configuration commands as one line with ` / `.

`snmp-community.txt` comes from a second held SSH session on FortiGate-60F 7.6.8 build3744 on the same day. The
command was `show system snmp community 37`. The transient community credential was replaced with `<redacted>`
before the output was recorded. The timed `cli-script` restored `host-type query` after a change to `trap`. The
host address is a documentation address. The temporary community was deleted after the readback.

`accprofile-readonly.txt` is the complete scoped `show system accprofile` reply from the built-in
`super_admin_readonly` account on FortiGate-60F 7.6.8 build3744, captured on 2026-12-02 in one
held SSH session. The reply lists seven custom profiles and omits the built-in profiles. Profile
identifiers were replaced and comments removed in memory before recording the reply.

`vdom-mode-inventory.txt` combines the mode and names measured on FortiGate-60F 7.6.8 build3744
on 2026-12-02 and the enclosure of a full `system vdom-property` table. The two test VDOM names
were replaced. The source capture filtered system status to the mode line and the inventory
to its `edit` lines. The replay pairs those readings with the default-omitting URL filter capture.
