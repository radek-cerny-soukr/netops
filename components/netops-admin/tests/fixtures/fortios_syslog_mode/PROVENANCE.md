# FortiOS 7.6.8 syslog port and mode, 2026-12-02 (UTC)

FortiGate-60F 7.6.8 build3744 (lab), one held SSH session per file, super_admin lab account. The syslog setting was
disabled at all defaults before (`show log syslogd setting` printed the empty section, `show full-configuration` only
`status disable` and `vrf-select 0`) and was returned to exactly that state at the end of `mode-port-session.txt`
(unset format, unset server, set status disable). 192.0.2.55 is a documentation address.

| File | Source |
|---|---|
| `port-confirm-session.txt` | port 5514 on mode udp: every `end` asks `Confirm to use port 5514 instead? (y/n)`, answer `n` sets 514; `set port 514` asks nothing; mode `legacy-reliable` with port 514 asks to confirm 514 against the default 601; `set mode legacy-reliable` prints `Format changed to default` |
| `cli-script-nondefault-port.txt` | a one-shot automation stitch (scheduled trigger, cli-script action `set port 5515`) fired: the port was 5515 afterwards, so the cli-script confirms the question itself; the test objects were deleted in the next session (32 stitches before and after) |
| `mode-port-session.txt` | `set mode legacy-reliable` then `set port 601` asks nothing and shows both lines; `set mode udp` alone with port 601 asks to confirm 601; `set mode udp` then `set port 514` asks nothing; `unset port` returns 514; return to the initial state |

Prompts were kept (the hostname is the model name). The files were written by
`components/netops-helper/tests/support/anonymize_fixture.py --check --out` (rc 0); the interactive marker lines of the
measurement driver were removed before.
