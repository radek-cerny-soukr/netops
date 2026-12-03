# FortiOS NTP read-only observations, 2026-11-25

FortiGate-60F 7.6.8 build3744 and lab FortiGate-80F 8.0.2 build0251,
account `fixture-reader`, with one held and host-key-verified SSH session per
device in sequence. No console or log filter settings were changed.

| File | Source |
|---|---|
| `system-ntp.txt` | FG-60F `show system ntp`, prompts removed and interface name replaced. The FortiGate-80F produced the same anonymized output. |
| `system-ntp-full.txt` | FG-60F `show full-configuration system ntp`, with the same removal and substitution. The FortiGate-80F produced the same anonymized output. |
| `system-status.txt`, `fg80f-system-status.txt` | `get system status`. Only the firmware token and time line retained. |
| `system-global.txt` | `show system global`. Only the section delimiters and time zone retained. Both devices returned the same time zone. |
| `log-display.txt` | FG-60F `execute log display`. Only pagination counts retained. The returned rows contained no named Admin safeguard event. |

Both devices used FortiGuard NTP with no visible custom entries. Custom entries,
a firing event, and a CLI script completion from this build were unavailable
in this read-only capture. Tests label simulated transitions, clock jumps and
events as such. The documented start event schema is from Fortinet's
[46600 event reference](https://docs.fortinet.com/document/fortigate/7.6.6/fortios-log-message-reference/46600/46600-log-id-event-automation-triggered).

## Output of the time zone command

The product reads the time zone with `show full-configuration system global | grep timezone` (it also lists a default
zone). No captured output of that command exists in the repository: the captures here are `show system global` only,
and the other FortiOS fixtures of the repository are anonymized or hold no time zone. The tests answer the new command
with `system-global.txt` as a simulation, so the exact shape of the `set timezone "..."` line (and of the filtered
output) is for the live acceptance (R10) to confirm.

The Auditor's `fortigate-60f-collection.json` records timings and byte counts for the unfiltered command.
Its companion real-section fixtures contain section names. Neither supplies the filtered response.

## Time zone answers of the product read (FG-38, 2026-12-02)

`system-global-full-live.txt` and `system-global-grep-timezone-live.txt` are the answers of
`show full-configuration system global` and `show full-configuration system global | grep timezone` on the lab
FortiGate-60F 7.6.8 build3744 on 2026-12-02 (UTC), read in one held session of the key-login lab account (the driver
drops empty lines), anonymized with `anonymize_fixture.py` (the two reserved networks of the switch and extender
controllers moved to documentation space; `--check` rc 0). The grep answer is the bare `set timezone` line without its
`config system global` block, which the redaction of a write-account read refuses; the product therefore reads the
whole block (a product preview of an NTP change ended `fortios_ntp_clock_unreadable` with the grep command).
