# Extreme Switch Engine fixtures (5320-48T-8XE, 4220-12P-4X)

Captured 2026-12-05 in interactive read-only sessions through pinned OpenSSH with an existing key account. No
session or switch configuration was changed. Both switches run 33.7.1.6-patch1-32 (booted secondary image) and print
`Image : Extreme Networks Switch Engine version 33.7.1.6 33.7.1.6-patch1-32 by release-manager`, where older
ExtremeXOS switches print `ExtremeXOS version`.

- `5320-version.out`, `5320-switch.out`: `show version` and `show switch` of a 5320-48T-8XE (no PoE).
- `4220-version.out`, `4220-switch.out`: the same commands on a 4220-12P-4X.
- `4220-log-nvram-warning.out`: `show log messages nvram severity warning starting date 12/05/2026 time 00:00:00
  ending date 12/05/2026 time 23:59:59` on the 4220, the complete reply with its footer (40 messages).
- `log-iso-date-refused.out`: the reply of both switches to the same command with `starting date 2026-12-05`.

The session pager prompt and the command echo were removed and whitespace at the end of lines was trimmed. All files
passed through `tests/support/anonymize_fixture.py --check` without saving a mapping; the serial numbers, MAC
addresses, IP addresses, host names and account names were replaced. The public SNTP server name was replaced with the reserved name `ntp-a.example`. The diagnostics versions were kept explicitly
(`--keep`) because the anonymizer would otherwise read them as IPv4 addresses.
