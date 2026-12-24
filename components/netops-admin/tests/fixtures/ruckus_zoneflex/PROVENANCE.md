# Ruckus ZoneFlex standalone Admin fixture

Device: Ruckus ZoneFlex 7055, Solo firmware 104.0.0.0.1347, built-in account `super`.

`captured` and `captured_commands` are copied verbatim from the anonymized Core capture
`components/netops-core/tests/fixtures/ruckus-zoneflex/pty.json` (one SSH PTY session, read commands and logout only;
serial number and device name anonymized by the shared anonymizer there).

`derived_commands` are derived, not captured; no write was sent to an AP for this fixture:

- `get device-name {value}` is the captured `get device-name` frame with the name replaced by `{value}`.
- `set device-name {value}` follows the AP help (`set device-name <info string>`, systemgroup) and the framing of the
  captured commands: echo, `OK`, prompt. The empty answer before `OK` is an assumption that the live measurement of
  the write must confirm.
- `set device-name {value} (refused)` uses the framing of the captured `Command is not recognized` refusal with an
  `Error:` line that the Core refusal pattern recognizes. The real refusal text of a set is unmeasured.

## Family replay

The family replies come from the Ruckus ZoneFlex 7055 Solo CLI on firmware
104.0.0.0.1347. The capture covered preview, a compensated apply and undo for
each profile. It also captured the CLI reply to an invalid WLAN state and two
transient radio replies during channel changes. The shared fixture anonymizer
replaced lab identifiers, and the fixture uses synthetic SSID and SNMP values.
The SNMP frames retain only the contact and location lines between the command
echo and the successful terminator. The intermediate WLAN list after an SSID
change with the WLAN still down derives from the captured list and SSID read.
`write_frames` holds the captured answer (echo, `OK`, prompt) of every replayed `set` command, taken from the
live frames of the same run with the same synthetic value substitutions as the reads; the replay answers each
successful write with its own captured frame. Faults that tests inject on top of these frames (an answer without
`OK`, a refusal on another command) are derived and named as such in the tests.

## NTP, Telnet and HTTP

The answers of `get ntp`, `get telnet`, `get http`, their `set` commands and `management_refused` were measured on the
same model and firmware on 2026-12-22. The NTP server addresses are replaced by documentation addresses and the frames
use the prompt of the other captures. `set ntp server` writes the active and the backup server, and a repeated
`disable` also answers `OK`. The state with Telnet and HTTP enabled is the measured answer after `enable`.
States that the tests derive from these frames (a host name, two different servers, `0.0.0.0`, a missing or repeated
line, a lost answer) are named in the tests.
