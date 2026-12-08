# Fabric Engine 9.3.3.0 hardware fixtures

Live source is a physical 5320-48T-8XE running Fabric Engine **9.3.3.0**
(`show software` prints the release `9.3.3.0.GA` without an image name prefix).
Captured via pinned interactive SSH in Privileged EXEC on 2026-12-07 UTC.

| Fixture | Command | Role | CLI outcome | Form |
|---|---|---|---|---|
| sys-info.txt | `show sys-info \| include SysDescr` | ro | prompt, no pages | SysDescr line |
| software.txt | `show software` | rwa | prompt, no pages | complete reply |
| software-reset.txt | `show software` with a scheduled `reset -in 5` | rwa | prompt, no pages | complete reply |
| arp-final-pager.txt | `show ip arp` | ro | one pager prompt as the last output | complete reply before the pager |

`arp-final-pager.txt` is the exact reply body. On the wire each line ended
with CR LF, the reply ended with `--More-- (q = quit) `, and after the space
the switch sent twenty backspace-space-backspace sequences followed directly
by the prompt on the same line. The replay uses a sanitized prompt hostname.

## 4220-12P-4X

Live source is a physical 4220-12P-4X running Fabric Engine **9.3.3.0**, captured the same way
on 2026-12-07 UTC. The switch keeps the newer release it was converted with as `(Backup Release)`;
the fixtures print that backup release as `9.3.1.0.GA` (the source gate admits only listed
version literals), which keeps it a release of another version than the SysDescr version.

| Fixture | Command | Role | CLI outcome | Form |
|---|---|---|---|---|
| sys-info-4220.txt | `show sys-info \| include SysDescr` | ro | prompt, no pages | SysDescr line |
| software-4220.txt | `show software` | rwa | prompt, no pages | complete reply with a Backup Release line |
| software-reset-4220.txt | `show software` with a scheduled `reset -in 5` | rwa | prompt, no pages | composed, see below |

`software-reset-4220.txt` is `software-4220.txt` with the `Reset in` line that the
same switch printed at 18:22:24 UTC, right after `reset -in 5` and `y`; that read
was filtered to the release, commit and timer lines, so the release lines and
the frame come from the read at 18:25:55 UTC. `reset -cancel` answered
`Scheduled reset successfully canceled!` and the following `show software`
printed no `Reset in` line.
