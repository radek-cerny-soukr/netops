# Fabric Engine diagnostic captures from hardware

Live ACLI replies from a physical 5320-48T-8XE and a physical 4220-12P-4X, both on Fabric Engine 9.3.3.0.GA, read on
2026-12-24 UTC under a read-only account through pinned interactive SSH. A space advanced each pager.

| Directory | Content |
|---|---|
| `hw_5320` | device health, routing and port 1/1 (copper uplink); optics queries name the empty port 1/52 |
| `hw_4220` | device health, routing and port 1/11 (powers an access point); optics queries name the empty port 1/13 |
| `refused` | commands the switch refused, each reply in its own text file |

`index.json` maps a capture to its command, exit status, line count, pager pages, CLI mode, source, time and text. ACLI has no
exit status: `rc` is 1 when the reply matches the refusal pattern of the product transport, otherwise 0. The refused replies
carry no `text` in the manifest, so that a replay does not take them for successful reads.

The `khi_*`, `sys_info*`, `software*`, `version`, `temperature` and `clock` entries were read in User EXEC, the others in
Privileged EXEC after `enable` under the same account. `refused/*/user_exec_*` are attempts in User EXEC.

No routing protocol has a neighbor and neither switch has an IPv4 interface in the GlobalRouter, so the routing tables are
empty. No port holds a transceiver. `refused/hw_5320/optics_*_absent_port` names port 1/49, which that switch does not list.
After some pages the switch left an empty line inside a table; the captures keep it.

Anonymized with `tests/support/anonymize_fixture.py` in one run with the X440-G2 captures of the same day, so both sets
share one mapping. The running release was passed as a value to keep. Three further values were replaced: the backup release
of the 4220 reads 9.3.1.0, the U-Boot and PoE firmware versions read 1.0.1.9, and the IS-IS multicast address in the forwarding table is a
documentation multicast address. Counters, readings and times are as printed.
