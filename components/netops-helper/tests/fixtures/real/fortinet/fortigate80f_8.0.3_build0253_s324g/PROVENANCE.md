# FortiSwitch 324G reads through a FortiGate 80F HA pair

Live read-only capture on 2026-12-24 with the Helper of NetOps 1.0.27 (one SSH session per diagnostic, no configuration
change). `index.json` names for every file the command, the exit status, the line count and the account profile. Each
`<name>.txt` is the device answer with LF line ends, without the echoed command and the prompt; an empty file is an empty
answer. A held interactive session has no exit status: `rc` is 1 when the answer is a CLI refusal, otherwise 0. The part of the
file name before `__` is the diagnostic that sent the command.

Redaction: `components/netops-helper/tests/support/anonymize_fixture.py` (one mapping per directory, not kept) after a
pre-pass that replaces serial numbers, host names, interface, tunnel, SSID and group names by pseudonyms of the same length.
MAC addresses become `00:00:5e:00:53:NN`, IPv4 addresses RFC 5737 addresses (a prefix length is kept, so a pseudonymised
prefix can have host bits), IPv6 addresses `2001:db8::/32`. IKE and ESP keys were masked before the capture was written.
The `Hostname` field, which held the serial number, is `hostNN` (`host01` controller, `host05` and `host06`
switches).

Controller: FortiOS 8.0.3 build0253. Switches: two FortiSwitch-324G (no PoE hardware), FortiSwitchOS 8.0.2 build0107, joined
as an MCLAG pair; `serial5` is `S000SSSS00000005`, `serial6` is `S000SSSS00000006`.

- `port_stats`: every port prints `n/a collisions` and one more line, `(collisions are not counted by this switch ASIC)`.
- `poe_summary` and `stacking_status` are refused with `Return code -7622` after a line that names the reason.
- `ip_source_guard_violations` is refused with `Return code -61`.
- `rest_*.txt`: the JSON documents that `fortiswitch_overview` read from the REST monitor.
