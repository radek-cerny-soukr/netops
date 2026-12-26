# FortiGate 60F, FortiOS 7.6.9 build3752: diagnostics

Live read-only capture on 2026-12-24 with the Helper of NetOps 1.0.27 (one SSH session per diagnostic, no configuration
change). `index.json` names for every file the command, the exit status, the line count and the account profile. Each
`<name>.txt` is the device answer with LF line ends, without the echoed command and the prompt; an empty file is an empty
answer. A held interactive session has no exit status: `rc` is 1 when the answer is a CLI refusal, otherwise 0. The part of the
file name before `__` is the diagnostic that sent the command.

Redaction: `components/netops-helper/tests/support/anonymize_fixture.py` (one mapping per directory, not kept) after a
pre-pass that replaces serial numbers, host names, interface, tunnel, SSID and group names by pseudonyms of the same length.
MAC addresses become `00:00:5e:00:53:NN`, IPv4 addresses RFC 5737 addresses (a prefix length is kept, so a pseudonymised
prefix can have host bits), IPv6 addresses `2001:db8::/32`. IKE and ESP keys were masked before the capture was written.
IKE SPIs are decimal numbers of the same length and the NTP server names are below `example.com`.

| Diagnostic | What the capture shows |
|---|---|
| `triage_health`, `triage_routing` | standalone unit without SD-WAN |
| `triage_flow` | policy lookup without a match (implicit deny); `diagnose ip proute match` refused with `Return code -61` |
| `triage_flow_ro_sa` | the same reads under `super_admin_readonly`: every `diagnose` answers `Unknown action 0` |
| `triage_flow_any_port` | the session list of a flow with an unknown source port |
| `triage_vpn` | tunnel down while IKE negotiates: the gateway record prints `created 1/1` without `established` |
| `wifi_triage` | controller without managed access points; the client MAC asked for is a documentation address |
