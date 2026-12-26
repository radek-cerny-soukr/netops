# Fabric Engine Auditor fixtures

`running-defaults.conf` and `running-verbose.conf` are derived reduced captures of
`show running-config | no-more` and `show running-config verbose | no-more` from
the virtual 5520-24T, FEGNS3 release 9 · 3 · 1 · 0 GA, on 2026-12-02 UTC. They preserve
the asterisk preamble, configuration delimiters and the relevant difference
between normal and verbose output. Unrelated sections and device identifiers
were removed. The management address and VLAN are documentation examples.
The port's explicit `auto-sense enable` and `no shutdown` appear in the normal
capture and are not assumed as implicit port defaults.

`ntp-down.txt` and `vist-empty.txt` preserve the relevant header and row shapes
of the same virtual switch. Positive NTP rows are derived examples.
The synchronized NTP format is described in the vendor guide. See the [NTP reference](../../../docs/fabric-engine.md#references).

The per-rule fixtures under `../rules/fabric-engine.*` are derived ACLI inputs.
They use documentation addresses and synthetic identities. The positive and
negative state for operational checks comes from the associated operational
reply or role evidence. The captures cover the virtual switch.
See the vendor references in the rule catalog for the corresponding syntax.

The access-policy replies are derived from manufacturer examples of the
disabled policy and of an explicit IPv4 SSH allowlist followed by a deny.
Domain and address values are documentation examples. The vendor links are
recorded in the Fabric Engine catalog.

`mlt-empty.txt` preserves the section headers and delimiters from
`show running-config module mlt | no-more` on two virtual 5520-24T switches
(FEGNS3 release 9 · 3 · 1 · 0 GA, 2026-12-02 UTC). Both module reads were
empty. The SMLT regression adds a stanza to this capture using the vendor's
ACLI SMLT procedure. The SNMP and NTP regression commands are derived from
vendor examples and command forms. See [the vendor references](../../../docs/fabric-engine.md#references).

`running-fabric-auto-sense.conf` and `vist-fabric-auto-sense.txt` come from
a live three-member Fabric Engine virtual fabric (FEGNS3 release 9 · 3 · 1 · 0 GA) on 2026-12-02 UTC.
The configuration fixture preserves only the sections used by the fabric
rules. The three members had the same fabric configuration excerpt, with
Auto-sense providing the operational B-VLANs and IS-IS links. The onboarding
VLAN had a static I-SID binding and no explicit VLAN creation command.
The operational vIST table was empty on all three members.

`fabric3-vist-9.3.1.json` contains live ACLI captures from a three-member virtual Fabric Engine (FEGNS3 release 9 · 3 · 1 · 0 GA) on 2026-12-02 UTC. Includes the running configuration excerpt and operational vIST table on both peers. vIST is up with both direct links down and the remaining path through node-3. A temporary incorrect peer IP on node-2 causes vIST to go down. Restoring the peer IP brings both sessions back up. The excerpts preserve the selected configuration heading order and vIST command spacing. Device identifiers, MAC addresses and execution timestamps are anonymized.

`running-verbose-5320-fe9330.conf` is the reduced verbose capture above with
the two boot flag lines read from a physical 5320-48T-8XE on Fabric Engine
9 · 3 · 3 · 0 (release 9 · 3 · 3 · 0 GA) on 2026-12-07 UTC under a ro account in
Privileged EXEC. On that switch `show boot config flags` answered `% Invalid
input` for ro, while `show running-config verbose` printed
`no boot config flags enhancedsecure-mode`. Its verbose read also printed the
same six values as `VM_DEFAULTS`: `no boot config flags telnetd`,
`cli timeout 900`, `syslog enable`, `no web-server enable`,
`web-server secure-only` and `ip routing`.

`running-verbose-4220-fe9330.conf` is a reduced verbose capture from a
physical 4220-12P-4X on Fabric Engine 9 · 3 · 3 · 0 (release 9 · 3 · 3 · 0 GA) on
2026-12-07 UTC under a ro account in Privileged EXEC. It keeps that switch's
preamble order, heading delimiters (including `# IP CONFIGURATION -  GlobalRouter `)
and the lines it printed for the boot flags and the six values of `VM_DEFAULTS`:
`no boot config flags telnetd`, `cli timeout 900`, `syslog enable`,
`no web-server enable`, `web-server secure-only` and `ip routing`. Other lines
and sections were removed. On that switch `show boot config flags` printed
`flags enhancedsecure-mode false` for rwa.

`running-verbose-layout.conf` is `running-verbose.conf` with three excerpts of a complete
`show running-config verbose | no-more` from a virtual 5520-24T on Fabric Engine 9 · 3 · 1 · 0
(FEGNS3 release 9 · 3 · 1 · 0 GA), read on 2026-12-25 UTC under a read-only account. The excerpts
show the layout that the normal output does not have: a second `interface vlan 1` inside
`interface Vlan 1`; `exit`, `energy-saver deactivate` and `configure terminal` in the ES section;
and ports that follow each other with one `exit` after the last. They keep the printed lines, with
trailing spaces. Lines between the excerpts and the ports 1/4 to 1/25 were left out, and the
`exit` after the VLAN excerpt was added in place of the rest of that section.
