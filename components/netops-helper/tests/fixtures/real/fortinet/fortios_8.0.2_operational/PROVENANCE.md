# FortiOS 8.0.2 operational reads (FortiGate 80F HA, 2026-12-01)

FortiGate 80F HA primary, FortiOS 8.0.2 build 0251, two FortiLink-managed FortiSwitch 224E-POE 8.0.1 build 069 and
three enrolled FortiAP units. Captured in one held SSH session with a super_admin lab account on 2026-12-01
22:45–23:10 UTC. Nothing on the device was changed.

`captures.json` maps a capture name to the exact command and its output. The SSH framing was removed the way
`netops_core.prompt.cleaned` removes it: the prompt prefix of the first line and the trailing prompt.

| Capture | What it shows |
| --- | --- |
| `switch_module_empty` | `modules status` for an SFP slot without a module: the port line is followed only by `Empty`. All four SFP slots of both switches were empty. |
| `switch_poe_summary_224e` | `poe summary` of a 224E-POE: budget, guard band, consumption and power mode, but no `Unit Temperature` line. |
| `lldp_details` | 8.0.2 prints the local port as `config.port.index` / `config.port.txt` and the last update as `updated.ticks` (7.6.8: `port.index`, `port.txt`, `updated.last.ticks`). |
| `dns_proxy` | 8.0.2 layout with a `VDOMS:` list. Upstream servers follow their VDOM line and are printed without group or encryption (`rtng=`, `rdy=`, `fail=` instead of `encrypt=`, `ready=`, `failure=`). |
| `wtp_list` | Three WTP records with padded numbers (`WTP    1`, `Total    3 WTPs`): two Connected and one Disconnected. |
| `revision_list_config_super_admin` | super_admin receives `command parse error before 'config'` (-61). `execute revision list ?` offers only `image` on 8.0.2. |
| `transceivers_absent` | Both SFP-capable WAN ports without a transceiver. |
| `station_absent` | `wlac -d sta` for the documentation MAC prints nothing when no such station is associated. |

The CLI text is stored in JSON, not as `.txt` files, so the historical classifier baseline is not extended (same rule
as `fortigate80f_8.0.2_build0251/firewall_inventory_20261117`).

## Anonymization

`tests/support/anonymize_fixture.py --check` with the serial numbers of the FortiGate, both switches and the three
FortiAP units and the three SSIDs given explicitly. MAC and IPv4/IPv6 addresses were replaced by the tool. The mapping
file stayed on the lab test host and is not in the repository. Before anonymization the three WTP UUIDs were replaced
with `00000000-0000-5000-8000-00000000000N`. The tool version used then did not recognize a serial number after the `0-` WTP prefix in
the `WTP vd` line (fixed in the same change), so those three FortiAP serials were replaced by hand with `FP231K0000000001`,
`FP23JK0000000002` and `FP244K0000000003` (model prefix kept). No other byte was changed.

The board temperature sensors of the same switches are in the REST capture
`../fortigate80f_8.0.2_build0251/firewall_inventory_20261117/managed_switch_health.json` and were confirmed live on
2026-12-01 through `fortiswitch_overview`.
