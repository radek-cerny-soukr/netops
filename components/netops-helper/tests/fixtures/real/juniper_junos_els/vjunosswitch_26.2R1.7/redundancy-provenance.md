# vJunos-switch 26.2R1.7 redundancy responses

Captured through the Helper with the Junos built-in read-only class on
2026-12-01. The image reported model EX9214 and the Junos Simulation Package.

| Fixture | Command | SSH exit status |
| --- | --- | --- |
| `virtual_chassis.txt` | `show virtual-chassis status \| no-more` | 0 |
| `virtual_chassis_ports.txt` | `show virtual-chassis vc-port \| no-more` | 0 |
| `routing_engine_switchover.txt` | `show system switchover \| no-more` | 0 |
| `mclag_iccp.txt` | `show iccp \| no-more` | 0 |
| `mclag_interfaces.txt` | `show interfaces mc-ae \| no-more` | 0 |

The Virtual Chassis responses match the existing 2026-11-09 captures.
Trailing spaces were removed from the new captures. The protocol outputs
contain no hostnames, addresses, or credentials.
