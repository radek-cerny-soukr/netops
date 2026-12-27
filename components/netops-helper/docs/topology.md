# Link topology

`topology` builds a graph for up to 64 enrolled targets, with the same `targets`, `groups`, and `inventory_groups`
selection used by `network_overview`. It defaults to `source: snapshot` and `max_age_seconds: 3600`. A graph
covers the selected set in one response. If the target limit omits any matches, the response is partial
with `selection_limit`.

```json
{"targets": ["switch-a", "switch-b"], "source": "live", "timeout_seconds": 45}
```

Live mode reserves up to ten catalogue commands per target, including identity and scope checks.
Extreme Switch Engine (EXOS) reserves up to 27 to cover LLDP, interfaces, EDP, VLANs, LAG and redundancy with their identity
checks. Junos ELS reserves up to 15 and other Junos systems up to 11, which cover their full plans including redundancy.
Set the target's `rate_limit.requests` to at least the number of its platform for the full plan when the rate window is unused.
Where the full plan is longer than ten commands (IOS, IOS XE, NX-OS, EOS, Fabric Engine and FortiOS), the omitted reads
have the reason `read_limit` under `missing`.
Each read has a ten-second budget, each target has up to thirty seconds, and up to four targets run concurrently.
Fortinet reads for one target share a pinned SSH session. Each Switch Engine step checks identity and
reads its sources over one pinned connection. The `commands_reserved`, `sessions` and
`duration_ms` counters describe different aspects of each attempted read. A denied or omitted step appears
under the node's `missing` field with its reason.
A redundancy read that the device answers by stating that it has no such capability has the status `empty` and the
reason `not_applicable` under `reads`, as recognized by `network_overview`, and leaves the result complete.
Live topology also checks the reply to each Virtual Chassis port or vPC keepalive command it sends.
If the device confirms that the feature is absent but returns an unrecognized error for the detail command,
the feature remains `not_applicable` and the graph is `partial`. The detail read is `incomplete` with
reason `unparsed` under `missing`.
A Junos LAG read answered only by `warning: lacp subsystem not running - not needed by configuration.` is reported
the same way: the configuration needs no LACP. Junos lists only LACP aggregates in this read, so neither that answer nor
a missing row rules out a static aggregate.
A Linux host has no redundancy to read, so none is reported as missing. Where `network_overview` reports redundancy as
`source_limit`, for example on Fabric Engine, it stays under `missing`.
A virtual Switch Engine (EXOS-VM) is reported as incomplete: topology does not read the hardware model, so it cannot
tell that stacking does not apply to it.

Snapshot mode reads the newest stored attempt of each applicable source. It uses zero device connections and
rate-limit slots. Every source must still fall within the currently enrolled policy, including its concrete
query parameters, joins, and FortiOS output scope. A missing, stale, failed, truncated, or withheld attempt
appears under `missing`. The reason `attempt_unrecorded` means a newer capture attempt left no snapshot,
or the snapshot predates the cutoff for discarded attempt markers. Topology withholds the older evidence
until a complete capture covers that gap for the same source and managed switch.
A restricted FortiOS snapshot needs a single enrolled VDOM and a matching proof of
the output scope. For periodic capture, use the supported `history_capture` kinds `lldp`, `interface`,
`lag`, and `port_vlan` where available. The same capture step IDs apply to enrolled FortiLink switches
(for example, `lldp@<serial>`). CDP, EDP, VLAN and redundancy evidence are currently collected in live
mode. Snapshot mode reports `unmeasured` for sources with no capture unit, including `red_<read_id>` redundancy inputs.

A node represents a target alias or a FortiLink switch (`alias/serial`). Each endpoint identifies a port
of that specific node. The graph matches a neighbor’s advertised management IP to an enrolled SSH host address,
or its advertised name to an exact alias, enrolled SSH host name, or managed-switch serial. It requires an independent interface record for a canonical port, and confirms a link only when both
adjacent ends report the same port pair within fifteen minutes. Each edge lists its source protocols and
observations. Multiple protocols on the same ports are grouped. The graph reports contradictory evidence
as `conflict`. An unresolved, ambiguous, or unreciprocated advertisement remains `one_sided` with its reason.
On Switch Engine, the normalized LLDP row includes `neighbor_port_subtype: "ifName"` when the
device explicitly reports it. A numeric LLDP port ID requires that subtype. An EDP ID with slot 1
can match an unqualified port on a peer whose interface table uses standalone numbering.
MAC and ARP tables provide endpoint information and do not establish physical links.

Confirmed links can compare native and allowed VLANs, speed, MTU, LACP mode, and duplex when those values are
available from complete, time-aligned sources on both ends. A comparison names the sources, or reports
`not_compared` with `source_limit`. On Junos the LACP mode is compared only for a port of an LACP aggregate, because a port
without a row can still belong to a static one. Enroll `edp_ports` for the `show edp ports all` catalogue read. Populated EDP tables from EXOS-VM and X440G2 have replay coverage. An EDP response containing only protocol settings reports `source_limit`. Values and edge evidence derived from devices carry `device_output_trust: untrusted`.
