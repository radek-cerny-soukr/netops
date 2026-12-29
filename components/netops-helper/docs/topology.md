# Link topology

`topology` builds a graph for up to 64 enrolled targets, with the same `targets`, `groups`, and `inventory_groups`
selection used by `network_overview`. It defaults to `source: snapshot` and `max_age_seconds: 3600`. A graph
covers the selected set in one response. If the target limit omits any matches, the response is partial
with `selection_limit`. A `complete` graph covers the requested evidence for the selected targets.
It cannot establish that every physical link has been discovered. An empty neighbor table alone
does not establish whether LLDP is disabled. Check the device settings and the peer before
concluding that a link is absent.

```json
{"targets": ["switch-a", "switch-b"], "source": "live", "timeout_seconds": 45}
```

Live mode reserves commands separately for each target. The proxy prices each authorized step, including
identity checks, scope checks and companion reads. It reserves whole steps in plan order, starting with
neighbor and port evidence. The following limits apply to one live call.

| Platform | Maximum commands per target |
| --- | ---: |
| Cisco IOS | 21 |
| Cisco IOS XE | 25 |
| Cisco NX-OS | 21 |
| Arista EOS | 17 |
| Extreme Switch Engine (EXOS) | 27 |
| Extreme Fabric Engine | 28 |
| FortiOS | 17 |
| Junos ELS | 15 |
| Other Junos | 11 |
| Other platforms | 10 |

The target's `rate_limit.requests` sets a separate quota shared with other calls in the rate window.
A full plan needs enough unused quota for all its steps. A restricted inventory can yield a smaller plan.
The FortiOS limit covers the base FortiGate plan. FortiLink switches share that limit with the controller,
and VDOM scope checks can also push the plan over it.

For each attempted read, `commands_reserved` is the allowance charged to the quota before execution.
The device may receive fewer commands, for example when a scope check makes an optional lookup unnecessary.
`sessions` counts connections and `duration_ms` measures elapsed time. FortiOS reads on one target share
a pinned SSH session. Each EXOS step uses one pinned connection. Fabric Engine reserves up to seven commands
per table, including identity and software checks, `enable`, account and boot checks, and `logout`.

Up to four targets run concurrently. Each read has up to 10 seconds and each target has up to 30 seconds,
even when `timeout_seconds` allows more time for the whole call. A shorter call deadline still applies.
If coverage is incomplete, the graph keeps the evidence already collected and reports `partial`.
The node's `missing` entries explain the gaps.

- `read_limit` means the next whole step would exceed the per-call limit or the configured quota even
  with an unused window. Later steps in the authorized sequence are omitted too.
- `rate_limited` means earlier calls used quota needed for the next step. See `retry_after_seconds`.
- `source_limit` can mean that no suitable source exists, a single step cannot fit the limit, or the
  reader exhausted its reservation.
- `policy_scope` marks a read outside the enrolled policy. `timeout` marks a deadline reached during collection.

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
