# Changes since a time: snapshots, `since` and counter trend

Two Helper tools answer “what changed since yesterday”. `history_capture` reads the selected targets and stores
one snapshot per unit in the Helper’s private snapshot store. `history_changes` compares stored snapshots and
reads no device. A host timer runs `netops capture --kind state` periodically, every 15 minutes by default (recipe
in [Timer](#timer)). The Helper has no scheduler of its own.

## Units and kinds

A unit is one target and one kind, and for a FortiLink switch also its serial. Each unit is exactly one planned
read, authorized and reserved like the manual call: a `switch_read` table read for most kinds, an `ssh_read` query
for `user_devices` (FortiGate) and for `wifi_clients` on Ruckus Unleashed, and a `wifi_clients` read on a FortiGate.
A unit is never built from several calls. Only the default VRF/VR is read (on FortiOS, the VDOM of the session). Other VRFs are not covered.

| Kind | Table read | Key | Compared values |
|---|---|---|---|
| `interface` | `interface` | `name` | admin and operational status, speed, duplex where the parser has it, MTU |
| `counters` | `interface_errors`, every port including zeros | `port` | RX/TX errors, CRC, discards; `rx_octets`, `tx_octets` and `link_speed_bps` where the parser has them |
| `mac` | `mac_entry` (FortiGate: enrolled software switches) | `mac`, `vlan_id` | set of ports |
| `arp4`, `nd6` | `neighbor_l3`, IPv6 with `address_family` | scope (VRF or VDOM label, otherwise `default`), `ip` | MAC, interface |
| `route4`, `route6` | `route` without `ip` (whole table), IPv6 with `address_family` | scope, `prefix` | set of paths by next hop and interface, including available route attributes below or metric, linkdown and dead for Linux `route4` |
| `bgp4`, `bgp6`, `ospf4`, `ospf6` | `bgp_peer`, `ospf_neighbor`, IPv6 with `address_family` | scope, neighbor | state |
| `lldp` | `lldp_neighbor` | local port, neighbor | neighbor port, management IP |
| `lag`, `port_vlan` | `lag`, `port_vlan` | LAG name or port | protocol and members, or mode and VLANs |
| `dhcp_binding` | `dhcp_binding` | `mac` | IP, interface, VLAN, lease |
| `dhcp` | `dhcp_binding` (FortiGate and Extreme Switch Engine (EXOS) with enrolled lease interfaces or VLANs) | `mac`, `ip` | interface, VLAN, hostname, expiry, lease |
| `user_devices` | `ssh_read` query `user_devices` (FortiGate) | `mac` | hostname, interface, seconds since last seen |
| `wifi_clients` | `wifi_clients` (FortiGate), `ssh_read` query `clients` (Ruckus Unleashed) | `mac`, `ap` | VLAN, SSID, hostname |

Without `kinds`, the default kinds are captured, which is every kind except `route4`, `route6`, `lag`, `port_vlan`,
`dhcp`, `user_devices`, `wifi_clients`, `poe` and `redundancy`. Name the others explicitly. `default` expands to the default kinds, for example
`--kinds default,lag,port_vlan`. An unknown kind refuses the whole call before any read, also when the inventory is empty or the filters select no target. An empty `--kinds` value or an empty item (`--kinds ""`, `mac,,arp`) is refused before any call; omit `--kinds` for the default kinds. `--kinds` is refused with `--kind config`.

History checks each kind for the target profile. For most table kinds the check uses the same request dispatcher
as `switch_read`. History checks profile support directly for `user_devices` and `wifi_clients`. For `dhcp` it
checks the profile and enrolled lease scope before calling the dispatcher. The unit is reported in `missing` of the
device and is never stored as an empty table in these cases:

- `unsupported_platform`: the profile has no whole-table read. Examples include Switch Engine `route6`, `bgp6` and
  `dhcp_binding`, and the local `mac` table on a FortiGate without an enrolled software switch.
- `source_limit`: the table exists only as a lookup of one port, aggregate or address. Examples: FortiGate-local
  `counters` and `lag`. The overview facts `poe` and `redundancy` are also `source_limit`, because they are
  assembled from several reads and cannot be stored as one unit.
- `policy_scope`: the catalogue query is not enabled, the serial is not enrolled, or `dhcp` has no enrolled lease
  scope (interfaces on FortiGate or VLANs on Switch Engine).

A missing unit has `required: true` when it makes the target incomplete: a kind named explicitly in `kinds` (not
through `default`) of which the target serves no unit at all, an explicitly named serial, a unit that alone needs
more commands than the per-target cap (`source_limit` from the plan), or any other refusal than `policy_scope`. A
default kind that the platform or the policy lacks is neutral. An explicitly named kind never disappears: with
`kinds=[mac,poe]` on Switch Engine, `mac` is stored and `poe` is in `missing` with `source_limit` and `required: true`, and
the target is `partial`. A kind served per FortiLink switch (FortiGate `counters`) does not require its local unit.

**Overview facts.** `poe` and `redundancy` are overview facts that the overview adapters assemble from several
reads (PoE budget and per-port detail; HA, VRRP or MLAG state). A history unit is exactly one planned table read,
so in this build these kinds are not measured and are always `source_limit`. They are not in the default selection
and are reported, never dropped, when named: `kinds=[poe]` alone, for which nothing can be planned, returns the
target as `partial` with `poe` in `missing` (`source_limit`, `required: true`).

FortiLink units follow the local unit of the same kind, serial by serial. `managed_switches` selects exactly:
omitted means the local unit and every enrolled serial, an empty list means the local units only, and a list of
serials means exactly those serials without the local unit (an unenrolled serial is `policy_scope`). A
continuation therefore repeats exactly its (target, kind, serial).

## `history_capture`

Arguments: the shared selection (`targets`, `groups`, `inventory_groups`), `kinds` (1–16),
`managed_switches` (0–16 distinct enrolled FortiSwitch serials, with `[]` selecting local units on all selected targets), `limit`, `after` and `timeout_seconds` (5–120, default 45).
Every step is planned with its concrete sources: the main read, its joins, the identity check and, on FortiOS,
the VDOM scope proofs. Its cost is the number of device commands of exactly these sources; on a multi-VDOM FortiGate
each checked read also counts its context sequence (`config vdom`, `edit <vdom>` and `end`, or for a per-VDOM
administrator the refused `config vdom`, the login status and the ARP probe). Each target reserves an authorized
prefix of steps of at most 16 commands in the same rate-limit window as manual reads, and the engine enforces the
reserved cost on every command line (and HTTPS GET) as it leaves: a step that would send one more command than its
cost is stopped before that command (`source_limit`), so a target never sees more than 16 commands per call (for
example `interface` and `counters` of eight FortiLink switches run eight steps of two commands and leave eight
pending; a multi-VDOM FortiGate runs three units of five commands). A unit is never split. A unit outside the
prefix never starts:

- `read_limit`: over the target’s cap of 16 commands or its rate-limit size;
- `rate_limited`: the window is used, with `retry_after_seconds`;
- `timeout`: less than two seconds of the call remained, or the call was cancelled; also a read that the deadline
  ended after it started. On Ruckus Unleashed it can also mean that another user holds the privileged CLI of the access point.

Each such unit is stored as a failed attempt and listed in `pending` by its exact target, kind and serial. A unit
that alone needs more than the cap is `source_limit` in `missing` (required) and is never pending. A FortiGate or
FortiADC keeps one SSH session for the whole target. On other platforms every command is its own SSH session, and
the identity check is one of these commands. A Fabric Engine read is one session of at most seven commands, `enable`
and `logout` included, so one call holds two kinds of such a switch.

Before a unit is read, an *intent* record (status `failed`, reason `in_progress`) is stored; the record of the
finished read carries the snapshot ID derived from the intent. When the read or the final write fails, or the
process stops, the intent stays as the unit's last attempt and a report gives `end_not_measured`. When not even the
intent can be stored (for example `history_capacity`), the unit is not read at all; the same holds when the failed
attempt of a unit that did not start cannot be stored. Such an attempt is still remembered: a small marker in the
unit directory (and, if even that fails, the Helper process) keeps its start time, and a report gives
`end_not_measured` with `store: attempt_unrecorded` after it, so a failed write is never “unchanged”.
Marker readers accept format 1. Format 2 keeps both recent attempted times and the boundary of trimmed
attempts. Run a single version of Helper against the history directory. For rollback, restore the matching
instance backup before starting the older version.

Every attempt is stored with its status:

| Status | Meaning |
|---|---|
| `ok`, `empty` | complete table; an answer that the capability is absent or not configured counts as `empty` ([exact replies](#a-function-that-is-not-configured)) |
| `partial` | rows were read, but some lines stayed unparsed, the output was clipped, a join or name the kind stores did not resolve (FortiLink VLAN names, a Junos ELS MAC table without its VLAN join), a key field or a value the kind compares was not measured (except a value the source never prints, such as the management address in the FortiGate and FortiLink LLDP summaries: it stays `null` in every snapshot of that source), redaction changed a key, or counter coverage is incomplete |
| `failed` | no usable read, or the unit did not start |

Rows are normalized and redacted before they are written. `reads[]` of a unit records the status, the duration
(`duration_ms`), the SSH sessions opened (`sessions`) and the device commands sent (`commands`; stored as `reads`).
A command and its session are left out only with a proof that the command did not leave, for example a refused
connection of a FortiGate session or REST read. Without that proof both count: a read that the deadline stopped, and a
failed SSH command whose client shares its error output with the device. The cap of 16 counts reservations.
`source_scope` is the list of sources the engine actually executed for the step, recorded at the call boundary:
each catalogue query with its exact parameters and transport, and for FortiOS its proven output scope (VDOM mode,
VDOM and data scope). It is never assembled afterwards. The response lists per device the units (`snapshot_id`, `status`, `row_count`,
`reads`) and the `missing` kinds. It also has `pending` and `retention` (files expired, pruned and deleted, and the
bytes used against the budget). With storage receipts, `retention.ok` is true if all cleanups succeeded and
the final usage measurement succeeded. A cleanup failure sets it to false even when sizes are available.
If the measurement fails, `ok` is false and both `used_bytes` and `budget_bytes` are `null`. Without receipts
the counts are zero, both sizes are `null` and `ok` is absent. The rows themselves are not returned.

### A function that is not configured

Such an answer counts as `empty` only when it is the whole reply to the very command of the read, with the exit status
below, and stderr holds no error. Another warning, more text, an error (also on stderr), another exit status or a clipped
reply leaves the unit `partial` or `failed`. On stderr only the notices of the OpenSSH client are accepted, and with exit
status 0 also the license greeting of IOSv and the notice of IOS XE that it closed the connection. The missing license
warning of Junos without `BGP is not running` is not such an answer either.

| Platform | Kinds | Whole reply | Exit status |
|---|---|---|---|
| IOS, IOS XE | `bgp4` | `% BGP not active` | 0 |
| EOS | `bgp4`, `bgp6` | the repeated command (`> show ip bgp summary`) and `% BGP inactive at line 1` | 1 (0 is accepted) |
| EOS | `bgp4` | `BGP is disabled for VRF default` | 0 |
| NX-OS | `bgp4`, `bgp6`, `ospf4`, `ospf6`, `dhcp_binding`, `dhcp` | `Syntax error while parsing '<command>'` and `Cmd exec error.` (the feature is off) | 16 |
| Junos | `bgp4`, `bgp6` | `BGP is not running`, also after the missing license warning | 0 |
| Junos | `ospf4`, `ospf6` | `OSPF instance is not running` | 0 |
| Junos | `lag` | `warning: lacp subsystem not running - not needed by configuration.` | 0 |

The Junos `lag` kind reads LACP. An `empty` snapshot says that no LACP aggregate runs, and a `removed` row that LACP no
longer runs on it; a static aggregate appears in neither. `history_changes` therefore lists
`not_compared: ["static_aggregates"]` in the `coverage` of every Junos `lag` unit. The `lag` reads of the other platforms
list static aggregates too.

EOS `route6` with `! IPv6 routing not enabled` stays `partial`: the same reply says how many routes the device holds
without listing them (`Displaying 0 of 3 IPv6 routing table entries`), so it does not prove an empty table.

## `history_changes`

Arguments: `since` (required), `until`, the shared selection, `kinds`, `limit` (1–500, default 100), `offset`,
`max_bytes` (1,000–48,000, default 16,000) and `selection_sha256`. `since` is an RFC 3339 UTC time or a relative age
of `1`–`9999` minutes, hours or days (`m`, `h`, `d`). `until` defaults to now. The window is at most 90 days
(exactly 90 days is accepted). A time that does not exist in the calendar (`2025-02-30T12:00:00Z`), `until` after
now (without tolerance) and `since` not before `until` are argument errors. Seconds are 00 to 59; 60 and 61 are
refused as an argument error. Returned times (`since_at`, `as_of`) are RFC 3339 UTC with microseconds and a four-digit
year, also before 1970 (for example `1969-12-31T23:59:59.500000Z`). The tool charges no rate-limit slot and
reads no device.

For every unit in the window (`since_at`, `as_of`]:

- B is the last complete snapshot at or before `since_at`, and E is the last complete snapshot at or before `as_of`.
  An intent whose completed record is stored belongs to that capture; an intent without it is a failed attempt.
- `no_baseline`: there is no B.
- `start_not_measured`: the last attempt at or before `since_at` is later than B and failed, or B is stale.
- `end_not_measured`: the last attempt at or before `as_of` is later than E and failed or partial, E is stale, an
  attempt after E left no record (`store: attempt_unrecorded`), or the store is below its free-space reserve now
  (`store: history_capacity`), so a capture could not be recorded.
  A failed capture is never reported as “unchanged”. For example, a complete capture at 10:00 and a timeout at
  11:00 give `end_not_measured`.
- Stale means older than twice the median interval of the unit’s complete snapshots, or older than six hours
  with a single snapshot.
- `unchanged`: B is E. The unit is listed in `coverage` with `from`, `to`, `end_gap_seconds` and `gaps`.
- Otherwise the rows of B and E are compared by key, giving `added`, `removed` or `changed`. Each change has
  `before` and `after`. `first_observed` holds the interval (`after`, `at_or_before`] in which the final value was
  observed for the first time after B: for A → B → A → B it dates the first B. Failed attempts in between are
  `gaps`. Every one of them is read and re-admitted before it is listed or counted: at most 32 are listed,
  `omitted_gaps` counts the other admitted ones, and `withheld_gaps` counts those whose record is no longer
  admitted (the response then lists `gaps_withheld` in `incomplete` and is `partial`). An attempt known only from
  the unrecorded marker is a gap with status `unrecorded`. Every complete snapshot in between is read and must be
  comparable; with more than 96 of them only their metadata is kept: the unit has `skipped_samples`,
  `first_observed` has `precision: window`, no trend is made and the response lists the unit in `incomplete`.
- `scope_changed`: B, E or a complete snapshot between them were read through different sources: another
  catalogue query, other parameters (a FortiLink serial, a switch), another transport or another proven FortiOS
  output scope. An empty table may lack the joins of its rows. For FortiLink `port_vlan`, mixing older
  snapshots that lack `untagged_vlans` with snapshots that measure it also gives `scope_changed`, even when
  only an intermediate snapshot is old. An explicit empty list is measured. Two old snapshots can still
  be compared with each other.
- Every stored snapshot is re-authorized when read. A step that the policy no longer allows, a removed FortiLink
  serial and a VDOM that is no longer enrolled give `policy_scope`. Rows that contain a current secret give
  `redaction_changed`. A damaged file gives `store_unreadable`. A request over the read budget gives
  `output_limit`.
- Nothing that only the file listing tells (time, status, snapshot ID, serial, a count of files) is returned before
  the snapshot that carries it was read and re-admitted. A unit withheld by the policy is reported by its kind with
  a generic reason; a FortiLink serial that is no longer enrolled is never named.
- Every read of a stored snapshot is an audited operation of its own (`history_read`, channel `store`, request
  `read <unit> <snapshot ID>`): `started` before the file is opened, then `ok` with the row count when the record
  was admitted, or `failed` with the store reason (`policy_scope`, `redaction_changed`, `store_unreadable`,
  `output_limit`). Without the audit record the snapshot is not read.

Without `kinds`, stored units are reported, and units of the default kinds that the policy allows but that were
never captured are reported as `no_baseline`. With `kinds`, every authorized unit of those kinds is reported, and
a named kind that the target does not serve is in `unknown` with its reason (`unsupported_platform`,
`source_limit`, `policy_scope`).

Changes are sorted by target, kind (table order above), serial and key. Their keys are `target`, `kind`,
`managed_switch`, `key`, `change`, `before`, `after`, `first_observed`, `base_snapshot_id` and `end_snapshot_id`.
For `counters`, a change compares only the error counters. Bytes always move and belong to the trend.

**IPv4 and IPv6 route paths.** On IOS, IOS XE, NX-OS, EOS, Switch Engine, Fabric Engine, FortiOS and both
Junos profiles, each path in a new snapshot of a supported whole table has six values in order
`[next_hop, interface, preference, metric, best, selected]`. Missing [path attributes](normalization.md#route-attributes)
are stored as `null`, distinct from zero or `false`. Switch Engine still lacks a whole-table `route6` capture.
A change to just one value, such as a Junos next-hop
selection, changes the prefix. Duplicate paths and ECMP ordering have no effect.

- Older snapshots keep their original format. If either endpoint contains only pairs, the whole window
  compares next hop and interface alone. The unit reports
  `coverage.not_compared: ["preference", "metric", "best", "selected"]`. An unchanged pair cannot rule out a metric change.
- With extended endpoints and an older intermediate sample, all six values count, but
  `first_observed.precision` is `window`. A complete empty table loses no path information.
- Mixing formats within one snapshot, dropping only some fields or using invalid types gives
  `scope_changed`, even in an intermediate sample. Linux IPv6 retains the pair format.

**Linux IPv4 routes.** Each prefix in a scope has a sorted set of paths. Reordering paths has no effect.
For example, changing only the metric produces one `changed` prefix with
`before: [["192.0.2.1", "eth0", 1, false, false]]` and
`after: [["192.0.2.1", "eth0", 2, false, false]]`. An omitted metric is stored as `null`, distinct from
zero. The two flags describe the printed path state. The next-hop weight is outside the comparison.

- If either endpoint predates these fields, the entire window uses only next hop and interface.
  The unit's `coverage` includes `not_compared: ["metric", "linkdown", "dead"]`, even if B and E are
  the same older snapshot. A change of next hop or interface remains visible.
- If only intermediate snapshots lack the fields, B and E still use all five values. Changes are dated
  to the whole window (`first_observed.precision` is `window`). All intermediate scopes are still checked.
- A complete empty table can be compared normally. A snapshot mixing old and new paths, missing part
  of the three fields or containing invalid field types or a negative metric gives `scope_changed`.

**Trend** (kind `counters`): between adjacent complete snapshots every port seen in either sample gets a point with
`delta` and `rate_per_second` of the error counters and of `rx_octets` and `tx_octets`, and, with the same
`link_speed_bps` in both samples, `utilization_pct` separately for receive (`rx`) and transmit (`tx`). A counter
that went down is `not_comparable` with `counter_reset`. A port missing in one sample is `sample_missing` with
`missing: from|to`; a failed attempt in between or an interval over twice the median is `sample_missing` with
`missing: gap` and no values. A counters read with conflicting rows is stored as a `partial` snapshot (reason
`incomplete`) and starts no trend. Nothing is extrapolated. Unmeasured counters stay `null`, never zero. A port is
listed when an error counter or its traffic moved, a counter was reset, the port is missing on one side, or an
error counter differs across a gap; quiet ports stay out. Every gap is visible regardless: the unit's own series
(`port: null`) lists each pair of samples with a missing sample between them. The Switch Engine parser has no byte counters, so
`utilization_pct` stays `null` there. Managed FortiSwitch port statistics provide RX and TX octets and the link
speed. Utilization needs two usable samples with the same positive link speed and a valid octet delta.

**Pages and limits:** the first page has `since_at`, `as_of` and `selection_sha256`. To continue, send
`since = since_at`, `until = as_of`, `selection_sha256` and the next `offset`. The token covers the bounds, the
kinds, the selection arguments (`targets`, `groups`, `inventory_groups`: another filter that selects the same
targets is another request), the authorized targets and reads, every snapshot and attempt used (gaps included) and
the result. If
anything changed, for example a capture inside the window, retention, authorization or a rotated secret, the
continuation answers `ok: false` with `page_selection_changed` and no data. Start again without `offset`.
Snapshots taken after `as_of` do not change the token.

`coverage`, `unknown`, `trend` and `summary` are on the first page only. Each list has its own bound: `unknown`
and `coverage` 500 entries, `trend` 64 series of 96 points, and the whole structured result 1 MiB (side parts are
trimmed from the end, `reason: max_result_bytes`). Beyond a bound, `output_limit` names the field and the omitted
count. The token also covers the selection (`matched`, `returned`, `remaining`) and the named kinds. Every page,
also a continuation, has the status of the whole result, `incomplete` (targets beyond the page,
`target_limit`; unverified groups; skipped intermediate samples) and `output_limit`; a page whose next change does
not fit `max_bytes` names it there. The response is `partial` when any unit is unknown, a target was not covered or
a bound applied. Treat all values as untrusted device output.

## Storage

The store is private to the Helper: `/var/lib/netops/helper/history/` in the state volume, directories `0700`,
files `0600`, owner UID `51001`. A snapshot file is
`targets/<identity>/<kind>[@<serial>]/<UTC>-<snapshot id>-<status>.json.gz`.

The identity directory binds the enrolled alias, address, port, login, host key and credential kind. A
re-enrollment, another host key or a reassigned alias starts a new directory. The old one is never read again and
expires after 90 days.

Limits:

| Limit | Value |
|---|---|
| Rows per unit | 5,000; more marks the attempt `partial` and `truncated` |
| File size | 8 MiB compressed, 32 MiB expanded |
| Read budget of one request | 64 MiB, or one eighth of the available memory if that is less |
| Budget of this store and `config-history` together | 2 GiB, or 20 % of the filesystem if that is less |
| Free space kept on the filesystem | 10 %, and at least 256 MiB |

Every write holds one lock for both trees and plans the final state before it deletes anything. Expired files go
first, then older failed attempts, then the oldest snapshots. The latest complete snapshot and the latest attempt of
every unit are never pruned. When the new snapshot cannot fit without deleting one of them, the unit fails with
`history_capacity` and nothing is deleted; expired snapshots are still removed, also when a write is refused below
the free-space reserve. A store written by a newer product is refused as `history_store_incompatible`. Retention
reads each stored record once per file version (device, inode, size and times) and expands it again only when the
file changed.

The configuration captures of `config_read` and `config_backup` (`config-history`) keep one backup per UTC day for
30 days and protect the three newest backups of a target: at most 33 backups and, separately, 16 ordinary reads and
unreadable captures per target, within 128 MiB per target. A capture that can no longer be read (for example after an upgrade changed the redaction
profile) is kept and counted, never deleted. When protected and unreadable captures fill the archive of a target,
`config_read` answers `history_retained: false` with `history_reason: history_retention_blocked` and
`history_unavailable_count`; another refusal of the shared store names its reason (`history_capacity`). To recover,
stop the instance and remove the unreadable captures of that target from `config-history` in the Helper state
volume; the readable ones can stay.

## Timer

Inside the image, `netops capture` and `netops check-intent` run as gateway UID 51000. Give that user separate copies of the CA and token files (`--ca`, `--token-file`) with mode 0600 in a private directory owned by 51000 with mode 0700. Allow traversal of parent directories, read access to any inventory and write access to the capture lock directory. On upgrade, capture can take ownership of an empty, singly linked, regular root:root lock (0600) directly under the private gateway directory. Supply its exact path with `--lock-file`. Prepare other locks for UID 51000 yourself.

For `--kind config`, omit `--target` to select the distinct names in `helper_status.target_aliases` in sorted order.
The result includes `invalid_target_count`. A nonzero count adds `invalid_targets` to `issues`. The client still
processes valid targets, but cannot verify group membership for the excluded entries, even with a group filter.
A malformed or missing alias list, conflicting lists or an invalid count stop the run with `invalid_response`
before any backup. Explicit `--target` names bypass `helper_status`.

The client checks `target_scope` for each candidate. Repeat `--inventory-group` to include targets in any of
the named groups. Each target is backed up at most once. The result lists groups with no match in the scopes
the client could inspect under `unmatched_inventory_groups` and adds that reason to `issues`. Other targets in
the inventory might belong to those groups. An unavailable or malformed scope is a failed unit.

The `target_scope` reply must include `ssh_platform`. A missing field fails the unit with `invalid_response`.
A target with `ssh_platform: null` still counts toward group matches. After filtering, the client calls
`config_backup` only for targets with an SSH platform and both `read` and `compare` in `read_inventory.config_access`.

Automatic selection lists each selected target missing a platform or either right in `skipped` with its name
and `reason` set to `policy_scope`. These skips alone leave successful backups at exit 0. If policy excludes
every match, the run returns exit 1 with `no_authorized_targets` in `issues`. An empty inventory without a
group filter gives the same result.
For an explicit `--target`, either exclusion produces a failed unit with reason `policy_scope` and adds
`policy_scope` to `issues`. The run is incomplete (exit 2) even for a single such target. An additional
unmatched group is still reported and leaves that exit code unchanged.
If policy excludes one target, another fails for a different reason and no backup is confirmed, the run exits
with code 1. In this case automatic selection omits `no_authorized_targets`.

For `--kind config`, each JSON unit reports `ok`, `incomplete` (stored with limited visibility) or `failed`.
The receipt must match the requested target and platform (`fortinet` maps to `fortios`). A stored backup requires
`ok: true` and, when present, `history_retained: true`. Strict disclosure omits `history_retained`. A missing,
malformed or repeated snapshot ID (`cfg_` followed by 32 lowercase hexadecimal digits) gives `unconfirmed_write`.

A failure must report `ok: false`, with no archive fields and with `history_retained` absent or false. Conflicting
codes, a success marked busy or a failure with evidence of a write give `invalid_response`. The client continues
with the next target. A failed unit can keep a well-formed ID from a matching receipt for investigation. That
ID cannot confirm another backup in the run. Check the target's configuration history and look up any reported
ID before trying again.

Only an unambiguous `capture_busy` failure in `error_code` or the older `reason` field allows one backup retry.
For an MCP error (`isError: true`), the service must also confirm the refusal as described below.
The client waits 30 seconds if `retry_after_seconds` is absent. If supplied, it must be a whole number from
0 through 120. An invalid delay on either attempt stops retries for that target. The client reports
`effect_unknown` if the receipt is marked `isError: true` and `invalid_response` otherwise.

`netops capture` calls the public endpoint. Two runs of the same kind never overlap: each run holds an exclusive
lock (`--lock-file`, default `$XDG_RUNTIME_DIR/netops-capture-<kind>-<uid>.lock`, else in the temporary
directory), and a second run ends at once as `failed` with `capture_running` without calling the Helper.

The lock is a file lock: it only stops runs that open the same file. Two paths that look the same in different
containers are not the same file when they are on different mounts. Choose the lock file by where the runs start:

- **Processes on one host** (systemd timer, cron, manual runs as the same user): the default file
  `netops-capture-<kind>-<uid>.lock` in `$XDG_RUNTIME_DIR` or the temporary directory is shared by every run of that
  kind and user. Keep the default, or pass the same `--lock-file` when the runs use different users or environments.
- **One container**: runs started with `docker compose exec` in the same running container share its `/tmp`, so the
  default file covers them. It does not cover a run in any other container.
- **Several separate containers** (for example `docker compose run --rm`, which starts a new container with its own
  `/tmp` for every run, or timers of several containers): the default file is private to each container, so two runs
  can hold "the lock" at the same time. Pass `--lock-file` with a file on a volume that every participating
  container mounts, and use the same file in all of them. Name it by instance and kind, for example
  `--lock-file /var/lib/netops/gateway/capture-<instance>-<kind>.lock` on the instance's state volume
  (`netops-state` in `compose.yaml`): every state run of that instance uses `capture-<instance>-state.lock`, every
  configuration run `capture-<instance>-config.lock`. Another instance or the other kind has its own file and runs
  concurrently. A bind mount of a host directory works the same way when every container mounts the same host
  directory; the same path inside the container backed by different volumes or directories gives separate locks.

```sh
# Every container that captures state for the instance "netops" uses the same file on the state volume
# (<ca> and <token>: the gateway user's private copies described above).
docker compose run --rm netops capture --kind state --endpoint https://netops.example:8443/mcp \
  --ca <ca> --token-file <token> --lock-file /var/lib/netops/gateway/capture-netops-state.lock
```

`--kind state` follows the authorized selection until `remaining` reaches zero. An empty selection takes one
call. Each page uses the same filters. A short page can still have a successor. For example, 257 targets at
four per page take 65 pages. Names must increase strictly past the previous cursor. While targets remain,
the page must contain at least one device and `next_after` must be its last name. The final cursor is null.

The Helper reads the inventory again for each page. The client checks that `returned` counts every device
on the page, including failed devices and those with no units. On the first page, `matched` must equal
`returned + remaining`. On later pages it must be at least that sum, since it includes matches at or before
the cursor. If the number of matches up to the cursor differs from the number already seen, or the number
after it differs from the previous `remaining`, the client reports `selection_changed` and keeps going.
The run is incomplete even if every returned unit succeeds. A target added behind the cursor may be missed
until the next run. Changes that preserve both counts are invisible to this check.

A page is `partial` when targets remain, the selection is unverified, units are pending or a device is incomplete.
Pagination alone leaves no issue once the last page arrives. A complete device cannot have failed, partial,
pending or required missing units. Unavailable optional defaults are neutral.

After paging, the client continues units pending with `read_limit`, `timeout` or `rate_limited` (wait at most
120 seconds) by exact target, kind and serial. Each continuation has its own single-target counts and no next
page. If the target no longer matches, a complete reply with zero matches leaves the unit failed with its
original reason. Other continuations still run. A unit still pending goes to the next round.
The separate budget of 64 continuation calls and 600 seconds
of waiting per run applies only to pending units (`retry_limit` when exhausted). Successful continuations leave
unrelated failures, required missing units and unverified selections in the result.

The JSON result of a state run has these members:

- `units`: one entry per unit with `target`, `kind`, `managed_switch` (FortiLink), `status` (`ok`, `empty`,
  `partial` or `failed`), `snapshot_id`, `reason` and `trend`. Only an `ok` or `empty` sample with a unique
  confirmed ID and explicit `truncated: false` gets `trend: true`. Each receipt needs a boolean `truncated` and
  a nonnegative integer `row_count`, zero for `empty`. A truncated sample keeps its ID and reports `partial`,
  reason `truncated` and `trend: false`. If the Helper supplied a reason such as `unparsed`, `incomplete`,
  `unmeasured_key` or `redacted_key`, the unit keeps it in `helper_reason`.
  A missing ID on a stored unit gives `failed` with `unconfirmed_write`.
  A failed attempt can still have an ID. The CLI flag describes the receipt. `history_changes` computes trends
  from stored history.
- `targets`: targets that did not complete although no listed unit says why: `partial` or `failed` with the Helper's
  reason, `no_units`, or `target_missing` for an explicit `--target` that no page returned.
- `unknown_inventory_groups` lists requested groups for which the Helper reported no members. The client combines
  names from all pages and continuations, lists each once and adds `unknown_inventory_groups` to `issues`. A name
  outside the request invalidates the reply. The separate `group_unverified` issue concerns device types.
- `issues`: `unknown_inventory_groups`, `group_unverified`, `selection_changed`, and the reason a run
  stopped early: `page_refused` (the capture did not start), `effect_unknown` (the call may have stored snapshots)
  or `invalid_response` (the reply does not
  match the request: a target outside the selection or the cursor, a kind or managed switch that was not requested,
  a kind named in `--kinds` that a target neither stored nor reported as pending or missing (a target with status
  `failed` may omit kinds), the same unit listed twice in one reply, a malformed or repeated snapshot ID,
  inconsistent counts or statuses, a missing or unexpected cursor, a cursor that fails to advance, a negative
  or non-integer wait, or a member of the wrong type). The client discards the entire invalid page.
- `position`: `pages` confirmed, `next_after` (the cursor after the last confirmed page) and `complete` (every page
  of the selection was confirmed). After the last page, `next_after` is null and `complete` is true even if
  a unit still needs a continuation.

### Refusals and uncertain results

When the service confirms that a capture did not start, the CLI adds a `refusal` object. For example, a
configuration backup refused by the rate limiter has this unit in `units`.

```json
{"target":"edge","kind":"config","status":"failed","reason":"page_refused",
 "refusal":{"status":"refused","reason":"rate_limited"}}
```

For state capture, `refusal` appears at the top level alongside `issues` containing `page_refused`. The client
keeps confirmed pages and stops further calls, including continuations. For configuration capture it records the
refusal on the affected unit and continues with the next target. A refused scope lookup keeps
`target_scope_unavailable`, and an exhausted backup lock retry keeps `capture_busy`. A refusal during initialization
or automatic inventory lookup appears at the top level alongside `gateway_unavailable`. The exit status still
depends on the whole run.

The CLI uses only fixed reasons. They identify admission failures such as `server_busy`, `role_busy`,
`audit_unavailable` and `invalid_params`, policy or inventory failures such as `unknown_alias` and `policy_scope`,
or a backup prerequisite such as `fortiadc_backup_key_missing`. A `server_busy` HTTP 503 permits one repeat only
with `operation_may_have_completed: false`, `automatic_retry: true` and a wait of at most 120 seconds (default 1).
The separate `capture_busy` retry and the state pending-unit limits above still apply. A whole-call
`rate_limited` or `role_busy` refusal adds no retry.

In 1.0.29 the service can attach optional MCP result metadata
`_meta["netops/capture_refusal"] = {"tool":"config_backup","reason":"rate_limited"}` to an error for
`config_backup`, `history_capture`, `helper_status` or `target_scope`. Existing clients can ignore it. The CLI
checks the requested tool, reason and any backup receipt together. A lost connection after sending, a timeout,
a token rotation during delivery, an unreadable reply, an error after starting, or an unrecognized tool error
(including an older service's unmarked `isError`) leaves the capture at `effect_unknown`. Neither exception text
nor a failed status proves refusal. The client never repeats an uncertain capture. Check configuration history
or `history_changes` for snapshots before trying again.

Exit status (both kinds):

| Exit | `status` | Meaning |
|---|---|---|
| 0 | `complete` | Every eligible target completed, every page was confirmed and all units have complete snapshots. Automatic policy skips are listed separately. |
| 2 | `incomplete` | Some data was stored but a unit, page or selection was incomplete, for example when only one of two requested groups matched. An empty state selection without issues and explicit configuration targets denied solely by policy also return 2. |
| 1 | `failed` | The run could not start (`capture_running`, `lock_unavailable`, `gateway_unavailable`), no requested group matched, automatic selection found no authorized backup target, or an error left the run without stored data. |

The systemd timer starts no second run while the service is active. The lock also covers manual runs and
cron. A large selection can take longer than 20 minutes. Any external timeout must cover the entire sweep,
all continuations and retry waits, or it can stop the run before the last page. The host example leaves the
`Type=oneshot` service without a fixed start timeout.

```ini
# /etc/systemd/system/netops-capture-state.service
[Unit]
Description=NetOps history snapshots
After=network-online.target

[Service]
Type=oneshot
User=netops
ExecStart=/usr/local/bin/netops capture --kind state --endpoint https://netops.example:8443/mcp \
  --ca /etc/netops/ca.pem --token-file /etc/netops/capture.token

# /etc/systemd/system/netops-capture-state.timer
[Unit]
Description=NetOps history snapshots every 15 minutes

[Timer]
OnCalendar=*:0/15
RandomizedDelaySec=60
Persistent=false

[Install]
WantedBy=timers.target
```

Enable it with `systemctl enable --now netops-capture-state.timer`; the configuration backup uses the same pattern
with `--kind config` and `OnCalendar=daily`.
