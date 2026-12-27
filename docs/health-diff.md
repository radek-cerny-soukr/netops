# Compare health before and after a change

**Save the first result before you make the change.** The Helper keeps no history.
If you have only the second reading, you cannot tell which faults were already present.

## Take two readings

1. Check the target alias and its enrolled reads with `target_scope`. In your MCP
   client, call `triage_health(target="fw-branch")` and save the complete JSON as
   `before.json`. Check the target, VDOM and missing steps now. Repeat the read
   before starting work if a check you need is missing.
2. Make the change. Once the device has settled, repeat the same call with the
   same account, scope and disclosure settings. Save it separately as `after.json`.
   Keep both files private. They can contain device names, log text and addresses.
3. Unpack the NetOps source archive. From its top directory run either command
   below, replacing the file names with the paths to your saved results.

```sh
python3 scripts/health_diff.py before.json after.json
python3 scripts/health_diff.py --json before.json after.json
```

The comparison runs offline with the Python standard library. It makes no device
calls, needs no NetOps installation or credentials and writes no history.

Each file must contain one UTF-8 JSON object, up to 32 MiB. Save the tool's
structured result itself, an MCP tool response with `structuredContent`, or a
JSON-RPC response with `result.structuredContent`. The script reads only the
structured result. A chat transcript, rendered text, error response or incomplete
JSON file cannot serve as a reading.

Arista EOS provides health summaries through individual `ssh_read` calls.
These summaries lack the full `triage_health` result required for comparison.
The script rejects them with exit code 2.

## Read the report

Read each line from left to right. `checked` means that the check had no
reported fault or gap. `degraded` means that the saved rows show a problem
even without a separate Helper finding. The script puts regressions first.
It groups changes by check and keeps device identifiers private. Open the two
saved results to identify the affected units.

| Label | Meaning |
| --- | --- |
| `worse` | A new fault, a different failing unit, a higher severity or a lost working link. The total number of findings can stay the same. |
| `new gap`, `removed` | A previously available check or row is missing, incomplete or inconsistent with the findings. |
| `not comparable` | A threshold, power budget or CPU sample period changed. Repeat the check under the same conditions before concluding that a fault cleared. |
| `replaced` | The same position has a different serial number. Verify the replacement separately. |
| `still faulty` | A fault remains. If the script says it cannot rule out worsening, the summary lacks enough detail for a reliable comparison. |
| `gap` | Evidence is missing in both readings. Check the original results and repeat the read. |
| `added` | A row appeared or a check became complete. Rows already readable in the first file can still show a regression. |
| `improved` | Comparable readings show a fault clearing or becoming less severe. A warning can remain after an alarm clears. |
| `info` | Packet loss increased below the reporting threshold. This line alone does not affect the exit code. |

If either reading has a gap, the script still compares the rows it can match
and reports losses. It withholds improvements for that check. A gap affecting
the whole capture blocks all improvements. A gap confined to another check
does not.

| Exit code | Meaning |
| --- | --- |
| 0 | No worsening detected in the comparable checks. A known, unchanged fault can remain. A newly available reading alone does not count as a recovery. |
| 1 | Worsening occurred or the script cannot rule it out. This includes persistent gaps, a fault supported only by a summary, replacements and changed thresholds. |
| 2 | Invalid arguments, invalid or incompatible input, or a read or write error. Check standard error and discard any partial report. |

With `--json`, standard output contains `regression` (true for exit 1), an ordered
`changes` list, a `not_assessed` list and `unknown_fields` counts for `before`
and `after`. The `Not assessed` line lists checks or measurements kept for
context. Their values do not trigger alarms. A missing read can still leave
a gap. Each change has `change`, `check`, `before` and `after`.
An SD-WAN member has a numeric
`seq`. Grouped rows can have a `count`. A persistent summary fault carries
`uncertain: true`. Check the exit code even if the report includes an improvement.

## Examples

### Replace a FortiOS SD-WAN link

The dead member with sequence 1 was removed and the replacement with sequence
4 reports `alive`. The old member has no second reading, so the command exits 1.

```text
removed      sdwan_health seq 1  dead -> gap (missing)
added        sdwan_health seq 4  gap (missing) -> alive
Not assessed  performance, session_stats
```

The comparison matches the health check, sequence and member name together.
A different member reusing the sequence is also a replacement. Check the original
`chain.links.sdwan` entries to identify the monitor and interface. Only the
sequence identifies the member in the report.

For a member that stayed alive, the script reports `worse` only if the new
loss is at least **5%** and the increase is at least **5 percentage points**.
For example, 4% to 9% returns 1. A rise from 4% to 7% or from 0% to 1%
returns 0 if nothing else changed. Check small increases in the next reading.

```text
info         sdwan_health seq 1  alive (loss 0.0%) -> alive (loss 1.0%)
Not assessed  performance, session_stats
```

This threshold belongs to the comparison. The result does not include the
device's SLA decision. Loss of a previously available measurement leaves a
gap. For a new or recovered member the script shows nonzero loss alongside
`added` or `improved`. There is no earlier live measurement to compare.
Verify that the loss is acceptable before relying on the link.

### Loss of NTP synchronization

A FortiGate that previously synchronized now reports a synchronization fault.
Check the time source and reachability. This change returns 1.

```text
worse        ntp_status  checked -> F-NTP-UNSYNC
Not assessed  performance, session_stats
```

### Switch Engine (EXOS) hardware fault

A fan alarm appeared. NTP was already disabled. The fan alarm causes exit 1.
Comparing the second file with itself would show both faults as persistent and return 0.

```text
worse        fans  checked -> hardware_alarm
still faulty ntp  ntp_disabled -> ntp_disabled
```

If another fan fails while the first is still faulty, the Helper may still
report just one hardware alarm. The comparison counts the affected rows and
returns 1.

```text
worse        fans  hardware_alarm -> hardware_alarm x2
still faulty ntp  ntp_disabled -> ntp_disabled
```

Switch Engine can report that NTP is enabled without showing synchronization.
After enabling it, `gap (ntp_synchronization_unreported)` means synchronization
still needs verification.
That gap returns 1 even when comparing the same file with itself.

### Switch Engine stack

The same nodes are present, but the stack lost its ring. Check both stack
links on each node. A transition from `Ring` to any other topology returns 1.

```text
worse        stacking (1 row)  ring -> non-ring
still faulty ntp  ntp_disabled -> ntp_disabled
```

### Fabric Engine coverage gap

A fan table was cut short after a hardware alarm. Repeat the read and check
the fan status. The missing evidence causes exit 1.

```text
new gap      sys_info_fan  hardware_alarm -> gap (unparsed)
Not assessed  khi_resource_scaling, log_messages, port_errors_all
```

Fabric Engine does not check NTP synchronization with a read-only account.
That limitation applies even to a complete run.

### Ruckus link loss during an incomplete read

The first reading lacked PoE information for one AP. The second has that
information, but a different AP lost its wired link. The command returns 1.

```text
worse        access_points (1 row)  up -> down
added        access_points  gap (incomplete) -> checked
Not assessed  memory, poe_mode
```

### Different target

Comparing a result from `fw-branch` with one from `fw-edge` returns 2.

```text
health_diff: different targets or device identities
```

## What the script compares

The script matches rows by their identities within each check, independent of
their order. For example, it matches a fan by tray and unit or by name. A new
failure on a different fan counts as worsening even when the first fan recovers.
A missing inventory row leaves a gap. A complete list of active alarms can
establish that an alarm cleared.

| Platform | Row comparisons |
| --- | --- |
| FortiOS | Physical links, SD-WAN members, reachable NTP addresses per server name, contract expiry by package, HA warnings and member agreement on global and all checksums. |
| Switch Engine | Fans, supplies, temperature states, stack ring, node state and outside-topology flag, MLAG peer checkpoints. |
| Fabric Engine | Fans, supplies, temperature against each sensor's warning and critical limits, five-minute CPU and current memory by slot. A different supply serial number indicates replacement. |
| Junos and Junos ELS | Environment items including offline supplies, routing engine memory and five-minute CPU, active system and chassis alarms by description, class and count. Repeated alarms can have new timestamps. |
| IOS and IOS XE | Fan, supply and temperature states and NTP peer reachability. IOS XE also includes resource warning and critical states. C9800 adds processor state and version agreement, chassis readiness and HA mode and communications. |
| NX-OS | Module state and online diagnostics, fans, power supplies, temperature by module and sensor, NTP peers by remote and VRF. |
| Ruckus Unleashed | Ethernet links, AP roles, approval, mesh settings, LAN links, WLAN enablement, mesh membership and newly retained mesh disconnect events. |

A previously working port going down counts as worsening. A port already down
stays quiet. An explicit disabled state is shown separately where available.
A physical link state alone cannot establish who disabled it or why.
On FortiOS and Ruckus, a link that stays up can still get worse. Check for
lower negotiated speed or a change from full to half duplex. The script uses
the values present in both files. Losing a reported speed or duplex leaves
a gap. A Ruckus root becoming a mesh member counts as worsening. Moving back
to a root with a working cable is a recovery.

On IOS XE, identical temperature sensor names can occur on several switches.
The comparison matches counts and states within each name and location, worst
first. It cannot say which switch changed if the result omits the switch
number. On NX-OS a slot marked `None` is empty. Losing a previously present
unit still counts as a removal.

FortiOS can return several addresses for one NTP server. DNS rotation is
harmless if the number of reachable addresses stays the same. Without a
server name, the address identifies the peer. On IOS and IOS XE a new
address therefore looks like removal and addition and returns 1. Changing
the selected peer alone is harmless if synchronization and reachability
hold. The same applies to a healthy supervisor or C9800 role swap.

### Summary checks

The comparison uses reported synchronization or enablement for NTP, and
checks Smart Redundancy on Ruckus. It checks FortiOS conserve mode and memory
limits, Switch Engine operating state, memory and five-minute CPU, NX-OS memory
status and Fabric Engine PoE status and usage at the device level. A persistent
summary alarm without individual fault details returns 1. For example, EXOS
memory falling from 95% to 91% still exceeds the 90% limit. An explicit binary
state such as disabled NTP can be compared directly. A changed threshold
prevents an improvement even when the alarm disappears.

### Limits

- Use two current results for the same target, OS profile, product, model,
  scope and FortiOS VDOM. The script rejects reversed capture times, unknown
  formats and incompatible older results. Equal times are allowed. An alias
  cannot establish physical identity when the device supplies no identifier.
- A missing step, unparsed data, hidden row identity, contradictory reading
  or truncation can prevent comparison. An optional check inapplicable in
  both readings is omitted. A FortiOS contract date changing to `n/a`
  leaves a gap. It does not prove renewal.
- CPU and memory samples without a Helper rule are context only. These include
  IOS and IOS XE CPU and memory, NX-OS CPU, FortiOS performance and Ruckus
  memory. The script ignores short CPU samples on Junos and uses the five-minute
  reading where available. It does not judge uptime, traffic, session counters,
  port counters, resource scaling tables, log text, latency, jitter, radio
  signal quality, AP PoE mode or client load.
- Fabric Engine uses its port list to check counter coverage. The result
  contains no per-port link states. On virtual nodes, anonymous zero
  temperatures with no thresholds or sensor rows appear under `Not assessed`.
  A named sensor without a usable limit still leaves a gap.
- Alarm lists and disconnect history are event records. A new mesh disconnect
  matters even if the AP has rejoined. An event disappearing from retained
  history cannot establish recovery. Events outside the retained history are
  invisible to the comparison.
- The report uses known check names and states. It counts unrecognized fields
  in the structures it reads and omits their names and values. It leaves out
  free text, device identifiers, log bodies and addresses.
