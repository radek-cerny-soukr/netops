# Network overview: Extreme Switch Engine (EXOS)

<a name="network-overview-extremexos"></a>

The `extreme_exos` adapter of `network_overview` reads one switch through the Helper's HTTPS MCP endpoint. It uses only existing catalogue queries, each of which must be opted in for the target. It reads nothing from the configuration and resets no counters. The general contract, selection and missing reasons are described in [network-overview.md](network-overview.md) and [tools.md](tools.md).

For a switch enrolled with `helper.inventory_groups: ["lab-a"]` and `device_types: ["switch"]`, the request `{"inventory_groups":["lab-a"],"groups":["switch"]}` selects it together with any other enrolled switches in that group.

## Reads and order

The enrollment fixes the base reads and how many optical reads can be reserved. The verified device model can change the order of enrolled optical candidates. Identity, port state and errors, environment, and PoE come first. When the time or request budget runs out, later reads report `timeout`, `read_limit`, or `rate_limited`.

| Order | Catalogue query | Fields |
|---|---|---|
| 1 | `version` (identity) | `version`, `firmware_support` |
| 2 | `switch` | `model`, `uptime_seconds` |
| 3 | `ports` | `interfaces.admin_up_down` |
| 4–5 | `ports_rx_errors`, `ports_tx_errors` | `interfaces.with_errors` |
| 6–9 | `temperature`, `fans`, `power`, `inline_power` | `temperatures`, `fans`, `power`, `poe` |
| 10–11 | `cpu_monitoring`, `memory` | `cpu`, `memory` |
| 12–15 | `stacking`, `stacking_support`, `mlag_peer`, `mlag_ports` (after a successful `mlag_peer`), when `redundancy-disabled` is absent | `redundancy` |
| Next | `licenses` | `licenses` |
| Next | With `redundancy-disabled`: `stacking`, `mlag_peer`, and `mlag_ports` as independent checks of the declaration | `redundancy` |
| Last | Enabled `interface_transceiver` on up to eight enrolled ports, declared optical ports, then known optical cages, then remaining enrolled ports | `temperatures` (optical modules) |

Each Switch Engine read opens a separate SSH connection. A target has at most 30 seconds per call. If selected reads exceed this budget, the row is `partial` and reports the missing reads. On a physical X440G2 with Switch Engine 33.7.1.6, the sixteen reads before the optics took 27.5 seconds together over read-only SSH on 2026-11-25. About 2.5 seconds remain for optical reads, roughly one read on that switch. Later optical reads report `timeout`.

### Enrollment for standalone switches and optics

The Switch Engine overview reads these optional declarations from `helper.read_inventory.switches`:

- Set `redundancy-disabled` for a switch known to have neither stacking nor MLAG. After `licenses`, the overview checks that stacking is disabled, the peer list is empty, and the MLAG group table reports zero groups. A configured peer with zero groups still appears in `redundancy` and makes the row `partial`. On verified EXOS-VM, the measured `show stacking` response can establish absence of stacking. On X435-8P-4S running Switch Engine 33.7.1.6-patch1-11, the three exact `Unrecognized command` replies with exit status 254 also establish absence. Those replies stay `unparsed` on other identities. A confirmed declaration gives `redundancy: null` with `not_applicable`. Failed and skipped checks keep their reasons. Update the declaration when the configuration changes.
- Use `optical-port:13` for a port with a known optical module, or `optical-port:1:49` for a slot and port. With `interface_transceiver` enabled, the overview considers only ports enrolled in `helper.read_inventory.interfaces`. Declared optical ports come first. On a verified X440G2-12p-10G4, the enrolled SFP+ cages (13–16) come next. Remaining ports follow in enrollment order. Unknown models use enrollment order after any declarations. At most eight ports are selected. Remaining enrolled ports contribute to `temperatures.source_limit` via `omitted_count`. A short request or time budget can limit coverage further.

## Field mapping

- **Identity.** `version` is the Switch Engine version from the verified identity. `model` is `System Type` from `show switch`. `uptime_seconds` converts `System UpTime` (days, hours, minutes, seconds). An unknown uptime format marks the read as incomplete. `firmware_support` compares the version, including a patch level, with the tested versions. An untested version is an `info` finding and does not block the read.
- **CPU.** `cpu.used_pct` is the `System` row in the column whose interval matches the explicit `Monitored every N seconds` header. `sample_seconds` is that interval. Without a matching header the value is not reported.
- **Memory.** Memory comes from `Total DRAM` and `Free` (KB). The `System`, `User` and `Free` values must add up to the total. `used_bytes` is total minus free.
- **Port state.** `admin_up_down` lists ports with `Port State` E (enabled) whose `Link State` carries no link: R (ready), or the ELSM, OAM or MACsec wait states. A disabled port (D, F, L) with the same link is not listed. A port that is not present (NP) or in loopback (L) is not a down link.
- **Errors.** `with_errors` lists ports with a non-zero cumulative counter. The receive table gives `rx_crc`, `rx_over`, `rx_under`, `rx_frag`, `rx_jabber`, `rx_align` and `rx_lost`. The transmit table gives `tx_late_collisions`, `tx_errors`, `tx_lost` and `tx_parity`. Collisions and deferrals are normal half-duplex events and are not error counters. Both tables must list the same ports as the port summary. Otherwise the table is incomplete and its values carry no claim about the missing ports.
- **Redundancy.** A live read with `stacking-support` disabled produces a `stack` entry with state `standalone`. An active stack is `ok` only when every node is Active and in the same topology. An MLAG peer with a down checkpoint or a down member is `degraded`. An `ok` peer requires an up checkpoint and matching group count with verified member link states from `show mlag ports`. A member whose remote link is `Virtual` gives `unknown` when the checkpoint and member links show no failure, because the peer has no physical port in that group. A measured down checkpoint or down link takes precedence and gives `degraded`. The `Virtual` value itself leaves the read complete. A live EXOS-VM pair printed `Up` on 2026-11-25. No `Virtual` link was measured. A peer header without peers proves the absence of MLAG only together with an explicit group count of zero.
- **Environment.** Sensors, fan trays and fans (with RPM when printed) and power supplies (with watts when printed) map to `ok`, `warning` or `failed`. X435-8P-4S with Switch Engine 33.7.1.6 answers `show fans` with `FanTray information`, `State: Unsupported` and `NumFan: 0` (read live on 2026-11-25). Its `fans` field is then `null` with `not_applicable`. An unknown state is `unknown` and marks the read incomplete. An empty fan or power-supply bay is not a member and is not a failure. EXOS-VM prints simulated sensors and supplies; on that model the hardware fields and PoE are `null` with `not_applicable`.
- **PoE.** `poe` uses the operational budget and the measured power from `show inline-power`, both in watts. `available_w` is budget minus measured power. PoE firmware that is not operational on a physical switch gives no budget and marks the read incomplete.
- **Optics.** A port without a module and a copper port without DOM add no entry. A module with DOM adds a temperature with `kind: optic` and the port. A DOM alarm is `failed`, a warning is `warning`.
- **Licenses.** The license level and every feature pack are `valid` with `expires_on: null`, because Switch Engine does not print an expiry for them. `fortiguard` and `managed` are `null` with `not_applicable`.

## Known limits

- On a verified EXOS-VM, the recognized no-stacking answer of `show stacking` with exit status 250 is `empty` with `not_applicable` coverage. When that answer establishes that stacking is absent, the recognized answer of `show stacking-support` with exit status 254 is also `empty`. An unrecognized CLI answer remains `unparsed`; other failures, such as permission denial or timeout, keep their own reasons. These reads leave the row `partial`; they are not passed on as a proven missing capability.
- The recognized Switch Engine refusal (exit status 254) establishes a missing capability on the measured X435-8P-4S with 33.7.1.6-patch1-11. On other model and firmware combinations the same refusal leaves coverage incomplete.
- Counters are cumulative since the last clear on the device. The overview makes no claim about current growth.
