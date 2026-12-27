# Serial live parity 1.0.24 / 1.0.25

`scenario.py` compares the released 1.0.24 with the 1.0.25 candidate on the required lab
devices, one Gateway call at a time. Expected differences come only from
`../api-changes-1.0.24-1.0.25.json`, read and validated by `release/api_changes.py`.
A difference of a read that no declaration explains fails the run.

```sh
python3 -B release/acceptance/live-1.0.25/scenario.py run --group fortiadc \
  --config "$PRIVATE/input.json" --output "$PRIVATE/run"
python3 -B release/acceptance/live-1.0.25/scenario.py check-report --config "$PRIVATE/input.json" \
  --report "$PRIVATE/run/protocol.json"
```

`--group` runs one OS of the release plan as its own task: `fortios-60f` (`firewall`,
`fortiswitch`), `fortios-kit` (`kit-ha`, `kit-fortiswitch`), `fortiadc` (`adc`), `switch-engine`
(`switch-engine`, optional `switch-engine-vm`) or `fabric-engine` (`fabric-engine`, `fabric-4220`,
optional `fabric-engine-vm` and `fabric-engine-vm-b`). The private input of a group lists only its
devices; any other device fails the run before the first call, and the run passes when every required
device of the group passed on both versions. Without `--group` every required device is needed in one
run. The release needs a passing protocol of every group.

The output directory must be new and outside the checkout, in an existing parent directory;
`run` checks this before the first device call. The report is masked when it is written. `check-report` is the separate masking check: run it, and have the report
reviewed, before sharing it.

## Private input

```json
{
  "candidate_commit": "<40 lowercase hex digits>",
  "devices": {
    "firewall":        {"target": "<alias>", "request": {"table": "firewall address", "op": "create", "key": "<name>", "changes": {"subnet": "<network>/<length>"}, ...},
                        "readback": {"platform": "fortios", "section": "firewall address", "redaction": "full"}},
    "fortiswitch":     {"serial": "<108E serial>", "port": "port2", "request": {"table": "port-bounce", "key": "<serial>:port2", ...},
                        "audit": {"device": "<Auditor alias of the 108E>", "policy": "/var/lib/netops/auditor/inputs/<name>.policy.json"}},
    "kit-ha":          {"target": "<HA primary alias>", "route": "vpn", "extender_serials": ["<FEX 1>", "<FEX 2>"]},
    "kit-fortiswitch": {"serial": "<224E serial>", "port": "port3", "request": {"table": "poe-cycle", "key": "<serial>:port3", ...}},
    "adc":             {"target": "<alias>", "request": {"table": "load-balance real-server", "key": "<name>", "changes": {"ip": "..."}, ...},
                        "readback": {"platform": "fortiadc", "section": "load-balance real-server", "redaction": "full"}},
    "switch-engine":   {"target": "<alias>", "request": {"table": "vlan", "op": "create", "key": "<name>", "changes": {"tag": <id>}, ...},
                        "readback": {"table": "vlan"}},
    "fabric-engine":   {"target": "<alias>", "request": {"table": "vlan", "op": "create", "key": "<id>", "changes": {"name": "<at most 16>"}, ...},
                        "readback": {"table": "vlan"}},
    "fabric-4220":     {"target": "<alias>", "request": {"table": "vlan", ...}},
    "fabric-engine-vm": {"target": "<alias>"}, "fabric-engine-vm-b": {"target": "<alias>"},
    "switch-engine-vm": {"target": "<alias>"}
  },
  "1.0.24": {"image": "<repository>@sha256:<hex>", "url": "https://...", "ca": "...", "token_file": "...",
             "auditor_token_file": "...", "routes": {"vpn": {"url": "https://..."}},
             "compose": {"project": "<compose project>", "directory": "<compose directory>"}},
  "1.0.25": {"...": "same fields for the candidate"}
}
```

Both Gateways must report their version (`1.0.24`, `1.0.25`) in the MCP `serverInfo`; the run stops
at the first call otherwise. The scenario does not compare the running image with `image`: check the
image of each Gateway container against the configured digest before the run.

The Auditor offers delegated `audit_collect` only for FortiOS, Fabric Engine, Linux and Ruckus.
FortiADC and Switch Engine therefore collect in the running instance of each version:
`docker compose -p <project> exec -T netops netops auditor collect --device <alias> --json` in the
`compose` directory of that version (exit status 0 or 3). The run compares the same receipt as for a
delegated collection (`device`, `evaluation_complete`, `coverage`), so the groups `fortiadc`,
`switch-engine` and `fortios-60f` need `compose` for both versions and must run on the Gateway host.

The port-role rules of the 108E belong to the `fortiswitch` catalogue. In 1.0.24 and 1.0.25 the delegated
`audit_collect` of the FortiGate answers only its `fortios` rules and never collects a FortiSwitch, so the
scenario collects the 108E in the instance as well:
`netops auditor collect --device <audit.device> --policy <audit.policy> --json`. `audit.device` is an
Auditor device of platform `fortiswitch` with `fortilink` `{"controller": "<FortiGate Auditor alias>",
"serial": "<108E serial>"}` (components/netops-auditor/docs/inventory.md), its controller account needs CLI
diagnose, and `audit.policy` is the path that `auditor import-policy --platform fortiswitch` printed for an
`audit_intent` with the complete uplink list `fortiswitch_uplink_ports` of the 108E. Without that list the
port roles stay unproven (`not_evaluated`) and the candidate fails.

The FortiOS groups start an offline container of each `image` (`docker run --pull=never --network=none`) to read
which parser of the physical interfaces and which firmware support the version selects. They must run on a host
with Docker and both images; a local image works when `image` names its local tag and the digest that
`docker image ls --digests` prints or its image ID (containerd image store).

The plan of `firewall` is compared between the versions, so the 60F must be enrolled in the Admin of 1.0.24 too.
There the scenario only previews; it never approves or writes on 1.0.24.

On 1.0.25 every Admin device must be enrolled on the candidate instance (`admin enroll`). An import does
not transfer enrollments, and a 1.0.24 enrollment that binds the changed `exos-*` profiles is refused.
A refused plan or write records only its reason codes, for example `enrollment_required`, and the run prints what
to do next.

`request` is the Admin request (`device`, `table`, `op`, `key`, `changes`, `reason`,
`user_request`, `request_id`). The preview of Fabric Engine answers `op`, `firmware_support` and the
other plan fields in `plan`, the other families at the top level of the reply; the scenario reads both. `port` of `fortiswitch` and `kit-fortiswitch` is the switch port of the
one-shot action (`port<N>`; optional, default `port2` on the 108E and `port3` on the 224E). The request key
must name it (`<serial>:<port>`), and the scenario reads the state of this port; a mismatch or a protected
port is refused before the first call. `route` selects a Gateway route of the version (for the
IT kit away from home, the VPN).

`readback` is the proof of the restoration, read on 1.0.25 before the plan, after the apply and after the undo:

- `firewall`: `config_read` of the section `firewall address` (`platform` `fortios`, `redaction` `full`);
  `readback.section` must be the request table, anything else is refused before the first call. The exact block
  `edit "<request.key>"` must be absent before the plan (`object present` otherwise) and after the apply hold
  every value of `request.changes` as FortiOS prints it: a `subnet` is compared as address and mask
  (`192.0.2.248 255.255.255.252`), whether the request names the prefix length or the mask. FortiOS does not
  print default values, so do not request one. The whole section after the undo must equal the section
  before, so the object is absent again. A text without the section header fails with `readback section`.
- `adc`: `config_read` of the named object `<readback.section> <request.key>`; `readback.section` must be
  the request table. The candidate refuses the table without a name. Before the plan and after the undo
  only the tool error `-32602` with `data.reason` `object-not-found` proves that the object is absent,
  any other error fails the step; after the apply the object must hold every value of `request.changes`.
- `switch-engine` and `fabric-engine`: `switch_read` of the table `vlan` (`readback` is `{"table": "vlan"}`).
  `config_read` cannot prove it: the candidate accepts only `section` `all` with `include_all` for Switch
  Engine and no platform `fabric_engine`. The VLAN must be absent before, present after the apply with the
  requested tag (Switch Engine, key = VLAN name) or name (Fabric Engine, key = VLAN ID; at most 16
  characters, the NAME column of `show vlan basic`), and the table after the undo must equal the table
  before. The Helper of both targets needs the query `vlan_summary`.

Fabric Engine targets (5320, 4220 and the optional virtual nodes) run in the disclosure mode `standard` in both
instances (`netops mode set --device <alias> --disclosure standard`). In the default `strict` mode a
`switch_read` table of Fabric Engine is opaque (no records, only `page.counts`): the reads then compare the
counts, but the VLAN readback has no records and fails with `readback opaque`. The read times
`started_at`/`finished_at` of the source records (`sources[*]`) are volatile, as are `cpu_usage`, `mem_usage`
and `temperature` of `extender_firmware`.

FortiADC derives `Last Reboot` from its uptime, so the time moves by a second between two reads. The scenario
accepts a shift of at most two seconds; a larger one is a restart and an undeclared difference. Every printed
`Last Reboot` line is compared this way.

### Inputs outside `input.json`

Measured in the V6 live runs; without them a group fails although the scenario is right:

- Helper, FortiGate: the public `host_key` of every FortiOS target, not only its fingerprint
  (`host_key_mismatch` otherwise).
- Helper, FortiGate: `physical_interfaces` in `enabled_queries` of both `firewall` and `kit-ha`.
- Helper, Switch Engine: `enabled_queries` of the identity read hold `version` and `switch`; without `switch`
  the identity is `unparsed`. `vlan_summary` for the readback.
- Helper, Fabric Engine: `version`, `port_state` and `vlan_summary`; disclosure `standard` (above).
- Auditor, Fabric Engine delegation: `configure auditor` with the catalogue of the version
  (`fabric-engine` on 1.0.24, `fabric_engine` on 1.0.25); without it `audit_collect` fails with
  `delegated-collection-failed`.
- Admin, Fabric Engine: `firmware` and `fabric_engine_isolated` for the 5320 and the 4220; a preview
  without isolation is `isolation_unverified`. Every change of the Admin configuration needs a new
  `admin enroll` (`enrollment_required`).
- Admin, FortiOS: `accounts` lists every administrator the write account sees (`accounts_inventory_mismatch`).
- `/health` of both instances answers only with the token (401 without it).
- `devices.<role>.port`: the switch port of the one-shot action, also when it differs from the default
  (for example the port of the FortiAP on the 224E).

The keys of `devices` are fixed roles; the device each role stands for is proven by its
identity read, not by its name. Aliases, serial numbers, addresses and tokens are values of
the private input only and never part of this tree.

| role | device |
|---|---|
| `firewall` | FortiGate 60F (FortiOS 7.6.9) |
| `fortiswitch` | FortiSwitch 108E managed through `firewall` (FortiLink, by serial) |
| `kit-ha` | FortiGate 80F HA pair of the IT kit (FortiOS 8.0.3) with two FortiExtenders |
| `kit-fortiswitch` | FortiSwitch 224E managed through `kit-ha` (FortiLink, by serial) |
| `adc` | FortiADC (7.6.8 build0711) |
| `switch-engine` | Switch Engine (EXOS) X440-G2 (33.7.1.6-patch1-11) |
| `fabric-engine` | Fabric Engine 5320 (9.3.3.0) |
| `fabric-4220` | Fabric Engine 4220 (9.3.3.0), plan only, ports 1/11 and 1/12 protected |
| `fabric-engine-vm`, `fabric-engine-vm-b` | optional: virtual Fabric Engine (9.3.1.0) |
| `switch-engine-vm` | optional: EXOS-VM (33.6.1.14) |

## Steps

On both versions, in this order: FG-60F identity, interfaces, `dhcp_reservations`, FortiLink
ports of the 108E, the delegated `collect` of the FG-60F, its Admin plan (the preview of `request`; on 1.0.25 after
the read of the restoration proof) and the instance `collect` of the 108E with the
six port-role rules (confirmed live on both versions. The candidate must evaluate them: 1.0.24
outcomes are only recorded, an unevaluated rule on 1.0.25 fails, and an outcome that differs from
1.0.24 fails unless the declaration explains it);
IT kit identity, interfaces of the HA pair, HA, `extender_list`, `extender_firmware` (serial only) and `extender_modem_status`
(serial and modem `1`) for each extender, AP status, 224E ports and `collect`; FortiADC identity, interfaces and
`collect`; X440G2 identity (Helper names the platform `extreme_exos` in 1.0.24 and `exos` in 1.0.25; the declared
rename explains the identity difference only when renaming the platform removes it),
`interface_errors` (N1, a declared difference), `history_capture` and `collect`; 5320 identity, interfaces and `collect`; 4220 identity and interfaces; the
configured supplements.

Only on 1.0.25: one reversible Admin operation on FG-60F, FortiADC, X440G2 (the plan must
state `exos_save_mode`) and 5320 (an isolated VLAN without ports): read of the restoration proof
(`readback` above), plan, approval at the prompt, apply, readback, undo plan, `undo` at the prompt and a
second read. The operation passes only when both reads are equal.

### What a reply must prove

These checks run on each version before the comparison, so two equally wrong replies fail:

- FortiGate identity: one `Version` line with the expected build, one `Current HA mode` and a serial number.
- HA: one health state, model and mode, exactly two members, both in sync, and the roles `Primary` and
  `Secondary` held by these two different members. Each member must appear once with an `HA cluster index`
  and once with an `HA operating index`. Each set of indices must be unique. A member's cluster and operating
  indices may differ.
- Interface and counter tables: `parsed_records` is an integer equal to the number of rows, every port has a
  name and no name repeats. `coverage.complete` is false for FortiOS interface tables, because the device prints no
  trunk and no VLAN there; the reply must then name exactly `trunk` and `vlan_id` as missing. No line is unparsed.
- FortiGate physical interfaces: the image of the version selects the parser `physical` and the status `tested`. The
  digest of the device text is compared too, because this output has no counters.
- Mandatory fields: a reply without a field that the check reads fails; no default value stands in for it.
- Auditor: `evaluation_complete`, the gaps, the counters and the rule results agree. The protocol holds
  `evaluation` (`complete` or `partial`) and `not_evaluated`, the number of rules without a result. A rule that
  the audit intent does not request has no result also in a complete evaluation, so read this number.
  `unsupported` rules exist only when a scope gate (a failed rule) stopped the evaluation and the gaps name it.
- FortiExtender: tested firmware and the serial number, model, version and build that its image names.
- Readback: one closed object with exactly one command on each requested attribute, the requested `set`.
- Admin: every plan and result names the requested object. An apply result names the `request_id` of the
  request; an undo result names `undo-<change_id>` of the original change and has its own `change_id`.

A run passes only when every step of each configured device passed on both versions, in the documented order.

Fabric Engine plans an undo only while the running and startup configuration agree
(`fabric_engine_baseline_unverified` otherwise). On the 5320 the scenario therefore saves through Admin twice:
after the readback, also when the readback failed, and after the undo, before the second read. A failed or
unconfirmed save never skips the undo: the scenario still asks for the undo, the second save and the read, and the
run fails with the first problem. If nothing was saved, Admin itself refuses the undo. `restoration` is
`config_match` only after a confirmed undo and a confirmed second save; otherwise it stays `unverified`, or
`mismatch` when the read differs. Each save
(`table` and `key` `startup-config`, `op` `save`) has its own plan, its own approval at the prompt and its own
`request_id`, `<request_id>-save` and `<request_id>-undo-save`, so the `request_id` of the request has 8 to 54
characters. The plan of a save must change exactly one line, the requested VLAN; any other unsaved change fails
with `save diff` and nothing is saved. One run makes four Admin operations on the 5320. The Admin limit
`changes_per_device_per_hour` (default 6) counts all of them: wait an hour before a repeated run, or raise
the limit of the test instance. If a run stops between these steps, finish it through Admin in the same order: save, undo, save.

A write (`admin_apply`, `admin_undo`) is sent once. The client waits up to 1160 s for an `admin_*` tool, the sum
of the product limits: 180 s to read the configuration, the longest safeguard of 900 s and 80 s to wait
for its return. When no usable reply arrives, the scenario looks the operation up with `admin_status` by its
`request_id` and continues with the journaled result and its `change_id`, so the undo still runs. The step then
holds `reply` `looked up by request_id`. An operation that Admin does not know fails with `operation not found`,
one without a result within 1160 s with `operation outcome unknown`.

The 108E bounce and the 224E PoE cycle of the configured port (`port`, default port2 and port3)
compare the port state before and after the action. If the state differs, the scenario repeats only the read
at 10-second intervals for up to 300 seconds. A persistent mismatch or a read error fails the step.
The row of the port must hold `admin_status` and `oper_status`, and
the plan and the result of the Admin must name the requested action and port. On the 4220 the scenario
only plans; it refuses any write and any request or plan naming 1/11 or 1/12. A missing required device, an X670-G2 or 7720 entry, or an identity
naming one of them fails the run before or at the first read.

Every call waits at least two seconds after the previous call to the same device (5320:
at most eight SSH sessions; the run is serial, so one is open at a time).

## Offline tests

`../tests/test_live_scenario_1025_product.py` records every Gateway call of the five groups with the example
input and checks it against the product code of the 1.0.24 and 1.0.25 releases (`git archive` of each): the
Gateway schema validation, the Helper proxy and engine up to an unreachable SSH transport, the Admin
request validation and the Auditor CLI, inventory and policy validation (`live_scenario_product.py`). It needs
the locked product dependencies and runs in the engine regression image; without them it is skipped.

`../tests/test_live_scenario_1025.py` replays captured device output from the fixture
files it names (FortiGate, FortiADC, Switch Engine and Fabric Engine identity, HA status
with its traffic counters, FortiSwitch port state and configuration sections). The FortiADC
banner substitutes 7.6.8 build0711 in the 7.6.7 capture. The comparison allows the removal
of the declared firmware warning only when the rest of the normalized reply matches.
The `switch_read` replies of the `interface` and `interface_errors` tables are pinned Helper
parse results of captured device output, so the volatile values are checked on the real
shape of the records. The tree holds no captured Gateway replies of `audit_collect`,
`history_capture` or Admin: those replies, the Gateway envelopes and the extender fields
are synthetic.

The test runs in the `acceptance` leg of the CI tooling job, not in the unit test shards of
`release/unit_shards.py`, which cover `tests/v1` only; it therefore has no shard weight.
