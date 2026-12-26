# FortiSwitch Auditor

The `fortiswitch` catalog audits FortiSwitch units managed through FortiLink, through their FortiLink
controller, a FortiGate: it reads the configuration that the FortiGate holds for the switch and the
switch state that the FortiGate relays, over the controller's pinned SSH channel. The Auditor never
logs in to the switch itself. Every switch is its own inventory device, so history, baseline,
`audit_status` and the firmware result are kept per switch.

What the tests replay: SSH sessions captured through a FortiGate 60F with FortiOS 7.6.9 build3752
(FortiSwitch 108E, FortiSwitchOS 7.4.9 build0946) and through an HA pair of FortiGate 80F with
FortiOS 8.0.3 build0253 (two FortiSwitch 224E-POE, FortiSwitchOS 8.0.2 build0107). These captures cover
a default and a changed configuration, three accounts (`super_admin`, `super_admin_readonly` and a
read-only profile with CLI diagnose) and the HA secondary. Guard flags, enabled overrides, a cut
record and a foreign serial are marked derived fixtures.

A further capture of 2026-12-24 through the same controller build covers two FortiSwitch 324G without PoE
(FortiSwitchOS 8.0.2 build0107) with one configuration and the read-only profile with CLI diagnose. The
324G does not count collisions: its port statistics print `n/a collisions` and a note about the switch
ASIC, which the Auditor accepts. Any other unknown line leaves the step `unrecognized-output`.

The live matrix of 2026-12-07 collected the 108E (FortiSwitchOS 7.4.9 build0946) through the
FortiGate 60F over pinned SSH: 10 rules were evaluated, 15 not evaluated and two not applicable; six
required port-role rules remained unproven (exit code 3). Both 224E-POE units (FortiSwitchOS 8.0.2
build0107) were collected separately through the primary of the FortiGate 80F pair with a read-only
diagnose account and a complete uplink list in `audit_intent`: 17 of 27 rules evaluated (12 pass,
5 fail), 9 not evaluated with `policy-not-configured` and one not applicable without a firmware
minimum. On 2026-12-21 the 108E was collected with a complete uplink list in `audit_intent`, and all
six port-role rules were evaluated on 1.0.24 and 1.0.25: `dhcp.trusted-access-port` and
`stp.access-port-stp-off` passed, while `l2.access-default-vlan`, `l2.storm-control-off`,
`lldp.auto-isl-on-access` and `stp.edge-without-bpdu-guard` reported findings.
[Roles by platform](../../../docs/verified-support.md#roles-by-platform)

## Collection

One SSH session on the controller runs a fixed list of read commands for one validated serial number.
No other command, argument or `execute` is sent.

| Step | Family | Evidence used |
|---|---|---|
| `get system status` | identity | Controller model, FortiOS version and build, HA mode, VDOM state, controller serial |
| `get system ha status` | identity | Role of the answering member (its own serial) |
| `show full-configuration switch-controller managed-switch <serial>` | switch-config | Ports, profile references, overrides and custom-command assignments of the switch |
| `show full-configuration switch-controller custom-command`, `security-policy local-access`, `switch-profile`, `snmp-community`, `snmp-user`, `switch-log`, `remote-log`, `storm-control-policy`, `storm-control`, `lldp-profile`, `security-policy 802-1X` | controller-globals | The objects the switch record references |
| `show full-configuration system interface` | fortilink-vlans | FortiLink VLAN interfaces, their VLAN ID, address and DHCP snooping |
| `diagnose switch-controller switch-info status <serial>` | operational | Model, FortiSwitchOS version and build of the switch |
| `diagnose switch-controller switch-info stp <serial> 0` | operational | Role, state and guard flags of each port in STP instance 0 |
| `diagnose switch-controller switch-info port-stats <serial>` | operational | Administrative and link state and MAC address of each port |
| `diagnose switch-controller switch-info lldp neighbors-summary <serial>` | operational | LLDP neighbours (system name, port ID, capability, MED type, TTL) |
| `diagnose switch-controller switch-info lldp neighbors-detail <serial>` | operational | Each LLDP neighbour with its system name, chassis ID, port ID and management addresses (snapshot only, no rule reads it) |

The session uses the controller's address, port and host key pin. Each step is classified on its
own: a complete `config ... end` frame or the documented `diagnose` table, `permission-denied`,
`command-rejected`, `truncated`, `unrecognized-output`, or a session reason (`pager`, `timeout`,
`output-limit`, `transport-error`). FortiOS 8.0.3 relays the switch's own `--More--` inside
`diagnose` answers and erases it itself; the collector never answers it. A pager that is still the
last output after the idle limit ends the session, and the remaining steps are `not-collected`.
[Collection channels](channels.md#fortiswitch-through-the-fortilink-controller)

The collection creates no run when the controller identity cannot be verified or when the controller
does not manage the serial (`switch-not-managed`).

## Account

Use a dedicated read-only account on the controller, restricted with `trusthost` to the collector:

| Setting | Value |
|---|---|
| Access profile | `wifi read` (WiFi and Switch), `sysgrp read`, `netgrp read`, all other groups `none` |
| CLI | `cli-get enable`, `cli-show enable`, `cli-diagnose enable`, `cli-exec disable` |
| `trusthost` | the collector address |

A read-only profile with CLI diagnose and `super_admin_readonly` showed the `switch-controller` tables
completely: their `show` answers matched those of a `super_admin` session byte for byte on both
captured controllers. `super_admin_readonly`
(`super_admin` profile without diagnose) shows the configuration, but FortiOS refuses the five
`diagnose` steps (`Unknown action 0`). The operational rules and the firmware rule are then
`not-evaluated: permission-denied`, and port roles need the uplink list of the management policy.
`execute switch-controller get-conn-status` is not used; it needs `super_admin`.

## Rules

| Rule | Severity | Class | Finding |
|---|---|---|---|
| `fortiswitch.scope.custom-command` | low | fakt | The FortiGate assigns a custom command to the managed switch, so the effective switch configuration may differ from the FortiGate configuration. |
| `fortiswitch.mgmt.cleartext-access` | high | fakt | The local-access profile of the switch allows management over HTTP or Telnet. |
| `fortiswitch.aaa.local-password-unmanaged` | medium | usudek | The switch profile does not let the FortiGate manage the admin password of the switch. |
| `fortiswitch.snmp.legacy-community` | medium | fakt | An enabled SNMP community answers SNMPv1 or SNMPv2c queries. |
| `fortiswitch.snmp.community-any-host` | medium | fakt | An enabled SNMP community accepts queries from any host. |
| `fortiswitch.snmp.v3-below-authpriv` | medium | fakt | An SNMPv3 user with queries enabled uses a security level below auth-priv. |
| `fortiswitch.logging.no-destination` | medium | fakt | The switch has no enabled log destination: switch-log is disabled and no remote syslog server is enabled. |
| `fortiswitch.logging.severity` | low | usudek | An enabled log destination of the switch drops messages at the severity declared in the management policy. |
| `fortiswitch.stp.access-port-stp-off` | medium | fakt | STP is disabled on an access port. |
| `fortiswitch.stp.edge-without-bpdu-guard` | medium | usudek | An edge access port has no BPDU guard. |
| `fortiswitch.stp.loop-guard-missing` | low | usudek | Loop guard is disabled on an access port although the management policy requires it. |
| `fortiswitch.stp.guard-triggered` | low | fakt | A port carries a BPDU guard, loop guard or root guard flag in STP instance 0. |
| `fortiswitch.l2.storm-control-off` | low | usudek | Broadcast storm control is not applied to an access port. |
| `fortiswitch.l2.unused-port-enabled` | medium | fakt | A port declared unused in the management policy is administratively up. |
| `fortiswitch.l2.idle-port-enabled` | low | usudek | A port is administratively up while its link is down and it has no LLDP neighbor. |
| `fortiswitch.l2.access-default-vlan` | low | usudek | An access port uses the default VLAN as its native VLAN. |
| `fortiswitch.lldp.auto-isl-on-access` | medium | usudek | The LLDP profile of an access port allows automatic ISL formation. |
| `fortiswitch.lldp.tx-on-access` | low | usudek | An access port transmits LLDP although the management policy forbids it. |
| `fortiswitch.lldp.med-outside-voice-ports` | low | usudek | An active LLDP-MED voice network policy is advertised on a port outside the declared voice ports. |
| `fortiswitch.nac.access-port-unauthenticated` | medium | fakt | An access port has no port security policy and does not use NAC although the management policy requires 802.1X. |
| `fortiswitch.nac.open-auth` | medium | fakt | An 802.1X security policy attached to a port enables open authentication. |
| `fortiswitch.dhcp.snooping-disabled` | medium | usudek | DHCP snooping is disabled on a FortiLink VLAN declared in the management policy. |
| `fortiswitch.dhcp.trusted-access-port` | medium | fakt | An access port is trusted for DHCP snooping. |
| `fortiswitch.dhcp.ip-source-guard-off` | low | usudek | IP source guard is disabled on an access port although the management policy requires it. |
| `fortiswitch.poe.unused-port-powered` | low | fakt | PoE is enabled on a port declared unused in the management policy. |
| `fortiswitch.poe.pre-standard-detection` | low | usudek | Pre-standard PoE detection is enabled on a port. |
| `fortiswitch.services.firmware-below-minimum` | medium | fakt | The FortiSwitchOS firmware is below the declared minimum for the model. |

`stp.guard-triggered`, `l2.idle-port-enabled` and `services.firmware-below-minimum` read the
operational family; every other rule reads the configuration that the FortiGate holds for the switch.
`snmp.community-any-host` reports a wildcard host only for a community that answers v1 or v2c queries;
a community that only sends traps is no finding. `lldp.med-outside-voice-ports` counts only ports that
transmit LLDP (`lldp-status` `tx-rx` or `tx-only`). `nac.access-port-unauthenticated` treats an access
port in `static`, `dynamic` or `normal` access mode without a port security policy as unauthenticated.
Several rules fail on factory defaults: every port starts as an edge port without BPDU guard, most
ports use the `default-auto-isl` LLDP profile, broadcast storm control and DHCP snooping are disabled
by default, and LLDP transmits on every port.

### Management policy (`audit_intent`)

| Key | Value | Rules |
|---|---|---|
| `fortiswitch_uplink_ports` | `{"<serial>": {"ports": ["port1", ...], "complete": true}}` | Every rule on access ports. With `complete: true` the other ports of that switch are access ports; otherwise the listed ports are uplinks and the other ports need LLDP evidence. |
| `unused_ports` | `["<serial>:portN", ...]` | `l2.unused-port-enabled`, `poe.unused-port-powered` |
| `voice_ports` | `["<serial>:portN", ...]` | `lldp.med-outside-voice-ports` |
| `dot1x_required`, `ip_source_guard_required`, `loop_guard_required` | `true` or `false` | `nac.access-port-unauthenticated`, `dhcp.ip-source-guard-off`, `stp.loop-guard-missing` |
| `lldp_access_tx` | `false` to forbid LLDP transmission on access ports | `lldp.tx-on-access` |
| `minimum_firmware` | `{"FortiSwitch-<model>": {"version": "X.Y.Z", "build": N}}` | `services.firmware-below-minimum`; version and build are compared together |
| `dhcp_snooping_vlans` | VLAN IDs | `dhcp.snooping-disabled` |
| `syslog_severity` | a syslog level | `logging.severity` |

A rule whose key is not declared (or whose flag is not set) reads nothing and is `not-evaluated` with
reason `policy-not-configured` and `required: false`, outside the score. A declared `unused_ports`
that names no port of this switch leaves its rules `not-applicable`; a declared `voice_ports` that
names no port of this switch checks all its ports.
`services.firmware-below-minimum` is the exception: without `minimum_firmware` or without a
minimum for the model it is `not-applicable`, and offline it needs operational state whatever the
policy declares. Import the policy with the stopped instance:
`docker compose run -T --rm netops auditor import-policy --name fsw-policy --platform fortiswitch < policy.json`.

### Port roles

Rules on access ports evaluate only ports whose role is proven. A port is an uplink when the policy
lists it or when LLDP shows a neighbour with the exact capability `BR` that is the controller or
another switch of the inventory behind the same controller. With a complete uplink list, the other
ports are access ports. A port without such evidence is `port-role-unproven`. A finding on a proven
port is reported even when other ports remain unproven.

### Missing inputs

Defaults are never assumed. A rule whose input is missing is `not-evaluated` with the reason of that
input: the reason of the failed step, `not-collected`, `field-absent`, `effective-value-unresolved`
(a missing or enabled per-switch override of SNMP, switch-log or storm-control, or a reference to an
object that the complete table does not hold), `port-role-unproven`, `ha-secondary`,
`ha-role-conflict`, `switch-offline`, `firmware-unverified`, `switch-not-managed` or
`vdom-unverified`. A switch without PoE hardware (`poe-capable 0`) is
`not-applicable: no-poe-hardware` for the PoE rules.

## Snapshot and privacy

The snapshot is a typed projection (`fortiswitch-audit-v1`) of the steps. Its digest and the digest
of every channel event are computed from the projection, never from the device answer. Network
information is kept as the controller printed it: port descriptions, profile and policy names, VLANs,
interface addresses, MAC addresses, SNMP hosts, syslog servers, LLDP neighbours (system name, port
ID and the management addresses they advertise, as `ops.lldp_neighbors`) and custom-command bodies. Only credential values are masked: a password (`ENC ...` on FortiOS 7.6, `*` on 8.0) is kept
as presence, an SNMP community name never appears, and secret values inside a custom-command body are
replaced by `<masked>`. FortiSwitchOS accepts abbreviated table and field names (`conf sys snmp comm`,
`set na`), so an abbreviation of a secret field or of the community `name` is masked as well. An
abbreviation is resolved among the fields of its table: `set pri 32768` in `config switch stp instance`
is `priority` and stays, while `set priv-pw` in `config system snmp user` is masked. In a table the
Auditor does not know, only names of secret fields and abbreviations that no known non-secret field
shares are masked. Findings carry the same network values as evidence.

## Offline run

With NetOps stopped, set `SWITCH_SERIAL` to the serial number of the audited switch and run
`docker compose run -T --rm netops auditor run --platform fortiswitch --serial "$SWITCH_SERIAL" --device fsw-a --config - < controller.conf`.
It audits one switch from the controller's `show full-configuration` (or a configuration backup with the same text). The
configuration rules are evaluated from the tables of the file. The operational rules and the firmware
rule are `not-evaluated: offline-no-operational-state`, the firmware rule also without `minimum_firmware`,
so the run ends with exit code 3. The VDOM state
is proven only by the `#config-version` header with `vdom=0` and no `config vdom` or `config global` in
the file; otherwise every rule is `vdom-unverified`. A file whose managed-switch table does not hold
the serial is refused (`switch-not-managed`) and no run is recorded.

## Firmware warnings

The collection result reports a firmware warning when the controller's FortiOS build is not in the
list of tested FortiOS builds or when the switch build is not one of the FortiSwitch builds the
Auditor was tested on (108E 7.4.9 build0946, 224E-POE 8.0.2 build0107, 324G 8.0.2 build0107 by replay only). A build
that cannot be read is reported as unknown. Warnings appear in the collection result and the text report only; they do not
change findings, rule status or the score.

## Limits

- **Intent, not the switch.** The Auditor reads what the FortiGate holds for the switch and the
  switch state the controller relays. Configuration applied on the switch outside FortiLink is not read.
- **Custom commands.** An assigned custom command can change the effective switch configuration;
  `scope.custom-command` reports the assignment, not its execution.
- **HA.** Collect through the HA management address of the primary. On a secondary the configuration
  is evaluated, while the operational rules, the firmware and LLDP-based port roles are
  `ha-secondary`. Disagreeing role signals give `ha-role-conflict`. HA members have different SSH host
  keys, so after a failover the collection ends with a pin error until the inventory pins the new
  primary.
- **VDOM.** Only controllers without VDOMs are audited; otherwise every rule is `vdom-unverified`.
- **Overrides.** Enabled per-switch overrides were not verified live, so their effective values stay
  `effective-value-unresolved`. A storm-control policy in `override` or `disabled` mode is not evaluated.
- **IP source guard.** The 108E and 324G records print no `ip-source-guard`, so
  `dhcp.ip-source-guard-off` is `field-absent` there.
- **Delegation.** `audit_collect` does not collect FortiSwitch devices in 1.0.18.
  [Delegated SSH collection](tools.md#delegated-ssh-collection)
