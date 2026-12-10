# Extreme Switch Engine (EXOS)

<a name="extremexos-and-switch-engine"></a>

Auditor reads `show configuration` over pinned SSH or from a configuration
file. The rules compare effective command order, including port ranges, with
explicit operator intent where applicable. A finding records the configured
state and the affected object. The existing Telnet, SNMP default-community,
time-source, syslog destination, and configuration-management checks keep
their established IDs and semantics.


## SSH account permissions

| Rules | Account permissions and required reads |
| --- | --- |
| `exos.mgmt.unsaved-configuration` | Read access to `show switch` and `show configuration difference <file> context 256 \| count`. |
| `exos.ports.poe-admin-state` | Read access to `show inline-power info detail ports <port>` for each port in the policy. |
| All other Switch Engine rules, including `exos.l2.lag-membership` and `exos.l2.bpdu-guard` | A Switch Engine administrator-level account for `show configuration`. Live proof of configuration modules also uses `show version` and, when needed, `show switch` for the model. |

The SSH collection reports the identity it read in `collection`: `model` (from `show switch`),
`version` (image and patch from `show version`) and `firmware_support` (`tested`, or `untested`
with the same model and version as the `firmware_untested` warning), like the Extreme Fabric Engine (VOSS) and
Ruckus collections. Before 1.0.18 only the warning named the identity.

Auditor uses read commands with either account level. A read-only Switch Engine account on the
X440-G2 can run the operational commands in the first two rows. If `show configuration`
returns exit status 254 with the reply `This user does not have permissions for this command.`
and the policy requests at least one of those checks, Auditor evaluates the requested checks
whose readbacks succeed. It reports an incomplete snapshot (Auditor exit status 3) and marks
configuration-based rules `not-evaluated`. This path reads no `show version` and makes no
model or firmware verification for the operational readbacks. Other exit codes or replies
from a failed configuration read cause a collection error, as does a permission denial when
the policy requests neither operational check.

## Configuration rules
| Area | Evidence |
| --- | --- |
| Management | HTTP and CLI idle timer switches, explicit or default. Account lockout uses the global and per-account commands in order and leaves an ambiguous administrator exception unevaluated. SSH evaluates the bound policy's ordered source entries when its body is available. |
| AAA | Management RADIUS or TACACS+ activation and a configured primary or secondary server. |
| SNMP | Activation is separate from community or USM configuration. The USM check joins users, security groups and management views. Findings use a scope label instead of community names, user names or key material. |
| Time and logging | Authenticated NTP requires active authentication and a trusted key on each configured server or peer. Syslog severity considers targets, filter and severity, including the `only` modifier. |
| Discovery and switching | Explicit effective LLDP transmit mode, EDP, STP domain membership and BPDU Restrict, untagged VLAN 1, client DHCP snooping, broadcast limits, and port administrative state. |
| Configuration and port intent | Selected saved configuration compared with running, configured PoE administrative state, and physical membership of declared load-sharing groups. |

Controls for accounts, SSH source prefixes, external AAA, NTP authentication,
syslog severity, and port roles use [audit intent](management-policy.md).
DHCP snooping also requires declared VLAN tags and trusted DHCP ports.
The existing management policy still selects the expected native VLAN.

## Configuration and port intent

Enable the additional checks with a Switch Engine policy passed to `auditor collect --policy`.

```json
{
  "audit_intent": {
    "compare_saved": true,
    "ports": {"5": {"poe_enabled": true}},
    "lag_members": {"10": ["8", "10"]}
  }
}
```

`exos.mgmt.unsaved-configuration` compares the `Config Selected` file from `show switch` with
running using `show configuration difference <file> context 256 | count`. A framed difference yields a
finding. Exact moves of `create sshd2 user-key` and `configure sshd2 user-key ... add user` lines within
module `exsshd` are not a difference: after a reboot Switch Engine prints the user keys in another order
(X435-8P-4S with Switch Engine 33.7.1.6-patch1-11 answered `Total lines: 18` with the same set of lines), so
the rule passes while the switch's own count is not 0. A changed key or bound user is a finding. The answer counts only with its last line `Total lines: N` matching the lines before it;
`Total lines: 0` means matching configurations (read on X440-G2 with Switch Engine 33.7.1.6-patch1-11,
4220-12P-4X and 5320-48T-8XE with Switch Engine 33.7.1.6-patch1-32 and X435-8P-4S with
Switch Engine 33.7.1.6, 2026-12-06). Without the filter the one-shot answer of the X440-G2 is empty
whenever the comparison is longer than about 8 KB, also when the files differ, so an empty or
uncounted answer leaves the rule `not-evaluated`; before 1.0.18 it counted as no difference.
Without `compare_saved` the rule reads nothing and is reported `not-evaluated` with reason
`policy-not-configured` and `required: false`, like every rule the intent does not request
([audit intent](management-policy.md#audit-intent)): it is outside the score and does not make the
evaluation incomplete. Before 1.0.18 it was reported as an evaluated pass.

`exos.ports.poe-admin-state` checks the configured state reported by
`show inline-power info detail ports <port>` against `poe_enabled`. Declare up to 32 PoE ports.
A port declaration with only `poe_enabled` activates only the PoE check for that port. Add
`role: edge`, `role: trunk`, or `role: unused` to apply the corresponding port rules.
The match and mismatch against an enabled port were verified on a physical X440-G2 running
Switch Engine 33.7.1.6 by changing the policy expectation.

The auxiliary commands share one pinned SSH connection. A refused, malformed or
incomplete readback leaves the affected rule
`not-evaluated`. With a complete configuration snapshot, complete PoE records can still produce
findings when another port is unavailable.

`exos.l2.lag-membership` checks the effective `enable sharing` membership in the VLAN module
of a complete capture or an export with the measured module framing. The captured EXOS-VM,
X435 and X440-G2 builds print `mcmgr` as the next module after `vlan`.
Each member list includes its master port, and a member can belong to one declared group.
On a physical X440-G2 with no load-sharing groups, Auditor evaluated a declared group and
reported `group-missing`. The match against a configured group is covered by a fixture derived
from a switch capture.

`exos.l2.bpdu-guard` uses the VLAN and STP modules to check BPDU Restrict for edge ports in
active STP domains. If the configuration establishes no STP domain for an edge port, the rule
reports `not-evaluated` with `edge-stp-domain-or-protection-unproven` for the policy.

[Switch Engine configuration comparison reference](https://documentation.extremenetworks.com/Switch%20Engine%20v33.7.1%20Command%20References/content/documents/Switch_Operating_Systems/Switch_Engine/Command_References/show_configuration_difference.shtml),
[Switch Engine PoE readback reference](https://documentation.extremenetworks.com/Switch%20Engine%20v33.7.1%20Command%20References/content/documents/Switch_Operating_Systems/Switch_Engine/Command_References/show_inline_power_info_ports.shtml).

## Coverage and defaults

Visibility gaps are reported in Auditor coverage. `show configuration`
prints only settings that differ from the default. A pinned SSH collection
proves a module complete when the dump is clean, ends with the last module
and `show version` gives the software version (see
[channels](channels.md)). The end of the dump is recognized on X435-8P-4S,
X440G2-12p-10G4, X670G2-48x-4q and EXOS-VM, and on the universal hardware models
5320-48T-8XE (last module `vpex`) and 4220-12P-4X (last module `vsm`) with 33.7.1.6-patch1-32. These
two print `Image : Extreme Networks Switch Engine version <version> <build>` in `show version` instead of
`ExtremeXOS version` and report the model in `show switch` as `5320-48T-8XE-SwitchEngine` and
`4220-12P-4X-SwitchEngine`; another `<number>-…-SwitchEngine` model is read, but its dump end stays
`unknown-end-format`. For a proven module the rules apply the default of
a setting that has no line:

| Setting | Module | Default |
| --- | --- | --- |
| `enable web http` | `thttpd` | HTTP enabled |
| `enable cli idle-timeout` | `cfgmgr` | enabled, 20 minutes |
| `lockout-on-login-failures` | `aaa` | off for every account |
| RADIUS and TACACS+ management login | `aaa` | disabled, local accounts only |
| `snmp access` | `snmpMaster` | disabled |
| `enable edp ports` | `edp` | enabled on every port |
| `enable lldp ports` | `lldp` | transmit and receive on every port |
| `ssh2 access-profile` | `exsshd` | none, no source filter |
| `enable ports` | `vlan` | port enabled |
| `rate-limit flood broadcast` | `vlan` | no limit |

The defaults are the lines of `show configuration detail` that `show
configuration` leaves out, measured on Switch Engine 33.6.1.14 and 33.7.1.6.
On X435-8P-4S and X440G2-12p-10G4 (33.7.1.6-patch1-11) and EXOS-VM
(33.6.1.14), `show configuration detail cfgmgr` reports the enabled 20-minute
CLI idle timer. The normal `show configuration cfgmgr`
omits both timer lines at their defaults.
The port state and broadcast limit come from `show ports configuration`
and `show ports information detail`. A disabled port is printed as
`disable port <ports>`. A configuration file, an unproven module or an
unreadable version keeps such a rule as a coverage gap. HTTP is the
exception: its default can only add a finding, so a file or the Admin audit
gate applies it when the dump itself shows the whole `thttpd` module in the
form the switches print (on all three switches `show configuration detail`
printed `enable web http` and `show management` reported web access on TCP
port 80). The dump shows it when every module header is an exact line
`# Module <name> configuration.` ending in LF, every module is one of the
modules that the measured and archived dumps of EXOS-VM 33.6.1.14, X440G2-12p-10G4
and X435-8P-4S 33.7.1.6 print, each header appears once and in their order,
`thttpd` is directly followed by `twamp` (the dump may end there), and the
dump ends with LF and holds no CR or other control character. Headers inside
a UPM profile body do not count. A dump that ends inside `thttpd`, a header
that is forged (unknown module, other spacing or case, trailing text, CR),
repeated or out of order, a module other than `twamp` after `thttpd`, or a
dump without the `thttpd` module and without an HTTP command keeps the rule
`not-evaluated` with `http-listener-unproven`. A collection with metadata
decides only by its own proof. STP domain
membership by the default `s0` auto-bind is not inferred: BPDU Restrict
needs explicit `configure stpd ... add vlan ... ports` lines.

The collector does not read external ACL files, so a bound SSH access
profile stays a gap unless its body is supplied. Configuring a time source establishes a configuration fact, not
synchronization.

The [fixture provenance](../tests/fixtures/exos-taxonomy/PROVENANCE.md)
links the vendor command references and describes the replay inputs.

## Vendor references

- [Switch Engine 33.7.1 HTTP](https://documentation.extremenetworks.com/Switch%20Engine%20v33.7.1%20User%20Guide/content/documents/Switch_Operating_Systems/Switch_Engine/User_Guide/hypertext_transfer_protocol.shtml)
- [EXOS 32.6.3 idle timer](https://documentation.extremenetworks.com/exos_commands_32.6.3/GUID-9B9876A0-CADE-4CC6-ABA3-4B8C8036652E.shtml)
- [EXOS 22.5 legacy form](https://documentation.extremenetworks.com/exos_commands_22.5/GUID-F730CC8F-E0FD-4029-BF0A-B0AB6074401B.shtml)
- [EXOS 32.1 lockout](https://documentation.extremenetworks.com/exos_commands_32.1/GUID-6E386317-A61E-456A-B1B5-EB4A2A86F83E.shtml)
- [EXOS 31.7.3 policy readback](https://documentation.extremenetworks.com/exos_commands_31.7.3/GUID-D302B86E-3ABC-4A24-B1A5-C7E44568CBA4.shtml)
- [EXOS 33.6.1 SSH2 profiles](https://documentation.extremenetworks.com/ExtremeXOS%20v33.6.1%20Command%20References/Switch_Operating_Systems/ExtremeXOS/Command_References/configure_ssh2_access_profile.shtml)
- [EXOS 31.4 sample policies](https://documentation.extremenetworks.com/exos_31.4/GUID-6DCD102F-909F-410D-9D46-A708385F5965.shtml)
- [EXOS 32.1 RADIUS](https://documentation.extremenetworks.com/exos_commands_32.1/GUID-72E6B6BB-EDD2-4ED5-BF3D-6EA6BD486EAA.shtml)
- [EXOS 32.6.3 TACACS+](https://documentation.extremenetworks.com/exos_commands_32.6.3/GUID-DC58A72D-FB94-484C-AD43-34AADEEDD088.shtml)
- [EXOS 32.1 access](https://documentation.extremenetworks.com/exos_commands_32.1/GUID-65FEE47E-A342-46F6-8002-9F511FFDE614.shtml)
- [EXOS 32.4 USM](https://documentation.extremenetworks.com/exos_32.4/GUID-8864CD4B-3E16-49CC-B026-80E539C39D23.shtml)
- [Switch Engine 32.1 groups](https://documentation.extremenetworks.com/switchengine_commands_32.1/GUID-44DEC8CC-1163-4A7F-9DBC-415A7CFEE06A.shtml)
- [EXOS 30.2 VACM](https://documentation.extremenetworks.com/exos_commands_30.2/GUID-C097623D-9DC0-4890-8306-1B5434BDEA8D.shtml)
- [Switch Engine 32.7.1 NTP authentication](https://documentation.extremenetworks.com/switchengine_32.7.1/GUID-F16072E4-6E16-4E71-8C3E-D6AA4DAD345E.shtml)
- [EXOS 32.2 server/peer](https://documentation.extremenetworks.com/exos_commands_32.2/GUID-4A364EEC-AE84-4DCD-8801-A689C7555DF9.shtml)
- [EXOS 32.6.3 target filter](https://documentation.extremenetworks.com/exos_commands_32.6.3/GUID-6D9655A9-AE0C-4197-9508-8156E696323E.shtml)
- [EXOS 32.2 LLDP](https://documentation.extremenetworks.com/exos_32.2/GUID-D18E8022-68C3-4485-89AA-27E67A94CB41.shtml)
- [EXOS 32.1 EDP](https://documentation.extremenetworks.com/exos_commands_32.1/GUID-4354A86A-B203-40BE-A290-FC7F9F1893B5.shtml)
- [EXOS 32.6.3 STPD membership](https://documentation.extremenetworks.com/exos_commands_32.6.3/GUID-3251352C-B502-42E1-9AAB-D09329F7FD95.shtml)
- [Switch Engine 32.2 BPDU Restrict](https://documentation.extremenetworks.com/switchengine_commands_32.2/GUID-05F9577C-79E6-4067-84ED-3E39061FB749.shtml)
- [EXOS 32.4 VLAN membership](https://documentation.extremenetworks.com/exos_32.4/GUID-B9870B2A-731B-4D0C-A22C-CCD3E774F1B1.shtml)
- [EXOS 32.3 DHCP snooping](https://documentation.extremenetworks.com/exos_32.3/GUID-71D58AF6-81A3-4DF1-B34E-05D91BEBE2D8.shtml)
- [Switch Engine 33.7.1 flooded traffic limits](https://documentation.extremenetworks.com/Switch%20Engine%20v33.7.1%20Command%20References/content/documents/Switch_Operating_Systems/Switch_Engine/Command_References/configure_ports_rate_limit_flood.shtml)
- [EXOS 32.4 NTP and SNTP mutual exclusion](https://documentation.extremenetworks.com/exos_32.4/GUID-05AFF0BF-DEAF-4351-A81F-0E3D69F7F5FC.shtml)
