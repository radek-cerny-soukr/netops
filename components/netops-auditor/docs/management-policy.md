# Configuration management policy

The management rules complement the original platform rules. FortiOS checks static address-group membership, cycles, visible address references and active MAC-based DHCP reservations. Extreme Switch Engine (EXOS) checks visible VLAN membership and optional operator constraints. The findings contain object identifiers, rule codes and counts, not configuration fragments, reservation addresses or MAC values.

Unused addresses and VLANs without visible ports are informational. They can be legitimate staging objects. Missing descriptions are not findings. A missing native VLAN is a blocking policy finding only on explicitly managed ports; multiple native VLANs are reported as outside the supported single-native-VLAN model. An explicitly managed port whose `port_vlans` entry has an empty `untagged` list is a tagged-only trunk: `port-native` then expects no native VLAN and reports one. Such a declared trunk must carry at least one tagged VLAN: a port without any VLAN membership is reported (`trunk-without-tagged-vlan`), never accepted as a trunk. A member of a link aggregation (`enable sharing`) carries the VLANs that the configuration lists on its master port.

Both `run` and `collect` accept `--policy /absolute/operator-policy.json`. The optional file is version 1, has a platform, and is validated with unknown and duplicate keys rejected. It must be a regular file of at most 256 KiB: one byte more is refused as `policy is larger than 262144 bytes`, and a pipe or a device such as `/dev/zero` as `policy is not a regular file`, without waiting for a writer - and a refused policy is named with its path and the reason, such as the line and column of a JSON error. The report includes `rule_coverage`: evaluated, not-evaluated or not-configured, and the per-rule `rule_status`. A rule named in `required_rules` must be evaluated, otherwise the run is refused; a management rule outside `required_rules` is advisory, and its `not-evaluated` state is reported without failing the run. A management rule that is not evaluated reports no findings. A FortiOS management rule over addresses is evaluated only when the snapshot contains `config firewall address` (`address-unused`, `address-policy` and `group-dangling`); otherwise its state is `not-evaluated` (`section-missing: firewall address`). `show` leaves out a table without entries, so a snapshot without `config firewall addrgrp` or `config system dhcp server` has no address groups or DHCP servers, and `group-empty`, `group-dangling`, `group-cycle`, `dhcp-conflict` and `dhcp-subnet` are evaluated without findings. The FortiOS example below therefore needs a snapshot with `config firewall address`; without it the run ends with `mandatory policy rules not evaluated: address-policy`. A changed policy changes the audit rules-version digest. Existing suppressions remain specific to rule and object; they do not authorize changes through Admin.

Inside NetOps, import the policy with the stopped instance: `docker compose run -T --rm netops auditor import-policy --name example-policy --platform fortios < operator-policy.json`. The command validates the policy before creating `/var/lib/netops/auditor/inputs/example-policy.policy.json` with mode 0600 under the Auditor UID. Use that printed path with `--policy` for `run` or `collect`. Use `--platform exos` for Switch Engine. For FortiOS and Switch Engine the import accepts the same documents as `--policy`: a management policy, a policy combined with [`audit_intent`](#audit-intent), or a document with only `audit_intent`. A document with only `audit_intent` is also accepted for `--platform cisco-ios`, `cisco-nxos`, `arista-eos`, `juniper-junos` or `linux`. Use `--platform fortiadc` to import a certificate-expiry policy. An invalid intent is refused like an invalid policy. Existing names are refused; a changed policy needs a new name and retains the [separate-store requirement](#policy-history). See the [input import workflow](../../../docs/quickstart-1.0.md#private-snapshot-and-policy-files).

FortiOS example:

```json
{
  "version": 1,
  "platform": "fortios",
  "required_rules": ["address-policy"],
  "address_networks": ["192.0.2.0/24"],
  "dhcp_networks": {"1": ["192.0.2.0/24"]},
  "protected_groups": ["management"]
}
```

Switch Engine example:

```json
{
  "version": 1,
  "platform": "exos",
  "required_rules": ["vlan-policy", "port-policy", "port-native"],
  "vlan_tags": [[1, 100], [300, 399]],
  "port_vlans": {
    "10": {"tagged": ["guest"], "untagged": ["users", "staging"]}
  },
  "protected_ports": ["12", "13"],
  "management_vlans": ["management"],
  "description_glob": "user-*"
}
```

An allowlist constrains only its declared scope. Network constraints apply to ipmask address objects. The factory objects `all` (0.0.0.0/0) and `none` (0.0.0.0/32) are outside `address-policy` while they keep their factory subnet; an object of the same name with another subnet is checked. DHCP constraints are per server, and otherwise use its configured gateway and netmask. A missing or invalid subnet is not treated as a clean reservation. Non-reserved actions, option82 entries and disabled DHCP servers are outside the active MAC-reservation checks. This does not prove the absence of conflicts with live leases or other DHCP servers.

The parsers evaluate supported configuration syntax. Unsupported membership forms are never interpreted as an empty membership: the rules that depend on them are `not-evaluated` (`unsupported-membership-form`), and a rule named in `required_rules` refuses the run. Configuration visibility and live forwarding are separate: a successful audit is not a traffic test. FortiOS VDOM scope, including a dump wrapped in a top-level `config global` block, remains unsupported in `run` and `collect`; only `schema-check --full-snapshot --catalog-vdoms` evaluates the catalogue per scope (see [`cis-mapping.md`](cis-mapping.md#measured-schema-rules)).

The reserved Switch Engine VLANs `Default` and `Mgmt` are recognised in any letter case, as the switch prints `configure vlan default delete ports all` next to `configure vlan Default add ports`; `vlan-empty` leaves both out, and `vlan-policy` takes `Default` without a tag line as tag 1 and leaves `Mgmt` without a tag line out. Other VLAN names keep their exact spelling.

The protection fields `protected_ports` and `management_vlans` must contain at least one valid selector when present. Omit either field if it has no entries. Switch Engine takes single port keys such as `12` and `2:4` and VLAN names such as `Mgmt`.

Switch Engine coverage follows the content of the snapshot, not its module headers: the five Switch Engine rules are evaluated when the snapshot carries at least one active `create vlan`, `configure vlan` or `configure ports ... display-string` command, with or without a `# Module vlan configuration.` header, and a header without such a command is `not-evaluated` (`no-vlan-content`). The script body of a UPM profile, from `create upm profile` to the closing `.`, is not active configuration for any rule; an unterminated profile leaves the whole catalogue `not-evaluated`.

Port lists are expanded as single ports, comma lists and ranges within one slot (`5-8`, `2:1-2:4`). `all` and a range across slots (`1:1-2:4`) need the port list of the switch, which the auditor takes from the snapshot: the union of the lists in `configure vr <name> add ports` and `configure vr <name> delete ports` - the same rendering Admin compares with the live port list. A list that itself uses `all` or a cross-slot range, as a stacked switch may print it, leaves the port list unknown; this has not been measured against a stack. A cross-slot range then covers the ports of that list between its two ends. The expansion is meant for the supported stack size of at most 8 slots; ranges across more slots do not occur in real operation and the product does not address them (decision of 31 October 2026, the code does not enforce a slot limit). Where the snapshot carries no such list, or one of the ends is not in it, `port-policy` and `port-native` (for VLAN membership) or `port-description` (for descriptions) are `not-evaluated` with the reason `unresolved-port-list`; the run never ends in a traceback. The VR lists of a switch whose ports are spread over several virtual routers make `all` cover every port of the switch, including ports of another router.

The Admin engine loads this file through each device's `audit_policy` path. NetOps 1.0 has no supported provisioning path for that file in the Admin's private state, so this optional Admin policy workflow is unsupported in NetOps 1.0. Supported file ingress, including `audit_policy`, is planned for NetOps 1.0.x. MCP change requests cannot supply or modify a policy. Admin audits the predicted configuration before installing a safeguard, then the observed configuration before confirmation. It blocks new blocking findings, changed evidence on existing blocking findings and remaining blocking findings on the affected object under an explicit policy. It checks configured protected objects separately. Unrelated historical findings can remain.

Every new rule has positive and negative configuration fixtures and, where needed, a policy fixture. The management suite evaluates each rule in isolation; the existing platform suites retain isolated regression tests of their original rules. CLI and Admin integration tests exercise the complete catalogues.

Sources: FortiOS 7.6 CLI reference for `config firewall addrgrp` and `config system dhcp server`; Switch Engine 33.7.1 command references for `configure vlan add ports` and `configure vlan untagged-ports auto-move`. Firmware-specific execution support is documented by Admin, independently of static audit coverage.

## FortiADC certificate expiry

The live certificate check defaults to a 30-day warning window. Set
`certificate_expiry_warning_days` to an integer from 0 to 3650 in a FortiADC policy.
A value of 0 reports only expired certificates, including those expiring at collection time.
The rule converts `validto` to UTC. Every expiry at or before the collection time plus the
warning window is a finding.

The API dates can use numeric UTC offsets or timezone abbreviations. The parser treats UTC
and GMT as zero, PST/PDT as UTC−08:00/−07:00, MST/MDT as UTC−07:00/−06:00, CST/CDT as
UTC−06:00/−05:00, EST/EDT as UTC−05:00/−04:00 and CET/CEST as UTC+01:00/+02:00.
These are fixed interpretations. An appliance using CST for China Standard Time, for
example, would produce an incorrect UTC expiry. Unrecognized abbreviations leave the
certificate inventory unverified.

~~~json
{"version": 1, "platform": "fortiadc", "certificate_expiry_warning_days": 14}
~~~

Import the file with the stopped instance using `auditor import-policy --name adc-expiry --platform fortiadc`
and pass the printed path to `auditor collect --policy`. An explicit warning policy makes missing
certificate data a required coverage gap. Changing the policy changes the policy digest and follows
the [same history rules](#policy-history) as other policies.

## Policy history

Stored history for a device is bound to its operator policy digest. Changing, adding or removing that policy requires a separate store for the new policy. A run refuses before recording instead of marking findings under the old policy as gone or reusing its accepted baseline. A run for a different platform under the same tenant and device alias refuses the same way, and needs a new alias or a separate store. In NetOps 1.0, omitting `--store` uses the configured persistent store.

For FortiADC, only the required `factory-provenance-unproven` certificate gap is inherent: no export can provide this evidence. A collector visibility limitation is actionable only when it leaves a required catalogue rule unevaluated. For example, `visibility:networking` prevents evaluation of interface management access and exits 3; a limitation of `user`, which no current rule uses, can still exit 0 when all other required rules are evaluated and only the inherent factory certificate gap remains. Grant `read` for the areas required by those rules; unrelated limitations do not require broader collector rights. `coverage` describes rule evaluation, not the completeness of the export: inspect the snapshot metadata `configuration_complete` and `visibility_limitations` separately. JSON and SARIF `coverage` carry `complete`, `inherent_gaps` and `actionable_gaps` (each gap identifies its rule and reason); `evaluation_complete` remains false for either kind. Exit 0 permits inherent gaps, whereas any actionable required gap, such as a visibility limitation, an unverified access profile, missing data or unsupported identity, exits 3. Consumers must inspect `coverage`; exit 0 does not establish complete coverage or compliance. Store and query retain conservative incomplete evaluation and baseline semantics, and `auditor status` carries the same `coverage` for the last stored run. `auditor run` exit 0 and `auditor status` therefore differ deliberately for inherent gaps: the run exits 0, while `status` reports the state `incomplete` (exit 1) for the same device, because it judges the stored history conservatively. Read `coverage` to tell the two kinds of gap apart.

## Audit intent

`auditor run` and `auditor collect` accept `audit_intent` inside the JSON supplied with
`--policy`; in NetOps, `auditor import-policy` stores such a document after the same validation
for the platforms of its `--platform` option (FortiOS, FortiADC, Switch Engine, Extreme Fabric Engine (VOSS), Ruckus
([Ruckus policy](ruckus.md#netops-policy-and-coverage)), and intent-only documents for IOS, NX-OS,
EOS, Junos and Linux). FortiADC accepts standalone intent or intent combined with
its certificate-expiry policy. The FortiADC catalogue has no checks that use these intent fields.
A standalone intent document contains only the `audit_intent` key. When combined with a management
policy, the existing policy fields determine its history digest. Audits with different intents
can share the same device history.

A rule driven by the intent (for example PoE, LAG membership, DHCP snooping, storm control, unused
ports, NTP authentication or the management prefixes) reads and checks nothing when the intent does
not request it. `run` and `collect` then report it `not-evaluated` with reason `policy-not-configured`
and `required: false`: it is outside the score and does not make the evaluation incomplete. Before
1.0.18 such a rule was reported as an evaluated pass. These
passes no longer count, so for a device audited without intent the counts of evaluated rules fall
and the score can change. The Admin audit gate reads no intent and keeps
these rules evaluated as before.

On Switch Engine, `compare_saved`, `ports.<port>.poe_enabled` and `lag_members` enable the
[configuration and port intent checks](exos.md#configuration-and-port-intent).
On Linux, `ssh_root_key_login_allowed`, `ssh_password_auth_allowed`, `account_baseline`,
`sudo_nopasswd_accounts`, `ntp_servers`, `allowed_listeners` and `host_roles` are accepted only
with `--platform linux` ([Linux audit intent](linux.md#audit-intent)).

```json
{
  "audit_intent": {
    "external_aaa_required": true,
    "ntp_auth_required": true,
    "syslog_severity": "warning",
    "management_prefixes": ["192.0.2.0/24", "2001:db8::/32"],
    "trusted_dhcp_ports": ["Ethernet1/1"],
    "dhcp_snooping_vlans": [20],
    "ports": {
      "Ethernet1/1": {"role": "trunk", "native_vlan": 20, "default_vlan_allowed": false},
      "Ethernet1/2": {"role": "edge", "discovery_allowed": false, "storm_control_required": true}
    }
  }
}
```

Port roles are `edge`, `trunk` and `unused`. VLAN IDs are integers from 1 through 4094.
Severity names are `emergency`, `alert`, `critical`, `error`, `warning`, `notice`, `info`
and `debug`. Switch Engine also accepts `account_lockout_required`, an explicit list of account names.
A rule whose intent is absent is optional. When an applicable rule lacks relevant evidence, its
result is `not-evaluated` with the cause recorded in rule coverage.
