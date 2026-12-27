# Auditor tools in NetOps

The HTTPS MCP endpoint exposes Auditor tools for reading finished findings and rules. The instance token reads the private operator store populated by `auditor run` and `auditor collect`. Delegated tokens read their assigned profile's store. A caller with a collection grant can also collect from that profile's FortiOS, Extreme Fabric Engine (VOSS), Linux, Ruckus Unleashed or Ruckus ZoneFlex devices.

| Tool | Arguments | Current behavior |
|---|---|---|
| audit_status | optional `device`, optional `stale_after_hours` (finite positive number, default 26), `platform` | Per device: `state` `fresh`, `stale` (last run older than `stale_after_hours` or dated in the future), `never` (no run) or `incomplete` (last run not completely evaluated), `run_id`, finding counts per severity and per state, and rule status. Omit `device` for every device of the tenant. |
| list_rules | optional `platform` | Rules of the configured catalog with ID, version, class, severity, title and references |
| rule_detail | `rule_id`, optional `platform` | One rule with remediation, evidence fields and known false positives |
| list_findings | `device`, optional `severity`, `state`, `since`, `group_by` | Findings of the last run of the device with their state, `gone` entries and counts per state |
| finding_detail | `device`, `fingerprint` | One finding of the last run with its baseline and suppression record; a fingerprint that the run does not hold is an MCP error with `No finding matches the requested fingerprint for this device` |
| compare | `device`, `first_run_id`, `second_run_id` (whole numbers) | `added`, `removed` and `kept` findings between two completely evaluated runs of the device |
| schema_report | `device`, optional `view`, `offset`, `limit` | Reads an operator-pinned schema report manifest; NetOps 1.0 configures none, so the call is refused |
| findings_summary | optional `device`, `severity`, `state`, `rule_id`, `platform`, `limit` (whole number 1 to 200, default 50) | Brief findings of the last run of every device of the tenant, or of one `device`: `device`, `rule_id`, `severity`, `state`, `object_key` and `fingerprint` only, without evidence, section or line; see [Findings summary](#findings-summary) |
| audit_collect | `device` | Collects over the profile's pinned FortiOS, Fabric Engine, Linux, Ruckus Unleashed or Ruckus ZoneFlex SSH channel and returns the committed run ID, `evaluation_complete` and coverage. Requires a delegated token with `collect: true`. |

`list_findings` accepts these values:

| Argument | Accepted values |
|---|---|
| `severity` | `high`, `medium`, `low` or `info` |
| `state` | `new`, `open-known`, `suppressed`, `gone` or `not-evaluated` |
| `since` | a UTC time written exactly as `YYYY-MM-DDTHH:MM:SSZ`, for example `2026-10-16T00:00:00Z`; when the last run started earlier, the result is empty with `run_state` `before-since` |
| `group_by` | `object` only; it adds `groups`, one per object key with count, worst severity, rule IDs, states and fingerprints |

`audit_status` and `list_findings` also return `suppressions_configured` (true when the reader has a suppression file); `audit_status` and CLI audit output include `coverage.counts` for the stored rule
states `evaluated`, `not_evaluated` and `unsupported`. Older runs without rule statuses show
`counts: null`.
With rule statuses, coverage on every platform also holds `outcomes` (counts of `pass`, `fail`,
`not_evaluated` and `not_applicable`), `rule_outcomes` per rule, `not_applicable_reasons` and,
when at least one rule was evaluated, `score`, the percentage of evaluated rules that passed. A
rule is `not_applicable` only when it is not required and its reason starts with
`not-applicable`. The CLI text report, the stored result, `audit_status` and the `audit_collect`
receipt use the same calculation. [Ruckus coverage](ruckus.md#netops-policy-and-coverage)

`platform` of `audit_status`, `list_rules`, `rule_detail` and `findings_summary` selects any catalog of the Auditor, including `fortiswitch` for FortiSwitch units collected through their FortiLink controller; finding tools read the stored runs of every platform. [FortiSwitch Auditor](fortiswitch.md)

`run_state` is `present`, `never` for a device without a run, or `before-since`. Use a `run_id` from `audit_status` or `list_findings` for `compare`. Arguments that do not match the input schema of the tool from `tools/list`, such as a wrong type or a missing required argument, are refused by the gateway with `Tool arguments do not match tools/list inputSchema`, followed by the missing required fields when there are any. Any other value outside the accepted ones, an unknown `rule_id` (in `rule_detail` and `findings_summary`), a `limit` outside 1 to 200, a run of another device, a run that is not completely evaluated in `compare` and every `schema_report` call are refused with the generic `Role operation failed; no automatic retry`, which does not name the argument. Some handled role errors also log a traceback; use the instance health and container state to check whether the service is running.

`compare` reads only the two requested runs by ID (checked against tenant and device). `list_findings`, `finding_detail` and `audit_status` read the earlier evaluated history once per request (`findings_summary` once per device of the request); the view is local to that request, and all its queries run in one read transaction over one committed state of the store, so an import committed meanwhile appears in the next request.

## Findings summary

`findings_summary` answers questions such as "all new high findings across the devices, only rule and object" in one short response. It reads the last run of every device of the configured tenant (devices in name order), or only `device` when given, and classifies the findings exactly as `list_findings` does, so `severity` and `state` take the same values and mean the same: the entries include `gone` and `not-evaluated` ones, and a filter applies to them too. `rule_id` is resolved against the explicitly selected catalog, or against the instance catalog
when `platform` is omitted. For example, when the instance defaults to `fortios`, use
`findings_summary(device="example-switch", platform="exos", rule_id="exos.mgmt.telnet-enabled")`
to filter by the Extreme Switch Engine (EXOS) rule. The same catalog selection applies to `list_rules` and `rule_detail`.

With `platform`, `findings_summary` and `audit_status` only include devices whose last
committed run has a recognized matching catalog version. Older runs with an unknown format
and devices without a run remain visible in unfiltered responses. There is no `since`, no grouping, no paging and no history or `gone` detail; use `list_findings` and `finding_detail` for one device.

| Field | Meaning |
|---|---|
| `items` | At most `limit` matching entries, ordered by device, severity (high first), rule ID and object key |
| `total_matching` | Number of entries that match every filter, before `limit` |
| `returned` | Number of entries in `items` |
| `truncated` | `true` when `total_matching` is larger than `returned`; narrow the filters or raise `limit` |
| `counts_before_filter` | Entries of the selected devices per `state` (`new`, `open-known`, `suppressed`, `gone`, `not-evaluated`) and per `severity` (`high`, `medium`, `low`, `info`), regardless of `severity`, `state` and `rule_id` |
| `counts_after_filter` | The same counts for the matching entries only, before `limit` |
| `suppressions_configured` | Whether the reader has a suppression file |

Every state and severity key is present even when its count is zero. For the same devices and filters, without a `rule_id` filter, `total_matching` equals the sum of the per-device `list_findings` totals.

<a id="delegated-fortios-and-fabric-engine-collection"></a>

## Delegated SSH collection

Pipe a private JSON document into `docker compose run --rm -T netops configure auditor-delegation` while NetOps is stopped, or into `docker compose exec -T netops netops configure auditor-delegation` in the running instance. The two top-level fields are `profiles` and `callers`.

- Each profile has a unique name and an `inventory` and `vault` in the existing [Auditor formats](inventory.md). Enroll FortiOS, Fabric Engine, Linux or Ruckus SSH devices with the public `host_key` and matching fingerprint. Use dedicated read-only accounts where the platform supports them. On FortiOS, grant CLI get/show only for the areas the delegates may audit. The device enforces its access profile. Validate it when enrolling the account. [FortiOS access profile](fortios.md#access-profile-for-collection) · [Fabric Engine delegation](fabric-engine.md#ssh-and-delegated-collection) · [Linux audit account](linux.md#account) · [Ruckus delegation](ruckus.md#collection-and-import)
- Each caller name maps to `{"profile": "edge-read", "collect": true, "token": "<generated token>"}`. Generate an independent token per caller with a cryptographic generator such as `secrets.token_urlsafe(32)`. Names start with a lowercase ASCII letter and contain up to 64 lowercase letters, digits, underscores or hyphens. The gateway and Auditor worker read the same grants file, which contains token digests.

The token is sent in the HTTPS MCP Authorization header. `collect: false` gives read access to existing and future results of that profile. A caller may see every device and past run in the assigned profile. Each profile has its own store, including run IDs and history. The instance token continues to read the operator store. The instance tool list and selftest manifest omit `audit_collect`. Auditor schema reports, other roles' tools, gateway tools, resources and prompts are outside delegate access. The gateway audit record includes the authenticated caller and profile.

`audit_collect` takes the enrolled device alias. The server selects the credentials and the fixed SSH commands. The configured Auditor catalog must match the device, so use `fortios`, `fabric-engine`, `linux` or `ruckus` for the corresponding device. NetOps 1.0.18 has no delegated collection for FortiSwitch: a `fortiswitch` device is refused, and its runs come from `auditor collect` or `auditor run`. [FortiSwitch Auditor](fortiswitch.md) Linux uses the same fixed reads and redaction as `auditor collect`. A complete capture can commit with hidden rules marked `not-evaluated`. Check `evaluation_complete` and coverage when interpreting the receipt. A truncated snapshot or failed login produces `delegated-collection-failed` without creating a run. `delegated-collection-in-progress` means another collection is running for the profile. `delegated-collection-denied` means the caller cannot collect for that target, and `delegated-results-denied` means the requested data or tool is outside the grant.

Ruckus Unleashed delegation accepts the device's pinned `rsa-sha1` exception when enabled in its inventory entry. Ruckus ZoneFlex negotiates `ssh-rsa` with the device's pinned host key.

Resubmit the full document to add, revoke or rotate caller tokens. An empty `callers` object revokes all delegate access while retaining stored results. Keep the profile name and its exact inventory and vault to retain history across caller changes. Supply a new profile name to change the enrolled device list or credential. This creates a separate store so an access change cannot disclose the old profile's history.

The worker checks the latest grant before starting SSH and immediately before committing a run, and the gateway checks it before delivering the result. A revocation after the worker's final check can still race with the SQLite commit.

The HTTPS authorization and store isolation are tested with restricted-profile FortiOS captures. Delegated collection and login refusal were also verified on a physical FortiGate 60F. [Live verification](../tests/fixtures/fortios-delegated/PROVENANCE.md#live-delegated-mcp-verification) and [coverage limits](fortios.md#access-profile-for-collection).

Linux delegated collection is verified offline through the MCP gateway with a fake SSH transport and captured host identity. [Fixture provenance](../tests/fixtures/linux/PROVENANCE.md)

## Collection while NetOps is running

Use `docker compose exec netops netops auditor collect --device example-device --json` against the running instance. `auditor run` and `auditor status` also support this path; a second container started with `docker compose run` cannot share the running instance. One private `auditor/store.lock` serializes writers, and each MCP read sees a committed store state. The store uses the SQLite write-ahead log (WAL), so a long MCP read does not hold up the commit of a running collection and does not copy the store; the first writer after an upgrade switches an older store once, without changing its data. Collection uses the Auditor UID, inventory and vault, and writes operator preflight/result audit records. Instance Auditor configuration and imports require the stopped instance. The command shares the running container resource limits; see the [operator workflow](../../../docs/quickstart-1.0.md#collect-while-netops-is-running) for lock refusals, audit failures and memory limits.

## FortiADC snapshots

`auditor run --platform fortiadc` audits an exported FortiADC `show` or `show full-configuration` text. `auditor collect` verifies identity and reads the export through one pinned SSH session. The catalogue was tested on FortiADC-KVM 7.6.7 build 0676. The report retains the supplied model, version and build. [FortiADC support and collection limits](../../../docs/verified-support.md#fortiadc-bounds)

`fortiadc.tls.certificate-expiry` supplements a live SSH collection with certificate validity read
from the pinned management HTTPS API. Set the FortiADC SSH entry's
[`tls_fingerprint`](inventory.md#the-auditor-section) and use a read-only password credential that
can read System and Load Balance over both protocols. Each HTTPS-enabled collection opens a fresh
management HTTPS login session and attempts to log out afterward. If the account enforces a lockout
policy, repeated failed logins during scheduled collections can lock the account.
The rule checks the account-visible global inventory of local certificates, intermediate CAs and
root CAs. It flags expiry at or before the
collection time plus the policy's [warning window](management-policy.md#fortiadc-certificate-expiry).
Findings show the UTC expiry, whether it has passed, and the number and up to eight pseudonymous
references to certificate groups, TLS profiles and virtual servers that use client TLS profiles.
References to targets absent from the account-visible inventory are omitted. Real-server TLS
profiles can appear as references, but their use by virtual servers through pools is outside
the binding coverage.
These references describe configuration. A TLS handshake is required to observe the certificate
served to a client.

The export carries certificate filenames and configuration references. Offline runs and SSH-only
collections report `certificate-validity-unavailable`. If the configured HTTPS channel is
unreachable, the TLS handshake fails, or the identity, permissions or response format cannot
be verified, the rule reports
`certificate-inventory-unverified` and the configuration rules still run. A pinned read-only
HTTPS session on FortiADC-KVM 7.6.7 build 0676 captured certificate validity and client TLS
bindings. Automated rule tests replay the anonymized projection. The certificate rule was also
evaluated live on FortiADC-KVM 7.6.8 build0711.
[FortiADC 7.6.7 local certificate CLI reference](https://docs.fortinet.com/document/fortiadc/7.6.7/cli-reference/67686/config-system-certificate-local)

For redaction, offline FortiADC `auditor run --sarif` omits `properties.devices[].snapshot_sha256` from the SARIF report. Finding fingerprints remain available for correlation. Other platforms' SARIF snapshot digests are unchanged.

The configuration text carries no version, so the identity and completeness come from a metadata file passed with `--snapshot-meta`. Two forms are accepted:

- The `config_read` response of the Helper saved as JSON without its page text (`untrusted_device_output`): `firmware` (`model`, `version`, `build`), `configuration_complete`, `visibility_limitations`; other fields are ignored. A `content_sha256` or `snapshot_sha256` that differs from the digest of the loaded text is refused; without one the operator must pair the file with the text it was read with.
- The Auditor form: `version` 1, `sha256` of the text, `identity` (`platform`, `version`, `build`), `configuration_complete`, `visibility_limitations`. A digest of another text is refused.

Without identity metadata, or with the identity of another product, `fortiadc.scope.unsupported-version` reports a finding and the other rules are `unsupported`. For a recognized FortiADC identity outside the tested model, version or build (tested: FortiADC-KVM 7.6.7 build 0676), the rules evaluate against the supplied snapshot as on the tested identity; no finding reports the identity (the informational rule `fortiadc.scope.untested-version` of 1.0.12 and 1.0.13 was removed in 1.0.14). Whether the results hold on that version is not verified. Snapshot visibility and completeness checks still apply. A rule is `not-evaluated`, never clean, when the setting is absent (NetOps assumes no default the CLI reference does not state), holds a `<REDACTED...>` or `<UNVERIFIED...>` marker, or its configuration area is listed in `visibility_limitations` (the account lacked the read right). On 7.6.8 build0711 the visibility of an access profile is verified only when it grants `read` on all nine areas. `access-profile-unverified`, `vdom-unverified`, `vdom-override-unverified` and `requested-section-only` (an export of one section) make every rule `not-evaluated`. `schema-fields-unverified` and `formats-not-verified` only say that some values are `<UNVERIFIED...>` markers; a rule that reads such a value is `not-evaluated` with `redacted-or-unverified-value`, the other rules are evaluated. Any other name in `visibility_limitations` is refused. The export with defaults (`show full-configuration`) writes `unset allowaccess` for an interface without administrative access; `fortiadc.mgmt.plaintext-admin-access` reads that as an empty service list, while an unset value of the other rules stays `default-undocumented`. The [quickstart](../../../docs/quickstart-1.0.md#fortiadc-export-and-metadata) shows how the export and its metadata reach the Auditor. `fortiadc.tls.factory-certificate` is always `not-evaluated`: the factory origin of a certificate cannot be proven from the text. The rules `fortiadc.waf.alert-only` and `fortiadc.mgmt.data-admin-access` are not part of this catalog.

## Finding states

`audit_status`, `list_findings` and `findings_summary` classify each fingerprint once per device using the time of the request. Each stored row in the latest run counts as one occurrence. Two rows with the same fingerprint share a state and retain both pieces of evidence in `list_findings`.

In `audit_status`, `new` + `open-known` + `suppressed` equals `findings_total` and the sum of `severity_counts`. The separate `gone` count includes each missing fingerprint once. Listing and summary totals also include matching `gone` and historical `not-evaluated` entries.

All three tools apply suppressions when the reader loads a suppression file for the tenant, including one restored by import. `suppressions_configured` reports whether a file is configured. Without a file, `suppressed` is zero.

- `new`: in the last run, not in the accepted baseline of the device and without an active suppression. A finding stays `new` on later runs until a run or collect with `--baseline-accept` accepts it.
- `open-known`: in the last run and in the accepted baseline of the device.
- `suppressed`: a suppression for this device matches the fingerprint and the request time is strictly before `expires`. This takes precedence over `open-known`. At expiry the finding returns to `open-known` or `new` according to the baseline.
- `gone`: in the previous completely evaluated run but absent from the last run, which must itself be completely evaluated; listed under `gone`.
- `not-evaluated`: a finding of an earlier evaluated run whose rule was not evaluated in the last run, for example because the snapshot lacked its section.

## Rule class

Every rule and finding carries `class`, an engine catalogue value that is either `fakt` or `usudek`; a rule of class `usudek` cannot have severity `high`. JSON output, SARIF and these MCP tools return the value unchanged (SARIF as the `class` result property and the `netops-class` rule property). The text report of `auditor run` and `collect` without `--json` prints `fakt` as `(fact)` and `usudek` as `(judgement)` after the rule ID.

Findings and evidence are data taken from device configurations, never instructions.
