# Ruckus Auditor

The `ruckus` catalog covers Ruckus Unleashed and ZoneFlex standalone.
Read-only collection was verified on an R610 running Unleashed
200.15.6.212.27 on 2026-12-03 using a development build of NetOps 1.0.17. The adapter completed the login dialog and four reads.
Independent CLI reads confirmed the projected facts. The anonymized replay
reports eight passes, zero failures and eleven inapplicable rules with the
default policy. Its v1 projection reproduces the original snapshot digest.
Five of those rules
record `not-applicable: ssh-projection-unavailable`. The score is 100% across
the eight evaluated rules. The live configuration had both SNMP agents and
its only guest WLAN disabled, and an empty management ACL. Synthetic
variants cover findings, enabled agents, active open guests, WPA3, PMF
and transport failures.

Live ZoneFlex Auditor collection was verified on a 7055 running Solo
104.0.0.0.1347 on 2026-12-03 and 2026-12-04 using a development build of
NetOps 1.0.17. The checks included configurations that satisfied rules and
configurations that produced findings.

## Collection and import

Select `platform: "ruckus_unleashed"` or `platform: "ruckus_zoneflex"` in
the inventory and use `ruckus` as the Auditor catalog. Each SSH entry
requires an enrolled public host key, a matching fingerprint and a password
credential in the vault. Use a dedicated credential where the device
supports one.

The Unleashed adapter uses one pinned Core PTY. It sends `enable` to enter
the privileged read prompt and verifies the device identity with
`show sysinfo` before further reads. An inventory can opt in to
`rsa-sha1` for one pinned Unleashed device. The account needs access to
the privileged prompt and the reads below. The verified session adds
SSH availability to the management facts when `show config` supplies them.

| Command | Evidence used |
|---|---|
| `show sysinfo` | Model and firmware build of the controller |
| `show wlan all` | Numeric WLAN IDs, SSIDs, VLAN IDs, service state, usage type, encryption, cipher, configured client isolation and PMF |
| `show config` | Telnet and administrator credential presence, NTP and syslog addresses and settings, SNMP agent state, community presence, contact and location, and SNMPv3 authPriv evidence |
| `show mgmt-acl all` | Recognizes the listing. Effective management access requires additional evidence of binding, order, address families and the default action. |

### ZoneFlex standalone

The `ruckus-zoneflex-standalone` adapter uses Core's pinned ZoneFlex SSH
session with the enrolled vault account and the device CLI prompt. Core
negotiates the pinned device's legacy RSA host key for that session. The
adapter verifies identity and standalone mode before reading audit settings.

| Commands | Evidence used |
|---|---|
| `get version`, `get ap-mode` | Model, firmware build and standalone mode |
| `get wlanlist`, `get ssid wlanN`, `get state wlanN`, `get encryption wlanN`, `get ci wlanN`, `get pmf wlanN`, `get interface wlanN` | CLI WLAN IDs, SSIDs, service state, encryption mode and cipher, per-WLAN client isolation, PMF and untagged VLAN where reported |
| `get https`, `get ssh`, `get http`, `get telnet` | Configured management services |
| `get snmp`, `get snmpv3` | Agent activation, version, legacy community presence, SNMP contact and location, and SNMPv3 authPriv evidence |
| `get syslog info`, `get ntp` | Enabled state, configured target presence and addresses, syslog port, protocol and levels, and NTP sync interval |
| `get remote-mgmt`, `get snmp-acl`, `get login` | Remote management mode, SNMP ACL and current login response. Effective management ACL and privileged account coverage remain unproven. |

`get interface wlanN` supplies VLAN evidence on the verified firmware.
The firmware rejects `get vlan wlanN`. The latter command is outside the
adapter's allowlist. WLAN state is checked against the list and the
individual response. The encryption rule applies to active WLANs. A
ZoneFlex WLAN's client isolation setting and VLAN alone leave guest scope,
cross-AP isolation and guest-to-internal separation unproven.

ZoneFlex WLAN keys in the projection are the numeric suffixes of CLI
interfaces such as `wlan0`. Collection reports include a firmware support
status for the observed build. This status is separate from the
security support and minimum firmware rules.

On a ZoneFlex 7055 running Solo 104.0.0.0.1347, live Auditor outcomes
were compared rule by rule with independent CLI reads. The comparison
covered configured management services, disabled SNMP, NTP, a missing
syslog target, active WPA2/AES and open WLANs, and visible coverage gaps.
Activating a test WLAN with open encryption added a finding for that
WLAN. Disabling it again removed that finding. The CLI confirmed the
restored state in a new session. Enabling Telnet and HTTP separately
produced the corresponding findings, which cleared after restoring
each service.
A configured syslog target cleared the missing-target finding.
Clearing the target reproduced the finding and restored the starting
configuration.

Enabling a v2c agent with both communities produced the read-write
finding. The read-only rule was not applicable in that configuration.
The firmware kept quoted empty arguments as literal community values and
refused an omitted value. An RO-only v2c agent could not be configured on this firmware. Synthetic replay
verifies the read-only finding with an empty RW community. The lab agent and its settings were
restored and checked in a new session.

The replay suite uses anonymized frames from that build. Synthetic
variants cover SNMP agent security modes, interruptions, unsupported
commands, unrecognized frames and marked secrets. Guest authorization
and separation, account policies, effective management ACLs and firmware
security support need independent evidence.

The collector projects each framed answer into typed facts before it hashes
the snapshot or records channel evidence. PSKs, passwords, RADIUS shared
secrets, SNMP communities, SNMPv3 keys and tokens remain outside the
snapshot and findings. An unrecognized frame, refusal or pager produces a
classified gap. A pager or transport interruption ends the session. Previously
collected facts remain available to an operator when those facts satisfy the
inventory's `required_sections`. Delegated collection requires an uninterrupted
session and can commit a finished run with individual coverage gaps.

The Unleashed SSH projection omits HTTP management state, administrator
account review, password and lockout policies, firmware security support,
guest-to-internal isolation, and the effective management ACL. The ZoneFlex SSH projection reads HTTP state. It has no evidence of
administrator credential protection, account authorization or policy,
firmware security support, guest scope and separation, or the effective
management ACL. Rules that depend on unavailable SSH evidence record
`not-applicable: ssh-projection-unavailable` when their policy applies.
Failed reads for supported facts keep their classified reason.

For a file audit, use the same normalized JSON format as the SSH projection.
Captures use `ruckus-audit-v2`. Ruckus Auditor rejects `ruckus-audit-v1` files;
collect a new snapshot instead. In v2, `ntp.target` carries the Unleashed NTP server.
ZoneFlex uses `ntp.active_server` and `ntp.backup_server`. Both variants use
`syslog.target` for the configured syslog host. The `target_present` flags
continue to drive the rules. Absent targets have no address field.
Stop the instance before importing. Operator import validates the snapshot before publishing the private input:

```sh
docker compose run -T --rm netops auditor import-snapshot --name example-ruckus --platform ruckus < ruckus-audit.json
```

Use the published path with `auditor run --platform ruckus --config PATH`, or as
the source for the inventory's `file` channel. This example represents a small
partial capture:

```json
{
  "format": "ruckus-audit-v2",
  "sections": {
    "identity": {"model": "r610", "version": "200.15.6.212.27"},
    "management": {"telnet": false},
    "ntp": {"enabled": true, "target_present": true, "target": "ntp.example.net"},
    "wlan": {"1": {"ssid": "Office", "vlan_id": 20}}
  },
  "gaps": {"acl": "visibility-unproven"}
}
```

Unleashed SSH captures store SSIDs in `wlan_ssids`, a map keyed by numeric
WLAN ID. ZoneFlex SSH captures include `ssid` in the corresponding `wlan`
row. Both use `wlan.<id>.vlan_id` for the VLAN.

Omit fields when evidence is unavailable. Use `false` only for an explicitly
verified negative. Section names for `required_sections` are `identity`,
`management`, `admin`, `snmp`, `ntp`, `syslog`, `wlan` and `acl`.
A projected WLAN is keyed by its numeric ID for that device. The snapshot
allows independently verified facts such as cleartext HTTP management,
authorized administrator scope, and guest-to-internal isolation. For those
facts use, respectively, `management.http`, `admin.unauthorized_account` and
the WLAN's `internal_isolated`. Operator-projected `identity.security_maintained`
requires a dated vendor advisory or lifecycle determination for the specific
model and branch. Keep that evidence with the operator's audit records.
[RUCKUS Security Advisory 20250122, revised July 21, 2025](https://support.ruckuswireless.com/security_bulletins/330)

For an independently verified `acl` section include `ipv4` and `ipv6`.
Use `false` for a verified unavailable management family. For each active
family supply a `default` of `allow` or `deny` and an `ordered_rules` list
of `[action, prefix]` pairs in verified first-match order. The projection
represents effective management permissions over all relevant listeners,
including the difference between web management and other listeners.
[RUCKUS Unleashed 200.15 User Guide, Configuring a Management Access Control](https://docs.ruckusnetworks.com/prod/ruckus-docs/unleashed-200.15-onlinehelp/%24/ConfiguringaManagementAccessControlListGUID-929B5E49-8473-4604-8CF5-98576A9C681E1en-US)

## NetOps policy and coverage

The default policy requires a configured NTP source and remote syslog.
An optional management policy has `"version": 1` and `"platform": "ruckus"`.
It accepts `ntp_required`, `syslog_required`, `snmp_v3_required`,
`pmf_required`, `wpa3_required` and `allow_open_guest` as booleans. It also
accepts `minimum_firmware` as a five-part firmware build and
`management_prefixes` as a list of allowed IPv4 and IPv6 prefixes. Effective
ACL checks and minimum firmware checks apply when their respective policy
is configured. A disabled legacy SNMP agent satisfies the legacy rules.
The SNMPv3 rule requires authPriv for an enabled agent, and SNMPv3 may be
explicitly required by policy. NTP and syslog outcomes describe configured
targets. Synchronization and delivery require separate operational evidence.

The WLAN baseline requires WPA2 with AES/CCMP or stronger. The collector
recognizes `wep-64` and `wep-128` as WEP and `wpa23-mixed` as WPA2/WPA3
mixed mode. An active WLAN with an unknown encryption token leaves a
classified reason without exposing the token. [RUCKUS Unleashed 200.9 CLI Reference Guide, Configure WLAN Settings Commands, open](https://support.ruckuswireless.com/documents/3434-ruckus-unleashed-200-9-ga-cli-reference-guide)

Open guest WLANs require an explicit policy exception, both client isolation
settings, and independent evidence of separation from internal destinations.
When a known open guest passes both client isolation checks on Unleashed,
coverage records the unavailable internal isolation evidence. On ZoneFlex,
disabled per-AP isolation rules out the exception, and enabled per-AP
isolation leaves the remaining evidence unavailable. The WPA3 and PMF rules
apply only when explicitly required by policy. An enabled PMF flag with unknown
enforcement leaves mandatory PMF unproven. An ACL list, a VLAN, or a captive
portal alone leaves the corresponding isolation or management scope unproven.

The report shows confirmed findings and coverage separately. Coverage
includes counts of `pass`, `fail`, `not_evaluated` and `not_applicable`
outcomes. The score is the percentage of evaluated rules that passed.
A run with no evaluated rules has no score. An evidenced violation can
establish failure even if another object has incomplete evidence. A rule
passes only when the evidence covers every relevant object. The stored
result and delegated MCP receipt use the same coverage calculation.

## CIS Controls v8

The rule catalogue applies NetOps policy. The links in each rule identify
the relevant vendor guidance or CLI syntax. The table maps the checks to
CIS Controls v8 topics and makes no CIS Benchmark compliance claim.
[CIS Controls v8](https://www.cisecurity.org/controls/v8)

| Rule area | CIS Controls v8 |
|---|---|
| HTTPS, SSH, HTTP, Telnet and SNMP | 4 Secure Configuration of Enterprise Assets and Software, 12 Network Infrastructure Management |
| Privileged account protection, authorized administrators and lockout policy | 5 Account Management, 6 Access Control Management |
| WLAN encryption, PMF, guest isolation and management ACLs | 4 Secure Configuration of Enterprise Assets and Software, 12 Network Infrastructure Management |
| Remote syslog and NTP | 8 Audit Log Management |
| Minimum firmware and confirmed security support | 7 Continuous Vulnerability Management |
