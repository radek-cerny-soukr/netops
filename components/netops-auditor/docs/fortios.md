# FortiOS audit

Use an enrolled, pinned SSH host key for collection. The Auditor reads the configuration and
the effective values needed for its rules in one SSH session. It also accepts an offline export
and supports the existing pinned HTTPS backup channel. The recorded SSH snapshot hash comes
from the original configuration read. The collector handles console pagination in the session.

FortiOS can return the same section headers to administrators with different privileges. A
visible `super_admin` object is evidence for the administrator table in that scope. A restricted
administrator may only see its own entry. The administrator checks report
`admin-visibility-unproven` when an observed table does not establish coverage. Safeguard
checks can report individual visible objects while recording a coverage gap.
When an administrator's `accprofile` differs between the snapshot and either targeted
`system admin` readback, the affected administrator rules report `admin-profile-mismatch`.
This check is verified only with fixtures. A physical test is pending.

| Check | Evidence |
|---|---|
| SSH v1 | `system global admin-ssh-v1`, plus a live configuration interface with `allowaccess ssh` and administrative status up |
| External login | `system admin` remote authentication, `user group` membership and a configured RADIUS, TACACS+ or LDAP endpoint, with `external_aaa_required` |
| SNMPv3 | Enabled SNMP and an enabled user with a security level below `auth-priv` |
| NTP authentication | Active custom entries under `system ntp/ntpserver`, with `ntp_auth_required`. FortiGuard sources use a separate branch. |
| Syslog severity | Effective filter severity on each configured active syslog destination, with `syslog_severity` |
| Unused physical port | Physical interface administratively up, with an explicit `ports` declaration of `role: unused` |

Missing permissions, unresolved effective values, and mismatched table readbacks can leave a
rule unevaluated. Secret values stay out of finding evidence. The checks assess configured
settings. The existing global and VDOM scope gates remain in effect.

FortiOS can omit default-valued fields and empty tables from `show` and HTTPS backups.
Auditor uses the FortiOS 7.6 defaults for covered sections. A live section with unproven
visibility, an explicit refusal, or a mismatched readback retains its coverage gap.
A full readback of a RADIUS, TACACS+ or LDAP table must contain the table's `config ... end`
frame, which FortiOS 7.6.8 returns even for an empty table. A successful answer without it,
including an empty (0-byte) answer, marks the table `truncated`. The external login rule then
stays `not-evaluated` with that reason instead of reporting a missing server endpoint.
For NTP, the downloadable CLI schema lists `ntpsync disable` as its parameter default;
the FortiGate 60F 7.6.8 readback verifies the FortiGuard baseline used here
(`ntpsync enable`, `type fortiguard`, `authentication disable`).

## Access profile for collection

Auditor needs a FortiOS administrator with `cli-get` and `cli-show` and an access profile
that grants `read` to the tables its rules use. It sends no configuration command. The profile
determines the coverage:

| Access profile | Coverage |
|---|---|
| `super_admin` | All rules. The administrator table shows the `super_admin` accounts that establish its visibility. |
| Custom profile with `read` for every group | All rules except the administrator table. FortiOS shows such an account only its own administrator entry. `fortios.mgmt.default-admin-account`, `fortios.mgmt.admin-no-trusthost` and `fortios.aaa.external-login` report `admin-visibility-unproven`, and `fortios.mgmt.netops-safeguard-leftover` reports `visibility-unproven`. |
| Custom profile without some groups | The rules whose tables the profile withholds report `not-evaluated` with `permission-denied` or `command-rejected` (see below). The other rules are evaluated. |

One restricted profile was tested. It withheld `secfabgrp`, `authgrp`, `loggrp` and the
`sysgrp` administrator permission at the same time and kept `read` for the other groups. The
following table is the result of that combination. It does not show which of the withheld
permissions hides which table, because no permission was withheld on its own.

| Withheld together | Tables refused | Rules reported `not-evaluated` |
|---|---|---|
| `secfabgrp`, `authgrp`, `loggrp` and the `sysgrp` administrator permission | `system admin`, `system accprofile`, `system api-user`, `system automation-*`, `user group`, `user radius`, `user tacacs+`, `user ldap`, `log syslogd*`, `log eventfilter`, `log fortianalyzer setting` | `fortios.mgmt.default-admin-account`, `fortios.mgmt.admin-no-trusthost`, `fortios.aaa.external-login`, `fortios.mgmt.netops-safeguard-leftover`, `fortios.auth.ldap-without-tls`, `fortios.logging.no-syslog-target`, `fortios.logging.syslog-level`, `fortios.logging.event-disabled`, `fortios.logging.faz-unencrypted` |

`show` omits the tables that the access profile withholds without an error. Auditor therefore
reads each rule's primary table separately in the same SSH session:

- Sections with targeted readbacks use `show full-configuration <table>`. Auditor compares the
  object structure and field presence with the same table in `show`. A full readback can
  include default fields omitted by `show`. Missing objects or fields and invalid framing
  produce `truncated`, with documented empty-table cases such as an absent default-only
  section accepted when the original snapshot permits it. The administrator comparison
  separately reports `admin-profile-mismatch` when `accprofile` differs.
- Other primary tables use `show <table> | grep -c config`, which returns only a line count.
  The probe checks only that the session may read the table. It does not check that `show`
  contains the table or that the table is complete. A refused probe or a reply other than a
  positive number is a gap. A table that is missing from `show` although its probe succeeded is
  evaluated as on an offline snapshot: each rule applies its own handling of an absent table.
- Models without SSL VPN refuse `vpn ssl settings` for every profile. For
  `fortios.vpn.ssl-legacy-tls`, Auditor therefore probes the IPsec phase 1 table, which belongs
  to the same `vpngrp` permission. That probe does not read the SSL VPN settings.

A rule whose targeted readback or probe is refused or incomplete reports `not-evaluated` with
that reason and draws no conclusion from that table. Such a required rule leaves the run with
exit code 3. The collection continues.

FortiOS 7.6.8 answers a table outside the access profile with `command parse error before '<word>'`
and `Command fail. Return code -61`. It gives the same answer for a path the model does not
have, for example `vpn ssl settings` on a FortiGate 60F. The reply therefore does not name the
cause. Auditor records a refused read as `incomplete` with `command-rejected`. It records
`hidden` with `permission-denied` only when `get system status` reports a model, version and
build on which a `super_admin` session read that path. The only such release is FortiGate 60F,
FortiOS 7.6.8 build 3744, for every table Auditor reads.

The profile rows were verified with Auditor collection on a physical FortiGate 60F running
FortiOS 7.6.8. Withholding a single permission group was not tested.

## CLI references

| Rule | Source |
|---|---|
| SSH v1 | [FortiOS system global](https://docs.fortinet.com/document/fortigate/7.6.0/cli-reference/339914554/config-system-global) and [system interface](https://docs.fortinet.com/document/fortigate/7.6.3/cli-reference/317104469/config-system-interface) |
| External admin login | [FortiOS system admin](https://docs.fortinet.com/document/fortigate/7.6.3/cli-reference/390485493/config-system-admin), [remote authentication for administrators](https://docs.fortinet.com/document/fortigate/7.6.6/administration-guide/766272/remote-authentication-for-administrators) and [TACACS+ servers](https://docs.fortinet.com/document/fortigate/7.4.4/administration-guide/864014) |
| SNMPv3 | [FortiOS system snmp sysinfo](https://docs.fortinet.com/document/fortigate/7.6.4/cli-reference/195798379/config-system-snmp-sysinfo) and [system snmp user](https://docs.fortinet.com/document/fortigate/7.6.6/cli-reference/292257317/config-system-snmp-user) |
| NTP authentication | [FortiOS system ntp](https://docs.fortinet.com/document/fortigate/7.6.3/cli-reference/105110478/config-system-ntp). The key is a placeholder. |
| Syslog severity | [FortiOS log syslogd filter](https://docs.fortinet.com/document/fortigate/7.6.6/cli-reference/273422104/config-log-syslogd-filter) and [syslog setting](https://docs.fortinet.com/document/fortigate/7.6.6/cli-reference/141516630/config-log-syslogd-setting) |
| Unused physical port | [FortiOS system interface](https://docs.fortinet.com/document/fortigate/7.6.3/cli-reference/317104469/config-system-interface) |
