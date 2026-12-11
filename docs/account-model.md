# Device accounts and roles

NetOps has three roles that reach devices: Helper reads, Auditor collects configuration and Admin changes it. Each role uses its own device account. This page explains which account each role needs and why the account matters as much as NetOps itself. The exact access profiles are in [Accounts and least privilege](../components/netops-helper/docs/read-only-accounts.md).

A `super_admin` account for every role makes NetOps work, but it is not the recommended way: it has full rights on the device, it removes the separation between reading and changing, and a leaked key or password then acts with every permission of the device. Use a dedicated read-only account for Helper and a separate account for Admin changes.

## The MCP endpoint is not a CLI firewall

NetOps limits what it sends. The MCP scope, the fixed query catalogue, typed parameters, enrolled destinations, egress rules and the pinned host key decide which commands a role issues to which device. They do not change what the device account is allowed to do. If the credential leaks, or a defect lets an unexpected command through, the device enforces only the permissions of that account.

Security therefore comes from two independent layers:

- **NetOps:** catalogue, scope, egress, host-key pin, audit.
- **The device or its AAA service:** the account's role or access profile, `trusthost` or an equivalent source restriction, and a log of authentication and command authorization.

Neither layer replaces the other. A role label such as read-only or `super_admin` is an operator choice recorded in the inventory; NetOps cannot prove what the device enforces. Test the deployed account on the device itself.

## Summary

| Role | Device account | Why | Enforced by NetOps |
|---|---|---|---|
| Helper, catalogue reads | dedicated read-only account with the smallest role that runs the enabled queries | Helper only reads; a read-only account limits the damage of a leaked credential | `account_role: "read-only"` is required, except the `admin-bounded` platform exception; remote enforcement is not proved |
| Helper, opt-in `config_read` / `config_diff` (FortiOS) | the same read-only account, with CLI show allowed | the capture runs `show` | the opt-in `config_access` field |
| Helper, opt-in configuration tools on Extreme Switch Engine (EXOS) | administrator enrolled for configuration only | Switch Engine requires administrator privilege for `show configuration` | `admin-bounded` with an empty query list and explicit `config_access` |
| Auditor, FortiOS SSH collection | `super_admin` administrator restricted by `trusthost` | only `super_admin` sees every administrator, API user and access profile in `show` | no; the boundary is the fixed command table and the pinned host key |
| Auditor, delegated FortiOS, Extreme Fabric Engine (VOSS), Linux or Ruckus SSH collection | dedicated read-only account where available (FortiOS delegated access profile, Fabric Engine `ro`, or an unprivileged Linux account with the fixed sudoers entry); Unleashed uses a password account with the privileged read prompt; ZoneFlex standalone uses its single built-in `super` account | the device controls which configuration the delegated run can evaluate | separate HTTPS grants, profile-owned inventory and vault, fixed read commands, pinned host keys and a private result store |
| Auditor, Switch Engine collection | administrator | full Switch Engine configuration needs administrator privilege | no |
| Auditor, FortiSwitch collection through the FortiLink controller | dedicated read-only FortiOS account on the controller: `wifi`, `sysgrp` and `netgrp` read, CLI get, show and diagnose, no CLI execute, `trusthost` to the collector | the configuration rules need only `show`; the switch build and operational state need the five fixed `diagnose` reads | no; the boundary is the fixed allowlist for one serial and the controller's pinned host key |
| Admin, write | a dedicated administrator for the enrolled operations; on FortiOS 8.0.1 and later it must be `super_admin` with a password credential, because configuration changes and the enrollment self-test use the webhook safeguard and the runtime clears run only on an enrolled device; on FortiADC a system administrator (health precheck) | Admin changes configuration | FortiOS 8.0.1 and later: yes, `super_admin` and the password credential are checked before any write that uses the webhook safeguard |
| Admin, check | an account that reads the device in an independent session | verify identity and read back changes independently | separate check and write credentials are required except on Ruckus Unleashed and Ruckus ZoneFlex standalone; ZoneFlex uses a new session with the built-in `super` account |

## Helper

Use a dedicated Helper identity where the device supports one. Keep it separate from Admin, Auditor, backup and human accounts. ZoneFlex standalone uses its single built-in `super` account. The measured access profiles of every role on FortiOS and FortiADC, the device answers without each right, and the general requirements are in [Accounts and least privilege](../components/netops-helper/docs/read-only-accounts.md); this page only explains the model.

Two levels of read access exist:

- **Minimum read-only account.** Allows the enabled catalogue queries and nothing more. On FortiOS the catalogue uses `get` and `diagnose` (`cli-get`, `cli-diagnose`); three reads and the diagnostics also use `execute` (`cli-exec`). The catalogue sends no `show`, so leave `cli-show` disabled; with `cli-show enable` a bare `show` returns the full configuration. Some FortiOS reads (Wi-Fi controller, DNS cache, IPsec tunnel statistics) are refused by every read-only profile measured and need a separate `admin-bounded` login.
- **Read-only account with configuration reads.** Needed only when a FortiOS target opts in to `config_read` and `config_diff`. The profile must allow CLI get and CLI show (on FortiOS 8.0.2: `cli-get enable`, `cli-show enable`), with `cli-config` disabled and the relevant system and network groups read-only. Grant this only to targets that enable `config_access`. See [optional configuration captures](helper-configuration.md#optional-configuration-captures).

Ruckus Unleashed and ZoneFlex standalone have no read-only account for these reads. Each is enrolled as `account_role: "admin-bounded"` with `role_boundary: "catalogue"`. The account remains an administrator and only the catalogue and session handling limit what Helper sends.

## Auditor

For full FortiOS visibility, the operator's Auditor collection uses a `super_admin` administrator (decision of 17 September 2026). A read-only profile with `cli-show enable` returns the same top-level sections, but `system admin` and `system api-user` list only the account's own entries, `system accprofile` leaves out `super_admin`, and nothing in the output says so. Rules about administrators need the complete list: a snapshot without a `super_admin` administrator leaves them `not-evaluated` (`admin-visibility-unproven`) and the operator command ends with exit code 3.

The Auditor account can therefore write. Its read boundary is the fixed collection command table (`get system console`, `show`), the pinned host key and the absence of any other command in the channel, not the profile. Restrict the account with `trusthost` to the collector and log its sessions on the device. For REST collection the token's access profile decides both the content and whether the token could write. See [collection channels](../components/netops-auditor/docs/channels.md).

Full Switch Engine configuration collection requires administrator privilege.

FortiSwitch units managed through FortiLink are audited through their FortiGate controller. Their rules read no administrator table, so a read-only controller account is enough; it saw the `switch-controller` tables as completely as a `super_admin` session on both captured controllers. Without CLI diagnose (for example `super_admin_readonly`) the configuration is evaluated, while the switch build and the operational rules stay `not-evaluated: permission-denied`. The FortiSwitch Auditor sends no `execute` command. [FortiSwitch Auditor account](../components/netops-auditor/docs/fortiswitch.md#account)

The instance token reads the operator's stored findings. The optional read token reads them too, without `audit_collect` and without Admin. [Read token](quickstart-1.0.md#read-token) Explicitly authorized Auditor delegate tokens can start FortiOS, Fabric Engine, Linux, Ruckus Unleashed or Ruckus ZoneFlex SSH collection with their assigned profile's credential and read the results in that profile's store. Verify that the account is read-only and dedicated to delegated Auditor collection where the device supports one. Use a dedicated privileged read login on Unleashed where available. ZoneFlex standalone uses its built-in `super` account, which can also be used by Admin and Helper. Enrollment checks the credential. Auditor sends fixed read commands, and the device enforces the account's permissions. [Delegated SSH collection](../components/netops-auditor/docs/tools.md#delegated-ssh-collection)

## Admin

Admin normally uses two accounts per device:

- a **write account** with permissions for the enrolled operations only (on FortiOS 8.0.1 and later `super_admin`, also for the runtime clears, see below);
- an independent **check account** that verifies device identity and readback.

Admin audits the configuration it reads with the write account. On FortiOS that account sees only the administrators whose profile its own contains, by default only itself, so administrator rules stay `not-evaluated` (`admin-visibility-unproven`). A catalogue rule that is `not-evaluated` before the change for `admin-visibility-unproven` or `section-missing: <section>` does not stop the change when it is `not-evaluated` for the same reason afterwards: `admin_preview` lists it in `audit_unevaluated` and the `audit_passed` step names the reasons. A rule that becomes `not-evaluated` or changes its reason refuses the change or reverts it; any other reason, and every rule the audit policy or the planned table requires, always refuses.

Admin normally requires a distinct check credential and login. On Ruckus Unleashed and ZoneFlex standalone, the configured check credential and login may be the write identity when readback uses an independent session. The live R610 acceptance used that arrangement and verified the returned configuration through a separate session of the same account. Configuration alone grants no write authorization: enrollment, request IDs, safeguards, limits, the journal and verified return remain required. See [Admin configuration](admin-configuration.md).

The tested builds are described in [verified support](verified-support.md#live-verification-of-netops-1012); an untested build can proceed subject to the same checks. From NetOps 1.0.17 live results include the applicable [advisory firmware warnings](compatibility-boundaries.md#firmware-support-warnings). On FortiOS 8.0.1 and later Admin returns configuration changes, including the enrollment self-test, through the webhook safeguard. The runtime clears `dhcp-lease`, `sessions` and `ipsec-tunnel` install no webhook, but they run only on an enrolled device, so they need the same account. The write account must be a password credential, because FortiOS asks for the administrator password when it generates the API key, and must have the access profile `super_admin`, because only `super_admin` may create the API user of the safeguard: with any other profile `config system api-user` answers `command parse error before 'api-user'` on FortiOS 8.0.2 build0251, also with every permission group `read-write` and `cli-exec enable`. Limit the account with trusted hosts to the Admin host. Preflight and `admin doctor` refuse a write account without `super_admin` before any device write ([what to check](admin-configuration.md#write-account-for-the-webhook-safeguard-what-to-check)). A write account with an SSH key only is refused before any device write on these builds; this is an accepted limitation of NetOps 1.0.5, approved by the project maintainer. On FortiOS 8.0.2 build0251 the tested profiles are `firewall address`, `firewall policy` and `firewall service custom`; other profiles report that build as untested.

## Separate credentials across roles

Each role has its own vault, UID/GID and private state inside the container. NetOps does not compare device logins across roles: nothing prevents enrolling one device login for Helper, Auditor and Admin. Keeping the Helper, Auditor and Admin accounts separate on every device is a recommendation that NetOps does not enforce; only the Admin write and check accounts are checked. A Helper credential that could also write would remove the read-only layer.

## Other vendors

The same model applies to every platform. Vendor role names, privilege levels and command authorization differ by platform, release and AAA backend, so this page gives no universal recipe. The documented accounts and their tested scope are in [Accounts and least privilege](../components/netops-helper/docs/read-only-accounts.md) and [verified support](verified-support.md). A platform appears in the summary above only where NetOps documents a measured account.
