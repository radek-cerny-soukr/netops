# FortiOS webhook safeguard contract

Status: contract for NetOps 1.0.5, extended in 1.0.12 ([1.0.12 additions](#1012-additions)). It states what the code must do before the code is written. The full `admin apply` path on FortiOS 8.0.2 build0251 was measured live on 2026-11-02 ([verified support](verified-support.md#admin-safeguard-on-fortios-76-and-80)).

## 1. Why a second mechanism

Every FortiOS Admin configuration change with a timed inverse runs behind a one-shot automation stitch installed before the change. Runtime clear operations (session clear, lease release, tunnel recovery) have no inverse and no timed safeguard, the FortiOS runtime actions (`banned-ip`, ARP, BGP soft reset, FortiGuard update) run without a safeguard and since 1.0.18 skip the preflight of section 3; of them only `banned-ip` has an Admin undo (the delete of the added entry, or the re-add of the removed entry with its remaining expiry), while the ARP clear, the BGP soft reset and the FortiGuard update are one-time `clear` actions without an inverse (`undo_not_applicable`), and the create of a FortiOS object with a vault secret and the undo of that create run without a stitch and without an inverse ([FortiOS objects with a vault secret](admin-configuration.md#fortios-objects-with-a-vault-secret-1014)). Since 1.0.14 the managed FortiSwitch port bounce and PoE cycle are one-shot actions as well: Admin installs no stitch for them, on FortiOS 7.6 and on 8.0.1 and later, and proves each phase by an independent FortiLink readback ([Admin configuration](admin-configuration.md)). The rest of this contract applies to configuration changes with an inverse. On FortiOS 7.6 and 8.0.0 the stitch runs a `cli-script` action that holds the inverse configuration commands. A Fortinet Technical Tip states that from FortiOS 8.0.1 build0185 the auto-script engine allows only information-gathering commands (`get`, `diagnose`). On FortiOS 8.0.2 build0251 (FortiGate 80F) the `cli-script` action of a fired stitch refused every configuration line, while the 8.0.2 Administration Guide still shows CLI script examples with configuration commands. This is an observed refusal on the measured build and the documented statement of the Technical Tip, not a measurement of every 8.0.x build; Admin therefore does not rely on a `cli-script` action to restore configuration from 8.0.1 (see [verified support](verified-support.md)).

Measured on 2026-11-01 on a FortiGate 80F active-passive HA pair with FortiOS 8.0.2 build0251: a one-shot stitch whose action is `webhook` calling the REST API of the same FortiGate removed a new address (`DELETE`), removed a new policy (`DELETE`) and restored a changed policy attribute (`PUT` with `http-body`), each after the administrator session had ended, without traffic loss and with the HA pair in sync. The device logged the change 4 to 5 seconds after `trigger-datetime`. One manual test run returned HTTP 200.

## 2. Mechanism selection

The mechanism follows the firmware of the snapshot; there is no configuration option and nothing extra for the operator to choose:

| Firmware | Mechanism |
|---|---|
| FortiOS 7.6.x, 8.0.0 | `cli-script` (unchanged) |
| FortiOS 8.0.1 and later | `webhook` |

Since 1.0.12 a build that the profile does not list gets the status `untested` in `firmware_support` instead of a refusal (from 1.0.14 without a warning). Schema transactions (`admin_schema_apply`) keep their own measured build binding and are not changed; they are not covered by the webhook mechanism.

## 3. Preflight (before any device write)

On webhook firmware Admin refuses the request after profile validation and before installing anything, when any of these fails. Each refusal names the missing condition. The enrollment self-test, every preview and every apply evaluate all of them. `admin doctor` evaluates the conditions that do not depend on a request, 1 to 6, in its check `webhook safeguard`, with the same refusal texts; conditions 7 to 9 depend on the request and are left to preview and apply. The HTTPS admin port is read with `show system global` before any device write; a port that cannot be read refuses the request (*"the HTTPS administration port cannot be read"*):

1. The device `address` in the Admin configuration is an IPv4 literal. *"the webhook safeguard needs the device address as an IPv4 address, not a host name"*
2. An interface in the snapshot carries that address: its first address (`set ip ADDRESS MASK`) or, on a member of an HA cluster, its `management-ip` (`set management-ip ADDRESS MASK`, for example on an interface that takes its own address by DHCP and shows only the `management-ip`; the member answers SSH and HTTPS on it itself). Since 1.0.18, when no interface is configured with the address, the interface that holds it now qualifies: `diagnose ip address list` must show the address on exactly one interface (its `devname`), and that interface takes its address by DHCP (`set mode dhcp`). An interface with `set mode pppoe` is refused as before: the Fortinet documentation does not show under which device name `diagnose ip address list` reports an address negotiated by PPPoE, and it can be a separate `ppp` device; an address row in another form or an answer without address rows refuses (*"the addresses the interfaces hold cannot be read (diagnose ip address list)"*). Measured on a FortiGate 80F HA pair with 8.0.3 build0253 managed through the DHCP address of `wan1`, whose configuration shows only `set mode dhcp` and the `management-ip` of the member. *"the webhook safeguard calls the device at ADDRESS, but no interface holds that address"*
3. That interface (the one whose `ip` or `management-ip` matched, or the DHCP interface that holds the address) has `https` in `allowaccess`; `admin doctor` names it in the same way. *"the webhook safeguard needs https in allowaccess of interface NAME"*
4. The HTTPS admin port is read from `system global` `admin-sport` before the API user is created; when the answer omits it, the FortiOS default 443 is used.
5. The write credential is a password credential: `execute api-user generate-key` asks for the current administrator password. *"the webhook safeguard needs a password write credential: FortiOS asks for the administrator password when it generates the API key"*
   On these builds the write account has the access profile `super_admin`, taken from its `system admin` entry in the snapshot: only `super_admin` may create the API user (FortiOS 8.0.2 build0251 answers `config system api-user` from any other profile with `command parse error before 'api-user'`). *"the webhook safeguard needs the write account LOGIN with access profile super_admin on FortiOS 8.0.1 and later (only super_admin may create the API user of the safeguard); LOGIN has access profile NAME"*; when the entry is missing: *"the webhook safeguard cannot find the write account LOGIN in system admin; on FortiOS 8.0.1 and later it needs access profile super_admin"*
6. No `system api-user` or `system accprofile` entry starting with `netops-sg-` exists (left from an earlier operation). *"a safeguard of an earlier operation is still installed: NAME"*
7. The table has a REST inverse (section 5). `system dhcp server/reserved-address` had none in 1.0.5; since 1.0.12 it has one ([1.0.12 additions](#1012-additions)). *"the webhook safeguard has no REST inverse for table TABLE"*
8. The rendered `http-body` is at most 1023 bytes (NetOps limit, the same as the script limit). *"the inverse exceeds the safeguard request body limit"*
9. For a policy delete (in 1.0.5 to 1.0.11 only the undo of a NetOps create; since 1.0.12 also an explicit `delete`), the policy is the last policy in the table, because the `POST` inverse appends it at the end. *"the policy is no longer the last policy; recreating it would change the policy order"*. In 1.0.5 to 1.0.11 this check applied to both mechanisms. Since 1.0.12 the `cli-script` inverse recreates the policy at its original position (a `move` after the create), so on FortiOS 7.6.8 the undo is refused when the original order of the policies changed or, for the undo of a move, the moved policy changed (`fortios_policy_order_changed`); on webhook firmware a policy that is not last is refused with *"the timed REST safeguard cannot recreate and reposition a policy in one request"* (`safeguard_no_rest_inverse`).

## 4. Sequence

Names use the first 12 characters of the change ID: accprofile `netops-sg-ID12-p`, API user `netops-sg-ID12-u`, action `-a`, trigger `-t`, stitch `-s`.

1. **install**
   1. accprofile `-p`: `read-write` only for the group of the table (`fwgrp`; since 1.0.12 `sysgrp` or `vpngrp`, see [1.0.12 additions](#1012-additions)); `none` for every other of `fwgrp`, `secfabgrp`, `ftviewgrp`, `authgrp`, `sysgrp`, `netgrp`, `loggrp`, `vpngrp`, `utmgrp`, `wifi`.
   2. API user `-u`: `accprofile -p`, `config trusthost` / `edit 1` / `set type ipv4-trusthost` / `set ipv4-trusthost ADDRESS 255.255.255.255`. No `vdom` line (FortiOS 8.0.2 refuses it). FortiOS 8.0.2 build0251 asks `Please enter current administrator password:` after the `next` that saves the API user and after `delete` of an API user; Admin answers with the write credential, and only when the device asks.
   3. `execute api-user generate-key netops-sg-ID12-u`. Admin answers the prompt with the write credential and parses the original reply in memory, so any overlap with the fixed key header leaves it readable. The access layer passes only the validated key line to the installer. Diagnostic output from the password dialogue redacts the password and its fragments of four or more bytes, including a whole password shorter than four bytes. Admin keeps the token in memory for installation and verification and redacts it from recorded write answers. If the session ends before Admin reads the reply, removal of the unverified installation logs in again and deletes the API user, its key and the access profile. When removal cannot be proven, the result is `unknown` and the device stays blocked. The CLI's `safeguard_cleanup_pending` step and the `safeguard_cleanup` field of MCP `admin_apply` and `admin_status` name the API user, access profile and key that may remain and direct the operator to run `admin recover`. Once recovery proves removal, MCP stops showing the instruction.
   4. action `-a`: `action-type webhook`, `protocol https`, `method` (section 5), `uri "ADDRESS/api/v2/cmdb/PATH"`, `port ADMIN-SPORT`, `verify-host-cert disable` (the target is the device itself), `http-body` when needed, `http-headers` entry 1 `key "Authorization"`, `value "Bearer TOKEN"`.
   5. trigger `-t`: `scheduled`, `once`, `trigger-datetime` = device clock + `safeguard_seconds`.
   6. stitch `-s`: `status enable`, the trigger and one action.
2. **verify**: read back all five objects (the action through `show full-configuration system automation-action NAME`). The action must match method, URI, port, body and header name; the header value is compared with the token in memory and never copied into a message. Any difference or read failure removes everything and ends `reverted` with `safeguard not verified` (or `unknown` when the removal cannot be proven), before the change.
3. **apply**: unchanged.
4. **confirm**: unchanged checks, then remove stitch, trigger, action, API user and accprofile in this order and read back that all five are gone.
5. **expire**: wait until five seconds after `fire_at`, then compare with the previous state. If necessary, retry every two seconds for up to 20 seconds. Remove all five objects as in confirm.
6. **recover** (`admin recover`): as today, with the API user and accprofile added to the readback and to the removal. Recover deletes the API user and accprofile and proves their absence by readback; until then the token stays valid. Recover also removes what is left of the safeguard of the operation that blocks the device when it ended `unknown` with `safeguard not verified` before `change_start` (a partial installation whose own cleanup was not proven): it deletes the remaining `netops-sg-ID12-…` objects of that change ID, reads them back and appends `safeguard_removed` (or `safeguard_removal_unverified`); the result stays `unknown` and the block stays for `admin unblock`.

### Webhook did not fire or failed

NetOps reads no HTTP status. The result is judged only by reading the object back:

- object back in the before state: `reverted`;
- object still changed: `unknown` with `safeguard_kept`, the device stays blocked as today. On webhook firmware Admin then deletes the API user and accprofile (token revoked, step `safeguard_token_revoked`, or `safeguard_token_revoke_unverified` when the readback does not prove it) and keeps the stitch, trigger and action as the marker for the person who investigates.

## 5. Inverse per operation

One action per stitch; NetOps never relies on the order of several actions.

| Operation | Inverse request | Notes |
|---|---|---|
| create | `DELETE /api/v2/cmdb/TABLE/KEY` | measured for address and policy |
| update | `PUT /api/v2/cmdb/TABLE/KEY`, body with the before value of every changed attribute; an attribute absent before gets its profile default, or `""` without a default | measured for policy `comments` |
| delete (policy: since 1.0.12 a delete or the undo of a create) | `POST /api/v2/cmdb/TABLE`, body with the key field and every before attribute | measured for policy on 8.0.2 build0251 (FortiGate 80F HA, 2026-11-02): the undo of a policy create with the check account lost after `change_applied` ended `reverted` after `trigger-datetime`; the policy gets a new UUID (already declared in `inverse_identity_changes`); position is kept only because preflight 9 requires the policy to be last |

`TABLE` is the table with the space replaced by `/` (`firewall/policy`, `firewall/address`, `firewall/addrgrp`); `KEY` is percent-encoded. Body values: name lists as `[{"name": ...}]`, text as a string, the policy key `policyid` as a number, address and group key `name`.

### 1.0.12 additions

1.0.12 extends the REST inverse to more tables (`fortios.py` `REST_KEYS`, `REST_PATHS`, `REST_PERMISSION`). The new inverses, including the policy `delete` and `move`, are covered by automated tests only; no webhook firing was measured live for them. The REST paths of the DHCP and DNS tables were read with GET on 7.6.8 build3744 and 8.0.2 build0251. `firewall service custom` had its REST inverse before 1.0.12; its `DELETE` and `PUT` inverses were measured live on 8.0.2 build0251 ([opt-in table](admin-configuration.md#opt-in-table-firewall-service-custom-measured-end-to-end)).

| Table | REST path | Key field | Access profile group of the safeguard |
|---|---|---|---|
| `system dhcp server/reserved-address` | `system.dhcp/server/SERVER/reserved-address/ID` | `id` | `fwgrp` |
| `system dns-database/dns-entry` | `system/dns-database/ZONE/dns-entry/ID` | `id` | `sysgrp` |
| `vpn ipsec phase2-interface` | `vpn.ipsec/phase2-interface/NAME` | `name` | `vpngrp` |
| `firewall vip` | `firewall/vip/NAME` | `name` | `fwgrp` |
| `firewall ippool` | `firewall/ippool/NAME` | `name` | `fwgrp` |

The access profile `-p` gets `read-write` only for the group of the table and `none` for every other group. A nested table is addressed under its parent key. An update that removes an attribute without a default sends `""`, an empty list for a list attribute, and `0-65535` for the VIP ports. The undo of a policy `move` is `PUT .../policyid?action=move&before|after=ID` with the validated position, and the inverse of a delete of the last policy is `POST` to the collection. A policy delete whose inverse must recreate and reposition the policy (the policy is not last) is refused with `safeguard_no_rest_inverse`, because one request cannot do both; condition 9 above therefore applies to every policy delete on webhook firmware. Tables without a REST inverse (`system interface`, `router static`, `switch-controller managed-switch/ports`) are refused before any write with `safeguard_no_rest_inverse`, and a profile batch with `action_unsupported`, because one webhook request returns one object. FortiSwitch port bounce and PoE cycle use the one-shot workflow.

## 6. Token life cycle

- It exists from `generate-key` until the API user is deleted.
- It lives only in the memory of the running apply call. It is sent to the device only inside the interactive SSH session; it is never in a process argument list, the plan, the preview, the operation record, its steps, the Admin audit log, a notification, an error text or a NetOps log.
- Firing the webhook does not revoke the token. It is revoked only by deleting the API user: at confirm, after a verified immediate return, after expiry, on failed installation, in the firing-not-proven case (section 4) and in recover.
- When NetOps stops during the window, the device may keep up to five objects. The trigger still fires once at `fire_at`; the token stays valid until `admin recover` or a person deletes the API user. Manual cleanup:

~~~
config system automation-stitch
delete "netops-sg-ID12-s"
end
config system automation-trigger
delete "netops-sg-ID12-t"
end
config system automation-action
delete "netops-sg-ID12-a"
end
config system api-user
delete "netops-sg-ID12-u"
end
config system accprofile
delete "netops-sg-ID12-p"
end
~~~

## 7. Residual risk (text for the documentation)

> On FortiOS 8.0.1 and later the Admin safeguard calls the REST API of the device itself with a temporary API token. FortiOS keeps the `Authorization` header of the automation action in clear text in the configuration while the safeguard exists, so configuration backups taken during the window hold it. FortiOS also writes the header into the event log when the action is created (log ID 0100044547); the token therefore reaches syslog and FortiAnalyzer when logs are forwarded. Deleting the action does not remove it from those logs; NetOps neither disables logging nor deletes logs. The token is limited: it is accepted only from the device's own management address (trusthost /32), it carries `fwgrp read-write` and nothing else, and it is revoked when NetOps deletes the API user after confirmation, after expiry or in `admin recover`. `fwgrp read-write` is the whole firewall permission group, not one policy: whoever holds the token on the device itself can change any firewall object until it is revoked. If NetOps stops during the window, the token stays valid until `admin recover` or a manual cleanup. Helper `config_read` hides the header value.

> Reading the configuration during the window (1.0.21): Admin treats the `http-headers` value of an automation action, in `show system automation-action` over SSH and in `GET /api/v2/cmdb/system/automation-action`, as readable by every administrator and REST API user that reads the system configuration, for example an access profile with `sysgrp read` or the built-in `super_admin_readonly`, and the event log entry 0100044547 as readable with `loggrp read`. For the IPsec tables Admin therefore installs the webhook safeguard only when no administrator, SSO administrator or REST API user other than `super_admin` can read the automation action or the log (preflight 10 below). The FortiOS 7.6 and 8.0 references do not name the access profile group of the automation objects; a Fortinet technical tip ties them to the System permission and the GUI shows them under Security Fabric, so `sysgrp` and `secfabgrp` must both be `none` (a custom `sysgrp` passes only when every permission of `sysgrp-permission` is `none`), and an unknown profile, value or a profile supplied by a remote server (`accprofile-override enable`) refuses the safeguard. The other tables keep the residual risk above.

> The local event log (1.0.21): the webhook safeguard of an IPsec change requires every event log export to be disabled and allows only `super_admin` to read the log (preflight 10). Admin attempts to revoke the token by deleting the API user after every operation. Treat the token as revoked once the operation records `safeguard_token_revoked`. In the FortiOS 8.0.3 Phase 2 measurements the API user was read back absent after every operation.

## 8. Account requirements

On 8.0.1 and later the write account must have the access profile `super_admin` (preflight 5), because only `super_admin` may create the API user; see the [account model](account-model.md). The write credential must be a password credential (preflight 5).

## 9. Profiles, changelog, documentation

- `firewall policy`: `versions` adds `8.0.2 build0251`; `provisional` is `true`: create and undo of a policy were measured on 7.6.8 build3744 and 8.0.2 build0251, the cleanup was verified, but the run with the whole management path blocked on 8.0.2 was not repeated; `rollback_evidence` names the webhook probe and these measurements.
- `firewall address`: `versions` adds `8.0.2 build0251`, because `admin enroll --probe` creates an address and enrollment is required before any policy change. The evidence names the measured webhook `DELETE` of an address; update and delete on 8.0.2 are not measured.
- `firewall addrgrp` and `system dhcp server/reserved-address`: unchanged.
- `CHANGELOG.md` 1.0.5: one entry under Added (webhook safeguard on FortiOS 8.0.1+, preflight, token life cycle) and one under Changed (policy undo by delete requires the policy to be last).
- Documentation: [verified support](verified-support.md) safeguard section and table, [Admin configuration](admin-configuration.md) (preflight, residual risk text of section 7, manual cleanup), [account model](account-model.md) (section 8).

## 10. Tests required (RED before code)

- webhook firmware renders the five objects, never `cli-script`; 7.6.8 still renders `cli-script` unchanged;
- create, update and undo by delete are confirmed and leave no `netops-sg-` object; firing reverts each one;
- the token is absent from the audit log, the stored record, the plan, the preview and every refusal text, and Helper `config_read` of the rendered action hides it;
- each preflight condition refuses before any device write, among them a missing `https` in `allowaccess`;
- recover after an interrupted apply deletes the API user and accprofile and proves it by readback;
- the readback accepts only a `scheduled` trigger that fires once at the planned time;
- `admin doctor` reports conditions 1 to 6 and the port in its check `webhook safeguard`, without a device write;
- the Auditor reports every object named `netops-sg-` in the five safeguard sections (`fortios.mgmt.netops-safeguard-leftover`, remediation `admin recover`); Admin ignores only the safeguard of the running operation in its audit after the change;
- firing not proven ends `unknown` with the token revoked and the stitch kept;
- policy undo by delete is refused when the policy is no longer last.

## 1.0.21 additions

- `vpn ipsec phase1-interface`: REST path `vpn.ipsec/phase1-interface/NAME`, key field `name`, access profile group `vpngrp`. Only `update` has a REST inverse, a `PUT` with the earlier value of every changed attribute. The body never holds `psksecret`. A create (its inverse would be a delete) stays refused with `safeguard_no_rest_inverse`.
- `vpn ipsec phase2-interface`: the `update` of `proposal`, `pfs` and `dhgrp` uses the `PUT` of section 5. As for the registered tables, the inverse of the change and the inverse of its undo must both render. For both IPsec tables, an inverse that would unset `proposal` or `dhgrp` (return them to the FortiOS default) is refused with `safeguard_no_rest_inverse`, because the profile does not record the default of the build.
- The REST paths and the string form of `proposal` and `dhgrp` were read with GET on FortiOS 7.6.9 build3752 and 8.0.3 build0253. The webhook return at expiry (REST `PUT` of the earlier values) of both tables was measured live on a FortiGate-VM with FortiOS 8.0.3 build0253 on 2026-12-11 (reverted without differences); other 8.0.x builds were not measured.
- Preflight 10 (IPsec tables): no event log export is enabled, neither globally (`log … setting`) nor in a VDOM (`log syslogd` to `syslogd4`, `log fortianalyzer` to `fortianalyzer3`, `log fortianalyzer-cloud` and `log fortiguard` `override-setting` with `status enable`, any other `log … override-setting` the same way; `faz-override` or `syslog-override` enabled in `log setting` without its `override-setting` in the configuration counts as an export). A device with multiple VDOMs is refused, because a profile snapshot shows at most one VDOM and the exports of the others cannot be verified. Every administrator, SSO administrator and REST API user other than `super_admin` has `loggrp none`, `sysgrp none` (or a custom `sysgrp` with every permission `none`) and `secfabgrp none`, so it reads neither the log nor the automation action (section 7). Otherwise the request is refused with `fortios_safeguard_log_exposed` before anything is installed. The record holds `safeguard_log_access_verified` before installation and `safeguard_token_revoked` (or `safeguard_token_revoke_unverified`) after the removal.
- Check account for the IPsec tables on 8.0.1 and later: it is an administrator other than `super_admin`, so preflight 10 applies to it (`loggrp none`, `sysgrp none`, `secfabgrp none`), and it must read the IPsec objects (`vpngrp read`) and the firewall addresses (`fwgrp read`): the identity probe of `admin doctor` reads `show firewall address all` and the enrollment probe is a `firewall address` that it reads back. `vpngrp read` alone is not enough (doctor: `the check account answer holds no firewall address section`, measured on FortiOS 8.0.3 build0253 on 2026-12-10). Minimal access profile: `secfabgrp none`, `ftviewgrp none`, `authgrp none`, `sysgrp none`, `netgrp none`, `loggrp none`, `fwgrp read`, `vpngrp read`, `utmgrp none`, `wifi none` (CLI form in [admin configuration](admin-configuration.md#webhook-safeguard-on-fortios-801-and-later)). With it doctor reported `check account ok` and the account could read neither the automation action, the API users nor the log. A read-only check account, which preflight 10 also covers, read back the IPsec apply and undo on a FortiGate-VM with FortiOS 8.0.3 build0253 on 2026-12-11; other 8.0.x builds were not measured.
