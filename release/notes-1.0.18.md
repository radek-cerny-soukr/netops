Release notes for NetOps 1.0.18. Device and firmware qualification applies to the operations and builds recorded in [verified support](../docs/verified-support.md#roles-by-platform).

## Changes in 1.0.18

- The role table in the README platform summary and the verified support guide lists the current tested builds. ✓ marks a role tested live on every listed build. Other provided roles read *not verified live*, with a note naming the builds without live evidence. – marks a role that the platform does not have. Live evidence counts only for the exact product and build it records, and evidence of earlier builds is listed separately as historical. [Roles by platform](../docs/verified-support.md#roles-by-platform)
- NetOps masks the values of a closed list of credential classes in the Helper response chain, the proxy and the NetOps worker. It keeps their labels, network settings and diagnostic context visible (`password: [REDACTED]`). Masking covers the following:
  - SNMP community strings. BGP communities, route targets and extended communities stay visible.
  - HTTP credential headers and cookies, token query parameters and WireGuard and `ip xfrm state` keys.
  - chrony and ntpd key-file values, net-snmp `createUser` passphrases and TACACS+ shared keys in Fortinet log output.
  - Credential values in embedded JSON, also when keys repeat.

  In FortiOS Admin texts and Auditor collection errors, URL userinfo ends at the first `/`, `?` or `#`, so an `@` in a path, query or fragment no longer masks the host or port. [Secret classes](../docs/security/secret-classes.md) · [Redaction versions](../docs/security/redaction-versions.md)
- Configuration captures use redaction version 2 on the following platforms: FortiOS, FortiADC, Cisco IOS, IOS XE, NX-OS, Arista EOS, ExtremeXOS and Switch Engine, Junos, Fabric Engine and Ruckus Unleashed. They return complete configuration lines and mask only credential values.
  - On Cisco IOS, IOS XE, NX-OS and Arista EOS, captures no longer contain `<UNVERIFIED:…>` markers. Key IDs, key-chain names, algorithms and BGP communities stay visible.
  - FortiOS configuration reads show the LLDP profile fields `802.1-tlvs` and `802.3-tlvs`.
  - Helper `config_read` on ExtremeXOS, Switch Engine, Cisco, Arista, Junos and Ruckus Unleashed accepts a call without `redaction` as the default `full`.
  - In Compose deployments, Helper can again retain configuration backups and history when its service account has only search access to a parent directory of its storage.

  [Configuration captures](../docs/helper-configuration.md#configuration-captures-on-exos-cisco-and-arista) · [Helper history](../components/netops-helper/docs/history.md)
- Helper log reads keep device log lines with their diagnostic details. They also keep attempted login names unless a name matches an enrolled secret. Credential values are masked before paging and hashing.
  - Cisco IOS and IOS XE `log_history` attaches rows without a timestamp to the event they continue. It lists unreadable rows in the new coverage field `unparsed_lines_text`.
  - NX-OS `log_history` and the Arista EOS `log_summary` list in that field the unreadable rows that their filters omitted from the returned text.
  - IOS and IOS XE add the warning-severity read `log_warnings`.
  - Typed FortiOS monitoring and health triage replies and IOS and IOS XE `triage_routing` expose rejected CLI rows with credential values masked.
  - ExtremeXOS and Switch Engine `log_history` keeps continuation lines with their messages.

  [Cisco log coverage](../components/netops-helper/docs/vendor-cli-references/cisco.md#log_history-coverage-continuation-and-unreadable-lines-1018) · [Helper coverage](../components/netops-helper/docs/tools.md#unparsed-cli-rows)
- Helper uses `extreme_exos` in target configuration, scope and query results for ExtremeXOS and Switch Engine. Existing `exos` values are accepted in configuration, `ssh_read` and `read_query_catalog`.
  - On these switches, `ssh_read` reports a command that the switch refused with printed text as `status: unparsed` with `error_code: device_cli_error`, instead of `transport_error`.
  - Helper `ssh_read` on Ruckus ZoneFlex and Fabric Engine uses the inventory SSH port even when `egress.tcp_ports` is empty.
  - Fabric Engine `ports` recognizes the supplemental tables in the full Gigabit Ethernet inventory on Fabric Engine Virtual 9.3.1.0.

  [Helper configuration](../docs/helper-configuration.md)
- In Auditor `run` and `collect`, rules driven by `audit_intent` are reported as `not-evaluated` with reason `policy-not-configured` when the intent does not request them. Before, they were reported as an evaluated pass. Auditor applies the same masking to collected and imported Linux snapshots, so the same sources give the same masked snapshot and the same `run --platform linux` fingerprint. [Audit intent](../components/netops-auditor/docs/management-policy.md#audit-intent) · [Linux collection](../components/netops-auditor/docs/linux.md#collection-import-and-mcp)
- Auditor adds the `fortiswitch` catalog with 27 rules for FortiSwitch units managed through FortiLink. Each switch is its own inventory device with a `fortilink` block that names its FortiGate controller and the switch serial number.
  - `auditor collect` reads the switch in one pinned SSH session on the controller with fixed read commands and without `execute`. A read-only controller profile that allows CLI `diagnose` is enough.
  - MCP read tools accept `platform="fortiswitch"`.

  [FortiSwitch Auditor](../components/netops-auditor/docs/fortiswitch.md)
- Admin previews and refusal messages on ExtremeXOS, FortiOS, IOS, IOS XE, NX-OS and EOS keep vault references such as `<vault-secret:NAME>`, credential attribute names and the names of affected objects whole. They do not expose credential values. Run the CLI `admin doctor` only while the NetOps instance is stopped, because next to a running instance it ends with exit status 2. For a running instance, use the MCP tool `admin_doctor`.
  - On Cisco IOS and IOS XE, Admin opens a new SSH connection for every exec read.
  - IOS and IOS XE Admin refuses a check account with privilege 15, or one whose privilege cannot be read, with `check_account_privilege` before any write.
  - IOS and IOS XE enrollment waits for the revert timer as long as the device reports it pending. A slow device clock no longer ends enrollment as `unknown`.
  - Fabric Engine profile changes, standalone saves, undo, `fabric-engine-restore --confirm` and paired vIST/SMLT apply and undo require the approved plan hash.

  [Admin operator commands](../docs/admin-configuration.md#admin-mcp-tools-and-operator-commands) · [IOS accounts and roles](../docs/admin-configuration.md#cisco-ios-and-ios-xe-interface-description-admin-state-and-access-vlan)
- FortiOS Admin snapshots and diagnostic replies keep configuration descriptions, attribute names, FortiSwitch commands and webhook URL details visible. They mask known write and check credential values, also in readbacks and audit gate messages.
  - On FortiOS 8.0.1 and later, the webhook safeguard accepts a management address that the FortiGate takes by DHCP when exactly one interface currently holds it.
  - Runtime actions (`banned-ip`, ARP, BGP soft reset, FortiGuard update) no longer run the webhook preflight, which refused them on 8.0.x.
  - On FortiSwitchOS 8.0.2, Helper `switch_read` and Admin `port-bounce` and `poe-cycle` accept port-stats headers that name the hardware port.
  - The support overview adds FortiGate 60F with FortiOS 7.6.9 build3752, FortiGate 80F with FortiOS 8.0.3 build0253 and 224E-POE with FortiSwitchOS 8.0.2 build0107 as tested builds.

  [Webhook safeguard](../docs/admin-configuration.md#webhook-safeguard-on-fortios-801-and-later) · [Verified support](../docs/verified-support.md#roles-by-platform)
- Admin ifupdown2 on Proxmox VE and Debian finds `/usr/sbin/ifquery` and the other ifupdown2 tools also when `/usr/sbin` is not in the `PATH` of the write account. This is the default on Debian 13. The syntax check accepts the warnings that the installed configuration already gives, binds them to the plan and records them as `linux_reload_warnings`. This was measured on Proxmox VE 9.3.1 with Debian 13.8. [Native networking](../docs/admin-linux.md#native-networking-on-debian-and-proxmox)

### ExtremeXOS and Switch Engine

- Helper, Auditor, Admin and the firmware warnings read the image line that universal hardware prints. Before, these switches were refused (5320-48T-8XE and 4220-12P-4X with 33.7.1.6-patch1-32).
  - An untested build reports `firmware_untested` instead of `firmware_version_unknown`.
  - Firmware information names the device model from `System Type` of `show switch` when it can be read.
  - Auditor SSH collection reports `model`, `version` and `firmware_support` in `collection`.
  - Auditor recognizes the end of complete configuration captures on X670G2-48x-4q with 31.7.1.4-patch1-56, 5320-48T-8XE and 4220-12P-4X, so module defaults are evaluated.

  [EXOS coverage](../components/netops-auditor/docs/exos.md#coverage-and-defaults) · [Firmware support warnings](../docs/compatibility-boundaries.md#firmware-support-warnings)
- Saved-configuration comparisons are accepted only when the counted total matches the returned lines. An empty or incomplete answer no longer counts as proof that the configurations match.
  - Admin refuses the `startup-config` save preview and the `admin exos-restore` preview when the comparison cannot be verified.
  - Helper `config_diff` reports `difference_unverified` and Auditor `compare_saved` reports `not-evaluated`.
  - Every change preview names its save mode in `exos_save_mode`, which the approved `plan_sha256` binds.
  - Save and restore previews mask only credential values instead of replacing whole lines.
  - Admin's own port bounce no longer blocks the next operation.

  [ExtremeXOS operations](../docs/admin-configuration.md#extremexos-operations-added-in-1012) · [Helper configuration](../docs/helper-configuration.md)
- Helper reads, Auditor SSH collection and Admin snapshots use the pinned public `host_key` when it is configured, instead of scanning the device on every connection. Standalone `admin backup-exos` skips the scan with `--host-key '<type> <base64>'`, whose SHA-256 fingerprint must match `--ssh-sha256`. [Auditor inventory](../components/netops-auditor/docs/inventory.md)
- Admin fixes the defects found in live tests on 5320-48T-8XE, 4220-12P-4X (33.7.1.6-patch1-32), X440-G2 and X435 (33.7.1.6-patch1-11). The fixes include the following:
  - Admin accepts the `show virtual-router` flag format of the 5320-48T-8XE and creates user virtual routers there without `local-only`.
  - With the OSPF Edge license, Admin accepts the OSPF priority line that the switch writes or removes by itself during VLAN routing changes.
  - Admin verifies the RADIUS and TACACS+ `client-ip` before any write.
  - Shared secrets are limited to the lengths that the measured switches accept.
  - The undo of the create of an object with a secret compares only the rest of the object's own module.
  - The `sntp-server`, `iproute` and `vrrp` profiles add firmware 33.7.1.6.

  [ExtremeXOS port admin state](../docs/admin-configuration.md#extremexos-port-admin-state-and-poe-cycle)

### Fabric Engine hardware

- NetOps recognizes the release that physical Fabric Engine switches print in `show software` without an image name (`9.3.3.0.GA`). The 5320-48T-8XE and the 4220-12P-4X with 9.3.3.0.GA are tested builds for Core, Helper, Auditor and Admin.
  - Helper `version` returns the build, firmware support is reported for each read, and Auditor collection reports the build.
  - On the 4220 the primary release is the build beside the backup release of another version that `show software` also lists.

  [Verified support](../docs/verified-support.md#fabric-engine)
- Admin writes on the 5320-48T-8XE and the 4220-12P-4X with 9.3.3.0.GA use the same delayed-reset safeguard as the virtual 9.3.1.0 image. The reset question, the countdown in `show software` and the cancellation reply were measured on each switch. Other physical models remain refused with `fabric_engine_guard_unverified` until measured. [Admin configuration](../docs/admin-configuration.md#fabric-engine)
- Helper no longer times out on Fabric Engine reads whose output ends exactly at a pager prompt (for example `show ip arp`, LLDP neighbors and unscoped VLAN membership). The switch erases the pager and prints the prompt on the same line; NetOps now accepts that prompt.
- Fabric Engine reads accept the logout that a physical switch closes with SSH disconnect reason 11. Before, such a session could end with `logout_failed`, and Helper could report `transport_error` instead of the result of the read.
- Fabric Engine configuration parsing recognizes access-policy, DNS client, port auto-negotiation and IQAgent lines, and on the 4220-12P-4X `no autotopology` and `untagged-frames-discard` on a tagged port. Before, a switch with these lines left Auditor sections incomplete, and Admin refused changes with `configuration_incomplete`.
- Helper parses `vrfs` with a blank LOCAL BREAKOUT column and I-SID discovery and configuration rows with a blank SOURCE NAME, using the column positions of the header.
  - On the 4220-12P-4X the PoE status is complete with the lines that name the ports without PoE (`Port … does not support DTE power`; before, `incomplete`).
  - The BGP summary without BGP configured (`rcIpBgpConfederationGrp not found!`) is empty instead of `unparsed`.
  - Helper reports a Fabric Engine `Error:` reply as `unsupported` instead of `transport_error`, and a VRF name the switch does not have as `not_applicable`.
  - Helper refuses `GlobalRouter` in `read_inventory.vrfs`, because the switch refuses it by name; use the query without `vrf` for the global routing table.

  [Helper configuration](../docs/helper-configuration.md#optional-helper-fields)
- Auditor collection with a `ro` account proves classic security mode from the verbose running configuration when `show boot config flags` is refused, and reuses that read for the defaults. More rules are evaluated with a read-only account. `show ntp` still needs an account above `ro`, so the optional NTP synchronization rule remains unevaluated with `ro`. [Fabric Engine audits](../components/netops-auditor/docs/fabric-engine.md#ssh-and-delegated-collection)

### Ruckus Unleashed and ZoneFlex standalone

- Helper returns every configuration section visible to the Ruckus Unleashed account, including WLANs, VLAN pools, APs, groups, DHCP and ACLs.
  - Version 2 snapshots keep key indexes and encryption types and mask credential values. Comparisons with version 1 snapshots return `redaction_version_changed`.
  - Admin previews keep the displayed `Dynamic PSK` state and bind `snapshot_input: redacted-v2`.
  - Admin defaults `service` to `disabled` when creating an Unleashed WLAN. Enable the WLAN with a separate update.

  [Configuration snapshots](../components/netops-helper/docs/tools.md#ruckus-unleashed-configuration-snapshots) · [WLAN configuration](../docs/admin-configuration.md#ruckus-unleashed-wlan-and-dhcp-relay)
- Helper ZoneFlex WLAN reads include security mode, WPA version, authentication, cipher and PMF. SNMP reads include contact and location, SNMPv3 user names, access, and authentication and privacy types.
  - Version 2 replies keep the device's field labels. Before paging, they mask WPA passphrases and PSKs, WEP key values, RADIUS secrets, SNMP communities and SNMPv3 keys.
  - Helper also masks repeated Ruckus credentials beside punctuation in descriptions and other reviewed text fields, including Unleashed login warnings.

  [ZoneFlex reads](../components/netops-helper/docs/vendor-cli-references/ruckus-zoneflex.md) · [Secret classes](../docs/security/secret-classes.md)
- Ruckus Auditor snapshots use `ruckus-audit-v2`. They keep WLAN SSIDs and VLANs, configured NTP and syslog addresses, and Unleashed SNMP contact and location, while credential values stay out of evidence. Auditor recognizes 802.1X and WEP WLANs from the ZoneFlex WLAN output. [Ruckus Auditor](../components/netops-auditor/docs/ruckus.md)

See the [changelog](../CHANGELOG.md#1018---2026-12-08).

## Upgrade

Before backing up the 1.0.17 instance, finish open Admin operations with `admin recover`. Also complete any required `undo` or `recover` of snapshot-backed FortiOS changes recorded by 1.0.14 through 1.0.17. After the upgrade, `undo` and `recover` of those records return `redaction_version_changed`. Restore the backup into a clean 1.0.18 instance in a separate directory. Verify instance health and role data before retiring the previous instance, and keep the 1.0.17 instance and its state for rollback. An approval recognized as using an earlier redaction format returns `redaction_version_changed`. An otherwise mismatched approval hash returns `plan_changed`. The `plan_sha256` of ExtremeXOS changes also changed. Run and approve a fresh preview for each pending change. [Upgrade and rollback](../docs/quickstart-1.0.md#upgrade-from-the-previous-release) · [Admin redaction](../docs/admin-configuration.md#fortios-redaction-of-configuration-reads-1014)

After upgrading from 1.0.17 to 1.0.18, check each enrolled Admin device. Admin profile files changed, so enrollments issued by 1.0.17 that bind them no longer match. While the NetOps instance is running, use the MCP tool `admin_doctor`. Use the CLI `admin doctor` only while the instance is stopped. Before making another change on a device whose `enrollment` check fails, re-enroll it with `admin enroll`. Run `admin enroll` with the instance stopped, or in the running instance with `docker compose exec`. This also applies to an EOS device still using an enrollment issued by 1.0.15. [Enroll the device](../docs/admin-configuration.md#enroll-the-device-and-verify-readiness) · [EOS enrollment recovery](../docs/admin-configuration.md#recover-an-eos-enrollment-issued-by-1015)

On Cisco IOS and IOS XE, replace a check account with privilege 15 by one with privilege 1 before the next change. The ExtremeXOS `radius-server` profile now accepts shared secrets of at most 32 characters. If a preview returns `secret_value_unsupported`, store a shorter secret in the vault entry before retrying. [IOS accounts and roles](../docs/admin-configuration.md#cisco-ios-and-ios-xe-interface-description-admin-state-and-access-vlan)

Backups, snapshots, retained reads and approved baselines written by 1.0.17 are not compared with new captures. Those of FortiOS, FortiADC and Ruckus Unleashed stay readable; on Cisco IOS, IOS XE, NX-OS and Arista EOS they are refused as a whole, and Junos records and ExtremeXOS backups of the earlier profile are not used. Take new snapshots or backups as needed, and approve a new baseline before resuming drift and baseline checks. Page hashes of outputs whose masking changed are different, so restart any paged read begun before the upgrade at offset 0. Evaluated Auditor counts can fall and scores can change where rules driven by `audit_intent` previously counted as passing. For each Ruckus device where you need the new fields in the audit evidence, collect a new Auditor snapshot. Existing version 1 snapshots remain readable. [Redaction versions](../docs/security/redaction-versions.md) · [Audit intent](../components/netops-auditor/docs/management-policy.md#audit-intent)

## Known limitations

- On FortiOS and FortiADC, a change of a secret value alone does not appear in a configuration diff. [Configuration captures](../docs/helper-configuration.md#optional-configuration-captures)
- ExtremeXOS and Switch Engine have the following limitations:
  - A `startup-config` save can still persist switch state that the configuration comparison omits, such as a generated HTTPS certificate.
  - A capture ending that Auditor does not recognize still reports `unknown-end-format`.
  - `traceroute` traces a fixed 30 hops, so an unanswered destination can exceed Helper's 60-second read deadline.
  - Helper `accounts` and `policies` require a device account above the `user` privilege level.
  - Without `--host-key`, `admin backup-exos` still scans for the key.
  - The `radius-server` profile accepts shared secrets of 16 to 32 characters and the `tacacs-server` profile 16 to 64 characters.

  [ExtremeXOS operations](../docs/admin-configuration.md#extremexos-operations-added-in-1012)
- Delegated `audit_collect` does not collect FortiSwitch. An offline `auditor run` audits one switch, selected by its serial number, from the controller's configuration file without operational state ([Offline run](../components/netops-auditor/docs/fortiswitch.md#offline-run)). [FortiSwitch Auditor](../components/netops-auditor/docs/fortiswitch.md)
- The FortiOS webhook safeguard still refuses the following: an address held by several interfaces, an unreadable interface list and a PPPoE interface. `configuration_revisions` remains unsupported on FortiOS 8.0.3 build0253. [Webhook safeguard](../docs/admin-configuration.md#webhook-safeguard-on-fortios-801-and-later)
- Linux Admin safeguard scenarios for no confirmation, SIGKILL and host restart used only `ip-address` on Ubuntu 26.04.1 and Debian 13.7. Ubuntu's account profiles require classic sudo, and its NTP profile requires systemd-timesyncd. Debian refuses the account, NTP, syslog and firewall families as unsupported. [Linux Admin verification](../docs/admin-linux.md#admin-for-linux)
- Local user updates have offline coverage only, even when the Ubuntu account family reports `tested`. The ifupdown2 and NetworkManager backends report `untested`. For ifupdown2, only the IPv4 address create and its undo ran live, on Proxmox VE 9.3.1 with Debian 13.8. NetworkManager has offline coverage only and requires version 1.48 or later. [Admin for Linux](../docs/admin-linux.md)
- The ZoneFlex AP has no on-device timer or configuration save. If Admin stops or loses access before it can confirm or undo a write, the AP keeps the new value. Once access is restored, use `admin recover` to finish the pending rollback. Keep local access available. Other ZoneFlex firmware versions are untested. [ZoneFlex Admin limits](../docs/admin-configuration.md#ruckus-zoneflex-standalone)
