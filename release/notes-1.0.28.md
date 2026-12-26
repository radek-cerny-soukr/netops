# NetOps 1.0.28

Release date 2026-12-26

Helper diagnoses Extreme switches more completely, reads more FortiGate and FortiSwitch builds and masks more secrets in Linux logs. Export your settings from a stopped NetOps 1.0.27 instance and import them into an empty 1.0.28 installation before its first start: follow the [upgrade steps](https://github.com/radek-cerny-soukr/netops/blob/v1.0.28/release/notes-1.0.28.md#upgrade).

## Helper

- **Extreme diagnostics.** `triage_health` and `triage_port` now support Fabric Engine, and `triage_routing` supports Switch Engine (VR-Default) and Fabric Engine (GlobalRouter). They were verified live on Switch Engine 33.6.1.14 and 33.7.1.6 and on Fabric Engine 9.3.1 and 9.3.3. [Extreme triage](https://github.com/radek-cerny-soukr/netops/blob/v1.0.28/components/netops-helper/docs/tools.md#extreme-triage)
- On Switch Engine, `triage_health` and `triage_port` read everything over one login, and an incomplete MLAG peer list makes both verdicts `incomplete`. `network_overview` also detects a cut last line. Helper now reads IPv6 routes even when the summary pads the prefix length.
- Helper reads the new Fabric Engine 9.4 IP interface, VLAN and VRF columns and the Insight ports in state and LACP tables. This was verified by replay.
- The query catalogue adds eight Fabric Engine reads: CPU, memory, table usage, power supplies, fans, error counters of all ports, PoE status of the switch and measured PoE power.
- `triage_health` on a Switch Engine without MLAG is no longer `incomplete`.
- FortiOS `triage_vpn` reads a tunnel whose IKE negotiation is still in progress, and `triage_flow` no longer needs the kernel policy route lookup when no policy route or SD-WAN rule covers the destination. A command that the access profile denies is reported as `permission_denied`.
- FortiOS `network_overview` no longer reports a refused read of the access points as an empty list.
- FortiGate Wi-Fi: transmit retries above 100% are no longer dropped, and `wifi_triage` reports them as a finding.
- Helper, Auditor and Admin read the port statistics of the FortiSwitch 324G with FortiSwitchOS 8.0.2 build0107. This was tested by replay of captured output.
- Linux service logs hide SNMP communities and passphrases, RADIUS passwords and shared secrets, credentials in the command of `bash -lc '…'`, and lines of NTP and net-snmp key files.
- FortiADC `packet_capture` returns ARP requests and replies even without IP traffic.
- Ruckus Unleashed reads share one login per call and report a busy privileged CLI immediately. `ssh_read` and `config_read` can reuse the device identity for five minutes and give its capture time in `read_at`.

## Admin

- Admin reports specific refusal codes for invalid settings, object conflicts, failed checks and unreadable replies. Unsaved changes give `unsaved_configuration` on Cisco IOS, IOS XE, NX-OS, Arista EOS and Switch Engine. Multiple causes appear together in `reason_codes`.
- Those five platforms reuse a session per account and open fresh sessions to verify the result. Enrollment uses shorter safeguards where supported. NX-OS uses one checkpoint for scheduled and immediate rollback. Fabric Engine avoids redundant reads and distinguishes late prompts from command replies. All three roles use faster Fortinet SSH prompt checks.
- With a verified pending safeguard, enough time and no other login, `admin recover` can return interrupted changes immediately on those platforms, Junos and FortiOS. On Switch Engine and FortiOS, a concurrent edit elsewhere stays in place and blocks the device. A difference outside the plan can also indicate a side effect of the write.
- Ruckus Unleashed uses fewer configuration reads and reports a busy privileged session as `ruckus_privileged_session_busy`. Preview and approve `aaa-server` and `local-user` changes again because their `plan_sha256` changed.
- **Cisco IOS and IOS XE:** the first change after a restart of the device is no longer reported as a foreign change that blocks the device.
- Cisco IOS, IOS XE and NX-OS: creating or deleting an SNMPv3 user now saves the configuration, so the change survives a restart. Admin refuses it while the device has unsaved changes of someone else.
- NX-OS: a port that is down by default is read as disabled, also without a `shutdown` line. Before, enrollment and a description change on such a port were refused.
- Fabric Engine: a configuration with redistribution commands after its closing `end` is no longer refused as incomplete. The Auditor evaluates it too.
- Linux and Fabric Engine: the preview of a change and of its undo now returns the way back (`rollback_evidence`), and `netops admin approve --list` shows it for a change. On Ruckus ZoneFlex it now describes the exact return instead of a general text.
- The default gate allows Ruckus Unleashed `wlan-tuning` on the R610 with 200.15.6.212 build 27. Admin changed and returned all four settings on a disabled WLAN and recovered an interrupted change. It previews and verifies management frame rates, refuses `ofdm-only` with `bss-minrate` of 2 or 5.5 Mbps, limits `directed-threshold` to 1–10 and drops `band-balancing`.
- On FortiOS, `cfg-save` set to `manual` or `revert` blocks configuration changes. Undo and recovery remain available. Previews warn about an unreadable mode, and undo previews also warn about nonautomatic saving. Keep the mode unchanged before undoing a restore.
- On managed FortiSwitch ports, Admin in `enforce` refuses a bounce or PoE cycle that would cut a FortiExtender management path or whose path it cannot verify.
- With NetworkManager, Admin continues with the VLANs that an earlier instance created. [Objects from an earlier instance](https://github.com/radek-cerny-soukr/netops/blob/v1.0.28/docs/admin-linux.md#objects-from-an-earlier-instance)
- On IOS XE, a refused SNMP read names the command and the account. [SNMP reads of the check account](https://github.com/radek-cerny-soukr/netops/blob/v1.0.28/docs/admin-configuration.md#snmp-reads-of-the-check-account)

## Auditor

- Fabric Engine: the default values come from the complete `show running-config verbose` of the switch, so the rules that depend on them are evaluated also on a build without a measured default profile.
- Reading chrony sources on Fedora no longer logs SELinux denials.
- The Auditor refuses a store that contains a virtual table, a trigger or any other object outside its schema.

All changes are in the [changelog](https://github.com/radek-cerny-soukr/netops/blob/v1.0.28/CHANGELOG.md).

## Upgrade

NetOps 1.0.28 refuses earlier state volumes. Only the transfer from 1.0.27 to 1.0.28 is supported; from an older version, [move to 1.0.27 first](https://github.com/radek-cerny-soukr/netops/blob/v1.0.28/docs/transfer.md#prepare-and-stop-the-source). Follow the [transfer procedure](https://github.com/radek-cerny-soukr/netops/blob/v1.0.28/docs/transfer.md#transfer-from-1027-to-1028).

- **Finish or return every open change on NetOps 1.0.27 before the upgrade.** Then stop it, resolve remaining safeguards and blocks on 1.0.27, and export its settings. The new instance cannot finish or undo a change of the old one.
- Import before the first start. After importing from 1.0.27 into 1.0.28, re-enroll every listed Admin device with `admin enroll`, including Cisco NX-OS, Fabric Engine, Ruckus Unleashed, ZoneFlex and Linux devices. [Enrollment after an import](https://github.com/radek-cerny-soukr/netops/blob/v1.0.28/docs/admin-configuration.md#enrollment-after-the-import-into-1023)
- The fingerprints of 26 profiles changed. Admin refuses to undo a `wlan-tuning` change confirmed in an earlier release. CI now runs the backup restore test as root in the product image and requires it to pass.
- To use the Extreme diagnostics, enable their queries in `enabled_queries` of the target and check its `rate_limit`. [Extreme triage](https://github.com/radek-cerny-soukr/netops/blob/v1.0.28/components/netops-helper/docs/tools.md#extreme-triage)
- If you restrict the Auditor account of a Linux host with chrony to an exact list of SSH commands, [allow the new `chrony` command](https://github.com/radek-cerny-soukr/netops/blob/v1.0.28/components/netops-auditor/docs/linux.md#account). The sudoers entry does not change.
- Retain the source volume for its Admin journal and local audit records. If you use syslog, keep the receiver archive for the retention period.

## Limitations

- `triage_health` on virtual EXOS stays `incomplete`, because the virtual switch does not support stacking. [Results and limits](https://github.com/radek-cerny-soukr/netops/blob/v1.0.28/docs/verified-support.md#helper-qualification)
- `triage_health` on Fabric Engine reserves at most 15 reads and `triage_port` at most 20. A target whose `rate_limit` allows fewer `requests` than the diagnostic reserves refuses it. [Rate limits](https://github.com/radek-cerny-soukr/netops/blob/v1.0.28/docs/helper-configuration.md)
