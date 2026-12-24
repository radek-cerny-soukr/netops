# NetOps 1.0.27

Release date 2026-12-24

Admin manages more Linux systems and confirms a Linux change only after a new login of both Admin accounts. On Ruckus ZoneFlex standalone it can change the NTP server and turn off Telnet and HTTP. Export your settings from a stopped NetOps 1.0.26 instance and import them into an empty 1.0.27 installation before its first start.

With a Linux host or a ZoneFlex access point, follow [After the upgrade to 1.0.27](https://github.com/radek-cerny-soukr/netops/blob/v1.0.27/docs/admin-linux.md#after-the-upgrade-to-1027) from its first step. Without one, follow the [upgrade steps](https://github.com/radek-cerny-soukr/netops/blob/v1.0.27/release/notes-1.0.27.md#upgrade).

## Admin

- **More Linux systems.** Admin supports listed operations on Debian 12 and 13, Fedora 44 and 45, Raspberry Pi OS 13 and Proxmox VE 9, besides Ubuntu 22.04, 24.04 and 26.04. The system, its main version, the network manager and the operation decide what Admin offers. Every operation it offers was tested live on one exact version of the system. RHEL, CentOS and every system or main version outside the table are refused, also with an accepted version. [Supported systems](https://github.com/radek-cerny-soukr/netops/blob/v1.0.27/docs/admin-linux.md#supported-systems)
- **New login before the confirmation.** The write and the check account must log in again, and the write account must still be able to use sudo. Otherwise the safeguard returns the change. [New login before the confirmation](https://github.com/radek-cerny-soukr/netops/blob/v1.0.27/docs/admin-linux.md#new-login-before-the-confirmation)
- **Two files of the account helper.** `netops-linux-account` and `netops-linux-verify` replace the single helper, and the check account may run only the second one. Admin refuses local user and SSH key changes until you replace the helper and its sudo rule. [Account helper](https://github.com/radek-cerny-soukr/netops/blob/v1.0.27/docs/admin-linux.md#account-helper)
- **Interrupted Linux changes stay open.** `admin recover` reports `confirmed` or `reverted` only with proof and keeps the saved state of a failed return. [Open changes and recovery](https://github.com/radek-cerny-soukr/netops/blob/v1.0.27/docs/admin-linux.md#open-changes-and-recovery)
- **Safeguard deadline.** An unconfirmed Linux change returns on time also when another program runs `systemctl daemon-reload` on the host. In NetOps 1.0.26 each reload started the countdown again. After a restart of the host the return does not wait for the guests that Proxmox VE starts. [Safeguard](https://github.com/radek-cerny-soukr/netops/blob/v1.0.27/docs/admin-linux.md#safeguard-deadline)
- **Protected interfaces.** Admin protects the interface of every default route in every routing table, also with netplan and with several gateways. With netplan it refuses to remove a VLAN that still has an IPv6 address beyond the link, an IPv6 route or another interface on it.
- **Undo.** On Linux, Ruckus ZoneFlex and Fabric Engine the approval of an undo belongs to one attempt; a new attempt needs a new undo preview. The hourly limit of refused requests no longer blocks an undo.
- **Ruckus ZoneFlex standalone.** The new tables `ntp` and `management-access` change the NTP server and turn off Telnet and HTTP. [Ruckus ZoneFlex standalone](https://github.com/radek-cerny-soukr/netops/blob/v1.0.27/docs/admin-configuration.md#ruckus-zoneflex-standalone)
- `netops admin approve` shows the way back, the warnings and the service outage of the preview on every platform.

## Helper

- New queries: `system_support` on Linux, `ntp` and `management_access` on Ruckus ZoneFlex standalone.
- The Linux query `bridge_fdb` works on Debian, Raspberry Pi OS and Proxmox VE. If the SSH account of the host allows only listed commands, replace `bridge fdb show` with `/usr/sbin/bridge fdb show`.
- `service_logs_recent` of a Linux account that may not read the system journal is now an error that names the group `systemd-journal`; before, it could look like an empty log.
- Linux service logs mask IPsec and WireGuard keys and the FreeRADIUS shared secret. Ruckus Unleashed events mask passwords, passphrases, SNMP communities and shared secrets to the end of the line.

## Auditor

- The rules for security updates, automatic updates and a required reboot are evaluated on Fedora. `aaa.sudo-nopasswd-all` works on Ubuntu 26.04 with one more sudoers line. [Linux audit](https://github.com/radek-cerny-soukr/netops/blob/v1.0.27/components/netops-auditor/docs/linux.md)
- Auditor no longer reports `linux.time.no-ntp-source` on Fedora when chrony has sources. SELinux kept the output of `chronyc` from the SSH session, and the empty answer was read as an empty list. An answer without the `chronyc` header now leaves `time.no-ntp-source` and `time.unexpected-server` `not-evaluated` (`unproven: chronyc sources`). The account and its sudoers entry need no change, unless you restrict the account to an exact list of SSH commands: then [allow the new `chrony` command](https://github.com/radek-cerny-soukr/netops/blob/v1.0.27/components/netops-auditor/docs/linux.md#account).

All changes are in the [changelog](https://github.com/radek-cerny-soukr/netops/blob/v1.0.27/CHANGELOG.md).

## Upgrade

NetOps 1.0.27 refuses earlier state volumes. Only the transfer from 1.0.26 to 1.0.27 is supported; from an older version, [move to 1.0.26 first](https://github.com/radek-cerny-soukr/netops/blob/v1.0.27/docs/transfer.md#prepare-and-stop-the-source). Follow the [transfer procedure](https://github.com/radek-cerny-soukr/netops/blob/v1.0.27/docs/transfer.md#transfer-from-1026-to-1027).

- Finish open changes and stop NetOps 1.0.26. While it is stopped, resolve remaining safeguards and blocks on 1.0.26, then export its settings. The new instance cannot finish or undo a change of the old one.
- On hosts where Admin manages SSH keys, save the keys of failed returns before you run `admin recover` on 1.0.26, which deletes them. The [upgrade steps for Linux](https://github.com/radek-cerny-soukr/netops/blob/v1.0.27/docs/admin-linux.md#after-the-upgrade-to-1027) give the command.
- Import before the first start. After importing from 1.0.26 into 1.0.27, re-enroll every listed Admin device with `admin enroll`, including Fabric Engine, ZoneFlex and Linux devices.
- On Linux hosts, replace the account helper and its sudo rule, check the other sudo rules of the check account, and accept versions again with the name of the system, for example `debian 13.8` instead of `13.8`.
- Retain the source volume for its Admin journal and local audit records. If you use syslog, keep the receiver archive for the retention period.

## Limitations

- Live evidence on Linux covers one exact version, for example `debian 13.8` with netplan. On another point release the operations are `untested`, and the default Admin gate refuses them until you accept the version. All Linux systems, also Raspberry Pi OS, were tested in virtual machines. [Live evidence on Linux](https://github.com/radek-cerny-soukr/netops/blob/v1.0.27/docs/admin-linux.md#verification)
- Admin does not check the logins of accounts other than its own two.
- Admin does not change firewall rules on a host where firewalld runs or starts at boot.
