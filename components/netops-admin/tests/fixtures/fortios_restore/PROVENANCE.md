FortiGate-60F lab, FortiOS 7.6.9 build 3752, 2026-12-10, read-only account over SSH (one held session per read set).

- `fg60f-7.6.9.json`: the answers of `get system status`, `diagnose sys ha checksum show`,
  `get system global | grep reboot-upon-config-restore`, `get system global | grep cfg-save`,
  `get system global | grep revision-backup-on-logout`, `get system performance status | grep Uptime`,
  `diagnose hardware sysinfo conserve`, `diagnose sys flash list` and `get system admin list`.
- `fg60f-7.6.9-header.conf`: the answer of `show | grep ^#`, the header comments of the configuration.

Serial number, host name, account names and addresses were replaced with
`components/netops-helper/tests/support/anonymize_fixture.py` (checked with `--check`); the trailing spaces of the
device answers are kept.

`config-a.conf` is derived: the measured 7.6.9 header, a synthetic `system global` (host name and
`reboot-upon-config-restore`), the real `system interface` projection of `../interface-addressing/fg60f-global.conf`
(FortiGate-60F 7.6.8 transport fixture) and synthetic `system admin` (with a fixture-only `ENC` value) and
`firewall address` sections. It cannot restore a device. No full configuration was exported from the lab.

`archive-1.0.20.netops-backup` is `config-a.conf` sealed by the FortiOS backup code of the released NetOps 1.0.20
(`git show 17a40f62:components/netops-admin/src/netops_admin/backup.py`, SHA-256
`d2aa94039e6311a918fe0e3be6645a3f58c6766630bd30819f244affc326bc85`, its `_save`) with the test key `0xc3 * 32`
(a short script that loads the released module and calls `_save` once).

The REST answers of the restore tests (the restore request, its success answer, the restart and the exports after
it) are modeled in `test_fortios_restore.py` and marked there. The live restore and undo on a standalone
FortiGate-60F with FortiOS 7.6.9 build3752 are recorded in `release/support-evidence.json`; their answers are not
stored as fixtures.
