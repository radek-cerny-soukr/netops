# live_20261202 – live Cisco, Arista and ExtremeXOS reads of 2026-12-02

`captures.json` holds real device output under the key `platform/query/scenario`, with the exact catalogue command and its exit status. Every read used pinned OpenSSH, one exec channel per command. Line ends are normalized to LF; leading blank lines that the device printed are kept. Only standard output is stored; the IOSv licence greeting and the NX-OS installer failure reason went to standard error.

| Image | Keys | Account |
|---|---|---|
| IOSv 15.9(3)M12 | `cisco_ios/*/iosv_15.9.3M12_*` | privilege 1, except `_privilege15` |
| IOSvL2 15.2(20200924:215240) | `cisco_ios/*/iosvl2_15.2.20200924_*` | privilege 1 |
| IOL XE 17.18.2 | `cisco_xe/*/iol_xe_17.18.2_*` | privilege 1, except `_privilege15` |
| IOL-L2 XE 17.18.2 | `cisco_xe/*/iol_l2_xe_17.18.2_*` | privilege 1 |
| Nexus 9000v (N9K-C9300v) NX-OS 9.3(12) | `cisco_nxos/*/nexus9300v_9.3.12_*` | `network-operator`, except `_network_admin`, `_modules_not_ready` and `_same_image` (`network-admin`) |
| cEOSLab 4.36.1F | `arista_eos/*/ceos_4.36.1F_fixed_system` | read-only |
| EXOS-VM 33.6.1.14, standalone | `extreme_exos/*/exos_vm_33.6.1.14_standalone` | read-only (a second standalone EXOS-VM answered identically) |

Notable scenarios:

- `_unset`: `BOOT variable does not exist`; IOSv and IOSvL2 append the `IOSv GRUB info:` loader block.
- `_privilege1`: `Line has invalid autocommand "show file systems"`.
- `_forwarding_disabled`: `IP Multicast Forwarding is not enabled.` before an empty table.
- `_none` and `_not_configured`: the exact empty replies (header only, `No SPAN configuration is present in the system.`, `Note: There are no sessions configured`, or nothing).
- `cisco_nxos/multicast_routes/…_initializing`: read about one minute after boot, `(initializing - suppressing notifications & MFDM updates, time-left: …)`; the `_none` key is the same command a few seconds later.
- `cisco_nxos/upgrade_impact/…_modules_not_ready`: exit status 1 right after boot; standard error read `Pre-upgrade check failed. Return code 0x4093002A (all modules are not in a terminal state).` `_same_image` is the precheck of the running image about seven minutes later.
- `cisco_nxos/eigrp_neighbors/…_feature_off`: `show feature` lists `eigrp` disabled; exit status 16 with `Syntax error while parsing`.

The captures contain no host names, addresses, MAC addresses or serial numbers; they passed `tests/support/anonymize_fixture.py --check` unchanged. The NX-OS bootflash listing keeps the file names and dates that the virtual image created.
