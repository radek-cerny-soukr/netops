# FortiOS 7.6.8 role of a VLAN interface, 2026-12-02 (UTC)

FortiGate-60F 7.6.8 build3744 (lab), one held SSH session per file, super_admin lab account. Test VLANs `e14r2-v`
(VLAN 3901) and `e14r2-w` (VLAN 3902) on the unprotected parent `dmz` were created, changed and deleted; the numbers of
interfaces (31) and firewall addresses (20) were the same before and after (`e14r2-w` and its address were deleted in
a following session).

| File | Source |
|---|---|
| `role-lan-address.txt` | role `lan` creates the firewall address `<name> address` (type interface-subnet); a later role `undefined`, `dmz`, `wan` or `unset role` keeps it, and the delete of the VLAN answers -23 until the address is deleted |
| `role-dmz-wan-device-identification.txt` | roles `dmz` and `wan` create no address, but every change away from `undefined` drops `device-identification enable`, which the way back does not restore; setting it again also shows `device-user-identification disable`; role `lan` without an address creates `<name> address` with subnet 0.0.0.0/32 |

The files were written by `components/netops-helper/tests/support/anonymize_fixture.py --check --out` (rc 0), which
replaced the addresses and the node part of each uuid; the interactive marker lines of the driver stayed out.

## r3 (2026-12-02, UTC): the exact way back from role dmz and wan

FortiGate-60F 7.6.8 build3744 (lab), one held SSH session per file (`fgrun.py`, key login of the super_admin lab account),
test VLAN `e14r3-s` (VLAN 3903) on `dmz`, deleted at the end; 31 interfaces before and after.

| File | Source |
|---|---|
| `role-one-block-inverse.txt` | role `dmz` and `wan` drop `device-identification enable`; `set role undefined` with `set device-identification enable` (and `set`/`unset device-user-identification`) in the same edit does not restore it |
| `role-two-block-inverse.txt` | `set role undefined` in one edit, then `set device-identification enable` with `set device-user-identification enable` or `unset device-user-identification` in a following edit (within one `config system interface`, or in its own) restores the show of the VLAN exactly, without `device-user-identification disable` |

Written by `components/netops-helper/tests/support/anonymize_fixture.py --check --out` (rc 0); the command lines of the
driver are written as `FortiGate-60F # <command>`.
