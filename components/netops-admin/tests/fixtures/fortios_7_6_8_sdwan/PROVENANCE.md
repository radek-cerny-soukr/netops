# FortiOS 7.6.8 SD-WAN and VLAN role, 2026-12-02 (UTC)

FortiGate-60F 7.6.8 build3744 (lab), one held SSH session per measurement (the session driver, key login of the super_admin lab
account, one command at a time, no password sent as a command). Test VLAN `e14r3-s` (VLAN 3903) on the unprotected
parent `dmz`; it, its SD-WAN member and the test rule were deleted at the end of each session, and `show system sdwan`
was the same as before (status disable, five default health checks, no members). Interfaces 31 before and after.

| File | Source |
|---|---|
| `sdwan-default.txt` | `show system sdwan` before the measurements (the r2 baseline, the same after every session) |
| `sdwan-member-rule.txt` | `show system sdwan` with member 1 (`e14r3-s`, gateway) and rule 1 (`e14r3-r`, dst/src `all`, priority-members 1) after its status went disable and back to enable (show omits `status enable`) |
| `sdwan-member-session.txt` | member create on the VLAN, update of priority, cost, status and comment, unset of each back to the show before, a second member on the same interface (-15 "Duplicated with entry 1"), the delete of a VLAN that is a member (-23), the member delete |
| `sdwan-health-service-session.txt` | `set server` of `Default_Gmail` (one and two quoted servers, back to `mail.example.com`), `set members 1` of a health check and the refused delete of the member it names (-23), the rule create, `priority-members 0` (-3), the refused member delete while the rule names it (-23), rule status disable, rule and member delete, the warning of an enabled SD-WAN without members |
| `role-one-block-inverse.txt` | role `dmz`/`wan` of the VLAN drops `device-identification enable`; `set role undefined` together with `set device-identification enable` in one edit does not restore it |
| `role-two-block-inverse.txt` | `set role undefined` in one edit and `set device-identification enable` with `set`/`unset device-user-identification` in a following edit restore the show of the VLAN exactly; `set gateway 0.0.0.0`, `set priority 1`, `set cost 0` and `set status enable` of a member are omitted by show like the unset |
| `vlan-on-fortilink-member.txt` | a VLAN on port `b` is refused (-3, `b` is a member of the `fortilink` aggregate), and a member without an interface is accepted |

Written by `components/netops-helper/tests/support/anonymize_fixture.py --check --out` (rc 0): the addresses moved to the
documentation ranges (the first /24 seen becomes 192.0.2.0/24 per file); the command lines of the driver are written as
`FortiGate-60F # <command>`. For the source gate the public probe servers of the default health checks were renamed to
`*.example.com` names (`office`, `mail`, `search`, `guard`), and the lines `set mos-codec` of `show full-configuration`
and the routing table rows of a lab tunnel interface were left out.
