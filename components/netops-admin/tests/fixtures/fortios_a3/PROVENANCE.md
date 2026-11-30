# fixtures/fortios_a3 – FortiOS 7.6.8 (FortiGate-60F, build3744), 2026-11-23

Real output of the read-only check account of the lab FortiGate-60F, one held SSH session per read. No output holds
`ENC` or an excluded attribute; no secret is part of these tables.

| File | Command | Notes |
|---|---|---|
| `show-firewall-address6.txt` | `show firewall address6` | before the live run; uuid values replaced |
| `show-full-configuration-firewall-address6-all.txt` | `show full-configuration firewall address6 all` | defaults: `type ipprefix`, `ip6 ::/0`, `color 0`, `fabric-object disable` |
| `show-firewall-addrgrp6.txt` | `show firewall addrgrp6` | empty table: show prints the empty wrapper |
| `show-router-static6.txt`, `show-full-configuration-router-static6.txt` | `show [full-configuration] router static6` | the IPv6 default route (show omits `dst ::/0`) through `wan1`; gateway anonymised, comment replaced (derived) |
| `show-system-interface-wan1-ipv6-excerpt.txt` | `show system interface` | **derived**: only the `wan1` lines vdom/mode/type and its `config ipv6` section kept; address anonymised |
| `show-firewall-policy-7-excerpt.txt` | `show firewall policy` | **derived**: only policy 7 (srcaddr6/dstaddr6 `all`); uuid and comment replaced |
| `show-firewall-address6-created.txt`, `show-full-configuration-firewall-address6-created.txt` | `show [full-configuration] firewall address6 "netops-a3-net"` | after the Admin create of 2001:db8:a3::/64 (live run); uuid replaced |
| `show-firewall-address6-iprange.txt`, `show-full-configuration-firewall-address6-iprange.txt` | same for `netops-a3-net2` | iprange: `set type iprange` is shown, no `ip6` |
| `show-firewall-addrgrp6-created.txt`, `show-full-configuration-firewall-addrgrp6-created.txt` | `show [full-configuration] firewall addrgrp6 "netops-a3-grp"` | full configuration: `exclude disable` (profile `fixed`) |
| `show-firewall-policy-ipv6-disabled.txt` | `show firewall policy 230363` | disabled IPv6 policy created by Admin (existing profile) with the A3 objects; uuid replaced |
| `show-router-static6-blackhole.txt`, `show-full-configuration-router-static6-blackhole.txt` | `show [full-configuration] router static6 63` | blackhole route created disabled by Admin: FortiOS prints `set vrf 0` also in the short show (profile `fixed`), no `device`/`gateway` |

Addresses: the lab uses documentation prefixes 2001:db8:a3::/48 for its test objects; the provider prefix of `wan1`
and its gateway were mapped to 2001:db8:1::/64 by `components/netops-helper/tests/support/anonymize_fixture.py
--check` (residual check clean). The anonymiser mapping stays outside the repository.

## A3 follow-up captures, 2026-11-23

Live run on the same FortiGate-60F 7.6.8 build3744 (check account, held sessions).

| File | Command | Notes |
|---|---|---|
| `next-firewall-address6-default-prefix-dialog.txt` | `next` of `edit "netops-a3r2-any"` with only a comment (write account) | FortiOS asks for a confirmation of an entry at ::/0; the same answer without a prompt was read for `set ip6 ::/0` (probe) |
| `show-firewall-address6-default-prefix.txt`, `show-full-configuration-firewall-address6-default-prefix.txt` | `show [full-configuration] firewall address6 "netops-a3r2-any"` | saved at ::/0 with a comment after the confirmation (outside Admin): show prints uuid and comment only, the full configuration `type ipprefix` and `ip6 ::/0`; uuid replaced |
| `show-firewall-local-in-policy6.txt`, `show-full-configuration-firewall-local-in-policy6.txt` | `show [full-configuration] firewall local-in-policy6 63` | temporary disabled accept rule naming the address group `netops-a3r2-outer` in srcaddr (written outside Admin, removed after the run); interface name mapped by `anonymize_fixture.py --name` (lab name → `host01`), uuid replaced |

## Names with a space, 2026-11-25

Lab FortiGate-60F 7.6.8 build3744, one held SSH session of the write test account (lab preparation outside Admin):
two address6 objects (one with spaces in its name), an addrgrp6 holding both, a second addrgrp6 holding the first
group, and a disabled firewall policy matching the second group in `srcaddr6` and the spaced address in `dstaddr6`
were created, shown and deleted in the same session; the final `show` of each table equalled the state before.

| File | Command | Notes |
|---|---|---|
| `show-firewall-address6-spaced-names.txt` | `show firewall address6` | the name with spaces is printed quoted in `edit` |
| `show-firewall-addrgrp6-spaced-names.txt` | `show firewall addrgrp6` | each member quoted, a member with spaces as one quoted string |
| `show-full-configuration-firewall-addrgrp6-spaced-names.txt` | `show full-configuration firewall addrgrp6 "<group>"` | defaults `color 0`, `comment ''`, `exclude disable`, `fabric-object disable` |
| `show-firewall-policy-spaced-names.txt` | `show firewall policy <id>` | the policy prints `srcaddr6`/`dstaddr6` quoted |

Edits (derived): uuid values replaced with documentation values (the factory objects `all`/`none` with the values of
`show-firewall-address6.txt`); the test object names and the comment were renamed consistently to the `netops a3s` /
`netops A3 test` form of this directory; the policy id of the capture is replaced with `5107` (the last digits of its
documentation uuid) and its two interfaces with `port2` (srcintf) and `port3` (dstintf), names the simulator of this
directory does not use for another policy. The prefixes were documentation prefixes on the device already.

## Member names with a space, FortiOS 8.0.2 (2026-11-25)

FortiGate 80F (HA primary) with FortiOS 8.0.2 build0251, one held SSH session of an administrator account: two
temporary `firewall address6` objects (`netops net6 a` with a space and `netops-net6-b`) and the group
`netops-grp6-space` with both members were created at the CLI, read, and deleted; `show firewall address6` and
`show firewall addrgrp6` were equal before and after.

| File | Command | Notes |
|---|---|---|
| `show-firewall-addrgrp6-member-space.txt` | `show firewall addrgrp6 "netops-grp6-space"` | FortiOS quotes every member name, the one with a space too; uuid replaced |
| `show-full-configuration-firewall-addrgrp6-member-space.txt` | `show full-configuration firewall addrgrp6 "netops-grp6-space"` | uuid replaced |
