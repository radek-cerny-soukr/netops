# FortiOS runtime readbacks

The command responses were captured on FortiGate-60F running FortiOS 7.6.8 build3744. The repository anonymizer replaced addresses, accounts and the interface description. The versions capture contains three complete packages from the response.

| Fixture | Command |
| --- | --- |
| `arp.txt` | `get system arp` |
| `bans-empty.txt`, `bans-present.txt` | `diagnose user banned-ip list` |
| `bgp-absent.txt`, `bgp-established.txt` | `get router info bgp neighbors <IPv4>` |
| `default-gateway.txt` | `get router info routing-table database \| grep ' via '` |
| `sessions.txt` | `get system admin list` |
| `update-status.txt` | `diagnose autoupdate status` |
| `update-versions.txt` | `diagnose autoupdate versions` |

Tests derive changes to the captured rows for subsequent readbacks. `get router info bgp neighbors <IPv4>` returned an empty response when no peers were configured. The `bgp-absent.txt` message comes from the same command with BGP enabled and an absent peer. `bgp-established.txt` retains the peer identity, state and route refresh capability from the device reply.

The scoped-action tests derive expanded IPv6 and IPv4-mapped session endpoints from `sessions.txt`. The mixed-session tests combine that capture with an anonymized HTTPS row in the format of Fortinet's CLI example and derived console rows with no device or source endpoint. Fortinet shows both connection types in the same CLI table. [Fortinet HTTPS CLI example](https://community.fortinet.com/fortigate-3/technical-tip-wrong-pki-admin-name-is-shown-on-fortigate-218600), [Fortinet console and HTTPS examples](https://community.fortinet.com/fortigate-3/technical-tip-examining-the-administrators-cpu-memory-and-sessions-widgets-on-a-fortigate-vm-running-fortios-v8-0-229732)

The built-in profile fingerprint regression follows Fortinet's guidance for FortiOS 7.4 and later. The built-in `super_admin_readonly` profile is hidden from the profile list and cannot be edited in the CLI or GUI. [Fortinet built-in access profile behavior](https://community.fortinet.com/fortigate-3/unable-to-run-diagnostic-commands-in-fortigate-cli-for-an-admin-user-with-super-admin-readonly-profile-208208)

The gateway fixture appends an indented next-hop row in the format of the measured FortiOS routing-table capture used for IPsec testing. The prefix is printed once for the group of next hops. The tunnel row was captured from the same route database command and anonymized.

`bans-causes.txt` replays six temporary bans added with the six CLI causes on
FortiOS 7.6.8 build3744. The administrative ban used expiry zero. The same
build returned `set timezone "Europe/Prague"` and `set timezone "Asia/Kolkata"`
in the targeted global configuration read. `timezone.txt` replays the
corresponding `get system global | grep '^timezone '` read of the Prague zone.
Fortinet also documents the CLI causes, the zero expiry and example list rows
for policy-generated bans in its [IP ban CLI guide](https://docs.fortinet.com/document/fortigate/7.4.8/administration-guide/944492/ip-ban-using-the-cli)
and [security profile guide](https://docs.fortinet.com/document/fortigate/7.6.2/administration-guide/49251/ip-ban-using-security-profiles).

## FortiOS 8.0.3 build0253 (FortiGate 80F HA primary, 2026-12-05)

`bans-empty-803.txt`, `sessions-803.txt` and `checksum-ha-803.txt` replay `diagnose user banned-ip list`,
`get system admin list` and `diagnose sys ha checksum show` read in one SSH session of the super_admin test
account on the HA primary (19:17 UTC). The prompt was removed. In
the session row the account is replaced by `user01`, the device address by 192.0.2.100 and the client address
by 203.0.113.254 (column alignment kept). The HA checksum answer is unchanged: on an HA member it holds a
`debugzone` block before the `checksum` block. The ban list and the time zone answer
(`timezone            : Europe/Prague`) had the same form as on 7.6.8.
