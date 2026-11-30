# FortiOS administrator trusthost reads

Read-only SSH capture on 2026-11-25 from FortiGate-60F 7.6.8 build3744 and
FortiGate-80F HA 8.0.2 build0251. The test account could see its own configuration and
SSH session. The commands were `get system status`, `show system admin <reader>`,
`show full-configuration system admin <reader>`, and `get system admin list`.
The latter three files retain the slot and session columns used by the tests.
Other configuration lines and sessions were discarded. Account and profile names,
interface, addresses, port and login time were replaced before saving the captures.
Slot addresses and session sources use a consistent mapping to documentation addresses.

The read-only captures show which values compact show omits. The simulator adds
a second managed session and a rescue session using the same column layout.
Independent IPv6 and IPv4 login behavior, the privileges of the automation stitch
and the rollback on loss of a fresh login require live acceptance.

The 7.6.8 multi-administrator fixtures model compact `show system admin` and
`show system accprofile` output for a global writer. They use synthetic account
names, permissions and documentation addresses. The built-in `super_admin` role
is absent from the profile table, as on the device.
