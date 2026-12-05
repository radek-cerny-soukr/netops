# EOS E21 maintenance fixtures

Not measured on a device. `show-version__*.txt` keep the layout of the measured cEOSLab 4.36.1F answer
(`eos_4_36_1F/show-version.txt`) with the model and image lines of physical Arista switches (DCS-7050SX3-48YC8,
CCS-720XP-48ZC2); serial and MAC lines are the anonymised values of the measurement. `show-boot-config__doc.txt`,
`dir-flash__doc.txt` and `verify-sha512__doc.txt` follow the layouts of the Arista EOS User Manual (Boot and reload,
File management); the SHA-512 is the digest of a fixture string, not of an EOS image. The live capture on
cEOSLab and on a physical switch is a follow-up scenario.

- cEOSLab 4.36.1F `show boot-config` and `dir flash:`, 2026-12-02. Capture keeps boot state and the flash header, image rows and capacity. The switch had no selected image and no image files. The published capture omits the Aboot password field and unrelated file names.
- cEOSLab 4.36.1F `show version | json`, 2026-12-02. Kept only the four fields used by Admin and replaced the serial and boot timestamp. The two-image replay combines this field layout with the documented flash and image examples.
- cEOSLab 4.36.1F, `show session-config` header, 2026-12-02. The capture was filtered on the device to the framing lines. The session name is a placeholder for the command argument.
- cEOSLab 4.36.1F, `show snmp user | json`, 2026-12-02. The capture retains the local user fields used by Admin and replaces the user and group names. Localized configuration keys are derived for each replay from synthetic reference material. The live form of their running-config statement was `v3 localized … auth sha256 … priv aes …`.
- cEOSLab 4.36.1F omitted the generated local engine ID from running configuration and the v3 group from `show snmp user | json` after removal of the last local user, with no configured receivers. The replay covers the observed omission and the case where the ID remains configured.

The four `show-configuration-sessions-…__ceos.json` fixtures were captured with
`show configuration sessions detail | json` on cEOSLab 4.36.1F on 2026-12-02,
12:51:34–12:52:10 UTC. The live transcript is Git blob
`f9abda6e95f0fdcd15b3293405b33a210ec745c8` (`git show` can display the object in
the repository that holds the live evidence). The session label was replaced
with `sample-session`. The timer entry reports `committed` and the top-level
timer names that entry. Confirmation removes the timer and keeps the committed
entry in the detailed list. Expiration removes the timer and the entry and
emits timeout and revert log messages.

`show-users-detail-fallback__ceos.json` retains the established SSH row reported
by `show users detail | json` on cEOSLab 4.36.1F (engineering build 48405728)
on 2026-12-02, 13:53:28–13:53:41 UTC. The switch had a timed AAA policy with
an unavailable RADIUS endpoint followed by `local`. A fresh password login was
allowed and EOS reported `authMethod: local`. The fixture retains authentication,
service and state, uses placeholder VTY, username and timestamp values, and
omits other sessions and fields. The transcript is Git blob
`c65e90c5a51d2468ab33d0cb67181be4c2e40285`.

`enrollment-baseline__1.0.15.json` contains the account baseline digest and
enrollment certificate reproduced in an export of 1.0.15
(`09a3e08651ab30d48859097eef7ecde95a3f32dc`). The released `FakeEos` and runtime
setup were used with the console authentication line, sample role and notification
settings from the migration regression. The released Admin observer calculated
the accounts digest, and the released test helper used the released
`enrollment.binding` to write the certificate with a deterministic change ID.

`enrollment-baseline__1.0.16-migrated.json` holds the exact bytes of the account
baseline written by the EOS 1.0.15 migration of the 1.0.16 tree
(`0257c770a4237847074fc908472add37a78aa1ea`, the parent of the commit that removed it).
It was captured on 2026-12-03 in the engine test image of that tree. The released
`FakeEos` and runtime setup used the console authentication line and sample role
of the migration regression. They loaded the certificate and account digest from
`enrollment-baseline__1.0.15.json`, ran an approved interface write with Admin
version 1.0.16 and stored the resulting baseline file.
