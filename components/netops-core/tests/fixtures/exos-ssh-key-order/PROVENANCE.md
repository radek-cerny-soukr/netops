# ExtremeXOS SSH user key order

`saved-diff.txt` derives from `show configuration difference NAME` on an
X440-G2-12p-10G4 running ExtremeXOS 33.7.1.6-patch1-11. After a reboot, the
native comparison reported one hunk with two removed lines and two added
lines. Each removed line was byte-for-byte identical to its added
counterpart, including the key data and bound user. Only their positions in
the two lists differed.

The excerpt preserves the hunk line counts, line types and order. Its line
numbers are relative to the excerpt. The first context comment represents the
native exsshd module header so the fixture can exercise attribution. The filename,
timestamps, key names, public key data and user names are synthetic. Context
outside the key records was replaced with comments. Trailing spaces were
removed. The fixture defines no usable key.

The vendor documents the binding command and the relationship between keys
and users in the [ExtremeXOS command reference](https://documentation.extremenetworks.com/exos_commands_32.3/GUID-0347A16E-932E-4E91-805A-DBC8EC539F82.shtml).

`saved-diff-context-zero.txt` projects the same redacted hunk to zero
context to exercise missing module attribution. Its line numbers are relative to
the excerpt.
