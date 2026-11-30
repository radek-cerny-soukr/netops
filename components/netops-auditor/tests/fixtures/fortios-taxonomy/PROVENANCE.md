# FortiOS taxonomy fixture provenance

The six rule triplets under `../rules/fortios.*/` use derived examples and documentation-only
addresses and names. Positive and negative cases use the default-elided syntax of `show`.
The third case exercises a missing or restricted field or table. The tests supply visibility
separately. The default-elided REST and offline regressions use `../fortios_clean.conf`
and the documented SNMP and SSH blocks. The FortiOS 7.6.8 section inventory in
`../real-sections/fortigate-60f-7.6.8.txt` shows that some default-only sections and empty tables are omitted.

See the [vendor CLI references](../../../docs/fortios.md#cli-references) for each rule.

`ro.txt` and `full-redacted.txt` are derived replays of the visibility pattern described in
`docs/channels.md`. The common headers follow the existing `../real-sections/` inventories, and
the administrator syntax follows `../rules/fortios.mgmt.default-admin-account/positive.conf`.
The account, profiles, and safeguard are examples. Empty sections and object differences are
intentional to model visibility and exercise coverage.

`ldap-empty-full.conf` is the empty `show full-configuration user ldap` readback from a
FortiGate 60F running FortiOS 7.6.8. `admin-full.conf` is a reduced replay based on that
device's full administrator readback. It keeps a single example account and the relevant
field forms, substitutes documentation ranges, and omits credentials and unrelated fields.
`ldap-admin.conf`, `ldap-admin-full.conf`, `ldap-group-full.conf` and `ldap-configured-full.conf`
are readbacks from the same FortiGate 60F running FortiOS 7.6.8. A temporary LDAP server, a user
group with that server as its member and a remote administrator of that group were configured for
the capture and removed afterwards. `ldap-admin.conf` holds the `show` output of `system admin`,
`user group` and `user ldap`. The other three files hold the `show full-configuration` output of
the same tables, which adds the FortiOS defaults that `show` leaves out. The LDAP server and the
group are unchanged apart from their names. The administrator files keep the remote administrator
and one `super_admin` account and leave out the other accounts. Object, account and profile names
are replaced with examples, and `set password` lines are left out. The server and trusted host use
a documentation address. The remote administrator has a password because FortiOS 7.6.8 refused to
create the account without one.
