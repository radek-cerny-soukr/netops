# Provenance – fixtures/exos_aaa

Real answers of the lab X440-G2-12p-10G4, ExtremeXOS 33.7.1.6-patch1-11, read on 2026-12-02
while accounts, a RADIUS netlogin server, a TACACS+ server, SNMPv3 user/group/view/access/target and MAC network login
were configured for the measurement (all removed afterwards; `show configuration` before = after).

- Check account `netops-ro` (EXOS `user`): `show radius` and `show radius netlogin` (exit status 250 with a complete
  answer), `show tacacs`, `show snmpv3 user|group|access|mib-view|target-addr|target-params NAME` (present and absent
  forms), `show netlogin`, `show netlogin port N` (network login off, and on without a client yet), `show lldp ports 11
  detailed` (with and without the LLDP-MED voice policy).
- Write account (`show accounts`; the check account is refused: "This user does not have permissions for this
  command.").

Anonymized: lab addresses → 192.0.2.66 (RADIUS/TACACS+/trap host) and 192.0.2.111 (switch); every encrypted shared secret (`#$...`) replaced by one
fixed dummy value; the client MAC prefix replaced by 00:00:5e:00:53. Whitespace (tabs) is as the switch printed it.
