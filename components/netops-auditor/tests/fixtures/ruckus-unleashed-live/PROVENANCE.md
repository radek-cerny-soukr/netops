# Ruckus Unleashed live read (Auditor)

R610 Unleashed 200.15.6.212.27, živé čtení, anonymizováno.

- Source: a read-only SSH session to an R610 master AP running Unleashed 200.15.6.212.27,
  captured on 2026-12-03 in a separate session from the live Auditor `ruckus_unleashed` collection.
  The session logged in at the CLI prompt, ran `enable` and then only `show sysinfo`,
  `show wlan all`, `show config` and `show mgmt-acl all`.
- Line endings: the CLI echoed each command with CR LF and ended every reply line with CR CR LF.
  The files store LF only. `test_ruckus_auditor.py` restores the observed framing during replay.
- Secrets: values of every line whose label names a password, passphrase, PSK, key, secret,
  community, phrase or token were replaced with `<redacted>` in memory before the capture was written.
  The account password and those values were absent from the stored capture. Only the presence of a value is relevant
  to the parser. One non-secret label value that contained a replaced substring was restored to its original text.
- Then `components/netops-helper/tests/support/anonymize_fixture.py` replaced MAC and IPv4 addresses,
  the serial number, host and AP names, SSIDs, WLAN names, AP description and location and the
  account and SNMPv3 user names (`--check` passes). The mapping file was deleted.
- Synthetic fixture gate: the device prints the build with the word `build` before its last part. Auditor
  fixtures allow no four-octet strings, so `show_sysinfo.out` stores the five-part form and the test restores
  the device spelling before replay. The public NTP server name in `show_config.out` was replaced with
  `ntp.example.org`. Both changes keep every projected fact.
- The live collection produced the snapshot digest recorded as `LIVE_SNAPSHOT_SHA256`. Anonymization changes
  only values outside the projection, so the replay reproduces that digest.
