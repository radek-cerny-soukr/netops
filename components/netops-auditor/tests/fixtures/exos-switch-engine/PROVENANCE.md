# Switch Engine `show configuration` dumps (5320-48T-8XE, 4220-12P-4X)

Live `show configuration` reads of 2026-12-05 over an SSH exec channel, the same bytes the Auditor collected from
each switch (33.7.1.6-patch1-32). The 5320 dump ends with `# Module vpex configuration.`, the 4220 dump with
`# Module vsm configuration.`; each header is followed by `#` and a line feed.

Before anonymization the password hashes were replaced by `encrypted "<redacted>"` and the SSH public key data by
`<redacted-public-key>`; the SNMPv3 engine id (derived from the system MAC) was replaced by a documentation MAC.
The account and SSH key names were replaced by `userNN` and `hostNN`. The public SNTP server name was replaced with the reserved name `ntp-a.example`. Both files then passed
`components/netops-helper/tests/support/anonymize_fixture.py --check` without residual identifiers. The width of
the spaces after a renamed account or key differs from the device output, so the sha256 differs from the live
snapshot. The matching `show version` and `show switch` captures are in
`components/netops-helper/tests/fixtures/real/exos/switch-engine_33.7.1.6-patch1-32/`.
