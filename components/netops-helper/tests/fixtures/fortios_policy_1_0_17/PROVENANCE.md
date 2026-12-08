# FortiOS full-redaction records of NetOps 1.0.17

Stored artefacts of `tests/test_config_fortios_policy_upgrade.py`, written on 2026-12-05 by the Helper of
1.0.17: the sources of `components/netops-helper/src` at commit `af00a6a3` (field policies
`config-fortios-7.6.8.json` and `-8.0.2.json` with the switch-controller lldp-profile field `802`), run in the
engine image of the 1.0.18 tree (only `components/netops-helper/src` mounted from `af00a6a3`) with
`make_fixture.py` as a test module, `NETOPS_FIXTURE_OUT` set to an output directory, and copied unchanged.

- `identifiers.json`: `config_fortios._policy(version).identifier` and the backup variant of both 1.0.17 policies.
- `plain/`, `tlvs/`: an ordinary read retained in `config-history/<target>/`, its approved baseline in
  `config-baselines/` and a backup, through the real bridge, proxy, engine, redaction and stores of 1.0.17 on the
  test target `router-b` of `test_config_diff_ios_family.py` (FortiGate-60F 7.6.8 build3744 identity). The
  configuration is the synthetic 60F interface capture of `fg60f-global.conf` plus the LLDP profile of
  `SCENARIOS` in the test: `plain` sets neither TLV field, `tlvs` sets `802.1-tlvs` and `802.3-tlvs`, which 1.0.17
  hid as `<UNVERIFIED:unclassified-field>`.
- `ids.json`: the snapshot IDs of the read and the backup and the redaction profile of the read.

The files hold redacted text only (no credential of the test target); the directory and file names are the
target hash and shape hash of 1.0.17 and must not be renamed.
