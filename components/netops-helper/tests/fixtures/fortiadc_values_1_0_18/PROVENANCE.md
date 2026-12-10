# A FortiADC record of NetOps 1.0.18 with a value of class credential-attribute

Stored artefacts of `tests/test_config_fortiadc_credential_attribute.py`, written on 2026-12-09 by the Helper of
NetOps 1.0.18.

**Source.** Commit `953dee6438166ceb2c2b1dd804e71e0f7d6a4b93` (`953dee64`) is the released tree of 1.0.18 (the last
commit of the 1.0.18 release; this repository has no tag object for it). The sources of
`components/netops-helper/src`, `components/netops-core/src` and `src` (and the other components) were taken from
`git archive 953dee64` and mounted in place of the sources of the engine image of the 1.0.19 tree
(`release/engine-regression.Dockerfile`, Python 3.15.2, `--network none`), with `make_fixture.py` mounted as a test
module of the 1.0.19 tests and `NETOPS_FIXTURE_OUT` in the container's temporary directory; the output was copied
unchanged. `make_fixture.py` checks that it runs the 1.0.18 sources (no `netops_core.credential_attributes`) and that
1.0.18 stored the value in clear.

- `config-history/`: the encrypted FortiADC archive (AES-GCM with the test key `b"1" * 32` of the `archive_paths`
  fixture of `tests/test_config_backup.py`) of an ordinary `config_read` through the real bridge, proxy, engine,
  redaction and store of 1.0.18 on the test target `router-b` (the FortiADC capture `full-projection.out` of
  `fixtures/fortiadc_adc_health` plus one load-balance persistence entry with `cookie-signing-key`, a field of a newer
  firmware that the FortiADC 7.6.7 policy does not list). Its profile is the identifier that 1.0.18 computed for its
  FortiADC archives (`fortios_values_1_0_18/identifiers.json`, `fortiadc` `archive`).
- `ids.json`: the snapshot ID and the redaction profile of the read and the profile of the stored record.

The value is invented for the test; no file holds a credential of a real target. The directory and file names are the
target hash and shape hash of 1.0.18 and must not be renamed.
