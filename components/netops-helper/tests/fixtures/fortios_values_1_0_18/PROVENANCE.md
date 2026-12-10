# FortiOS and FortiADC records of NetOps 1.0.18 (value rules `secret-class-values-2`)

Stored artefacts of `tests/test_config_fortios_values_upgrade.py`, written by the Helper of NetOps 1.0.18.

**Source.** Commit `953dee6438166ceb2c2b1dd804e71e0f7d6a4b93` (`953dee64`) is the released tree of 1.0.18: the last
commit of the 1.0.18 release (`CHANGELOG.md` `## 1.0.18 - 2026-12-08`); this repository has no tag object for it. The
sources of `components/netops-helper/src`, `components/netops-core/src` and `src` were taken from `git archive 953dee64`
and run in the engine image of the 1.0.19 tree (`release/engine-regression.Dockerfile`, Python 3.15.2,
`--network none`) with `make_fixture.py` as a test module of the 1.0.19 tests, `TMPDIR` and `NETOPS_FIXTURE_OUT` on
a writable directory (for `values/` and `identifiers.json` the container's `/tmp`), and the output copied unchanged.

- `plain/`, `webhook/` (written 2026-12-08): an ordinary read retained in `config-history/<target>/`, its approved
  baseline in `config-baselines/` and a backup, through the real bridge, proxy, engine, redaction and stores of 1.0.18
  on the test target `router-b` of `test_config_diff_ios_family.py` (FortiGate-60F 7.6.8 build3744 identity). The
  configuration is the synthetic capture of `test_config_history_fortios.py` plus one automation-action webhook of
  `SCENARIOS` in the test: `plain` with a URL without a token in its path, `webhook` with a Discord webhook URL whose
  path holds an invented token, which 1.0.18 stored in clear.
- `values/` (written 2026-12-09, the same way): the scenario `values` of the test, a JSON `http-body` with a `token`
  member (masked by 1.0.18) before a `routing_key`, a second Discord webhook URL, a FortiToken Mobile activation code next to an
  empty one and a local user password (masked by 1.0.18) after them. 1.0.18 stored the routing key, the webhook token
  and the activation code in clear.
- `visible/`, `vdom/` (written 2026-12-09, the same way, `test_backup_read_and_baseline_of_1_0_18` of these two
  scenarios only): `visible` adds the account of the test target with an access profile of full visibility
  (`config system admin`, `config system accprofile`; the records are complete), a Discord webhook URL with a token
  in its path and an activation code; `vdom` holds a webhook URL inside `config global` and an activation code in
  each of two VDOMs (`config vdom` / `edit <vdom>` / `config user fortitoken`, the form and the VDOM names of the
  multi-VDOM captures in `fixtures/real/fortinet/fortigate60f_7.6.8_multivdom`). 1.0.18 stored the tokens and the
  codes in clear.
- `identifiers.json` (rewritten 2026-12-09 by `test_policy_identifiers_of_1_0_18` of the 1.0.18 code): for FortiOS
  `config_fortios._policy(version).identifier` and the backup policy identifier of both 1.0.18 field policies (they
  are the same in 1.0.18; unchanged from the first run); for FortiADC, under `fortiadc` and the version
  of its only field policy (`config_fortiadc.SUPPORTED`, which redacts every FortiADC firmware), the identifier of the
  archives 1.0.18 wrote (`archive`, `config_fortiadc.policy_for(...).identifier`) and the 1.0.17 identifier that
  1.0.18 read as well (`version_1`).
- `ids.json`: the snapshot IDs of the read and the backup and the redaction profile of the read.

The tokens, keys and codes are invented for the test; no file holds a credential of a real target. The directory and
file names are the target hash and shape hash of 1.0.18 and must not be renamed.
