# FortiOS and FortiADC golden texts of the strict port check

Used by `components/netops-core/tests/test_disclosure_strict_forti.py`. Every text here is redacted output or a
synthetic capture; no credential of a real device.

## Captures

| Name | Platform, firmware | Capture (repository path) | Kinds |
|---|---|---|---|
| `fortiadc-7.6.7-live` | FortiADC-KVM 7.6.7 build0676 | `tests/v1/fixtures/fortiadc_7_6_7_full_export.conf` (the anonymised live export; 87 values and edit names already `<UNVERIFIED:unclassified-field>`) | config |
| `fortios-7.6.8-60f` | FortiGate-60F 7.6.8 build3744 | `tests/v1/fixtures/fortios_60f_7_6_8_show.conf` | config, backup |
| `fortios-7.6.8-clean` | FortiGate-60F 7.6.8 build3744 | `tests/v1/fixtures/fortios_clean.conf` | config, backup |
| `fortios-8.0.2-80f-vlans` | FortiGate-80F 8.0.2 build0251 | `components/netops-helper/tests/fixtures/real/fortinet/fortigate80f_8.0.2_build0251/captures_20261110/vlan_config.txt` | config |
| `fortios-8.0.2-80f-ports` | FortiGate-80F 8.0.2 build0251 | `…/fortigate80f_8.0.2_build0251/captures_20261110/managed_ports_config.txt` | config |
| `fortios-8.0.3-80f-lldp` | FortiGate-80F 8.0.3 build0253 (policy 8.0.2 by the selection rule) | `…/fortigate80f_8.0.3_build0253/lldp_profile_full.txt` | config |
| `fortios-7.6.8-synthetic` | FortiGate-60F 7.6.8 build3744 | `synthetic-7.6.8.conf` here: synthetic blocks for the rules the real captures do not reach (LLDP TLV fields, FortiToken activation code, scripts, HTTP header tables, custom command, `rule iotd`, SNMP labels, a known secret of the target `StrictE6KnownSyntheticQv`, an unlisted section) | config, backup |

`fortiadc-7.6.7-live-values` (manifest only) is the live export with each hidden value and edit name replaced by
`fixture-hidden-N` (`make_golden.py`, `hidden_values`): 1.0.17 gives the same text as for the export, and the
standard text equals `standard_hidden_values` of the standard text of the export (both checked by the run).

## Files

- `<name>.<kind>.1.0.17.txt`: the output of the released 1.0.17 (`configuration.redact(capture, known secrets,
  "all", policy=…)` with `config_fortios.policy_for(firmware, backup=kind == "backup")` or
  `config_fortiadc.policy_for(firmware)` of 1.0.17), that is the text its `config_read`/`config_backup` stored
  before the response chain.
- `<name>.standard.txt`: the standard text of this tree (the same call with the current Helper; a backup uses the
  same policy as a read, which the run checks).
- `manifest-1.0.17.json`, `manifest-standard.json`: per output the capture SHA-256, firmware, kind, output
  SHA-256, line count and the redactor's withheld-record count. The test checks the output hashes.

## How they were made

- Tag `v1.0.17` (tag object `5791f7d11a9b3e00770ecf516f05bc4c1c4adbcf`, commit
  `54fb2d102bbb04590448bd44b2ae2deb5fd34648`) fetched from the release bundle;
  `git archive v1.0.17 -- components/netops-core/src components/netops-helper/src src`.
- The tree under test exported with `git archive HEAD` (without `ref/`, `TASK.md`, `RESULT.md`); product image
  built from it (`docker build --build-arg SOURCE_DATE_EPOCH=<commit time>`, Python 3.15.2), which supplies the
  interpreter and the locked dependencies for both runs.
- Both runs in that image, `--network none --read-only`, the sources mounted read-only and first on the path:

```sh
PYTHONPATH=/rel/components/netops-core/src:/rel/components/netops-helper/src:/rel/src \
  python -B components/netops-core/tests/fixtures/disclosure-strict/forti/make_golden.py \
  --release 1.0.17 --repo /repo --out /out        # /rel = the v1.0.17 archive
PYTHONPATH=… python -B …/make_golden.py --release standard --repo /repo --out /out   # /rel = the export
```

The manifests record the Helper directory each run imported (`/rel/components/netops-helper/src/netops_helper`).
Regenerate only on purpose: the 1.0.17 texts must not change; the standard texts change with the standard
redaction, and the port check must then pass again.
