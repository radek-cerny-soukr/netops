# FortiADC live collection test inputs

The collection tests (`test_fortiadc_collect.py`, `test_fortiadc_live_validation.py`,
`test_fortiadc_visibility.py`, root `tests/v1/test_fortiadc_audit_parity.py`) read existing captures in place and
derive variants in code (`fortiadc_fake.py`); this directory holds no device output of its own.

| Input | Source | Use |
|---|---|---|
| `get system status` body | `components/netops-helper/tests/fixtures/real/fortiadc/fortiadc-kvm_7.6.7_adc_statistics_20261117/status.out` (real FortiADC-KVM 7.6.7 build0676 capture, anonymized) | Its first line carries the exec framing `FortiADC-KVM # ` and the file ends with the closing prompt. `fortiadc_fake.status_body` removes both: the live interactive session of Core consumes the echoed command and the prompt, so its body starts with `Version:` in column 0 (measured live on FortiADC-KVM 7.6.7 build0676, 32 lines). |
| Admin `get_system_status.txt` | `components/netops-admin/tests/fixtures/fortiadc_767_0676/get_system_status.txt` | Unchanged it is `prompt-in-data` (the prompt is data inside a confirmed body); after `status_body` removes the exec framing it yields the same identity. |
| Export | `tests/v1/fixtures/fortiadc_7_6_7_full_export.conf` (220 477 B, redacted real `show full-configuration` of FortiADC-KVM 7.6.7 build0676) | Real structure of shape A: first block `config system global`, last blocks `security web-vulnerability-scanner task/integration`. |
| `netops-audit` account | derived: `fortiadc_fake.with_account` inserts an administrator without `is-system-admin` and an access profile reading all nine areas (as created live) or a system administrator | Visibility and scope tests. |
| `user01` account | the export's own second administrator (`is-system-admin no`, profile without `networking`, `share-resource`, `user`) | The limited profile of a read account (`netops-read` in the lab has the same areas). |
| Shape B, broken bodies, canaries | derived in the tests from the export | Validation, VDOM gate, redaction. |

Live facts behind the derived inputs (FortiADC-KVM 7.6.7 build0676, 2026-11-25): an access profile without
`networking` makes the export omit `config system interface`; an account without `is-system-admin` does not see
the other administrators in `config system admin`; the export runs through the terminal pager (more than 256,
at most 512 continuations).
