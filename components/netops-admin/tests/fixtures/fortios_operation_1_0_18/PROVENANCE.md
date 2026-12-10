# FortiOS operations of Admin 1.0.18 on a device with a value of class credential-attribute

Stored state of `tests/test_fortios_credential_attribute_upgrade.py`, written on 2026-12-09 by Admin 1.0.18.

**Source.** Commit `953dee6438166ceb2c2b1dd804e71e0f7d6a4b93` (`953dee64`) is the released tree of 1.0.18 (the last
commit of the 1.0.18 release; this repository has no tag object for it). The sources of `components/netops-admin/src`,
`components/netops-auditor/src`, `components/netops-helper/src`, `components/netops-core/src` and `src` were taken
from `git archive 953dee64` and mounted in place of the sources of the engine image of the 1.0.19 tree
(`release/engine-regression.Dockerfile`, Python 3.15.2, `--network none`), with `make_fixture.py` mounted into the
tests directory of the 1.0.19 tree (`tests/fake_fortios.py`, `tests/test_af2_fortios_redaction.py`,
`tests/test_execute.py`, `tests/approved_apply.py`, `tests/enrollment_helpers.py` and `tests/conftest.py` are the same
files in both trees) and `NETOPS_FIXTURE_OUT` in the container's temporary directory; the output was copied unchanged.
`make_fixture.py` checks that it runs the 1.0.18 sources (no `netops_core.credential_attributes`) and that Admin
1.0.18 published the SDN connector `service-account-key` value and masked the VAP `sae-password` values.

The simulated FortiGate (`Device` of the test) holds the VAP block of the FortiGate-60F 7.6.8 capture (anonymised
values) and an SDN connector whose `service-account-key` no field policy lists. The state directory of each run uses
the test key `b"k" * 32`, which is written by the test and not stored here (`state/secret-tag.key` is left out).

- `interrupted/`: `firewall address` create `new-host` (the default request of the tests), approved and applied; the
  Admin process ended right after the block that creates the object reached the device, with the safeguard armed
  (`make_fixture.py` raises a `BaseException` from the simulated write). `state/` and `audit/` are the state directory
  and the audit log after that end; `device.json` holds the blocks the FortiGate received, its clock and the outcome
  of `recover` under 1.0.18 itself (`reverted`, reason `interrupted`).
- `confirmed/`: the same request applied and confirmed; `device.json` holds the change id, the blocks the FortiGate
  received, its clock and the outcome of the undo preview under 1.0.18 itself (`ready`).

The secret value is invented for the test; no file holds a credential of a real target, and no file holds the value.
