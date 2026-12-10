# A FortiOS plan of Admin 1.0.18

Stored artefacts of `tests/test_fortios_plan_values_upgrade.py`, written on 2026-12-09 by Admin 1.0.18.

**Source.** Commit `953dee6438166ceb2c2b1dd804e71e0f7d6a4b93` (`953dee64`) is the released tree of 1.0.18 (the last
commit of the 1.0.18 release; this repository has no tag object for it). The sources of `components/netops-admin/src`,
`components/netops-auditor/src`, `components/netops-helper/src`, `components/netops-core/src` and `src` were taken
from `git archive 953dee64` and run in the engine image of the 1.0.19 tree (`release/engine-regression.Dockerfile`,
Python 3.15.2, `--network none`) with `make_fixture.py` copied into the tests directory of the 1.0.19 tree and
`NETOPS_FIXTURE_OUT` in the container's `/tmp`; the output was copied unchanged.

- `plan.json`: `engine.build_plan("fortios", ...)` of Admin 1.0.18 (`admin_version` 1.0.18) for the default request of
  the tests (`firewall address` create `new-host`) over the public text, with the test key, of the configuration
  `BEFORE` of the test: a Discord webhook URL, a PagerDuty-style `http-body` with a `routing_key` and a FortiToken Mobile
  activation code, which Admin 1.0.18 published.
- `after.conf`: the configuration after the change as Admin 1.0.18 predicts it (`prediction.snapshot_after`); Admin
  1.0.18 verified the plan against it (`after`) and against the configuration before it (`before`).

- `plan-vdom.json`, `after-vdom.conf` (`test_vdom_plan_of_1_0_18`, written 2026-12-09 the same way): the same request
  in the VDOM `root` of a multi-VDOM device, planned over the view Admin composes (`fortios_write_scope.project`) of
  the scoped configuration `VDOM_BEFORE` of the test (the webhook inside `config global`, the address and the
  activation code inside `config vdom` / `edit root`), and the configuration after it.
- `plan-comment.json`, `after-comment.conf` (`test_comment_plan_of_1_0_18`, written 2026-12-09 the same way): an update
  of the comment of `existing-host` in `COMMENT_BEFORE`, whose comment holds a Discord webhook URL with a token in its
  path; the plan records that URL as the state before the change.
- `record-crash.json`, `record-unknown.json` (`test_record_crash_of_1_0_18`, `test_record_unknown_of_1_0_18`, written
  2026-12-09 the same way; read by `tests/test_admin_plan_output_1_0_18.py`): Admin 1.0.18 runs `execute.apply` (the
  approved preview of `approved_apply`, the runtime of `test_execute.make_runtime`) of an update of the subnet of the
  address `spare-host` of `FakeFortiOS`, whose comment holds a Discord webhook URL with its token, a PagerDuty JSON body
  with its `routing_key` and a FortiToken activation code (`RECORD_COMMENT`). `record-crash.json`: the run ends with a
  `KeyboardInterrupt` right after the change, the operation stays running and its safeguard stays on the device;
  `record-unknown.json`: the management path is lost right after the safeguard was removed, the result is unknown and
  the device is blocked. Each file holds the journal record as Admin 1.0.18 wrote it (`record`), the block (`blocked`)
  and the state of `FakeFortiOS` after the run (`device`). The other files written by the same run were byte-identical
  with those above.

The token, key and code are invented for the test; no file holds a credential of a real target.
