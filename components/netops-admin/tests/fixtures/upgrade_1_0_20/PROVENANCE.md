# The state of an Admin 1.0.20 instance

Stored state files of `tests/test_upgrade_1_0_20.py`, written on 2026-12-10 by Admin 1.0.20.

**Source.** Commit `17a40f62665667971d15d32a2f5b860e424fe93d` (`17a40f62`) is the released tree of 1.0.20 (the last
commit of the 1.0.20 release). The sources of `components/*/src` and `src` were taken from `git archive 17a40f62` and
run in the engine image of the 1.0.21 development tree (`release/engine-regression.Dockerfile`, `--network none`,
read-only, user 51000) with `make_fixture.py` and `tests/upgrade_1_0_20_support.py` copied into the tests directory of
the 1.0.20 tree, and `NETOPS_FIXTURE_OUT` and `TMPDIR` pointing to a mounted output directory:
`python -B -m pytest tests/make_fixture.py` (8 passed; the generator and the support module as of commit
`81cbfbb1`, whose state helpers are unchanged since). The output was copied unchanged.

Each file holds the JSON documents of the Admin state directory (`state`: enrollments, baselines, journal records,
requests, changeset previews and records; locks and the host budget clock are left out), the local operation audit
(`audit`) and the state of the simulated devices (`device` or `devices`, see `upgrade_1_0_20_support.fortios_state`).
The FortiOS account fingerprints bound by the enrollments are keyed with the fixed test key
`upgrade_1_0_20_support.TAG_KEY`, which the replay installs in the same place; no key is stored here.

- `ntfy-clean.json`: `enrollment.run` with a configured ntfy notification (`upgrade_1_0_20_support.NOTIFY`), then one
  confirmed change (`g7-before`) whose notification was `sent`.
- `ntfy-failed.json`, `ntfy-sending.json`, `ntfy-pending.json`: the same enrollment; the notification of the change
  `failed`, or the process ended (`BaseException` from the notifier) while it was `sending`, or before it started
  (`BaseException` when 1.0.20 records `sending`), leaving `pending`. `change_id` names that operation.
- `notify-null.json`: enrolled without `notify` (null in the binding) by a runtime that has a notifier, then one
  confirmed change without a notifier (`not-configured`). The operator CLI of 1.0.20 builds a notifier only from
  `notify`, so 1.0.20 refused such an enrollment there; the file covers the null notify metadata of the binding.
- `scoped.json`: the FortiSwitch one-shot enrollment (`enrollment.run(..., oneshot=True)`) of the controller of
  `upgrade_1_0_20_support.scoped_switch`, with a configured notification that was sent.
- `changeset-not-configured.json`: a changeset of two confirmed steps on `lab` and `lab3` whose records say
  `not-configured`: Admin 1.0.20 previews a changeset only with `notify` configured (its local doctor requires it), so
  the runtime has the notify metadata but no notifier. The enrollments of both devices come from
  `enrollment_helpers.certify` of 1.0.20.
- `changeset-failed.json`: the same changeset with a configured notification; the notification of step 1 failed and
  the changeset stopped with `notification_pending` before step 2.

The devices, accounts and addresses are the simulated ones of the tests; no file holds a credential of a real target.
