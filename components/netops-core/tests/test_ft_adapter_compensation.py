"""FortiADC compensation (plugins/ft/adapter/compensation.py): pinned behaviour of the 1.0.23 Admin execute.

EXPECTED holds the event lists the 1.0.23 Admin functions (_adc_write_session_lost, _fortiadc_audit_read,
_defer_adc_compensation, _adc_ha_compensation_failure and the FortiADC blocks of _compensate) produced for the same
inputs. The original implementation ran once over CASES, HA_CASES, AUDIT_CASES and RESTORED_CASES below.
The tests never import the original.
"""
from contextlib import contextmanager
from types import SimpleNamespace

import pytest

from netops_core import api
from netops_core.plugins.ft.adapter import compensation as comp
from netops_core.plugins.ft.adapter import fortiadc_snmp
from netops_core.plugins.ft.plan import fortiadc, fortiadc_plan

POOL = fortiadc_plan.TABLE
RECORD = {"device": "adc1", "change_id": "c1"}


class Stop(BaseException):
    """Ends the original dispatcher at the point where it would write the inverse."""


def plan(table="virtual-server", op="update", **extra):
    return {"table": table, "op": op, "key": "k", "firmware": "7.4", "inverse": ["config x"],
            "predicted": {"before": {"a": 1}, "after": {"a": 2}}, "fortiadc_ha_role": "primary", **extra}


NO = {"object_matches": True, "result": "match", "differences": []}
MISMATCH = {"object_matches": False, "result": "differs", "differences": ["d"]}

# name: dict of the world knobs; lost: values of access.write_session_lost() in call order (the last repeats)
CASES = {
    "lost-at-start": dict(plan=plan(), lost=[True]),
    "unreadable-recovering": dict(plan=plan(), snapshots=[OSError("x")], recovering=True),
    "unreadable-lost": dict(plan=plan(), snapshots=[OSError("x")], lost=[False, True]),
    "ha-refused": dict(plan=plan(), verdicts=[MISMATCH], ha=("fortiadc_ha_secondary", "FortiADC is secondary")),
    "ha-refused-unreadable": dict(plan=plan(), snapshots=[OSError("x")], ha=("fortiadc_ha_role_changed", "role")),
    "conflict": dict(plan=plan(), verdicts=[MISMATCH, MISMATCH], conflict="the compensation target changed"),
    "hostname-differs": dict(plan=plan("system status"), verdicts=[MISMATCH, MISMATCH], after=MISMATCH),
    "hostname-matches": dict(plan=plan("system status"), verdicts=[MISMATCH, MISMATCH], after=NO),
    "block-read-lost": dict(plan=plan(), verdicts=[MISMATCH], snapshots=[None, OSError("x")], lost=[False, True]),
    "block-read-failed": dict(plan=plan(), verdicts=[MISMATCH], snapshots=[None, OSError("x")]),
    "pool-prechecks-rejected": dict(plan=plan(POOL, "create"), verdicts=[MISMATCH, MISMATCH],
                                    prechecks="rejected"),
    "pool-prechecks-lost": dict(plan=plan(POOL, "create"), verdicts=[MISMATCH, MISMATCH], prechecks="error",
                                lost=[False, True]),
    "pool-prechecks-error": dict(plan=plan(POOL, "create"), verdicts=[MISMATCH, MISMATCH], prechecks="error"),
    "pool-prechecks-ok": dict(plan=plan(POOL, "create"), verdicts=[MISMATCH, MISMATCH]),
    "restored-on-reread": dict(plan=plan(fortiadc_ha_role=None), verdicts=[MISMATCH, NO],
                                snapshots=["initial", "restored"]),
    "continue": dict(plan=plan(), verdicts=[MISMATCH, MISMATCH]),
    "continue-unreadable": dict(plan=plan(), snapshots=[OSError("x"), None], verdicts=[MISMATCH]),
    "snmp-create-checked-moved": dict(plan=plan(fortiadc_snmp={"refs": {}}, op="create", fortiadc_audit_rest_sha256="s"),
                                      verdicts=[MISMATCH, MISMATCH], checked=True, postwrite=True, digest="other"),
    "snmp-target-changed": dict(plan=plan(fortiadc_snmp={"refs": {}}, op="create", fortiadc_audit_rest_sha256="s"),
                                verdicts=[MISMATCH, MISMATCH], checked=True, postwrite=True, digest="s",
                                target=False, observed={"a": 2}),
    "snmp-account-differs": dict(plan=plan(fortiadc_snmp={"refs": {}}, op="create", fortiadc_audit_rest_sha256="s"),
                                 verdicts=[MISMATCH, MISMATCH], checked=True, postwrite=True, digest="s",
                                 target=True, observed={"a": 1}),
    "snmp-create-checked-ok": dict(plan=plan(fortiadc_snmp={"refs": {}}, op="create", fortiadc_audit_rest_sha256="s"),
                                   verdicts=[MISMATCH, MISMATCH], checked=True, postwrite=True, digest="s",
                                   target=True, observed={"a": 2}),
    "snmp-create-checked-no-postwrite": dict(plan=plan(fortiadc_snmp={"refs": {}}, op="create", fortiadc_audit_rest_sha256="s"),
                                             verdicts=[MISMATCH, MISMATCH], checked=True, digest="s", target=True),
    "snmp-create-checked-recovering": dict(plan=plan(fortiadc_snmp={"refs": {}}, op="create"), verdicts=[MISMATCH, MISMATCH],
                                           checked=True, recovering=True),
    "snmp-create-proof-fails": dict(plan=plan(fortiadc_snmp={"refs": {}}, op="create"), verdicts=[MISMATCH, MISMATCH],
                                    proof="error"),
    "snmp-create-proof-lost": dict(plan=plan(fortiadc_snmp={"refs": {}}, op="create"), verdicts=[MISMATCH, MISMATCH],
                                   proof="error", lost=[False, True]),
    "snmp-create-proof-ok": dict(plan=plan(fortiadc_snmp={"refs": {}}, op="create"), verdicts=[MISMATCH, MISMATCH]),
    "snmp-bound-delete-present": dict(plan=plan(fortiadc_snmp={"refs": {}}, op="delete"), verdicts=[MISMATCH, MISMATCH],
                                      bundle=True, proof="error"),
    "snmp-delete-absent": dict(plan=plan(fortiadc_snmp={"refs": {}}, op="delete"), verdicts=[MISMATCH, MISMATCH]),
}

HA_CASES = {
    "sync-refused": dict(sync=("fortiadc_ha_not_synchronized", "the secondary is not synchronized")),
    "match": dict(observed={"a": 1}, view={"a": 1}),
    "differs": dict(observed={"a": 2}, view={"a": 1}),
    "observe-fails": dict(observed=RuntimeError("x"), view={"a": 1}),
}

AUDIT_CASES = {"export": dict(), "lost": dict(lost="write-session-closed")}

RESTORED_CASES = {
    "observe-differs": dict(plan=plan(fortiadc_snmp={"refs": {}}, op="delete", fortiadc_ha_role=None), observed={"a": 2},
                            bundle=True),
    "observe-fails": dict(plan=plan(fortiadc_snmp={"refs": {}}, op="delete", fortiadc_ha_role=None),
                          observed=RuntimeError("x"), bundle=True),
    "proof-fails": dict(plan=plan(fortiadc_snmp={"refs": {}}, op="delete", fortiadc_ha_role=None), observed={"a": 1},
                        bundle=True, prove="error"),
    "restored": dict(plan=plan(fortiadc_snmp={"refs": {}}, op="delete", fortiadc_ha_role=None), observed={"a": 1},
                     bundle=True),
    "absent-before": dict(plan=plan(fortiadc_snmp={"refs": {}}, op="create", fortiadc_ha_role=None,
                                    predicted={"before": None, "after": {"a": 2}}), observed=None, bundle=True),
    "absent-differs": dict(plan=plan(fortiadc_snmp={"refs": {}}, op="create", fortiadc_ha_role=None,
                                     predicted={"before": None, "after": {"a": 2}}), observed={"a": 2},
                           bundle=True),
}


class Verdicts:
    def __init__(self, case):
        self.before = list(case.get("verdicts", ()))
        self.after = case.get("after", NO)

    def verify(self, plan_, raw, expect="after", **_):
        if expect == "after":
            return self.after
        return self.before.pop(0) if len(self.before) > 1 else self.before[0]


class World:
    """The fakes of one case: the device access, the adapter, the session scope and the engine (the I/O boundary)."""

    def __init__(self, case, errors):
        self.case, self.errors, self.events = case, errors, []
        self.lost = list(case.get("lost", [False]))
        self.snapshots = list(case.get("snapshots", [None]))
        self.verdicts = Verdicts(case)
        self.access = SimpleNamespace(write_session_lost=self._lost, snapshot=self._snapshot, query=object(),
                                      apply=self._apply, fortiadc_audit_read=self._audit,
                                      **({"secret_bundle": object()} if case.get("bundle") else {}))
        self.access.device = SimpleNamespace(address="192.0.2.9")
        self.adapter = SimpleNamespace(verify_ha_sync=self._sync, observe=self._observe,
                                       plan_prechecks=self._prechecks)
        self.scope = SimpleNamespace(compensation_conflict=self._conflict, fingerprint=self._fingerprint,
                                     target_matches=lambda audited, plan_: bool(case.get("target")))
        self.runtime = SimpleNamespace(sleep=lambda s: None, config=SimpleNamespace(devices={"adc1": "device"}),
                                       store=SimpleNamespace(secret_tag_key=lambda: "tag"))

    def _lost(self):
        return self.lost.pop(0) if len(self.lost) > 1 else self.lost[0]

    def _snapshot(self):
        item = self.snapshots.pop(0) if len(self.snapshots) > 1 else self.snapshots[0]
        if isinstance(item, Exception):
            raise item
        return item if item is not None else "snapshot text"

    def _apply(self, inverse, spec):
        if self.case.get("apply"):
            return None
        raise Stop

    def _audit(self):
        if self.case.get("lost"):
            raise self.errors.AuditSessionLost(self.case["lost"])
        return "export"

    def _sync(self, access, sleep):
        self.events.append(("call", "verify_ha_sync"))
        if self.case.get("sync"):
            code, text = self.case["sync"]
            raise self.errors.Rejected([text], reason_codes=[code])

    def _observe(self, access, plan_):
        self.events.append(("call", "observe"))
        value = self.case.get("observed")
        if isinstance(value, Exception):
            raise value
        return value

    def _prechecks(self, access, device, inverse_plan, text, undo=False):
        self.events.append(("call", "plan_prechecks", inverse_plan["op"], inverse_plan["predicted"], undo))
        if self.case.get("prechecks") == "rejected":
            raise self.errors.Rejected(["the pool is in use"], reason_codes=["pool_in_use"])
        if self.case.get("prechecks") == "error":
            raise RuntimeError("x")

    def _conflict(self, plan_, text, pools, postwrite):
        self.events.append(("call", "compensation_conflict", text, tuple(pools), postwrite))
        return self.case.get("conflict")

    def _fingerprint(self, audited, plan_, side="before"):
        self.events.append(("call", "fingerprint", side))
        return self.case.get("digest"), None

    def engine(self):
        view = self.case.get("view")
        return SimpleNamespace(verify=self.verdicts.verify, observed_state=lambda plan_, attrs: attrs,
                               check_view=lambda plan_, state: view)

    def step(self, runtime, record, name, detail=None):
        self.events.append(("step", name, detail))

    def finish(self, runtime, record, result, reason=None, differences=None, reason_code=None, **kwargs):
        self.events.append(("finish", result, reason, differences, reason_code))
        return ("finished", result)

    # the SNMPv3 helpers of the plugin (the original module of Admin is patched alike)
    def bind_bundle(self, access, plan_, tag_key, **_):
        self.events.append(("call", "bind_bundle", tag_key))
        if self.case.get("bind") == "error":
            raise self.errors.Rejected(["bind"])
        access.secret_bundle = object()

    def prove_credentials(self, access, plan_, **_):
        self.events.append(("call", "prove_credentials"))
        if "error" in (self.case.get("proof"), self.case.get("prove")):
            raise self.errors.Rejected(["proof"])

    def require_create_absent(self, query, plan_):
        self.events.append(("call", "require_create_absent"))
        if self.case.get("proof") == "error":
            raise self.errors.Rejected(["present"])

    def require_ha_write(self, access, role=None, **_):
        self.events.append(("call", "require_ha_write", role))
        if self.case.get("ha"):
            code, text = self.case["ha"]
            raise self.errors.Rejected([text], reason_codes=[code])


def host_for(world):
    return SimpleNamespace(
        execute=SimpleNamespace(step=world.step, finish=world.finish), engine=world.engine(),
        profiles=object(),
        access=SimpleNamespace(fortiadc_audit_rejected=lambda failure: world.errors.Rejected(
            ["the FortiADC configuration export for the auditor rules could not be read completely (%s)" % failure],
            reason_codes=["fortiadc_audit_unreadable"],
            reason_details=[{"code": "fortiadc_audit_unreadable", "class": failure}])))


@contextmanager
def patched(world):
    pairs = [(fortiadc, "require_ha_write", world.require_ha_write),
             (fortiadc_plan, "require_create_absent", world.require_create_absent),
             (fortiadc_snmp, "bind_bundle", world.bind_bundle),
             (fortiadc_snmp, "prove_credentials", world.prove_credentials)]
    saved = [(module, name, getattr(module, name)) for module, name, _ in pairs]
    for module, name, value in pairs:
        setattr(module, name, value)
    try:
        yield
    finally:
        for module, name, value in saved:
            setattr(module, name, value)


def run_new(case):
    """The FortiADC path of _compensate up to the write of the inverse, wired as the role wires the blocks."""
    world = World(case, api)
    host, adapter, access, plan_ = host_for(world), world.adapter, world.access, case["plan"]
    recovering = case.get("recovering", False)
    postwrite = case.get("postwrite")

    def snapshot():
        return access.snapshot()

    def drive():
        host.execute.step(world.runtime, RECORD, "compensation_start", "write failed")
        if comp.adc_write_session_lost(True, access):
            return comp.defer_adc_compensation(host, world.runtime, RECORD, "write failed")
        try:
            text = snapshot()
            verdict = host.engine.verify(plan_, text.encode("utf-8"), expect="before")
        except Exception as exc:
            host.execute.step(world.runtime, RECORD, "compensation_state_unreadable", type(exc).__name__)
            if recovering or comp.adc_write_session_lost(True, access):
                return comp.defer_adc_compensation(host, world.runtime, RECORD, "write failed")
            verdict, text = None, None
        if verdict is None or not verdict["object_matches"]:
            result, verdict, text = comp.adc_inverse_check(
                host, world.runtime, RECORD, adapter, world.scope, access, plan_, "write failed", snapshot, verdict,
                text, postwrite)
            if result is not None:
                return result
        if verdict is None or not verdict["object_matches"]:
            if plan_.get("fortiadc_snmp"):
                result = comp.adc_snmp_inverse_check(
                    host, world.runtime, RECORD, adapter, world.scope, access, plan_, "write failed", recovering,
                    postwrite, case.get("checked", False))
                if result is not None:
                    return result
            return "CONTINUE"
        assert text == "restored"
        host.execute.step(world.runtime, RECORD, "compensation_not_needed", "the object is in its state before")
        assert verdict["result"] == "match"
        host.execute.step(world.runtime, RECORD, "compensation_verified")
        return host.execute.finish(world.runtime, RECORD, "reverted", "write failed")

    with patched(world):
        outcome = drive()
    return outcome, world.events


def expected(group, name):
    return [tuple(event) for event in EXPECTED[group][name]["events"]], EXPECTED[group][name]["outcome"]


@pytest.mark.parametrize("name", CASES)
def test_compensate_fortiadc_blocks(name):
    outcome, events = run_new(CASES[name])
    pinned_events, pinned_outcome = expected("compensate", name)
    assert (events, outcome if outcome == "CONTINUE" else outcome[1]) == (pinned_events, pinned_outcome)


@pytest.mark.parametrize("name", HA_CASES)
def test_ha_compensation_failure(name):
    case = HA_CASES[name]
    world = World(case, api)
    with patched(world):
        outcome = comp.adc_ha_compensation_failure(host_for(world), world.runtime, world.access, RECORD, plan(),
                                                    world.adapter)
    pinned_events, pinned_outcome = expected("ha", name)
    assert (world.events, None if outcome is None else outcome[1]) == (pinned_events, pinned_outcome)


@pytest.mark.parametrize("name", AUDIT_CASES)
def test_fortiadc_audit_read(name):
    world = World(AUDIT_CASES[name], api)
    pinned = EXPECTED["audit"][name]
    if "raises" in pinned:
        with pytest.raises(api.Rejected) as caught:
            comp.fortiadc_audit_read(host_for(world), world.access)
        assert [list(caught.value.reasons), list(caught.value.reason_codes), list(caught.value.reason_details)] \
            == pinned["raises"]
    else:
        assert comp.fortiadc_audit_read(host_for(world), world.access) == pinned["returns"]


@pytest.mark.parametrize("name", RESTORED_CASES)
def test_snmp_restored_check(name):
    case = RESTORED_CASES[name]
    world = World(case, api)
    with patched(world):
        outcome = comp.adc_snmp_restored_check(host_for(world), world.runtime, RECORD, world.adapter, world.access,
                                               case["plan"])
    pinned_events, pinned_outcome = expected("restored", name)
    assert (world.events, None if outcome is None else outcome[1]) == (pinned_events, pinned_outcome)


def test_write_session_lost():
    lost = SimpleNamespace(write_session_lost=lambda: True)
    assert comp.adc_write_session_lost(True, lost) is True
    assert comp.adc_write_session_lost(False, lost) is False
    assert comp.adc_write_session_lost(True, SimpleNamespace()) is False


EXPECTED = {'compensate': {'lost-at-start': {'events': [('step', 'compensation_start', 'write failed'),
                                             ('step',
                                              'compensation_recovery_pending',
                                              'FortiADC state must be verified in a new write session'),
                                             ('finish', 'unknown', 'write failed', None, None)],
                                  'outcome': 'unknown'},
                'unreadable-recovering': {'events': [('step', 'compensation_start', 'write failed'),
                                                     ('step', 'compensation_state_unreadable', 'OSError'),
                                                     ('step',
                                                      'compensation_recovery_pending',
                                                      'FortiADC state must be verified in a new write session'),
                                                     ('finish', 'unknown', 'write failed', None, None)],
                                          'outcome': 'unknown'},
                'unreadable-lost': {'events': [('step', 'compensation_start', 'write failed'),
                                               ('step', 'compensation_state_unreadable', 'OSError'),
                                               ('step',
                                                'compensation_recovery_pending',
                                                'FortiADC state must be verified in a new write session'),
                                               ('finish', 'unknown', 'write failed', None, None)],
                                    'outcome': 'unknown'},
                'ha-refused': {'events': [('step', 'compensation_start', 'write failed'),
                                          ('call', 'require_ha_write', 'primary'),
                                          ('step', 'compensation_recovery_pending', 'fortiadc_ha_secondary'),
                                          ('finish',
                                           'unknown',
                                           'FortiADC is secondary',
                                           None,
                                           'fortiadc_ha_secondary')],
                               'outcome': 'unknown'},
                'ha-refused-unreadable': {'events': [('step', 'compensation_start', 'write failed'),
                                                     ('step', 'compensation_state_unreadable', 'OSError'),
                                                     ('call', 'require_ha_write', 'primary'),
                                                     ('step',
                                                      'compensation_recovery_pending',
                                                      'fortiadc_ha_role_changed'),
                                                     ('finish', 'unknown', 'role', None, 'fortiadc_ha_role_changed')],
                                          'outcome': 'unknown'},
                'conflict': {'events': [('step', 'compensation_start', 'write failed'),
                                        ('call', 'require_ha_write', 'primary'),
                                        ('call', 'compensation_conflict', 'snapshot text', (), None),
                                        ('step', 'compensation_conflict', 'the compensation target changed'),
                                        ('finish',
                                         'unknown',
                                         'compensation requires intervention: the compensation target changed',
                                         None,
                                         None)],
                             'outcome': 'unknown'},
                'hostname-differs': {'events': [('step', 'compensation_start', 'write failed'),
                                                ('call', 'require_ha_write', 'primary'),
                                                ('call', 'compensation_conflict', 'snapshot text', (), None),
                                                ('step',
                                                 'compensation_conflict',
                                                 'the hostname differs from the planned write'),
                                                ('finish',
                                                 'unknown',
                                                 'compensation requires intervention: the hostname differs from the '
                                                 'planned write',
                                                 None,
                                                 None)],
                                     'outcome': 'unknown'},
                'hostname-matches': {'events': [('step', 'compensation_start', 'write failed'),
                                                ('call', 'require_ha_write', 'primary'),
                                                ('call', 'compensation_conflict', 'snapshot text', (), None)],
                                     'outcome': 'CONTINUE'},
                'block-read-lost': {'events': [('step', 'compensation_start', 'write failed'),
                                               ('call', 'require_ha_write', 'primary'),
                                               ('step',
                                                'compensation_recovery_pending',
                                                'FortiADC state must be verified in a new write session'),
                                               ('finish', 'unknown', 'write failed', None, None)],
                                    'outcome': 'unknown'},
                'block-read-failed': {'events': [('step', 'compensation_start', 'write failed'),
                                                 ('call', 'require_ha_write', 'primary'),
                                                 ('step',
                                                  'compensation_conflict',
                                                  'the compensation target or its dependencies could not be read'),
                                                 ('finish',
                                                  'unknown',
                                                  'compensation requires intervention: the compensation target or '
                                                  'its dependencies could not be read',
                                                  None,
                                                  None)],
                                      'outcome': 'unknown'},
                'pool-prechecks-rejected': {'events': [('step', 'compensation_start', 'write failed'),
                                                       ('call', 'require_ha_write', 'primary'),
                                                       ('call', 'compensation_conflict', 'snapshot text', (), None),
                                                       ('call',
                                                        'plan_prechecks',
                                                        'delete',
                                                        {'before': {'a': 2}, 'after': None},
                                                        True),
                                                       ('step', 'compensation_conflict', 'the pool is in use'),
                                                       ('finish',
                                                        'unknown',
                                                        'compensation requires intervention: the pool is in use',
                                                        None,
                                                        None)],
                                            'outcome': 'unknown'},
                'pool-prechecks-lost': {'events': [('step', 'compensation_start', 'write failed'),
                                                   ('call', 'require_ha_write', 'primary'),
                                                   ('call', 'compensation_conflict', 'snapshot text', (), None),
                                                   ('call', 'plan_prechecks', 'delete', {'before': {'a': 2}, 'after': None}, True),
                                                   ('step',
                                                    'compensation_recovery_pending',
                                                    'FortiADC state must be verified in a new write session'),
                                                   ('finish', 'unknown', 'write failed', None, None)],
                                        'outcome': 'unknown'},
                'pool-prechecks-error': {'events': [('step', 'compensation_start', 'write failed'),
                                                    ('call', 'require_ha_write', 'primary'),
                                                    ('call', 'compensation_conflict', 'snapshot text', (), None),
                                                    ('call',
                                                     'plan_prechecks',
                                                     'delete',
                                                     {'before': {'a': 2}, 'after': None},
                                                     True),
                                                    ('step',
                                                     'compensation_conflict',
                                                     "the compensation target's pool use could not be evaluated"),
                                                    ('finish',
                                                     'unknown',
                                                     "compensation requires intervention: the compensation target's "
                                                     'pool use could not be evaluated',
                                                     None,
                                                     None)],
                                         'outcome': 'unknown'},
                'pool-prechecks-ok': {'events': [('step', 'compensation_start', 'write failed'),
                                                 ('call', 'require_ha_write', 'primary'),
                                                 ('call', 'compensation_conflict', 'snapshot text', (), None),
                                                 ('call',
                                                  'plan_prechecks',
                                                  'delete',
                                                  {'before': {'a': 2}, 'after': None},
                                                  True)],
                                      'outcome': 'CONTINUE'},
                'continue': {'events': [('step', 'compensation_start', 'write failed'),
                                        ('call', 'require_ha_write', 'primary'),
                                        ('call', 'compensation_conflict', 'snapshot text', (), None)],
                             'outcome': 'CONTINUE'},
                'continue-unreadable': {'events': [('step', 'compensation_start', 'write failed'),
                                                   ('step', 'compensation_state_unreadable', 'OSError'),
                                                   ('call', 'require_ha_write', 'primary'),
                                                   ('call', 'compensation_conflict', 'snapshot text', (), None)],
                                        'outcome': 'CONTINUE'},
                'snmp-create-checked-moved': {'events': [('step', 'compensation_start', 'write failed'),
                                                         ('call', 'require_ha_write', 'primary'),
                                                         ('call', 'compensation_conflict', 'snapshot text', (), True),
                                                         ('call', 'fingerprint', 'after'),
                                                         ('step',
                                                          'compensation_conflict',
                                                          'SNMPv3 recovery could not verify the target or vault'),
                                                         ('finish',
                                                          'unknown',
                                                          'compensation requires intervention',
                                                          None,
                                                          'secret_readback_unverified')],
                                              'outcome': 'unknown'},
                'restored-on-reread': {'events': [('step', 'compensation_start', 'write failed'),
                                                  ('call', 'require_ha_write', None),
                                                  ('step', 'compensation_not_needed', 'the object is in its state before'),
                                                  ('step', 'compensation_verified', None),
                                                  ('finish', 'reverted', 'write failed', None, None)],
                                       'outcome': 'reverted'},
                'snmp-target-changed': {'events': [('step', 'compensation_start', 'write failed'),
                                                   ('call', 'require_ha_write', 'primary'),
                                                   ('call', 'compensation_conflict', 'snapshot text', (), True),
                                                   ('call', 'fingerprint', 'after'),
                                                   ('step',
                                                    'compensation_conflict',
                                                    'SNMPv3 recovery could not verify the target or vault'),
                                                   ('finish',
                                                    'unknown',
                                                    'compensation requires intervention',
                                                    None,
                                                    'secret_readback_unverified')],
                                        'outcome': 'unknown'},
                'snmp-account-differs': {'events': [('step', 'compensation_start', 'write failed'),
                                                    ('call', 'require_ha_write', 'primary'),
                                                    ('call', 'compensation_conflict', 'snapshot text', (), True),
                                                    ('call', 'fingerprint', 'after'),
                                                    ('call', 'observe'),
                                                    ('step',
                                                     'compensation_conflict',
                                                     'SNMPv3 recovery could not verify the target or vault'),
                                                    ('finish',
                                                     'unknown',
                                                     'compensation requires intervention',
                                                     None,
                                                     'secret_readback_unverified')],
                                         'outcome': 'unknown'},
                'snmp-create-checked-ok': {'events': [('step', 'compensation_start', 'write failed'),
                                                      ('call', 'require_ha_write', 'primary'),
                                                      ('call', 'compensation_conflict', 'snapshot text', (), True),
                                                      ('call', 'fingerprint', 'after'),
                                                      ('call', 'observe')],
                                           'outcome': 'CONTINUE'},
                'snmp-create-checked-no-postwrite': {'events': [('step', 'compensation_start', 'write failed'),
                                                                ('call', 'require_ha_write', 'primary'),
                                                                ('call',
                                                                 'compensation_conflict',
                                                                 'snapshot text',
                                                                 (),
                                                                 None),
                                                                ('call', 'fingerprint', 'after'),
                                                                ('step',
                                                                 'compensation_conflict',
                                                                 'SNMPv3 recovery could not verify the target or '
                                                                 'vault'),
                                                                ('finish',
                                                                 'unknown',
                                                                 'compensation requires intervention',
                                                                 None,
                                                                 'secret_readback_unverified')],
                                                     'outcome': 'unknown'},
                'snmp-create-checked-recovering': {'events': [('step', 'compensation_start', 'write failed'),
                                                              ('call', 'require_ha_write', 'primary'),
                                                              ('call',
                                                               'compensation_conflict',
                                                               'snapshot text',
                                                               (),
                                                               None),
                                                              ('call', 'bind_bundle', 'tag'),
                                                              ('call', 'prove_credentials')],
                                                   'outcome': 'CONTINUE'},
                'snmp-create-proof-fails': {'events': [('step', 'compensation_start', 'write failed'),
                                                       ('call', 'require_ha_write', 'primary'),
                                                       ('call', 'compensation_conflict', 'snapshot text', (), None),
                                                       ('call', 'bind_bundle', 'tag'),
                                                       ('call', 'prove_credentials'),
                                                       ('step',
                                                        'compensation_conflict',
                                                        'SNMPv3 recovery could not verify the target or vault'),
                                                       ('finish',
                                                        'unknown',
                                                        'compensation requires intervention',
                                                        None,
                                                        'secret_readback_unverified')],
                                            'outcome': 'unknown'},
                'snmp-create-proof-lost': {'events': [('step', 'compensation_start', 'write failed'),
                                                      ('call', 'require_ha_write', 'primary'),
                                                      ('call', 'compensation_conflict', 'snapshot text', (), None),
                                                      ('call', 'bind_bundle', 'tag'),
                                                      ('call', 'prove_credentials'),
                                                      ('step',
                                                       'compensation_recovery_pending',
                                                       'FortiADC state must be verified in a new write session'),
                                                      ('finish', 'unknown', 'write failed', None, None)],
                                           'outcome': 'unknown'},
                'snmp-create-proof-ok': {'events': [('step', 'compensation_start', 'write failed'),
                                                    ('call', 'require_ha_write', 'primary'),
                                                    ('call', 'compensation_conflict', 'snapshot text', (), None),
                                                    ('call', 'bind_bundle', 'tag'),
                                                    ('call', 'prove_credentials')],
                                         'outcome': 'CONTINUE'},
                'snmp-bound-delete-present': {'events': [('step', 'compensation_start', 'write failed'),
                                                         ('call', 'require_ha_write', 'primary'),
                                                         ('call', 'compensation_conflict', 'snapshot text', (), None),
                                                         ('call', 'require_create_absent'),
                                                         ('step',
                                                          'compensation_conflict',
                                                          'SNMPv3 recovery could not verify the target or vault'),
                                                         ('finish',
                                                          'unknown',
                                                          'compensation requires intervention',
                                                          None,
                                                          'secret_readback_unverified')],
                                              'outcome': 'unknown'},
                'snmp-delete-absent': {'events': [('step', 'compensation_start', 'write failed'),
                                                  ('call', 'require_ha_write', 'primary'),
                                                  ('call', 'compensation_conflict', 'snapshot text', (), None),
                                                  ('call', 'bind_bundle', 'tag'),
                                                  ('call', 'require_create_absent')],
                                       'outcome': 'CONTINUE'}},
 'ha': {'sync-refused': {'events': [('call', 'verify_ha_sync'),
                                    ('step', 'compensation_recovery_pending', 'fortiadc_ha_not_synchronized'),
                                    ('finish', 'unknown', 'the secondary is not synchronized', None, None)],
                         'outcome': 'unknown'},
        'match': {'events': [('call', 'verify_ha_sync'), ('call', 'observe')], 'outcome': None},
        'differs': {'events': [('call', 'verify_ha_sync'),
                               ('call', 'observe'),
                               ('step',
                                'compensation_recovery_pending',
                                'check account could not verify FortiADC compensation'),
                               ('finish',
                                'unknown',
                                'check account could not verify FortiADC compensation',
                                None,
                                None)],
                    'outcome': 'unknown'},
        'observe-fails': {'events': [('call', 'verify_ha_sync'),
                                     ('call', 'observe'),
                                     ('step',
                                      'compensation_recovery_pending',
                                      'check account could not verify FortiADC compensation'),
                                     ('finish',
                                      'unknown',
                                      'check account could not verify FortiADC compensation',
                                      None,
                                      None)],
                          'outcome': 'unknown'}},
 'audit': {'export': {'returns': 'export'},
           'lost': {'raises': [['the FortiADC configuration export for the auditor rules could not be read '
                                'completely (write-session-closed)'],
                               ['fortiadc_audit_unreadable'],
                               [{'code': 'fortiadc_audit_unreadable', 'class': 'write-session-closed'}]]}},
 'restored': {'observe-differs': {'events': [('call', 'observe'),
                                             ('step',
                                              'revert_unverified',
                                              'SNMPv3 restoration could not be verified'),
                                             ('finish',
                                              'unknown',
                                              'SNMPv3 restoration is unverified',
                                              None,
                                              'secret_readback_unverified')],
                                  'outcome': 'unknown'},
              'observe-fails': {'events': [('call', 'observe'),
                                           ('step', 'revert_unverified', 'SNMPv3 restoration could not be verified'),
                                           ('finish',
                                            'unknown',
                                            'SNMPv3 restoration is unverified',
                                            None,
                                            'secret_readback_unverified')],
                                'outcome': 'unknown'},
              'proof-fails': {'events': [('call', 'observe'),
                                         ('call', 'prove_credentials'),
                                         ('step', 'revert_unverified', 'SNMPv3 restoration could not be verified'),
                                         ('finish',
                                          'unknown',
                                          'SNMPv3 restoration is unverified',
                                          None,
                                          'secret_readback_unverified')],
                              'outcome': 'unknown'},
              'restored': {'events': [('call', 'observe'), ('call', 'prove_credentials')], 'outcome': None},
              'absent-before': {'events': [('call', 'observe')], 'outcome': None},
              'absent-differs': {'events': [('call', 'observe'),
                                            ('step', 'revert_unverified', 'SNMPv3 restoration could not be verified'),
                                            ('finish',
                                             'unknown',
                                             'SNMPv3 restoration is unverified',
                                             None,
                                             'secret_readback_unverified')],
                                 'outcome': 'unknown'}}}
