"""FortiOS clear execution; expected steps and results are pinned from the 1.0.23 role code."""

from types import SimpleNamespace

import pytest

from netops_core.api import AccessError, Rejected
from netops_core.plugins.ft.adapter import clear, exec_fortios
from netops_core.plugins.ft.plan import fortios_ap, fortios_lease

CHANGED = "the fresh plan differs"
ENTRY = {"serial": "11", "policy_id": 1}
OTHER = {"serial": "22", "policy_id": 1}


def make_host(log):
    def step(runtime, record, name, detail=None):
        log.append((name, detail))

    def finish(runtime, record, result, reason=None, differences=None, reason_code=None, **kw):
        log.append(("finish", result, reason, reason_code))
        return {"result": result, "reason": reason, "reason_code": reason_code}

    return SimpleNamespace(execute=SimpleNamespace(PLAN_CHANGED=CHANGED, step=step, finish=finish,
                                                   spec=lambda record: "spec"))


class Access:
    def __init__(self, accepted=1):
        self.accepted = accepted
        self.sent = []

    def apply(self, commands, spec):
        self.sent.append((commands, spec))
        return self.accepted


def setup(monkeypatch, observed, filtered=None, checksums=("S", "S"), checked=None):
    """observed: successive clear_observe results; checksums: the plain and the check read."""
    reads = iter(observed)
    protected_ports = {"interfaces": ["mgmt"]}
    protections = iter((protected_ports, None))

    def observe(query, target, protected=None):
        assert protected == next(protections)
        return next(reads)

    monkeypatch.setattr(exec_fortios, "clear_observe", observe)
    monkeypatch.setattr(exec_fortios, "clear_checksum",
                        lambda access, check=False: checksums[1 if check else 0])
    monkeypatch.setattr(exec_fortios, "with_clear_filter",
                        lambda access, target, firmware, action: action(lambda command: ""))
    monkeypatch.setattr(exec_fortios, "clear_checked_observation", lambda access, target, firmware: checked)
    plan = {"predicted": {"before": {"entries": [ENTRY]}}, "snapshot_sha256": "S", "firmware": "7.2"}
    record = {"plan": plan, "device": "fw"}
    runtime = SimpleNamespace(config=SimpleNamespace(devices={"fw": SimpleNamespace(protected=protected_ports)}))
    return runtime, record


def run(monkeypatch, access=None, **kw):
    log = []
    runtime, record = setup(monkeypatch, **kw)
    access = access or Access()
    result = clear.execute_fortios_clear(runtime, access, record, "target", host=make_host(log))
    return result, log, record, access


def test_clear_confirmed(monkeypatch):
    gone = {"entries": []}
    result, log, record, access = run(monkeypatch, observed=[{"entries": [ENTRY]}, gone], checked=gone)
    assert result == {"result": "confirmed", "reason": None, "reason_code": None}
    assert log == [("change_start", None), ("change_applied", None), ("postcheck_passed", None),
                   ("finish", "confirmed", None, None)]
    assert access.sent == [(["diagnose sys session clear"], "spec")]
    assert record["readback"] == gone


@pytest.mark.parametrize("after,checked", [(True, True), (True, False), (False, True)])
def test_clear_session_remains(monkeypatch, after, checked):
    left = {"entries": [ENTRY, OTHER]}
    gone = {"entries": [OTHER]}
    result, log, _, _ = run(monkeypatch, observed=[{"entries": [ENTRY]}, left if after else gone],
                            checked=left if checked else gone)
    assert result["result"] == "unknown" and result["reason"] == "clear readback mismatch"
    assert log[-2] == ("postcheck_failed", "one or more original sessions remain")


def test_clear_plan_changed_before_send(monkeypatch):
    result, log, _, access = run(monkeypatch, observed=[{"entries": [OTHER]}])
    assert result == {"result": "rejected", "reason": CHANGED, "reason_code": "plan_changed"}
    assert log == [("change_refused", "plan_changed"), ("finish", "rejected", CHANGED, "plan_changed")]
    assert access.sent == []


def test_clear_configuration_changed_first(monkeypatch):
    result, log, _, _ = run(monkeypatch, observed=[], checksums=("X", "S"))
    assert result["result"] == "rejected" and result["reason_code"] == "plan_changed"


def test_clear_not_acknowledged(monkeypatch):
    result, log, _, _ = run(monkeypatch, access=Access(accepted=0), observed=[{"entries": [ENTRY]}])
    assert result == {"result": "unknown", "reason": "clear command acceptance unverified", "reason_code": None}
    assert log == [("change_start", None), ("change_failed", "clear command acceptance unverified"),
                   ("finish", "unknown", "clear command acceptance unverified", None)]


def test_clear_foreign_change(monkeypatch):
    gone = {"entries": []}
    result, log, _, _ = run(monkeypatch, observed=[{"entries": [ENTRY]}, gone], checked=gone, checksums=("S", "X"))
    assert result["result"] == "unknown" and result["reason"] == "foreign change"
    assert log[-2] == ("postcheck_failed", "configuration differs")


def test_clear_rejection_after_send_is_unknown(monkeypatch):
    def broken(query, target, protected=None):
        if not broken.first:
            broken.first = True
            return {"entries": [ENTRY]}
        raise Rejected(["unreadable"], reason_codes=["clear_scope_unverified"])
    broken.first = False
    log = []
    runtime, record = setup(monkeypatch, observed=[])
    monkeypatch.setattr(exec_fortios, "clear_observe", broken)
    result = clear.execute_fortios_clear(runtime, Access(), record, "t", host=make_host(log))
    assert result == {"result": "unknown", "reason": "unreadable", "reason_code": "clear_scope_unverified"}
    assert ("postcheck_failed", "clear_scope_unverified") in log


def test_ipsec_mismatch():
    plan = {"snapshot_sha256": "D", "predicted": {"before": {"up": True}, "after": {"up": True}}}

    def after(digest):
        return SimpleNamespace(rest_digest=lambda table, key: digest)

    good = {"after": {"up": True}, "down_observed": False, "sas_replaced": True}
    assert clear.ipsec_recovery_mismatch(good, after("D"), plan) is None
    assert clear.ipsec_recovery_mismatch(good, after("E"), plan) == "configuration changed during IPsec recovery"
    quiet = dict(good, sas_replaced=False)
    assert clear.ipsec_recovery_mismatch(dict(quiet, down_observed=True), after("D"), plan) is None
    assert clear.ipsec_recovery_mismatch(quiet, after("D"), plan) == "IPsec recovery transition was not observed"
    assert clear.ipsec_recovery_mismatch(dict(good, after={"up": False}), after("D"), plan) \
        == "IPsec recovery transition was not observed"
    plan["predicted"]["before"]["up"] = False
    assert clear.ipsec_recovery_mismatch(quiet, after("D"), plan) is None


# Minimal single-VDOM snapshot derived from the header in test_ft_batch.
def snapshot():
    return "#config-version=FGT60F-7.6.8-FW-build3744-260420:opmode=1:vdom=0:user=x\nconfig system global\nend\n"


@pytest.fixture
def readback_host(monkeypatch):
    host = SimpleNamespace(request=object())

    def digest(parsed):
        assert parsed.requests is host.request
        return "digest-loaded"

    monkeypatch.setattr(fortios_lease, "config_digest", digest)
    return host


def test_readback_wireless(monkeypatch, readback_host):
    seen = iter([{"aa"}, {"aa"}, set()])
    monkeypatch.setattr(exec_fortios, "clear_query", lambda access, command, check=False: (command, check))
    monkeypatch.setattr(fortios_ap, "stations", lambda text: next(seen))
    sleeps = []
    runtime = SimpleNamespace(sleep=sleeps.append)
    record = {"plan": {"firmware": "7.6.8 build3744"}}
    access = SimpleNamespace(snapshot=snapshot)
    assert clear.readback_wireless(runtime, access, record, SimpleNamespace(key="aa"), host=readback_host) == (True, "digest-loaded")
    assert record["readback"] == {"mac": "aa", "associated": False}
    assert sleeps == [0.25, 0.25]


def test_readback_wireless_stays(monkeypatch, readback_host):
    monkeypatch.setattr(exec_fortios, "clear_query", lambda access, command, check=False: "")
    monkeypatch.setattr(fortios_ap, "stations", lambda text: {"aa"})
    sleeps = []
    record = {"plan": {"firmware": "7.6.8 build3744"}}
    result = clear.readback_wireless(SimpleNamespace(sleep=sleeps.append), SimpleNamespace(snapshot=snapshot),
                                     record, SimpleNamespace(key="aa"), host=readback_host)
    assert result == (False, "digest-loaded") and sleeps == [0.25] * 3
    assert record["readback"] == {"mac": "aa", "associated": True}


def test_readback_lease(monkeypatch, readback_host):
    monkeypatch.setattr(exec_fortios, "observe_clear", lambda access, target: {"seen": target})
    monkeypatch.setattr(fortios_lease, "readback", lambda plan, observed: (True, {"echo": observed}))
    record = {"plan": {"firmware": "7.6.8 build3744"}}
    assert clear.readback_lease(SimpleNamespace(snapshot=snapshot), record, "T", host=readback_host) == (True, "digest-loaded")
    assert record["readback"] == {"echo": {"seen": "T"}}


def test_access_error_is_unknown(monkeypatch):
    log = []
    runtime, record = setup(monkeypatch, observed=[])
    monkeypatch.setattr(exec_fortios, "clear_checksum",
                        lambda access, check=False: (_ for _ in ()).throw(AccessError("x")))
    result = clear.execute_fortios_clear(runtime, Access(), record, "t", host=make_host(log))
    assert result["result"] == "unknown" and result["reason"] == "clear command acceptance unverified"
