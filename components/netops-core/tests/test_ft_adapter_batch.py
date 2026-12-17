"""P/ft batch and stop functions: literal expectations recorded once from A/execute.py 1.0.23 (ft_batch_expected.json).

The test never imports the role. The role services (journal, engine, specs) are small fakes of the host contract."""
import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from netops_core.api import Rejected
from netops_core.plugins.ft.adapter import batch

import ft_batch_cases as cases

EXPECTED = json.loads((Path(__file__).parent / "ft_batch_expected.json").read_text())


class Steps:
    def __init__(self, verdict="match"):
        self.log, self.verdict = [], verdict


def step(runtime, record, name, detail=None):
    runtime.log.append(["step", name, detail])


def finish(runtime, record, result, reason=None, differences=None, reason_code=None, *, reason_codes=None, **kw):
    runtime.log.append(["finish", result, reason, reason_code, reason_codes])
    return result


def token(runtime, record, plan, removed):
    runtime.log.append(["token", removed])


def fire_at(record):
    import datetime
    return datetime.datetime.strptime(record["safeguard"]["fire_at"], "%Y-%m-%d %H:%M:%S")


class Engine:
    def __init__(self, verdict="match"):
        self.verdict = verdict

    def verify(self, plan, raw, expect="after", **kw):
        return {"result": self.verdict}

    def observed_state(self, plan, attributes):
        return attributes

    def check_view(self, plan, state):
        return state


class Plugin:
    def host(self, steps):
        return SimpleNamespace(execute=SimpleNamespace(step=step, finish=finish, spec=lambda record, **kw: None,
                                                       fire_at=fire_at),
                               engine=Engine(steps.verdict if steps else "match"), request=SimpleNamespace())

    def recorder(self, verdict="match"):
        return Steps(verdict)

    def require_identity(self, plan, identity, text):
        return batch.require_batch_identity(plan, identity, text, host=self.host(None))

    def checked_return(self, access, plan, verdict):
        return batch.checked_policy_return(access, plan, verdict, host=self.host(None))

    def stop_api(self, steps, *args):
        return batch.stop_api_before_write(steps, *args, host=self.host(steps))

    def stop_ipsec(self, steps, *args):
        return batch.stop_ipsec_before_write(steps, *args, host=self.host(steps), token_revocation=token)

    def phase2(self, access, plan):
        return batch.phase2_prewrite(access, plan, host=self.host(None))


ACTUAL = cases.run_cases(Plugin())


@pytest.mark.parametrize("name", sorted(EXPECTED))
def test_outcome_equals_the_recorded_original(name):
    assert ACTUAL[name] == EXPECTED[name]


def test_the_successful_main_branches_are_among_the_pinned_cases():
    assert EXPECTED["identity_match"] == {"value": None}
    assert EXPECTED["return_matches"]["value"] == [{"new_uuid": cases.OTHER}]
    assert EXPECTED["api"]["state_changed"]["value"] == "rejected"
    assert EXPECTED["ipsec"]["state_changed"]["value"] == "rejected"
    assert EXPECTED["phase2_same"] == {"value": None}


def test_unreadable_clock_is_not_in_time():
    assert ACTUAL["api"]["clock_unreadable"]["steps"][-1][-2] == "fortios_api_safeguard_expiry_unverified"


def test_created_uuid_must_be_read_by_both_accounts():
    batch.check_created_uuid({"uuid": cases.UUID.upper()}, cases.UUID)
    for observed, created, reason in (
            (None, cases.UUID, "the accounts read no identity for the created object"),
            ({"uuid": cases.UUID}, None, "the accounts read no identity for the created object"),
            ({"uuid": cases.OTHER}, cases.UUID, "the two accounts read different identities for the created object")):
        with pytest.raises(Rejected) as raised:
            batch.check_created_uuid(observed, created)
        assert raised.value.reasons == [reason]


def test_a_switch_port_without_a_state_change_waits_for_nothing():
    plan = {"key": "S1:port1", "predicted": {"before": {"status": "up"}, "after": {}}}
    batch.wait_switch_port(SimpleNamespace(), cases.Access(), plan, 100.0, SimpleNamespace(confirm_margin_seconds=5))


def test_api_prewrite_returns_the_events_and_refuses_a_changed_checksum(monkeypatch):
    monkeypatch.setattr(batch.fortios_tab_admin, "api_events", lambda access: {"events": 1})
    monkeypatch.setattr(batch.fortios_tab_admin, "api_checksum", lambda access: "a")
    assert batch.api_prewrite(None, {"api_checksum": "a"}, "plan changed") == {"events": 1}
    with pytest.raises(Rejected) as raised:
        batch.api_prewrite(None, {"api_checksum": "b"}, "plan changed")
    assert (raised.value.reasons, raised.value.reason_codes) == (["plan changed"], ["plan_changed"])


def test_constants_are_the_plan_names():
    assert (batch.API_TABLE, batch.PHASE2_TABLE) == ("system api-user", "vpn ipsec phase2-interface")


def test_management_readback_reserves_confirmation_time(monkeypatch):
    access, plan, host = cases.Access(), {"table": "system api-user"}, Plugin().host(None)
    calls = []

    def read(connection, request, deadline, *, host):
        calls.append((connection, request, deadline, host))
        return {"verified": True}

    monkeypatch.setattr(batch.exec_fortios, "verify_management_readback", read)
    device = SimpleNamespace(confirm_margin_seconds=5)
    assert batch.management_readback(access, plan, 100, device, host=host) == {"verified": True}
    assert calls == [(access, plan, 95, host)]


@pytest.mark.parametrize("due,seconds", [(100, 60), (40, 15)])
def test_broadcast_deadline(monkeypatch, due, seconds):
    runtime, access, checked = SimpleNamespace(monotonic=lambda: 20), cases.Access(), cases.Access()
    plan, log = {"table": "wireless-controller wtp-profile"}, []

    class Deadline:
        def __init__(self, clock, duration, message):
            log.append((clock, duration, message))

        def read(self, connection, check, *, floor):
            log.append((connection, floor))
            return check(checked)

        def poll(self, delay, *, reserve):
            log.append((delay, reserve))

    def verify(connection, request, poll):
        log.append((connection, request))
        poll()

    monkeypatch.setattr(batch.exec_fortios, "verify_wireless_broadcast", verify)
    host = SimpleNamespace(execute=SimpleNamespace(Deadline=Deadline))
    device = SimpleNamespace(confirm_margin_seconds=5)
    assert batch.wireless_broadcast_readback(runtime, access, plan, due, device, host=host) is None
    assert log == [(runtime, seconds, "FortiAP broadcast readback deadline reached"),
                   (access, 0), (checked, plan), (2, 1)]


@pytest.mark.parametrize("due,limit", [(100, 30), (32, 27)])
def test_switch_waits_for_planned_admin_state(monkeypatch, due, limit):
    runtime, access = SimpleNamespace(monotonic=lambda: 20), cases.Access()
    plan = {"key": "S1:port1", "predicted": {"before": {}, "after": {"status": "down"}}}
    calls = []

    def wait(clock, connection, key, ready, deadline):
        calls.append((clock, connection, key, ready({"admin": "up"}), ready({"admin": "down"}), deadline))

    monkeypatch.setattr(batch.exec_fortios, "wait_switch_state", wait)
    assert batch.wait_switch_port(runtime, access, plan, due, SimpleNamespace(confirm_margin_seconds=5)) is None
    assert calls == [(runtime, access, "S1:port1", False, True, limit)]


@pytest.mark.parametrize("current,changed", [("up", False), ("down", True), (None, True)])
def test_switch_preflight(monkeypatch, current, changed):
    access, plan, host = cases.Access(), {"cycle_state": {"admin": "up"}}, Plugin().host(None)

    def preflight(connection, request, *, host):
        assert (connection, request, host) == (access, plan, expected_host)
        if current is None:
            raise Rejected(["unavailable"])
        return {"admin": current}

    expected_host = host
    monkeypatch.setattr(batch.exec_fortios, "switch_port_preflight", preflight)
    assert batch.switch_port_changed(access, plan, host=host) is changed
