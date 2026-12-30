"""Regression cases for the Admin boundaries shared by Unleashed and ZoneFlex."""

from types import SimpleNamespace

import pytest

from fake_ruckus import FakeRuckus
from test_ruckus_wireless_dhcp import RELAY, relay_request
from test_ruckus_wireless_wlans import Interrupted, make_runtime, names
from test_zoneflex_admin import enrolled, zoneflex

from netops_admin import execute, family_ruckus, plugin_host, readiness


@pytest.mark.parametrize(("platform", "slot", "expected"), [
    ("ruckus", True, True), ("ruckus", False, False), ("ruckus_zoneflex", True, False),
    ("linux", True, False), ("fortios", True, True),
])
def test_key_opened_only_for_eligible_access(platform, slot, expected):
    class Access:
        secret_tag_key = None

    access = Access() if slot else SimpleNamespace(secret_tag_key=None)
    calls = []
    marker = object()

    def key():
        calls.append("opened")
        return marker

    opened = execute._keyed(lambda device: access, SimpleNamespace(secret_tag_key=key))
    assert opened(SimpleNamespace(platform=platform)) is access
    assert calls == (["opened"] if expected else [])
    assert access.secret_tag_key is (marker if expected else None)


def test_second_identity_failure_skips_enrollment(zoneflex):
    runtime, ap, _ = enrolled(zoneflex)
    start = len(ap.commands())
    ap.fault("get version", 2, "drop_before")
    report = readiness.doctor(runtime, "ap")
    reads = [session for session, command in ap.state["log"][start:] if command == "get version"]
    assert len(reads) == 2 and reads[0] != reads[1]
    identity, enrollment = report["checks"][-2:]
    assert identity["check"] == "ZoneFlex identity, super account and check session"
    assert identity["status"] == readiness.REFUSED
    assert identity["reason_codes"] == ["zoneflex_read_unavailable"]
    assert (enrollment["check"], enrollment["status"]) == ("enrollment", readiness.SKIPPED)
    assert report["firmware"] is None and not report["ready"] and not ap.writes()


def test_relay_detection_requires_the_same_adapter_and_a_complete_listing():
    target = FakeRuckus()
    adapter = family_ruckus.execution()
    plan = dict(table="dhcp-relay", op="update", key=RELAY, firmware=None)
    assert family_ruckus._ruckus_relay_update(adapter, plan)
    assert not family_ruckus._ruckus_relay_update(object(), plan)
    assert not family_ruckus._ruckus_relay_update(adapter, dict(plan, op="create"))
    text = target.snapshot()
    assert not family_ruckus._ruckus_relay_missing(plan, text)
    assert family_ruckus._ruckus_relay_missing(plan, adapter.with_dhcp(target, text))
    target.relays[RELAY.upper()] = relay("192.0.2.10")
    assert not family_ruckus._ruckus_relay_missing(plan, adapter.with_dhcp(target, text))


def relay(address):
    return {"addresses": [address, ""], "description": "example"}


def interrupt(tmp_path, monkeypatch, started):
    target = FakeRuckus()
    target.relays[RELAY] = relay("192.0.2.10")
    runtime = make_runtime(tmp_path, target, wlans=(RELAY,))
    request = relay_request("update", first="192.0.2.11")
    preview = execute.preview(runtime, "ap", request)
    assert preview["result"] == "ready"
    step = execute._step

    def stop(runtime, record, name, *args, **kwargs):
        if name != "change_start" or started:
            step(runtime, record, name, *args, **kwargs)
        if name == "change_start":
            raise Interrupted()

    with monkeypatch.context() as patch:
        patch.setattr(execute, "_step", stop)
        with pytest.raises(Interrupted):
            execute.apply(runtime, "ap", request, expected_plan_sha256=preview["plan_sha256"])
    assert not target.sent
    target.relays.clear()
    return runtime, target


@pytest.mark.parametrize("started", [False, True])
def test_missing_relay_needs_a_started_write(tmp_path, monkeypatch, started):
    runtime, target = interrupt(tmp_path, monkeypatch, started)
    record, = execute.recover(runtime, "ap")
    assert ("change_start" in names(record)) is started
    assert record["result"] == ("reverted" if started else "unknown")
    assert names(record).count("compensation_start") == int(started)
    assert execute.recover(runtime, "ap") == []
    commands = ["config", "dhcp " + RELAY, "first 192.0.2.10", "description example", "end", "exit"]
    assert target.sent == (commands if started else [])


@pytest.mark.parametrize(("state", "address", "writes"), [
    ("before", "192.0.2.10", 0), ("after", "192.0.2.11", 1),
    ("absent", None, 1), ("foreign", "192.0.2.12", 0),
])
def test_pending_relay_rechecks_ownership_once(tmp_path, monkeypatch, state, address, writes):
    runtime, target = interrupt(tmp_path, monkeypatch, True)
    target.dhcp_unreadable = True
    pending, = execute.recover(runtime, "ap")
    assert pending["result"] == "unknown"
    assert names(pending)[-2:] == ["recovery_start", "relay_recovery_pending"]
    assert runtime.store.blocked("ap")["change_id"] == pending["change_id"]
    retry, = execute.recover(runtime, "ap")
    assert names(retry)[-2:] == ["recovery_start", "recovery_access_failed"]
    assert not target.sent
    target.dhcp_unreadable = False
    if address:
        target.relays[RELAY] = relay(address)
    record, = execute.recover(runtime, "ap")
    assert record["change_id"] == pending["change_id"]
    assert names(record).count("compensation_start") == int(state != "foreign")
    assert record["result"] == ("revert-failed" if state == "foreign" else "reverted")
    assert target.relays == {RELAY: relay(address if state == "foreign" else "192.0.2.10")}
    assert execute.recover(runtime, "ap") == []
    assert len(target.applied) == writes
    assert target.sent.count("no dhcp " + RELAY) == int(state == "after")


def test_registered_profile_contracts_are_shared():
    rules = plugin_host.ru_layer("plan.profile_rules_ruckus")
    assert family_ruckus.E23_ATTRIBUTES is rules.E23_ATTRIBUTES
    assert family_ruckus.RUCKUS_PROFILE_CONTRACTS is rules.RUCKUS_PROFILE_CONTRACTS


@pytest.mark.parametrize("started", [False, True])
def test_unreachable_relay_only_waits_after_change_start(tmp_path, monkeypatch, started):
    runtime, target = interrupt(tmp_path, monkeypatch, started)

    def offline(device):
        raise TimeoutError("offline")

    runtime.access_factory = offline
    record, = execute.recover(runtime, "ap")
    assert record["result"] == "unknown"
    expected = ["recovery_start", "recovery_access_failed"]
    if started:
        expected.append("relay_recovery_pending")
    assert names(record)[-len(expected):] == expected
    assert names(record).count("recovery_start") == 1
    assert not target.sent


def test_recover_selects_only_running_pairs_of_the_requested_device(tmp_path, monkeypatch):
    from netops_admin.execute_values import FABRIC_ENGINE_PAIR_KIND

    runtime = make_runtime(tmp_path, FakeRuckus(), certified=False)
    pair = dict(kind=FABRIC_ENGINE_PAIR_KIND, status="running", pair_devices=["other", "ap"])
    records = [dict(pair, status="finished"), dict(pair, pair_devices=["other", "peer"]),
               dict(pair, kind="change"), pair]
    monkeypatch.setattr(runtime.store, "records", lambda: records)
    extreme = plugin_host.xt_layer("adapter.recover_extreme")
    monkeypatch.setattr(extreme, "recover_pair", lambda _runtime, record: record)
    assert execute.recover(runtime, "ap") == [pair]
