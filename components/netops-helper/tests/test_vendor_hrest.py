"""Synthetic reads shared with the reference engine. Preserve JSON key and service order."""

from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager, nullcontext
from dataclasses import replace
import datetime
from hashlib import sha256
import json
from threading import Barrier, Event, current_thread, main_thread
from types import SimpleNamespace

import pytest

from conftest import _target
from netops_core.transport_read import PlannedCommands
from netops_helper import derived_visibility, engine, plugin_host
from support.wifi_plugin import plugin as rest
import test_triage_flow as flow
import test_triage_slb as slb
import test_triage_vpn as vpn


@pytest.fixture
def trace(monkeypatch, record_property):
    """Include the ordered audit and calls in the fingerprint, never the credentials."""
    events, operations = [], []
    invoke = plugin_host.plugin_call

    def observed(name, platform, request=None, **context):
        # Concurrent requests have their own ordered logs indexed by target.
        if current_thread() is main_thread() and name.startswith((
                "wifi_reads.", "wifi_rest.", "triage_plan.", "vdom_tables.", "triage_slb",
                "config.verify_identity", "planned.rest_clients", "table.gate.policy_hits")):
            operations.append((name, platform, list(request) if isinstance(request, dict) else None))
        return invoke(name, platform, request, **context)

    monkeypatch.setattr(plugin_host, "plugin_call", observed)
    identifiers = iter(range(100))
    monkeypatch.setattr(engine.audit_fields_core, "secrets", SimpleNamespace(
        token_hex=lambda size: format(next(identifiers), f"0{size * 2}x")))
    monkeypatch.setattr(engine, "record", lambda event, **fields: events.append([event, fields]))
    monkeypatch.setattr(engine, "_triage_now", lambda: "2026-01-02T03:04:05Z")
    monkeypatch.setattr(engine, "datetime", SimpleNamespace(now=lambda tz: vpn.NOW))
    yield events
    record_property("ordered_sha256", sha256(json.dumps([events, operations], allow_nan=False).encode()).hexdigest())


def test_vpn_enrollment_and_audit_order(monkeypatch, trace):
    auth = replace(_target("fortinet", "system_status"), read_inventory={"ipsec_tunnels": ("T1",)},
                   enabled_queries=(*vpn.COMMANDS.values(), "ike_gateway_detail"))
    sent = []
    answers = vpn.outputs()

    def read(target, platform, command, **options):
        sent.append(command)
        return 0, answers.get(vpn.COMMANDS.get(command), "Command fail. Return code -61")

    monkeypatch.setattr(engine, "read_from_device", read)
    with pytest.raises(engine.PolicyScopeError, match="not enrolled"):
        engine.triage_vpn(auth, "T2")
    assert not sent
    assert [(name, fields["status"]) for name, fields in trace] == [
        ("triage_vpn", "started"), ("triage_vpn", "failed")]
    result = engine.triage_vpn(auth, "T1")
    assert result["tunnel"] == "T1" and sent[:4] == list(vpn.COMMANDS)
    assert [fields["query"] for name, fields in trace if name == "triage_vpn_read" and fields["status"] == "started"] == [
        *vpn.COMMANDS.values(), "ike_gateway_detail", "ipsec_tunnel_detail"]
    assert engine._TRIAGE_SCOPE.get() is engine._FORTINET_READER.get() is None
    trace.extend([sent, result])


def test_flow_visibility_uses_only_the_redacted_capture(monkeypatch, trace):
    auth = flow._session_auth()
    flow._patched_session_read(monkeypatch, "banner " + auth.secret + "\ntotal session: 0")
    monkeypatch.setattr(derived_visibility, "record", lambda *args, **kw: trace.append([args, kw]))
    result = engine._flow_session_text(auth, flow.FLOW, "LAN-test")
    assert result["ok"] and auth.secret not in result["text"]
    assert trace == [[("fortinet", None, result["text"]), {"kind": derived_visibility.FACTS}]]
    trace.append(result)


def test_other_family_is_refused_before_any_io(monkeypatch, trace):
    auth = _target("linux", "hostname")
    monkeypatch.setattr(engine, "fortios_wifi_get", lambda *a: pytest.fail("unexpected GET"))
    with pytest.raises(ValueError, match="unsupported_platform") as error:
        engine.wifi_clients(auth)
    assert engine._FORTINET_READER.get() is None
    assert [row["status"] for _, row in trace] == ["started", "failed"]
    trace.append(str(error.value))


@pytest.mark.parametrize("icmp", [False, True])
def test_slb_permissions_and_attempt_context(monkeypatch, trace, icmp):
    device = slb.Device(queries={"slb_vs_stat": slb.vs_stat(("UP", "DOWN"))})
    monkeypatch.setattr(engine, "read_from_device", device.read_from_device)
    monkeypatch.setattr(engine, "config_read", device.config_read)
    monkeypatch.setattr(engine, "ssh_read", device.ssh_read)
    with pytest.raises(ValueError, match="outside target inventory"):
        engine.triage_slb(slb.Auth(), slb.VS, "other")
    with pytest.raises(ValueError, match="not enabled"):
        engine.triage_slb(slb.Auth(config_access=()), slb.VS)
    assert not device.calls
    account = slb.Auth(allow_icmp=icmp)
    account.account_role = "read-only"
    result = engine.triage_slb(account, slb.VS)
    steps = [step["arguments"] for step in result["next_steps"]]
    assert [args["recipe"] for args in steps] == ["health_check_verify"] + (["ping"] if icmp else [])
    assert all(args["address"] == "192.0.2.12" for args in steps)
    assert engine._TRIAGE_READ_ATTEMPT.get() is None
    trace.extend([device.calls, result])


@pytest.mark.parametrize("conflict", [False, True])
def test_vdom_membership_is_attributed_only_after_verification(monkeypatch, trace, conflict):
    class Clock(datetime.datetime):
        @classmethod
        def now(cls, tz=None):
            return vpn.NOW.astimezone(tz)

    monkeypatch.setattr(datetime, "datetime", Clock)
    auth = _target("fortinet", "interface_vlan_ids")
    commands = engine._membership_commands(auth, "fortinet", "physical_interfaces", "interface")
    assert commands == ("show system interface",)
    owners = '    edit "port1"\n        set vdom "blue"\n    next\n    edit "port2"\n        set vdom "red"\n'
    if conflict:
        owners += '        set vdom "blue"\n'
    scope = dict(scope={"vdom_mode": "multiple", "vdom": "blue"}, index=3, extras=(owners,))
    result = dict(ok=True, status="ok", records=[{"name": "port1"}, {"name": "port2"}],
                  sources=[{"query": "physical_interfaces"}], coverage={"complete": True, "parsed_records": 2})
    monkeypatch.setattr(engine, "_check_planned_source", lambda *args: trace.append(["check", *args]))
    monkeypatch.setattr(engine, "_record_planned_scope", lambda *args: trace.append(["record", *args]))
    got = engine._vdom_scoped_table(auth, result, scope, "fortinet", "interface", "physical_interfaces",
                                    "get system interface physical", "interface list")
    if conflict:
        assert not trace and not got["records"] and got["error_code"] == "vdom_membership_unverified"
    else:
        assert [row[0] for row in trace] == ["check", "record"]
        assert got["records"] == [{"name": "port1", "vdom": "blue"}]
        assert got["coverage"]["parsed_records"] == got["other_vdom_records"] == 1
        assert got["sources"][-1] == {"query": "interface_vlan_ids", "status": "ok",
                                      "content_sha256": sha256(b"port1 blue\nport2 red\n").hexdigest()}
    trace.extend([commands, got])


def test_rest_redaction_and_fresh_continuation(monkeypatch, trace):
    auth = replace(_target("fortinet", "system_status"), fortios_rest_token="fixture-monitor")
    calls = []

    def get(services, endpoint, **options):
        calls.append([endpoint, options])
        rows = [{"name": auth.secret}, {"name": "east"}] if endpoint.endswith("/managed_ap") else {}
        return dict(status="success", http_method="GET", vdom="root", results=rows)

    monkeypatch.setattr(rest, "get", get)
    with pytest.raises(ValueError, match="limit"):
        engine.wifi_aps_live(auth, limit=0)
    assert not calls
    first = engine.wifi_aps_live(auth, limit=1)
    last = engine.wifi_aps_live(auth, **first["next"])
    assert first["has_more"] and last["next"] is None and last["records"][0]["name"] == "east"
    assert first["sources"] == last["sources"] and len(calls) == 4 and calls[:2] == calls[2:]
    assert auth.secret not in json.dumps(first)
    trace.extend([calls, first, last])


@pytest.mark.parametrize("stage,counts", [("before", (0, 0)), ("open", (0, 1)), ("sent", (1, 1))])
def test_concurrent_reservations_and_reader_cleanup(monkeypatch, trace, stage, counts):
    barrier = Barrier(2, timeout=15)
    targets = [replace(_target("fortinet", "system_status"), alias=name, fortios_rest_token="fixture-" + name)
               for name in ("broken", "working")]
    logs = {auth.alias: [] for auth in targets}
    monkeypatch.setattr(engine, "record", lambda event, **fields: logs[fields["device"]].append([event, fields["status"]]))
    monkeypatch.setattr(engine, "_paced_connection", lambda *args: nullcontext())

    @contextmanager
    def connect(*args, **kwargs):
        owner = engine._FORTINET_READER.get().auth.alias
        logs[owner].append("open")
        try:
            yield owner
        finally:
            logs[owner].append("close")

    def get(services, endpoint, *, budget_seconds, cancelled, reached):
        name = services.auth.alias
        barrier.wait()
        reader = engine._FORTINET_READER.get()
        assert reader.auth is services.auth and reader.cli == name
        assert cancelled is engine._OVERVIEW_BUDGET.get().cancelled
        logs[name].append(["GET", endpoint, budget_seconds])
        if name == "working" or stage != "before":
            reached("open")
        if name == "working" or stage == "sent":
            reached("sent")
        if name == "broken":
            raise TimeoutError
        return dict(status="success", http_method="GET", vdom="root", results=[])

    monkeypatch.setattr(engine.core_session, "fortinet_session", connect)
    monkeypatch.setattr(rest, "get", get)

    def run(auth):
        counter = PlannedCommands(1)
        budget = SimpleNamespace(sessions=0, cancelled=Event(), remaining=lambda: 4)

        def charge(target, endpoint):
            assert target is auth
            logs[auth.alias].append(["charge", endpoint])
            engine._charge_command()
            budget.sessions += 1
            return 1.25 if auth is targets[0] else 2.5

        with engine._PLANNED_SOURCES.set(((), [])), engine._PLANNED_COMMANDS.set(counter):
            with engine._fortinet_operation(auth, finish=True) as reader:
                reader.session("fortinet")
                with engine._OVERVIEW_BUDGET.set(budget):
                    result = engine._wifi_rest_result(auth, (("records", rest.MONITOR + "client"),), charge)
                assert engine._FORTINET_READER.get() is reader
        assert engine._FORTINET_READER.get() is engine._PLANNED_COMMANDS.get() is None
        assert engine._OVERVIEW_BUDGET.get() is engine._PLANNED_SOURCES.get() is None
        assert counter.charged == 1
        return result, (counter.sent, budget.sessions)

    with ThreadPoolExecutor(max_workers=2) as pool:
        broken, working = pool.map(run, targets)
    assert broken[0]["error_code"] == "timeout" and broken[1] == counts
    assert working[0]["ok"] and working[1] == (1, 1)
    for name, seconds in (("broken", 1.25), ("working", 2.5)):
        assert logs[name] == ["open", ["charge", rest.MONITOR + "client"], ["fortios_wifi_get", "started"],
                              ["GET", rest.MONITOR + "client", seconds],
                              ["fortios_wifi_get", "failed" if name == "broken" else "ok"], "close"]
    trace.extend([broken, working, logs])


@pytest.mark.parametrize("limit", [2, 3])
def test_each_planned_get_consumes_its_own_deadline(monkeypatch, trace, limit):
    from netops_helper import sources

    auth = replace(_target("fortinet", "system_status"), fortios_rest_token="fixture-monitor")
    counter = PlannedCommands(limit)
    budget = SimpleNamespace(sessions=0, cancelled=Event())
    calls = []

    def get(services, endpoint, *, budget_seconds, cancelled, reached):
        calls.append(("get", endpoint, budget_seconds, counter.sent, budget.sessions))
        reached("open")
        reached("sent")
        return dict(status="success", http_method="GET", vdom="root", results=[])

    def opened():
        budget.sessions += 1

    def run():
        return engine._planned_ft(
            "rest_clients", auth=auth, rest_queries=sources.REST_QUERIES, clients_result=engine._wifi_clients_result,
            remaining=iter([3.5, 2.5, 1.5]).__next__, charge_command=engine._charge_command, add_session=opened,
            check_source=lambda *args: calls.append(("check", *args)),
            record_scope=lambda *args, **kw: calls.append(("record", *args, kw)))

    monkeypatch.setattr(rest, "get", get)
    with engine._PLANNED_SOURCES.set(((), [])), engine._PLANNED_COMMANDS.set(counter), engine._OVERVIEW_BUDGET.set(budget):
        if limit == 2:
            with pytest.raises(engine.PlannedCostExceeded) as error:
                run()
            assert error.value.sent == 2
        else:
            result = run()
            assert len(result["sources"]) == 3
            trace.append(result)
    assert [row for row in calls if row[0] == "get"] == [
        ("get", rest.MONITOR + "client", 3.5, 1, 1), ("get", rest.MONITOR + "managed_ap", 2.5, 2, 2),
        ("get", rest.DEVICES, 1.5, 3, 3)][:limit]
    assert counter.sent == budget.sessions == limit
    trace.append(calls)


def test_overview_checks_the_port_and_uses_the_remaining_time(monkeypatch, trace):
    auth = replace(_target("fortinet", "system_status"), fortios_rest_token="fixture-monitor",
                   fortios_rest_certificate_sha256="c" * 64)
    budget = SimpleNamespace(remaining=lambda: 0.75)

    def get(services, endpoint, **options):
        trace.append((endpoint, options))
        return dict(http_method="GET", status="success", vdom="root", results=[{"name": auth.secret}])

    monkeypatch.setattr(rest, "get", get)
    with pytest.raises(engine.EgressScopeError):
        engine._overview_rest_document(auth, "managed_ap", budget)
    assert not trace
    allowed = replace(auth, egress=replace(auth.egress, tcp_ports=(auth.fortios_rest_port,)))
    result = engine._overview_rest_document(allowed, "managed_ap", budget)
    assert trace == [(rest.MONITOR + "managed_ap", {"budget_seconds": 0.75})]
    assert auth.secret not in json.dumps(result)
    trace.append(result)


@pytest.mark.parametrize("phase,reported", [("started", 0), ("ok", 1)])
def test_failed_audit_refunds_only_before_the_get(monkeypatch, trace, phase, reported):
    auth = replace(_target("fortinet", "system_status"), fortios_rest_token="fixture-monitor")
    counter = PlannedCommands(1)
    budget = SimpleNamespace(sessions=0, cancelled=Event())

    def audit(event, **fields):
        trace.append((event, fields))
        if fields["status"] == phase:
            raise OSError("audit unavailable")

    def get(services, endpoint, **options):
        trace.append(("get", endpoint))
        options["reached"]("open")
        options["reached"]("sent")
        return dict(status="success", http_method="GET", vdom="root", results=[])

    def charge(target, endpoint):
        engine._charge_command()
        budget.sessions += 1
        return 2

    monkeypatch.setattr(engine, "record", audit)
    monkeypatch.setattr(rest, "get", get)
    error = engine.AuditPreflightError if phase == "started" else engine.AuditPostOperationError
    with engine._PLANNED_SOURCES.set(((), [])), engine._PLANNED_COMMANDS.set(counter), engine._OVERVIEW_BUDGET.set(budget):
        with pytest.raises(error):
            engine._wifi_rest_result(auth, (("devices", rest.DEVICES),), charge)
    assert counter.charged == 1 and counter.sent == budget.sessions == reported
    assert trace.count(("get", rest.DEVICES)) == reported
    assert engine._FORTINET_READER.get() is None
