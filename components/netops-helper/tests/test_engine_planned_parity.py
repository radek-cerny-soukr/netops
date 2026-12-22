"""Replay the 1.0.23 planned-read records with the same scripted device and table services.

The Core test inputs and observations are shared. The intent JSON contains the three
literal observations INTENT, READS and FIRMWARE from test_ft_planned.py.
"""
import hashlib
import json
from pathlib import Path
import runpy
from types import SimpleNamespace

import pytest

from netops_helper import engine, ip_interfaces, locate, locate_wifi, port_errors, port_vlan, tables
from netops_helper import plugin_host
from netops_helper.clients import capture

CORE = Path(__file__).parents[2] / "netops-core/tests"
INTENT = Path(__file__).parent / "fixtures/k_parity/planned_intent.json"


def fixture(name, digest):
    path = CORE / name
    assert hashlib.sha256(path.read_bytes()).hexdigest() == digest
    return SimpleNamespace(**runpy.run_path(str(path)))


c = fixture("read_planned_cases.py", "1805db30295b6848c379efdac0c44da2598196b878865dafafe095951298fd87")
pins = fixture("read_planned_pins.py", "77752792a2ee9f92bc2c784bc08b72537b889717d6716edc6e45b7a652a2cdf8")
ft = fixture("ft_planned_cases.py", "64891f76aa9cfbd475def5334f673cf6a0d4aa28fea1aabd36e19fcfe7cab50e")


def normal(result):
    return json.loads(json.dumps(result))


def test_intent_and_location_firmware():
    assert hashlib.sha256(INTENT.read_bytes()).hexdigest() == "bedb1383eac9d9c52d2f65febf293423ebfa11715b03e25865ce81fd3508c896"
    expected = json.loads(INTENT.read_bytes())
    reads, data = [], ft.payloads()

    def read(args):
        key = (args["target"], args["table"], args.get("interface"), args.get("managed_switch"))
        reads.append(key)
        return data.get(key, {"status": "unavailable"})

    assert normal(engine.check_intent("p", ft.PLANS, read)) == expected["INTENT"]
    assert normal(reads) == expected["READS"]
    for name, result in expected["FIRMWARE"].items():
        assert engine._locate_firmware("fortinet", getattr(ft, name)) == result


@pytest.mark.parametrize("name", sorted(c.SWITCH_CASES))
def test_switch_tables(monkeypatch, name):
    profile, arguments = c.SWITCH_CASES[name]
    s = c.Services()
    for module, replacement in ((tables, s.tables), (port_errors, s.port_errors),
                                (port_vlan, s.port_vlan), (ip_interfaces, s.ip_interfaces)):
        for attr, value in vars(replacement).items():
            if attr != "key":
                monkeypatch.setattr(module, attr, value)
    monkeypatch.setattr(engine, "READ_QUERIES", s.read_queries)
    monkeypatch.setattr(engine, "normalized_query", s.normalized_query)
    invoke = plugin_host.plugin_call

    def scripted(name, platform, request=None, **context):
        if name == "table.gate.read_mac":
            return s.read_mac(request["auth"], request["read"])
        if name == "fortiswitch_ports.read_vlan":
            return s.read_vlan(request["auth"], request["parameters"], request["read"])
        if name == "table.supported":
            return s.supported_tables()
        return invoke(name, platform, request, **context)

    monkeypatch.setattr(plugin_host, "plugin_call", scripted)
    monkeypatch.setattr(capture, "read_leases", s.read_leases)
    outcome = c.outcome(lambda: engine._switch_table_data(c.auth(profile), **arguments))
    assert normal(dict(outcome=outcome, calls=s.calls)) == pins.SWITCH_TABLES[name]


@pytest.mark.parametrize("name", sorted(c.PLANNED_CASES))
def test_step(monkeypatch, name):
    cost, sources, behaviour = c.PLANNED_CASES[name]
    budget = c.Budget()
    spec = dict(sources=sources, cost=cost, tool="switch_read", id="t1", arguments={"table": "route"})
    reader = c.planned_reader(behaviour, sources, budget, lambda: (
        *engine._PLANNED_SOURCES.get(), engine._PLANNED_COMMANDS.get()))
    monkeypatch.setattr(engine, "_switch_table_data", lambda auth, **arguments: reader(arguments))
    outcome = c.outcome(lambda: engine._execute_planned_read.__wrapped__(c.auth("fortinet"), spec, budget))
    assert normal(dict(outcome=outcome, sessions=budget.sessions, began=budget.began)) == pins.PLANNED[name]
    assert engine._PLANNED_SOURCES.get() is engine._PLANNED_COMMANDS.get() is None


def record_sources(monkeypatch, calls):
    monkeypatch.setattr(engine, "_check_planned_source", lambda *args: calls.append(["check", *args]))
    monkeypatch.setattr(engine, "_record_planned_scope", lambda *args, **kw: calls.append(["record", *args, kw]))


@pytest.mark.parametrize("cost", [2, 3])
def test_rest_step(monkeypatch, cost):
    calls, budget = [], c.Budget()
    record_sources(monkeypatch, calls)
    monkeypatch.setattr(engine, "_wifi_clients_result", c.rest_clients_result(calls))
    spec = dict(sources=[dict(c._item("client", required=False), transport="https", profile="fortinet")],
                cost=cost, tool="wifi_clients", id="other", arguments={})
    outcome = c.outcome(lambda: engine._execute_planned_read.__wrapped__(c.auth("fortinet"), spec, budget))
    assert normal(dict(outcome=outcome, sessions=budget.sessions, calls=calls)) == pins.REST[f"cost_{cost}"]


@pytest.mark.parametrize("name", sorted(c.PLANNED_SSH_CASES))
def test_ssh_step(monkeypatch, name):
    status, query, inventory, overview = c.PLANNED_SSH_CASES[name]
    calls = []
    record_sources(monkeypatch, calls)
    monkeypatch.setattr(engine, "_check_identity", lambda *args: (None, None, status))
    monkeypatch.setattr(engine, "_overview_ssh", lambda auth, spec, scope: (
        calls.append(["overview_ssh", scope]), dict(overview))[1])
    auth = c.auth("fortinet", inventory=inventory)
    outcome = c.outcome(lambda: engine._read_planned_ssh(auth, dict(platform="fortinet", query=query)))
    assert normal(dict(outcome=outcome, calls=calls)) == pins.PLANNED_SSH[name]


def normalized(monkeypatch, table, query, replies, parameters=None, scope=None):
    outputs = iter(replies)

    def read(*args):
        engine._READ_SCOPE.get()["scope"] = scope
        return next(outputs)

    monkeypatch.setattr(engine, "_ssh_read_state", lambda *args: ("fortinet", "show", None))
    monkeypatch.setattr(engine, "_verified_read", read)
    monkeypatch.setattr(engine, "_redact_output", lambda text, auth: text)
    monkeypatch.setattr(engine, "_vdom_refused_table", lambda p, t, q, e: {"refused": e.code})
    monkeypatch.setattr(engine, "_vdom_scoped_table", lambda auth, result, *args: dict(result, scoped=True))
    monkeypatch.setattr(tables, "parse", lambda p, t, q, text, **kw: dict(
        status=kw["status"], text=text, warnings=[], ok=True))
    token = engine._PLANNED_SOURCES.set(([], []))
    try:
        return engine.normalized_query.__wrapped__(c.auth("fortinet"), "fortinet", query, table, parameters)
    finally:
        engine._PLANNED_SOURCES.reset(token)


@pytest.mark.parametrize("name", sorted(c.MANAGED_CASES))
def test_managed_identity(monkeypatch, name):
    table, query, parameters, text, scope = c.MANAGED_CASES[name]
    result = normalized(monkeypatch, table, query, [(0, text)], parameters, scope)
    verdict = "vdom_refused:" + result["refused"] if "refused" in result else (
        "scoped" if result.get("scoped") else result["error_code"])
    assert verdict == pins.MANAGED[name]


@pytest.mark.parametrize("name", sorted(c.STP_CASES))
def test_stp(monkeypatch, name):
    query, text, rc = c.STP_CASES[name]
    result = normalized(monkeypatch, "stp", query, [(rc, text)])
    assert result["status"] == pins.STP[name]["state_out"]


@pytest.mark.parametrize("name", sorted(c.LOCAL_SWITCH_CASES))
def test_switch_text(monkeypatch, name):
    text, companion, rc = c.LOCAL_SWITCH_CASES[name]
    monkeypatch.setattr(engine, "_SSH_CAPTURE_MAX_BYTES", c.CAPTURE_LIMIT)
    result = normalized(monkeypatch, "vlan", "local_switch_vlans", [(0, text), (rc, companion)])
    assert {k: result[k] for k in ("text", "status")} == {k: pins.LOCAL_SWITCH[name][k] for k in ("text", "status")}


@pytest.mark.parametrize("name", sorted(c.LOCATION_CASES))
def test_resolution(monkeypatch, name):
    def wireless(auths, endpoint, budget, wired, stations, progress, **kwargs):
        progress(c.LOCATION_CASES[name])
        return c.LOCATION_CASES[name]

    events = []
    monkeypatch.setattr(locate, "resolve_name", lambda *a: c.RESOLVED)
    monkeypatch.setattr(locate_wifi, "run", wireless)
    outcome = c.outcome(lambda: engine._locate_endpoint_run([], "h1", events.append))
    assert dict(outcome=outcome, progress=events) == pins.LOCATION[name]


@pytest.mark.parametrize("name", sorted(c.LOCATE_CASES))
def test_location_read(monkeypatch, name):
    status, table, command, output = c.LOCATE_CASES[name]
    auth = c.auth("fortinet", inventory={"diagnostic_vdoms": ["root"]})
    observed = dict(scope=None, parse=None)

    def resolve(auths, value, budget, read, progress):
        observed["outcome"] = read(auth, table, "interface", {}, None)
        return dict(resolution={}, missing=["stop"])

    def parsed(profile, table, query, text, **options):
        observed["parse"] = text
        return {}

    def scoped(auth, result, holder, *args):
        observed["scope"] = holder["scope"]

    monkeypatch.setattr(locate, "resolve_name", resolve)
    monkeypatch.setattr(engine, "_audit_device_call", lambda fn: fn)
    monkeypatch.setattr(engine, "_ssh_read_state", lambda *a: ("fortinet", command, None))
    monkeypatch.setattr(engine, "_check_identity", lambda *a: (None, None, status))
    monkeypatch.setattr(engine, "_vdom_context_read", lambda *a, **k: (0, output, 0, ()))
    monkeypatch.setattr(engine, "read_from_device", lambda *a: (0, output))
    monkeypatch.setattr(engine, "_redact_output", lambda text, auth: text)
    monkeypatch.setattr(tables, "parse", parsed)
    monkeypatch.setattr(engine, "_vdom_scoped_table", scoped)
    monkeypatch.setattr(engine, "_vdom_refused_table", lambda p, t, q, e: {"refused": e.code})
    engine._locate_endpoint_run([auth], "h1")
    assert observed == pins.LOCATE_ECHO[name]


@pytest.mark.parametrize("cap", [None, 2])
def test_location_charges(monkeypatch, cap):
    outcomes = []

    def wireless(auths, endpoint, budget, wired, stations, progress, **kwargs):
        if cap is not None:
            budget.max_reads = cap
        for _ in range(c.LOCATE_ATTEMPTS):
            outcomes.append(c.outcome(lambda: stations(auths[0], None, None)))
        outcomes.append(["reads", budget.reads])

    def get(auth, *, before_read, **kwargs):
        before_read(auth, "client")
        return "ok"

    monkeypatch.setattr(locate_wifi, "run", wireless)
    monkeypatch.setattr(engine, "_wifi_clients_result", get)
    engine._locate_endpoint_run([c.auth("fortinet")], "192.0.2.9")
    assert outcomes == pins.LOCATE_CHARGE[f"shared_cap_{cap}"]


def test_scope_conversion_keeps_the_number_of_sent_commands(monkeypatch):
    assert engine.PolicyScopeError is not engine.api.PolicyScopeError

    def refused(auth, *args, **arguments):
        engine._charge_command()
        raise engine.api.PolicyScopeError("source refused")

    # Observe the exception at the dispatch boundary before the outer conversion can hide a missed translation.
    run = engine.core_sources.run_planned
    dispatched = []

    def observe(*args, dispatch, **kwargs):
        def checked(*arguments):
            with pytest.raises(engine.PolicyScopeError) as error:
                dispatch(*arguments)
            assert type(error.value) is engine.PolicyScopeError
            dispatched.append(error.value)
            raise error.value

        return run(*args, dispatch=checked, **kwargs)

    monkeypatch.setattr(engine.core_sources, "run_planned", observe)
    monkeypatch.setattr(engine.core_sources, "switch_table_data", refused)
    spec = dict(sources=[engine.core_sources.source("cisco_ios", "version")], cost=2,
                tool="switch_read", arguments={"table": "route"})
    with pytest.raises(engine.PolicyScopeError, match="source refused") as caught:
        engine._execute_planned_read.__wrapped__(c.auth("cisco_ios"), spec, c.Budget())
    assert dispatched == [caught.value]
    assert caught.value.planned_commands == 1
